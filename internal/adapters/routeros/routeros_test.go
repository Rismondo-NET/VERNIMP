package routeros

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/routerosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// target starts a double and a delivery of a leaf with one intermediate.
func target(t *testing.T) (*routerosdouble.Double, adapters.Target, adapters.Request) {
	return targetWithKey(t, pki.ECDSAP256)
}

func targetWithKey(t *testing.T, leafKey pki.KeyPolicy) (*routerosdouble.Double, adapters.Target, adapters.Request) {
	t.Helper()
	clk := clock.Real()
	d := routerosdouble.Start(t, clk)
	issue := func(serial int64, name string, ca bool, parent *x509.Certificate, signer any) (*x509.Certificate, any, vault.Secret) {
		policy := pki.ECDSAP256
		if !ca {
			policy = leafKey
		}
		key, err := pki.GenerateKey(policy)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: clk.Now().Add(-time.Hour), NotAfter: clk.Now().Add(48 * time.Hour),
			IsCA: ca, BasicConstraintsValid: true}
		if ca {
			tpl.KeyUsage = x509.KeyUsageCertSign
		} else {
			tpl.DNSNames, tpl.IPAddresses = []string{name}, []net.IP{net.IPv4(127, 0, 0, 1)}
		}
		if parent == nil {
			parent, signer = tpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, key.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		secret, err := pki.MarshalPKCS8(key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(secret.Zero)
		return c, key, secret
	}
	root, rootKey, _ := issue(1, "Test Root", true, nil, nil)
	middle, middleKey, _ := issue(2, "Test Intermediate", true, root, rootKey)
	leaf, _, secret := issue(3, "router.example.test", false, middle, middleKey)
	cfg, err := netguard.DeviceTLS(d.Host, []string{d.CurrentPin(), pki.SPKIFingerprint(leaf)}, "", clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	var guard netguard.Guard
	client := guard.Client(netguard.Policy{AllowLoopback: true, PrivateOnly: true}, netguard.Options{TLS: cfg, DisableKeepAlives: true})
	return d, adapters.Target{BaseURL: "https://" + d.Address(), HTTP: client, Token: vault.SecretString(d.Credential), Now: clk.Now},
		adapters.Request{Bundle: pki.Bundle{Leaf: leaf, Chain: []*x509.Certificate{middle, root}}, Key: secret, Fingerprint: pki.Fingerprint(leaf)}
}

var (
	web = adapters.Binding{Kind: KindWeb}
	api = adapters.Binding{Kind: KindAPI}
)

// deliver runs the steps the engine runs, without its journal.
func deliver(t *testing.T, device adapters.Target, r adapters.Request, bs ...adapters.Binding) adapters.Plan {
	t.Helper()
	a, ctx := New(), t.Context()
	plan, err := a.Plan(ctx, device, r, bs)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.CheckLiveSelections(ctx, device, r, bs, plan.Places); err != nil {
		t.Fatal(err)
	}
	if err := a.Import(ctx, device, r, plan.ObjectName); err != nil {
		t.Fatal(err)
	}
	if err := a.ImportChain(ctx, device, r); err != nil {
		t.Fatal(err)
	}
	for i, b := range bs {
		if err := a.Bind(ctx, device, b, adapters.Change{From: plan.Places[i].Replaces, To: plan.ObjectName, FromFingerprint: plan.Places[i].ReplacesFingerprint, ToFingerprint: r.Fingerprint}); err != nil {
			t.Fatal(err)
		}
	}
	return plan
}

func TestDeliveryAndUndo(t *testing.T) {
	d, device, r := target(t)
	a, ctx := New(), t.Context()
	before := d.CurrentFingerprint()
	if id, err := a.Identity(ctx, device); err != nil || id != "routeros-serial-"+d.Serial {
		t.Fatalf("identity %q: %v", id, err)
	}
	plan := deliver(t, device, r, web, api)
	if plan.ObjectExists || plan.Places[0].Replaces != "webfig" || plan.Places[0].ReplacesFingerprint != before || plan.Places[0].ReplacesNotAfter.IsZero() ||
		plan.Places[0].Endpoint.Port != d.Port || plan.Places[1].Replaces != "" || !slices.Equal(plan.Places[1].Current, []string{""}) {
		t.Fatalf("plan: %+v", plan)
	}
	st, err := a.ReadBack(ctx, device, plan.ObjectName, []adapters.Binding{web, api})
	if err != nil || !st.ObjectExists || st.ObjectFingerprint != r.Fingerprint || !st.Selects(KindWeb, plan.ObjectName) || !st.Selects(KindAPI, plan.ObjectName) ||
		st.Fingerprints[KindAPI] != r.Fingerprint || st.ServedFingerprints[KindWeb] != r.Fingerprint {
		t.Fatalf("read back: %+v %v", st, err)
	}
	if ok, err := a.ChainPresent(ctx, device, r); err != nil || !ok {
		t.Fatalf("chain: %v %v", ok, err)
	}
	certs := d.Certificates()
	if len(certs) != 3 || len(d.Files()) != 0 {
		t.Fatalf("the root was imported or a file was left: %d certificates, files %v", len(certs), d.Files())
	}
	for _, c := range certs[1:] {
		if c.Trusted || !c.NoExport {
			t.Errorf("%s: trusted=%v no-key-export=%v", c.Name, c.Trusted, c.NoExport)
		}
	}
	// A second delivery finds everything in place.
	n := d.Counts()
	if plan := deliver(t, device, r, web, api); !plan.ObjectExists || len(plan.Changes) != 0 || d.Counts() != n {
		t.Fatalf("repeated: %+v %+v", plan, d.Counts())
	}
	err = a.Rollback(ctx, device, []adapters.Binding{web, api}, map[string]adapters.Change{
		KindWeb: {From: plan.ObjectName, To: "webfig", FromFingerprint: r.Fingerprint, ToFingerprint: before}, KindAPI: {From: plan.ObjectName, FromFingerprint: r.Fingerprint}})
	if err != nil || d.CurrentFingerprint() != before || d.Selected("api-ssl") != "none" {
		t.Fatalf("undo: %v, api-ssl %s", err, d.Selected("api-ssl"))
	}
	if st, err = a.ReadBack(ctx, device, plan.ObjectName, []adapters.Binding{api}); err != nil || !st.Selects(KindAPI, "") || !st.EmptySelections[KindAPI] {
		t.Fatalf("empty selection: %+v %v", st, err)
	}
	if err := a.Bind(ctx, device, web, adapters.Change{From: "webfig"}); remote.KindOf(err) != remote.Terminal {
		t.Fatalf("the web server lost its certificate: %v", err)
	}
}

func TestLostAnswersAreSettledByReading(t *testing.T) {
	for name, fault := range map[string]routerosdouble.Faults{
		"file":   {LostFile: true},
		"import": {LostImport: true},
	} {
		t.Run(name, func(t *testing.T) {
			d, device, r := target(t)
			a, ctx := New(), t.Context()
			object := leafName(r.Fingerprint)
			d.SetFaults(fault)
			origin, err := a.ImportWithOrigin(ctx, device, r, object)
			if remote.KindOf(err) != remote.Unknown || origin != "" {
				t.Fatalf("lost answer: %q %v", origin, err)
			}
			st, err := a.ReadBack(ctx, device, object, nil)
			if err != nil || st.ObjectExists != (name == "import") {
				t.Fatalf("read back: %+v %v", st, err)
			}
			if _, err = a.ImportWithOrigin(ctx, device, r, object); err != nil {
				t.Fatal(err)
			}
			if n := d.Counts(); n.Imports != 1 || len(d.Files()) != 0 {
				t.Fatalf("repeated import: %+v, files %v", n, d.Files())
			}
		})
	}
	t.Run("selection", func(t *testing.T) {
		d, device, r := target(t)
		a, ctx := New(), t.Context()
		plan := deliver(t, device, r)
		d.SetFaults(routerosdouble.Faults{LostSelection: true})
		change := adapters.Change{From: "webfig", To: plan.ObjectName, ToFingerprint: r.Fingerprint}
		if err := a.Bind(ctx, device, web, change); remote.KindOf(err) != remote.Unknown {
			t.Fatal(err)
		}
		if err := a.Bind(ctx, device, web, change); err != nil || d.Counts().Selects != 1 {
			t.Fatalf("selected again: %v %+v", err, d.Counts())
		}
	})
	t.Run("session closed", func(t *testing.T) {
		d, device, r := target(t)
		plan := deliver(t, device, r)
		d.SetFaults(routerosdouble.Faults{SessionClosed: true})
		if err := New().Bind(t.Context(), device, web, adapters.Change{From: "webfig", To: plan.ObjectName, ToFingerprint: r.Fingerprint}); remote.KindOf(err) != remote.Unknown {
			t.Fatal(err)
		}
	})
}

func TestRefusalsNameTheirCause(t *testing.T) {
	d, device, r := target(t)
	a, ctx := New(), t.Context()
	plan := func(b adapters.Binding) func() error {
		return func() error { _, err := a.Plan(ctx, device, r, []adapters.Binding{b}); return err }
	}
	load := func() error { return a.Import(ctx, device, r, leafName(r.Fingerprint)) }
	for _, tt := range []struct {
		name  string
		setup func()
		do    func() error
		code  string
		kind  remote.Kind
	}{
		{"old release", func() { d.SetVersion("7.18.2 (stable)") }, plan(web), cause.RouterOSVersionUnsupported, remote.Terminal},
		{"RouterOS 6", func() { d.SetVersion("6.49.10 (long-term)") }, plan(web), cause.RouterOSVersionUnsupported, remote.Terminal},
		{"REST off", func() { d.SetFaults(routerosdouble.Faults{RESTOff: true}) }, plan(web), cause.RouterOSRESTOff, remote.Terminal},
		{"no api policy", func() { d.SetFaults(routerosdouble.Faults{NoAPI: true}) }, plan(web), cause.RouterOSPermissionMissing, remote.Terminal},
		{"no ftp policy", func() { d.SetFaults(routerosdouble.Faults{NoFTP: true}) }, load, cause.RouterOSPermissionMissing, remote.Terminal},
		{"no write policy", func() { d.SetFaults(routerosdouble.Faults{NoWrite: true}) }, func() error {
			return a.Bind(ctx, device, api, adapters.Change{To: "webfig", ToFingerprint: d.CurrentFingerprint()})
		}, cause.RouterOSPermissionMissing, remote.Terminal},
		{"listener off", func() {}, plan(adapters.Binding{Kind: KindReverseProxy}), cause.RouterOSPlaceOff, remote.Terminal},
		{"SSTP without an RSA key", func() { d.SetService("sstp-server", "enabled", "yes") }, plan(adapters.Binding{Kind: KindSSTP}), cause.RouterOSNeedsRSA, remote.Terminal},
		{"SSTP off", func() { d.SetService("sstp-server", "enabled", "no") }, plan(adapters.Binding{Kind: KindSSTP}), cause.RouterOSPlaceOff, remote.Terminal},
		{"port taken", func() { d.SetService("api-ssl", "invalid", "true") }, plan(api), cause.RouterOSPlaceOff, remote.Terminal},
		{"another listener answers", func() { d.SetService("www-ssl", "certificate", "none") }, plan(web), cause.RouterOSOtherListener, remote.Conflict},
		{"intermediate refused", func() { d.SetFaults(routerosdouble.Faults{RefuseImport: true}) }, func() error { return a.ImportChain(ctx, device, r) }, cause.RouterOSImportRefused, remote.Terminal},
		{"import refused", func() { d.SetFaults(routerosdouble.Faults{RefuseImport: true}) }, load, cause.RouterOSImportRefused, remote.Terminal},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.setup()
			err := tt.do()
			if got := cause.Of(err); got.Code != tt.code || remote.KindOf(err) != tt.kind || cause.Sentence(got, false) == "" {
				t.Errorf("%s %v: %v", got.Code, remote.KindOf(err), err)
			}
			d.SetVersion("8.0beta2 (testing)")
			d.SetFaults(routerosdouble.Faults{})
			d.SetService("www-ssl", "certificate", "webfig")
			d.SetService("api-ssl", "invalid", "false")
		})
	}
	if len(d.Files()) != 0 {
		t.Errorf("a refused import left files: %v", d.Files())
	}
	bad := device
	bad.Token = vault.SecretString("vernimp:wrong-test-password")
	if _, err := a.Identity(ctx, bad); remote.KindOf(err) != remote.Unauthorized || strings.Contains(err.Error(), "wrong-test") {
		t.Errorf("credential: %v", err)
	}
	for _, suffix := range []string{"/", "?x", "/rest"} {
		other := device
		other.BaseURL += suffix
		if _, err := a.Identity(ctx, other); remote.KindOf(err) != remote.Terminal {
			t.Errorf("accepted the address %s: %v", suffix, err)
		}
	}
}

func TestACertificateAlreadyOnTheRouter(t *testing.T) {
	key := func(t *testing.T, r adapters.Request) any {
		k, err := pki.ParsePKCS8(r.Key)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	t.Run("with its key it is used", func(t *testing.T) {
		d, device, r := target(t)
		d.Put("by-hand", r.Bundle.Leaf, key(t, r))
		plan := deliver(t, device, r, web)
		if plan.ObjectName != "by-hand" || !plan.ObjectExists || d.Counts().Imports != 1 || d.CurrentFingerprint() != r.Fingerprint {
			t.Fatalf("%+v %+v", plan, d.Counts())
		}
	})
	t.Run("without its key it is not used", func(t *testing.T) {
		d, device, r := target(t)
		d.Put("by-hand", r.Bundle.Leaf, nil)
		if plan := deliver(t, device, r, web); plan.ObjectName != leafName(r.Fingerprint) || d.CurrentFingerprint() != r.Fingerprint {
			t.Fatalf("%+v", plan)
		}
	})
	t.Run("its key belongs to another entry", func(t *testing.T) {
		d, device, r := target(t)
		// The same key in an earlier certificate, as after a renewal that kept it.
		k := key(t, r)
		tpl := *r.Bundle.Leaf
		tpl.SerialNumber = big.NewInt(99)
		der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, tpl.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		earlier, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		d.Put("earlier", earlier, k)
		err = New().Import(t.Context(), device, r, leafName(r.Fingerprint))
		if cause.Of(err).Code != cause.RouterOSImportNotShown || remote.KindOf(err) != remote.Terminal {
			t.Fatal(err)
		}
	})
	t.Run("another one under our name", func(t *testing.T) {
		d, device, r := target(t)
		name := leafName(r.Fingerprint)
		d.Put(name, r.Bundle.Chain[0], nil)
		if err := New().Import(t.Context(), device, r, name); remote.KindOf(err) != remote.Conflict || d.Counts().Files != 0 {
			t.Fatal(err)
		}
		if st, err := New().ReadBack(t.Context(), device, name, nil); err != nil || !st.ObjectExists || st.ObjectFingerprint == r.Fingerprint {
			t.Fatalf("%+v %v", st, err)
		}
	})
}

func TestSelectionChangedInBetween(t *testing.T) {
	d, device, r := target(t)
	plan := deliver(t, device, r)
	d.Put("other", r.Bundle.Chain[0], nil)
	d.SetService("api-ssl", "certificate", "other")
	for _, c := range []adapters.Change{{From: "", To: plan.ObjectName}, {From: "other", To: "gone"}, {From: "other", To: plan.ObjectName, FromFingerprint: strings.Repeat("a", 64)}} {
		c.ToFingerprint = r.Fingerprint
		if err := New().Bind(t.Context(), device, api, c); remote.KindOf(err) != remote.Conflict {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if d.Selected("api-ssl") != "other" || d.Counts().Selects != 0 {
		t.Fatal("a changed selection was overwritten")
	}
}

// otherCertificate is a certificate with a key that no test router uses yet.
func otherCertificate(t *testing.T) routerosdouble.Certificate {
	d, _, _ := target(t)
	return d.Certificates()[0]
}

// A name can stand for another certificate by the time it is selected.
func TestAReplacedCertificateIsNotSelected(t *testing.T) {
	d, device, r := target(t)
	a, ctx := New(), t.Context()
	other, another := otherCertificate(t), otherCertificate(t)
	d.Put("by-hand", other.Leaf, other.Key)
	d.SetService("api-ssl", "certificate", "by-hand")
	plan := deliver(t, device, r, api)
	n := d.Counts()
	d.Replace("by-hand", another.Leaf, another.Key)
	undo := map[string]adapters.Change{KindAPI: {From: plan.ObjectName, To: "by-hand", FromFingerprint: r.Fingerprint, ToFingerprint: pki.Fingerprint(other.Leaf)}}
	if err := a.Rollback(ctx, device, []adapters.Binding{api}, undo); remote.KindOf(err) != remote.Conflict {
		t.Errorf("undo to a replaced certificate: %v", err)
	}
	d.Replace(plan.ObjectName, another.Leaf, another.Key)
	forward := adapters.Change{From: "webfig", To: plan.ObjectName, ToFingerprint: r.Fingerprint}
	if err := a.Bind(ctx, device, web, forward); remote.KindOf(err) != remote.Conflict {
		t.Errorf("selected a replaced certificate: %v", err)
	}
	// Already selected by name is not enough either.
	if err := a.Bind(ctx, device, api, forward); remote.KindOf(err) != remote.Conflict {
		t.Errorf("took a replaced certificate for done: %v", err)
	}
	forward.ToFingerprint = ""
	if err := a.Bind(ctx, device, web, forward); remote.KindOf(err) != remote.Conflict {
		t.Errorf("selected a certificate without knowing its fingerprint: %v", err)
	}
	if d.Counts() != n {
		t.Fatalf("written: %+v", d.Counts())
	}
}

func TestAPlaceThatChangedStopsBeforeTheUpload(t *testing.T) {
	d, device, r := target(t)
	a, ctx, bs := New(), t.Context(), []adapters.Binding{web, api}
	other, another := otherCertificate(t), otherCertificate(t)
	d.Put("by-hand", other.Leaf, other.Key)
	d.SetService("api-ssl", "certificate", "by-hand")
	plan, err := a.Plan(ctx, device, r, bs)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name        string
		break_, fix func()
		kind        remote.Kind
		code        string
	}{
		{"off", func() { d.SetService("api-ssl", "disabled", "true") }, func() { d.SetService("api-ssl", "disabled", "false") }, remote.Terminal, cause.RouterOSPlaceOff},
		{"invalid", func() { d.SetService("api-ssl", "invalid", "true") }, func() { d.SetService("api-ssl", "invalid", "false") }, remote.Terminal, cause.RouterOSPlaceOff},
		{"other selection", func() { d.SetService("api-ssl", "certificate", "webfig") }, func() { d.SetService("api-ssl", "certificate", "by-hand") }, remote.Conflict, ""},
		{"no selection", func() { d.SetService("api-ssl", "certificate", "none") }, func() { d.SetService("api-ssl", "certificate", "by-hand") }, remote.Conflict, ""},
		// Last: the certificate behind the name stays replaced.
		{"other certificate, same name", func() { d.Replace("by-hand", another.Leaf, another.Key) }, func() {}, remote.Conflict, ""},
	} {
		if err := a.CheckLiveSelections(ctx, device, r, bs, plan.Places); err != nil {
			t.Fatalf("before %s: %v", tt.name, err)
		}
		tt.break_()
		err := a.CheckLiveSelections(ctx, device, r, bs, plan.Places)
		if remote.KindOf(err) != tt.kind || tt.code != "" && cause.Of(err).Code != tt.code {
			t.Errorf("%s: %v", tt.name, err)
		}
		// The delivery can also stop between the upload and the selection.
		if tt.code != "" {
			if err := a.Bind(ctx, device, api, adapters.Change{From: "by-hand", To: "webfig", ToFingerprint: d.CurrentFingerprint()}); cause.Of(err).Code != tt.code {
				t.Errorf("%s, selected: %v", tt.name, err)
			}
		}
		tt.fix()
	}
	if d.Counts() != (routerosdouble.Counts{}) {
		t.Fatalf("written: %+v", d.Counts())
	}
}

func TestSSTPKeyChoices(t *testing.T) {
	a := New()
	for _, kind := range []string{KindSSTP, KindAPI, KindWeb, KindReverseProxy} {
		for _, key := range append(pki.LeafKeyPolicies(), pki.RSA2048, "") {
			err := a.CheckPlaceKey(adapters.Binding{Kind: kind}, key)
			refused := kind == KindSSTP && (key == pki.ECDSAP256 || key == pki.ECDSAP384)
			if (err != nil) != refused || refused && cause.Of(err).Code != cause.RouterOSNeedsRSA {
				t.Errorf("%s with %q: %v", kind, key, err)
			}
		}
	}
}

func TestSSTPTakesAnRSAKey(t *testing.T) {
	d, device, r := targetWithKey(t, pki.RSA2048)
	d.SetService("sstp-server", "enabled", "yes")
	if plan := deliver(t, device, r, adapters.Binding{Kind: KindSSTP}); d.Selected("sstp-server") != plan.ObjectName {
		t.Fatalf("%+v", plan)
	}
}

func TestTheUploadedKeyIsEncryptedAndTheFileGoes(t *testing.T) {
	d, device, r := target(t)
	a, ctx := New(), t.Context()
	name := leafName(r.Fingerprint)
	mine := name + ".crt"
	stale := "vernimp-" + strings.Repeat("b", 24) + ".crt"
	d.PutFile("backup.crt", "not ours")
	d.PutFile(stale, "of an earlier version")
	d.SetFaults(routerosdouble.Faults{RefuseImport: true, KeepFiles: true})
	left := func(err error, file string) {
		t.Helper()
		if got := cause.Of(err); got.Code != cause.RouterOSFileLeft || !strings.Contains(cause.Sentence(got, false), file) {
			t.Fatalf("the result does not name %s: %v", file, err)
		}
	}
	// The old file cannot be removed: nothing more is uploaded.
	left(a.Import(ctx, device, r, name), stale)
	if d.Counts().Files != 0 {
		t.Fatal("uploaded although an old file is still there")
	}
	d.SetFaults(routerosdouble.Faults{RefuseImport: true, KeepFilesAfter: 1})
	left(a.Import(ctx, device, r, name), mine)
	if got := d.Files(); !slices.Equal(got, []string{"backup.crt", mine}) {
		t.Fatalf("files: %v", got)
	}
	contents := d.File(mine)
	if !strings.Contains(contents, "Proc-Type: 4,ENCRYPTED") || !strings.Contains(contents, "AES-256-CBC") || strings.Contains(contents, "BEGIN PRIVATE KEY") {
		t.Fatal("the key on the router is not encrypted")
	}
	// The next attempt begins with the removal.
	d.SetFaults(routerosdouble.Faults{})
	deliver(t, device, r, web)
	if got := d.Files(); !slices.Equal(got, []string{"backup.crt"}) {
		t.Fatalf("files: %v", got)
	}
}

func TestExpiryFollowsTheClockOfTheRouter(t *testing.T) {
	for zone, ahead := range map[string]time.Duration{"+09:00": 9 * time.Hour, "-03:30": -(3*time.Hour + 30*time.Minute), "": 0} {
		d, device, r := target(t)
		d.SetZone(zone)
		expiry := d.Certificates()[0].Leaf.NotAfter
		inventory, err := New().Inventory(t.Context(), device)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := New().Plan(t.Context(), device, r, []adapters.Binding{web})
		if err != nil {
			t.Fatal(err)
		}
		got, restorable := inventory.Objects[0].NotAfter, plan.Places[0].ReplacesNotAfter
		if zone == "" {
			if !got.IsZero() || !restorable.IsZero() {
				t.Errorf("an expiry without a known time zone: %v %v", got, restorable)
			}
			continue
		}
		if !got.Equal(expiry) || !restorable.Equal(expiry.Add(-time.Hour)) {
			t.Errorf("%s (%s): shown %v, restorable until %v, expires %v", zone, ahead, got, restorable, expiry)
		}
	}
}

// None of these answers says that a listener has no certificate.
func TestAnUnclearAnswerIsNoEmptySelection(t *testing.T) {
	d, device, _ := target(t)
	for what, fault := range map[string]routerosdouble.Faults{
		"server error": {FailMenu: "/ip/service"}, "404": {NotFoundMenu: "/ip/service"}, "null": {NullMenu: "/ip/service"},
		"null record": {NullRecord: "/ip/service"}, "null value": {NullValue: "/ip/service"},
	} {
		d.SetFaults(fault)
		if _, err := New().ReadBack(t.Context(), device, "vernimp-x", []adapters.Binding{{Kind: KindAPI}}); err == nil {
			t.Errorf("%s was read as an answer", what)
		}
	}
}

func TestOnlyListedWritesLeave(t *testing.T) {
	name := "vernimp-" + strings.Repeat("a", 24)
	ok := importBody{File: name + ".crt", Name: name, Passphrase: strings.Repeat("0", 64), Trusted: "no", NoKeyExport: "yes"}
	with := func(change func(*importBody)) importBody { b := ok; change(&b); return b }
	authority := "vernimp-ca-" + strings.Repeat("a", 24)
	for _, w := range []struct {
		method, path string
		body         any
		want         bool
	}{
		{http.MethodPut, "/file", fileBody{name + ".crt", "x"}, true},
		{http.MethodPut, "/file", fileBody{"autorun.rsc", "x"}, false},
		{http.MethodPut, "/file", fileBody{name + ".crt", strings.Repeat("x", 60<<10)}, false},
		{http.MethodPost, "/certificate/import", ok, true},
		{http.MethodPost, "/certificate/import", with(func(b *importBody) { b.Name = "webfig" }), false},
		{http.MethodPost, "/certificate/import", with(func(b *importBody) { b.Trusted = "yes" }), false},
		{http.MethodPost, "/certificate/import", with(func(b *importBody) { b.Passphrase = "" }), false},
		{http.MethodPost, "/certificate/import", with(func(b *importBody) { b.File, b.Name, b.Passphrase = authority+".crt", authority, "" }), true},
		{http.MethodPatch, "/ip/service/*3", selectBody{name}, true},
		{http.MethodPatch, "/ip/service/www", selectBody{name}, false},
		{http.MethodPatch, "/ip/service/*3/x", selectBody{name}, false},
		{http.MethodPatch, "/ip/service/*3", map[string]string{"disabled": "yes"}, false},
		{http.MethodPost, "/interface/sstp-server/server/set", selectBody{name}, true},
		{http.MethodPost, "/interface/sstp-server/server/set", selectBody{}, false},
		{http.MethodDelete, "/certificate/*A", nil, true},
		{http.MethodDelete, "/certificate/webfig", nil, false},
		{http.MethodDelete, "/file/**1YirucSw6tv78kz", nil, true},
		{http.MethodDelete, "/file/**1Y/x", nil, false},
		{http.MethodDelete, "/user/*1", nil, false},
		{http.MethodPost, "/system/reboot", nil, false},
	} {
		if allowed(w.method, w.path, w.body) != w.want {
			t.Errorf("%s %s %T: want %v", w.method, w.path, w.body, w.want)
		}
	}
	if err := write(context.Background(), adapters.Target{}, http.MethodDelete, "/user/*1", nil, nil); remote.KindOf(err) != remote.Terminal {
		t.Fatal(err)
	}
}

// RouterOS says this about a refused value or a record that is gone. It says
// something else to a user without a right.
func TestARefusedRecordIsNotAMissingRight(t *testing.T) {
	answer := `{"error":400,"message":"Bad Request","detail":"missing or invalid resource identifier"}`
	err := refusal(&http.Response{StatusCode: http.StatusBadRequest}, []byte(answer), clock.Real().Now(), "router.example.test", true)
	if cause.Of(err).Code == cause.RouterOSPermissionMissing || remote.KindOf(err) != remote.Terminal {
		t.Fatal(err)
	}
}
