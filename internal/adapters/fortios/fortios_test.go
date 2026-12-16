package fortios

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// sign makes one throw-away certificate; parent nil means self-signed.
func sign(t *testing.T, name string, ca bool, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	now := clock.Real().Now()
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: ca, BasicConstraintsValid: true}
	if !ca {
		tpl.DNSNames = []string{name}
	}
	if parent == nil {
		parent, parentKey = tpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// request is a leaf under an intermediate under a root, as a CA delivers it.
func request(t *testing.T) adapters.Request {
	t.Helper()
	root, rootKey := sign(t, "test root", true, nil, nil)
	inter, interKey := sign(t, "test intermediate", true, root, rootKey)
	leaf, key := sign(t, "adapter.test", false, inter, interKey)
	secret, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	return adapters.Request{Fingerprint: pki.Fingerprint(leaf), Bundle: pki.Bundle{Leaf: leaf, Chain: []*x509.Certificate{inter}}, Key: secret}
}

func target(t *testing.T, d *fortiosdouble.Double, token string, pins ...string) adapters.Target {
	t.Helper()
	cfg, err := netguard.DeviceTLS(d.Host, pins, "", clock.Real().Now)
	if err != nil {
		t.Fatal(err)
	}
	var guard netguard.Guard
	return adapters.Target{
		BaseURL: "https://" + d.Address(),
		HTTP:    guard.Client(netguard.Policy{AllowLoopback: true, PrivateOnly: true}, netguard.Options{TLS: cfg, DisableKeepAlives: true}),
		Token:   vault.SecretString(token),
		Now:     clock.Real().Now,
	}
}

func entry(kind, name string) adapters.Binding {
	return adapters.Binding{Kind: kind, Params: map[string]string{ParamEntry: name}}
}

func fourBindings() []adapters.Binding {
	return []adapters.Binding{
		{Kind: KindAdminServerCert}, {Kind: KindAuthCert},
		entry(KindSAMLCert, fortiosdouble.SAMLEntry), entry(KindInspectionCert, fortiosdouble.InspectionEntry),
	}
}

// delivered imports a request and returns the object name.
func delivered(t *testing.T, a *Adapter, tg adapters.Target, r adapters.Request) string {
	t.Helper()
	name, err := a.Stage(context.Background(), tg, r)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Import(context.Background(), tg, r, name); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestImportBindAndRollbackAtFourPlaces(t *testing.T) {
	ctx := context.Background()
	d := fortiosdouble.Start(t)
	a := New()
	r := request(t)
	tg := target(t, d, d.Token, d.FactoryPin(), pki.SPKIFingerprint(r.Bundle.Leaf))

	name := delivered(t, a, tg, r)
	if name != "vernimp-"+r.Fingerprint[:12] {
		t.Fatalf("object name %q", name)
	}
	if err := a.Import(ctx, tg, r, name); err != nil {
		t.Fatalf("importing the same certificate again: %v", err)
	}
	if n := d.Calls(fortiosdouble.CallImport); n != 1 {
		t.Errorf("imports: %d", n)
	}

	bindings := fourBindings()
	plan, err := a.Plan(ctx, tg, r, bindings)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Places) != 4 || !plan.ObjectExists {
		t.Fatalf("plan: %+v", plan)
	}
	previous, back := map[string]adapters.Change{}, map[string]adapters.Change{}
	for i, place := range plan.Places {
		if place.Replaces != fortiosdouble.FactoryName || place.ReplacesFingerprint != d.FactoryFingerprint() || place.ReplacesNotAfter.IsZero() {
			t.Errorf("place %+v", place)
		}
		previous[place.Key] = adapters.Change{From: place.Replaces, To: name}
		back[place.Key] = adapters.Change{From: name, To: place.Replaces}
		if err := a.Bind(ctx, tg, bindings[i], previous[place.Key]); err != nil {
			t.Fatalf("bind %s: %v", place.Key, err)
		}
	}
	state, err := a.ReadBack(ctx, tg, name, bindings)
	if err != nil || state.ObjectFingerprint != r.Fingerprint {
		t.Fatalf("read back: %+v %v", state, err)
	}
	for _, b := range bindings {
		if !state.Selects(b.Key(), name) {
			t.Errorf("%s selects %v", b.Key(), state.Bindings[b.Key()])
		}
	}
	if err := a.Rollback(ctx, tg, bindings, back); err != nil {
		t.Fatal(err)
	}
	admin, auth, saml, inspection := d.Selected()
	f := fortiosdouble.FactoryName
	if admin != f || auth != f || saml != f || !slices.Equal(inspection, []string{f}) {
		t.Errorf("after rollback: %s %s %s %v", admin, auth, saml, inspection)
	}
	if n := d.Calls(fortiosdouble.CallDelete); n != 0 {
		t.Errorf("delete calls: %d", n)
	}
}

// Two entries of one table are two places.
func TestBindingsAreKeyedByKindAndEntry(t *testing.T) {
	ctx := context.Background()
	d := fortiosdouble.Start(t)
	other := d.AddForeignObject(t, "second-sp-cert")
	d.AddSAMLEntry("second sp", "second-sp-cert")
	a := New()
	r := request(t)
	tg := target(t, d, d.Token, d.FactoryPin())
	name := delivered(t, a, tg, r)
	one, two := entry(KindSAMLCert, fortiosdouble.SAMLEntry), entry(KindSAMLCert, "second sp")
	if one.Key() == two.Key() {
		t.Fatal("two entries share a key")
	}
	plan, err := a.Plan(ctx, tg, r, []adapters.Binding{one, two})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Places[0].Replaces != fortiosdouble.FactoryName || plan.Places[1].Replaces != "second-sp-cert" || plan.Places[1].ReplacesFingerprint != other {
		t.Fatalf("places %+v", plan.Places)
	}
	back := map[string]adapters.Change{}
	for i, b := range []adapters.Binding{one, two} {
		if err := a.Bind(ctx, tg, b, adapters.Change{From: plan.Places[i].Replaces, To: name}); err != nil {
			t.Fatal(err)
		}
		back[b.Key()] = adapters.Change{From: name, To: plan.Places[i].Replaces}
	}
	if err := a.Rollback(ctx, tg, []adapters.Binding{one, two}, back); err != nil {
		t.Fatal(err)
	}
	if d.SAMLCert(fortiosdouble.SAMLEntry) != fortiosdouble.FactoryName || d.SAMLCert("second sp") != "second-sp-cert" {
		t.Errorf("restored %s and %s", d.SAMLCert(fortiosdouble.SAMLEntry), d.SAMLCert("second sp"))
	}
}

// Only the element that names the old certificate is replaced; when it is not
// clear which one that is, nothing is changed.
func TestListBindingKeepsOtherCertificates(t *testing.T) {
	ctx := context.Background()
	d := fortiosdouble.Start(t)
	d.AddForeignObject(t, "keep-me")
	d.SetInspectionCerts("keep-me", fortiosdouble.FactoryName)
	a := New()
	r := request(t)
	tg := target(t, d, d.Token, d.FactoryPin())
	name := delivered(t, a, tg, r)
	list := entry(KindInspectionCert, fortiosdouble.InspectionEntry)

	if _, err := a.Plan(ctx, tg, r, []adapters.Binding{list}); remote.KindOf(err) != remote.Terminal {
		t.Fatalf("an ambiguous list was planned: %v", err)
	}
	// With the SAML entry in the same delivery, what it selects now is what
	// gives way.
	bindings := []adapters.Binding{list, entry(KindSAMLCert, fortiosdouble.SAMLEntry)}
	plan, err := a.Plan(ctx, tg, r, bindings)
	if err != nil || plan.Places[0].Replaces != fortiosdouble.FactoryName {
		t.Fatalf("plan %+v %v", plan, err)
	}
	if err := a.Bind(ctx, tg, list, adapters.Change{From: fortiosdouble.FactoryName, To: name}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, got := d.Selected(); !slices.Equal(got, []string{"keep-me", name}) {
		t.Errorf("list: %v", got)
	}
	if err := a.Bind(ctx, tg, list, adapters.Change{From: "not-there", To: "keep-me-too"}); remote.KindOf(err) != remote.Conflict {
		t.Errorf("replaced an element that is not there: %v", err)
	}
}

// The device does not extract the intermediate from the chain it is sent, so it
// is imported as a CA certificate; one that is present counts as success.
func TestIntermediateIsImportedOnceAndPresentCountsAsSuccess(t *testing.T) {
	for name, faults := range map[string]fortiosdouble.Faults{"listed": {}, "not listed": {CAUnlisted: true}} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			d := fortiosdouble.Start(t)
			d.SetFaults(faults)
			a := New()
			r := request(t)
			tg := target(t, d, d.Token, d.FactoryPin())
			delivered(t, a, tg, r)
			if present, err := a.ChainPresent(ctx, tg, r); err != nil || present {
				t.Fatalf("present before the import: %v %v", present, err)
			}
			for range 2 {
				if err := a.ImportChain(ctx, tg, r); err != nil {
					t.Fatal(err)
				}
			}
			if got := d.CAs(); !slices.Equal(got, []string{pki.Fingerprint(r.Bundle.Chain[0])}) {
				t.Errorf("CA certificates: %v", got)
			}
			// The device lists CA certificates only with with_ca=1; without it a
			// second delivery would import the chain again (review 2026-12-10, B1).
			if present, err := a.ChainPresent(ctx, tg, r); err != nil || present == faults.CAUnlisted {
				t.Errorf("present after the import: %v %v", present, err)
			}
			wantCalls := 1
			if faults.CAUnlisted {
				wantCalls = 2 // the second answer is "already present"
			}
			if n := d.Calls(fortiosdouble.CallCAImport); n != wantCalls {
				t.Errorf("CA imports: %d, want %d", n, wantCalls)
			}
		})
	}
}

// Read-back identifies an object by the fingerprint the monitor API reports; the
// certificate field of the CMDB object is empty on the device.
func TestInventory(t *testing.T) {
	d := fortiosdouble.Start(t)
	other := d.AddForeignObject(t, "unused")
	d.AddUnmanagedReference(fortiosdouble.FactoryName, "vpn.ipsec", "phase1-interface", "certificate", "branch office")
	inv, err := New().Inventory(context.Background(), target(t, d, d.Token, d.FactoryPin()))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"factory-default": d.FactoryFingerprint(), "unused": other}
	for _, o := range inv.Objects {
		if o.Fingerprint != want[o.Name] || o.NotAfter.IsZero() {
			t.Errorf("object %+v", o)
		}
	}
	for _, b := range fourBindings() {
		if got := inv.Bindings[b.Key()]; !slices.Equal(got, []string{fortiosdouble.FactoryName}) {
			t.Errorf("%s: %v", b.Key(), got)
		}
	}
	if len(inv.Bindings) != 4 || len(inv.Objects) != 2 {
		t.Errorf("inventory %+v", inv)
	}
	if !slices.Equal(inv.Unmanaged, []adapters.Reference{{Object: "factory-default", Path: "vpn.ipsec.phase1-interface", Entry: "branch office", Field: "certificate"}}) {
		t.Errorf("unmanaged references: %+v", inv.Unmanaged)
	}
}

// An in-memory inventory where q_ref and currently_using always agree.
// The selector tables can nevertheless explain fewer uses than reported.
type coverageRead struct {
	saml, profiles, using string
}

func (r coverageRead) RoundTrip(req *http.Request) (*http.Response, error) {
	results := map[string]string{
		localPath:                               `[{"name":"old"}]`,
		availablePath:                           `[{"name":"old","q_ref":2}]`,
		"/api/v2/cmdb/system/global":            `{"admin-server-cert":"different"}`,
		"/api/v2/cmdb/user/setting":             `{"auth-cert":"different"}`,
		"/api/v2/cmdb/user/saml":                r.saml,
		"/api/v2/cmdb/firewall/ssl-ssh-profile": r.profiles,
		usagePath:                               `{"currently_using":[` + r.using + `]}`,
	}
	data, ok := results[req.URL.Path]
	if req.Method != http.MethodGet || !ok {
		return nil, fmt.Errorf("unexpected inventory read")
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(
		`{"status":"success","results":` + data + `}`))}, nil
}

func TestInventoryCountsDistinctSelectorsForEachUsageKind(t *testing.T) {
	const saml = `{"path":"user","name":"saml","attribute":"name","mkey":"opaque"}`
	const profile = `{"path":"firewall","name":"ssl-ssh-profile","attribute":"server-cert","mkey":"opaque"}`
	const one = `[{"name":"first","cert":"old"}]`
	const list = `[{"name":"inspect","server-cert":[{"name":"old"},{"name":"old"}]}]`
	for _, tc := range []struct {
		name string
		read coverageRead
		want adapters.ReportStatus
	}{
		{"one SAML entry and two reports", coverageRead{one, "[]", saml + "," + saml}, adapters.ReportIncomplete},
		{"two entries despite identical usage keys", coverageRead{`[{"name":"first","cert":"old"},{"name":"second","cert":"old"}]`, "[]", saml + "," + saml}, adapters.ReportRead},
		{"repeated selector row", coverageRead{`[{"name":"first","cert":"old"},{"name":"first","cert":"old"}]`, "[]", saml + "," + saml}, adapters.ReportIncomplete},
		{"another kind cannot cover surplus", coverageRead{one, list, saml + "," + saml}, adapters.ReportIncomplete},
		{"repeated name in one selection list", coverageRead{"[]", list, profile + "," + profile}, adapters.ReportIncomplete},
		{"separate supported kinds", coverageRead{one, list, profile + "," + saml}, adapters.ReportRead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tg := adapters.Target{BaseURL: "https://device.invalid", HTTP: &http.Client{Transport: tc.read}}
			inv, err := New().Inventory(t.Context(), tg)
			if err != nil {
				t.Fatal(err)
			}
			if status := inv.Review.Reports["old"]; status != tc.want || len(inv.Unmanaged) != 0 {
				t.Fatalf("report %q, want %q without attributing a usage key, got %+v", status, tc.want, inv.Unmanaged)
			}
		})
	}
}

func TestInventoryReviewLimits(t *testing.T) {
	d := fortiosdouble.Start(t)
	for i := range maxUsageQueries {
		name := fmt.Sprintf("object-%03d", i)
		d.AddForeignObject(t, name)
		d.AddUnmanagedReference(name, "unrecognized", "table", "field", "entry")
	}
	tg := target(t, d, d.Token, d.FactoryPin())
	tg.HTTP.Transport = incompleteSelectionRead{tg.HTTP.Transport, "name|cert", `[{"name":"branch"}]`}
	inv, err := New().Inventory(t.Context(), tg)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[adapters.ReportStatus]int{}
	for _, status := range inv.Review.Reports {
		counts[status]++
	}
	// The double counts the admin listener but omits it from the report.
	if !inv.Review.PartialSelectors || inv.Review.Limit != maxUsageQueries ||
		counts[adapters.ReportRead] != maxUsageQueries-1 || counts[adapters.ReportLimited] != 1 ||
		inv.Review.Reports[fortiosdouble.FactoryName] != adapters.ReportIncomplete {
		t.Fatalf("review limits %d, counts %v", inv.Review.Limit, counts)
	}
}

func TestUsageReportCannotEchoNestedKeys(t *testing.T) {
	d := fortiosdouble.Start(t)
	tg := target(t, d, d.Token, d.FactoryPin())
	tg.HTTP.Transport = incompleteSelectionRead{tg.HTTP.Transport, "", `{"currently_using":[{"path":"other","name":"table","attribute":"field","mkey":{"nested":"hidden"}}]}`}
	refs, status, err := New().unmanaged(t.Context(), tg, "test", nil, 1)
	if err != nil || status != adapters.ReportIncomplete || len(refs) != 1 || refs[0].Entry != "" {
		t.Fatalf("unexpected report %v %v %v", refs, status, err)
	}
}

// docs/FORTIOS.md, second read-only pass: the URL is cmdb/<path>/<name>[/<entry>]
// and the dotted form answers 405. Nothing the adapter does may use the dotted
// form, for reading or for writing.
func TestAdapterUsesThePathFormOfTheCMDBAndNeverTheDottedOne(t *testing.T) {
	ctx := context.Background()
	d := fortiosdouble.Start(t)
	a := New()
	r := request(t)
	tg := target(t, d, d.Token, d.FactoryPin(), pki.SPKIFingerprint(r.Bundle.Leaf))
	name := delivered(t, a, tg, r)
	if _, err := a.Inventory(ctx, tg); err != nil {
		t.Fatal(err)
	}
	for _, b := range fourBindings() {
		if err := a.Bind(ctx, tg, b, adapters.Change{From: fortiosdouble.FactoryName, To: name}); err != nil {
			t.Fatalf("%s: %v", b.Key(), err)
		}
	}
	if _, err := a.ReadBack(ctx, tg, name, fourBindings()); err != nil {
		t.Fatal(err)
	}
	for _, dotted := range []string{"user.setting", "user.saml", "firewall.ssl-ssh-profile"} {
		if n := d.Calls("GET /api/v2/cmdb/" + dotted); n != 0 {
			t.Errorf("%d reads of the dotted form %s", n, dotted)
		}
		if n := d.Calls("PUT /api/v2/cmdb/" + dotted); n != 0 {
			t.Errorf("%d writes to the dotted form %s", n, dotted)
		}
	}
	for _, path := range []string{"user/setting", "user/saml/" + fortiosdouble.SAMLEntry, "firewall/ssl-ssh-profile/"} {
		if d.Calls("GET /api/v2/cmdb/"+path) == 0 || d.Calls("PUT /api/v2/cmdb/"+path) == 0 {
			t.Errorf("%s was not read and written", path)
		}
	}
	// The double answers the dotted form the way the device did.
	for _, path := range []string{"user.setting", "user.saml/" + fortiosdouble.SAMLEntry, "firewall.ssl-ssh-profile"} {
		for _, method := range []string{http.MethodGet, http.MethodPut} {
			req, _ := http.NewRequestWithContext(ctx, method, tg.BaseURL+"/api/v2/cmdb/"+path, nil)
			req.Header.Set("Authorization", "Bearer "+d.Token)
			resp, err := tg.HTTP.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: %d, want 405", method, path, resp.StatusCode)
			}
		}
	}
}

// The usage report names the SAML reference with the attribute "name", not
// "cert" (observed). A SAML entry whose cert selects the object is explained by
// the binding kind; a usage entry of that table that no SAML entry's cert
// explains is still reported, as an unmanaged reference.
func TestInventoryExplainsTheSAMLReferenceByItsOwnAttribute(t *testing.T) {
	d := fortiosdouble.Start(t)
	d.AddForeignObject(t, "unused")
	d.AddUnmanagedReference("unused", "user", "saml", "name", "somewhere else")
	inv, err := New().Inventory(context.Background(), target(t, d, d.Token, d.FactoryPin()))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range inv.Unmanaged {
		if u.Object == fortiosdouble.FactoryName {
			t.Errorf("a reference the four binding kinds explain was reported as unmanaged: %+v", u)
		}
	}
	if !slices.Equal(inv.Unmanaged, []adapters.Reference{{Object: "unused", Path: "user.saml", Entry: "somewhere else", Field: "name"}}) {
		t.Errorf("unmanaged references: %+v", inv.Unmanaged)
	}
}

// valid_to is an integer in Unix seconds; an expiry the device does not give, or
// gives in another form, is unknown and never "not expired".
func TestExpiryIsUnixSecondsAndUnknownStaysUnknown(t *testing.T) {
	ctx := context.Background()
	d := fortiosdouble.Start(t)
	objects, err := New().Inventory(ctx, target(t, d, d.Token, d.FactoryPin()))
	if err != nil {
		t.Fatal(err)
	}
	if len(objects.Objects) == 0 || objects.Objects[0].NotAfter.Before(clock.Real().Now().Add(24*time.Hour)) || objects.Objects[0].NotAfter.Location() != time.UTC {
		t.Errorf("objects: %+v", objects.Objects)
	}
	for _, v := range []string{`"2026-12-25 09:46:38"`, `1798191998.5`, `0`, `-5`, `null`, ``} {
		if got := (availableCertificate{ValidTo: []byte(v)}).notAfter(); !got.IsZero() {
			t.Errorf("valid_to %s was read as %v", v, got)
		}
	}
	if got := (availableCertificate{ValidTo: []byte(`1798191998`)}).notAfter(); !got.Equal(time.Date(2026, 12, 25, 9, 46, 38, 0, time.UTC)) {
		t.Errorf("1798191998 was read as %v", got)
	}
	d.SetFaults(fortiosdouble.Faults{UnknownExpiry: true})
	objects, err = New().Inventory(ctx, target(t, d, d.Token, d.FactoryPin()))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range objects.Objects {
		if !o.NotAfter.IsZero() {
			t.Errorf("an expiry the device did not give was read as %v", o.NotAfter)
		}
	}
}

func TestUnpinnedDeviceReceivesNothing(t *testing.T) {
	d := fortiosdouble.Start(t)
	tg := target(t, d, d.Token, strings.Repeat("0", 64))
	err := New().Import(context.Background(), tg, request(t), "x")
	if err == nil {
		t.Fatal("accepted")
	}
	_, err = New().Inventory(context.Background(), tg)
	if remote.KindOf(err) != remote.Retryable || d.Calls("") != 0 {
		t.Errorf("a device with an unknown key was spoken to: %v, calls %v", err, d.CallsList())
	}
}

func TestRejectedTokenIsClassifiedAndNotEchoed(t *testing.T) {
	d := fortiosdouble.Start(t)
	const token = "CANARY-wrong-token"
	_, err := New().Inventory(context.Background(), target(t, d, token, d.FactoryPin()))
	if remote.KindOf(err) != remote.Unauthorized || strings.Contains(err.Error(), token) {
		t.Errorf("%v", err)
	}
}

// Nothing outside the table can be written, whatever the caller passes.
func TestWriteAllowlist(t *testing.T) {
	r := request(t)
	good := importBody{Type: "regular", Scope: "global", CertName: "vernimp-0123456789ab"}
	ca := caImportBody{ImportMethod: "file", Scope: "global", FileContent: b64(pki.EncodeCertificatesPEM(r.Bundle.Chain[0]))}
	leafAsCA := caImportBody{ImportMethod: "file", Scope: "global", FileContent: b64(pki.EncodeCertificatesPEM(r.Bundle.Leaf))}
	set := func(field string, value any) map[string]any { return map[string]any{field: value} }
	one := []nameRef{{Name: "x"}}
	for _, c := range []struct {
		method, path string
		body         any
		want         bool
	}{
		{http.MethodPost, importPath, good, true},
		{http.MethodPost, caImportPath, ca, true},
		{http.MethodPut, "/api/v2/cmdb/system/global", set("admin-server-cert", "x"), true},
		{http.MethodPut, "/api/v2/cmdb/user/setting", set("auth-cert", "x"), true},
		{http.MethodPut, "/api/v2/cmdb/user/saml/ipsec-azure-saml", set("cert", "x"), true},
		{http.MethodPut, "/api/v2/cmdb/firewall/ssl-ssh-profile/protecting%20SSL%20Server", set("server-cert", one), true},

		{http.MethodPut, "/api/v2/cmdb/user/saml/ipsec-azure-saml", set("idp-cert", "x"), false},
		{http.MethodPut, "/api/v2/cmdb/user/saml", set("cert", "x"), false},
		{http.MethodPut, "/api/v2/cmdb/user/saml/a%2Fb", set("cert", "x"), false},
		{http.MethodPut, "/api/v2/cmdb/user/saml/a/b", set("cert", "x"), false},
		{http.MethodPut, "/api/v2/cmdb/user/saml/..", set("cert", "x"), false},
		{http.MethodPut, "/api/v2/cmdb/user/saml/x?vdom=other", set("cert", "x"), false},
		{http.MethodPut, "/api/v2/cmdb/firewall/ssl-ssh-profile/p", set("server-cert", "x"), false},
		{http.MethodPut, "/api/v2/cmdb/firewall/ssl-ssh-profile/p", set("server-cert", []nameRef{}), false},
		{http.MethodPut, "/api/v2/cmdb/firewall/ssl-ssh-profile/p", set("caname", one), false},
		{http.MethodPut, "/api/v2/cmdb/user/setting", set("auth-cert", one), false},
		{http.MethodPut, "/api/v2/cmdb/system/global", set("admin-sport", "1"), false},
		{http.MethodPut, "/api/v2/cmdb/system/global", map[string]any{"admin-server-cert": "x", "admin-sport": "1"}, false},
		{http.MethodPut, "/api/v2/cmdb/user/local", set("admin-server-cert", "x"), false},
		{http.MethodDelete, "/api/v2/cmdb/system/global", set("admin-server-cert", "x"), false},
		{http.MethodDelete, "/api/v2/cmdb/vpn.certificate/local/x", nil, false},
		{http.MethodPost, "/api/v2/cmdb/system/global", set("admin-server-cert", "x"), false},
		{http.MethodPost, importPath, importBody{Type: "regular", Scope: "vdom", CertName: good.CertName}, false},
		{http.MethodPost, importPath, set("type", "regular"), false},
		{http.MethodPost, caImportPath, leafAsCA, false},
		{http.MethodPost, caImportPath, caImportBody{ImportMethod: "scep", Scope: "global", FileContent: ca.FileContent}, false},
		{http.MethodPost, importPath, ca, false},
	} {
		if got := allowedWrite(c.method, c.path, c.body); got != c.want {
			t.Errorf("%s %s %v: %v, want %v", c.method, c.path, c.body, got, c.want)
		}
	}
}

func TestBindingKindsAndParameters(t *testing.T) {
	a := New()
	var control, optional, readBack []string
	for _, k := range a.Manifest().BindingKinds {
		if k.AffectsControlChannel {
			control = append(control, k.Kind)
		}
		if k.ReadBackOnly {
			readBack = append(readBack, k.Kind)
		}
		if k.EndpointOptional {
			optional = append(optional, k.Kind)
		}
	}
	if len(a.Manifest().BindingKinds) != 4 || !slices.Equal(control, []string{KindAdminServerCert}) || !slices.Equal(optional, []string{KindAuthCert, KindInspectionCert}) || !slices.Equal(readBack, []string{KindSAMLCert}) {
		t.Errorf("control %v, endpoint optional %v, read back %v", control, optional, readBack)
	}
	for _, b := range fourBindings() {
		if err := a.CheckBinding(b); err != nil {
			t.Errorf("%s: %v", b.Key(), err)
		}
	}
	for _, b := range []adapters.Binding{
		{Kind: "user.saml/idp-cert"}, {Kind: KindSAMLCert}, entry(KindSAMLCert, ""), entry(KindSAMLCert, "a/b"), entry(KindSAMLCert, ".."),
		entry(KindSAMLCert, " padded "), entry(KindSAMLCert, "x?y"), entry(KindSAMLCert, strings.Repeat("a", 64)),
		entry(KindAdminServerCert, "x"), {Kind: KindSAMLCert, Params: map[string]string{ParamEntry: "x", "more": "y"}},
	} {
		if err := a.CheckBinding(b); err == nil {
			t.Errorf("accepted %s", b.Key())
		}
	}
}
