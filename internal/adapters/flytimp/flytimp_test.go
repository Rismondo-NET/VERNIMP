package flytimp

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/flytimpdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const hostname = "packages.example.test"

var place = adapters.Binding{Kind: KindConsole}

type fixture struct {
	*flytimpdouble.Double
	t      *testing.T
	a      *Adapter
	target adapters.Target
	req    adapters.Request
	change adapters.Change
}

func issue(t *testing.T, subject string, ca bool, names []string, parent *x509.Certificate, signer crypto.Signer) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := pki.RandomSerial()
	if err != nil {
		t.Fatal(err)
	}
	now := clock.Real().Now()
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: subject}, DNSNames: names, IsCA: ca,
		BasicConstraintsValid: ca, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour)}
	if ca {
		tpl.KeyUsage = x509.KeyUsageCertSign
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
	return c, key
}

// start prepares the delivery of a certificate a root signed directly.
func start(t *testing.T, names ...string) *fixture {
	t.Helper()
	return startWith(t, New(), flytimpdouble.Start(t, clock.Real(), hostname), names...)
}

func startWith(t *testing.T, a *Adapter, d *flytimpdouble.Double, names ...string) *fixture {
	t.Helper()
	clk := clock.Real()
	if len(names) == 0 {
		names = []string{hostname}
	}
	root, rootKey := issue(t, "Example Root", true, nil, nil, nil)
	leaf, key := issue(t, names[0], false, names, root, rootKey)
	pem, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pem.Zero)
	cfg, err := netguard.DeviceTLS(d.Host, []string{d.FactoryPin(), d.ProxyPin(), pki.SPKIFingerprint(leaf)}, "", clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	var guard netguard.Guard
	client := guard.Client(netguard.Policy{AllowLoopback: true, PrivateOnly: true}, netguard.Options{TLS: cfg, DisableKeepAlives: true})
	fp := pki.Fingerprint(leaf)
	return &fixture{Double: d, t: t, a: a,
		target: adapters.Target{BaseURL: "https://" + d.Address(), HTTP: client, Token: vault.SecretString(d.Credential), Now: clk.Now},
		req: adapters.Request{Bundle: pki.Bundle{Leaf: leaf}, Key: pem, Fingerprint: fp, Roots: []*x509.Certificate{root},
			Endpoint: &adapters.Endpoint{Host: d.Host, Port: d.Port, SNI: d.Host}},
		change: adapters.Change{From: d.FactoryFingerprint(), To: fp, OperationID: flytimpdouble.UUID(t)}}
}

func (f *fixture) upload() error { return f.a.Upload(f.t.Context(), f.target, place, f.change, f.req) }
func (f *fixture) plan() (adapters.Plan, error) {
	return f.a.Plan(f.t.Context(), f.target, f.req, []adapters.Binding{place})
}
func (f *fixture) outcome() (adapters.UploadOutcome, error) {
	return f.a.UploadOutcome(f.t.Context(), f.target, place, f.change)
}

func (f *fixture) want(err error, kind remote.Kind, code string) {
	f.t.Helper()
	if err == nil || remote.KindOf(err) != kind || cause.Of(err).Code != code {
		f.t.Fatalf("got %v (%s, %s), want %s, %s", err, remote.KindOf(err), cause.Of(err).Code, kind, code)
	}
	f.clean(fmt.Sprintf("%v %+v %v", err, cause.Of(err), cause.Sentence(cause.Of(err), false)))
}

// clean fails if text holds the credential or anything the double received.
func (f *fixture) clean(text string) {
	f.t.Helper()
	for _, s := range append(f.Sensitive(), f.Credential, string(f.req.Key.Reveal())) {
		if strings.Contains(text, s) {
			f.t.Fatal("output holds a secret of the delivery")
		}
	}
}

func TestDeliveryAndRepeat(t *testing.T) {
	f := start(t)
	id, err := f.a.Identity(t.Context(), f.target)
	if err != nil || id != "flytimp-"+f.Instance() {
		t.Fatalf("identity %q: %v", id, err)
	}
	p, err := f.plan()
	if err != nil || p.ObjectExists || p.ObjectName != f.change.To || len(p.Places) != 1 || p.Places[0].Replaces != f.change.From || *p.Places[0].Endpoint != *f.req.Endpoint {
		t.Fatalf("plan %+v: %v", p, err)
	}
	if want := "Replace the HTTPS certificate of the FLYTIMP console for " + hostname + ". FLYTIMP does not restart; sessions and running jobs continue."; len(p.Changes) != 1 || p.Changes[0] != want {
		t.Fatalf("%q", p.Changes)
	}
	if f.Counts().Deliveries != 0 {
		t.Fatal("planning wrote to FLYTIMP")
	}
	if o, err := f.outcome(); err != nil || o != (adapters.UploadOutcome{}) {
		t.Fatalf("outcome before the delivery: %+v, %v", o, err)
	}
	if err := f.upload(); err != nil {
		t.Fatal(err)
	}
	if o, err := f.outcome(); err != nil || !o.Ended || o.Undone || o.Failure != nil {
		t.Fatalf("outcome: %+v, %v", o, err)
	}
	st, err := f.a.ReadBack(t.Context(), f.target, f.change.To, []adapters.Binding{place})
	if err != nil || !st.Selects(place.Key(), f.change.To) || st.ServedFingerprints[place.Key()] != f.change.To || !st.ObjectExists {
		t.Fatalf("read back %+v: %v", st, err)
	}
	if err := f.upload(); err != nil {
		t.Fatal(err)
	}
	if c := f.Counts(); c.Installs != 1 || c.Deliveries != 1 {
		t.Fatalf("a repeat delivered again: %+v", c)
	}
	if p, err := f.plan(); err != nil || !p.ObjectExists || len(p.Changes) != 0 {
		t.Fatalf("plan after delivery %+v: %v", p, err)
	}
}

func TestRefusalsBeforeAChange(t *testing.T) {
	other := flytimpdouble.UUID(t)
	for name, c := range map[string]struct {
		set  func(*fixture)
		kind remote.Kind
		code string
	}{
		"busy":       {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{Busy: 1}) }, remote.Retryable, cause.FLYTIMPBusy},
		"running":    {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{Running: 1}) }, remote.Retryable, cause.FLYTIMPDeploymentRunning},
		"changed":    {func(f *fixture) { f.Replace(f.t) }, remote.Conflict, cause.FLYTIMPCertificateChanged},
		"no host":    {func(f *fixture) { f.SetHostname("") }, remote.Terminal, cause.FLYTIMPHostnameNotSet},
		"other host": {func(f *fixture) { f.SetHostname("other.example.test") }, remote.Terminal, cause.FLYTIMPHostnameMismatch},
		"chain":      {func(f *fixture) { f.req.Roots = nil }, remote.Terminal, cause.FLYTIMPCertificateRefused},
		"no write":   {func(f *fixture) { f.SetActions(flytimpdouble.ActionRead) }, remote.Unauthorized, cause.FLYTIMPActionMissing},
		"no read":    {func(f *fixture) { f.SetActions(flytimpdouble.ActionWrite) }, remote.Unauthorized, cause.FLYTIMPActionMissing},
		"old":        {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{Old: true}) }, remote.Terminal, cause.FLYTIMPVersionUnsupported},
		"no HTTPS":   {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{NotManaged: true}) }, remote.Terminal, cause.FLYTIMPHTTPSNotManaged},
		"proxy":      {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{Proxy: true}) }, remote.Terminal, cause.FLYTIMPNotDirect},
		"credential": {func(f *fixture) { f.target.Token = vault.SecretString("pfa_" + other + "." + strings.Repeat("x", 43)) }, remote.Unauthorized, cause.CredentialRejected},
		"limited":    {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{RateLimited: 1}) }, remote.RateLimited, cause.DeviceRateLimited},
	} {
		t.Run(name, func(t *testing.T) {
			f := start(t)
			c.set(f)
			before := f.CurrentFingerprint()
			f.want(f.upload(), c.kind, c.code)
			if f.CurrentFingerprint() != before || f.Counts().Installs != 0 {
				t.Fatal("a refused delivery changed the certificate")
			}
		})
	}
}

func TestRefusalNamesItsReasonAndAction(t *testing.T) {
	f := start(t)
	f.SetActions(flytimpdouble.ActionRead)
	why := cause.Of(f.upload())
	if s := cause.Sentence(why, false); !strings.Contains(s, "does not allow the action "+flytimpdouble.ActionWrite) {
		t.Fatal(s)
	}
	f.SetActions(flytimpdouble.ActionRead, flytimpdouble.ActionWrite)
	f.req.Roots = nil
	if s := cause.Sentence(cause.Of(f.upload()), false); !strings.Contains(s, "The certificate chain is not complete") {
		t.Fatal(s)
	}
	// The certificate changes between the read and the write.
	f = start(t)
	f.BeforeWrite(func() { f.Replace(f.t) })
	f.want(f.upload(), remote.Conflict, cause.FLYTIMPCertificateChanged)
	// Text from the console never carries secrets or control characters on.
	c := &client{p: flytimp(), host: "packages.example.test:8443", target: f.target}
	for _, text := range []string{"-----BEGIN PRIVATE KEY-----", f.Credential} {
		err := c.refusedWrite(&refusal{status: 422, code: "CERTIFICATE_INVALID", reason: plainLine(text)}, platform{})
		if cause.Of(err).Evidence["reason"] != nil {
			t.Fatal("kept a reason that looks like a secret")
		}
	}
	if got := plainLine("a\r\n\x1b[31mb " + strings.Repeat("c", 400)); strings.ContainsAny(got, "\r\n\x1b") || len([]rune(got)) != reasonLimit {
		t.Fatalf("%q", got)
	}
}

func TestPreflightFindsProblemsWithoutWriting(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(*fixture)
		code string
	}{
		"no host":  {func(f *fixture) { f.SetHostname("") }, cause.FLYTIMPHostnameNotSet},
		"names":    {func(f *fixture) { f.SetHostname("other.example.test") }, cause.FLYTIMPHostnameMismatch},
		"no read":  {func(f *fixture) { f.SetActions() }, cause.FLYTIMPActionMissing},
		"no write": {func(f *fixture) { f.SetActions(flytimpdouble.ActionRead) }, cause.FLYTIMPActionMissing},
		"old":      {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{Old: true}) }, cause.FLYTIMPVersionUnsupported},
		"no HTTPS": {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{NotManaged: true}) }, cause.FLYTIMPHTTPSNotManaged},
		"proxy":    {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{Proxy: true}) }, cause.FLYTIMPNotDirect},
	} {
		t.Run(name, func(t *testing.T) {
			f := start(t)
			c.set(f)
			if _, err := f.plan(); cause.Of(err).Code != c.code {
				t.Fatalf("got %v, want %s", err, c.code)
			}
			if f.Counts().Deliveries != 0 {
				t.Fatal("planning wrote to FLYTIMP")
			}
		})
	}
	f := start(t)
	f.SetExpiry(f.target.Now().Add(24 * time.Hour))
	p, err := f.plan()
	if err != nil || len(p.Changes) != 2 || !strings.Contains(p.Changes[1], "credential of this connection expires on") {
		t.Fatalf("%+v: %v", p.Changes, err)
	}
}

func TestInventory(t *testing.T) {
	f := start(t)
	expires := f.target.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	f.SetExpiry(expires)
	inv, err := f.a.Inventory(t.Context(), f.target)
	if err != nil || len(inv.Objects) != 1 || len(inv.Places) != 1 {
		t.Fatalf("%+v: %v", inv, err)
	}
	if o := inv.Objects[0]; o.Fingerprint != f.FactoryFingerprint() || o.NotAfter.IsZero() || len(o.DNSNames) != 1 || o.DNSNames[0] != hostname {
		t.Fatalf("%+v", o)
	}
	if p := inv.Places[0]; p.Cause != nil || !p.Managed || p.ExternalURL != "https://"+hostname || !inv.CredentialExpires.Equal(expires) {
		t.Fatalf("%+v, credential %s", p, inv.CredentialExpires)
	}
	f.SetFaults(flytimpdouble.Faults{Proxy: true})
	if inv, err = f.a.Inventory(t.Context(), f.target); err != nil || inv.Places[0].Cause == nil || inv.Places[0].Cause.Code != cause.FLYTIMPNotDirect {
		t.Fatalf("%+v: %v", inv, err)
	}
	f.SetFaults(flytimpdouble.Faults{})
	f.SetHostname("")
	if inv, err = f.a.Inventory(t.Context(), f.target); err != nil || inv.Places[0].Cause == nil || inv.Places[0].Cause.Code != cause.FLYTIMPHostnameNotSet {
		t.Fatalf("%+v: %v", inv, err)
	}
}

func TestLostAnswers(t *testing.T) {
	t.Run("before the change", func(t *testing.T) {
		f := start(t)
		f.SetFaults(flytimpdouble.Faults{LostRequest: 1})
		f.want(f.upload(), remote.Unknown, cause.DeviceUnreachable)
		if o, err := f.outcome(); err != nil || o.Ended {
			t.Fatalf("%+v: %v", o, err)
		}
	})
	t.Run("after the change", func(t *testing.T) {
		f := start(t)
		f.SetFaults(flytimpdouble.Faults{LostAnswer: 1})
		f.want(f.upload(), remote.Unknown, cause.DeviceUnreachable)
		if o, err := f.outcome(); err != nil || !o.Ended || o.Failure != nil {
			t.Fatalf("%+v: %v", o, err)
		}
		if f.Counts().Installs != 1 || f.CurrentFingerprint() != f.change.To {
			t.Fatal("the double did not install")
		}
	})
	t.Run("still installing", func(t *testing.T) {
		f := start(t)
		f.SetFaults(flytimpdouble.Faults{Accepted: 1, Polls: 1})
		f.want(f.upload(), remote.Unknown, cause.FLYTIMPInstalling)
		_, err := f.outcome()
		f.want(err, remote.Retryable, cause.FLYTIMPInstalling)
		if o, err := f.outcome(); err != nil || !o.Ended {
			t.Fatalf("%+v: %v", o, err)
		}
	})
}

func TestRestoredAndFailedAreDifferent(t *testing.T) {
	f := start(t)
	f.SetFaults(flytimpdouble.Faults{State: "restored", Code: "LISTENER_CHECK_FAILED"})
	err := f.upload()
	f.want(err, remote.Terminal, cause.FLYTIMPCertificateRestored)
	if s := cause.Sentence(cause.Of(err), false); !strings.Contains(s, "did not serve the certificate") || !strings.Contains(s, "put the previous certificate back") {
		t.Fatal(s)
	}
	if o, err := f.outcome(); err != nil || !o.Ended || !o.Undone || o.Failure == nil {
		t.Fatalf("%+v: %v", o, err)
	}

	f = start(t)
	f.SetFaults(flytimpdouble.Faults{State: "failed", Code: "RESTORE_FAILED"})
	f.want(f.upload(), remote.Unknown, cause.FLYTIMPCertificateUncertain)
	o, err := f.outcome()
	if err != nil || !o.Ended || o.Undone {
		t.Fatalf("%+v: %v", o, err)
	}
	f.want(o.Failure, remote.Terminal, cause.FLYTIMPCertificateUncertain)
}

func TestDeploymentIDOfAnotherCertificate(t *testing.T) {
	f := start(t)
	if err := f.upload(); err != nil {
		t.Fatal(err)
	}
	used := f.change.OperationID
	f.change = adapters.Change{From: f.change.To, To: f.FactoryFingerprint(), OperationID: used}
	_, err := f.outcome()
	f.want(err, remote.Conflict, cause.FLYTIMPDeploymentConflict)
}

func TestInvalidTargetsAreNotContacted(t *testing.T) {
	f := start(t)
	for name, change := range map[string]func(*adapters.Target){
		"path":  func(v *adapters.Target) { v.BaseURL += "/api" },
		"query": func(v *adapters.Target) { v.BaseURL += "?x" },
		"plain": func(v *adapters.Target) { v.BaseURL = "http://" + f.Address() },
		"token": func(v *adapters.Target) { v.Token = vault.SecretString("bad\r\nX: y") },
	} {
		v := f.target
		change(&v)
		if _, err := f.a.Identity(t.Context(), v); remote.KindOf(err) != remote.Terminal {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := f.a.CheckBinding(adapters.Binding{Kind: KindConsole, Params: map[string]string{"x": "y"}}); err == nil {
		t.Fatal("accepted a parameter")
	}
	bad := f.change
	bad.OperationID = ""
	if err := f.a.Upload(t.Context(), f.target, place, bad, f.req); remote.KindOf(err) != remote.Terminal {
		t.Fatal(err)
	}
	if c := f.Counts(); c != (flytimpdouble.Counts{}) {
		t.Fatalf("contacted: %+v", c)
	}
	f.SetInstance("not-a-uuid")
	if _, err := f.a.Identity(t.Context(), f.target); remote.KindOf(err) != remote.Terminal {
		t.Fatal(err)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	c := &client{p: flytimp(), host: "packages.example.test:8443", target: adapters.Target{Now: clock.Real().Now}}
	if err := c.refusedWrite(&refusal{status: http.StatusTemporaryRedirect}, platform{}); remote.KindOf(err) != remote.Unknown {
		t.Fatal(err)
	}
	if err := c.failure(&refusal{status: http.StatusFound}, actionRead, false); remote.KindOf(err) != remote.Terminal {
		t.Fatal(err)
	}
}

func TestDeliveryBodyUsesModernEncryptionAndNewPasswords(t *testing.T) {
	f := start(t)
	seen := map[string]bool{}
	for range 2 {
		password, err := randomPassword()
		if err != nil || password.Len() != 43 || seen[string(password.Reveal())] {
			t.Fatal("password is not random")
		}
		seen[string(password.Reveal())] = true
		body, err := (&client{p: flytimp()}).deliveryBody(f.change, f.req, password)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, []byte("PRIVATE KEY")) {
			t.Fatal("the key is outside the PFX file")
		}
		_, rest, _ := bytes.Cut(body, []byte(`"pfx":"`))
		encoded, _, _ := bytes.Cut(rest, []byte(`"`))
		pfx, err := base64.StdEncoding.DecodeString(string(encoded))
		if err != nil {
			t.Fatal(err)
		}
		oid := func(id asn1.ObjectIdentifier) bool {
			der, err := asn1.Marshal(id)
			if err != nil {
				t.Fatal(err)
			}
			return bytes.Contains(pfx, der)
		}
		if !oid(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}) || !oid(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}) {
			t.Fatal("the PFX file does not use AES-256 with SHA-256")
		}
		for legacy := 1; legacy <= 6; legacy++ {
			if oid(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, legacy}) {
				t.Fatal("the PFX file uses legacy encryption")
			}
		}
		_, bundle, err := pki.DecodePFX(pfx, password)
		if err != nil || len(bundle.Chain) != 1 || !bundle.Chain[0].Equal(f.req.Roots[0]) {
			t.Fatalf("the PFX file lacks the root that signed the leaf: %v", err)
		}
	}
}

func TestTwoDeliveriesAtOnce(t *testing.T) {
	f := start(t)
	arrived, release := f.Hold()
	defer release()
	first := make(chan error, 1)
	go func() { first <- f.a.Upload(t.Context(), f.target, place, f.change, f.req) }()
	<-arrived

	other := f.change
	other.OperationID = flytimpdouble.UUID(t)
	f.want(f.a.Upload(t.Context(), f.target, place, other, f.req), remote.Retryable, cause.FLYTIMPDeploymentRunning)
	// The same delivery again only learns that it is still running.
	f.want(f.upload(), remote.Unknown, cause.FLYTIMPInstalling)
	_, err := f.outcome()
	f.want(err, remote.Retryable, cause.FLYTIMPInstalling)

	release()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if n := f.Counts(); n.Installs != 1 || len(f.IDs()) != 1 || f.CurrentFingerprint() != f.change.To {
		t.Fatalf("%+v", n)
	}
}
