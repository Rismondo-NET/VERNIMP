package acmeserver

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/acme"
	lego "github.com/go-acme/lego/v4/acme/api"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func certManagerExample(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../docs/operations/cert-manager/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func certManagerRequest(t *testing.T, name, key string) CertManagerInput {
	t.Helper()
	var in CertManagerInput
	d := json.NewDecoder(strings.NewReader(string(certManagerExample(t, name))))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		t.Fatal(err)
	}
	in.EABID = key
	return in
}

func TestCertManagerScope(t *testing.T) {
	for _, env := range []string{store.EnvLab, store.EnvStaging, store.EnvProduction, ""} {
		p := Profile{Directory: "https://enroll.example.test/acme/acp_example/directory", Environment: env}
		if p.supportsCertManagerPreview() != (env == store.EnvLab || env == store.EnvStaging) {
			t.Errorf("unexpected scope for %q", env)
		}
		p.ActivationPending = true
		if p.supportsCertManagerPreview() {
			t.Error("draft accepted")
		}
		p.Directory = ""
		p.ActivationPending = false
		if p.supportsCertManagerPreview() {
			t.Error("missing directory accepted")
		}
	}
}

func TestCertManagerPreview(t *testing.T) {
	ctx := t.Context()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	ca, eng := testAuthority(t, clk)
	s := New(ca, eng, Options{Origin: "https://enroll.example.test", Validate: func(context.Context, Profile, Proof) error {
		t.Fatal("preview attempted validation")
		return nil
	}})
	caID := newRoot(t, ca, ctx, "Preview CA", store.EnvLab)
	create := func(profile Profile) (Profile, string) {
		t.Helper()
		p, err := s.CreateProfile(ctx, "admin", profile)
		if err != nil {
			t.Fatal(err)
		}
		key, secret, err := s.CreateEAB(ctx, "admin", p.ID, "controller")
		if err != nil {
			t.Fatal(err)
		}
		secret.Zero()
		return p, key.ID
	}
	template := testProfile("Lab", caID, dns01)
	template.Identifiers = []string{"*.example.test"}
	template.Challenges = []string{http01, dns01, tlsALPN01}
	template.ValidationNetworks = []string{"10.20.30.0/24"}
	template.KeyTypes = []string{"ecdsa-p256", "rsa-3072"}
	p, key := create(template)
	fail := func(t *testing.T, profile string, in CertManagerInput) {
		t.Helper()
		result, err := s.PreviewCertManager(ctx, profile, in)
		if !errors.Is(err, ErrInput) || result.Certificate != nil || result.Issuer != nil {
			t.Fatalf("expected rejection without resources, got %v", err)
		}
	}
	httpIn := certManagerRequest(t, "http01", key)
	dnsIn := certManagerRequest(t, "dns01", key)
	got, err := s.PreviewCertManager(ctx, p.ID, httpIn)
	if err != nil {
		t.Fatal(err)
	}
	for file, resource := range map[string]any{"issuer": got.Issuer, "certificate": got.Certificate} {
		want := strings.NewReplacer("acp_example", p.ID, "eab_example", key).Replace(string(certManagerExample(t, file)))
		raw, err := json.Marshal(resource)
		if err != nil {
			t.Fatal(err)
		}
		var a, b any
		if json.Unmarshal([]byte(want), &a) != nil || json.Unmarshal(raw, &b) != nil || !reflect.DeepEqual(a, b) {
			t.Errorf("%s differs from the namespaced example", file)
		}
	}
	g, err := store.ActiveIssuingCAGeneration(ctx, s.db(), caID)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(g.CertDER)
	if err != nil {
		t.Fatal(err)
	}
	dnsIn.SystemTrust = false
	dnsIn.DirectoryCAPEM = string(pki.EncodeCertificatesPEM(cert))
	got, err = s.PreviewCertManager(ctx, p.ID, dnsIn)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"dnsNames":["*.example.test"]`, `"algorithm":"RSA"`, `"size":3072`, `"caBundle":"` + base64.StdEncoding.EncodeToString([]byte(dnsIn.DirectoryCAPEM)) + `"`,
		`"rfc2136":{"nameserver":"10.20.30.53:53","tsigAlgorithm":"HMACSHA256","tsigKeyName":"update.example.test","tsigSecretSecretRef":{"key":"tsig","name":"portal-tsig"}}`} {
		if !strings.Contains(string(data), field) {
			t.Error("missing DNS solver, CA or leaf policy field")
		}
	}
	for _, field := range []string{"skipTLSVerify", "ClusterIssuer", "http01", "stringData", "hmacKey", "PRIVATE KEY"} {
		if strings.Contains(string(data), field) {
			t.Errorf("unexpected field %s", field)
		}
	}
	for name, change := range map[string]func(*CertManagerInput){
		"wildcard HTTP":      func(in *CertManagerInput) { in.DNSName = "*.example.test" },
		"wildcard depth":     func(in *CertManagerInput) { in.DNSName = "sub.portal.example.test" },
		"IP SAN":             func(in *CertManagerInput) { in.DNSName = "10.20.30.40" },
		"unknown key":        func(in *CertManagerInput) { in.KeyType = "rsa-2048" },
		"profile key":        func(in *CertManagerInput) { in.KeyType = "rsa-4096" },
		"cross namespace":    func(in *CertManagerInput) { in.EABSecret = "other/binding" },
		"secret collision":   func(in *CertManagerInput) { in.TLSSecret = in.AccountSecret },
		"invalid label":      func(in *CertManagerInput) { in.Namespace = "Lab" },
		"wrong EAB":          func(in *CertManagerInput) { in.EABID = "missing" },
		"two solvers":        func(in *CertManagerInput) { in.RFC2136 = dnsIn.RFC2136 },
		"no solver":          func(in *CertManagerInput) { in.Ingress = nil },
		"missing class":      func(in *CertManagerInput) { in.Ingress.Class = "" },
		"empty address list": func(in *CertManagerInput) { in.Ingress.Addresses = nil },
		"mixed answers":      func(in *CertManagerInput) { in.Ingress.Addresses = append(in.Ingress.Addresses, "10.20.31.1") },
		"no trust":           func(in *CertManagerInput) { in.SystemTrust = false },
		"ambiguous trust":    func(in *CertManagerInput) { in.DirectoryCAPEM = dnsIn.DirectoryCAPEM },
		"extra PEM data": func(in *CertManagerInput) {
			in.SystemTrust = false
			in.DirectoryCAPEM = dnsIn.DirectoryCAPEM + "untrusted"
		},
	} {
		t.Run(name, func(t *testing.T) {
			in := certManagerRequest(t, "http01", key)
			change(&in)
			fail(t, p.ID, in)
		})
	}
	for name, change := range map[string]func(*CertManagerInput){
		"public update server": func(in *CertManagerInput) { in.RFC2136.ServerIP = "192.0.2.1" },
		"TSIG collision":       func(in *CertManagerInput) { in.RFC2136.Secret = in.EABSecret },
		"TSIG name":            func(in *CertManagerInput) { in.RFC2136.KeyName = "invalid key" },
	} {
		t.Run(name, func(t *testing.T) {
			in := certManagerRequest(t, "dns01", key)
			change(&in)
			fail(t, p.ID, in)
		})
	}
	s.opts.ValidationConfigured = func() bool { return false }
	fail(t, p.ID, httpIn)
	s.opts.ValidationConfigured = nil
	alpn := testProfile("TLS only", caID, tlsALPN01)
	alpn.Identifiers = []string{httpIn.DNSName}
	alpn.ValidationNetworks = template.ValidationNetworks
	other, otherKey := create(alpn)
	fail(t, p.ID, certManagerRequest(t, "http01", otherKey))
	fail(t, other.ID, certManagerRequest(t, "http01", otherKey))
	if err := s.RevokeEAB(ctx, "admin", p.ID, key); err != nil {
		t.Fatal(err)
	}
	fail(t, p.ID, httpIn)
	testPreviewEnrollment(t, fixture{server: s, eng: eng, ctx: ctx, caID: caID}, p, cert)
	template.Name = "Client only"
	template.CAID = newRootWithUsage(t, ca, ctx, "Client CA", store.EnvLab, "tls_client")
	client, clientKey := create(template)
	fail(t, client.ID, certManagerRequest(t, "http01", clientKey))
	template.Name = "Restricted CA"
	template.CAID = newRootWithPolicy(t, ca, ctx, "Restricted CA", store.EnvLab, issuingca.Policy{AllowedNamePatterns: []string{"other.example.test"}})
	restricted, restrictedKey := create(template)
	fail(t, restricted.ID, certManagerRequest(t, "http01", restrictedKey))
	template.Name = "Expiring CA"
	template.CAID = caID
	expiring, expiringKey := create(template)
	clk.Advance(cert.NotAfter.Sub(clk.Now()) - 24*time.Hour)
	fail(t, expiring.ID, certManagerRequest(t, "http01", expiringKey))
	clk.Advance(48 * time.Hour)
	fail(t, expiring.ID, certManagerRequest(t, "http01", expiringKey))
}

// No listener, DNS or socket. The real ACME handlers receive signed requests
// from the existing test client, with only the proof of control simulated.
type previewTransport struct{ server *Server }

func (tr previewTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	r := req.Clone(req.Context())
	r.TLS = &tls.ConnectionState{}
	r.RemoteAddr = "192.0.2.1:1234"
	rec := httptest.NewRecorder()
	tr.server.ServeHTTP(rec, r)
	return rec.Result(), nil
}

func testPreviewEnrollment(t *testing.T, f fixture, p Profile, root *x509.Certificate) {
	t.Helper()
	s := f.server
	eab, mac := f.eab(t, p)
	in := certManagerRequest(t, "http01", eab.ID)
	preview, err := s.PreviewCertManager(f.ctx, p.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	cfg := preview.Issuer["spec"].(map[string]any)["acme"].(map[string]any)
	server := cfg["server"].(string)
	keyID := cfg["externalAccountBinding"].(map[string]any)["keyID"].(string)
	client, err := lego.New(&http.Client{Transport: previewTransport{s}}, "preview-test", server, "", newKey(t, elliptic.P256()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Accounts.NewEAB(acme.Account{}, keyID, mac); err != nil {
		t.Fatal("failed to register using the preview EAB")
	}
	if _, err := s.PreviewCertManager(f.ctx, p.ID, in); !errors.Is(err, ErrInput) {
		t.Fatal("bound EAB accepted")
	}
	names := preview.Certificate["spec"].(map[string]any)["dnsNames"].([]string)
	order, err := client.Orders.New(names)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := client.Authorizations.Get(order.Authorizations[0])
	if err != nil || auth.Challenges[0].Type != http01 {
		t.Fatal("expected an HTTP-01 challenge")
	}
	challenge := auth.Challenges[0]
	want, err := client.GetKeyAuthorization(challenge.Token)
	if err != nil {
		t.Fatal(err)
	}
	s.opts.Validate = func(_ context.Context, profile Profile, proof Proof) error {
		if profile.ID != p.ID || proof.Identifier != in.DNSName || proof.Type != http01 || proof.KeyAuthorization != want {
			return errors.New("unexpected proof")
		}
		return nil
	}
	if _, err := client.Challenges.New(challenge.URL); err != nil {
		t.Fatal(err)
	}
	f.tick(t)
	csr := csrDER(t, newKey(t, elliptic.P256()), names...)
	final, err := client.Orders.UpdateForCSR(order.Finalize, csr)
	if err != nil {
		t.Fatal(err)
	}
	chain, _, err := client.Certificates.Get(final.Certificate, true)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := pki.ParseCertificatesPEM(chain)
	if err != nil || len(certs) != 2 || !certs[1].Equal(root) {
		t.Fatal("expected the leaf and its issuing root")
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := certs[0].Verify(x509.VerifyOptions{DNSName: in.DNSName, Roots: roots, CurrentTime: s.now()}); err != nil {
		t.Fatal(err)
	}
}
