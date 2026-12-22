package app

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func scepTestProfile(t *testing.T, a *App, name string, plain bool) scep.Profile {
	t.Helper()
	p, _ := scepTestChallenge(t, a, name, plain)
	return p
}

// scepTestChallenge creates a profile with a CA of its own and returns its shared challenge.
func scepTestChallenge(t *testing.T, a *App, name string, plain bool) (scep.Profile, string) {
	t.Helper()
	ctx, ca := t.Context(), a.Service.IssuingCA
	policy := issuingca.Policy{EKUTemplate: "tls_both", KeyUsages: []string{"digital_signature", "key_encipherment"}}
	policy.SetDefaults(name)
	key, err := ca.PrepareCAKey(policy.KeyPolicy)
	splitCheck(t, err)
	id := store.NewID("ca")
	splitCheck(t, a.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := ca.CreateRoot(ctx, tx, store.CAProfile{ID: id, Name: name, Source: store.CASourceVernimp, Environment: store.EnvLab, Created: a.Service.Clock.Now()}, policy); err != nil {
			return err
		}
		return ca.ActivateRoot(ctx, tx, id, key)
	}))
	p, secret, err := a.Service.SCEP.CreateProfile(ctx, "admin", scep.ProfileInput{Name: name, CAID: id, Settings: scep.Settings{Authorization: scep.AuthStatic,
		AllowHTTP: plain, Names: scep.Names{DNS: []string{"*.example.test"}}}})
	splitCheck(t, err)
	defer secret.Zero()
	return p, string(secret.Reveal())
}

// scepTestEnroll requests a certificate the way a device does and returns the reply.
func scepTestEnroll(t *testing.T, a *App, profile, name, challenge string) *wire.PKIMessage {
	t.Helper()
	call := func(method, operation string, body []byte) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		a.API.Handler().ServeHTTP(w, httptest.NewRequest(method, "https://"+a.API.AllowedHosts[0]+"/scep/"+profile+"?operation="+operation, bytes.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", operation, w.Code, w.Body)
		}
		return w.Body.Bytes()
	}
	certs, err := wire.CACerts(call(http.MethodGet, "GetCACert", nil))
	splitCheck(t, err)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	splitCheck(t, err)
	now := clock.Real().Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "device"}, NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	splitCheck(t, err)
	self, err := x509.ParseCertificate(der)
	splitCheck(t, err)
	der, err = x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{ChallengePassword: challenge,
		CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}}}, key)
	splitCheck(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	splitCheck(t, err)
	msg, err := wire.NewCSRRequest(csr, &wire.PKIMessage{MessageType: wire.PKCSReq, Recipients: certs[:1], SignerKey: key, SignerCert: self})
	splitCheck(t, err)
	reply, err := wire.ParsePKIMessage(call(http.MethodPost, "PKIOperation", msg.Raw), wire.WithCACerts(certs))
	splitCheck(t, err)
	if reply.PKIStatus == wire.SUCCESS {
		splitCheck(t, reply.DecryptPKIEnvelope(self, key))
	}
	return reply
}

// The address selects the tenant. Its database, keys and CA handle the request,
// and what authorizes a device at one tenant is worthless at another.
func TestSCEPChallengeStaysInItsTenant(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 3)
	s.cfg.PublicURL = "https://console.lab.example.test:8443"
	s.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	first, second := a.splitCells[1], a.splitCells[2]
	p, mine := scepTestChallenge(t, first, "First tenant", false)
	q, theirs := scepTestChallenge(t, second, "Second tenant", false)
	if want := s.cfg.PublicURL + "/scep/"; p.URL != want+p.ID || q.URL != want+q.ID || p.ID == q.ID {
		t.Fatalf("addresses = %q and %q", p.URL, q.URL)
	}

	history := func(cell *App, profile string) []scep.Request {
		t.Helper()
		out, err := cell.Service.SCEP.Requests(ctx, profile)
		splitCheck(t, err)
		return out
	}
	// The address is public. Without the challenge of its profile it is worth nothing.
	for _, challenge := range []string{"", mine} {
		if reply := scepTestEnroll(t, a, q.ID, "device.example.test", challenge); reply.PKIStatus != wire.FAILURE || reply.FailInfo != wire.BadRequest {
			t.Fatalf("the second tenant answers %v %v", reply.PKIStatus, reply.FailInfo)
		}
	}
	refused := history(second, q.ID)
	if len(refused) != 2 || refused[0].Cause != "challenge" || refused[1].Cause != "challenge" || len(history(first, p.ID)) != 0 {
		t.Fatalf("history of the second tenant = %+v", refused)
	}
	for _, tenant := range []struct {
		cell      *App
		profile   scep.Profile
		challenge string
	}{{first, p, mine}, {second, q, theirs}} {
		reply := scepTestEnroll(t, a, tenant.profile.ID, "device.example.test", tenant.challenge)
		if reply.PKIStatus != wire.SUCCESS || reply.Certificate.Issuer.CommonName != tenant.profile.Name {
			t.Fatalf("%s answers %v %v", tenant.profile.Name, reply.PKIStatus, reply.FailInfo)
		}
		var certificates int
		splitCheck(t, tenant.cell.DB.SQL().QueryRowContext(ctx, "SELECT count(*) FROM versions").Scan(&certificates))
		if certificates != 1 {
			t.Fatalf("%s holds %d certificates", tenant.profile.Name, certificates)
		}
	}
	var platform int
	splitCheck(t, a.Platform.DB.SQL().QueryRowContext(ctx, "SELECT count(*) FROM tenant_routes WHERE kind='scep_profile'").Scan(&platform))
	if platform != 2 {
		t.Fatalf("the platform holds %d routes", platform)
	}
}

// An unknown, a disabled and a suspended tenant's profile give the same answer,
// however often they are asked.
func TestSCEPAbsentAnswersLookTheSame(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 3)
	s.cfg.PublicURL = "https://console.lab.example.test:8443"
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	disabled := scepTestProfile(t, a.splitCells[1], "Disabled", true)
	suspended := scepTestProfile(t, a.splitCells[2], "Suspended", true)
	type answer struct {
		code   int
		body   string
		header http.Header
		plain  bool
	}
	ask := func(method, profile, query string) answer {
		target := "://" + a.API.AllowedHosts[0] + "/scep/" + profile + "?" + query
		w := httptest.NewRecorder()
		a.API.Handler().ServeHTTP(w, httptest.NewRequest(method, "https"+target, nil))
		return answer{w.Code, w.Body.String(), w.Header(), a.plainEnrollment(httptest.NewRequest(method, "http"+target, nil)) != nil}
	}
	for _, p := range []scep.Profile{disabled, suspended} {
		if got := ask(http.MethodGet, p.ID, "operation=GetCACaps"); got.code != http.StatusOK || !got.plain {
			t.Fatalf("%s answers %d before the change", p.Name, got.code)
		}
	}
	off := false
	_, secret, err := a.splitCells[1].Service.SCEP.UpdateProfile(ctx, "admin", disabled.ID, scep.ProfileInput{Name: disabled.Name, Enabled: &off, Settings: disabled.Settings})
	splitCheck(t, err)
	secret.Zero()
	splitCheck(t, stateCommit(ctx, a, "cell-002", "active", "suspended")())
	for _, request := range []struct{ method, query string }{{http.MethodGet, "operation=GetCACaps"}, {http.MethodGet, "operation=GetCACert"},
		{http.MethodPost, "operation=PKIOperation"}, {http.MethodGet, "operation=Nothing"}, {http.MethodDelete, ""}} {
		unknown := ask(request.method, "scp_ffffffffffffffffffffffff", request.query)
		if unknown.code != http.StatusNotFound || unknown.plain {
			t.Fatalf("an unknown profile answers %+v", unknown)
		}
		for _, p := range []scep.Profile{disabled, suspended} {
			for range 40 {
				if got := ask(request.method, p.ID, request.query); !reflect.DeepEqual(got, unknown) {
					t.Fatalf("%s %s: %s answers %+v, an unknown profile %+v", request.method, request.query, p.Name, got, unknown)
				}
			}
		}
	}
}

// Every tenant has its own registration authority. The address alone selects
// it, and a profile leaves with its tenant.
func TestSCEPProfilesBelongToTheirTenant(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 3)
	s.cfg.PublicURL = "https://console.lab.example.test:8443"
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	first, second := a.splitCells[1], a.splitCells[2]
	p := scepTestProfile(t, first, "First tenant", false)
	q := scepTestProfile(t, second, "Second tenant", false)

	ask := func(profile string) (int, string) {
		r := httptest.NewRequest(http.MethodGet, "https://"+a.API.AllowedHosts[0]+"/scep/"+profile+"/pkiclient.exe?operation=GetCACert", nil)
		w := httptest.NewRecorder()
		a.API.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	status, mine := ask(p.ID)
	otherStatus, others := ask(q.ID)
	if status != http.StatusOK || otherStatus != http.StatusOK || mine == others {
		t.Fatalf("GetCACert = %d and %d", status, otherStatus)
	}
	if _, err := second.Service.SCEP.Profile(ctx, p.ID); err != store.ErrNotFound {
		t.Fatalf("the profile is visible to another tenant: %v", err)
	}
	unknown, text := ask("scp_ffffffffffffffffffffffff")
	digest := sha256.Sum256([]byte(p.ID))
	if owner, err := store.LookupTenantRoute(ctx, a.Platform.DB.SQL(), "scep_profile", digest); err != nil || owner != "cell-001" {
		t.Fatalf("route owner = %q, %v", owner, err)
	}
	// The index must not make another tenant answer for the profile.
	splitCheck(t, a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.DeleteTenantRoute(ctx, tx, "cell-001", "scep_profile", digest); err != nil {
			return err
		}
		return store.CreateTenantRoute(ctx, tx, store.TenantRoute{Kind: "scep_profile", Digest: digest, TenantID: "cell-002", Created: s.clk.Now()})
	}))
	if code, body := ask(p.ID); code != http.StatusNotFound || code != unknown || body != text {
		t.Fatalf("a foreign profile answers %d %q, an unknown one %d %q", code, body, unknown, text)
	}
	splitCheck(t, second.Service.SCEP.DeleteProfile(ctx, "admin", q.ID))
	if _, err := store.LookupTenantRoute(ctx, a.Platform.DB.SQL(), "scep_profile", sha256.Sum256([]byte(q.ID))); err != store.ErrNotFound {
		t.Fatalf("the route outlived its profile: %v", err)
	}
}

// A cell that comes from a conversion or a restore has profiles the platform
// index does not know. Opening the cell adds them.
func TestSCEPRoutesReturnWhenACellOpens(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	s.cfg.PublicURL = "https://console.lab.example.test:8443"
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	p := scepTestProfile(t, a.splitCells[1], "Returning tenant", false)
	digest := sha256.Sum256([]byte(p.ID))
	splitCheck(t, store.DeleteTenantRoute(ctx, a.Platform.DB.SQL(), "cell-001", "scep_profile", digest))
	splitCheck(t, a.Close())
	b, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, b.Close()) }()
	if owner, err := store.LookupTenantRoute(ctx, b.Platform.DB.SQL(), "scep_profile", digest); err != nil || owner != "cell-001" {
		t.Fatalf("route owner = %q, %v", owner, err)
	}
}

func TestSCEPOverPlainHTTPNeedsTheProfileToAllowIt(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	s.cfg.PublicURL = "https://console.lab.example.test:8443"
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	open := scepTestProfile(t, a.splitCells[1], "Plain", true)
	closed := scepTestProfile(t, a.splitCells[1], "TLS only", false)
	if open.HTTPURL != "http://console.lab.example.test:8443/scep/"+open.ID || closed.HTTPURL != "" {
		t.Fatalf("plain addresses = %q and %q", open.HTTPURL, closed.HTTPURL)
	}

	inner, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	l := &httpRedirector{Listener: inner, match: func(string) (string, bool) { return "console.lab.example.test", true },
		denied: func(string, string, string) {}, pki: a.plainPKI, enroll: a.plainEnrollment}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = c.Read(make([]byte, 1)) }()
		}
	}()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(method, profile, query string, body io.Reader) (int, string, http.Header) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, "http://"+inner.Addr().String()+"/scep/"+profile+"?"+query, body)
		splitCheck(t, err)
		if method == http.MethodPost {
			req.Header.Set("Expect", "100-continue")
		}
		resp, err := client.Do(req)
		splitCheck(t, err)
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		splitCheck(t, err)
		return resp.StatusCode, string(data), resp.Header
	}
	if code, body, _ := do(http.MethodGet, open.ID, "operation=GetCACaps", nil); code != http.StatusOK || !strings.Contains(body, "SCEPStandard") {
		t.Fatalf("GetCACaps = %d %q", code, body)
	}
	for _, size := range []int{20 << 10, 60 << 10} {
		if code, body, _ := do(http.MethodPost, open.ID, "operation=PKIOperation", bytes.NewReader(make([]byte, size))); code != http.StatusBadRequest || !strings.Contains(body, "readable") {
			t.Fatalf("a POST of %d bytes answers %d %q", size, code, body)
		}
	}
	if code, body, _ := do(http.MethodGet, open.ID, "operation=PKIOperation&message="+strings.Repeat("AAAA", 10<<10), nil); code != http.StatusBadRequest || !strings.Contains(body, "readable") {
		t.Fatalf("a long GET answers %d %q", code, body)
	}
	if code, _, _ := do(http.MethodPost, open.ID, "operation=PKIOperation", bytes.NewReader(make([]byte, 65<<10))); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("an oversized POST answers %d", code)
	}
	for _, id := range []string{closed.ID, "scp_ffffffffffffffffffffffff"} {
		code, _, header := do(http.MethodGet, id, "operation=GetCACaps", nil)
		if code != http.StatusPermanentRedirect || !strings.HasPrefix(header.Get("Location"), "https://") {
			t.Fatalf("%s answers %d without TLS", id, code)
		}
	}
	in := scep.ProfileInput{Name: open.Name, Settings: open.Settings}
	off := false
	in.Enabled = &off
	if _, _, err := a.splitCells[1].Service.SCEP.UpdateProfile(ctx, "admin", open.ID, in); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := do(http.MethodGet, open.ID, "operation=GetCACaps", nil); code != http.StatusPermanentRedirect {
		t.Fatalf("a disabled profile answers %d without TLS", code)
	}
}
