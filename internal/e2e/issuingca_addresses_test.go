package e2e_test

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestIssuingCAAddressTestReadsBothSavedFiles(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	var current atomic.Pointer[store.IssuingCAGeneration]
	var compress atomic.Bool
	var refresh atomic.Bool
	var unexpected atomic.Int32
	files := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.TLS != nil || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("expected an anonymous plain HTTP GET")
		}
		rw.Header().Set("Strict-Transport-Security", "max-age=31536000")
		if r.Header.Get("Accept-Encoding") != "identity" {
			t.Error("did not request the uncompressed file")
		}
		if compress.Load() {
			rw.Header().Set("Content-Encoding", "gzip")
			writer := gzip.NewWriter(rw)
			if strings.HasSuffix(r.URL.Path, ".crt") {
				_, _ = writer.Write(current.Load().CertDER)
			} else {
				_, _ = writer.Write(current.Load().CRLDER)
			}
			_ = writer.Close()
			return
		}
		switch r.URL.RequestURI() {
		case "/Custom/%41.crt":
			_, _ = rw.Write(current.Load().CertDER)
		case "/CDP/Exact.crl":
			// A scheduled refresh can finish while the mirror is answering.
			if refresh.Swap(false) {
				if err := w.app.Service.IssuingCA.RefreshCRLs(w.ctx); err != nil {
					t.Errorf("refresh list: %v", err)
				}
			}
			_, _ = rw.Write(current.Load().CRLDER)
		default:
			unexpected.Add(1)
			http.NotFound(rw, r)
		}
	}))
	defer files.Close()
	answers := &addressAnswers{names: map[string][]string{
		"cert.example.test": {"127.0.0.1"}, "list.example.test": {"127.0.0.1"},
	}}
	w.app.Service.Guard.Resolver = answers
	issuerURL := strings.Replace(files.URL, "127.0.0.1", "cert.example.test", 1) + "/Custom/%41.crt"
	crlURL := strings.Replace(files.URL, "127.0.0.1", "list.example.test", 1) + "/CDP/Exact.crl"
	admin := w.admin()
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Example publication CA", "environment": "lab", "issuerUrl": issuerURL, "crlUrl": crlURL,
	}))
	g, _, _ := issuingGeneration(w, ca+"-g1")
	current.Store(&g)
	path := issuingCAsPath + "/" + ca + "/test-addresses"
	got := admin.must(200, "POST", path, map[string]any{"generation": 1})
	w.expect(got["issuer"].(map[string]any), "state", "current")
	w.expect(got["crl"].(map[string]any), "state", "current")
	w.expect(got["issuer"].(map[string]any), "url", issuerURL)
	w.expect(got["crl"].(map[string]any), "url", crlURL)
	at, err := time.Parse(time.RFC3339Nano, got["testedAt"].(string))
	if err != nil || !at.Equal(w.clk.Now()) || unexpected.Load() != 0 || answers.calls.Load() != 2 {
		t.Fatalf("unexpected paths or missing test time: %v", got)
	}
	w.user("viewer").must(403, "POST", path, map[string]any{"generation": 1})
	w.user("operator").must(403, "POST", path, map[string]any{"generation": 1})
	admin.must(404, "POST", path, map[string]any{"generation": 2})
	if answers.calls.Load() != 2 {
		t.Fatal("a refused request resolved a name")
	}
	compress.Store(true)
	got = admin.must(200, "POST", path, map[string]any{"generation": 1})
	for _, file := range []string{"issuer", "crl"} {
		result := got[file].(map[string]any)
		w.expect(result, "state", "different")
		if !strings.Contains(result["message"].(string), "Content-Encoding") {
			t.Errorf("no explanation for encoded response: %v", result)
		}
	}
	compress.Store(false)

	// A refused second name must not hide a successful first file.
	w.app.Service.Guard.Resolver = &addressAnswers{names: map[string][]string{
		"cert.example.test": {"127.0.0.1"}, "list.example.test": {"127.0.0.1", "192.0.2.9"},
	}}
	got = admin.must(200, "POST", path, map[string]any{"generation": 1})
	w.expect(got["issuer"].(map[string]any), "state", "current")
	w.expect(got["crl"].(map[string]any), "state", "blocked")
	w.app.Service.Guard.Resolver = answers

	w.clk.Set(g.CRLRefresh.Add(time.Second))
	refresh.Store(true)
	admin = w.admin() // the refresh is days after the first session
	got = admin.must(200, "POST", path, map[string]any{"generation": 1})
	w.expect(got["crl"].(map[string]any), "state", "older")
	other := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Other CA", "environment": "lab"}))
	foreign, _, _ := issuingGeneration(w, other+"-g1")
	// Even a smaller list number with the same issuer name needs the right signature.
	wrong := g
	wrong.CRLDER = append([]byte(nil), g.CRLDER...)
	wrong.CRLDER[len(wrong.CRLDER)-1] ^= 1
	wrong.CertDER = foreign.CertDER
	current.Store(&wrong)
	got = admin.must(200, "POST", path, map[string]any{"generation": 1})
	w.expect(got["issuer"].(map[string]any), "state", "different")
	w.expect(got["crl"].(map[string]any), "state", "different")
	admin.must(200, "POST", issuingCAsPath+"/"+ca+"/renewal", map[string]any{
		"expectedGeneration": 1, "issuerUrl": files.URL + "/Custom/%41.crt", "crlUrl": files.URL + "/CDP/Exact.crl",
	})
	current.Store(&g)
	got = admin.must(200, "POST", path, map[string]any{"generation": 2})
	w.expect(got["issuer"].(map[string]any), "state", "older")
	w.expect(got["crl"].(map[string]any), "state", "different")
}

func TestIssuingCAAddressHTTPFailures(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	var followed atomic.Int32
	files := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(rw, r, "/elsewhere", http.StatusFound)
		case "/https":
			http.Redirect(rw, r, "https://"+r.Host+"/elsewhere", http.StatusMovedPermanently)
		case "/absent":
			http.NotFound(rw, r)
		case "/oversized":
			_, _ = rw.Write(make([]byte, (8<<20)+1))
		case "/slow":
			<-r.Context().Done()
		case "/wrong":
			_, _ = rw.Write([]byte("private reply text"))
		default:
			followed.Add(1)
		}
	}))
	defer files.Close()
	admin := w.admin()
	for _, tt := range []struct{ issuer, crl, first, second string }{
		{"redirect", "https", "HTTP 302 redirects the request", "HTTP 301 redirects to HTTPS"},
		{"absent", "oversized", "HTTP 404", "8 MiB"},
		{"slow", "wrong", "timed out", "bytes differ"},
	} {
		ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
			"name": "Example " + tt.issuer, "environment": "lab", "issuerUrl": files.URL + "/" + tt.issuer, "crlUrl": files.URL + "/" + tt.crl,
		}))
		out := admin.must(200, "POST", issuingCAsPath+"/"+ca+"/test-addresses", map[string]any{"generation": 1})
		for field, part := range map[string]string{"issuer": tt.first, "crl": tt.second} {
			result := out[field].(map[string]any)
			want := "different"
			if part == "timed out" {
				want = "unanswered"
			}
			w.expect(result, "state", want)
			if message := result["message"].(string); !strings.Contains(message, part) || strings.Contains(message, "private reply text") {
				t.Errorf("expected %q in the explanation, got %q", part, message)
			}
		}
	}
	if followed.Load() != 0 {
		t.Fatal("followed a redirect")
	}
}

func TestIssuingCAAddressTestChecksAllAnswersAndTenant(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	admin := w.admin()
	var calls atomic.Int32
	files := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer files.Close()
	w.app.Service.Guard.Resolver = &addressAnswers{names: map[string][]string{"files.example.test": {"127.0.0.1", "192.0.2.9"}}}
	origin := strings.Replace(files.URL, "127.0.0.1", "files.example.test", 1)
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Example CA", "environment": "lab",
		"issuerUrl": origin + "/issuer", "crlUrl": origin + "/list"}))
	out := admin.must(200, "POST", issuingCAsPath+"/"+ca+"/test-addresses", map[string]any{"generation": 1})
	for _, file := range []string{"issuer", "crl"} {
		got := out[file].(map[string]any)
		w.expect(got, "state", "blocked")
		message := got["message"].(string)
		if !strings.Contains(message, "Settings → Device addresses") || !strings.Contains(message, "device connections") || strings.Contains(message, "192.0.2.9") {
			t.Errorf("unsafe or missing address guidance: %v", got)
		}
	}
	w.app.Service.IssuingCA.PublicationOrigin = origin
	own := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Suggested CA", "environment": "lab"}))
	out = admin.must(200, "POST", issuingCAsPath+"/"+own+"/test-addresses", map[string]any{"generation": 1})
	for _, file := range []string{"issuer", "crl"} {
		got := out[file].(map[string]any)
		w.expect(got, "state", "blocked")
		message := got["message"].(string)
		if !strings.Contains(message, "another computer") || strings.Contains(message, "Device addresses") {
			t.Errorf("incorrect advice for a suggested address: %v", got)
		}
	}
	s := newTenantSite(t)
	mine := s.person("mine", map[string]authz.Role{"beta": authz.Admin}, "beta")
	other := s.person("other", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	tenantCA := id(s.world, mine.must(t, 201, "POST", issuingCAsPath, map[string]any{"name": "Tenant CA", "environment": "lab",
		"issuerUrl": files.URL + "/issuer", "crlUrl": files.URL + "/list"}))
	path := issuingCAsPath + "/" + tenantCA + "/test-addresses"
	s.want(other, 404, "POST", path, map[string]any{"generation": 1})
	s.want(mine, 400, "POST", path, map[string]any{"generation": 1, "issuerUrl": files.URL + "/other"})
	out = mine.must(t, 200, "POST", path, map[string]any{"generation": 1})
	for _, file := range []string{"issuer", "crl"} {
		s.expect(out[file].(map[string]any), "state", "unconfirmed")
	}
	raw, _ := json.Marshal(out)
	text := string(raw)
	if !strings.Contains(text, "platform administrator") || !strings.Contains(text, "another computer") || strings.Contains(text, "loopback") || calls.Load() != 0 {
		t.Fatalf("tenant should have a generic refusal and no outbound request: %s (%d calls)", raw, calls.Load())
	}
}

func TestIssuingCAAddressDraftReview(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true, labNetworks: []string{"192.0.2.0/24"}, productionDevices: []string{"127.0.0.1/32"}})
	admin := w.admin()
	var certificate atomic.Value
	files := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".crt") {
			_, _ = rw.Write(certificate.Load().([]byte))
			return
		}
		http.NotFound(rw, r)
	}))
	defer files.Close()
	w.app.Service.IssuingCA.PublicationOrigin = files.URL
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Draft CA"}))
	activation, _ := approveRootActivation(w, admin, ca, map[string]any{})
	draft, err := store.GetIssuingCARootDraft(w.ctx, w.app.DB.SQL(), ca)
	backupOK(t, err)
	certificate.Store(draft.CertDER)
	path := issuingCAsPath + "/" + ca
	admin.must(409, "POST", path+"/test-addresses", map[string]any{"generation": 1, "draftFingerprint": strings.Repeat("0", 64)})
	check := func(target string, fingerprint any) {
		t.Helper()
		got := admin.must(200, "POST", target+"/test-addresses", map[string]any{"generation": 1, "draftFingerprint": fingerprint})
		w.expect(got["issuer"].(map[string]any), "state", "current")
		if !strings.Contains(got["crl"].(map[string]any)["message"].(string), "until activation") || got["crlNumber"] != nil {
			t.Fatal("claimed a list before activation")
		}
		var outcome string
		backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT outcome FROM audit_log WHERE action='issuing_ca.address_test.outcome' ORDER BY seq DESC LIMIT 1`).Scan(&outcome))
		if outcome != "ok" {
			t.Errorf("a completed preview with an expected missing list was recorded as %q", outcome)
		}
	}
	check(path, strings.ToUpper(activation["fingerprint"].(string)))
	w.expect(admin.must(200, "GET", path, nil), "status", "pending_activation")
	admin.must(200, "POST", path+"/activate", activation)
	sub, csr := createSubordinate(w, admin, "production")
	root, _ := newTestCAChain(w, 1)
	signed := signTestCertificate(t, signedSubordinateTemplate(w, csr), root.cert, root.key, csr.PublicKey)
	certificate.Store(root.cert.Raw)
	foreign := admin.must(200, "POST", issuingCAsPath+"/"+sub+"/test-addresses", map[string]any{"generation": 1, "draftFingerprint": pki.Fingerprint(root.cert)})
	w.expect(foreign["issuer"].(map[string]any), "state", "different")
	certificate.Store(signed.Raw)
	check(issuingCAsPath+"/"+sub, pki.Fingerprint(signed))
	w.expect(admin.must(200, "GET", "/api/v1/audit/verify", nil), "ok", true)
}

// Hold the first lookup in each test. No network request can leave the double.
type addressTestResolver struct {
	started chan struct{}
	release chan struct{}
}

func (r addressTestResolver) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	select {
	case r.started <- struct{}{}:
	case <-r.release:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case <-r.release:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestIssuingCAAddressAdmissionAcrossTenants(t *testing.T) {
	s := newTenantSite(t)
	a := s.person("first", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	b := s.person("second", map[string]authz.Role{"beta": authz.Admin}, "beta")
	resolver := addressTestResolver{make(chan struct{}), make(chan struct{})}
	create := func(c cellClient, name string) string {
		row := c.must(t, 201, "POST", issuingCAsPath, map[string]any{"name": name, "environment": "lab",
			"issuerUrl": "http://files.example.test/" + name + ".crt", "crlUrl": "http://127.0.0.1/" + name + ".crl"})
		return issuingCAsPath + "/" + id(s.world, row) + "/test-addresses"
	}
	first, second, third := create(a, "first"), create(a, "second"), create(a, "third")
	one, two := create(b, "one"), create(b, "two")
	for _, tenant := range []string{"alpha", "beta"} {
		s.a.API.SessionCell(s.ctx, tenant).Service.Guard.Resolver = resolver
	}
	body := map[string]any{"generation": 1}
	var running sync.WaitGroup
	defer running.Wait()
	release := sync.OnceFunc(func() { close(resolver.release) })
	defer release()
	done := make(chan int, 3)
	hold := func(c cellClient, path string) {
		t.Helper()
		running.Go(func() {
			status, _ := c.status(t, "POST", path, body)
			done <- status
		})
		select {
		case <-resolver.started:
		case code := <-done:
			t.Fatalf("expected test to reach the resolver, got HTTP %d", code)
		}
	}
	busy := func(c cellClient, path string) {
		t.Helper()
		code, text := c.status(t, "POST", path, body)
		if code != 429 || !strings.Contains(text, "try again") {
			t.Fatalf("expected address test busy with a next step, got HTTP %d: %s", code, text)
		}
	}
	hold(a, first)
	busy(a, first) // one test per CA
	hold(a, second)
	busy(a, third) // leave room for another tenant
	hold(b, one)
	busy(b, two) // shared server limit
	if n := s.count(s.cell("alpha"), "SELECT COUNT(*) FROM audit_log WHERE action='issuing_ca.address_test.intended'"); n != 2 {
		t.Fatalf("busy tests recorded intent: %d", n)
	}
	release()
	for range 3 {
		if code := <-done; code != 200 {
			t.Fatalf("expected a completed test, got HTTP %d", code)
		}
	}
	a.must(t, 200, "POST", first, body)
	b.must(t, 200, "POST", two, body)
}
