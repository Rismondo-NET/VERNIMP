package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ---- the refused host name: a page for a browser, JSON for a client ----

func get(a *App, target, host, accept, method string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	rec := httptest.NewRecorder()
	a.API.Handler().ServeHTTP(rec, req)
	return rec
}

func TestAnUnlistedHostGivesABrowserTheBrandedPageAndAnAPIClientJSON(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	s.cfg.PublicURL = "https://console.lab.test:8443"
	a := s.open()
	defer a.Close()

	page := get(a, "https://evil-name.example/secret/path?token=abc123", "evil-name.example", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "GET")
	if page.Code != http.StatusMisdirectedRequest {
		t.Fatalf("browser: %d", page.Code)
	}
	if ct := page.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type %q", ct)
	}
	body := page.Body.String()
	for _, want := range []string{"This console isn't available at this address", "only answers to the names its administrator configured", `href="https://console.lab.test:8443"`, "Open the console at https://console.lab.test:8443"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// What the client typed is never put into the page.
	for _, leaked := range []string{"evil-name", "secret", "abc123", "token"} {
		if strings.Contains(body, leaked) {
			t.Errorf("the page echoes %q", leaked)
		}
	}
	csp := page.Header().Get("Content-Security-Policy")
	if !strings.HasPrefix(csp, "default-src 'none'") || strings.Contains(csp, "'self'") {
		t.Errorf("CSP %q", csp)
	}

	// A client that does not ask for HTML keeps the JSON answer, with the same status.
	for _, accept := range []string{"", "application/json", "*/*"} {
		api := get(a, "https://evil-name.example/api/v1/health", "evil-name.example", accept, "GET")
		if api.Code != http.StatusMisdirectedRequest || !strings.HasPrefix(api.Header().Get("Content-Type"), "application/json") ||
			strings.TrimSpace(api.Body.String()) != `{"error":"this host name is not served here"}` {
			t.Errorf("Accept %q: %d %q %q", accept, api.Code, api.Header().Get("Content-Type"), api.Body.String())
		}
	}
	// A browser's POST is not a page view.
	post := get(a, "https://evil-name.example/", "evil-name.example", "text/html", "POST")
	if !strings.HasPrefix(post.Header().Get("Content-Type"), "application/json") {
		t.Errorf("POST answered %q", post.Header().Get("Content-Type"))
	}
	// HEAD has the page's headers and no body.
	head := get(a, "https://evil-name.example/", "evil-name.example", "text/html", "HEAD")
	if head.Code != http.StatusMisdirectedRequest || head.Body.Len() != 0 || !strings.HasPrefix(head.Header().Get("Content-Type"), "text/html") {
		t.Errorf("HEAD: %d %d bytes %q", head.Code, head.Body.Len(), head.Header().Get("Content-Type"))
	}
	// The allowed host is unaffected.
	if ok := get(a, "https://console.lab.test/api/v1/health", "console.lab.test", "text/html", "GET"); ok.Code != http.StatusOK {
		t.Errorf("an allowed host: %d", ok.Code)
	}
}

func TestARefusedHostIsAuditedWhateverTheClientAccepts(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	defer a.Close()
	get(a, "https://evil-name.example/page", "evil-name.example", "text/html", "GET")
	get(a, "https://evil-name.example/api", "evil-name.example", "application/json", "GET")
	if err := a.Audit.Flush(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	rows, _, err := a.Audit.Recent(context.Background(), 200)
	if err != nil {
		t.Fatal(err)
	}
	denied := 0
	for _, r := range rows {
		if r.Action == "request.denied" {
			denied++
		}
	}
	if denied == 0 {
		t.Error("no request.denied row")
	}
}

func TestWithoutAPublicURLThePageHasNoLink(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	defer a.Close()
	body := get(a, "https://x.example/", "x.example", "text/html", "GET").Body.String()
	if strings.Contains(body, "Open the console") || strings.Contains(body, "href=") {
		t.Errorf("a link without a public_url:\n%s", body)
	}
}

// ---- the listener: one port, TLS and a redirect from plain HTTP ----

type running struct {
	a    *App
	s    *site
	addr string
	port string
}

// serve runs the server on a loopback listener until the test ends.
func serve(t *testing.T, s *site) *running {
	t.Helper()
	a := s.open()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
		a.Close()
	})
	_, port, _ := net.SplitHostPort(l.Addr().String())
	r := &running{a: a, s: s, addr: l.Addr().String(), port: port}
	roots := x509.NewCertPool()
	roots.AddCert(a.CA.Certificate())
	deadline := clock.Real().Now().Add(10 * time.Second)
	for {
		if _, err := s.dial(r.addr, "console.lab.test", roots); err == nil {
			return r
		} else if !clock.Real().Now().Before(deadline) {
			t.Fatalf("the console did not start serving TLS: %v", err)
		}
		_ = clock.Real().Sleep(ctx, 10*time.Millisecond)
	}
}

// plain sends bytes to the console and reads everything it answers.
func (r *running) plain(t *testing.T, request string) (status int, header http.Header, body string) {
	t.Helper()
	conn, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(clock.Real().Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no HTTP answer to %q: %v", request, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func TestPlainHTTPIsRedirectedToHTTPSOnTheSamePort(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	r := serve(t, s)

	status, h, _ := r.plain(t, "GET /certificates/42?filter=a%20b&x=1 HTTP/1.1\r\nHost: console.lab.test:"+r.port+"\r\n\r\n")
	if status != http.StatusPermanentRedirect || h.Get("Location") != "https://console.lab.test:"+r.port+"/certificates/42?filter=a%20b&x=1" {
		t.Errorf("%d Location %q", status, h.Get("Location"))
	}
	// The allowed host in any case, with a trailing dot, with or without the port
	// the client used, is answered with the configured name and the local port.
	for _, host := range []string{"CONSOLE.Lab.Test", "console.lab.test.", "console.lab.test:9", "console.lab.test.:9"} {
		status, h, _ = r.plain(t, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
		if status != http.StatusPermanentRedirect || h.Get("Location") != "https://console.lab.test:"+r.port+"/" {
			t.Errorf("Host %q: %d Location %q", host, status, h.Get("Location"))
		}
	}
	// The address of the console is a name it answers to as well.
	status, h, _ = r.plain(t, "GET /x HTTP/1.1\r\nHost: 127.0.0.1:"+r.port+"\r\n\r\n")
	if status != http.StatusPermanentRedirect || h.Get("Location") != "https://127.0.0.1:"+r.port+"/x" {
		t.Errorf("address: %d %q", status, h.Get("Location"))
	}
	// A POST keeps its method (308), and the redirect carries no body.
	status, h, body := r.plain(t, "POST /api/v1/session HTTP/1.1\r\nHost: console.lab.test\r\nContent-Length: 0\r\n\r\n")
	if status != http.StatusPermanentRedirect || body != "" || !strings.HasPrefix(h.Get("Location"), "https://console.lab.test:") {
		t.Errorf("POST: %d %q %q", status, h.Get("Location"), body)
	}
	if h.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS on a plain HTTP answer")
	}
}

func TestPlainHTTPToAnUnlistedHostGetsTheBrandedRefusalAndNoLocation(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	s.cfg.PublicURL = "https://console.lab.test:8443"
	r := serve(t, s)
	for name, request := range map[string]string{
		"unlisted":         "GET /secret?token=abc HTTP/1.1\r\nHost: evil-name.example\r\nAccept: text/html\r\n\r\n",
		"no Host":          "GET / HTTP/1.0\r\n\r\n",
		"absolute form":    "GET http://evil-name.example/secret HTTP/1.1\r\nHost: console.lab.test\r\n\r\n",
		"a Host with junk": "GET / HTTP/1.1\r\nHost: console.lab.test@evil-name.example\r\n\r\n",
	} {
		status, h, body := r.plain(t, request)
		if status != http.StatusBadRequest || h.Get("Location") != "" || !strings.HasPrefix(h.Get("Content-Type"), "text/html") {
			t.Errorf("%s: %d Location %q Content-Type %q", name, status, h.Get("Location"), h.Get("Content-Type"))
		}
		if !strings.Contains(body, "This console isn't available at this address") || !strings.Contains(body, "Open the console at https://console.lab.test:8443") {
			t.Errorf("%s: not the branded page:\n%s", name, body)
		}
		for _, leaked := range []string{"evil-name", "secret", "abc"} {
			if strings.Contains(body, leaked) {
				t.Errorf("%s: the page echoes %q", name, leaked)
			}
		}
		if h.Get("Strict-Transport-Security") != "" {
			t.Errorf("%s: HSTS on a plain HTTP answer", name)
		}
	}
	// HEAD: the page's headers, no body.
	status, h, body := r.plain(t, "HEAD / HTTP/1.1\r\nHost: evil-name.example\r\n\r\n")
	if status != http.StatusBadRequest || body != "" || h.Get("Location") != "" {
		t.Errorf("HEAD: %d %q %q", status, body, h.Get("Location"))
	}
}

func TestPlainHTTPCannotBeUsedToLeaveTheHost(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	r := serve(t, s)
	for _, path := range []string{"//evil.example/", "///evil.example/", "/\\evil.example/", "//evil.example/%2e%2e/", "/@evil.example/", "/%0d%0aSet-Cookie:%20x=1"} {
		status, h, _ := r.plain(t, "GET "+path+" HTTP/1.1\r\nHost: console.lab.test\r\n\r\n")
		loc := h.Get("Location")
		if status != http.StatusPermanentRedirect {
			t.Errorf("%q: %d", path, status)
			continue
		}
		u, err := url.Parse(loc)
		if err != nil || u.Scheme != "https" || u.Hostname() != "console.lab.test" || u.Port() != r.port || strings.ContainsAny(loc, "\r\n") {
			t.Errorf("%q leads to %q (%v)", path, loc, err)
		}
		if h.Get("Set-Cookie") != "" {
			t.Errorf("%q: a header was injected", path)
		}
	}
	// A request line that is not a request at all, and the odd ones.
	for _, raw := range []string{"GET * HTTP/1.1\r\nHost: console.lab.test\r\n\r\n", "OPTIONS * HTTP/1.1\r\nHost: console.lab.test\r\n\r\n"} {
		status, h, _ := r.plain(t, raw)
		if status != http.StatusPermanentRedirect || h.Get("Location") != "https://console.lab.test:"+r.port+"/" {
			t.Errorf("%q: %d %q", raw, status, h.Get("Location"))
		}
	}
}

func TestPlainHTTPWithAnOversizedOrBrokenHeadIsRefused(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	r := serve(t, s)
	const prefix = "GET / HTTP/1.1\r\nHost: console.lab.test\r\nX-Pad: "
	const end = "\r\n\r\n"
	head := prefix + strings.Repeat("a", maxPlainHead-len(prefix)-len(end))
	if status, _, _ := r.plain(t, head+end); status != http.StatusPermanentRedirect {
		t.Errorf("complete head at the size limit: got %d", status)
	}
	// The next head needs one byte beyond the limit. Send just the bytes
	// the listener may read and keep the write side open. It must refuse
	// immediately. Extra unread bytes can cause Windows to reset the socket
	// before the client sees the response.
	big := head + "a" + end
	wantBody := httpapi.RefusalPage(r.a.API.PublicURL)
	for name, raw := range map[string]string{
		"oversized":   big[:maxPlainHead],
		"not HTTP":    "\x01\x02\x03 this is not a request\r\n\r\n",
		"no version":  "GET /\r\n\r\n",
		"cut off":     "GET / HTTP/1.1\r\nHost: console.lab.test\r\n",
		"two Hosts":   "GET / HTTP/1.1\r\nHost: console.lab.test\r\nHost: evil.example\r\n\r\n",
		"bad Request": "GET / HTTP/1.1\r\nHost console.lab.test\r\n\r\n",
	} {
		conn, err := net.Dial("tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(clock.Real().Now().Add(10 * time.Second))
		_, _ = io.WriteString(conn, raw)
		if name == "cut off" {
			// Half-closing the sending side is what a client that gives up does.
			_ = conn.(*net.TCPConn).CloseWrite()
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Errorf("%s: no answer: %v", name, err)
			conn.Close()
			continue
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		conn.Close()
		if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
			t.Errorf("%s: %d Location %q", name, resp.StatusCode, resp.Header.Get("Location"))
		}
		if err != nil || !bytes.Equal(b, wantBody) {
			t.Errorf("%s: expected the complete refusal page, got %d bytes (read error: %v)", name, len(b), err)
		}
	}
}

func TestASilentOrSlowPlainClientDoesNotBlockTLSClients(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	r := serve(t, s)
	roots := x509.NewCertPool()
	roots.AddCert(r.a.CA.Certificate())
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	// One that never sends a byte, one that sends a fragment and stops, one that
	// sends the start of a TLS record and stops.
	for _, first := range []string{"", "GE", "\x16\x03\x01"} {
		c, err := net.Dial("tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
		if first != "" {
			_, _ = io.WriteString(c, first)
		}
	}
	for range 3 {
		if _, err := r.s.dial(r.addr, "console.lab.test", roots); err != nil {
			t.Fatalf("a TLS client was held up by clients that sent nothing: %v", err)
		}
	}
	if status, _, _ := r.plain(t, "GET / HTTP/1.1\r\nHost: console.lab.test\r\n\r\n"); status != http.StatusPermanentRedirect {
		t.Errorf("a redirect behind the stalled clients: %d", status)
	}
}

// What a TLS client sends reaches the TLS layer unchanged, however it is read.
func TestTLSBytesPassThroughTheSniffingConnectionUnchanged(t *testing.T) {
	t.Parallel()
	record := append([]byte{0x16, 0x03, 0x01, 0x00, 0x20}, bytes.Repeat([]byte{0xAB, 0xCD, 0x01}, 11)...)
	for _, chunk := range []int{1, 2, 5, 7, len(record)} {
		client, server := net.Pipe()
		l := &httpRedirector{refusal: []byte("x"), match: func(string) (string, bool) { return "", false }, denied: func(string, string, string) { t.Error("a TLS record was treated as HTTP") }}
		c := &sniffConn{Conn: server, l: l}
		go func() {
			for i := 0; i < len(record); i += chunk {
				_, _ = client.Write(record[i:min(i+chunk, len(record))])
			}
		}()
		got := make([]byte, 0, len(record))
		buf := make([]byte, 3)
		for len(got) < len(record) {
			n, err := c.Read(buf)
			got = append(got, buf[:n]...)
			if err != nil {
				t.Fatalf("chunk %d: %v", chunk, err)
			}
		}
		if !bytes.Equal(got, record) {
			t.Errorf("chunk %d: the bytes changed on the way", chunk)
		}
		client.Close()
		server.Close()
	}
}

func TestTLSClientsAreServedAsBefore(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	r := serve(t, s)
	roots := x509.NewCertPool()
	roots.AddCert(r.a.CA.Certificate())
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Time: s.clk.Now}}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest("GET", "https://"+r.addr+"/api/v1/health", nil)
	req.Host = "console.lab.test"
	resp, err := (&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("health over TLS: %d", resp.StatusCode)
	}
}

// ---- item 3 and 4: names, certificates, and the internal CA's limits ----

// testCA signs the managed leaves of these tests; it stands for a public CA.
type testCA struct {
	cert *x509.Certificate
	key  any
	pem  string
}

func newTestCA(t *testing.T, now time.Time) *testCA {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test public CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, pem: string(pki.EncodeCertificatesPEM(cert))}
}

// seedVersion stores a version of a managed certificate for names, valid from
// notBefore to notAfter, with its key in the vault, as issuance leaves them.
func seedVersion(t *testing.T, a *App, ca *testCA, names []string, notBefore, notAfter time.Time) string {
	t.Helper()
	ctx := context.Background()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	keyPEM, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	suffix := store.NewID("x")
	profile := store.CAProfile{ID: store.NewID("ca"), Name: "ca " + suffix, DirectoryURL: "https://ca.example/dir", Environment: store.EnvLab, Created: a.Service.Clock.Now()}
	if err := store.CreateCAProfile(ctx, a.DB.SQL(), profile); err != nil {
		t.Fatal(err)
	}
	cert := store.Certificate{ID: store.NewID("crt"), Name: "cert " + suffix, Names: names, CAProfileID: profile.ID, KeyPolicy: "ecdsa-p256", Environment: store.EnvLab, Created: a.Service.Clock.Now()}
	if err := store.CreateCertificate(ctx, a.DB.SQL(), cert); err != nil {
		t.Fatal(err)
	}
	order := store.NewID("ord")
	sid, err := a.Keys.Put(ctx, a.DB.SQL(), order, keystore.PurposeCertificateKey, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	fp := pki.Fingerprint(leaf)
	v := store.Version{ID: store.NewID("ver"), CertificateID: cert.ID, OrderID: order, LeafPEM: string(pki.EncodeCertificatesPEM(leaf)), ChainPEM: ca.pem,
		KeySecretID: sid, Fingerprint: fp, NotBefore: notBefore, NotAfter: notAfter, Serial: leaf.SerialNumber.Text(16), Created: a.Service.Clock.Now()}
	if err := store.CreateVersion(ctx, a.DB.SQL(), v); err != nil {
		t.Fatal(err)
	}
	return fp
}

// served is the leaf the console presents to a client that sends this name,
// observed over a real handshake without verifying it.
func served(t *testing.T, addr, sni string) *x509.Certificate {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12})
	if err == nil {
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0]
	}
	// Nothing here is trusted: a failed verification still says what was presented.
	var failed *tls.CertificateVerificationError
	if !errors.As(err, &failed) || len(failed.UnverifiedCertificates) == 0 {
		t.Fatalf("dial with SNI %q: %v", sni, err)
	}
	return failed.UnverifiedCertificates[0]
}

func TestTheConsolePresentsAManagedCertificateBySNIAndTheInternalCAOtherwise(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	// A name added after the CA was made: the internal CA cannot sign it.
	s.cfg.AllowedHosts = append(s.cfg.AllowedHosts, "console.example.org", "other.example.org")
	r := serve(t, s)
	a := r.a
	ctx := context.Background()
	now := s.clk.Now()
	ca := newTestCA(t, now)
	internal := current(t, a)

	// Before anything is paired: every name falls back, and the two that the
	// internal CA cannot sign have no certificate at all.
	byName := map[string]httpapi.ConsoleName{}
	for _, n := range a.ConsoleNames(ctx) {
		byName[n.Name] = n
	}
	for name, want := range map[string]string{"console.lab.test": httpapi.NameInternalCA, siteIPv4().String(): httpapi.NameInternalCA, "127.0.0.1": httpapi.NameInternalCA,
		"console.example.org": httpapi.NameNone, "other.example.org": httpapi.NameNone} {
		if byName[name].Certificate != want {
			t.Errorf("%s: %q, want %q", name, byName[name].Certificate, want)
		}
	}
	if !strings.Contains(byName["console.example.org"].Reason, "internal CA") {
		t.Errorf("reason %q", byName["console.example.org"].Reason)
	}

	// A managed certificate for console.example.org and a wildcard sibling.
	fp := seedVersion(t, a, ca, []string{"console.example.org", "*.sub.example.org"}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	host := consoleHost{a, a}
	if held, err := host.Held(ctx, fp); err != nil || !held {
		t.Fatalf("held: %v %v", held, err)
	}
	if err := host.Select(ctx, "console.example.org", fp); err != nil {
		t.Fatal(err)
	}
	if got := served(t, r.addr, "console.example.org"); pki.Fingerprint(got) != fp {
		t.Error("a managed certificate is not served for the name it was selected for")
	}
	// The wildcard covers one label; the same certificate serves it, because it
	// covers the name in the handshake.
	if got := served(t, r.addr, "x.sub.example.org"); pki.Fingerprint(got) != fp {
		t.Error("the wildcard did not serve one label below it")
	}
	if got := served(t, r.addr, "x.y.sub.example.org"); pki.Fingerprint(got) == fp {
		t.Error("the wildcard served two labels below it")
	}
	// Names the managed certificate does not cover, the address and a missing
	// name stay with the internal CA's certificate.
	for _, sni := range []string{"console.lab.test", "other.example.org", "unknown.example.net", ""} {
		if got := served(t, r.addr, sni); got.SerialNumber.Cmp(internal.SerialNumber) != 0 {
			t.Errorf("SNI %q: not the internal CA's certificate", sni)
		}
	}
	for _, addr := range []string{"127.0.0.1"} {
		conn, err := tls.Dial("tcp", r.addr, &tls.Config{ServerName: addr, RootCAs: func() *x509.CertPool { p := x509.NewCertPool(); p.AddCert(a.CA.Certificate()); return p }(), Time: s.clk.Now})
		if err != nil {
			t.Errorf("the address no longer verifies: %v", err)
			continue
		}
		conn.Close()
	}
	// The coverage view follows.
	byName = map[string]httpapi.ConsoleName{}
	for _, n := range a.ConsoleNames(ctx) {
		byName[n.Name] = n
	}
	if byName["console.example.org"].Certificate != httpapi.NameManaged || byName["console.example.org"].Fingerprint != fp ||
		byName["other.example.org"].Certificate != httpapi.NameNone || byName["console.lab.test"].Certificate != httpapi.NameInternalCA {
		t.Errorf("names: %+v", byName)
	}
	// The worker listener never takes the managed certificate: it asks the
	// internal certificate for its own, by the same function the server uses.
	if a.console.Load().Leaf.SerialNumber.Cmp(internal.SerialNumber) != 0 {
		t.Error("the internal certificate changed")
	}
}

func TestAManagedCertificateOutsideItsValidityIsNotServed(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	s.cfg.AllowedHosts = append(s.cfg.AllowedHosts, "console.example.org")
	r := serve(t, s)
	a := r.a
	ctx := context.Background()
	now := s.clk.Now()
	ca := newTestCA(t, now)
	fp := seedVersion(t, a, ca, []string{"console.example.org"}, now.Add(-time.Hour), now.Add(48*time.Hour))
	if err := (consoleHost{a, a}).Select(ctx, "console.example.org", fp); err != nil {
		t.Fatal(err)
	}
	if got := served(t, r.addr, "console.example.org"); pki.Fingerprint(got) != fp {
		t.Fatal("not served while valid")
	}
	// Past its end on the injected clock it is not served any more, and the name
	// is said to be without a certificate (the internal CA cannot sign it).
	s.clk.Advance(49 * time.Hour)
	if got := served(t, r.addr, "console.example.org"); pki.Fingerprint(got) == fp {
		t.Error("an expired managed certificate is served")
	}
	var n httpapi.ConsoleName
	for _, c := range a.ConsoleNames(ctx) {
		if c.Name == "console.example.org" {
			n = c
		}
	}
	if n.Certificate == httpapi.NameManaged || !strings.Contains(n.Reason, "ended") {
		t.Errorf("after the end: %+v", n)
	}
	// Before its start it is not served either.
	s.clk.Set(now.Add(-48 * time.Hour))
	if got := served(t, r.addr, "console.example.org"); pki.Fingerprint(got) == fp {
		t.Error("a managed certificate is served before its start")
	}
}

func TestAnEmptySelectionReturnsTheNameToTheInternalCA(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	s.cfg.AllowedHosts = append(s.cfg.AllowedHosts, "sub.console.lab.test")
	r := serve(t, s)
	a := r.a
	ctx := context.Background()
	now := s.clk.Now()
	ca := newTestCA(t, now)
	fp := seedVersion(t, a, ca, []string{"sub.console.lab.test"}, now.Add(-time.Hour), now.Add(48*time.Hour))
	h := consoleHost{a, a}
	if err := h.Select(ctx, "sub.console.lab.test", fp); err != nil {
		t.Fatal(err)
	}
	if got, _, err := h.Selected(ctx, "sub.console.lab.test"); err != nil || got != fp {
		t.Fatalf("selected %q %v", got, err)
	}
	if err := h.Select(ctx, "sub.console.lab.test", ""); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := h.Selected(ctx, "sub.console.lab.test"); got != "" {
		t.Errorf("still selected: %q", got)
	}
	if got := served(t, r.addr, "sub.console.lab.test"); pki.Fingerprint(got) == fp {
		t.Error("the returned name still gets the managed certificate")
	}
	// A version this server does not hold cannot be selected.
	if err := h.Select(ctx, "sub.console.lab.test", strings.Repeat("ab", 32)); err == nil {
		t.Error("a version that is not held was selected")
	}
}

// A name the internal CA cannot sign does not fail the renewal of the others,
// and is reported by name, with the next step, until a certificate covers it.
func TestANameTheInternalCACannotSignDoesNotFailTheRenewalOfTheOthers(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a0 := s.open()
	first, _ := ensure(t, a0)
	serial := current(t, a0).SerialNumber.String()
	a0.Close()
	_ = first
	s.cfg.AllowedHosts = append(s.cfg.AllowedHosts, "console.example.org")
	a := s.open()
	defer a.Close()
	ctx := context.Background()
	// Nothing to renew yet and nothing failed: the stored certificate still names exactly what the CA may sign.
	if _, issued := ensure(t, a); issued {
		t.Error("a certificate was reissued although only an unsignable name was added")
	}
	if current(t, a).SerialNumber.String() != serial {
		t.Error("the serving certificate changed")
	}
	// At the renewal date the others are renewed, and the renewal does not fail.
	s.clk.Set(current(t, a).NotAfter.Add(-30 * 24 * time.Hour))
	if _, err := a.refreshConsoleCertificate(ctx); err != nil {
		t.Fatalf("the renewal failed because of the name the CA cannot sign: %v", err)
	}
	renewed := current(t, a)
	if renewed.SerialNumber.String() == serial {
		t.Fatal("not renewed")
	}
	if renewed.VerifyHostname("console.lab.test") != nil || renewed.VerifyHostname(siteIPv4().String()) != nil || renewed.VerifyHostname("console.example.org") == nil {
		t.Errorf("the renewed certificate names %v %v", renewed.DNSNames, renewed.IPAddresses)
	}
	var names, certificate int
	var message string
	for _, al := range openAlerts(t, a) {
		switch al.Condition {
		case ConditionConsoleNames:
			names++
			message = al.Message
		case ConditionConsoleCertificate:
			certificate++
		}
	}
	if certificate != 0 || names != 1 {
		t.Fatalf("alerts: console_certificate %d, console_names %d", certificate, names)
	}
	if !strings.Contains(message, "console.example.org") || strings.Contains(message, "console.lab.test") || !strings.Contains(message, "vernimp_console") {
		t.Errorf("the alert does not name exactly that name and the next step: %q", message)
	}
	// Health says it too, to anyone.
	rec := get(a, "https://console.lab.test/api/v1/health", "console.lab.test", "application/json", "GET")
	if !strings.Contains(rec.Body.String(), `"consoleNamesWithoutCertificate":["console.example.org"]`) {
		t.Errorf("health: %s", rec.Body.String())
	}
	// A managed certificate that covers it ends it all.
	ca := newTestCA(t, s.clk.Now())
	fp := seedVersion(t, a, ca, []string{"console.example.org"}, s.clk.Now().Add(-time.Hour), s.clk.Now().Add(48*time.Hour))
	if err := (consoleHost{a, a}).Select(ctx, "console.example.org", fp); err != nil {
		t.Fatal(err)
	}
	for _, al := range openAlerts(t, a) {
		if al.Condition == ConditionConsoleNames {
			t.Errorf("the alert stays open: %q", al.Message)
		}
	}
	rec = get(a, "https://console.lab.test/api/v1/health", "console.lab.test", "application/json", "GET")
	if !strings.Contains(rec.Body.String(), `"consoleNamesWithoutCertificate":[]`) {
		t.Errorf("health after pairing: %s", rec.Body.String())
	}
}

func TestStartupSaysWhichNamesHaveNoCertificate(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	s.cfg.AllowedHosts = append(s.cfg.AllowedHosts, "console.example.org", "second.example.org")
	serve(t, s)
	logs := s.logs.String()
	if !strings.Contains(logs, "no certificate for these names") || !strings.Contains(logs, "console.example.org, second.example.org") {
		t.Errorf("start-up did not say which names have no certificate:\n%s", logs)
	}
}

func TestCAPermitsReadsNameConstraintsLikeAVerifier(t *testing.T) {
	t.Parallel()
	_, local, _ := net.ParseCIDR("192.0.2.0/24")
	ca := &x509.Certificate{PermittedDNSDomains: []string{"vernimp.invalid", "console.lab.test", ".only-below.test"}, PermittedIPRanges: []*net.IPNet{local}}
	for host, want := range map[string]bool{
		"console.lab.test": true, "a.console.lab.test": true, "Console.Lab.Test": true, "lab.test": false, "xconsole.lab.test": false,
		"only-below.test": false, "a.only-below.test": true, "console.example.org": false,
		"192.0.2.17": true, "198.51.100.1": false, "[192.0.2.28]": true,
	} {
		if got := caPermits(ca, host); got != want {
			t.Errorf("%s: %v, want %v", host, got, want)
		}
	}
	if !caPermits(&x509.Certificate{}, "anything.example") || !caPermits(&x509.Certificate{}, "198.51.100.4") {
		t.Error("an unconstrained CA is read as constrained")
	}
}

// The worker listener belongs to the workers' identity, not to browsers: it
// keeps the internal CA's certificate for every name, managed one or not.
func TestTheWorkerListenerNeverPresentsAManagedCertificate(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	s.cfg.AllowedHosts = append(s.cfg.AllowedHosts, "console.example.org")
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.WorkerListen = probe.Addr().String()
	probe.Close()
	a, err := New(t.Context(), s.cfg, Options{Clock: s.clk, Adapters: adapters.NewRegistry(hostagent.New()), WorkerAdapter: hostagent.Type,
		DNS: dnsprovider.NewRegistry(), Log: logging2(s), HostResolvers: func() []string { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	console, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, console) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	ca := newTestCA(t, s.clk.Now())
	fp := seedVersion(t, a, ca, []string{"console.example.org"}, s.clk.Now().Add(-time.Hour), s.clk.Now().Add(48*time.Hour))
	if err := (consoleHost{a, a}).Select(ctx, "console.example.org", fp); err != nil {
		t.Fatal(err)
	}
	if got := served(t, console.Addr().String(), "console.example.org"); pki.Fingerprint(got) != fp {
		t.Fatal("the console does not present the managed certificate")
	}
	internal := current(t, a)
	deadline := clock.Real().Now().Add(5 * time.Second)
	for {
		conn, err := tls.Dial("tcp", s.cfg.WorkerListen, &tls.Config{ServerName: "console.example.org", MinVersion: tls.VersionTLS12})
		var seen *x509.Certificate
		if err == nil {
			seen = conn.ConnectionState().PeerCertificates[0]
			conn.Close()
		} else if failed := new(tls.CertificateVerificationError); errors.As(err, &failed) {
			seen = failed.UnverifiedCertificates[0]
		}
		if seen != nil {
			if seen.SerialNumber.Cmp(internal.SerialNumber) != 0 {
				t.Fatal("the worker listener presented a certificate other than the internal CA's")
			}
			return
		}
		if !clock.Real().Now().Before(deadline) {
			t.Fatalf("the worker listener did not answer: %v", err)
		}
		_ = clock.Real().Sleep(ctx, 20*time.Millisecond)
	}
}
