package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep/x509util"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/freeaddress"
)

func TestESTListenAddressIsChecked(t *testing.T) {
	base := Config{Listen: "10.0.0.10:8443", WorkerListen: "10.0.0.10:8444", HTTPValidationListen: "0.0.0.0:80"}
	for _, tc := range []struct {
		address string
		public  bool
		want    string
	}{
		{"", false, ""}, {"10.0.0.10:8445", false, ""}, {"203.0.113.10:8445", true, ""}, {"203.0.113.10:8445", false, "est_listen"}, {"8445", true, "est_listen"},
		{base.Listen, false, "listen and est_listen name the same address"}, {base.WorkerListen, false, "worker_listen and est_listen name the same address"},
		{base.HTTPValidationListen, true, "est_listen and http_validation_listen name the same address"},
	} {
		cfg := base
		cfg.ESTListen, cfg.AllowPublicListen = tc.address, tc.public
		if _, err := validationIndex(cfg, Options{}); (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %v", tc.address, err)
		}
	}
	for _, tc := range []struct{ listen, public, want string }{
		{"", "https://console.example.test:8443", ""}, {"10.0.0.10:8445", "", ""},
		{"10.0.0.10:8445", "https://console.example.test:8443", "https://console.example.test:8445"}, {"[::]:8445", "https://console.example.test", "https://console.example.test:8445"},
	} {
		if got := estOrigin(Config{ESTListen: tc.listen}, tc.public); got != tc.want {
			t.Errorf("address for %q and %q = %q, want %q", tc.listen, tc.public, got, tc.want)
		}
	}
}

// runEST opens the EST listener of a, as RunUntilReload does.
func runEST(t *testing.T, a *App) (stop func()) {
	t.Helper()
	_, err := a.refreshConsoleCertificate(t.Context())
	splitCheck(t, err)
	var requests *runtimeRequests
	if a.splitCells != nil {
		requests = &runtimeRequests{}
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); a.serveEST(ctx, requests) }()
	return func() { cancel(); <-done }
}

type estTestDevice struct {
	t    *testing.T
	a    *App
	name string
	key  *ecdsa.PrivateKey
	cert *tls.Certificate
}

func newESTDevice(t *testing.T, a *App, name string) *estTestDevice {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	splitCheck(t, err)
	return &estTestDevice{t: t, a: a, name: name, key: key}
}

// send posts a request to a profile and returns the certificate it gets.
func (d *estTestDevice) send(address, operation, secret string) (int, *x509.Certificate) {
	d.t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: d.name}, DNSNames: []string{d.name}}, d.key)
	splitCheck(d.t, err)
	r, err := http.NewRequestWithContext(d.t.Context(), http.MethodPost, address+"/"+operation, strings.NewReader(base64.StdEncoding.EncodeToString(der)))
	splitCheck(d.t, err)
	r.Header.Set("Content-Type", "application/pkcs10")
	if secret != "" {
		r.SetBasicAuth("", secret)
	}
	code, body := d.do(r)
	if code != http.StatusOK {
		return code, nil
	}
	return code, estTestCertificates(d.t, body)[0]
}

// transport trusts the internal CA and reaches the listener under the console's name.
func (d *estTestDevice) transport() *http.Transport {
	roots := x509.NewCertPool()
	roots.AddCert(d.a.CA.Certificate())
	config := &tls.Config{RootCAs: roots, Time: d.a.Service.Clock.Now}
	if d.cert != nil {
		config.Certificates = []tls.Certificate{*d.cert}
	}
	return &http.Transport{TLSClientConfig: config, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dialer net.Dialer
		for {
			c, err := dialer.DialContext(ctx, "tcp", d.a.Config.ESTListen)
			if err == nil || ctx.Err() != nil {
				return c, err
			}
			_ = clock.Real().Sleep(ctx, 5*time.Millisecond) // the listener is still opening
		}
	}}
}

func (d *estTestDevice) do(r *http.Request) (int, []byte) {
	d.t.Helper()
	transport := d.transport()
	transport.DisableKeepAlives = true
	resp, err := transport.RoundTrip(r)
	splitCheck(d.t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	splitCheck(d.t, err)
	return resp.StatusCode, body
}

func (d *estTestDevice) get(address string) (int, []byte) {
	d.t.Helper()
	r, err := http.NewRequestWithContext(d.t.Context(), http.MethodGet, address, nil)
	splitCheck(d.t, err)
	return d.do(r)
}

func estTestCertificates(t *testing.T, body []byte) []*x509.Certificate {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(string(body))
	splitCheck(t, err)
	message, err := pkcs7.Parse(der)
	splitCheck(t, err)
	return message.Certificates
}

// strongSwan reads the start of an answer, and the rest of it with one more read.
func TestAnESTAnswerArrivesInOneRecord(t *testing.T) {
	t.Parallel()
	s, opt := splitSite(t, 1)
	a, err := New(t.Context(), s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	_, err = a.refreshConsoleCertificate(t.Context())
	splitCheck(t, err)
	srv := a.estServer()
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "3000")
		_, _ = io.WriteString(w, strings.Repeat("x", 3000))
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.ServeTLS(l, "", "") }()
	defer func() { splitCheck(t, srv.Close()); <-done }()
	roots := x509.NewCertPool()
	roots.AddCert(a.CA.Certificate())
	c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "console.lab.test", Time: a.Service.Clock.Now})
	splitCheck(t, err)
	defer c.Close()
	_, err = io.WriteString(c, "GET / HTTP/1.1\r\nHost: console.lab.test\r\n\r\n")
	splitCheck(t, err)
	buf := make([]byte, 16<<10)
	n, err := c.Read(buf)
	splitCheck(t, err)
	if !strings.HasSuffix(string(buf[:n]), strings.Repeat("x", 3000)) {
		t.Fatalf("the first record ends after %d bytes", n)
	}
}

// A device puts the value of its connection into the request (RFC 7030, section
// 3.5). It is defined up to TLS 1.2, so a device that also speaks TLS 1.3 must
// not end up there.
func TestAnESTRequestCanNameItsConnection(t *testing.T) {
	t.Parallel()
	s, opt := splitSite(t, 2)
	s.cfg.PublicURL, s.cfg.ESTListen = "https://console.lab.test:8443", freeaddress.New(t)
	a, err := New(t.Context(), s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	defer runEST(t, a)()
	cell := a.splitCells[1]
	p, _, err := cell.Service.SCEP.CreateProfile(t.Context(), "admin", scep.ProfileInput{Name: "Bound EST", CAID: scepTestProfile(t, cell, "Bound", false).CAID,
		Settings: scep.Settings{Protocol: scep.ProtocolEST, ValidityDays: 30, Names: scep.Names{DNS: []string{"*.example.test"}}}})
	splitCheck(t, err)
	_, secret, err := cell.Service.SCEP.CreateChallenge(t.Context(), "admin", p.ID, nil, 2, 0)
	splitCheck(t, err)

	d := newESTDevice(t, a, "device.example.test")
	client := &http.Client{Transport: d.transport()}
	defer client.CloseIdleConnections()
	send := func(r *http.Request, err error) *http.Response {
		t.Helper()
		splitCheck(t, err)
		resp, err := client.Do(r)
		splitCheck(t, err)
		_, err = io.Copy(io.Discard, resp.Body)
		splitCheck(t, err)
		splitCheck(t, resp.Body.Close())
		return resp
	}
	state := send(http.NewRequestWithContext(t.Context(), http.MethodGet, p.URL+"/cacerts", nil)).TLS
	if state.Version != tls.VersionTLS12 || len(state.TLSUnique) == 0 {
		t.Fatalf("TLS %x with a value of %d bytes", state.Version, len(state.TLSUnique))
	}
	der, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{ChallengePassword: base64.StdEncoding.EncodeToString(state.TLSUnique),
		CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: d.name}, DNSNames: []string{d.name}}}, d.key)
	splitCheck(t, err)
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, p.URL+"/simpleenroll", strings.NewReader(base64.StdEncoding.EncodeToString(der)))
	splitCheck(t, err)
	r.Header.Set("Content-Type", "application/pkcs10")
	r.SetBasicAuth("", string(secret.Reveal()))
	if resp := send(r, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("simpleenroll = %d", resp.StatusCode)
	}
}

// The address selects the tenant, and neither a secret nor a certificate of
// another tenant works there. A restart between the issuance and the answer
// does not issue twice.
func TestESTStaysInItsTenant(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 3)
	s.cfg.PublicURL, s.cfg.ESTListen = "https://console.lab.test:8443", freeaddress.New(t)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	closed := false
	defer func() {
		if !closed {
			splitCheck(t, a.Close())
		}
	}()
	stop := runEST(t, a)
	defer func() { stop() }()
	type tenant struct {
		cell    *App
		profile scep.Profile
		secret  string
	}
	add := func(cell *App, name string) tenant {
		ca := scepTestProfile(t, cell, name, false).CAID
		p, _, err := cell.Service.SCEP.CreateProfile(ctx, "admin", scep.ProfileInput{Name: name + " EST", CAID: ca, Settings: scep.Settings{Protocol: scep.ProtocolEST,
			AllowRenewal: true, ValidityDays: 30, RenewalDays: 29, Names: scep.Names{DNS: []string{"*.example.test"}}}})
		splitCheck(t, err)
		_, secret, err := cell.Service.SCEP.CreateChallenge(ctx, "admin", p.ID, nil, 5, 0)
		splitCheck(t, err)
		return tenant{cell, p, string(secret.Reveal())}
	}
	first, second := add(a.splitCells[1], "First tenant"), add(a.splitCells[2], "Second tenant")
	_, port, err := net.SplitHostPort(s.cfg.ESTListen)
	splitCheck(t, err)
	if want := "https://console.lab.test:" + port + "/.well-known/est/" + first.profile.ID; first.profile.URL != want {
		t.Fatalf("address = %q, want %q", first.profile.URL, want)
	}
	d := newESTDevice(t, a, "device.example.test")
	if code, _ := d.send(second.profile.URL, "simpleenroll", first.secret); code != http.StatusUnauthorized {
		t.Fatalf("the secret of another tenant = %d", code)
	}
	code, cert := d.send(first.profile.URL, "simpleenroll", first.secret)
	if code != http.StatusOK || cert.Issuer.CommonName != "First tenant" {
		t.Fatalf("simpleenroll = %d", code)
	}

	stop()
	splitCheck(t, a.Close())
	closed = true
	a, err = New(ctx, s.cfg, opt)
	splitCheck(t, err)
	closed = false
	stop = runEST(t, a)
	d.a = a
	if code, again := d.send(first.profile.URL, "simpleenroll", first.secret); code != http.StatusOK || !again.Equal(cert) {
		t.Fatalf("a repetition after a restart = %d", code)
	}
	d.cert = &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: d.key}
	s.clk.Advance(48 * time.Hour)
	_, err = a.refreshConsoleCertificate(ctx)
	splitCheck(t, err)
	if code, _ := d.send(second.profile.URL, "simplereenroll", ""); code != http.StatusForbidden {
		t.Fatalf("the certificate of another tenant = %d", code)
	}
	if code, renewed := d.send(first.profile.URL, "simplereenroll", ""); code != http.StatusOK || renewed.Equal(cert) {
		t.Fatalf("simplereenroll = %d", code)
	}

	// The console asks for no client certificate and has no EST addresses.
	w := httptest.NewRecorder()
	a.API.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://"+a.API.AllowedHosts[0]+"/.well-known/est/"+first.profile.ID+"/cacerts", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("the console answers EST with %d", w.Code)
	}
	unknown, text := d.get(strings.Replace(first.profile.URL, first.profile.ID, "est_ffffffffffffffffffffffff", 1) + "/cacerts")
	if code, body := d.get(second.profile.URL + "/cacerts"); code != http.StatusOK || estTestCertificates(t, body)[0].Subject.CommonName != "Second tenant" {
		t.Fatalf("cacerts = %d", code)
	}
	splitCheck(t, stateCommit(ctx, a, "cell-002", "active", "suspended")())
	if code, body := d.get(second.profile.URL + "/cacerts"); code != http.StatusNotFound || code != unknown || string(body) != string(text) {
		t.Fatalf("a suspended tenant answers %d, an unknown address %d", code, unknown)
	}
	if code, _ := d.get("https://console.lab.test:8445/api/v1/session"); code != http.StatusNotFound {
		t.Fatalf("the EST listener answers the API with %d", code)
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, first.profile.URL+"/cacerts", nil)
	r.Host = "other.example.test"
	if code, _ := d.do(r); code != http.StatusMisdirectedRequest {
		t.Fatalf("another host name = %d", code)
	}
}

// One client in the network of the devices opens all connections it can get and
// sends nothing. Everyone else still gets an answer, and an alert tells about it.
func TestOneClientCannotCloseTheESTListener(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	cfg := s.cfg
	cfg.PublicURL, cfg.ESTListen = "https://console.lab.test:8443", freeaddress.New(t)
	a, err := New(t.Context(), cfg, constructionOptions(s))
	splitCheck(t, err)
	defer a.Close()
	defer runEST(t, a)()
	d := newESTDevice(t, a, "device.example.test")
	d.get("https://console.lab.test:8443/") // the listener is open

	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}
	var silent []net.Conn
	defer func() {
		for _, c := range silent {
			_ = c.Close()
		}
	}()
	for range 300 {
		c, err := dialer.DialContext(t.Context(), "tcp", cfg.ESTListen)
		splitCheck(t, err)
		silent = append(silent, c)
	}
	if code, _ := d.get("https://console.lab.test:8443/.well-known/est/est_ffffffffffffffffffffffff/cacerts"); code != http.StatusNotFound {
		t.Fatalf("another device gets %d", code)
	}
	wait := func(want bool, step time.Duration) {
		t.Helper()
		for t.Context().Err() == nil {
			open, err := store.HasOpenAlert(t.Context(), a.DB.SQL(), ConditionListenerFull)
			splitCheck(t, err)
			if open == want {
				return
			}
			s.clk.Advance(step)
			_ = clock.Real().Sleep(t.Context(), 5*time.Millisecond)
		}
	}
	wait(true, listenerRetry)
	wait(false, listenerQuiet)
}

func TestAnESTListenerWithoutItsPortIsAnAlertUntilItOpens(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	other, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	defer other.Close()
	cfg := s.cfg
	cfg.ESTListen = other.Addr().String()
	a, err := New(t.Context(), cfg, constructionOptions(s))
	splitCheck(t, err)
	defer a.Close()
	defer runEST(t, a)()
	wait := func(want bool) {
		t.Helper()
		for t.Context().Err() == nil {
			open, err := store.HasOpenAlert(t.Context(), a.DB.SQL(), ConditionESTListener)
			splitCheck(t, err)
			if open == want {
				return
			}
			s.clk.Advance(listenerRetry)
			_ = clock.Real().Sleep(t.Context(), 5*time.Millisecond)
		}
	}
	wait(true)
	splitCheck(t, other.Close())
	wait(false)
}
