package app

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/freeaddress"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestDeviceAttemptsByTenant(t *testing.T) {
	ctx := t.Context()
	site, opt := splitSite(t, 2)
	site.cfg.PublicURL = "https://console.example.test:8443"
	a, err := New(ctx, site.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	p := scepTestProfile(t, a.splitCells[0], "Printers", false)
	q := scepTestProfile(t, a.splitCells[1], "Scanners", false)
	const marker = "never-copy-this.example.test"
	console := a.API.Handler()
	send := func(h http.Handler, path, source string, status int) {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, "POST", "https://"+a.API.AllowedHosts[0]+path, strings.NewReader(marker))
		r.RemoteAddr = source + ":1200"
		r.SetBasicAuth(marker, marker)
		r.Header.Set("X-Forwarded-For", "192.0.2.99")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status || strings.Contains(w.Body.String(), marker) {
			t.Fatalf("unexpected device response %d", w.Code)
		}
	}
	send(console, "/scep/"+p.ID+"?operation="+marker, "192.0.2.1", 405)
	send(console, "/scep/"+q.ID+"?operation=PKIOperation", "192.0.2.2", 400)
	send(console, "/scep/"+marker+"?operation=GetCACaps", "192.0.2.3", 404)
	send(a.API.ESTHandler(), "/.well-known/est/"+marker+"/cacerts", "192.0.2.4", 404)
	send(a.API.ESTHandler(), "/"+marker, "192.0.2.5", 404)
	send(console, "/scep/"+p.ID+"/"+marker, "192.0.2.6", 404)
	send(a.API.ESTHandler(), "/.well-known/est/"+p.ID+"/cacerts", "192.0.2.7", 404)

	db := a.Platform.DB
	password := store.NewID("test")
	first := vault.SecretString(store.NewID("bootstrap") + store.NewID("test"))
	defer first.Zero()
	splitCheck(t, a.Auth.InstallBootstrap(ctx, first, time.Hour))
	admin, err := a.Auth.Bootstrap(ctx, first, "admin", vault.SecretString(password))
	splitCheck(t, err)
	splitCheck(t, store.CreateTenantMember(ctx, db.SQL(), store.TenantMember{UserID: admin.ID, Target: store.PlatformTarget, Role: "admin", Created: site.clk.Now()}))
	for _, role := range []string{"admin", "viewer"} {
		splitCheck(t, db.Tx(ctx, func(tx *sql.Tx) error {
			user := store.User{ID: store.NewID("usr"), Username: "device-" + role, Role: role, PasswordHash: admin.PasswordHash, Created: site.clk.Now()}
			if err := store.CreateUser(ctx, tx, user); err != nil {
				return err
			}
			return store.CreateTenantMember(ctx, tx, store.TenantMember{UserID: user.ID, Target: "cell-000", Role: role, Created: user.Created})
		}))
	}
	const root = "scep-profiles"
	for _, tc := range []struct {
		name, tenant, profile, other, hidden string
		want                                 []string
		platform                             bool
	}{
		{"device-admin", "cell-000", p.ID, q.ID, "192.0.2.2", []string{"192.0.2.1", "192.0.2.7"}, false},
		{"device-viewer", "cell-000", p.ID, q.ID, "192.0.2.2", []string{"192.0.2.1", "192.0.2.7"}, false},
		{"admin", "cell-001", q.ID, p.ID, "192.0.2.1", []string{"192.0.2.2"}, true},
	} {
		client, err := signInTo(ctx, a, tc.name, password, tc.tenant)
		splitCheck(t, err)
		call := tenantCaller(t, a, client.session)
		list := call(200, "GET", root, nil)
		history := call(200, "GET", root+"/"+tc.profile+"/requests", nil)
		call(404, "GET", root+"/"+tc.other+"/requests", nil)
		for _, out := range []map[string]any{list, history} {
			raw, err := json.Marshal(out)
			splitCheck(t, err)
			if strings.Contains(string(raw), marker) || strings.Contains(string(raw), tc.hidden) || strings.Contains(string(raw), "192.0.2.99") {
				t.Fatal("private text, a forwarded address or another tenant's attempt reached the API")
			}
			attempts, ok := out["attempts"].([]any)
			var seen []string
			for _, row := range attempts {
				attempt := row.(map[string]any)
				if attempt["profileId"] != tc.profile {
					t.Fatal("wrong profile for this tenant")
				}
				for _, item := range attempt["sources"].([]any) {
					seen = append(seen, item.(map[string]any)["source"].(string))
				}
			}
			slices.Sort(seen)
			if !ok || !slices.Equal(seen, tc.want) {
				t.Errorf("%s did not see exactly the attempts for its profile", tc.name)
			}
		}
		if len(history["requests"].([]any)) != 0 || history["unmatchedAttempts"] != nil {
			t.Error("early failures mixed into enrollment history")
		}
		unknown, present := list["unmatchedAttempts"].([]any)
		if present != tc.platform || tc.platform && len(unknown) != 2 {
			t.Errorf("%s sees %d unassigned groups, field present %v", tc.name, len(unknown), present)
		}
	}
	if strings.Contains(site.logs.String(), marker) {
		t.Error("client text reached the log")
	}
}

func TestDeviceAttemptsOnESTListener(t *testing.T) {
	site := newSeededSite(t)
	first := tokenLine.FindStringSubmatch(site.mustInit())[1]
	a := site.open()
	defer func() { splitCheck(t, a.Close()) }()
	// Combined installations need the same explicit setup as the dev server.
	splitCheck(t, a.Service.EnableSCEP("https://console.example.test", 0, nil, nil))
	a.API.SCEP = a.Service.SCEP
	_, err := a.refreshConsoleCertificate(t.Context())
	splitCheck(t, err)
	srv := a.estServer()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	closed := make(chan struct{}, 1)
	accepted := make(chan struct{}, 1)
	hook := srv.ConnState
	srv.ConnState = func(c net.Conn, state http.ConnState) {
		if hook != nil {
			hook(c, state)
		}
		if state == http.StateNew {
			select {
			case accepted <- struct{}{}:
			default:
			}
		}
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(l, "", "") }()
	defer func() {
		splitCheck(t, srv.Close())
		if err := <-done; err != http.ErrServerClosed {
			t.Error(err)
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(a.CA.Certificate())
	const marker = "never-copy-this.example.test"
	device := newESTDevice(t, a, marker)
	now := site.clk.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: device.name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, device.key.Public(), device.key)
	splitCheck(t, err)
	different := newESTDevice(t, a, "other.example.test")
	ctx, cancel := clock.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	waitClosed := func() {
		t.Helper()
		select {
		case <-closed:
		case <-ctx.Done():
			t.Fatal("listener did not close the connection")
		}
	}
	dial := func() net.Conn {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
		splitCheck(t, err)
		select {
		case <-accepted:
		case <-ctx.Done():
			c.Close()
			t.Fatal("listener did not accept the connection")
		}
		return c
	}
	dial().Close()
	waitClosed()
	reset := dial().(*net.TCPConn)
	splitCheck(t, reset.SetLinger(0))
	reset.Close()
	waitClosed()
	if len(a.API.Unmatched.Recent()) != 0 {
		t.Error("TCP probes appeared as TLS failures")
	}
	raw := dial()
	sawCertificate := false
	interrupted := tls.Client(raw, &tls.Config{RootCAs: roots, Time: site.clk.Now, ServerName: a.Config.AllowedHosts[0],
		VerifyConnection: func(cs tls.ConnectionState) error {
			sawCertificate = len(cs.PeerCertificates) != 0
			return raw.Close() // stop before the client finishes the handshake, without sending an alert
		}})
	if interrupted.HandshakeContext(ctx) == nil || !sawCertificate {
		t.Fatal("client did not stop after the server certificate")
	}
	raw.Close()
	waitClosed()
	if rows := a.API.Unmatched.Recent(); len(rows) != 1 || rows[0].Cause != "tls_closed" {
		t.Error("missing close after ClientHello")
	}
	plain := dial()
	_, err = io.WriteString(plain, "GET / HTTP/1.0\r\n\r\n")
	splitCheck(t, err)
	_, _ = io.Copy(io.Discard, plain)
	plain.Close()
	waitClosed()
	if rows := a.API.Unmatched.Recent(); len(rows) != 2 || rows[0].Cause != "plain_http" {
		t.Error("missing plain HTTP on EST port")
	}
	srv.ErrorLog.Print("http: Accept error: no local file handles")
	if !strings.Contains(site.logs.String(), "no local file handles") {
		t.Error("lost listener diagnostics")
	}
	for i, tc := range []struct {
		cause  string
		change func(*tls.Config)
	}{
		{"server_certificate", func(c *tls.Config) { c.RootCAs = x509.NewCertPool() }},
		{"client_key", func(c *tls.Config) {
			c.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: different.key}}
		}},
		{"tls_version", func(c *tls.Config) { c.MinVersion = tls.VersionTLS13 }},
		{"tls_cipher", func(c *tls.Config) { c.CipherSuites = []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA} }},
		{"tls_other", func(c *tls.Config) { c.NextProtos = []string{marker} }},
		{"", func(*tls.Config) {}},
	} {
		site.clk.Advance(time.Minute)
		config := &tls.Config{RootCAs: roots, Time: site.clk.Now, ServerName: a.Config.AllowedHosts[0]}
		tc.change(config)
		conn, err := (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", l.Addr().String())
		if conn != nil {
			conn.Close()
		}
		if (err == nil) != (tc.cause == "") {
			t.Fatalf("unexpected TLS result for %q", tc.cause)
		}
		waitClosed()
		rows := a.API.Unmatched.Recent()
		if len(rows) != min(i+3, 7) || tc.cause != "" && (rows[0].Cause != tc.cause || !rows[0].LastAt.Equal(site.clk.Now())) {
			t.Errorf("want %q, got %d causes", tc.cause, len(rows))
		}
		if tc.cause == "client_key" {
			fp := pki.Fingerprint(&x509.Certificate{Raw: der})
			if !a.API.Unmatched.FailedKeyProof(fp, site.clk.Now()) || a.API.Unmatched.FailedKeyProof(pki.Fingerprint(a.CA.Certificate()), site.clk.Now()) {
				t.Error("failed proof did not match just the presented certificate")
			}
			data, err := json.Marshal(rows)
			splitCheck(t, err)
			if strings.Contains(string(data), fp) {
				t.Error("the untrusted certificate fingerprint was exposed")
			}
		}
	}
	// With no separate tenants only an unrestricted administrator sees the
	// unassigned attempts. Exercise the console API even with no profiles.
	password := vault.SecretString(store.NewID("test"))
	defer password.Zero()
	admin, err := a.Auth.Bootstrap(t.Context(), vault.SecretString(first), "admin", password)
	splitCheck(t, err)
	_, err = a.Auth.CreateUser(t.Context(), admin.ID, "viewer", password, authz.Viewer)
	splitCheck(t, err)
	for _, name := range []string{"admin", "viewer"} {
		session, err := a.Auth.Login(t.Context(), name, password, "local-test")
		splitCheck(t, err)
		result := tenantCaller(t, a, session)(200, "GET", "scep-profiles", nil)
		rows, present := result["unmatchedAttempts"].([]any)
		if present != (name == "admin") || present && len(rows) != 7 {
			t.Errorf("%s sees %d unassigned groups, field present %v", name, len(rows), present)
		}
		data, err := json.Marshal(result)
		splitCheck(t, err)
		if strings.Contains(string(data), marker) || strings.Contains(site.logs.String(), marker) {
			t.Error("raw handshake data reached the API or debug log")
		}
	}
	a.API.Unmatched.Missing(site.clk.Now(), "127.0.0.1:8000", "est")
	// A second client at the same address can complete TLS with its own
	// self-signed certificate. It has not enrolled or renewed anything.
	config := &tls.Config{RootCAs: roots, Time: site.clk.Now, ServerName: a.Config.AllowedHosts[0],
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: device.key}}}
	conn, err := (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", l.Addr().String())
	splitCheck(t, err)
	conn.Close()
	waitClosed()
	if rows := a.API.Unmatched.Recent(); len(rows) != 8 {
		t.Error("a bare handshake with a self-signed certificate erased earlier failures")
	}
	// Closing an older keep-alive connection must not retire a newer failure.
	conn, err = (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", l.Addr().String())
	splitCheck(t, err)
	defer conn.Close()
	_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+a.Config.AllowedHosts[0]+"\r\n\r\n")
	splitCheck(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	splitCheck(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	a.API.Unmatched.Handshake(site.clk.Now(), "127.0.0.1:8001", "remote error: tls: bad certificate")
	conn.Close()
	waitClosed()
	if rows := a.API.Unmatched.Recent(); len(rows) != 8 || rows[0].Cause != "server_certificate" || rows[0].Count != 2 {
		t.Error("a request to an unknown address or closing the connection cleared handshake failures")
	}
}

func TestDeviceAttemptsClearAfterESTEnrollment(t *testing.T) {
	ctx := t.Context()
	site, opt := splitSite(t, 1)
	site.cfg.PublicURL, site.cfg.ESTListen = "https://"+site.cfg.AllowedHosts[0]+":8443", freeaddress.New(t)
	a, err := New(ctx, site.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	defer runEST(t, a)()
	cell := a.splitCells[0]
	p, _, err := cell.Service.SCEP.CreateProfile(ctx, "admin", scep.ProfileInput{Name: "Access points", CAID: scepTestProfile(t, cell, "Devices", false).CAID,
		Settings: scep.Settings{Protocol: scep.ProtocolEST, ValidityDays: 30, AllowRenewal: true, RenewalDays: 29, Names: scep.Names{DNS: []string{"*.example.test"}}}})
	splitCheck(t, err)
	d := newESTDevice(t, a, "ap.example.test")
	_, secret, err := cell.Service.SCEP.CreateChallenge(ctx, "admin", p.ID, []string{d.name}, 1, 0)
	splitCheck(t, err)
	defer secret.Zero()
	at := &a.API.Unmatched
	at.Missing(site.clk.Now(), "127.0.0.1:8000", scep.ProtocolEST)
	for _, peer := range []string{"192.0.2.1:8000", "127.0.0.1:8001"} {
		at.Handshake(site.clk.Now(), peer, "remote error: tls: bad certificate")
	}
	if code, _ := d.get(p.URL + "/cacerts"); code != http.StatusOK {
		t.Fatalf("cacerts returned %d", code)
	}
	if code, _ := d.send(p.URL, "simpleenroll", ""); code != http.StatusUnauthorized {
		t.Fatalf("expected a password challenge, got %d", code)
	}
	if rows := at.Recent(); len(rows) != 2 || rows[0].Count != 2 {
		t.Error("a public CA download or password challenge cleared handshake failures")
	}
	code, cert := d.send(p.URL, "simpleenroll", string(secret.Reveal()))
	if code != http.StatusOK || cert == nil {
		t.Fatalf("expected a certificate, got %d", code)
	}
	if rows := at.Recent(); len(rows) != 2 || rows[0].Cause != "server_certificate" || rows[0].Count != 1 ||
		rows[0].Sources[0].Source != "192.0.2.1" || rows[1].Cause != "address" {
		t.Error("certificate reply should clear only this source's handshake failures")
	}
	d.cert = &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: d.key}
	at.Handshake(site.clk.Now(), "127.0.0.1:8002", "remote error: tls: bad certificate")
	if code, _ := d.send(p.URL, "simplereenroll", ""); code != http.StatusForbidden || at.Recent()[0].Count != 2 {
		t.Fatalf("early renewal returned %d or cleared a failure", code)
	}
	site.clk.Advance(48 * time.Hour)
	_, err = a.refreshConsoleCertificate(ctx)
	splitCheck(t, err)
	if code, _ := d.send(p.URL, "simplereenroll", ""); code != http.StatusOK || at.Recent()[0].Count != 1 {
		t.Fatalf("renewal returned %d or left a failure", code)
	}
}
