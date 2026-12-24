package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The binary's own wiring: configuration file, TLS listener, console files,
// bootstrap without the token in the log, and a clean stop.
func TestServerStartsServesAndStops(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := clock.Real().Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	write(t, filepath.Join(dir, "tls.crt"), certPEM)
	write(t, filepath.Join(dir, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "kek"), kek)
	const token = "CANARY-bootstrap-token-fedcba9876543210"
	write(t, filepath.Join(dir, "bootstrap"), []byte(token))
	write(t, filepath.Join(dir, "static", "index.html"), []byte("<!doctype html><title>console</title>"))
	write(t, filepath.Join(dir, "brand", "mark.svg"), []byte("<svg/>"))
	write(t, filepath.Join(dir, "brand", "_review", "draft.txt"), []byte("draft"))
	config, err := json.Marshal(map[string]any{
		"listen": "127.0.0.1:0", "tls_cert": "tls.crt", "tls_key": "tls.key", "database": "vernimp.db", "kek_file": "kek",
		"bootstrap_token_file": "bootstrap", "allowed_hosts": []string{"127.0.0.1"}, "static_dir": "static", "brand_dir": "brand",
	})
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "config.json"), config)
	dbfixture.Seed(t, filepath.Join(dir, "vernimp.db"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	var logs strings.Builder // read only after run returned
	go func() {
		done <- run(ctx, []string{"-config", filepath.Join(dir, "config.json")}, &logs, func(a net.Addr) { ready <- a })
	}()
	var address string
	select {
	case a := <-ready:
		address = a.String()
	case err := <-done:
		t.Fatalf("did not start: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true}, Timeout: 10 * time.Second}
	for path, want := range map[string]struct {
		status int
		body   string
	}{
		"/api/v1/health":           {200, `"status":"ok"`},
		"/api/v1/certificates":     {401, "sign in required"},
		"/api/v1/nothing":          {404, "not found"},
		"/":                        {200, "<title>console</title>"},
		"/brand/mark.svg":          {200, "<svg/>"},
		"/brand/_review/draft.txt": {404, ""},
		"/brand/":                  {404, ""},
	} {
		resp, err := client.Get("https://" + address + path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want.status || !strings.Contains(string(body), want.body) {
			t.Errorf("%s: %d %q", path, resp.StatusCode, body)
		}
		if resp.Header.Get("Content-Security-Policy") == "" {
			t.Errorf("%s: no Content-Security-Policy", path)
		}
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("stop: %v", err)
	}
	if strings.Contains(logs.String(), token) || !strings.Contains(logs.String(), "listening") {
		t.Errorf("logs: %s", logs.String())
	}
}

func TestIncompleteConfigurationIsRefused(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "config.json"), []byte(`{"listen":"127.0.0.1:0"}`))
	for _, args := range [][]string{nil, {"-config", filepath.Join(dir, "config.json")}, {"-config", filepath.Join(dir, "missing.json")}} {
		if err := run(context.Background(), args, io.Discard, nil); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

// A first start from nothing, through the binary's own entry points: init makes
// the key, the database, the CA and the console certificate and prints the CA
// fingerprint and a token; the server then starts on them with no hand-made
// file, the CA certificate downloaded from it matches the printed fingerprint,
// the console verifies against that CA, and the printed token makes the first
// administrator.
func TestInitThenFirstStartNeedsNoHandMadeFile(t *testing.T) {
	dir := t.TempDir()
	config, err := json.Marshal(map[string]any{
		"listen": "127.0.0.1:0", "database": "state/vernimp.db", "kek_file": "etc/kek", "allowed_hosts": []string{"127.0.0.1", "console.lab.test"}, "preparing_tenants": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "config.json"), config)
	args := []string{"-config", filepath.Join(dir, "config.json")}

	var stdout, logs strings.Builder
	if err := runInit(context.Background(), args, &stdout, &logs); err != nil {
		t.Fatalf("init: %v\n%s", err, stdout.String())
	}
	var fingerprint, token string
	for _, line := range strings.Split(stdout.String(), "\n") {
		switch {
		case strings.Count(line, ":") == 31 && strings.HasPrefix(line, "  "):
			fingerprint = strings.TrimSpace(line)
		case len(strings.TrimSpace(line)) == 43 && strings.HasPrefix(line, "  ") && !strings.Contains(strings.TrimSpace(line), " "):
			token = strings.TrimSpace(line)
		}
	}
	if fingerprint == "" || token == "" {
		t.Fatalf("init printed no fingerprint or token:\n%s", stdout.String())
	}
	if strings.Contains(logs.String(), token) || strings.Contains(logs.String(), fingerprint) {
		t.Errorf("the token or the fingerprint is in init's log:\n%s", logs.String())
	}
	if err := runInit(context.Background(), []string{"-config", filepath.Join(dir, "config.json"), "-allow-public-listen=false", "extra"}, io.Discard, io.Discard); err == nil {
		t.Error("init with a stray argument was accepted")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	var serverLogs strings.Builder
	go func() { done <- run(ctx, args, &serverLogs, func(a net.Addr) { ready <- a }) }()
	var address string
	select {
	case a := <-ready:
		address = a.String()
	case err := <-done:
		t.Fatalf("the server did not start after init: %v", err)
	}

	// What an operator does: trust the CA by its fingerprint, then use it. The
	// first request is made against the console's own certificate, which the test
	// reads from the installation the way the operator reads the terminal.
	leaf := readConsoleLeaf(t, filepath.Join(dir, "state", "vernimp.db"))
	first := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: leaf, ServerName: "127.0.0.1"}, DisableKeepAlives: true}, Timeout: 10 * time.Second}
	resp, err := first.Get("https://" + address + "/api/v1/internal-ca")
	if err != nil {
		t.Fatalf("download the CA: %v", err)
	}
	caPEM, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	block, _ := pem.Decode(caPEM)
	if resp.StatusCode != 200 || block == nil {
		t.Fatalf("the CA answer: %d %q", resp.StatusCode, caPEM)
	}
	sum := sha256.Sum256(block.Bytes)
	var colons []string
	for _, b := range sum {
		colons = append(colons, strings.ToUpper(hex.EncodeToString([]byte{b})))
	}
	if got := strings.Join(colons, ":"); got != fingerprint {
		t.Fatalf("the downloaded CA has fingerprint %s, init printed %s", got, fingerprint)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	for _, name := range []string{"127.0.0.1", "console.lab.test"} {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: name}, DisableKeepAlives: true}, Timeout: 10 * time.Second}
		resp, err := c.Get("https://" + address + "/api/v1/health")
		if err != nil {
			t.Fatalf("health as %s with only the CA trusted: %v", name, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(body), `"bootstrapRequired":true`) || !strings.Contains(string(body), `"preparingTenants":true`) || !strings.Contains(string(body), strings.ToLower(strings.ReplaceAll(fingerprint, ":", ""))) {
			t.Errorf("health as %s: %d %s", name, resp.StatusCode, body)
		}
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}, DisableKeepAlives: true}, Timeout: 10 * time.Second}
	body := strings.NewReader(`{"token":"` + token + `","username":"admin","password":"CANARY-first-password-77aa11"}`)
	req, err := http.NewRequest("POST", "https://"+address+"/api/v1/bootstrap", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Errorf("the printed token did not create the first administrator: %d", resp.StatusCode)
	}
	// Preparing for tenants ends with the first administrator.
	if resp, err = c.Get("https://" + address + "/api/v1/health"); err != nil {
		t.Fatal(err)
	}
	after, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(after), `"bootstrapRequired":false`) || strings.Contains(string(after), "preparingTenants") {
		t.Errorf("health with an administrator: %s", after)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("stop: %v", err)
	}
	for _, text := range []string{serverLogs.String(), logs.String()} {
		if strings.Contains(text, token) || strings.Contains(text, "PRIVATE KEY") {
			t.Errorf("a secret is in a log:\n%s", text)
		}
	}
}

// readConsoleLeaf returns a pool holding the console's current certificate.
func readConsoleLeaf(t *testing.T, database string) *x509.CertPool {
	t.Helper()
	db, err := store.Open(context.Background(), database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	row, err := store.GetConsoleCertificate(context.Background(), db.SQL())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(row.CertPEM)) {
		t.Fatal("no console certificate")
	}
	return pool
}

// `audit accept-head` is the way out of the audit-chain alert: it refuses to
// run without a configuration and, with nothing to accept, says so and changes
// nothing.
func TestAcceptHeadNeedsAConfigurationAndAnAlert(t *testing.T) {
	if err := runAcceptHead(context.Background(), nil, io.Discard, io.Discard); err == nil {
		t.Error("accept-head without -config was accepted")
	}
	dir := t.TempDir()
	config, err := json.Marshal(map[string]any{
		"listen": "127.0.0.1:0", "database": "state/vernimp.db", "kek_file": "etc/kek", "allowed_hosts": []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "config.json"), config)
	args := []string{"-config", filepath.Join(dir, "config.json")}
	if err := runInit(context.Background(), args, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	err = runAcceptHead(context.Background(), args, &out, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "no open alert") || out.Len() != 0 {
		t.Errorf("accept-head with no alert: %v %q", err, out.String())
	}
}

// The tests elsewhere build their own registries, so nothing but this test
// notices when the real server is built without a provider or an adapter it
// documents. (It was built without Cloudflare until this test existed.)
func TestAdminRecoverNeedsRootAndATerminal(t *testing.T) {
	dir := t.TempDir()
	var logs bytes.Buffer
	out, err := os.Create(filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	for _, args := range [][]string{nil, {"-config", filepath.Join(dir, "config.json"), "extra"}, {"-code", "x"}} {
		if err := runAdminRecover(args, out, &logs, clock.Real()); err == nil {
			t.Fatalf("%q was accepted", args)
		}
	}
	write(t, filepath.Join(dir, "config.json"), []byte(`{"listen":"127.0.0.1:0","tls_cert":"c","tls_key":"k","database":"vernimp.db","kek_file":"kek","allowed_hosts":["127.0.0.1"]}`))
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "kek"), kek)
	err = runAdminRecover([]string{"-config", filepath.Join(dir, "config.json")}, out, &logs, clock.Real())
	want := "terminal"
	if os.Geteuid() > 0 {
		want = "root"
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v, want a refusal naming %q", err, want)
	}
	if info, err := out.Stat(); err != nil || info.Size() != 0 {
		t.Fatal("a refused command wrote to standard output")
	}
	if _, err := os.Stat(filepath.Join(dir, "admin-recovery.json")); !os.IsNotExist(err) {
		t.Fatalf("a refused command left an order: %v", err)
	}
}

func TestTheServerIsBuiltWithWhatItDocuments(t *testing.T) {
	o := options(nil)
	for _, id := range []string{"cloudflare"} {
		def, err := o.DNS.Lookup(id)
		if err != nil {
			t.Errorf("the server is built without the DNS provider %q: %v", id, err)
			continue
		}
		if def.LabOnly {
			t.Errorf("the DNS provider %q is marked lab only", id)
		}
	}
	lab := 0
	for _, def := range o.DNS.Definitions() {
		if def.LabOnly {
			lab++
		}
	}
	if lab != 1 {
		t.Errorf("%d lab-only DNS providers, want the one of the lab CA", lab)
	}
	if _, err := o.Adapters.Get("fortios"); err != nil {
		t.Errorf("the server is built without the FortiOS adapter: %v", err)
	}
}

// Review of M3, finding 4. On the target the server reads its key from a
// credential path that exists only while the service runs, and accept-head runs
// with the service stopped. It reads the key where the unit reads it.
func TestAcceptHeadRunsOnTheInstalledLayout(t *testing.T) {
	dir := t.TempDir()
	config, err := json.Marshal(map[string]any{
		"listen": "127.0.0.1:0", "database": "state/vernimp.db", "allowed_hosts": []string{"127.0.0.1"},
		"kek_file": "run/credentials/vernimpd.service/kek", "kek_source_file": "etc/kek",
	})
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "config.json"), config)
	args := []string{"-config", filepath.Join(dir, "config.json")}
	if err := runInit(context.Background(), args, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "run")); err == nil {
		t.Fatal("init made the credential path, so this test proves nothing")
	}
	err = runAcceptHead(context.Background(), args, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "no open alert") {
		t.Fatalf("accept-head on the installed layout did not get as far as looking for the alert: %v", err)
	}
	if got := cliActor(); !strings.HasPrefix(got, "cli:") || strings.ContainsAny(got, " \t/") || len(got) > 140 {
		t.Errorf("the actor of a command is %q", got)
	}
}

// Review of M3, finding 10. A listen address that is not private or loopback is
// refused at every start, not only by init, unless the configuration says so.
func TestAPublicListenAddressIsRefusedAtStart(t *testing.T) {
	dir := t.TempDir()
	base := map[string]any{"listen": "127.0.0.1:0", "database": "state/vernimp.db", "kek_file": "etc/kek", "allowed_hosts": []string{"127.0.0.1"}}
	config, _ := json.Marshal(base)
	write(t, filepath.Join(dir, "config.json"), config)
	args := []string{"-config", filepath.Join(dir, "config.json")}
	if err := runInit(context.Background(), args, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, listen := range []string{":0", "0.0.0.0:0", "[::]:0", "8.8.8.8:8443"} {
		base["listen"] = listen
		config, _ = json.Marshal(base)
		write(t, filepath.Join(dir, "config.json"), config)
		err := run(context.Background(), args, io.Discard, func(net.Addr) { t.Errorf("the server listens on %s", listen) })
		if err == nil || !strings.Contains(err.Error(), "listen") {
			t.Errorf("listen %q at start: %v", listen, err)
		}
	}
}
