package installer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func tlsFixture(t *testing.T, now time.Time, host string) ([]byte, tls.Certificate, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require(t, err)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test root"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{host}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	require(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: leafKey}, digest(caDER)
}

func TestTLSReadinessPinsCAHostVersionAndNeverRedirects(t *testing.T) {
	t.Parallel()
	clk := fakeClock()
	const host = "console.example.invalid"
	ca, cert, print := tlsFixture(t, clk.Now(), host)
	var mode atomic.Int32
	var redirects atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			redirects.Add(1)
			w.WriteHeader(http.StatusTeapot)
			return
		}
		expected := net.JoinHostPort(host, strconv.Itoa(r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr).Port))
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/health" || r.Host != expected || r.TLS.ServerName != host {
			http.Error(w, "wrong readiness request", http.StatusBadRequest)
			return
		}
		report := map[string]any{"status": "ok", "version": testVersion, "internalCaFingerprint": print, "bootstrapRequired": mode.Load() != 5, "instanceId": "inst_example", "updatePending": mode.Load() == 7, "updateDrained": mode.Load() == 7}
		switch mode.Load() {
		case 1:
			report["version"] = "1.2.2"
		case 2:
			report["internalCaFingerprint"] = strings.Repeat("a", 64)
		case 3:
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		case 4:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 6:
			delete(report, "bootstrapRequired")
		}
		_ = json.NewEncoder(w).Encode(report)
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	s.Config.ErrorLog = slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)
	s.StartTLS()
	defer s.Close()
	a := Answers{Listen: s.Listener.Addr().String(), AllowedHosts: []string{host}}
	bootstrap, err := checkHealth(context.Background(), clk, a, ca, testVersion)
	require(t, err)
	if !bootstrap {
		t.Fatal("fresh instance should require bootstrap")
	}
	// The fingerprint a person compares in the browser is that of the
	// certificate this very connection was made with.
	if answer, err := verifiedHealth(context.Background(), clk, a, ca, testVersion); err != nil || answer.leaf != digest(cert.Certificate[0]) {
		t.Fatal("the served certificate was not reported", err)
	}
	mode.Store(5)
	bootstrap, err = checkHealth(context.Background(), clk, a, ca, testVersion)
	require(t, err)
	if bootstrap {
		t.Fatal("retained instance has an administrator")
	}
	other, _, _ := tlsFixture(t, clk.Now(), host)
	if _, err := checkHealth(context.Background(), clk, a, other, testVersion); err == nil {
		t.Fatal("accepted an unrelated CA")
	}
	wrong := a
	wrong.AllowedHosts = []string{"wrong.example.invalid"}
	if _, err := checkHealth(context.Background(), clk, wrong, ca, testVersion); err == nil {
		t.Fatal("accepted a wrong TLS name")
	}
	for _, m := range []int32{1, 2, 3, 4, 6} {
		mode.Store(m)
		if _, err := checkHealth(context.Background(), clk, a, ca, testVersion); err == nil {
			t.Errorf("accepted failure mode %d", m)
		}
	}
	mode.Store(7)
	if drained, err := checkUpdateHealth(t.Context(), clk, a, ca, testVersion, "inst_example", true); err != nil || !drained {
		t.Fatalf("pending installed identity did not prove drain: %v", err)
	}
	if _, err := checkUpdateHealth(t.Context(), clk, a, ca, testVersion, "inst_other", true); err == nil {
		t.Fatal("accepted another instance using the same CA")
	}
	if _, err := checkUpdateHealth(t.Context(), clk, a, ca, testVersion, "inst_example", false); err == nil {
		t.Fatal("accepted the wrong update mode")
	}
	if redirects.Load() != 0 {
		t.Fatal("followed a readiness redirect")
	}
}

// A managed certificate of another CA answers for a name paired to it. Readiness
// still has to be proven under the internal CA, by another allowed name.
func TestTLSReadinessAsksByANameTheInternalCASigns(t *testing.T) {
	t.Parallel()
	clk := fakeClock()
	const managed, signed = "public.example.invalid", "console.example.invalid"
	_, foreign, _ := tlsFixture(t, clk.Now(), managed)
	ca, internal, print := tlsFixture(t, clk.Now(), signed)
	var asked, requested []string
	var mutex sync.Mutex
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.Host)
		mutex.Lock()
		requested = append(requested, host+" over "+r.TLS.ServerName)
		mutex.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "version": testVersion, "internalCaFingerprint": print, "bootstrapRequired": false, "consoleNamesWithoutCertificate": []string{"nowhere.example.invalid"}})
	}))
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mutex.Lock()
		defer mutex.Unlock()
		asked = append(asked, hello.ServerName)
		if hello.ServerName == managed {
			return &foreign, nil
		}
		return &internal, nil
	}}
	s.Config.ErrorLog = slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)
	s.StartTLS()
	defer s.Close()
	a := Answers{Listen: s.Listener.Addr().String(), AllowedHosts: []string{managed, signed}}
	result, err := verifiedHealth(t.Context(), clk, a, ca, testVersion)
	require(t, err)
	mutex.Lock()
	// The request names the console as the handshake did, not by another entry.
	if !slices.Equal(requested, []string{signed + " over " + signed}) {
		t.Fatal(requested)
	}
	if !slices.Equal(asked, []string{managed, signed}) || !slices.Equal(result.ConsoleNamesWithoutCertificate, []string{"nowhere.example.invalid"}) {
		t.Fatal(asked, result.ConsoleNamesWithoutCertificate)
	}
	mutex.Unlock()
	if _, err := checkUpdateHealth(t.Context(), clk, a, ca, testVersion, "", false); err != nil {
		t.Fatal(err)
	}
	a.AllowedHosts = []string{managed}
	if _, err := checkHealth(t.Context(), clk, a, ca, testVersion); err == nil {
		t.Fatal("accepted a certificate the internal CA did not sign")
	}
}

// Only a certificate that does not verify moves readiness to the next name. Any
// other failure is the answer.
func TestTLSReadinessStopsAtAFailureThatIsNotTheCertificate(t *testing.T) {
	t.Parallel()
	clk := fakeClock()
	const broken, signed = "broken.example.invalid", "console.example.invalid"
	ca, internal, print := tlsFixture(t, clk.Now(), signed)
	var asked []string
	var mutex sync.Mutex
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "version": testVersion, "internalCaFingerprint": print, "bootstrapRequired": false})
	}))
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mutex.Lock()
		defer mutex.Unlock()
		asked = append(asked, hello.ServerName)
		if hello.ServerName == broken {
			return nil, errors.New("no handshake for this name")
		}
		return &internal, nil
	}}
	s.Config.ErrorLog = slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)
	s.StartTLS()
	defer s.Close()
	a := Answers{Listen: s.Listener.Addr().String(), AllowedHosts: []string{broken, signed}}
	if _, err := checkHealth(t.Context(), clk, a, ca, testVersion); err == nil {
		t.Fatal("moved on from a failure that was not a certificate")
	}
	mutex.Lock()
	defer mutex.Unlock()
	if !slices.Equal(asked, []string{broken}) {
		t.Fatal(asked)
	}
}

func TestAppInitReturnsPublicIdentityWithoutReissuingToken(t *testing.T) {
	t.Parallel()
	d := t.TempDir()
	cfg := app.Config{Listen: "127.0.0.1:8443", AllowedHosts: []string{"127.0.0.1"}, Database: filepath.Join(d, "init.db"), KEKFile: filepath.Join(d, "kek")}
	var first, second app.InitIdentity
	var out, journal bytes.Buffer
	clk := fakeClock()
	l := slog.New(slog.NewTextHandler(&journal, nil))
	options := app.InitOptions{Stdout: &out, Log: l, Clock: clk, Version: testVersion, Identity: &first, Euid: func() int { return -1 }}
	require(t, app.Init(context.Background(), cfg, options))
	if !instancePattern.MatchString(first.InstanceID) || len(first.CAPEM) == 0 {
		t.Fatal("init failed to return public identity")
	}
	const marker = "First-administrator token ("
	_, after, found := strings.Cut(out.String(), marker)
	if !found {
		t.Fatal("first initialization did not send a token to its terminal")
	}
	_, token, found := strings.Cut(after, "\n  ")
	token, rest, _ := strings.Cut(token, "\n")
	token = strings.TrimSpace(token)
	if !strings.Contains(rest, "  https://127.0.0.1:8443/#setup="+token+"\n") {
		t.Fatal("first initialization did not output the link that carries the token")
	}
	if !found || len(token) != 43 {
		t.Fatal("first initialization did not output a well-formed token")
	}
	if bytes.Contains(journal.Bytes(), []byte(token)) {
		t.Fatal("token leaked into the log")
	}
	for _, name := range []string{cfg.Database, cfg.KEKFile} {
		b, err := os.ReadFile(name)
		require(t, err)
		if bytes.Contains(b, []byte(token)) {
			t.Fatal("token leaked in plaintext into state")
		}
	}
	out.Reset()
	options.Identity = &second
	require(t, app.Init(context.Background(), cfg, options))
	if first.InstanceID != second.InstanceID || !bytes.Equal(first.CAPEM, second.CAPEM) || strings.Contains(out.String(), marker) {
		t.Fatal("resumed initialization changed identity or reissued a token")
	}
}

// The console asks people to compare its CA fingerprint with the one that
// status prints. Both show the digest of the same certificate, the console as
// upper-case pairs with colons (terminalForm in web/static/views-trust.js).
func TestStatusShowsTheFingerprintTheConsoleAsksFor(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require(t, err)
	now := fakeClock().Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test root"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require(t, err)
	cert, err := x509.ParseCertificate(der)
	require(t, err)
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	h.initialized.CAPEM = pki.EncodeCertificatesPEM(cert)
	require(t, h.write(caPath, h.initialized.CAPEM, 0o644, rootOwner))
	out, err := runHost(h, "", "status")
	require(t, err)
	_, shown, _ := strings.Cut(out, "CA fingerprint (SHA-256): ")
	shown, _, _ = strings.Cut(shown, "\n")
	if strings.ToLower(strings.ReplaceAll(shown, ":", "")) != pki.Fingerprint(cert) || strings.Count(shown, ":") != 31 || shown != strings.ToUpper(shown) {
		t.Fatalf("status shows %q for %s", shown, pki.Fingerprint(cert))
	}
}
