package monitor

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func testService(t *testing.T) (*Service, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "monitor.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	if err := store.CreateUser(t.Context(), db.SQL(), store.User{ID: "admin", Username: "admin", Role: "admin", Created: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	aud := audit.New(db, clk)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	v, err := vault.New(1, key)
	if err != nil {
		t.Fatal(err)
	}
	clear(key)
	keys := &keystore.Keystore{Vault: v, Clock: clk}
	eng := engine.New(db, clk, aud, slog.New(slog.DiscardHandler))
	eng.Concurrency = 1
	allowed, err := netguard.ParseAddressList([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	d := &discovery.Service{DB: db, Clock: clk, Audit: aud, Keys: keys, Engine: eng,
		Guard: &netguard.Guard{LoopbackForTests: true}, Allowlist: allowed}
	a := &approval.Service{DB: db, Clock: clk, Audit: aud}
	s := &Service{DB: db, Clock: clk, Audit: aud, Engine: eng, Discovery: d, Keys: keys, Approvals: a}
	eng.Register(Kind, s)
	return s, path
}

func newTestKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func makeCert(t *testing.T, template, parent *x509.Certificate, public crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func caCert(t *testing.T, now time.Time, serial int64, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key := newTestKey(t)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Monitor Test CA " + big.NewInt(serial).String()},
		NotBefore: now.Add(-365 * 24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	if parent == nil {
		parent, parentKey = tpl, key
	}
	return makeCert(t, tpl, parent, key.Public(), parentKey), key
}

func leafCert(t *testing.T, now, expires time.Time, names []string, serial int64, public crypto.PublicKey, parent *x509.Certificate, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: now.Add(-90 * 24 * time.Hour), NotAfter: expires, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	return makeCert(t, tpl, parent, public, signer)
}

func probeNow(t *testing.T, s *Service, id string) Endpoint {
	t.Helper()
	j, err := s.Queue(t.Context(), "test", id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Engine.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	done, err := s.Engine.Job(t.Context(), j.ID)
	if err != nil || done.State != engine.JobSucceeded {
		t.Fatalf("probe job state = %s, error = %v; %s", done.State, err, done.LastError)
	}
	e, err := s.Detail(t.Context(), id)
	if err != nil || e.Latest == nil {
		t.Fatalf("no live observation: %v", err)
	}
	return e
}

func checkFindings(t *testing.T, s *Service, id string, want ...string) {
	t.Helper()
	got, err := s.Findings(t.Context(), id)
	if err != nil || len(got) != len(want) {
		t.Fatalf("findings = %v, want %v; %v", got, want, err)
	}
	for i, code := range want {
		if got[i].Code != code {
			t.Errorf("finding %d = %s, want %s", i, got[i].Code, code)
		}
	}
}

func TestMonitorLiveFindingsRecoverAndRetainFingerprintHistory(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	ctx, now := t.Context(), s.Clock.Now()
	root, rootKey := caCert(t, now, 1, nil, nil)
	intermediate, interKey := caCert(t, now, 2, root, rootKey)
	key := newTestKey(t)
	const name = "printer.example"
	ca := store.CAProfile{ID: "test-root", Name: "Test trust", IssuerRootsPEM: string(pki.EncodeCertificatesPEM(root)), Environment: store.EnvLab, Created: now}
	if err := store.CreateCAProfile(ctx, s.DB.SQL(), ca); err != nil {
		t.Fatal(err)
	}
	cert := store.Certificate{ID: "other-cert", Name: "Held chain", CAProfileID: ca.ID, Environment: store.EnvLab, Created: now}
	if err := store.CreateCertificate(ctx, s.DB.SQL(), cert); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateVersion(ctx, s.DB.SQL(), store.Version{ID: "test-version", CertificateID: cert.ID, OrderID: "test-order",
		ChainPEM: string(pki.EncodeCertificatesPEM(intermediate)), Created: now}); err != nil {
		t.Fatal(err)
	}
	expired := leafCert(t, now, now.Add(-time.Hour), []string{"wrong.example"}, 3, key.Public(), intermediate, interKey)
	short := leafCert(t, now, now.Add(6*24*time.Hour), []string{name}, 4, key.Public(), intermediate, interKey)
	good := leafCert(t, now, now.Add(80*24*time.Hour), []string{name}, 5, key.Public(), intermediate, interKey)
	var served atomic.Pointer[tls.Certificate]
	served.Store(&tls.Certificate{Certificate: [][]byte{expired.Raw}, PrivateKey: key})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{GetCertificate: func(ch *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if ch.ServerName != name {
			return nil, errors.New("SNI is missing or incorrect")
		}
		return served.Load(), nil
	}}
	server.StartTLS()
	t.Cleanup(server.Close)
	e, err := s.Save(ctx, "test", "", EndpointInput{Address: server.Listener.Addr().String(), SNI: name}, "")
	if err != nil {
		t.Fatal(err)
	}
	if e.Latest != nil {
		t.Fatal("only a probe can create live evidence")
	}
	e = probeNow(t, s, e.ID)
	checkFindings(t, s, e.ID, cause.DiscoveryExpired, cause.DiscoveryNameMismatch)
	if e.Latest.Verified || e.Latest.Facts.ChainResult != tlsprobe.ChainExpired {
		t.Fatal("wrong proof or chain result for an expired certificate")
	}
	served.Store(&tls.Certificate{Certificate: [][]byte{short.Raw}, PrivateKey: key})
	e = probeNow(t, s, e.ID)
	checkFindings(t, s, e.ID, cause.DiscoveryChainIncomplete, cause.DiscoveryExpiring)
	if e.Latest.Completeness != "incomplete" || e.Latest.Facts.ChainResult != tlsprobe.ChainIncomplete {
		t.Fatal("missing served intermediate was not detected")
	}
	// The next look is at its end, however long the interval is.
	if _, err := s.DB.SQL().ExecContext(ctx, `UPDATE monitored_endpoints SET interval_seconds=?`, 30*24*3600); err != nil {
		t.Fatal(err)
	}
	e = probeNow(t, s, e.ID)
	if e.NextProbeAt.Before(short.NotAfter) || e.NextProbeAt.After(short.NotAfter.Add(24*time.Hour)) {
		t.Fatalf("it ends %v, the next look is %v", short.NotAfter, e.NextProbeAt)
	}
	var open int
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE object_id=? AND condition=?`, e.ID, cause.DiscoveryExpiring).Scan(&open); err != nil || open != 1 {
		t.Fatalf("expiry alert count = %d, err = %v", open, err)
	}
	served.Store(&tls.Certificate{Certificate: [][]byte{good.Raw, intermediate.Raw}, PrivateKey: key})
	e = probeNow(t, s, e.ID)
	checkFindings(t, s, e.ID)
	if e.Latest.Facts.ChainResult != tlsprobe.ChainOK || e.Latest.Completeness != "complete" || e.Latest.ChainPEM == "" {
		t.Fatal("chain evidence is missing")
	}
	history, err := s.History(ctx, e.ID, 0)
	if err != nil || len(history) != 3 || history[0].Fingerprint != pki.Fingerprint(good) || history[2].Fingerprint != pki.Fingerprint(expired) {
		t.Fatalf("unexpected fingerprint history (length %d): %v", len(history), err)
	}
	summaries, err := s.List(ctx)
	if err != nil || len(summaries) != 1 || summaries[0].LastStatus != "observed" || summaries[0].LastExpiry == "" {
		t.Fatalf("missing endpoint summary: %v %v", summaries, err)
	}
}

// Nothing answers while the certificate ends. "Expires soon" would be wrong then.
func TestCertificateEndsWhileTheServiceIsAway(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	ctx, now := t.Context(), s.Clock.Now()
	root, rootKey := caCert(t, now, 1, nil, nil)
	key := newTestKey(t)
	leaf := leafCert(t, now, now.Add(3*24*time.Hour), []string{"printer.example"}, 2, key.Public(), root, rootKey)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}}}
	server.StartTLS()
	defer server.Close()
	e, err := s.Save(ctx, "test", "", EndpointInput{Address: server.Listener.Addr().String(), SNI: "printer.example"}, "")
	if err != nil {
		t.Fatal(err)
	}
	probeNow(t, s, e.ID)
	checkFindings(t, s, e.ID, cause.DiscoveryChainUntrusted, cause.DiscoveryExpiring)
	server.Close()
	probeNow(t, s, e.ID)
	checkFindings(t, s, e.ID, cause.DeviceUnreachable, cause.DiscoveryChainUntrusted, cause.DiscoveryExpiring)
	s.Clock.(*clock.Fake).Set(leaf.NotAfter.Add(time.Hour))
	probeNow(t, s, e.ID)
	checkFindings(t, s, e.ID, cause.DeviceUnreachable, cause.DiscoveryChainUntrusted, cause.DiscoveryExpired)
}

// An endpoint is looked at when its certificate ends, also if an older version
// planned the next look for later. "Expires soon" becomes "expired", which is no
// resolution, whether the service answers or not.
func TestAlertFollowsTheEndOfTheCertificate(t *testing.T) {
	t.Parallel()
	for _, answers := range []bool{true, false} {
		t.Run(fmt.Sprintf("answers %v", answers), func(t *testing.T) {
			t.Parallel()
			s, _ := testService(t)
			ctx, now := t.Context(), s.Clock.Now()
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := s.DB.SQL().ExecContext(ctx, query, args...); err != nil {
					t.Fatal(err)
				}
			}
			n, err := notify.New(s.DB, s.Clock, s.Audit, nil, nil, "")
			if err != nil {
				t.Fatal(err)
			}
			s.Audit.Observe(n.Observe)
			exec(`INSERT INTO notification_channels(id,name,kind,settings) VALUES ('ch','Synthetic','webhook','{}')`)
			exec(`INSERT INTO notification_rules(id,name,spec,since_ms) VALUES ('rule','Every change','{"events":["failure","warning","resolved"],"delivery":"immediately"}',0)`)
			exec(`INSERT INTO notification_rule_channels(rule_id,channel_id) VALUES ('rule','ch')`)
			root, rootKey := caCert(t, now, 1, nil, nil)
			key := newTestKey(t)
			leaf := leafCert(t, now, now.Add(3*24*time.Hour), []string{"printer.example"}, 2, key.Public(), root, rootKey)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}}}
			server.StartTLS()
			t.Cleanup(server.Close)
			e, err := s.Save(ctx, "test", "", EndpointInput{Address: server.Listener.Addr().String(), SNI: "printer.example"}, "")
			if err != nil {
				t.Fatal(err)
			}
			probeNow(t, s, e.ID)
			exec(`UPDATE monitored_endpoints SET next_probe_ms=?`, store.Ms(leaf.NotAfter.Add(20*24*time.Hour)))
			if !answers {
				server.Close()
			}
			told := func(code string) (events string) {
				t.Helper()
				if err := s.DB.SQL().QueryRowContext(ctx, `SELECT coalesce(group_concat(event,' '),'') FROM (SELECT event FROM notification_outbox WHERE json_extract(payload,'$.cause.code')=? ORDER BY rowid)`, code).Scan(&events); err != nil {
					t.Fatal(err)
				}
				return events
			}
			look := func() {
				t.Helper()
				if err := s.Schedule(ctx); err != nil {
					t.Fatal(err)
				}
				if _, err := s.Engine.Tick(ctx); err != nil {
					t.Fatal(err)
				}
			}
			clk := s.Clock.(*clock.Fake)
			clk.Set(leaf.NotAfter.Add(-time.Minute))
			look()
			if told(cause.DiscoveryExpired) != "" || told(cause.DeviceUnreachable) != "" {
				t.Fatal("it was looked at before its certificate has ended")
			}
			clk.Set(leaf.NotAfter.Add(time.Minute))
			look()
			if got := told(cause.DiscoveryExpiring); got != "warning" {
				t.Errorf("about the coming end: %q, want one warning", got)
			}
			if got := told(cause.DiscoveryExpired); got != "failure" {
				t.Errorf("about the end: %q, want one failure", got)
			}
			var next int64
			if err := s.DB.SQL().QueryRowContext(ctx, `SELECT next_probe_ms FROM monitored_endpoints`).Scan(&next); err != nil || next <= store.Ms(clk.Now()) {
				t.Errorf("the next look is due at once: %d %v", next, err)
			}
		})
	}
}

func TestMonitoredSTARTTLSRefusalRetriesThenParks(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	ctx := t.Context()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err == nil {
			_, _ = conn.Write([]byte("-ERR TLS unavailable\r\n"))
			_ = conn.Close()
		}
	}()
	e, err := s.Save(ctx, "test", "", EndpointInput{Address: addr, Protocol: "pop3_starttls"}, "")
	if err != nil {
		t.Fatal(err)
	}
	e = probeNow(t, s, e.ID)
	<-done
	if e.Latest.Cause != cause.DiscoveryScanProtocol || e.Latest.Status != "unreachable" || e.Latest.Verified {
		t.Fatalf("STARTTLS refusal recorded incorrectly: %+v", e.Latest)
	}
	_ = listener.Close()
	clk := s.Clock.(*clock.Fake)
	for attempt := 2; attempt <= 3; attempt++ {
		clk.Set(*e.NextProbeAt)
		if err := s.Schedule(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Engine.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		e, err = s.Detail(ctx, e.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	if e.Latest.Cause != cause.DiscoveryScanUnreachable || e.Latest.Status != "needs_attention" ||
		e.NextProbeAt.Sub(clk.Now()) < 6*time.Hour {
		t.Fatalf("unreachable endpoint did not park at normal cadence: %+v", e)
	}
	checkFindings(t, s, e.ID, cause.DeviceUnreachable)
}

func createRequest(t *testing.T, s *Service, name, environment, endpoint string) (ManualCertificate, *x509.CertificateRequest) {
	t.Helper()
	c, err := s.CreateManual(t.Context(), "admin", ManualInput{Name: name, Names: []string{name}, KeyPolicy: pki.ECDSAP256,
		Environment: environment, EndpointID: endpoint})
	if err != nil || c.Pending == nil {
		t.Fatalf("create manual request: %v", err)
	}
	data, err := s.DownloadCSR(t.Context(), "admin", c.ID, c.Pending.ID)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("CSR is not PEM")
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := req.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	return c, req
}

func TestManualIssuerReturnsSeparateOrUnorderedCertificates(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	now := s.Clock.Now()
	req, csr := createRequest(t, s, "manual.example", store.EnvProduction, "")
	root, rootKey := caCert(t, now, 1, nil, nil)
	ca, key := caCert(t, now, 2, root, rootKey)
	leaf := leafCert(t, now, now.Add(time.Hour), csr.DNSNames, 3, csr.PublicKey, ca, key)
	other, _ := caCert(t, now, 4, nil, nil)
	pemOf := func(certs ...*x509.Certificate) string { return string(pki.EncodeCertificatesPEM(certs...)) }
	for _, bad := range []string{pemOf(root), pemOf(root, leaf), pemOf(leaf, ca, root, other), pemOf(root, ca, ca, leaf), pemOf(leaf, leaf, ca), pemOf(root, ca, leaf) + "extra"} {
		if _, err := signedBundle(bad); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted incomplete, unrelated, or duplicate input")
		}
	}
	v, err := s.Upload(t.Context(), "admin", req.ID, req.Pending.ID, pemOf(root, leaf, ca), true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.LatestVersion(t.Context(), s.DB.SQL(), req.ID)
	if err != nil || got.ChainPEM != pemOf(ca, root) || got.LeafPEM != pemOf(leaf) {
		t.Fatalf("incorrect stored chain: %v", err)
	}
	again, err := s.Upload(t.Context(), "admin", req.ID, req.Pending.ID, pemOf(leaf, ca, root), true)
	if err != nil || again != v {
		t.Fatal("reordering repeated the import", err)
	}
}

func TestManualUploadValidatesNamesKeyAndRefreshesCSR(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	ctx, now := t.Context(), s.Clock.Now()
	c, csr := createRequest(t, s, "manual.example", store.EnvProduction, "")
	root, key := caCert(t, now, 1, nil, nil)
	expiry := now.Add(31 * 24 * time.Hour)
	for _, tt := range []struct {
		public  crypto.PublicKey
		names   []string
		message string
	}{
		{csr.PublicKey, []string{"other.example"}, "names must match"},
		{newTestKey(t).Public(), csr.DNSNames, "does not match the request's private key"},
	} {
		bad := leafCert(t, now, expiry, tt.names, 2, tt.public, root, key)
		_, err := s.Upload(ctx, "admin", c.ID, c.Pending.ID, string(pki.EncodeCertificatesPEM(bad, root)), false)
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.message) {
			t.Fatalf("wrong validation result: %v", err)
		}
		if _, err := store.LatestVersion(ctx, s.DB.SQL(), c.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("rejected upload created a version")
		}
	}
	signed := leafCert(t, now, expiry, csr.DNSNames, 3, csr.PublicKey, root, key)
	chain := string(pki.EncodeCertificatesPEM(signed, root))
	version, err := s.Upload(ctx, "admin", c.ID, c.Pending.ID, chain, true)
	if err != nil || version.Fingerprint != pki.Fingerprint(signed) {
		t.Fatalf("valid upload failed: %#v %v", version, err)
	}
	replayed, err := s.Upload(ctx, "admin", c.ID, c.Pending.ID, chain, false)
	if err != nil || replayed != version {
		t.Fatalf("repeat upload = %v %v", replayed, err)
	}
	s.Clock.(*clock.Fake).Advance(24 * time.Hour)
	for range 2 {
		if err := s.Schedule(ctx); err != nil {
			t.Fatal(err)
		}
	}
	updated, err := s.Manual(ctx, c.ID)
	if err != nil || updated.Pending == nil || updated.Pending.ID == c.Pending.ID {
		t.Fatalf("replacement CSR not prepared: %#v %v", updated.Pending, err)
	}
	var requests, alerts int
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM manual_certificate_requests WHERE certificate_id=?`, c.ID).Scan(&requests); err != nil || requests != 2 {
		t.Fatalf("CSR count %d, err %v", requests, err)
	}
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE object_id=? AND condition=? AND state='open'`, c.ID, cause.ManualCSRReady).Scan(&alerts); err != nil || alerts != 1 {
		t.Fatalf("renewal reminder count %d, err %v", alerts, err)
	}
}

func TestExportKeyRequiresExactUnusedSingleUseApprovalAndRefusesMCP(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	ctx, now := t.Context(), s.Clock.Now()
	c, csr := createRequest(t, s, "export.example", store.EnvProduction, "")
	root, key := caCert(t, now, 1, nil, nil)
	leaf := leafCert(t, now, now.Add(90*24*time.Hour), csr.DNSNames, 2, csr.PublicKey, root, key)
	v, err := s.Upload(ctx, "admin", c.ID, c.Pending.ID, string(pki.EncodeCertificatesPEM(leaf, root)), true)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := store.GetVersion(ctx, s.DB.SQL(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	saved.ID, saved.OrderID = "another-version", "another-order"
	if err := store.CreateVersion(ctx, s.DB.SQL(), saved); err != nil {
		t.Fatal(err)
	}
	o := ExportOptions{Format: "key"}
	confirmed := func(ctx context.Context) (context.Context, error) { return ctx, nil }
	export := func(ctx context.Context) (Artifact, error) {
		return s.Export(ctx, "admin", c.ID, v.ID, o, vault.Secret{}, confirmed)
	}
	grant := func(ctx context.Context, version string) (approval.Approval, error) {
		return s.Approvals.Create(ctx, "admin", approval.CreateInput{Kind: approval.SingleUse, Action: approval.ActionExportKey,
			Objects: []approval.Ref{{Type: "certificate", ID: c.ID}, {Type: "version", ID: version}}})
	}
	require := func(ctx context.Context, want error) {
		t.Helper()
		got, err := export(ctx)
		if !errors.Is(err, want) || len(got.Data) != 0 {
			t.Fatalf("export error = %v, want %v", err, want)
		}
	}
	require(ctx, approval.ErrRequired)
	if _, err := grant(ctx, saved.ID); err != nil {
		t.Fatal(err)
	}
	require(ctx, approval.ErrRequired)
	if _, err := s.Approvals.Create(ctx, "admin", approval.CreateInput{Kind: approval.Standing, CertificateID: c.ID,
		Actions: []string{approval.ActionExportKey}}); !errors.Is(err, approval.ErrInvalid) {
		t.Fatalf("standing approval error = %v", err)
	}
	if _, err := s.Approvals.Create(ctx, "admin", approval.CreateInput{Kind: "enrollment_grant", Action: approval.ActionExportKey}); !errors.Is(err, approval.ErrInvalid) {
		t.Fatalf("enrollment grant error = %v", err)
	}
	if _, err := grant(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	mcp := approval.WithMCPToken(ctx, "test-token", "admin")
	require(mcp, approval.ErrExportKeyMCP)
	if _, err := grant(mcp, v.ID); !errors.Is(err, approval.ErrExportKeyMCP) {
		t.Fatalf("MCP grant error = %v", err)
	}
	if sc, err := s.ExportScope(ctx, s.DB.SQL(), c.ID, v.ID); err != nil {
		t.Fatal(err)
	} else if err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		_, err := s.Approvals.Admit(mcp, tx, sc, "admin", "download")
		return err
	}); !errors.Is(err, approval.ErrExportKeyMCP) {
		t.Fatalf("MCP gate error = %v", err)
	}
	out, err := export(ctx)
	if err != nil || !bytes.HasPrefix(out.Data, []byte("-----BEGIN PRIVATE KEY-----")) {
		t.Fatalf("approved export failed: %v", err)
	}
	out.Zero()
	require(ctx, approval.ErrRequired)
}

func TestLabPFXPasswordIsEphemeralAndConfirmationIsRequired(t *testing.T) {
	t.Parallel()
	s, path := testService(t)
	ctx, now := t.Context(), s.Clock.Now()
	c, csr := createRequest(t, s, "pfx.example", store.EnvLab, "")
	root, key := caCert(t, now, 1, nil, nil)
	s.Environments.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root)}
	leaf := leafCert(t, now, now.Add(90*24*time.Hour), csr.DNSNames, 2, csr.PublicKey, root, key)
	v, err := s.Upload(ctx, "admin", c.ID, c.Pending.ID, string(pki.EncodeCertificatesPEM(leaf, root)), false)
	if err != nil {
		t.Fatal(err)
	}
	refused := errors.New("password confirmation refused")
	o := ExportOptions{Format: "pfx"}
	noProof, err := s.Export(ctx, "admin", c.ID, v.ID, o, vault.Secret{}, func(ctx context.Context) (context.Context, error) { return ctx, refused })
	if !errors.Is(err, refused) || len(noProof.Data) != 0 {
		t.Fatalf("expected no bundle on failed re-authentication, got %v", err)
	}
	confirmed := func(ctx context.Context) (context.Context, error) { return ctx, nil }
	out, err := s.Export(ctx, "admin", c.ID, v.ID, o, vault.Secret{}, confirmed)
	if err != nil || out.GeneratedPassword.IsZero() {
		t.Fatalf("PFX download did not generate a password: %v", err)
	}
	defer out.Zero()
	decodedKey, decoded, err := pki.DecodePFX(out.Data, out.GeneratedPassword)
	if err != nil || pki.KeyMatchesCertificate(decodedKey, leaf) != nil || pki.Fingerprint(decoded.Leaf) != v.Fingerprint {
		t.Fatalf("PFX did not round-trip: %v", err)
	}
	custom := vault.SecretString("bundle-password-test-only-6c8c0SdA")
	defer custom.Zero()
	explicit, err := s.Export(ctx, "admin", c.ID, v.ID, ExportOptions{Format: "pfx", Legacy: true}, custom, confirmed)
	if err != nil || !explicit.GeneratedPassword.IsZero() {
		t.Fatalf("custom PFX password handling: %v", err)
	}
	defer explicit.Zero()
	if _, _, err := pki.DecodePFX(explicit.Data, custom); err != nil {
		t.Fatalf("explicit-legacy PFX did not round-trip: %v", err)
	}
	for _, filename := range []string{path, path + "-wal", path + "-shm"} {
		data, err := os.ReadFile(filename)
		if errors.Is(err, os.ErrNotExist) && filename != path {
			continue
		}
		if err != nil || bytes.Contains(data, out.GeneratedPassword.Reveal()) || bytes.Contains(data, custom.Reveal()) {
			t.Fatalf("password persisted, or database file was unreadable: %v", err)
		}
	}
}
