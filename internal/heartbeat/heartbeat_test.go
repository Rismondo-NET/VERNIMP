package heartbeat

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestHeartbeatPrivateAnswerNeedsExplicitRange(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s := &Service{Clock: clock.Real(), Guard: &netguard.Guard{
		LoopbackForTests: true,
		Resolver:         heartbeatAnswers{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.99.0.5")},
	}}
	target := &url.URL{Scheme: "https", Host: "monitor.example.test"}
	if _, cause := s.ping(ctx, target, nil); cause != "heartbeat_policy_refused" {
		t.Fatalf("want private-address refusal, got %q", cause)
	}
	if _, cause := s.ping(ctx, target, []string{"10.99.0.5"}); cause != "heartbeat_connect_failed" {
		t.Fatalf("expected the explicit address to pass the policy, got %q", cause)
	}
}

type heartbeatAnswers []netip.Addr

func (r heartbeatAnswers) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r, nil
}

func TestHeartbeatSendsOnlyToPinnedOriginAndRecoversAfterFailure(t *testing.T) {
	var count atomic.Int32
	var state atomic.Int32
	var seen atomic.Value
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		seen.Store(r.URL.RequestURI())
		switch state.Load() {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("secret response with monitoring URL"))
		case 2:
			http.Redirect(w, r, "/wrong", http.StatusFound)
		case 3:
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer target.Close()

	ctx, clk := t.Context(), clock.NewFake(target.Certificate().NotBefore.Add(time.Hour))
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "status.db"))
	check(t, err)
	defer db.Close()
	var key [vault.KeySize]byte
	_, err = rand.Read(key[:])
	check(t, err)
	v, err := vault.New(1, key[:])
	clear(key[:])
	check(t, err)
	s := &Service{DB: db, Clock: clk, Guard: &netguard.Guard{LoopbackForTests: true},
		Keys: &keystore.Keystore{Vault: v, Clock: clk}, Audit: audit.New(db, clk)}
	s.roots = x509.NewCertPool()
	s.roots.AddCert(target.Certificate())
	healthy := func(context.Context) (bool, bool) { return true, true }
	unhealthy := func(context.Context) (bool, bool) { return false, true }

	check(t, s.Tick(ctx, healthy))
	if count.Load() != 0 {
		t.Fatal("disabled heartbeat sent a request")
	}
	settings := Settings{Enabled: true, IntervalMinutes: 1, FailureSuffix: "/fail"}
	tokenURL := target.URL + "/watch%2Flabel?token=redacted-test-value"
	secret := vault.SecretString(tokenURL)
	defer secret.Zero()
	check(t, s.Configure(ctx, "admin", settings, secret))
	check(t, s.Tick(ctx, healthy))
	success, err := s.Status(ctx)
	check(t, err)
	if success.Result != "healthy" || success.LastSuccess == nil || seen.Load() != "/watch%2Flabel?token=redacted-test-value" {
		t.Fatalf("unexpected success: %+v", success)
	}
	check(t, s.Tick(ctx, unhealthy))
	if count.Load() != 1 {
		t.Fatal("heartbeat sent before the next interval")
	}
	clk.Advance(time.Minute)
	check(t, s.Tick(ctx, unhealthy))
	got, err := s.Status(ctx)
	check(t, err)
	if got.Result != "failure_signalled" || !success.LastSuccess.Equal(*got.LastSuccess) ||
		seen.Load() != "/watch%2Flabel/fail?token=redacted-test-value" {
		t.Fatalf("unexpected failure signal: %+v", got)
	}
	state.Store(1)
	clk.Advance(time.Minute)
	check(t, s.Tick(ctx, healthy))
	got, err = s.Status(ctx)
	check(t, err)
	if got.Result != "rejected" || got.HTTPStatus != 503 || !success.LastSuccess.Equal(*got.LastSuccess) {
		t.Fatalf("receiver failure was lost: %+v", got)
	}
	state.Store(2)
	clk.Advance(time.Minute)
	check(t, s.Tick(ctx, healthy))
	got, err = s.Status(ctx)
	check(t, err)
	if got.Result != "rejected" || count.Load() != 4 {
		t.Fatalf("followed a redirect: %+v, %d requests", got, count.Load())
	}
	s.roots = nil
	clk.Advance(time.Minute)
	check(t, s.Tick(ctx, healthy))
	got, err = s.Status(ctx)
	check(t, err)
	if got.Result != "not_sent" || got.Cause != "heartbeat_tls_failed" || count.Load() != 4 {
		t.Fatalf("accepted untrusted TLS: %+v", got)
	}
	s.roots = x509.NewCertPool()
	s.roots.AddCert(target.Certificate())
	state.Store(0)
	clk.Advance(time.Minute)
	check(t, s.Tick(ctx, healthy))
	got, err = s.Status(ctx)
	check(t, err)
	if got.Result != "healthy" || !got.LastSuccess.After(*success.LastSuccess) {
		t.Fatalf("did not recover: %+v", got)
	}
	state.Store(3)
	clk.Advance(time.Minute)
	check(t, s.Tick(ctx, healthy))
	got, err = s.Status(ctx)
	check(t, err)
	if got.Result != "unknown" || got.Cause != "heartbeat_outcome_unknown" || count.Load() != 6 {
		t.Fatalf("did not distinguish a lost response: %+v", got)
	}
	target.Close()
	clk.Advance(time.Minute)
	check(t, s.Tick(ctx, healthy))
	got, err = s.Status(ctx)
	check(t, err)
	if got.Result != "not_sent" || got.Cause != "heartbeat_connect_failed" {
		t.Fatalf("target down: %+v", got)
	}
	data, err := json.Marshal(got)
	check(t, err)
	rows, err := s.Audit.Rows(ctx, 0, 20)
	check(t, err)
	auditData, err := json.Marshal(rows)
	check(t, err)
	if bytes.Contains(append(data, auditData...), []byte("redacted-test-value")) {
		t.Fatal("URL secret escaped into status or audit")
	}
	var raw string
	check(t, db.SQL().QueryRowContext(ctx, `SELECT CAST(ciphertext AS TEXT) FROM secrets`).Scan(&raw))
	if strings.Contains(raw, tokenURL) {
		t.Fatal("URL was stored in plaintext")
	}
}

func TestHeartbeatRejectsUnusableURLsAndSuffixes(t *testing.T) {
	for _, raw := range []string{"http://monitor.example/", "https://user@monitor.example/a", "https://monitor.example/a#b", "https:///bad", "https://test:99999"} {
		if _, err := parseURL(raw); err == nil || strings.Contains(err.Error(), raw) {
			t.Errorf("wrong validation for %q: %v", raw, err)
		}
	}
	if ValidFailureSuffix("//wrong.example") || ValidFailureSuffix("/../ping") || ValidFailureSuffix("/fail?status=down") {
		t.Fatal("allowed a suffix that can change the origin or parent path")
	}
}

type missingDNS struct{}

func (missingDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("synthetic DNS failure")
}

func TestHeartbeatNamesDNSFailureWithoutSending(t *testing.T) {
	s := &Service{Guard: &netguard.Guard{Resolver: missingDNS{}}}
	u, err := parseURL("https://monitor.example.test/ping")
	check(t, err)
	if code, cause := s.ping(t.Context(), u, nil); code != 0 || cause != "heartbeat_dns_failed" {
		t.Fatalf("DNS failure status %d, cause %q", code, cause)
	}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
