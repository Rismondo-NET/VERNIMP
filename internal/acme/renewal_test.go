package acme

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func TestRenewalRetryAfterBounds(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		value string
		want  time.Duration
	}{
		{"0", time.Minute}, {"1", time.Minute}, {"60", time.Minute}, {"90", 90 * time.Second},
		{"18446744073709551615", 24 * time.Hour}, {"172800", 24 * time.Hour},
		{now.Add(-time.Second).Format(http.TimeFormat), time.Minute},
		{now.Add(48 * time.Hour).Format(http.TimeFormat), 24 * time.Hour}, {"", 0}, {"never", 0},
	} {
		if got := renewalRetryAfter(tc.value, now); got != tc.want {
			t.Errorf("Retry-After %q: got %v, want %v", tc.value, got, tc.want)
		}
	}
}

func renewalFixture(t *testing.T, directory, roots string, aki []byte) (*Issuer, store.CAProfile, store.Version) {
	t.Helper()
	s, _ := recoveryIssuer(t, store.CAProfile{DirectoryURL: directory, TLSRootsPEM: roots})
	ctx := t.Context()
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), "ca")
	if err != nil {
		t.Fatal(err)
	}
	now := s.Clock.Now()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(128), AuthorityKeyId: aki,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour)}
	leaf.Raw, err = x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	v := store.Version{ID: "v", CertificateID: "cert", OrderID: "o", LeafPEM: string(pki.EncodeCertificatesPEM(leaf)),
		Created: now, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}
	if err := store.CreateVersion(ctx, s.DB.SQL(), v); err != nil {
		t.Fatal(err)
	}
	return s, ca, v
}

func TestRenewalIDRequiresIssuerKeyIdentifier(t *testing.T) {
	server := pebbletest.Start(t)
	s, ca, v := renewalFixture(t, server.DirectoryURL, server.TLSRootsPEM, nil)
	if id, err := renewalID(v); err == nil || id != "" {
		t.Errorf("missing authority key identifier produced %q, err=%v", id, err)
	}
	info, _ := s.readRenewalInfo(t.Context(), ca, v)
	if info.Problem != "ari_certificate_id_unavailable" || server.Requests(pebbletest.PathRenewalInfo) != 0 {
		t.Fatalf("queried ARI without a usable certificate identifier: %+v", info)
	}
}

func TestRenewalInfoRequiresOneBoundedWindow(t *testing.T) {
	server := pebbletest.Start(t)
	s, ca, v := renewalFixture(t, server.DirectoryURL, server.TLSRootsPEM, []byte{1, 2})
	start := v.NotAfter.Add(-30 * 24 * time.Hour).Truncate(time.Second)
	end := start.Add(time.Hour)
	body := fmt.Sprintf(`{"suggestedWindow":{"start":%q,"end":%q}}`, start.Format(time.RFC3339), end.Format(time.RFC3339))
	for label, response := range map[string]string{
		"trailing garbage": body + "!",
		"two objects":      body + body,
		"over limit":       body + strings.Repeat(" ", 64<<10),
		"equal bounds":     strings.Replace(body, end.Format(time.RFC3339), start.Format(time.RFC3339), 1),
		"after expiry":     strings.Replace(body, end.Format(time.RFC3339), v.NotAfter.Add(time.Hour).Format(time.RFC3339), 1),
	} {
		server.Inject(pebbletest.Fault{Path: pebbletest.PathRenewalInfo, Mode: pebbletest.RespondWith, Status: 200, Body: response})
		if got, _ := s.readRenewalInfo(t.Context(), ca, v); got.Problem != "ari_invalid_window" {
			t.Errorf("%s: accepted unexpected window %+v", label, got)
		}
	}
	server.Inject(pebbletest.Fault{Path: pebbletest.PathRenewalInfo, Mode: pebbletest.RespondWith, Status: 200, Body: body + "\n"})
	if got, _ := s.readRenewalInfo(t.Context(), ca, v); got.Problem != "" || !got.Start.Equal(start) || !got.End.Equal(end) {
		t.Errorf("rejected a valid response: %+v", got)
	}
	// One representable millisecond in the interval. Truncating start would
	// schedule the order before the CA's time.
	body = fmt.Sprintf(`{"suggestedWindow":{"start":%q,"end":%q}}`,
		start.Add(500*time.Microsecond).Format(time.RFC3339Nano), start.Add(1500*time.Microsecond).Format(time.RFC3339Nano))
	server.Inject(pebbletest.Fault{Path: pebbletest.PathRenewalInfo, Mode: pebbletest.RespondWith, Status: 200, Body: body})
	if err := s.RefreshRenewalInfo(t.Context(), ca, v); err != nil {
		t.Fatal(err)
	}
	if got, err := s.CachedRenewalInfo(t.Context(), v.ID); err != nil || !got.Pick.Equal(start.Add(time.Millisecond)) {
		t.Errorf("scheduled outside an ARI window with fractional milliseconds: %+v, %v", got, err)
	}
}

func TestInterruptedRenewalReadReturnsToPolling(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cancel() // interrupt the scheduler after it reserved the next poll
	}))
	defer server.Close()
	s, ca, v := renewalFixture(t, server.URL+"/dir", string(pki.EncodeCertificatesPEM(server.Certificate())), []byte{1})
	if err := s.RefreshRenewalInfo(ctx, ca, v); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected the scheduler to be stopped, got %v", err)
	}
	if wait := nextRenewalRead(t, s, v); wait != time.Minute {
		t.Errorf("an interrupted read held the next poll for %s", wait)
	}
	s.Clock.(*clock.Fake).Advance(time.Minute)
	if err := s.RefreshRenewalInfo(t.Context(), ca, v); err != nil {
		t.Fatal(err)
	}
	if got, err := s.CachedRenewalInfo(t.Context(), v.ID); err != nil || got.Problem != "ari_directory_unavailable" {
		t.Errorf("missing result on retry after interruption: %+v, %v", got, err)
	}
}

func nextRenewalRead(t *testing.T, s *Issuer, v store.Version) time.Duration {
	t.Helper()
	var next int64
	if err := s.DB.SQL().QueryRowContext(t.Context(), "SELECT next_read_ms FROM renewal_info WHERE version_id=?", v.ID).Scan(&next); err != nil {
		t.Fatal(err)
	}
	return time.Duration(next-store.Ms(s.Clock.Now())) * time.Millisecond
}

func TestRenewalTemporaryFailureBackoff(t *testing.T) {
	server := pebbletest.Start(t)
	s, ca, v := renewalFixture(t, server.DirectoryURL, server.TLSRootsPEM, []byte{1})
	clk := s.Clock.(*clock.Fake)
	ctx := t.Context()
	// A gateway suggesting an immediate retry on every 503 must not
	// defeat backoff, even when failures move between the two GETs.
	for i, tc := range []struct {
		path, hint string
		minWait    time.Duration
	}{
		{pebbletest.PathRenewalInfo, "", time.Minute},
		{pebbletest.PathRenewalInfo, "1", 4 * time.Minute},
		{pebbletest.PathDirectory, "1", 16 * time.Minute},
		{pebbletest.PathRenewalInfo, "1", 6 * time.Hour},
	} {
		server.Inject(pebbletest.Fault{Path: tc.path, Mode: pebbletest.RespondUnavailable, RetryAfter: tc.hint})
		if err := s.RefreshRenewalInfo(ctx, ca, v); err != nil {
			t.Fatal(err)
		}
		wait := nextRenewalRead(t, s, v)
		if wait < tc.minWait || wait >= tc.minWait+time.Minute {
			t.Fatalf("temporary failure %d: unexpected delay %v", i+1, wait)
		}
		clk.Advance(wait - time.Millisecond)
		if err := s.RefreshRenewalInfo(ctx, ca, v); err != nil || server.Requests(pebbletest.PathDirectory) != i+1 {
			t.Fatalf("poll ignored the deadline: %v", err)
		}
		clk.Advance(time.Millisecond)
	}
	server.Inject(pebbletest.Fault{Path: pebbletest.PathRenewalInfo, Mode: pebbletest.RespondRateLimited, RetryAfter: "7200"})
	if err := s.RefreshRenewalInfo(ctx, ca, v); err != nil || nextRenewalRead(t, s, v) != 2*time.Hour {
		t.Fatalf("ignored a CA-supplied retry interval: %v", err)
	}
}

func TestRenewalRetryAfterAndRecovery(t *testing.T) {
	server := pebbletest.Start(t)
	s, ca, v := renewalFixture(t, server.DirectoryURL, server.TLSRootsPEM, []byte{1})
	clk := s.Clock.(*clock.Fake)
	body := fmt.Sprintf(`{"suggestedWindow":{"start":%q,"end":%q}}`,
		v.NotAfter.Add(-24*time.Hour).Format(time.RFC3339), v.NotAfter.Format(time.RFC3339))
	for _, tc := range []struct {
		status     int
		hint, body string
		want       time.Duration
	}{
		{http.StatusServiceUnavailable, "7200", "{}", 2 * time.Hour},
		{http.StatusNotFound, "1", "{}", renewalPoll},
		{http.StatusOK, "1", "{}", renewalPoll}, // invalid renewal window
		{http.StatusOK, "1", body, time.Minute},
	} {
		server.Inject(pebbletest.Fault{Path: pebbletest.PathRenewalInfo, Mode: pebbletest.RespondWith, Status: tc.status, Body: tc.body, RetryAfter: tc.hint})
		if err := s.RefreshRenewalInfo(t.Context(), ca, v); err != nil {
			t.Fatal(err)
		}
		wait := nextRenewalRead(t, s, v)
		if wait != tc.want {
			t.Errorf("HTTP %d, Retry-After %s: next poll in %s, want %s", tc.status, tc.hint, wait, tc.want)
		}
		clk.Advance(wait)
	}
}

func TestRenewalDoesNotPollStaleSchedulerSnapshot(t *testing.T) {
	server := pebbletest.Start(t)
	s, ca, v := renewalFixture(t, server.DirectoryURL, server.TLSRootsPEM, []byte{1})
	ctx := t.Context()
	for _, mode := range []struct {
		label  string
		days   int
		paused bool
	}{{"manual override", 30, false}, {"paused", 0, true}, {"newer version", 0, false}} {
		if _, err := s.DB.SQL().ExecContext(ctx, "UPDATE certificates SET renew_before_days=?,paused=? WHERE id=?", mode.days, mode.paused, v.CertificateID); err != nil {
			t.Fatal(err)
		}
		if mode.days == 0 && !mode.paused {
			later := v
			later.ID, later.OrderID = "later", "replacement"
			if err := store.CreateVersion(ctx, s.DB.SQL(), later); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.RefreshRenewalInfo(ctx, ca, v); err != nil || server.Requests(pebbletest.PathDirectory) != 0 {
			t.Fatalf("ARI polled a changed certificate with %s: %v", mode.label, err)
		}
	}
}

func TestRenewalPollRecoversTheSamePickAfterDirectoryOutage(t *testing.T) {
	server := pebbletest.Start(t)
	s, ca, v := renewalFixture(t, server.DirectoryURL, server.TLSRootsPEM, []byte{1})
	clk := s.Clock.(*clock.Fake)
	ctx := t.Context()
	start := clk.Now().Add(60 * 24 * time.Hour)
	body := fmt.Sprintf(`{"suggestedWindow":{"start":%q,"end":%q}}`, start.Format(time.RFC3339), start.Add(time.Hour).Format(time.RFC3339))
	var pick time.Time
	for i := range 4 {
		if i%2 == 0 {
			server.Inject(pebbletest.Fault{Path: pebbletest.PathRenewalInfo, Mode: pebbletest.RespondWith, Status: 200, Body: body})
		} else {
			server.Inject(pebbletest.Fault{Path: pebbletest.PathDirectory, Mode: pebbletest.RespondUnavailable})
		}
		if err := s.RefreshRenewalInfo(ctx, ca, v); err != nil {
			t.Fatal(err)
		}
		info, err := s.CachedRenewalInfo(ctx, v.ID)
		if err != nil || info.Pick.IsZero() || (i > 0 && !pick.Equal(info.Pick)) {
			t.Fatalf("poll %d changed the pick: %+v, %v", i, info, err)
		}
		pick = info.Pick
		wait := nextRenewalRead(t, s, v)
		if i%2 == 0 {
			if info.Problem != "" || wait != 24*time.Hour {
				t.Fatalf("successful read left a problem or short retry: %+v, %v", info, wait)
			}
		} else if info.Problem != "ari_directory_unavailable" || wait < time.Minute || wait >= 2*time.Minute {
			t.Fatalf("first failure should retry promptly: %+v, %v", info, wait)
		}
		clk.Advance(wait)
	}
}

// What the scheduler asks before it reserves a read agrees with the reservation.
func TestRenewalInfoDueAgreesWithTheReservation(t *testing.T) {
	server := pebbletest.Start(t)
	s, ca, v := renewalFixture(t, server.DirectoryURL, server.TLSRootsPEM, []byte{1})
	ctx, now := t.Context(), s.Clock.Now()
	latest := renewalPoll + ClockStepTolerance
	for _, tc := range []struct {
		next time.Duration
		due  bool
	}{{-time.Hour, true}, {0, true}, {time.Millisecond, false}, {latest, false}, {latest + time.Millisecond, true}} {
		if _, err := s.DB.SQL().ExecContext(ctx, `INSERT INTO renewal_info(version_id,next_read_ms) VALUES(?1,?2)
			ON CONFLICT DO UPDATE SET next_read_ms=?2`, v.ID, store.Ms(now.Add(tc.next))); err != nil {
			t.Fatal(err)
		}
		due, err := s.RenewalInfoDue(ctx, v.ID)
		if err != nil || due != tc.due {
			t.Errorf("next read in %s: due %t, %v", tc.next, due, err)
		}
		before := server.Requests(pebbletest.PathDirectory)
		if err := s.RefreshRenewalInfo(ctx, ca, v); err != nil {
			t.Fatal(err)
		}
		if read := server.Requests(pebbletest.PathDirectory) > before; read != tc.due {
			t.Errorf("next read in %s: read %t", tc.next, read)
		}
	}
	if _, err := s.DB.SQL().ExecContext(ctx, `DELETE FROM renewal_info`); err != nil {
		t.Fatal(err)
	}
	if due, err := s.RenewalInfoDue(ctx, v.ID); err != nil || !due {
		t.Errorf("never read: due %t, %v", due, err)
	}
}
