package updates

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func writeOutcome(t *testing.T, dir string, st Status) {
	t.Helper()
	st.Installed, st.ChangedAt = "1.0.0", time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, StatusFile), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidPreparedReleaseRaisesSignatureAlert(t *testing.T) {
	t.Parallel()
	s, _, dir := holdService(t)
	s.Source = &GitHub{trust: func() (Trust, error) { return Trust{}, ErrTrust }}
	c := &Candidate{Version: "1.2.3", ReleaseID: 7}
	writeOutcome(t, dir, Status{State: Prepared, RequestID: "update_prepared", Candidate: c})
	if err := s.RecordOutcome(t.Context()); err != nil {
		t.Fatal(err)
	}
	alerts := openAlerts(t, s)
	if alerts[SignatureTrustUnavailable] != 1 || alerts[UpdateFailed] != 0 {
		t.Fatalf("prepared release alerts: %v", alerts)
	}
}

func TestInstallSignatureRecheckRaisesBothAlerts(t *testing.T) {
	t.Parallel()
	s, _, dir := holdService(t)
	c := &Candidate{Version: "1.2.3", ReleaseID: 7}
	writeOutcome(t, dir, Status{State: Failed, RequestID: "update_install", Candidate: c, Cause: SignatureInvalid})
	for range 2 {
		if err := s.RecordOutcome(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	alerts := openAlerts(t, s)
	if alerts[SignatureInvalid] != 1 || alerts[UpdateFailed] != 1 {
		t.Fatalf("started install failure alerts: %v", alerts)
	}
}

func TestAnUpdateThatDidNotCompleteRaisesAnAlertUntilOneDoes(t *testing.T) {
	t.Parallel()
	s, _, dir := holdService(t)
	record := func(state, causeCode, request string) {
		t.Helper()
		writeOutcome(t, dir, Status{State: state, Cause: causeCode, RequestID: request, Candidate: &Candidate{Version: "1.2.3"}})
		for range 2 { // the record is read again and again
			if err := s.RecordOutcome(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	const first, second, third = "update_0123456789abcdef0123456789abcdef", "update_1123456789abcdef0123456789abcdef", "update_2123456789abcdef0123456789abcdef"
	record(Failed, "update_prepare_failed", first)
	if n := openAlerts(t, s)[UpdateFailed]; n != 0 {
		t.Fatalf("a failed preparation changed nothing: %d alerts", n)
	}
	record(Failed, "update_readiness_failed", second)
	var message string
	var occurrences int
	if err := s.DB.SQL().QueryRowContext(t.Context(), `SELECT message, occurrences FROM alerts WHERE condition=? AND state='open'`, UpdateFailed).Scan(&message, &occurrences); err != nil {
		t.Fatal(err)
	}
	if occurrences != 1 || !strings.Contains(message, "1.2.3") || strings.Contains(message, "The work failed") {
		t.Fatalf("%d %q", occurrences, message)
	}
	// A recovery that is still open on the same request keeps the one alert,
	// and its message says what happened last (review of M5-SP, finding 1).
	record(Recovery, "update_recovery_required", second)
	if n := openAlerts(t, s)[UpdateFailed]; n != 1 {
		t.Fatalf("%d alerts", n)
	}
	var updated string
	if err := s.DB.SQL().QueryRowContext(t.Context(), `SELECT message, occurrences FROM alerts WHERE condition=? AND state='open'`, UpdateFailed).Scan(&updated, &occurrences); err != nil {
		t.Fatal(err)
	}
	if updated == message || occurrences != 2 {
		t.Fatalf("the open alert was not updated to the later cause: %d %q", occurrences, updated)
	}
	// A recovery that ends forward changes the outcome of a request that was
	// already imported.
	record(Complete, "", second)
	if n := openAlerts(t, s)[UpdateFailed]; n != 0 {
		t.Fatalf("still open after the update completed: %d", n)
	}
	record(Recovery, "update_recovery_required", third)
	if n := openAlerts(t, s)[UpdateFailed]; n != 1 {
		t.Fatalf("a stuck update: %d alerts", n)
	}
}

func TestALaterSuccessfulCheckClosesTheCheckAlert(t *testing.T) {
	t.Parallel()
	s, clk, _ := holdService(t)
	var fail error
	s.Source = catalogFunc(releaseSource(&fail))
	s.CanCheck = func(context.Context) error { return nil }
	check := func(want int) {
		t.Helper()
		clk.Advance(2 * time.Hour)
		if err := s.Check(t.Context(), "admin", false); err != nil {
			t.Fatal(err)
		}
		if n := openAlerts(t, s)[CheckFailed]; n != want {
			t.Fatalf("%d open alerts, want %d", n, want)
		}
	}
	fail = errors.New("no route")
	check(1)
	check(1)
	fail = RateLimit{Wait: time.Minute}
	check(1)
	fail = nil
	check(0)
	fail = errors.New("no route")
	check(1)
}

func TestUnsetTimesAreNotInTheView(t *testing.T) {
	t.Parallel()
	s, _, dir := holdService(t)
	encoded := func() string {
		t.Helper()
		st, err := s.View(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	got := encoded()
	for _, key := range []string{"0001-01-01", `"changedAt"`, `"since"`, `"lastCheck"`, `"nextCheck"`} {
		if strings.Contains(got, key) {
			t.Errorf("%s in %s", key, got)
		}
	}
	writeStatus(t, dir, Failed, "update_readiness_failed")
	if got := encoded(); !strings.Contains(got, `"changedAt":"2026-01-01T12:00:00Z"`) {
		t.Errorf("a set time is missing: %s", got)
	}
}

func releaseSource(fail *error) func(context.Context, string, vault.Secret) (*Candidate, error) {
	return func(context.Context, string, vault.Secret) (*Candidate, error) { return nil, *fail }
}
