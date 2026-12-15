package updates

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func holdService(t *testing.T) (*Service, *clock.Fake, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clk := clock.NewFake(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	state := filepath.Join(dir, "update")
	if err := os.Mkdir(state, 0o755); err != nil {
		t.Fatal(err)
	}
	return &Service{DB: db, Audit: audit.New(db, clk), Clock: clk, Dir: state, Repository: "example/repo", Version: "1.0.0"}, clk, state
}

func writeStatus(t *testing.T, dir, state, cause string) {
	t.Helper()
	raw, _ := json.Marshal(Status{State: state, Installed: "1.0.0", Cause: cause, ChangedAt: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)})
	if err := os.WriteFile(filepath.Join(dir, StatusFile), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func openAlerts(t *testing.T, s *Service) map[string]int {
	t.Helper()
	rows, err := s.DB.SQL().QueryContext(t.Context(), `SELECT condition, count(*) FROM alerts WHERE state='open' GROUP BY condition`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var c string
		var n int
		if err := rows.Scan(&c, &n); err != nil {
			t.Fatal(err)
		}
		out[c] = n
	}
	return out
}

func TestTheHoldIsVisibleInTheViewWithItsAgeAndEffects(t *testing.T) {
	t.Parallel()
	s, clk, dir := holdService(t)
	v, err := s.View(t.Context())
	if err != nil || v.Hold.Active || len(v.Hold.Effects) != 0 {
		t.Fatalf("%+v %v", v.Hold, err)
	}
	if err := os.WriteFile(filepath.Join(dir, HoldFile), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	since := clk.Now().Add(-30 * time.Minute)
	if err := os.Chtimes(filepath.Join(dir, HoldFile), since, since); err != nil {
		t.Fatal(err)
	}
	v, err = s.View(t.Context())
	if err != nil || !v.Hold.Active || !v.Hold.Since.Equal(since) {
		t.Fatalf("%+v %v", v.Hold, err)
	}
	if len(v.Hold.Effects) != 5 || v.Hold.Effects[len(v.Hold.Effects)-1] != "notification sends" {
		t.Fatalf("a plain hold stops notification sends too: %v", v.Hold.Effects)
	}
	// A hold that has outlived the hour lets notifications through, so that the
	// alert saying so reaches the operator; the view must say so.
	if HoldStuckNow(dir, clk.Now()) {
		t.Fatal("a hold of half an hour is not stuck")
	}
	stuck := clk.Now().Add(-90 * time.Minute)
	if err := os.Chtimes(filepath.Join(dir, HoldFile), stuck, stuck); err != nil {
		t.Fatal(err)
	}
	v, _ = s.View(t.Context())
	if !HoldStuckNow(dir, clk.Now()) || len(v.Hold.Effects) != 4 {
		t.Fatalf("notification sends are allowed once the hold is stuck: %v", v.Hold.Effects)
	}
	if err := os.Chtimes(filepath.Join(dir, HoldFile), since, since); err != nil {
		t.Fatal(err)
	}
	// A hold that retries a forward step lets notifications through so the
	// operator hears about it; the view must say so.
	writeStatus(t, dir, Installing, ForwardRetrying)
	v, _ = s.View(t.Context())
	if len(v.Hold.Effects) != 4 {
		t.Fatalf("notification sends are allowed during a forward retry: %v", v.Hold.Effects)
	}
	raw, _ := json.Marshal(v)
	var back map[string]any
	if json.Unmarshal(raw, &back) != nil || back["hold"] == nil {
		t.Fatalf("the hold is missing from the JSON: %s", raw)
	}
}

func TestAHoldLongerThanAnHourRaisesAnAlertAndClosesWithIt(t *testing.T) {
	t.Parallel()
	s, clk, dir := holdService(t)
	ctx := t.Context()
	hold := filepath.Join(dir, HoldFile)
	if err := os.WriteFile(hold, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	set := func(age time.Duration) {
		at := clk.Now().Add(-age)
		if err := os.Chtimes(hold, at, at); err != nil {
			t.Fatal(err)
		}
	}
	set(59 * time.Minute)
	if err := s.ObserveHold(ctx); err != nil || len(openAlerts(t, s)) != 0 {
		t.Fatalf("an alert inside the hour: %v %v", openAlerts(t, s), err)
	}
	set(61 * time.Minute)
	for range 3 {
		if err := s.ObserveHold(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := openAlerts(t, s); got[HoldStuck] != 1 || len(got) != 1 {
		t.Fatalf("one alert, however often it is observed: %v", got)
	}
	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	if err := s.ObserveHold(ctx); err != nil || len(openAlerts(t, s)) != 0 {
		t.Fatalf("the alert did not close with the hold: %v %v", openAlerts(t, s), err)
	}
}

func TestAForwardRetryRaisesItsAlertWhateverTheHoldAge(t *testing.T) {
	t.Parallel()
	s, _, dir := holdService(t)
	ctx := t.Context()
	if err := os.WriteFile(filepath.Join(dir, HoldFile), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	writeStatus(t, dir, Installing, ForwardRetrying)
	if err := s.ObserveHold(ctx); err != nil {
		t.Fatal(err)
	}
	if got := openAlerts(t, s); got[ForwardRetrying] != 1 || got[HoldStuck] != 0 {
		t.Fatalf("%v", got)
	}
	writeStatus(t, dir, Complete, "")
	if err := s.ObserveHold(ctx); err != nil || openAlerts(t, s)[ForwardRetrying] != 0 {
		t.Fatalf("the forward alert stayed open: %v %v", openAlerts(t, s), err)
	}
}

func TestObservingWithoutAnUpdaterDirectoryDoesNothing(t *testing.T) {
	t.Parallel()
	s, _, _ := holdService(t)
	s.Dir = ""
	if err := s.ObserveHold(t.Context()); err != nil || len(openAlerts(t, s)) != 0 {
		t.Fatal(err)
	}
}
