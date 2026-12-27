package updates

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func legacyPrepare(t *testing.T, s *Service, target string) {
	t.Helper()
	// The v0.1.6 daemon recorded the request and its target in SQLite, but
	// a retained reinstall removed both the inbox entry and root status.
	if _, err := s.DB.SQL().ExecContext(t.Context(), `UPDATE platform_updates SET request_id='update_old',request_action='prepare',request_ms=? WHERE one=1`, store.Ms(s.Clock.Now())); err != nil {
		t.Fatal(err)
	}
	if err := s.Audit.Append(t.Context(), audit.Event{Actor: "admin", Action: "update.prepare_requested", ObjectType: "system", ObjectID: object, Detail: map[string]any{
		"request_id": "update_old", "version": target, "release_id": 17,
	}}); err != nil {
		t.Fatal(err)
	}
}

func countEvent(t *testing.T, s *Service, action, actor string) int {
	t.Helper()
	var count int
	if err := s.DB.SQL().QueryRowContext(t.Context(), `SELECT count(*) FROM audit_log WHERE action=? AND actor=? AND json_extract(detail,'$.request_id')='update_old'`, "update."+action, actor).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestRetainedReinstallResolvesLegacyPrepare(t *testing.T) {
	t.Parallel()
	for _, current := range []string{"0.1.17", "0.1.18", "0.1.18-dev." + "0123456789abcdef0123456789abcdef01234567"} {
		t.Run(current, func(t *testing.T) {
			old, clk, dir := holdService(t)
			old.Version = "0.1.6"
			inbox := filepath.Join(dir, Inbox)
			if err := os.Mkdir(inbox, 0700); err != nil {
				t.Fatal(err)
			}
			legacyPrepare(t, old, "0.1.17")
			if err := Queue(inbox, "", Request{ID: "update_old", Action: "prepare", Version: "0.1.17", ReleaseID: 17}); err != nil {
				t.Fatal(err)
			}
			before, err := old.View(t.Context())
			if err != nil || before.State != Preparing {
				t.Fatalf("queued request: %+v %v", before, err)
			}
			// Old Prepare failed before the retained install. The installer
			// removes the status and recreates an empty inbox.
			writeOutcome(t, dir, Status{RequestID: "update_old", State: Failed, Installed: "0.1.6", Cause: "update_prepare_failed", ChangedAt: clk.Now()})
			for _, name := range []string{filepath.Join(inbox, RequestFile), filepath.Join(dir, StatusFile)} {
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
			clk.Advance(2 * time.Minute)
			if err := old.DB.Close(); err != nil {
				t.Fatal(err)
			}
			retained, err := store.Open(t.Context(), filepath.Join(filepath.Dir(dir), "test.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { retained.Close() })
			restarted := &Service{DB: retained, Audit: audit.New(retained, clk), Version: current, Dir: dir, Clock: clk}
			if err := restarted.RecordOutcome(t.Context()); err != nil {
				t.Fatal(err)
			}
			observed := clk.Now()
			clk.Advance(11 * time.Minute)
			for range 2 {
				v, err := restarted.View(t.Context())
				if err != nil || v.State != InstalledOutside || v.Installed != current || !v.ChangedAt.Equal(observed) || v.Cause != "" || v.RequestID != "update_old" {
					t.Fatalf("restarted view: %+v %v", v, err)
				}
			}
			if got := countEvent(t, restarted, "installed_outside_console", "system:update"); got != 1 {
				t.Fatalf("recorded %d installations", got)
			}
		})
	}
}

func TestStatusReadDefersToActiveRootInstall(t *testing.T) {
	t.Parallel()
	s, clk, dir := holdService(t)
	s.Version = "0.1.17"
	legacyPrepare(t, s, "0.1.17")
	root := Status{RequestID: "update_other", State: Installing, Installed: "0.1.6", ChangedAt: clk.Now()}
	writeOutcome(t, dir, root)
	v, err := s.View(t.Context())
	if err != nil || v.State != Installing || v.RequestID != root.RequestID || countEvent(t, s, "installed_outside_console", "system:update") != 0 {
		t.Fatalf("managed installation lost its root status: %+v %v", v, err)
	}
	if err := os.Remove(filepath.Join(dir, StatusFile)); err != nil {
		t.Fatal(err)
	}
	v, err = s.View(t.Context())
	if err != nil || v.State != InstalledOutside || countEvent(t, s, "installed_outside_console", "system:update") != 1 {
		t.Fatalf("status read did not reconcile: %+v %v", v, err)
	}
}

func TestUnansweredPrepareRequiresAnEmptyInboxAndCanBeDismissed(t *testing.T) {
	t.Parallel()
	s, clk, dir := holdService(t)
	s.Version = "0.1.16"
	inbox := filepath.Join(dir, Inbox)
	if err := os.Mkdir(inbox, 0700); err != nil {
		t.Fatal(err)
	}
	legacyPrepare(t, s, "0.1.17")
	if err := Queue(inbox, "", Request{ID: "update_old", Action: "prepare", Version: "0.1.17", ReleaseID: 17}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(11 * time.Minute)
	v, err := s.View(t.Context())
	if err != nil || v.State != Preparing || slices.Contains(v.Actions, "dismiss") {
		t.Fatalf("request remains queued: %+v %v", v, err)
	}
	if err := os.Remove(filepath.Join(inbox, RequestFile)); err != nil {
		t.Fatal(err)
	}
	v, err = s.View(t.Context())
	if err != nil || v.State != Unconfirmed || v.Cause != RequestLost || v.Installed != "0.1.16" || !slices.Contains(v.Actions, "dismiss") {
		t.Fatalf("unanswered missing request: %+v %v", v, err)
	}
	if err := s.Dismiss(t.Context(), "admin", "update_another"); !errors.Is(err, ErrStale) {
		t.Fatalf("dismissed a different request: %v", err)
	}
	if err := s.Dismiss(t.Context(), "admin", v.RequestID); err != nil {
		t.Fatal(err)
	}
	if err := s.Dismiss(t.Context(), "admin", v.RequestID); !errors.Is(err, ErrStale) {
		t.Fatalf("dismissed twice: %v", err)
	}
	v, err = s.View(t.Context())
	if err != nil || v.RequestID != "" || v.Cause != "" || slices.Contains(v.Actions, "dismiss") {
		t.Fatalf("stale request survived dismissal: %+v %v", v, err)
	}
	if got := countEvent(t, s, "dismissed", "admin"); got != 1 {
		t.Fatalf("recorded %d dismissals", got)
	}
}

func TestUnansweredRequestAfterClockCorrection(t *testing.T) {
	t.Parallel()
	s, clk, dir := holdService(t)
	s.Version = "0.1.16"
	inbox := filepath.Join(dir, Inbox)
	if err := os.Mkdir(inbox, 0700); err != nil {
		t.Fatal(err)
	}
	legacyPrepare(t, s, "0.1.17")
	if err := Queue(inbox, "", Request{ID: "update_old", Action: "prepare", Version: "0.1.17", ReleaseID: 17}); err != nil {
		t.Fatal(err)
	}
	clk.StepBack(48 * time.Hour)
	if v, err := s.View(t.Context()); err != nil || v.State != Preparing {
		t.Fatalf("queued request: %+v %v", v, err)
	}
	if err := os.Remove(filepath.Join(inbox, RequestFile)); err != nil {
		t.Fatal(err)
	}
	if v, err := s.View(t.Context()); err != nil || v.State != Unconfirmed || !slices.Contains(v.Actions, "dismiss") {
		t.Fatalf("lost request waiting for the old clock: %+v %v", v, err)
	}
}

// The backup of an update holds its open request. After a way back with it,
// nobody works on that request, and the next update can start at once.
func TestARestoredRequestIsOver(t *testing.T) {
	t.Parallel()
	s, _, dir := holdService(t)
	s.Version = "0.1.16"
	inbox := filepath.Join(dir, Inbox)
	if err := os.Mkdir(inbox, 0700); err != nil {
		t.Fatal(err)
	}
	restored := func() {
		t.Helper()
		if err := s.Audit.Append(t.Context(), audit.Event{Actor: "system:restore", Action: "backup.restored", ObjectType: "instance", ObjectID: "i"}); err != nil {
			t.Fatal(err)
		}
	}
	restored() // one before the request says nothing
	legacyPrepare(t, s, "0.1.17")
	v, err := s.View(t.Context())
	if err != nil || v.State != Preparing || v.RequestID == "" {
		t.Fatalf("a new request: %+v %v", v, err)
	}
	restored()
	// One that waits for the updater, or that it works on, is not over.
	if err := Queue(inbox, "", Request{ID: "update_old", Action: "prepare", Version: "0.1.17", ReleaseID: 17}); err != nil {
		t.Fatal(err)
	}
	if v, err = s.View(t.Context()); err != nil || v.State != Preparing {
		t.Fatalf("a queued request: %+v %v", v, err)
	}
	if err := os.Remove(filepath.Join(inbox, RequestFile)); err != nil {
		t.Fatal(err)
	}
	writeOutcome(t, dir, Status{RequestID: v.RequestID, State: Installing, Installed: "0.1.16", ChangedAt: s.Clock.Now()})
	if v, err = s.View(t.Context()); err != nil || v.State != Installing {
		t.Fatalf("a running update: %+v %v", v, err)
	}
	if err := os.Remove(filepath.Join(dir, StatusFile)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if v, err = s.View(t.Context()); err != nil || v.RequestID != "" || v.State != Ready || v.Cause != "" {
			t.Fatalf("a request from before the restore: %+v %v", v, err)
		}
	}
	if got := countEvent(t, s, "cleared_after_restore", "system:update"); got != 1 {
		t.Fatalf("recorded %d times", got)
	}
}

func TestCheckingAgainClearsUnconfirmedRequest(t *testing.T) {
	t.Parallel()
	s, clk, _ := holdService(t)
	s.Source = catalogFunc(func(context.Context, string, vault.Secret) (*Candidate, error) { return nil, nil })
	s.CanCheck = func(context.Context) error { return nil }
	legacyPrepare(t, s, "1.2.3")
	clk.Advance(11 * time.Minute)
	v, err := s.View(t.Context())
	if err != nil || v.State != Unconfirmed {
		t.Fatalf("unanswered request: %+v %v", v, err)
	}
	if err := s.Check(t.Context(), "admin", false); err != nil {
		t.Fatal(err)
	}
	v, err = s.View(t.Context())
	if err != nil || v.State != Current || v.Cause != "" || v.RequestID != "" {
		t.Fatalf("check retained stale failure: %+v %v", v, err)
	}
	if got := countEvent(t, s, "unconfirmed_cleared", "admin"); got != 1 {
		t.Fatalf("recorded %d check reconciliations", got)
	}
}

func TestCheckingAgainClearsAcknowledgedFailureAtSameTime(t *testing.T) {
	t.Parallel()
	s, clk, dir := holdService(t)
	s.Source = catalogFunc(func(context.Context, string, vault.Secret) (*Candidate, error) { return nil, nil })
	s.CanCheck = func(context.Context) error { return nil }
	legacyPrepare(t, s, "1.2.3")
	root := Status{RequestID: "update_old", State: Failed, Installed: s.Version, Cause: "update_prepare_failed", ChangedAt: clk.Now()}
	writeOutcome(t, dir, root)
	v, err := s.View(t.Context())
	if err != nil || v.State != Failed {
		t.Fatalf("updater failure: %+v %v", v, err)
	}
	for range 2 {
		if err := s.Check(t.Context(), "admin", false); err != nil {
			t.Fatal(err)
		}
	}
	v, err = s.View(t.Context())
	if err != nil || v.State != Current || v.Cause != "" {
		t.Fatalf("check retained acknowledged failure: %+v %v", v, err)
	}
	if got := countEvent(t, s, "failure_cleared", "admin"); got != 1 {
		t.Fatalf("recorded %d acknowledgements", got)
	}
}

func TestCheckAuditsRootFailureWithoutConsoleRequest(t *testing.T) {
	t.Parallel()
	s, clk, dir := holdService(t)
	s.Source = catalogFunc(func(context.Context, string, vault.Secret) (*Candidate, error) { return nil, nil })
	s.CanCheck = func(context.Context) error { return nil }
	writeOutcome(t, dir, Status{RequestID: "update_old", State: Failed, Installed: s.Version, Cause: SignatureInvalid, ChangedAt: clk.Now()})
	if err := s.Check(t.Context(), "admin", false); err != nil {
		t.Fatal(err)
	}
	v, err := s.View(t.Context())
	if err != nil || v.State != Current {
		t.Fatalf("check retained failure from a root-only record: %+v %v", v, err)
	}
	if got := countEvent(t, s, "failure_cleared", "admin"); got != 1 {
		t.Fatalf("recorded %d acknowledgements", got)
	}
}

func TestCheckRejectsFailureClearThatMatchesNoRows(t *testing.T) {
	t.Parallel()
	s, clk, dir := holdService(t)
	s.CanCheck = func(context.Context) error { return nil }
	legacyPrepare(t, s, "1.2.3")
	writeOutcome(t, dir, Status{RequestID: "update_old", State: Failed, Installed: s.Version, Cause: SignatureInvalid, ChangedAt: clk.Now()})
	s.Source = catalogFunc(func(ctx context.Context, _ string, _ vault.Secret) (*Candidate, error) {
		// The catalog lookup follows the snapshot. Replace the request in
		// SQLite here so the conditional failure-clear write matches no row.
		_, err := s.DB.SQL().ExecContext(ctx, `UPDATE platform_updates SET request_id='update_new' WHERE one=1`)
		return nil, err
	})
	if err := s.Check(t.Context(), "admin", false); !errors.Is(err, ErrStale) {
		t.Errorf("check must reject a zero-row failure clearance: %v", err)
	}
	if got := countEvent(t, s, "failure_cleared", "admin"); got != 0 {
		t.Errorf("recorded %d clearances for an unchanged failure", got)
	}
	p, err := loadPolicy(t.Context(), s.DB.SQL())
	if err != nil || p.request != "update_new" || p.resolution != "" || p.checked != 0 {
		t.Fatalf("failed check advanced policy or overwrote the new request: %+v, %v", p, err)
	}
	t.Run("conflict result survives rollback", func(t *testing.T) {
		rows, err := s.Audit.Rows(t.Context(), 0, 20)
		if err != nil {
			t.Fatal(err)
		}
		var checks []audit.Row
		for _, row := range rows {
			if row.Action == "update.check_intent" || row.Action == "update.check_result" {
				checks = append(checks, row)
			}
		}
		if len(checks) != 2 || checks[0].Action != "update.check_intent" ||
			checks[1].Action != "update.check_result" || checks[1].Actor != checks[0].Actor ||
			checks[1].ObjectID != checks[0].ObjectID || checks[1].Outcome != audit.OutcomeFailed ||
			checks[1].Detail["cause"] != "update_check_conflict" {
			t.Fatalf("missing conflict result for the check intent: %+v", checks)
		}
	})
}
