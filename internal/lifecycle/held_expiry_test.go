package lifecycle

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func heldFixture(t *testing.T) *initFixture {
	f := newInitFixture(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, updates.HoldFile)
	f.must(os.WriteFile(marker, nil, 0o400))
	// Windows reports a writable file as writable for everyone, which a marker
	// may not be.
	f.must(os.Chmod(marker, 0o400))
	f.s.Updates = &updates.Service{Dir: dir}
	f.s.UpdateHold = func() (bool, error) { return updates.Hold(dir) }
	return f
}

func (f *initFixture) held() HeldExpiry {
	f.t.Helper()
	out, err := f.s.HeldExpiryWarnings(f.t.Context())
	f.must(err)
	counts := f.s.localWarningCounts(f.t.Context())
	if counts == nil || counts.Expiring+counts.LiveExpiring+counts.LiveStale+counts.WindowExpiry+counts.WindowInvalid != len(out.Warnings) {
		f.t.Fatalf("the list and the counts differ: %+v, %+v", counts, out.Warnings)
	}
	return out
}

func (h HeldExpiry) kind(t *testing.T, kind string) HeldExpiryWarning {
	t.Helper()
	for _, w := range h.Warnings {
		if w.Kind == kind {
			return w
		}
	}
	t.Fatalf("no %s: %+v", kind, h.Warnings)
	return HeldExpiryWarning{}
}

func sameTime(at *time.Time, want time.Time) bool {
	if at == nil {
		return want.IsZero()
	}
	return !want.IsZero() && store.Ms(*at) == store.Ms(want)
}

// Each date keeps the time it was observed: never, hours ago, or now. The
// newest version's own date was not observed anywhere.
func TestHeldExpiryWarningsSayWhenTheyWereChecked(t *testing.T) {
	f := heldFixture(t)
	ctx := t.Context()
	f.s.Adapters = adapters.NewRegistry(expiryAdapter{})
	ep := f.init.endpoints[0]
	f.must(store.SetBindingEndpoints(ctx, f.db.SQL(), "bind", []store.Endpoint{ep}))
	if out := f.held(); !out.Held || out.EvaluatedAt != nil || len(out.Warnings) != 0 {
		t.Fatalf("before the first pass: %+v", out)
	}
	f.must(f.s.Schedule(ctx))
	out := f.held()
	if stale := out.kind(t, heldLiveStale); stale.LastCheckedAt != nil || stale.ExpiresAt != nil || stale.Endpoint == "" || stale.CertificateName == "" || stale.ConsumerName == "" {
		t.Fatalf("never checked: %+v", stale)
	}
	if !sameTime(out.EvaluatedAt, f.clk.Now()) {
		t.Fatalf("evaluated at %v", out.EvaluatedAt)
	}

	expiryDeployment(f, "delivered", "ver_served", deploy.StateSucceeded)
	expiryPlan(f, "delivered", []store.Endpoint{ep})
	checked, end := f.clk.Now(), f.clk.Now().Add(48*time.Hour)
	expirySeen(f, "delivered", "seen", ep, end)
	f.clk.Advance(time.Minute)
	f.must(f.s.Schedule(ctx))
	out = f.held()
	if live := out.kind(t, heldLiveExpiring); !sameTime(live.ExpiresAt, end) || !sameTime(live.LastCheckedAt, checked) || live.Endpoint == "" {
		t.Fatalf("just checked: %+v", live)
	}
	if len(out.Warnings) != 1 {
		t.Fatalf("a current check is not stale: %+v", out.Warnings)
	}

	// The warning text does not change, yet the list says how old the check is
	// and that the dates were looked at again.
	f.clk.Advance(managedHealthy)
	f.must(f.s.Schedule(ctx))
	out = f.held()
	if stale := out.kind(t, heldLiveStale); !sameTime(stale.LastCheckedAt, checked) || !sameTime(stale.ExpiresAt, end) {
		t.Fatalf("checked hours ago: %+v", stale)
	}
	if live := out.kind(t, heldLiveExpiring); !sameTime(live.LastCheckedAt, checked) {
		t.Fatalf("checked hours ago: %+v", live)
	}
	if !sameTime(out.EvaluatedAt, f.clk.Now()) {
		t.Fatalf("evaluated at %v", out.EvaluatedAt)
	}

	f.clk.Advance(46 * 24 * time.Hour)
	f.must(f.s.Schedule(ctx))
	out = f.held()
	var newest int64
	f.must(f.db.SQL().QueryRowContext(ctx, `SELECT not_after_ms FROM versions WHERE certificate_id='cert' ORDER BY created_ms DESC,rowid DESC LIMIT 1`).Scan(&newest))
	if own := out.kind(t, heldExpiring); !sameTime(own.ExpiresAt, store.T(newest)) || own.LastCheckedAt != nil || own.ConsumerName != "" || own.Endpoint != "" {
		t.Fatalf("stored certificate: %+v", own)
	}
	// A device can still hold the version before the newest one. The alert names that end.
	earlier := store.T(newest).Add(-48 * time.Hour).Truncate(time.Second)
	_, err := f.db.SQL().ExecContext(ctx, `UPDATE alerts SET renewal_evidence=json_set(renewal_evidence,'$.expires_at',?) WHERE object_id='cert' AND condition=?`,
		earlier.UTC().Format(time.RFC3339), ConditionExpiring)
	f.must(err)
	if own := f.held().kind(t, heldExpiring); !sameTime(own.ExpiresAt, earlier) {
		t.Fatalf("certificate of a device: %+v", own)
	}
	for i := 1; i < len(out.Warnings); i++ {
		if a, b := out.Warnings[i-1].ExpiresAt, out.Warnings[i].ExpiresAt; b != nil && (a == nil || a.After(*b)) {
			t.Fatalf("the earliest expiry is not first: %+v", out.Warnings)
		}
	}
	for _, table := range []string{"jobs", "notification_outbox"} {
		expiryCount(f, table, 0)
	}
}

// The evaluation time moves only with a complete pass. A marker that cannot be
// read counts as a hold and stops the passes, and a failed read is an error.
func TestHeldExpiryWarningsAdmitWhatTheyDoNotKnow(t *testing.T) {
	f := heldFixture(t)
	ctx := t.Context()
	f.must(f.s.Schedule(ctx))
	first := f.clk.Now()
	f.exec(`CREATE TRIGGER reject_expiry BEFORE INSERT ON alerts BEGIN SELECT RAISE(ABORT,'test failure'); END`)
	f.exec(`UPDATE consumers SET config='{"deliveryWindow":null}'`)
	f.clk.Advance(time.Minute)
	if err := f.s.Schedule(ctx); err == nil {
		t.Fatal("alert write failure hidden")
	}
	if out := f.held(); !sameTime(out.EvaluatedAt, first) {
		t.Fatalf("a failed pass moved the evaluation time to %v", out.EvaluatedAt)
	}
	f.exec(`DROP TRIGGER reject_expiry`)
	f.clk.Advance(time.Minute)
	f.must(f.s.Schedule(ctx))
	out := f.held()
	if w := out.kind(t, heldWindowInvalid); w.ExpiresAt != nil || w.LastCheckedAt != nil || w.CertificateName != "" || w.ConsumerName == "" {
		t.Fatalf("invalid window: %+v", w)
	}

	marker := filepath.Join(f.s.Updates.Dir, updates.HoldFile)
	f.must(os.Chmod(marker, 0o600))
	f.must(os.WriteFile(marker, []byte("x"), 0o600))
	f.clk.Advance(time.Hour)
	if err := f.s.Schedule(ctx); err == nil {
		t.Fatal("invalid marker hidden")
	}
	if frozen := f.held(); !frozen.Held || !sameTime(frozen.EvaluatedAt, *out.EvaluatedAt) || len(frozen.Warnings) != 1 {
		t.Fatalf("invalid marker: %+v", frozen)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.s.HeldExpiryWarnings(cancelled); err == nil {
		t.Fatal("an interrupted read looked like an empty list")
	}
	if _, err := f.s.HeldExpiryWarnings(authz.WithReadScope(ctx, authz.Scope{})); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("team reader: %v", err)
	}
	f.must(os.Remove(marker))
	if out, err := f.s.HeldExpiryWarnings(ctx); err != nil || out.Held || out.EvaluatedAt != nil || len(out.Warnings) != 0 {
		t.Fatalf("outside a hold: %+v %v", out, err)
	}
}

// Restore quarantine keeps Alerts open, so this read stays empty there.
func TestHeldExpiryWarningsStayEmptyInRestoreQuarantine(t *testing.T) {
	f := newInitFixture(t)
	f.s.Updates = &updates.Service{Dir: t.TempDir()}
	f.must(f.s.Audit.RaiseAlert(t.Context(), f.db.SQL(), "system", "restore", backup.ConditionRestored, "test"))
	f.clk.Advance(59 * 24 * time.Hour)
	f.must(f.s.Schedule(t.Context()))
	expiryAlert(f, ConditionExpiring, true)
	if out, err := f.s.HeldExpiryWarnings(t.Context()); err != nil || out.Held || len(out.Warnings) != 0 {
		t.Fatalf("quarantine: %+v %v", out, err)
	}
}
