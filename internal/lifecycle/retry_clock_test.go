package lifecycle

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestRenewalClockCorrectionPreservesIdleTenantImage(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "tenant.db")
	base, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	if err := store.SetDatabaseRole(ctx, base.SQL(), store.DatabaseRole{Role: "combined"},
		store.DatabaseRole{Role: "tenant", TenantID: "cell-001", PlatformInstanceID: store.NewID("inst")}); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(100000, 0)
	job := engine.Job{ID: "renew", State: "failed", Updated: now.Add(time.Hour)}
	_, err = base.SQL().ExecContext(ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
		VALUES(?,'renew','once','certificate','cert',?,0,0,?)`, job.ID, job.State, store.Ms(job.Updated))
	if err != nil {
		t.Fatal(err)
	}
	if err := base.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenGuardedExisting(ctx, path, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx = db.MaintenanceContext(ctx)
	sum, err := db.CaptureTenantImage(ctx)
	if err != nil {
		t.Fatal(err)
	}

	s := Service{DB: db}
	// The job changed after the scheduler read it, before the clock correction.
	stale := job
	stale.Updated = stale.Updated.Add(-time.Minute)
	if current, err := s.correctRenewalWait(ctx, &stale, now); err != nil || current {
		t.Fatalf("stale job: current=%t, err=%v", current, err)
	}
	if !db.HasTenantImage(sum) {
		t.Fatal("an empty clock correction expired the recovery point")
	}
	if current, err := s.correctRenewalWait(ctx, &job, now); err != nil || !current || !job.Updated.Equal(now) {
		t.Fatalf("current job: current=%t, updated=%v, err=%v", current, job.Updated, err)
	}
	if db.HasTenantImage(sum) {
		t.Fatal("a committed clock correction kept the recovery point")
	}
}
