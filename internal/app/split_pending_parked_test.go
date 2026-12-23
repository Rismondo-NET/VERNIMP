package app

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func checkPendingValidation(t *testing.T, cell *App) {
	t.Helper()
	ctx := t.Context()
	e := cell.Engine
	previous := e.Policy
	defer func() { e.Policy = previous }()
	e.Policy.MaxAttempts = 1
	n, err := e.Tick(ctx)
	splitCheck(t, err)
	e.Wait()
	job, err := e.Job(ctx, "issuing")
	splitCheck(t, err)
	steps, err := e.Steps(ctx, job.ID)
	splitCheck(t, err)
	if n != 1 || job.State != engine.JobNeedsAttention || len(steps) != 4 ||
		steps[3].Name != "validate" || steps[3].State != engine.StepRetry ||
		steps[3].Attempts != 1 || !strings.Contains(steps[3].Error, "no ACME account yet") {
		t.Fatal("resumed issuer did not park at its unconfigured account")
	}
	var same bool
	splitCheck(t, cell.DB.SQL().QueryRowContext(ctx, `SELECT count(*)=1 AND min(id)='ord' AND min(state)='open'
		AND count(finalize_sent_ms)=0 FROM acme_orders WHERE job_id='issuing'`).Scan(&same))
	if !same || !handoffWorkSafe(ctx, cell.DB.SQL(), true) || handoffWorkSafe(ctx, cell.DB.SQL(), false) {
		t.Fatal("parked order did not retain its binding or blocked a supervised checkpoint")
	}
}

// Model a supervisor that was given a matching digest for an unsafe sibling.
// The file and audit hashes agree. Only the work inspection should refuse
// consumption. Restore the original fixture for the genuine restart.
func checkPendingSnapshot(t *testing.T, record splitStop, config Config, opt Options) {
	t.Helper()
	ctx := t.Context()
	path, err := record.path(2)
	splitCheck(t, err)
	original, err := os.ReadFile(path)
	splitCheck(t, err)
	defer func() { splitCheck(t, os.WriteFile(path, original, 0600)) }()
	for _, state := range []string{"unknown", "waiting"} {
		db, err := store.OpenExisting(ctx, path)
		splitCheck(t, err)
		result, err := db.SQL().ExecContext(ctx, `UPDATE steps SET state=? WHERE job_id='issuing' AND name='validate'`, state)
		checkpoint := checkpointStopped(ctx, db)
		splitCheck(t, db.Close())
		splitCheck(t, err)
		if n, err := result.RowsAffected(); err != nil || n != 1 || !checkpoint || !noStoppedSidecars(path) {
			t.Fatal("could not produce a standalone sibling snapshot")
		}
		var pin reloadCell
		splitCheck(t, pin.capture(path))
		record.Files[2].Main = pin.mainHash
		reached := false
		next, err := record.resume(ctx, config, opt, record.digest(), func([32]byte) error {
			reached = true
			return tenancy.ErrUnavailable
		})
		if next != nil || !errors.Is(err, tenancy.ErrUnavailable) || reached != (state == "waiting") {
			t.Fatal("consumption did not distinguish unsafe and known work with matching heads")
		}
	}
}

type checkpointJob struct{ tenantStateJob }

func (checkpointJob) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "local", Do: func(_ context.Context, job engine.Job) error {
		switch job.SubjectID {
		case "poll":
			return &engine.Wait{After: time.Hour, Reason: "pending"}
		case "park":
			return &engine.Parked{Reason: "waiting for operator"}
		case "unknown":
			return &remote.Error{Kind: remote.Unknown, Msg: "unconfirmed"}
		default:
			return &remote.Error{Kind: remote.Retryable, Msg: "deferred"}
		}
	}}}
}

func runCheckpointJob(t *testing.T, cell *App, name string) engine.Job {
	t.Helper()
	ctx := t.Context()
	e := cell.Engine
	previous := e.Policy
	defer func() { e.Policy = previous }()
	e.Policy.MaxAttempts, e.Policy.MaxPolls = 1, 0
	e.Register("checkpoint", checkpointJob{})
	job, _, err := e.Submit(ctx, engine.JobSpec{
		Kind: "checkpoint", SubjectType: "check", SubjectID: name, IdempotencyKey: "checkpoint/" + name,
	})
	splitCheck(t, err)
	n, err := e.Tick(ctx)
	splitCheck(t, err)
	e.Wait()
	job, err = e.Job(ctx, job.ID)
	splitCheck(t, err)
	if n != 1 || job.State != engine.JobNeedsAttention {
		t.Fatal("engine did not park a single attempt")
	}
	return job
}

func TestSplitPendingParked(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"retry", "poll", "park", "unknown"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s, opt := splitSite(t, 2)
			a, err := New(ctx, s.cfg, opt)
			splitCheck(t, err)
			defer func() { splitCheck(t, a.Close()) }()
			cell := a.splitCells[1]
			job := runCheckpointJob(t, cell, name)
			q := cell.DB.SQL()
			steps, err := cell.Engine.Steps(ctx, job.ID)
			splitCheck(t, err)
			if len(steps) != 1 || (name == "retry" && steps[0].State != engine.StepRetry) ||
				(name == "unknown" && steps[0].State != engine.StepUnknown) ||
				((name == "poll" || name == "park") && (steps[0].State != engine.StepWaiting ||
					steps[0].NextRun.IsZero() != (name == "park"))) {
				t.Fatal("unexpected parked step")
			}
			check := func() {
				t.Helper()
				// The job is over. A stop leaves its undecided step as it is; taking
				// the tenant out of service still asks for a decision first.
				if !handoffWorkSafe(ctx, q, true) || handoffWorkSafe(ctx, q, false) {
					t.Fatal("unexpected checkpoint or suspension decision")
				}
				refuseState(t, a, string(cell.ID), "active", "suspended")
			}
			check()
			splitCheck(t, cell.Engine.Cancel(ctx, job.ID, "system", "replaced"))
			cancelled, err := cell.Engine.Job(ctx, job.ID)
			splitCheck(t, err)
			if cancelled.State != engine.JobCancelled {
				t.Fatal("job not cancelled")
			}
			check()
			rollback := errors.New("rollback")
			err = cell.DB.Tx(ctx, func(tx *sql.Tx) error {
				for _, state := range []string{"cancelled", "failed", "needs_attention"} {
					if _, err := tx.ExecContext(ctx, `UPDATE jobs SET state=? WHERE id=?`, state, job.ID); err != nil {
						return err
					}
					if !handoffWorkSafe(ctx, tx, true) {
						t.Fatal("ended job blocks a stop")
					}
				}
				// Requeued, the scheduler acts on the step again, so its
				// outcome decides.
				if _, err := tx.ExecContext(ctx, `UPDATE jobs SET state='queued' WHERE id=?`, job.ID); err != nil {
					return err
				}
				if handoffWorkSafe(ctx, tx, true) != (name != "unknown") {
					t.Fatal("queued job status overrode the step outcome")
				}
				for _, change := range []string{
					`UPDATE steps SET state='waiting',outcome='observed' WHERE job_id=?`,
					`UPDATE steps SET state='intended',outcome='waiting' WHERE job_id=?`,
					`UPDATE steps SET state='retry',outcome='unknown' WHERE job_id=?`,
				} {
					if _, err := tx.ExecContext(ctx, change, job.ID); err != nil {
						return err
					}
					if handoffWorkSafe(ctx, tx, true) {
						t.Fatal("unsettled step accepted")
					}
				}
				return rollback
			})
			if !errors.Is(err, rollback) {
				t.Fatal("step control failed")
			}
			check()
		})
	}
}
