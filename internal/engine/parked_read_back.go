package engine

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SettleParkedStepTx records read-back evidence in the original job's journal.
// The caller holds its device lock and settles the observed places in the same
// transaction. Success allows the remaining steps to run, without resetting
// the settled step. An incomplete effect remains parked for an operator.
func (e *Engine) SettleParkedStepTx(ctx context.Context, tx *sql.Tx, job Job, name string, incomplete *Parked) error {
	var rec StepRecord
	var intent sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT name,idempotency_key,attempts,polls,intent_ms FROM steps
		WHERE job_id=? AND name=? AND state IN (?,?)`, job.ID, name, StepUnknown, StepIntended).
		Scan(&rec.Name, &rec.IdempotencyKey, &rec.Attempts, &rec.Polls, &intent)
	if err != nil {
		return err
	}
	now := e.Clock.Now()
	rec.Intent, rec.Finished = store.FromNullMs(intent), now
	rec.State, rec.Outcome = StepDone, OutcomeSucceeded
	if incomplete != nil {
		rec.State, rec.Outcome, rec.Error = StepWaiting, OutcomeObserved, incomplete.Reason
	}
	if err := e.recordIn(ctx, tx, job, rec, "reconciled", rec.Outcome, rec.Error); err != nil {
		return err
	}
	if incomplete != nil {
		return ParkJobIn(ctx, tx, e.Audit, now, job, "system", name, incomplete)
	}
	job.State, job.NextRun, job.Updated, job.LastError = JobQueued, now, now, ""
	job.CauseCode, job.CauseEvidence = "", nil
	ev := &audit.Event{Actor: "system", Action: "job.resumed_after_read_back", ObjectType: "job", ObjectID: job.ID,
		Detail: map[string]any{"step": name}}
	return recordJobIn(ctx, tx, e.Audit, job, ev)
}
