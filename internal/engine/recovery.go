package engine

import (
	"context"
	"database/sql"
	"maps"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Handlers opt in per job. The engine still owns the attempt budget and
// decides whether a particular failure is safe to retry.
func slowRecovery(h Handler, j Job) bool {
	p, ok := h.(interface{ SlowRecovery(Job) bool })
	return ok && p.SlowRecovery(j)
}

const quickWaits = 3

// Keep three quick waits. After that, move two places further along the
// same exponential curve. At the cap distribute waits below it instead of
// synchronizing everyone whose jitter would have overshot it.
func (p Policy) recoveryDelay(attempts int, random float64) time.Duration {
	if attempts > quickWaits {
		attempts += 2
	}
	d := p.Backoff(attempts, 0.5)
	spread := time.Duration(float64(d) * p.Jitter)
	low, high := d-spread, d+min(spread, p.MaxDelay-d)
	return low + time.Duration(random*float64(high-low))
}

// lastAttempt is about when the step gives up, if every further attempt fails
// like this one. The waits before it have some jitter.
func (p Policy) lastAttempt(rec StepRecord, failure error) time.Time {
	at, after := rec.NextRun, time.Duration(0)
	if re, ok := remote.As(failure); ok {
		after = re.RetryAfter
	}
	for n := rec.Attempts + 1; n < p.MaxAttempts; n++ {
		at = at.Add(max(p.recoveryDelay(n, 0.5), after))
	}
	return at
}

// Store the deadline and cause together with the failed step. At the limit
// the handler still has to finish before the job can leave running. Save
// the cause with the outcome so an interruption can resume that work.
func (e *Engine) recordRecovery(ctx context.Context, h Handler, job Job, rec StepRecord, failure error) error {
	exhausted := rec.Attempts >= e.Policy.MaxAttempts
	phase := "quick"
	if exhausted {
		phase = "exhausted"
		rec.NextRun = time.Time{}
	} else if rec.Attempts > quickWaits {
		phase = "slow"
	}
	why := cause.Of(failure)
	evidence := maps.Clone(why.Evidence)
	if evidence == nil {
		evidence = map[string]any{}
	}
	retry := map[string]any{"attempts": rec.Attempts, "limit": e.Policy.MaxAttempts, "phase": phase}
	if !exhausted {
		retry["until"] = e.Policy.lastAttempt(rec, failure).UTC().Format(time.RFC3339)
	}
	evidence["stepRetry"] = retry
	err := e.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := e.recordIn(ctx, tx, job, rec, "outcome", rec.Outcome, rec.Error); err != nil {
			return err
		}
		if exhausted {
			_, err := tx.ExecContext(ctx, "UPDATE jobs SET cause_code=?,cause_evidence=? WHERE id=?", why.Code, store.JSONString(evidence), job.ID)
			return err
		}
		job.State, job.NextRun, job.Updated, job.LastError = JobQueued, rec.NextRun, e.Clock.Now(), rec.Error
		job.CauseCode, job.CauseEvidence = why.Code, evidence
		return recordJobIn(ctx, tx, e.Audit, job, nil)
	})
	if err != nil {
		return err
	}
	if exhausted {
		return e.finish(ctx, h, job, rec.Name, JobNeedsAttention, cause.With(failure, why.Code, evidence))
	}
	e.Log.Warn("step will be retried", append(e.logFields(ctx, job), "step", rec.Name, "attempt", rec.Attempts, "phase", phase, "outcome", rec.Outcome, "error", rec.Error)...)
	return nil
}
