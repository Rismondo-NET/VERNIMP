package engine

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type retryClock struct {
	mu   sync.Mutex
	base time.Time // wall time minus elapsed time, without Go's monotonic component
}

// retrySchedule keeps elapsed waits on the same timeline as their steps.
// A future deadline is normal. A future start, or a discontinuity against
// elapsed time, shows that the wall clock moved. After a restart there is no
// elapsed reading from before the step, so allow the full original delay once.
func (e *Engine) retrySchedule(ctx context.Context) ([]Job, error) {
	e.retryClock.mu.Lock()
	defer e.retryClock.mu.Unlock()
	return e.retryScheduleLocked(ctx)
}

func (e *Engine) retryScheduleLocked(ctx context.Context) ([]Job, error) {
	c := &e.retryClock
	active, err := e.Active(ctx)
	if err != nil {
		return nil, err
	}
	now := e.Clock.Now().UTC()
	base := clock.Base(e.Clock)
	shift := base.Sub(c.base)
	if c.base.IsZero() || shift.Abs() <= clock.StepTolerance {
		shift = 0
	}
	type correction struct {
		job   Job
		delta time.Duration
	}
	var moved []correction
	for _, j := range active {
		delta := shift
		if j.Updated.After(now.Add(clock.StepTolerance)) && (delta >= 0 || j.Updated.Add(delta).After(now)) {
			delta = now.Sub(j.Updated)
		}
		// A job already on the corrected clock, or one whose wait already
		// ended on the old clock, must not acquire another delay.
		if delta == 0 || delta > 0 && j.Updated.After(now.Add(-delta)) || delta < 0 && !j.Updated.After(now) {
			continue
		}
		moved = append(moved, correction{j, delta})
	}
	if len(moved) != 0 || shift != 0 {
		// Commit this correction once for the whole queue. A storage failure
		// must not move part of it again on the next pass.
		err = e.DB.Tx(ctx, func(tx *sql.Tx) error {
			// A measured step also applies to delays set outside a job,
			// including a DNS provider's pause or a longer shared delay.
			if shift != 0 {
				if _, err := tx.ExecContext(ctx, `UPDATE host_pauses SET until_ms=until_ms+? WHERE until_ms>?`,
					shift.Milliseconds(), store.Ms(now.Add(-max(shift, 0)))); err != nil {
					return err
				}
			}
			for _, m := range moved {
				if err := moveRetry(ctx, tx, m.job, m.delta, shift == 0); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		c.base = base
		return e.Active(ctx)
	}
	c.base = base
	return active, nil
}

func moveRetry(ctx context.Context, tx *sql.Tx, j Job, delta time.Duration, inferPause bool) error {
	// A concurrent cancellation, claim or new wait wins. Intent, outcome
	// and the attempt budget belong to the work and stay untouched.
	ms := delta.Milliseconds()
	var shifted string
	if retry, ok := j.CauseEvidence["stepRetry"].(map[string]any); ok {
		if raw, ok := retry["until"].(string); ok {
			if until, err := time.Parse(time.RFC3339, raw); err == nil {
				shifted = until.Add(delta).UTC().Format(time.RFC3339)
			}
		}
	}
	result, err := tx.ExecContext(ctx, `UPDATE jobs SET next_run_ms=next_run_ms+?, updated_ms=updated_ms+?,
		cause_evidence=CASE WHEN ?='' THEN cause_evidence ELSE json_set(cause_evidence,'$.stepRetry.until',?) END
		WHERE id=? AND state=? AND updated_ms=? AND next_run_ms=?`, ms, ms, shifted, shifted, j.ID, j.State, store.Ms(j.Updated), store.Ms(j.NextRun))
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return err
	}
	// With no measured step (restart), only a 429 with this exact deadline
	// and reason gives evidence about the start of a shared pause.
	if inferPause && strings.Contains(j.LastError, remote.RateLimited.String()+":") {
		if _, err := tx.ExecContext(ctx, `UPDATE host_pauses SET until_ms=until_ms+? WHERE until_ms=? AND reason=?`, ms, store.Ms(j.NextRun), j.LastError); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE steps SET next_run_ms=next_run_ms+? WHERE job_id=? AND next_run_ms>0 AND state<>'succeeded'`, ms, j.ID)
	return err
}
