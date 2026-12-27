package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ErrNotWaiting says that a job does not wait for a next attempt.
var ErrNotWaiting = errors.New("engine: the job is not waiting for its next attempt")

// HostPausedError says that the other side asked for a pause, which a person
// cannot shorten.
type HostPausedError struct {
	Host  string
	Until time.Time
}

func (e *HostPausedError) Error() string {
	who := "the other side"
	if e.Host != "" {
		who = e.Host
	}
	return fmt.Sprintf("%s asked for a pause until %s; the job continues by itself then", who, e.Until.UTC().Format("2006-01-02 15:04 UTC"))
}

// RunNow brings the next attempt of a waiting job forward. It only moves the
// time: the attempt counts like any other, an unknown outcome is still read
// back first, and the gate, the approval and the pause of a rate-limited host
// apply as before. A job that is already due is returned unchanged.
func (e *Engine) RunNow(ctx context.Context, jobID, actor string, admit func(ctx context.Context, tx *sql.Tx, j Job) error) (Job, error) {
	j, err := e.Job(ctx, jobID)
	if err != nil {
		return j, err
	}
	h, ok := e.handlers[j.Kind]
	if !ok || j.State != JobQueued {
		return j, ErrNotWaiting
	}
	if err := e.pausedByHost(ctx, h, j); err != nil {
		return j, err
	}
	if err := e.DB.Tx(ctx, func(tx *sql.Tx) error {
		_, err := e.RunNowIn(ctx, tx, jobID, actor, admit)
		return err
	}); err != nil {
		return j, err
	}
	return e.Job(ctx, jobID)
}

// RunNowIn is RunNow inside a transaction of the caller. It does not look for a
// pause of the host, which can take a DNS lookup: the attempt waits for that
// pause itself. It reports whether the job still waited: one that was due goes
// on without this.
func (e *Engine) RunNowIn(ctx context.Context, tx *sql.Tx, jobID, actor string, admit func(ctx context.Context, tx *sql.Tx, j Job) error) (bool, error) {
	current, err := JobIn(ctx, tx, jobID)
	if err != nil {
		return false, err
	}
	if current.State != JobQueued {
		return false, ErrNotWaiting
	}
	if admit != nil {
		if err := admit(ctx, tx, current); err != nil {
			return false, err
		}
	}
	at := e.Clock.Now()
	if !current.NextRun.After(at) {
		return false, nil
	}
	now := store.Ms(at)
	if _, err := tx.ExecContext(ctx, `UPDATE steps SET next_run_ms=? WHERE job_id=? AND state<>? AND next_run_ms>?`, now, jobID, StepDone, now); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE jobs SET next_run_ms=?,updated_ms=? WHERE id=? AND state=?`, now, now, jobID, JobQueued); err != nil {
		return false, err
	}
	return true, e.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "job.brought_forward", ObjectType: "job", ObjectID: jobID,
		Detail: audit.MCPDetail(ctx, map[string]any{"kind": current.Kind, "scheduled": current.NextRun.UTC().Format(time.RFC3339)})})
}

// pausedByHost refuses while the next step would only run into a pause again.
func (e *Engine) pausedByHost(ctx context.Context, h Handler, j Job) error {
	if !j.NextRun.After(e.Clock.Now()) {
		return nil // already due
	}
	if j.CauseCode == causes.DeviceRateLimited {
		host, _ := j.CauseEvidence["endpoint"].(string)
		return &HostPausedError{Host: host, Until: j.NextRun}
	}
	steps, err := e.Steps(ctx, j.ID)
	if err != nil {
		return err
	}
	done := map[string]bool{}
	for _, s := range steps {
		done[s.Name] = s.State == StepDone
	}
	for _, step := range h.Steps(j) {
		if done[step.Name] {
			continue
		}
		if step.Hosts == nil {
			return nil
		}
		hosts, err := step.Hosts(ctx, j)
		if err != nil {
			return nil // the attempt itself says what is wrong
		}
		for _, host := range hosts {
			until, err := e.PausedUntil(ctx, host)
			if err != nil {
				return err
			}
			if !until.IsZero() {
				return &HostPausedError{Host: remote.PausedName(host), Until: until}
			}
		}
		return nil
	}
	return nil
}
