package engine

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// yielding is a wait or a failure for which the job gives its place back.
type yielding struct{ error }

func (y *yielding) Unwrap() error { return y.error }

// Yielding marks an error of a step or a gate that waits for something outside
// this server: another server of a farm, a maintenance window, a person who
// resumes a consumer. While the job waits, later jobs with the same lock key may
// run if the handler says that they are independent of it. The mark holds for
// this one wait. Everything else about the error stays as it is.
func Yielding(err error) error {
	if err == nil {
		return nil
	}
	return &yielding{err}
}

// Yields reports whether err comes from Yielding.
func Yields(err error) bool {
	var y *yielding
	return errors.As(err, &y)
}

// independentJobs is implemented by a handler whose waiting jobs can be passed.
// It reports whether later touches nothing that waiting reads or writes.
type independentJobs interface {
	Independent(ctx context.Context, waiting, later Job) (bool, error)
}

// starter is implemented by a handler that decides whether its job may start
// now. Starts is asked in the transaction that records an intent, right before
// it, and gets the job as it is there. With a wait nothing is recorded and the
// job goes back to the queue. The step sees what Starts changes in the params.
type starter interface {
	Starts(ctx context.Context, tx *sql.Tx, j Job) (wait, err error)
}

// Started reports whether a job has started: an intent of it is in the journal.
func Started(ctx context.Context, q store.Querier, jobID string) (started bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM journal WHERE job_id=? AND event='intent')`, jobID).Scan(&started)
	return started, err
}

// intend records the intent of a step, unless the job has to wait.
func (e *Engine) intend(ctx context.Context, h Handler, job *Job, rec *StepRecord) (wait, err error) {
	next := *rec
	next.State, next.Outcome, next.Intent, next.Finished, next.NextRun = StepIntended, "", e.Clock.Now(), time.Time{}, time.Time{}
	err = e.DB.Tx(ctx, func(tx *sql.Tx) error {
		if s, ok := h.(starter); ok {
			live, err := JobIn(ctx, tx, job.ID)
			if err != nil {
				return err
			}
			if wait, err = s.Starts(ctx, tx, live); err != nil || wait != nil {
				return err
			}
			job.Params = live.Params
		}
		return e.recordIn(ctx, tx, *job, next, "intent", "", "")
	})
	if err == nil && wait == nil {
		*rec = next
	}
	return wait, err
}

// queue decides which active jobs may run beside the locks. Jobs with one lock
// key run in the order of Active and never together. The one exception is a job
// that yielded: a later independent job may start before it, and then has the key
// until it ends or yields as well. A job that has to stay behind keeps its own
// services in turn, so the order inside a service never changes.
type queue struct {
	// begun are the jobs with a recorded step. It is read only while a job has
	// yielded.
	begun map[string]bool
	// behind are the jobs that may not start before an earlier one that waits.
	behind map[string]bool
}

func (e *Engine) queueOf(ctx context.Context, active []Job) (queue, error) {
	q := queue{begun: map[string]bool{}, behind: map[string]bool{}}
	waiting := map[string][]Job{}
	for _, j := range active {
		if j.LockKey == "" {
			continue
		}
		for _, w := range waiting[j.LockKey] {
			free := false
			if h, ok := e.handlers[w.Kind].(independentJobs); ok {
				var err error
				if free, err = h.Independent(ctx, w, j); err != nil {
					return q, err
				}
			}
			if !free {
				q.behind[j.ID] = true
				break
			}
		}
		if j.Yielded || q.behind[j.ID] {
			waiting[j.LockKey] = append(waiting[j.LockKey], j)
		}
	}
	if len(waiting) == 0 {
		return q, nil
	}
	rows, err := e.DB.SQL().QueryContext(ctx, `SELECT id FROM jobs j WHERE state IN ('queued','running') AND lock_key<>''
		AND EXISTS(SELECT 1 FROM steps s WHERE s.job_id=j.id)`)
	if err != nil {
		return q, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return q, err
		}
		q.begun[id] = true
	}
	return q, rows.Err()
}

// order returns the jobs that have their lock key, in the order of active. taken
// are keys held outside the queue; running reports a pass in this process.
func (q queue) order(active []Job, taken map[string]bool, now time.Time, running func(string) bool) []Job {
	held := map[string]bool{}
	for key := range taken {
		held[key] = true
	}
	// A job that began and did not yield has its key, whatever came before it.
	owner := map[string]string{}
	for _, j := range active {
		if j.LockKey != "" && !j.Yielded && q.begun[j.ID] && owner[j.LockKey] == "" {
			owner[j.LockKey] = j.ID
		}
	}
	var out []Job
	for _, j := range active {
		if j.LockKey == "" || running(j.ID) {
			out = append(out, j)
			continue
		}
		if first := owner[j.LockKey]; held[j.LockKey] || first != "" && first != j.ID || first == "" && q.behind[j.ID] {
			continue
		}
		if !j.Yielded || !j.NextRun.After(now) {
			held[j.LockKey] = true
		}
		out = append(out, j)
	}
	return out
}
