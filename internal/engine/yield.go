package engine

import (
	"context"
	"errors"
	"time"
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
