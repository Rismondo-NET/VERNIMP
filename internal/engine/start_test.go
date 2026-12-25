package engine

import (
	"context"
	"database/sql"
	"slices"
	"testing"
	"time"
)

// closing is a handler whose jobs start only while nothing is closed. The rule is
// a row in the database, as for a delivery.
type closing struct {
	script
	after func() // runs when the gate has let the job pass
	did   []string
}

func (c *closing) Gate(context.Context, Job, string) error {
	if c.after != nil {
		c.after()
	}
	return nil
}

func (c *closing) Starts(ctx context.Context, tx *sql.Tx, j Job) (wait, err error) {
	if started, err := Started(ctx, tx, j.ID); err != nil || started {
		return nil, err
	}
	var closed bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM host_pauses WHERE host='closed')`).Scan(&closed); err != nil || !closed {
		j.Params["seen"] = "now"
		return nil, err
	}
	return Yielding(&Wait{After: time.Minute, Reason: "closed", Free: true}), nil
}

func closingEngine(t *testing.T) (*Engine, *closing, func(closed bool), func(time.Duration)) {
	t.Helper()
	h := &closing{}
	do := func(name string) Step {
		return Step{Name: name, Do: func(_ context.Context, j Job) error { h.did = append(h.did, name+" "+j.Params["seen"]); return nil },
			Reconcile: func(context.Context, Job) (bool, error) { return false, nil }}
	}
	h.steps = []Step{do("one"), do("two")}
	e, clk := setup(t, h)
	set := func(closed bool) {
		t.Helper()
		q := `DELETE FROM host_pauses WHERE host='closed'`
		if closed {
			q = `INSERT INTO host_pauses(host,until_ms,reason) VALUES('closed',0,'')`
		}
		if _, err := e.DB.SQL().ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	return e, h, set, func(d time.Duration) { clk.Advance(d) }
}

// The question whether a job may start is asked where its first intent is
// written. A rule that is saved after the gate counts, and waiting uses nothing up.
func TestAJobStartsWithItsFirstIntent(t *testing.T) {
	e, h, set, advance := closingEngine(t)
	closed := false
	h.after = func() {
		if !closed {
			closed = true
			set(true)
		}
	}
	id := submit(t, e, "job").ID
	for range 3 * e.Policy.MaxAttempts {
		run(t, e)
		advance(time.Minute)
	}
	steps, err := e.Steps(t.Context(), id)
	if err != nil || len(h.did) != 0 || len(steps) != 1 || steps[0].Attempts != 0 || steps[0].Polls != 0 || !steps[0].Intent.IsZero() {
		t.Fatalf("done %v, steps %+v, %v", h.did, steps, err)
	}
	if j := state(t, e, id); j.State != JobQueued || !j.Yielded || j.LastError != "waiting: closed" {
		t.Fatalf("the job does not wait: %+v", j)
	}
	if started, err := Started(t.Context(), e.DB.SQL(), id); err != nil || started {
		t.Fatalf("started %v, %v", started, err)
	}
	set(false)
	run(t, e)
	if j := state(t, e, id); j.State != JobSucceeded || !slices.Equal(h.did, []string{"one now", "two "}) {
		t.Fatalf("%s after %v", j.State, h.did)
	}
}

// A job that died after its first intent goes on, whatever is closed by then.
func TestAStartedJobGoesOnAfterACrash(t *testing.T) {
	e, h, set, advance := closingEngine(t)
	e.Crash = func(_, step string, at CrashPoint) bool { return step == "one" && at == AfterIntent }
	id := submit(t, e, "job").ID
	_ = e.RunDue(t.Context())
	if len(h.did) != 0 || state(t, e, id).State != JobRunning {
		t.Fatalf("no crash: %v", h.did)
	}
	e.Crash = nil
	set(true)
	for range 5 {
		run(t, e)
		advance(time.Hour)
	}
	if j := state(t, e, id); j.State != JobSucceeded || len(h.did) != 2 {
		t.Fatalf("%s after %v", j.State, h.did)
	}
}
