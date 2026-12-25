package workerchan

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// sleepClock runs a step of the engine instead of sleeping.
type sleepClock struct {
	*clock.Fake
	slept int
	while func(slept int)
}

func (s *sleepClock) Sleep(_ context.Context, d time.Duration) error {
	s.slept++
	s.Advance(d)
	if s.while != nil {
		s.while(s.slept)
	}
	return nil
}

func TestAPollIsHeldForTheNextStepOfARunningJob(t *testing.T) {
	t.Parallel()
	f := newGateFixture(t, *ldaps())
	held := &sleepClock{Fake: f.clk}
	f.c.Clock, f.c.Hold = held, AgentHold
	const behind = internalca.WorkerBackdate - time.Second
	poll := func() Lease {
		t.Helper()
		held.slept = 0
		l, err := f.c.PollHeld(t.Context(), f.p, "1", "", AgentPoll{Time: f.clk.Now().Add(-behind)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Password.Zero(); l.ArtifactToken.Zero() })
		return l
	}
	due := func(in time.Duration) {
		f.exec(`UPDATE jobs SET lock_key='connection:con_test',state='queued',next_run_ms=? WHERE id='job_test'`, store.Ms(f.clk.Now().Add(in)))
	}

	// Nothing is planned for this host, or not soon: the agent gets its answer at once.
	f.exec(`UPDATE jobs SET lock_key='connection:con_other',state='queued',next_run_ms=0 WHERE id='job_test'`)
	if l := poll(); l.ID != "" || held.slept != 0 {
		t.Fatalf("held for another host: %q after %d waits", l.ID, held.slept)
	}
	due(time.Minute)
	if l := poll(); l.ID != "" || held.slept != 0 {
		t.Fatalf("held for a step in a minute: %q after %d waits", l.ID, held.slept)
	}

	// An inspection locks the computer itself, not its connection.
	f.exec(`UPDATE jobs SET lock_key='worker_host:'||?,next_run_ms=0 WHERE id='job_test'`, f.p.id)
	if l := poll(); l.ID != "" || held.slept == 0 {
		t.Fatalf("not held for an inspection: %q", l.ID)
	}
	f.exec(`UPDATE jobs SET lock_key='worker_host:wrk_other' WHERE id='job_test'`)
	if l := poll(); l.ID != "" || held.slept != 0 {
		t.Fatalf("held for the inspection of another computer: %q after %d waits", l.ID, held.slept)
	}

	// The job has the next step two seconds later.
	due(2 * time.Second)
	held.while = func(slept int) {
		if slept == 8 {
			f.exec(`UPDATE jobs SET state='running' WHERE id='job_test'`)
			f.wantWait(1, 1, gateCheck)
		}
	}
	if l := poll(); l.Operation.Kind != Inventory || held.slept != 8 {
		t.Fatalf("got %q after %d waits", l.Operation.Kind, held.slept)
	}

	if h, err := GetHost(t.Context(), f.c.DB.SQL(), f.p.id); err != nil || h.ClockOff != 0 {
		t.Fatalf("the wait counts as an error of the host's clock: %s, %v", h.ClockOff, err)
	}

	// The job that never offers anything ends the wait within the time an agent gives a request.
	held.while = nil
	due(0)
	from := f.clk.Now()
	if l := poll(); l.ID != "" || f.clk.Now().Sub(from) != AgentHold {
		t.Fatalf("held for %s", f.clk.Now().Sub(from))
	}
}

// The question is asked four times a second for every agent that waits, so it
// must not read the due jobs of all other connections.
func TestTheWaitForAJobReadsOnlyTheJobsOfItsConnection(t *testing.T) {
	t.Parallel()
	c, _, _ := newTestChannel(t)
	rows, err := c.DB.SQL().QueryContext(t.Context(), `EXPLAIN QUERY PLAN SELECT EXISTS(SELECT 1 FROM jobs WHERE lock_key='connection:'||(SELECT connection_id FROM worker_hosts WHERE id=?1) AND state IN ('queued','running') AND next_run_ms<=?2)`, "wrk_test", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var id, parent, unused int
		var step string
		if err := rows.Scan(&id, &parent, &unused, &step); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(step + "\n")
	}
	if err := rows.Err(); err != nil || !strings.Contains(plan.String(), "jobs_by_lock (lock_key=? AND state=? AND next_run_ms<?)") {
		t.Fatalf("plan (%v):\n%s", err, plan.String())
	}
}
