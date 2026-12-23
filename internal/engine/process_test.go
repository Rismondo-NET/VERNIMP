package engine

import (
	"context"
	"errors"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
)

type panicProbe struct {
	*script
	finishedWithLock bool
}

func (h *panicProbe) Finished(ctx context.Context, _ Job, _ string, _ error) error {
	// The pass must still own this identity, not just be able to acquire a new one.
	h.finishedWithLock = processwork.LockDevice(ctx, "other") != nil && processwork.LockDevice(ctx, "device") == nil
	return nil
}

func TestAbnormalPassCleanup(t *testing.T) {
	for _, workers := range []int{1, processwork.Capacity} {
		for _, exit := range []string{"panic", "goexit"} {
			t.Run(exit+"/workers="+strconv.Itoa(workers), func(t *testing.T) {
				h := &panicProbe{script: &script{}}
				h.steps = []Step{{Name: "work", Do: func(ctx context.Context, _ Job) error {
					if err := processwork.LockDevice(ctx, "device"); err != nil {
						return err
					}
					if exit == "goexit" {
						runtime.Goexit()
					}
					panic("synthetic handler failure")
				}}}
				e, _ := setup(t, h)
				e.Concurrency = workers
				j := submit(t, e, "abnormal")
				// Inline Goexit unwinds the caller of Tick as well.
				done := make(chan struct{})
				go func() {
					defer close(done)
					if n, err := e.Tick(t.Context()); n != 1 || err != nil {
						t.Errorf("tick: %d %v", n, err)
					}
					e.Wait()
				}()
				select {
				case <-done:
				case <-clock.Real().After(10 * time.Second):
					t.Fatal("pass did not drain")
				}
				got := state(t, e, j.ID)
				if exit == "panic" && (got.State != JobNeedsAttention || !h.finishedWithLock) {
					t.Fatalf("panic: state=%s, cleanup held device=%v", got.State, h.finishedWithLock)
				}
				if exit == "goexit" && got.State != JobRunning {
					t.Fatalf("interrupted pass: state=%s", got.State)
				}
				steps, err := e.Steps(t.Context(), j.ID)
				if err != nil || len(steps) != 1 || steps[0].State != StepIntended {
					t.Fatal("interrupted step lost its open intent", err)
				}
				if e.Running() != 0 {
					t.Error("leaked inflight entry")
				}
				for range processwork.Capacity {
					place := e.share.Try(e.Clock, processwork.Work)
					if place == nil {
						t.Fatal("leaked budget slot")
					}
					defer place.Leave()
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				pass, unlock := e.share.Begin(ctx)
				defer unlock()
				locked := make(chan error, 1)
				go func() { locked <- processwork.LockDevice(pass, "device") }()
				select {
				case err := <-locked:
					if err != nil {
						t.Fatal(err)
					}
				case <-clock.Real().After(5 * time.Second):
					t.Fatal("leaked device lock")
				}
			})
		}
	}
}

// No shared mutable handler state: multiple jobs may finish concurrently.
type blockedHandler struct {
	*script
	entered chan struct{}
	unblock chan struct{}
}

func (h blockedHandler) Finished(context.Context, Job, string, error) error { return nil }
func (h blockedHandler) Steps(Job) []Step {
	return []Step{{Name: "work", Do: func(context.Context, Job) error { h.entered <- struct{}{}; <-h.unblock; return nil }}}
}

type blockedCell struct {
	e *Engine
	h blockedHandler
}

func cellHarness(t *testing.T) (*clock.Fake, func() blockedCell, func(blockedCell, int)) {
	var budget processwork.Budget
	clk := clock.NewFake(time.Unix(1000, 0))
	newCell := func() blockedCell {
		h := blockedHandler{&script{}, make(chan struct{}, 12), make(chan struct{}, 12)}
		fixture, _ := setup(t, h)
		e := NewWithBudget(fixture.DB, clk, fixture.Audit, fixture.Log, &budget)
		e.Register("k", h)
		t.Cleanup(func() { close(h.unblock); e.Stop() })
		for i := range 10 {
			submit(t, e, strconv.Itoa(i))
		}
		return blockedCell{e, h}
	}
	tick := func(c blockedCell, want int) {
		t.Helper()
		if got, err := c.e.Tick(t.Context()); err != nil || got != want {
			t.Fatalf("started %d, want %d: %v", got, want, err)
		}
		for range want {
			select {
			case <-c.h.entered:
			case <-clock.Real().After(10 * time.Second):
				t.Fatal("job not started")
			}
		}
	}
	return clk, newCell, tick
}

func TestCellTurnsAndWithdrawal(t *testing.T) {
	clk, newCell, tick := cellHarness(t)
	// Three blocked cells, one hot cell and three queued peers, each with its own DB.
	hot, held, failed, next := newCell(), newCell(), newCell(), newCell()
	for range 3 {
		tick(newCell(), 1)
	}
	tick(hot, 1)
	tick(held, 0)
	tick(failed, 0)
	tick(next, 0)
	hot.h.unblock <- struct{}{}
	hot.e.Wait()
	for range 5 {
		clk.Advance(time.Second)
		tick(hot, 0)
	}
	held.e.CanRun = func(context.Context) (bool, error) { return false, nil }
	tick(held, 0)
	tick(next, 0) // failed still has the first turn
	gateErr := errors.New("gate unavailable")
	failed.e.CanRun = func(context.Context) (bool, error) { return false, gateErr }
	if n, err := failed.e.Tick(t.Context()); n != 0 || !errors.Is(err, gateErr) {
		t.Fatalf("gate error: %d %v", n, err)
	}
	tick(hot, 0)
	tick(next, 1) // both withdrawn turns must be gone
	next.h.unblock <- struct{}{}
	next.e.Wait()
	tick(next, 0)
	tick(hot, 1)
}

func TestCellLateRegistrationAndClose(t *testing.T) {
	_, newCell, tick := cellHarness(t)
	a := newCell()
	tick(a, 4)
	b, c, d := newCell(), newCell(), newCell()
	tick(b, 0)
	if a.e.Running() != 4 {
		t.Fatal("late registration preempted running jobs")
	}
	for range 3 {
		a.h.unblock <- struct{}{}
	}
	waitFor(t, "three slots to drain", func() bool { return a.e.Running() == 1 })
	tick(a, 0) // exactly four cells, three idle reservations
	tick(b, 1)
	tick(c, 1)
	tick(d, 1)
	e := newCell()
	tick(e, 0) // queue a turn above capacity
	d.h.unblock <- struct{}{}
	d.e.Stop() // five to four: the old FIFO no longer applies
	tick(a, 0)
	f := newCell()
	tick(f, 1) // returning to five must not resurrect e's old turn
	tick(e, 0)
	f.h.unblock <- struct{}{}
	f.e.Stop()
	tick(e, 1)
}

func TestCellMinimumAndDrain(t *testing.T) {
	clk, newCell, tick := cellHarness(t)
	a, b, c := newCell(), newCell(), newCell()
	tick(a, 2)
	for range 5 {
		clk.Advance(time.Second)
		tick(a, 0)
	}
	tick(b, 1)
	tick(c, 1)
	if a.e.Running()+b.e.Running()+c.e.Running() != 4 {
		t.Fatal("wrong total concurrency")
	}
	// A is blocked and stopping. B and C still get their minimum on every pass.
	stopped := make(chan struct{})
	go func() { a.e.Stop(); close(stopped) }()
	for range 3 {
		b.h.unblock <- struct{}{}
		b.e.Wait()
		c.h.unblock <- struct{}{}
		c.e.Wait()
		clk.Advance(time.Second)
		tick(b, 1)
		tick(c, 1)
	}
	select {
	case <-stopped:
		t.Fatal("stopped with jobs in flight")
	default:
	}
	a.h.unblock <- struct{}{}
	a.h.unblock <- struct{}{}
	<-stopped
	tick(a, 0)
	tick(b, 2)
	for range 3 {
		b.h.unblock <- struct{}{}
	}
	b.e.Stop()
	tick(c, 3)
	if c.e.Running() != 4 {
		t.Fatal("sole cell did not recover four slots")
	}
}

// A step that hangs ends by its context. Its outcome is unknown, so the next
// pass reads back before it does anything again.
func TestOverlongStepIsReadBack(t *testing.T) {
	var did, read int
	h := &script{steps: []Step{{Name: "write",
		Do:        func(ctx context.Context, _ Job) error { did++; <-ctx.Done(); return ctx.Err() },
		Reconcile: func(ctx context.Context, _ Job) (bool, error) { read++; return true, nil },
	}}}
	e, clk := setup(t, h)
	e.passLimit = 300 * time.Millisecond
	j := submit(t, e, "overlong")
	run(t, e)
	steps, err := e.Steps(t.Context(), j.ID)
	if err != nil || len(steps) != 1 || steps[0].State != StepUnknown || steps[0].Attempts != 1 {
		t.Fatalf("the outcome of a step that hung is not unknown: %+v %v", steps, err)
	}
	if got := state(t, e, j.ID); got.State != JobQueued || !got.NextRun.After(clk.Now()) {
		t.Fatalf("no spaced retry: %+v", got)
	}
	e.passLimit = processwork.PassLimit
	clk.Advance(time.Hour)
	run(t, e)
	if got := state(t, e, j.ID); got.State != JobSucceeded || did != 1 || read != 1 {
		t.Fatalf("state %s, %d writes, %d reads", got.State, did, read)
	}
}

// The pass that starts a job ends long before the job.
func TestJobOutlivesThePassThatStartedIt(t *testing.T) {
	passed := make(chan struct{})
	h := &script{steps: []Step{{Name: "read", Do: func(ctx context.Context, _ Job) error {
		<-passed
		select {
		case <-ctx.Done():
		case <-clock.Real().After(50 * time.Millisecond):
		}
		return ctx.Err()
	}}}}
	e, clk := setup(t, h)
	e.Concurrency = 2
	j := submit(t, e, "outlives")
	s := processwork.NewScheduler(clk)
	g := s.Group(t.Context())
	g.Add("schedule", 0, func(ctx context.Context) time.Duration {
		if n, err := e.Tick(ctx); n != 1 || err != nil {
			t.Errorf("started %d, %v", n, err)
		}
		return 0
	})
	g.Worked = func(context.Context, string) { close(passed) }
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { defer close(ended); s.Run(ctx) }()
	<-passed
	e.Wait()
	cancel()
	<-ended
	g.Stop()
	if got := state(t, e, j.ID); got.State != JobSucceeded {
		t.Fatalf("the job ended with the pass that started it: %s", got.State)
	}
}

// fourth is the engine of one of four tenants, so it has one place in each
// lane. drive ticks every two seconds until ran, and a pass lasts longer than
// the tick that starts it.
func fourth(t *testing.T) (e *Engine, passes chan struct{}, drive func(ticks int, ran func() bool) bool) {
	e, clk := setup(t, &script{})
	b := &processwork.Budget{}
	for range 3 {
		b.Register()
	}
	e.share, e.Concurrency = b.Register(), processwork.Capacity
	passes = make(chan struct{})
	return e, passes, func(ticks int, ran func() bool) bool {
		for range ticks {
			n, err := e.Tick(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			for range n {
				passes <- struct{}{}
			}
			e.Wait()
			if ran() {
				return true
			}
			clk.Advance(2 * time.Second)
		}
		return false
	}
}

func TestWaitingJobsLeaveRoomForARenewal(t *testing.T) {
	e, passes, drive := fourth(t)
	waits, renewed := 0, false
	e.Register("waits", &script{steps: []Step{{Name: "order", Do: func(context.Context, Job) error {
		<-passes
		waits++
		return &Wait{After: time.Minute, Free: true, Reason: "a name"}
	}}}})
	e.Register("renew", &script{steps: []Step{{Name: "order", Do: func(context.Context, Job) error { <-passes; renewed = true; return nil }}}})
	const waiting = 40 // one place and a tick every two seconds: 30 fit into a minute
	for i := range waiting + 1 {
		spec := JobSpec{Kind: "waits", IdempotencyKey: strconv.Itoa(i)}
		if i == waiting {
			spec.Kind = "renew"
		}
		if _, _, err := e.Submit(t.Context(), spec); err != nil {
			t.Fatal(err)
		}
	}
	if !drive(3*waiting, func() bool { return renewed }) {
		t.Fatalf("the renewal did not start beside %d passes of %d waiting jobs", waits, waiting)
	}
}

func TestScanGivesWayToTheChecksOfItsTenant(t *testing.T) {
	e, passes, drive := fourth(t)
	scans, checked := 0, false
	e.RegisterObserver("scan", &script{steps: []Step{{Name: "scan", Do: func(context.Context, Job) error {
		<-passes
		scans++
		return &Wait{After: time.Second, Free: true, Reason: "gives way"}
	}}}})
	e.RegisterObserver("check", &script{steps: []Step{{Name: "check", Do: func(context.Context, Job) error { <-passes; checked = true; return nil }}}})
	for _, kind := range []string{"scan", "check"} {
		if _, _, err := e.Submit(t.Context(), JobSpec{Kind: kind, IdempotencyKey: kind}); err != nil {
			t.Fatal(err)
		}
	}
	if !drive(10, func() bool { return checked }) {
		t.Fatalf("no check beside %d passes of the scan", scans)
	}
}
