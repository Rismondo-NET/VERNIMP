package engine

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

type script struct {
	steps    []Step
	gate     error
	rejected int
	finished []string
}

func (s *script) Steps(Job) []Step                                         { return s.steps }
func (s *script) Gate(context.Context, Job, string) error                  { return s.gate }
func (s *script) Retrying(context.Context, *sql.Tx, Job) ([]string, error) { return nil, nil }
func (s *script) Rejected(context.Context, Job, string, *remote.Error) error {
	s.rejected++
	return nil
}
func (s *script) Finished(_ context.Context, j Job, _ string, _ error) error {
	s.finished = append(s.finished, j.State)
	return nil
}

func setup(t *testing.T, h Handler) (*Engine, *clock.Fake) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "e.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	clk := clock.NewFake(clock.Real().Now())
	e := New(db, clk, audit.New(db, clk), slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.Concurrency = 1
	e.Random = func() float64 { return 0.5 }
	e.Register("k", h)
	return e, clk
}

func submit(t *testing.T, e *Engine, key string) Job {
	t.Helper()
	j, _, err := e.Submit(context.Background(), JobSpec{Kind: "k", IdempotencyKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func state(t *testing.T, e *Engine, id string) Job {
	t.Helper()
	j, err := e.Job(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func run(t *testing.T, e *Engine) {
	t.Helper()
	if err := e.RunDue(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestCancelledAfterDueSelectionDoesNotRestart(t *testing.T) {
	t.Parallel()
	h := &script{steps: []Step{{Name: "read", Do: func(context.Context, Job) error {
		t.Fatal("a cancelled job ran")
		return nil
	}}}}
	e, _ := setup(t, h)
	ctx := context.Background()
	j := submit(t, e, "pending")
	due, err := e.due(ctx)
	if err != nil || len(due) != 1 {
		t.Fatalf("due jobs %d, err %v", len(due), err)
	}
	if err := e.Cancel(ctx, j.ID, "admin", "schedule removed"); err != nil {
		t.Fatal(err)
	}
	if err := e.run(ctx, due[0]); err != nil {
		t.Fatal(err)
	}
	if got := state(t, e, j.ID); got.State != JobCancelled || got.LastError != "schedule removed" || len(h.finished) != 0 {
		t.Fatalf("state %s, error %s, notifications %d", got.State, got.LastError, len(h.finished))
	}
}

func TestDuplicateSubmissionIsOneJob(t *testing.T) {
	t.Parallel()
	calls := 0
	h := &script{steps: []Step{{Name: "a", Do: func(context.Context, Job) error { calls++; return nil }}}}
	e, _ := setup(t, h)
	ctx := context.Background()
	first, created, err := e.Submit(ctx, JobSpec{Kind: "k", IdempotencyKey: "same"})
	if err != nil || !created {
		t.Fatalf("first: %v %v", created, err)
	}
	second, created, err := e.Submit(ctx, JobSpec{Kind: "k", IdempotencyKey: "same"})
	if err != nil || created || second.ID != first.ID {
		t.Fatalf("second submission must return the existing job: %v %v %v", created, second.ID, err)
	}
	run(t, e)
	if jobs, _ := e.Jobs(ctx); len(jobs) != 1 || calls != 1 {
		t.Fatalf("jobs=%d calls=%d", len(jobs), calls)
	}
}

func TestUnknownOutcomeIsReconciledBeforeRepeating(t *testing.T) {
	t.Parallel()
	var log []string
	applied := false
	h := &script{steps: []Step{{
		Name: "write",
		Do: func(context.Context, Job) error {
			log = append(log, "do")
			applied = true
			return errors.New("connection reset") // unclassified: unknown
		},
		Reconcile: func(context.Context, Job) (bool, error) {
			log = append(log, "reconcile")
			return applied, nil
		},
	}}}
	e, clk := setup(t, h)
	j := submit(t, e, "x")
	run(t, e)
	steps, _ := e.Steps(context.Background(), j.ID)
	if steps[0].State != StepUnknown {
		t.Fatalf("state %s", steps[0].State)
	}
	clk.Advance(time.Minute)
	run(t, e)
	if state(t, e, j.ID).State != JobSucceeded || len(log) != 2 || log[1] != "reconcile" {
		t.Fatalf("log=%v state=%s", log, state(t, e, j.ID).State)
	}
}

func TestRetriesAreBoundedAndParkTheJob(t *testing.T) {
	t.Parallel()
	calls := 0
	h := &script{steps: []Step{{Name: "a", Do: func(context.Context, Job) error {
		calls++
		return remote.Errorf(remote.Retryable, "down")
	}}}}
	e, clk := setup(t, h)
	e.Policy.MaxAttempts = 3
	j := submit(t, e, "x")
	for range 10 {
		run(t, e)
		clk.Advance(time.Hour)
	}
	if calls != 3 || state(t, e, j.ID).State != JobNeedsAttention {
		t.Fatalf("calls=%d state=%s", calls, state(t, e, j.ID).State)
	}
	if len(h.finished) != 1 || h.finished[0] != JobNeedsAttention {
		t.Fatalf("finished=%v", h.finished)
	}
	if _, err := e.Retry(context.Background(), j.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	run(t, e)
	if calls != 4 {
		t.Fatalf("operator retry must run again, calls=%d", calls)
	}
}

func TestBackoffGrowsAndIsCapped(t *testing.T) {
	t.Parallel()
	p := Policy{BaseDelay: time.Second, MaxDelay: 10 * time.Second, Jitter: 0.2}
	if p.Backoff(1, 0.5) != time.Second || p.Backoff(3, 0.5) != 4*time.Second || p.Backoff(30, 0.5) != 10*time.Second {
		t.Fatal(p.Backoff(1, 0.5), p.Backoff(3, 0.5), p.Backoff(30, 0.5))
	}
	if p.Backoff(1, 0) != 800*time.Millisecond || p.Backoff(1, 1) != 1200*time.Millisecond {
		t.Fatal("jitter must stay within the fraction")
	}
}

func TestRateLimitPausesOnlyThatHost(t *testing.T) {
	t.Parallel()
	calls := map[string]int{}
	mk := func(name, host string, fail bool) Step {
		return Step{Name: name,
			Hosts: func(context.Context, Job) ([]string, error) { return []string{host}, nil },
			Do: func(context.Context, Job) error {
				calls[name]++
				if fail && calls[name] == 1 {
					return &remote.Error{Kind: remote.RateLimited, Host: host, RetryAfter: 10 * time.Minute, Msg: "429"}
				}
				return nil
			}}
	}
	a := &script{steps: []Step{mk("a", "one:1", true)}}
	b := &script{steps: []Step{mk("b", "one:1", false)}}
	c := &script{steps: []Step{mk("c", "two:2", false)}}
	e, clk := setup(t, a)
	e.Register("b", b)
	e.Register("c", c)
	submit(t, e, "a")
	run(t, e)
	for _, k := range []string{"b", "c"} {
		if _, _, err := e.Submit(context.Background(), JobSpec{Kind: k, IdempotencyKey: k}); err != nil {
			t.Fatal(err)
		}
	}
	run(t, e)
	if calls["b"] != 0 || calls["c"] != 1 {
		t.Fatalf("pause must hold back only the same host: %v", calls)
	}
	clk.Advance(10*time.Minute - time.Second)
	run(t, e)
	if calls["a"] != 1 || calls["b"] != 0 {
		t.Fatalf("resumed too early: %v", calls)
	}
	clk.Advance(2 * time.Second)
	run(t, e)
	if calls["a"] != 2 || calls["b"] != 1 {
		t.Fatalf("did not resume after Retry-After: %v", calls)
	}
}

func TestUnauthorizedIsTerminalOnFirstSight(t *testing.T) {
	t.Parallel()
	calls := 0
	h := &script{steps: []Step{{Name: "a", Do: func(context.Context, Job) error {
		calls++
		return remote.Errorf(remote.Unauthorized, "401")
	}}}}
	e, clk := setup(t, h)
	j := submit(t, e, "x")
	for range 3 {
		run(t, e)
		clk.Advance(time.Hour)
	}
	if calls != 1 || h.rejected != 1 || state(t, e, j.ID).State != JobNeedsAttention {
		t.Fatalf("calls=%d rejected=%d state=%s", calls, h.rejected, state(t, e, j.ID).State)
	}
}

func TestGateRefusesBeforeTheStepRuns(t *testing.T) {
	t.Parallel()
	calls := 0
	h := &script{gate: remote.Errorf(remote.Terminal, "not allowed"), steps: []Step{{Name: "a", Do: func(context.Context, Job) error { calls++; return nil }}}}
	e, _ := setup(t, h)
	j := submit(t, e, "x")
	run(t, e)
	if calls != 0 || state(t, e, j.ID).State != JobFailed {
		t.Fatalf("calls=%d state=%s", calls, state(t, e, j.ID).State)
	}
}

func TestJobsWithOneLockKeyRunInOrder(t *testing.T) {
	t.Parallel()
	var order []string
	h := &script{}
	h.steps = []Step{{Name: "a", Do: func(_ context.Context, j Job) error {
		order = append(order, j.IdempotencyKey)
		if len(order) == 1 {
			return remote.Errorf(remote.Retryable, "later")
		}
		return nil
	}}}
	e, clk := setup(t, h)
	ctx := context.Background()
	for _, k := range []string{"first", "second"} {
		if _, _, err := e.Submit(ctx, JobSpec{Kind: "k", IdempotencyKey: k, LockKey: "L"}); err != nil {
			t.Fatal(err)
		}
	}
	run(t, e)
	if len(order) != 1 {
		t.Fatalf("second job must wait behind the first: %v", order)
	}
	clk.Advance(time.Minute)
	run(t, e)
	if len(order) != 3 || order[1] != "first" || order[2] != "second" {
		t.Fatalf("order %v", order)
	}
}

func TestCrashLeavesIntentAndRecoveryReconciles(t *testing.T) {
	t.Parallel()
	effects := 0
	h := &script{steps: []Step{{Name: "a",
		Do:        func(context.Context, Job) error { effects++; return nil },
		Reconcile: func(context.Context, Job) (bool, error) { return effects > 0, nil },
	}}}
	e, _ := setup(t, h)
	crashed := false
	e.Crash = func(_, _ string, at CrashPoint) bool {
		if at == BeforeOutcome && !crashed {
			crashed = true
			return true
		}
		return false
	}
	j := submit(t, e, "x")
	if err := e.RunDue(context.Background()); !errors.Is(err, ErrCrashed) {
		t.Fatalf("want crash, got %v", err)
	}
	steps, _ := e.Steps(context.Background(), j.ID)
	if steps[0].State != StepIntended {
		t.Fatalf("intent must survive the crash, state %s", steps[0].State)
	}
	run(t, e)
	if effects != 1 || state(t, e, j.ID).State != JobSucceeded {
		t.Fatalf("effects=%d", effects)
	}
}

// A step without Reconcile declares Do safe to repeat. A process that dies
// after every intent still runs it at most MaxAttempts times, each open intent
// counting as one attempt, and then parks the job with the outcome unknown
// instead of calling Do again.
func TestCrashWithoutReconcileStopsAtAttemptLimit(t *testing.T) {
	t.Parallel()
	for _, point := range []CrashPoint{AfterIntent, BeforeOutcome} {
		t.Run(string(point), func(t *testing.T) {
			calls := 0
			h := &script{steps: []Step{{Name: "a", Do: func(context.Context, Job) error { calls++; return nil }}}}
			e, clk := setup(t, h)
			e.Policy.MaxAttempts = 3
			e.Crash = func(_, _ string, at CrashPoint) bool { return at == point }
			j := submit(t, e, "x")
			restarts := 0
			for ; restarts < 10; restarts++ {
				err := e.RunDue(context.Background())
				if err == nil {
					break
				}
				if !errors.Is(err, ErrCrashed) {
					t.Fatalf("restart %d: %v", restarts, err)
				}
				clk.Advance(time.Hour)
			}
			want := 3
			if point == AfterIntent {
				want = 0
			}
			steps, err := e.Steps(context.Background(), j.ID)
			if err != nil {
				t.Fatal(err)
			}
			got := state(t, e, j.ID)
			if restarts != 3 || calls != want || got.State != JobNeedsAttention ||
				steps[0].State != StepUnknown || steps[0].Attempts != 3 || len(h.finished) != 1 {
				t.Fatalf("restarts=%d calls=%d job=%s step=%s attempts=%d finished=%v",
					restarts, calls, got.State, steps[0].State, steps[0].Attempts, h.finished)
			}
			// Parked means parked: a later pass calls nothing.
			clk.Advance(24 * time.Hour)
			run(t, e)
			if calls != want || state(t, e, j.ID).State != JobNeedsAttention {
				t.Fatalf("parked job ran again: calls=%d", calls)
			}
		})
	}
}

// A restart finds an open intent, and something that has to pass before the
// step (the gate, the host lookup, a paused consumer) fails for the moment.
// The step must stay unknown and be read back before any second side effect.
func TestOpenIntentSurvivesATransientRefusalAfterRestart(t *testing.T) {
	t.Parallel()
	down := remote.Errorf(remote.Retryable, "database is busy")
	for name, refuse := range map[string]func(*script, bool){
		"gate fails": func(h *script, on bool) {
			h.gate = nil
			if on {
				h.gate = down
			}
		},
		"gate waits": func(h *script, on bool) {
			h.gate = nil
			if on {
				h.gate = &Wait{After: time.Minute, Reason: "paused"}
			}
		},
		"host lookup fails": func(h *script, on bool) {
			h.steps[0].Hosts = func(context.Context, Job) ([]string, error) {
				if on {
					return nil, down
				}
				return nil, nil
			}
		},
	} {
		for _, point := range []CrashPoint{AfterIntent, BeforeOutcome} {
			t.Run(name+" "+string(point), func(t *testing.T) {
				var log []string
				applied := false
				h := &script{steps: []Step{{Name: "write",
					Do: func(context.Context, Job) error {
						log = append(log, "do")
						applied = true
						return nil
					},
					Reconcile: func(context.Context, Job) (bool, error) {
						log = append(log, "reconcile")
						return applied, nil
					},
				}}}
				e, clk := setup(t, h)
				crashed := false
				e.Crash = func(_, _ string, at CrashPoint) bool {
					if at == point && !crashed {
						crashed = true
						return true
					}
					return false
				}
				j := submit(t, e, "x")
				if err := e.RunDue(context.Background()); !errors.Is(err, ErrCrashed) {
					t.Fatalf("want crash, got %v", err)
				}
				log = nil

				refuse(h, true)
				run(t, e)
				steps, err := e.Steps(context.Background(), j.ID)
				if err != nil {
					t.Fatal(err)
				}
				if steps[0].State != StepUnknown || len(log) != 0 {
					t.Fatalf("step state=%s calls=%v, want unknown and nothing called", steps[0].State, log)
				}

				refuse(h, false)
				clk.Advance(time.Hour)
				run(t, e)
				want := []string{"reconcile"}
				if point == AfterIntent {
					want = []string{"reconcile", "do"} // nothing was applied
				}
				if !slices.Equal(log, want) || state(t, e, j.ID).State != JobSucceeded {
					t.Fatalf("calls=%v want %v, job %s", log, want, state(t, e, j.ID).State)
				}
			})
		}
	}
}

// gated is a handler whose single step blocks until released, so that tests
// can hold jobs in flight.
type gated struct {
	script
	started chan string
	release chan struct{}
	panics  bool
}

func newGated(panics bool) *gated {
	g := &gated{started: make(chan string, 16), release: make(chan struct{}), panics: panics}
	g.steps = []Step{{Name: "work", Do: func(ctx context.Context, j Job) error {
		g.started <- j.IdempotencyKey
		if g.panics {
			panic("boom " + j.IdempotencyKey)
		}
		select {
		case <-g.release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}}}
	return g
}

func (g *gated) wait(t *testing.T, want int) []string {
	t.Helper()
	var got []string
	for len(got) < want {
		select {
		case k := <-g.started:
			got = append(got, k)
		case <-clock.Real().After(10 * time.Second):
			t.Fatalf("only %v started, want %d", got, want)
		}
	}
	return got
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 2000; i++ {
		if ok() {
			return
		}
		_ = clock.Real().Sleep(context.Background(), 5*time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// One slow job does not hold up a pass: the others start, and run to the end
// while it is still going.
func TestSlowJobDoesNotHoldUpOthers(t *testing.T) {
	t.Parallel()
	g := newGated(false)
	e, _ := setup(t, g)
	e.Concurrency = 3
	slow := submit(t, e, "slow")
	started, err := e.Tick(context.Background())
	if err != nil || started != 1 {
		t.Fatalf("first tick: %d %v", started, err)
	}
	g.wait(t, 1)
	// The slow job is still running; a later pass starts a new job at once.
	fast := submit(t, e, "fast")
	if n, err := e.Tick(context.Background()); err != nil || n != 1 {
		t.Fatalf("second tick: %d %v", n, err)
	}
	g.wait(t, 1)
	if e.Running() != 2 {
		t.Errorf("running: %d", e.Running())
	}
	close(g.release)
	e.Wait()
	for _, j := range []Job{slow, fast} {
		if got := state(t, e, j.ID); got.State != JobSucceeded {
			t.Errorf("%s: %s", j.IdempotencyKey, got.State)
		}
	}
}

// Scans take only the places of scans, however many wait: a renewal starts
// beside them at once.
func TestScansLeaveRoomForWork(t *testing.T) {
	t.Parallel()
	g := newGated(false)
	e, _ := setup(t, g)
	e.RegisterObserver("look", g)
	e.Concurrency = 2
	ctx := t.Context()
	for i := range 5 {
		if _, _, err := e.Submit(ctx, JobSpec{Kind: "look", IdempotencyKey: "scan" + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := e.Tick(ctx); err != nil || n != 2 {
		t.Fatalf("scans: %d %v", n, err)
	}
	g.wait(t, 2)
	submit(t, e, "renewal")
	if n, err := e.Tick(ctx); err != nil || n != 1 || !slices.Equal(g.wait(t, 1), []string{"renewal"}) {
		t.Fatalf("the renewal did not start beside the scans: %d %v", n, err)
	}
	close(g.release)
	e.Wait()
}

// The number of jobs in flight never exceeds the concurrency, and jobs that
// share a lock key never run together.
func TestConcurrencyAndLockKeysBoundTheJobsInFlight(t *testing.T) {
	t.Parallel()
	g := newGated(false)
	e, _ := setup(t, g)
	e.Concurrency = 2
	ctx := context.Background()
	for _, k := range []string{"a", "b", "c", "d"} {
		if _, _, err := e.Submit(ctx, JobSpec{Kind: "k", IdempotencyKey: k}); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := e.Tick(ctx); n != 2 {
		t.Fatalf("started %d with a bound of 2", n)
	}
	g.wait(t, 2)
	if n, _ := e.Tick(ctx); n != 0 || e.Running() != 2 {
		t.Errorf("a full engine started %d more, running %d", n, e.Running())
	}
	close(g.release)
	e.Wait()
	run(t, e)
	e.Wait()

	g2 := newGated(false)
	e2, _ := setup(t, g2)
	e2.Concurrency = 4
	for _, k := range []string{"x1", "x2"} {
		if _, _, err := e2.Submit(ctx, JobSpec{Kind: "k", IdempotencyKey: k, LockKey: "same"}); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := e2.Tick(ctx); n != 1 {
		t.Fatalf("two jobs with one lock key: %d started", n)
	}
	g2.wait(t, 1)
	if n, _ := e2.Tick(ctx); n != 0 {
		t.Errorf("the second job with the same lock key started while the first runs")
	}
	close(g2.release)
	e2.Wait()
	run(t, e2)
	e2.Wait()
	jobs, _ := e2.Jobs(ctx)
	for _, j := range jobs {
		if j.State != JobSucceeded {
			t.Errorf("%s: %s", j.IdempotencyKey, j.State)
		}
	}
}

// A job that fails with an error does not keep the jobs after it from starting.
func TestFailingPassDoesNotStopTheRestOfTheTick(t *testing.T) {
	t.Parallel()
	ran := map[string]bool{}
	h := &script{steps: []Step{{Name: "a", Do: func(_ context.Context, j Job) error { ran[j.IdempotencyKey] = true; return nil }}}}
	e, _ := setup(t, h)
	crashed := false
	e.Crash = func(_, _ string, at CrashPoint) bool {
		if at == AfterIntent && !crashed {
			crashed = true
			return true
		}
		return false
	}
	submit(t, e, "first")
	submit(t, e, "second")
	submit(t, e, "third")
	n, err := e.Tick(context.Background())
	if !errors.Is(err, ErrCrashed) || n != 3 {
		t.Fatalf("tick: %d %v", n, err)
	}
	if !ran["second"] || !ran["third"] {
		t.Errorf("jobs after the failing one did not run: %v", ran)
	}
}

// A panic in a step is the job's failure; the process and the other jobs carry
// on. The value of the panic can quote anything, so it is written nowhere.
func TestPanicInAStepParksTheJob(t *testing.T) {
	t.Parallel()
	g := newGated(true)
	g.finished = nil
	e, _ := setup(t, g)
	e.Concurrency = 3
	bad := submit(t, e, "bad")
	if n, err := e.Tick(context.Background()); err != nil || n != 1 {
		t.Fatalf("tick: %d %v", n, err)
	}
	e.Wait()
	got := state(t, e, bad.ID)
	if got.State != JobNeedsAttention || !strings.Contains(got.LastError, "panicked") || strings.Contains(got.LastError, "boom") {
		t.Fatalf("job: %s %q", got.State, got.LastError)
	}
	if e.Running() != 0 {
		t.Errorf("a panicked job is still counted as running")
	}
	// Inline mode behaves the same.
	g2 := newGated(true)
	e2, _ := setup(t, g2)
	bad2 := submit(t, e2, "bad2")
	if _, err := e2.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := state(t, e2, bad2.ID); got.State != JobNeedsAttention {
		t.Errorf("inline: %s", got.State)
	}
}

// What a step did before it panicked is unknown. It stays unknown until it is
// read back, is never repeated blindly, and one alert names the job meanwhile.
func TestPanicLeavesTheOutcomeUnknown(t *testing.T) {
	t.Parallel()
	done, read := 0, 0
	h := &script{steps: []Step{{Name: "write",
		Do:        func(context.Context, Job) error { done++; panic("after the write") },
		Reconcile: func(context.Context, Job) (bool, error) { read++; return true, nil }}}}
	e, _ := setup(t, h)
	j := submit(t, e, "x")
	ctx := context.Background()
	look := func(jobState, stepState string, alerts int) {
		t.Helper()
		var step string
		var open int
		if err := e.DB.SQL().QueryRowContext(ctx, `SELECT state FROM steps WHERE job_id=?`, j.ID).Scan(&step); err != nil {
			t.Fatal(err)
		}
		if err := e.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM alerts WHERE object_type='job' AND object_id=? AND condition=? AND state='open'`, j.ID, ConditionPassPanicked).Scan(&open); err != nil {
			t.Fatal(err)
		}
		if got := state(t, e, j.ID); got.State != jobState || step != stepState || open != alerts {
			t.Fatalf("job %s, step %s, %d alerts; want %s, %s, %d", got.State, step, open, jobState, stepState, alerts)
		}
	}
	if err := e.RunDue(ctx); err != nil {
		t.Fatal(err)
	}
	look(JobNeedsAttention, StepIntended, 1)
	if _, err := e.Retry(ctx, j.ID, "usr_1"); err != nil {
		t.Fatal(err)
	}
	if err := e.RunDue(ctx); err != nil {
		t.Fatal(err)
	}
	look(JobSucceeded, StepDone, 0)
	if done != 1 || read != 1 {
		t.Errorf("written %d times and read back %d times", done, read)
	}
}

// A decision about one subject must see all of its jobs, however many other
// jobs have come since.
func TestJobsOfSeesPastTheListingCap(t *testing.T) {
	t.Parallel()
	h := &script{steps: []Step{{Name: "a", Do: func(context.Context, Job) error { return nil }}}}
	e, _ := setup(t, h)
	ctx := context.Background()
	if _, _, err := e.Submit(ctx, JobSpec{Kind: "k", IdempotencyKey: "old", SubjectType: "certificate", SubjectID: "crt_1"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 600; i++ {
		if _, _, err := e.Submit(ctx, JobSpec{Kind: "k", IdempotencyKey: "other-" + strconv.Itoa(i), SubjectType: "certificate", SubjectID: "crt_2"}); err != nil {
			t.Fatal(err)
		}
	}
	all, err := e.Jobs(ctx)
	if err != nil || len(all) != 500 {
		t.Fatalf("listing: %d %v", len(all), err)
	}
	for _, j := range all {
		if j.SubjectID == "crt_1" {
			t.Fatal("the listing was supposed to be capped before the oldest job")
		}
	}
	mine, err := e.JobsOf(ctx, "k", "crt_1")
	if err != nil || len(mine) != 1 || mine[0].IdempotencyKey != "old" {
		t.Errorf("JobsOf: %v %v", mine, err)
	}
}

// finishPanics panics in Finished, the hook that records what a job's end means
// for the rest of the system.
type finishPanics struct{ script }

func (f *finishPanics) Finished(context.Context, Job, string, error) error { panic("finished boom") }

// A panic inside Finished is handled like any other panic of the job: the
// recovery calls Finished again to record the failure, and that second call
// must not take the process down.
func TestPanicInFinishedDoesNotCrashTheProcess(t *testing.T) {
	t.Parallel()
	h := &finishPanics{}
	h.steps = []Step{{Name: "a", Do: func(context.Context, Job) error { return nil }}}
	e, _ := setup(t, h)
	j := submit(t, e, "x")
	if _, err := e.Tick(context.Background()); err != nil {
		t.Fatalf("tick: %v", err)
	}
	got := state(t, e, j.ID)
	if got.State != JobNeedsAttention || !strings.Contains(got.LastError, "finishing it panicked too") || strings.Contains(got.LastError, "boom") {
		t.Fatalf("job: %s %q", got.State, got.LastError)
	}
	if e.Running() != 0 {
		t.Errorf("the job is still counted as running")
	}
}
