package engine

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// passing lets a job pass a waiting one that shares no service with it.
type passing struct {
	script
	do func(Job) error
}

func (p *passing) Steps(Job) []Step {
	return []Step{{Name: "write", Do: func(_ context.Context, j Job) error { return p.do(j) }}}
}

func (*passing) Independent(_ context.Context, waiting, later Job) (bool, error) {
	return !strings.ContainsAny(waiting.Params["service"], later.Params["service"]), nil
}

// A delivery that waits for another server gives its place back. Only what is
// independent passes it, one at a time, and the order inside a service stays.
func TestYieldedJobIsPassedOnlyByIndependentOnes(t *testing.T) {
	var passes []string
	ready, slow := false, 2
	h := &passing{}
	h.do = func(j Job) error {
		name := j.IdempotencyKey
		passes = append(passes, name)
		switch {
		case name == "farm" && !ready:
			return Yielding(&remote.Error{Kind: remote.Retryable, RetryAfter: time.Minute, Msg: "another server is not ready"})
		case name == "web" && slow > 0:
			slow--
			return &Wait{After: 2 * time.Minute, Reason: "the host works", Free: true}
		}
		return nil
	}
	e, clk := setup(t, h)
	add := func(key, service string) string {
		j, _, err := e.Submit(t.Context(), JobSpec{Kind: "k", IdempotencyKey: key, LockKey: "host", Params: map[string]string{"service": service}})
		if err != nil {
			t.Fatal(err)
		}
		return j.ID
	}
	farm := add("farm", "F")
	add("farm again", "F")
	web := add("web", "W")
	last := add("sql", "S")
	expect := func(want ...string) {
		t.Helper()
		run(t, e)
		if !slices.Equal(passes, want) {
			t.Fatalf("passes %v, want %v", passes, want)
		}
		passes = nil
	}
	expect("farm", "web") // web has begun, so nothing else may
	if !state(t, e, farm).Yielded || state(t, e, web).Yielded {
		t.Fatal("the wrong job gave its place back")
	}
	if next, ok, err := e.NextDue(t.Context()); err != nil || !ok || !next.Equal(clk.Now().Truncate(time.Millisecond).Add(2*time.Minute)) {
		t.Fatalf("next pass at %v, %v, %v", next, ok, err)
	}
	clk.Advance(90 * time.Second) // the farm is due, but another job is at work on the host
	expect()
	clk.Advance(time.Minute)
	expect("web")
	clk.Advance(2 * time.Minute)
	expect("web", "farm", "sql")
	if state(t, e, last).State != JobSucceeded {
		t.Fatal("a job of another service waited for the farm")
	}
	ready = true
	clk.Advance(5 * time.Minute)
	expect("farm", "farm again")
}

// A job that has to stay behind a waiting one keeps its own services too: a
// later job for one of them does not run before it.
func TestJobThatStaysBehindKeepsItsServices(t *testing.T) {
	var passes []string
	ready := false
	h := &passing{}
	h.do = func(j Job) error {
		passes = append(passes, j.IdempotencyKey)
		if j.IdempotencyKey == "x" && !ready {
			return Yielding(&Wait{After: time.Minute, Reason: "another server is not ready", Free: true})
		}
		return nil
	}
	e, clk := setup(t, h)
	add := func(key, services string) {
		if _, _, err := e.Submit(t.Context(), JobSpec{Kind: "k", IdempotencyKey: key, LockKey: "host", Params: map[string]string{"service": services}}); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(want ...string) {
		t.Helper()
		run(t, e)
		if !slices.Equal(passes, want) {
			t.Fatalf("passes %v, want %v", passes, want)
		}
		passes = nil
	}
	add("x", "X")
	add("x and y", "XY")
	add("y", "Y")
	add("y and v", "YV")
	add("v", "V")
	add("z", "Z")
	expect("x", "z")
	// The same after the server has started again.
	e = New(e.DB, clk, e.Audit, e.Log)
	e.Concurrency = 1
	e.Register("k", h)
	add("z again", "Z")
	clk.Advance(30 * time.Second)
	expect("z again")
	ready = true
	clk.Advance(time.Minute)
	expect("x", "x and y", "y", "y and v", "v")
}

// Without a word of the handler a waiting job keeps its place, and so does a
// job that waits for the host itself.
func TestOnlyAnExplicitYieldGivesThePlaceBack(t *testing.T) {
	for name, wait := range map[string]error{
		"plain wait":    &Wait{After: time.Minute, Reason: "the host works", Free: true},
		"plain failure": remote.Errorf(remote.Retryable, "no connection"),
	} {
		t.Run(name, func(t *testing.T) {
			other := false
			h := &passing{}
			h.do = func(j Job) error {
				if j.IdempotencyKey == "first" {
					return wait
				}
				other = true
				return nil
			}
			e, _ := setup(t, h)
			for _, key := range []string{"first", "second"} {
				if _, _, err := e.Submit(t.Context(), JobSpec{Kind: "k", IdempotencyKey: key, LockKey: "host", Params: map[string]string{"service": key}}); err != nil {
					t.Fatal(err)
				}
			}
			run(t, e)
			if other {
				t.Fatal("the second job passed the first")
			}
		})
	}
	plain := &script{steps: []Step{{Name: "write", Do: func(context.Context, Job) error {
		return Yielding(&Wait{After: time.Minute, Reason: "outside", Free: true})
	}}}}
	e, _ := setup(t, plain)
	var second Job
	for _, key := range []string{"first", "second"} {
		var err error
		if second, _, err = e.Submit(t.Context(), JobSpec{Kind: "k", IdempotencyKey: key, LockKey: "host"}); err != nil {
			t.Fatal(err)
		}
	}
	run(t, e)
	if steps, err := e.Steps(t.Context(), second.ID); err != nil || len(steps) != 0 {
		t.Fatalf("a handler that cannot tell was passed: %v, %v", steps, err)
	}
	if err := Yielding(nil); err != nil {
		t.Fatal(err)
	}
	if err := Yielding(errors.New("x")); !Yields(err) || err.Error() != "x" {
		t.Fatal(err)
	}
}

// A fresh wait asks the target again. An ordinary one goes on with the answers
// it has.
func TestFreshWaitAsksAgain(t *testing.T) {
	var asked []int
	fresh := true
	h := &script{steps: []Step{{Name: "write", Do: func(ctx context.Context, _ Job) error {
		call, _ := NextExternalCall(ctx)
		asked = append(asked, call.Attempt)
		if len(asked) == 3 {
			return nil
		}
		fresh = !fresh
		return &Wait{After: time.Minute, Reason: "window", Free: true, Fresh: !fresh}
	}}}}
	e, clk := setup(t, h)
	submit(t, e, "one")
	for range 3 {
		run(t, e)
		clk.Advance(time.Minute)
	}
	if !slices.Equal(asked, []int{0, 1, 1}) {
		t.Fatalf("attempts %v", asked)
	}
}

// Who may run and who goes first are two rules. A delivery that yielded takes no
// place, a renewal with a higher priority goes before the later delivery, and
// neither changes the order inside a service.
func TestYieldedJobAndPriority(t *testing.T) {
	var passes []string
	ready, suspended := false, false
	h := &passing{}
	h.do = func(j Job) error {
		passes = append(passes, j.IdempotencyKey)
		if j.IdempotencyKey == "farm" && !ready {
			return Yielding(&Wait{After: time.Minute, Reason: "another server is not ready", Free: true})
		}
		return nil
	}
	e, clk := setup(t, h)
	e.Permit = func(context.Context, store.Querier, string, ...string) error {
		if suspended {
			return &Wait{After: time.Minute, Reason: "the tenant is suspended", Free: true}
		}
		return nil
	}
	add := func(key, lock, service string, priority int) string {
		t.Helper()
		j, _, err := e.Submit(t.Context(), JobSpec{Kind: "k", IdempotencyKey: key, LockKey: lock, Priority: priority, Params: map[string]string{"service": service}})
		if err != nil {
			t.Fatal(err)
		}
		return j.ID
	}
	expect := func(want ...string) {
		t.Helper()
		run(t, e)
		if !slices.Equal(passes, want) {
			t.Fatalf("passes %v, want %v", passes, want)
		}
		passes = nil
	}
	farm := add("farm", "host", "F", 0)
	expect("farm")
	if j := state(t, e, farm); !j.Yielded || e.Running() != 0 || e.inLane(processwork.Work) != 0 || e.inLane(processwork.Observe) != 0 {
		t.Fatalf("the waiting job takes a place: %+v, %d running", j, e.Running())
	}
	add("farm again", "host", "F", 0)
	add("web", "host", "W", 0)
	add("renewal", "", "", 5)
	expect("renewal", "web")

	// All of them are due at the same time now.
	add("sql", "host", "S", 0)
	add("renewal again", "", "", 5)
	clk.Advance(time.Minute)
	expect("renewal again", "farm", "sql")

	// What the tenant may not do now does not continue either.
	suspended = true
	clk.Advance(time.Minute)
	expect()
	if j := state(t, e, farm); j.State != JobQueued || !strings.Contains(j.LastError, "the tenant is suspended") {
		t.Fatalf("the waiting job of a suspended tenant: %+v", j)
	}
	suspended, ready = false, true
	clk.Advance(time.Minute)
	expect("farm", "farm again")
}
