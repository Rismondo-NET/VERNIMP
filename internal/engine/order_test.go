package engine

import (
	"context"
	"slices"
	"testing"
	"time"
)

// Keep all workers in Do until we observe the entire first admission window.
// Don't share script.Finished's test-only slice across concurrent workers.
type admissionProbe struct{ *gated }

func (admissionProbe) Finished(context.Context, Job, string, error) error { return nil }

func TestCombinedFirstWindow(t *testing.T) {
	probe := admissionProbe{newGated(false)}
	fixture, clk := setup(t, probe)
	e := New(fixture.DB, clk, fixture.Audit, fixture.Log)
	e.Register("k", probe)
	defer func() { close(probe.release); e.Wait() }()
	for _, item := range []struct {
		key, lock string
		priority  int
	}{{"old", "a", 0}, {"tie1", "b", 2}, {"tie2", "c", 2}, {"tie3", "d", 2}, {"urgent", "a", 3}, {"recovery", "e", 0}} {
		j, _, err := e.Submit(t.Context(), JobSpec{Kind: "k", IdempotencyKey: item.key, LockKey: item.lock, Priority: item.priority})
		if err != nil {
			t.Fatal(err)
		}
		if item.key == "recovery" {
			if err := e.setJob(t.Context(), j, JobRunning, clk.Now(), "", nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n, err := e.Tick(t.Context()); err != nil || n != 4 {
		t.Fatalf("admitted %d: %v", n, err)
	}
	got := probe.wait(t, 4)
	slices.Sort(got)
	t.Logf("first four (sorted): %v", got)
	if !slices.Equal(got, []string{"recovery", "tie1", "tie2", "urgent"}) {
		t.Fatal(got)
	}
	if n, err := e.Tick(t.Context()); err != nil || n != 0 {
		t.Fatalf("full window admitted %d: %v", n, err)
	}
}

// Exercise the original Tick path with a deterministic worker. At four workers
// selection (not the order goroutines reach Do) is the observable contract.
func TestCombinedOrder(t *testing.T) {
	ctx := t.Context()
	var trace []string
	h := &script{steps: []Step{{Name: "work", Do: func(_ context.Context, j Job) error {
		trace = append(trace, j.IdempotencyKey)
		return nil
	}}}}
	e, clk := setup(t, h)
	for _, item := range []struct {
		key, lock string
		priority  int
	}{{"old", "a", 0}, {"tie1", "b", 2}, {"tie2", "c", 2}, {"urgent", "a", 3}, {"recovery", "d", 0}, {"later", "e", 4}, {"behind", "e", 0}} {
		j, _, err := e.Submit(ctx, JobSpec{Kind: "k", IdempotencyKey: item.key, LockKey: item.lock, Priority: item.priority})
		if err != nil {
			t.Fatal(err)
		}
		switch item.key {
		case "recovery":
			err = e.setJob(ctx, j, JobRunning, clk.Now(), "", nil)
		case "later":
			err = e.setJob(ctx, j, JobQueued, clk.Now().Add(time.Second), "", nil)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range []int{4, 1, 0, 1, 1, 0} {
		if i == 3 {
			clk.Advance(time.Second)
		}
		if n, err := e.Tick(ctx); err != nil || n != want {
			t.Fatalf("tick %d: %d %v, want %d", i, n, err, want)
		}
	}
	t.Logf("dispatch: %v", trace)
	if !slices.Equal(trace, []string{"recovery", "urgent", "tie1", "tie2", "old", "later", "behind"}) {
		t.Fatal(trace)
	}
	for _, key := range trace {
		j, err := e.JobByKey(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		lines, err := e.Journal(ctx, j.ID)
		if err != nil || len(lines) != 2 || lines[0].Event != "intent" || lines[1].Event != "outcome" || lines[1].Outcome != OutcomeSucceeded {
			t.Fatalf("%s: %v %v", key, lines, err)
		}
	}
}
