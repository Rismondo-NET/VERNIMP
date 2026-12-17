package engine

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
)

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

func TestCellMinimumAndDrain(t *testing.T) {
	var budget processwork.Budget
	clk := clock.NewFake(time.Unix(1000, 0))
	type cell struct {
		e *Engine
		h blockedHandler
	}
	newCell := func() cell {
		h := blockedHandler{&script{}, make(chan struct{}, 12), make(chan struct{}, 12)}
		fixture, _ := setup(t, h)
		e := NewWithBudget(fixture.DB, clk, fixture.Audit, fixture.Log, &budget)
		e.Register("k", h)
		t.Cleanup(func() { close(h.unblock); e.Stop() })
		for i := range 10 {
			submit(t, e, strconv.Itoa(i))
		}
		return cell{e, h}
	}
	tick := func(c cell, want int) {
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
