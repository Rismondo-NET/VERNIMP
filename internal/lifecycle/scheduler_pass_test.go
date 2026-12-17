package lifecycle

import (
	"context"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// Step at the delay boundary, after Run has joined each slow-pass goroutine.
type passClock struct {
	*clock.Fake
	steps []time.Duration
}

func (c *passClock) Sleep(_ context.Context, d time.Duration) error {
	if len(c.steps) == 0 {
		return context.Canceled
	}
	c.Advance(c.steps[0])
	c.steps = c.steps[1:]
	return nil
}

func TestRunAndSchedulerPassSequence(t *testing.T) {
	trace := func(run bool) []string {
		f := newInitFixture(t)
		s := f.s
		clk := &passClock{f.clk, []time.Duration{time.Second, time.Hour, time.Second}}
		s.Clock = clk
		s.Log = slog.New(slog.DiscardHandler)
		s.Issuer = &acme.Issuer{DB: f.db, Clock: clk, Audit: s.Audit}
		s.Deployer = nil
		f.exec(`UPDATE certificates SET paused=1`)
		var actions []string
		n := 0
		s.UpdateWork = func() (func(), bool) {
			n++
			actions = append(actions, "admission")
			return func() { actions = append(actions, "release") }, n != 2
		}
		s.UpdateHold = func() (bool, error) { actions = append(actions, "hold"); return n == 2, nil }
		s.Engine.CanRun = func(context.Context) (bool, error) { actions = append(actions, "tick"); return true, nil }
		s.SchedulerResult = func(ok bool) {
			if !ok {
				t.Error("unhealthy")
			}
			actions = append(actions, "result")
		}
		if run {
			s.Run(t.Context(), time.Second)
		} else {
			pass := s.SchedulerPass(time.Second)
			pass(t.Context())
			for _, d := range clk.steps {
				clk.Advance(d)
				pass(t.Context())
			}
		}
		if n != 4 || slices.Index(actions, "tick") == -1 {
			t.Fatal(actions)
		}
		return actions
	}
	want, got := trace(true), trace(false)
	if !slices.Equal(want, got) {
		t.Fatalf("Run=%v pass=%v", want, got)
	}
}
