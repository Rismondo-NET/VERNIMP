package engine

import (
	"context"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func TestRetryClock(t *testing.T) {
	for _, direction := range []string{"back", "forward", "restart"} {
		t.Run(direction, func(t *testing.T) {
			calls, reads := 0, 0
			h := &script{steps: []Step{{Name: "write", Do: func(context.Context, Job) error {
				calls++
				return &remote.Error{Kind: remote.Unknown, RetryAfter: time.Hour, Msg: "lost reply"}
			}, Reconcile: func(context.Context, Job) (bool, error) { reads++; return true, nil }}}}
			e, clk := setup(t, h)
			j := submit(t, e, "write")
			run(t, e)
			clk.Advance(10 * time.Minute)
			left := 50 * time.Minute
			if direction == "forward" {
				clk.StepAhead(8 * time.Hour)
			} else {
				clk.StepBack(8 * time.Hour)
			}
			if direction == "restart" {
				e = New(e.DB, clk, e.Audit, e.Log)
				e.Register("k", h)
				e.Concurrency = 1
				left = time.Hour
			}
			run(t, e)
			steps, err := e.Steps(t.Context(), j.ID)
			got := state(t, e, j.ID)
			if err != nil || len(steps) != 1 || steps[0].State != StepUnknown || steps[0].Attempts != 1 || !steps[0].NextRun.Equal(got.NextRun) || got.NextRun.Sub(clk.Now()).Round(time.Second) != left {
				t.Fatalf("remaining %v, job %+v, steps %+v, error %v", left, got, steps, err)
			}
			clk.Advance(left - time.Second)
			run(t, e)
			if calls != 1 || reads != 0 {
				t.Fatal("retried early")
			}
			clk.Advance(2 * time.Second)
			run(t, e)
			if calls != 1 || reads != 1 || state(t, e, j.ID).State != JobSucceeded {
				t.Fatal("lost the original intent")
			}
		})
	}
}

func TestRetryClockIndependentPause(t *testing.T) {
	e, clk := setup(t, &script{})
	ctx := t.Context()
	const host = "service.example.test:443"
	if err := e.PauseHost(ctx, host, clk.Now().Add(time.Hour), "provider delay"); err != nil {
		t.Fatal(err)
	}
	clk.Advance(10 * time.Minute)
	clk.StepBack(8 * time.Hour)
	run(t, e)
	check := func(want time.Duration) {
		t.Helper()
		until, err := e.PausedUntil(ctx, host)
		if err != nil || until.Sub(clk.Now()).Round(time.Second) != want {
			t.Fatalf("want %v remaining, got %v, %v", want, until.Sub(clk.Now()), err)
		}
	}
	check(50 * time.Minute)
	clk.StepAhead(8 * time.Hour)
	if err := e.PauseHost(ctx, host, clk.Now().Add(2*time.Hour), "new delay"); err != nil {
		t.Fatal(err)
	}
	run(t, e)
	check(2 * time.Hour)
}

func TestRetryClockRateLimit(t *testing.T) {
	const host = "service.example.test:443"
	calls := 0
	h := recoveryScript{&script{steps: []Step{{Name: "read", Do: func(context.Context, Job) error {
		calls++
		if calls == 1 {
			return &remote.Error{Kind: remote.RateLimited, Host: host, RetryAfter: time.Hour}
		}
		return nil
	}}}}}
	e, clk := setup(t, h)
	j := submit(t, e, "read")
	run(t, e)
	clk.Advance(10 * time.Minute)
	clk.StepBack(8 * time.Hour)
	run(t, e)
	until, err := e.PausedUntil(t.Context(), host)
	if err != nil || !until.Equal(state(t, e, j.ID).NextRun) || until.Sub(clk.Now()).Round(time.Second) != 50*time.Minute {
		t.Fatalf("host pause changed: %v, %v", until, err)
	}
	clk.Advance(49 * time.Minute)
	run(t, e)
	if calls != 1 {
		t.Fatal("the rate limit was shortened")
	}
	clk.Advance(2 * time.Minute)
	run(t, e)
	if calls != 2 || state(t, e, j.ID).State != JobSucceeded {
		t.Fatal("the corrected pause did not release the request")
	}
}
