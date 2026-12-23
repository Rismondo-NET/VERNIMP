package app

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
)

func TestListenerStopKeepsCellAdmission(t *testing.T) {
	a := newInitializedSite(t).open()
	closed := false
	defer func() {
		if !closed {
			requireDestination(t, a.Close())
		}
	}()
	run := func(what string, observed func() bool) {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		requireDestination(t, err)
		defer l.Close()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- a.Run(ctx, l) }()
		defer func() { cancel(); requireDestination(t, <-done) }()
		eventually(t, what, observed)
	}
	// Unknown jobs finish locally as failed; no external calls are needed.
	submit := func(key string) {
		t.Helper()
		_, _, err := a.Engine.Submit(t.Context(), engine.JobSpec{Kind: "test-unknown", IdempotencyKey: key})
		requireDestination(t, err)
	}
	submit("held")
	canRun := a.Engine.CanRun
	checked := make(chan struct{}, 1)
	a.Engine.CanRun = func(context.Context) (bool, error) {
		select {
		case checked <- struct{}{}:
		default:
		}
		return false, nil
	}
	run("first listener's gated tick", func() bool { return len(checked) != 0 })
	a.Engine.CanRun = canRun
	if n, err := a.Engine.Tick(t.Context()); n != 1 || err != nil {
		t.Fatalf("manual tick after listener stopped: started %d, want 1: %v", n, err)
	}
	a.Engine.Wait()
	submit("restart")
	run("second listener dispatch", func() bool {
		j, err := a.Engine.JobByKey(t.Context(), "restart")
		return err == nil && j.State == engine.JobFailed
	})

	// One probe plus the open cell permits three slots. After Close a new
	// peer replaces the cell: a leaked or double-removed share changes that count.
	probe := a.budget.Register()
	defer probe.Close()
	checkShare := func() {
		t.Helper()
		for range processwork.Capacity - 1 {
			place := probe.Try(a.Service.Clock, processwork.Work)
			if place == nil {
				t.Fatal("extra budget registration")
			}
			defer place.Leave()
		}
		if place := probe.Try(a.Service.Clock, processwork.Work); place != nil {
			place.Leave()
			t.Fatal("missing budget registration")
		}
	}
	checkShare()
	closed = true
	requireDestination(t, a.Close())
	peer := a.budget.Register()
	defer peer.Close()
	checkShare()
}

func TestCombinedBackgroundLogs(t *testing.T) {
	site := newInitializedSite(t)
	a := site.open()
	defer func() { requireDestination(t, a.Close()) }()
	// An unregistered job exercises the engine's failure log without any I/O to a target.
	_, _, err := a.Engine.Submit(t.Context(), engine.JobSpec{Kind: "test-unknown", IdempotencyKey: "unregistered"})
	requireDestination(t, err)
	if n, err := a.Engine.Tick(t.Context()); n != 1 || err != nil {
		t.Fatalf("job: %d %v", n, err)
	}
	a.Engine.Wait()
	a.Engine.CanRun = func(context.Context) (bool, error) { return false, errors.New("test gate unavailable") }
	ctx, cancel := context.WithCancel(t.Context())
	s := processwork.NewScheduler(site.clk)
	stop := a.registerBackground(ctx, s, time.Second)
	joined := make(chan struct{})
	go func() { defer close(joined); s.Run(ctx) }()
	defer func() { cancel(); <-joined; stop() }()
	eventually(t, "combined job and scheduler logs", func() bool {
		var job, schedule bool
		for _, line := range strings.Split(site.logs.String(), "\n") {
			if strings.Count(line, `"tenant_id":"combined"`) != 1 {
				continue
			}
			job = job || strings.Contains(line, `"msg":"job finished"`)
			schedule = schedule || strings.Contains(line, `"msg":"engine tick failed"`)
		}
		return job && schedule
	})
}

// Run each registration alone on the real scheduler for the clock-boundary tests.
func (a *App) retryDestinationBackfill(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	s := processwork.NewScheduler(a.Service.Clock)
	g := s.Group(ctx)
	defer g.Stop()
	pass := a.destinationPass()
	g.Add("destinations", 0, func(ctx context.Context) time.Duration {
		d := pass(ctx)
		if d == 0 {
			cancel()
		}
		return d
	})
	s.Run(ctx)
}

func (a *App) monitorScheduler(ctx context.Context, interval time.Duration) func() {
	s := processwork.NewScheduler(a.Service.Clock)
	g := s.Group(ctx)
	g.Every("heartbeat", 0, 5*time.Second, a.heartbeatPass(interval))
	return func() { defer g.Stop(); s.Run(ctx) }
}
