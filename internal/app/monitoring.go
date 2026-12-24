package app

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/heartbeat"
	"github.com/Rismondo-NET/VERNIMP/internal/metrics"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

func (a *App) wireMonitoring(guard *netguard.Guard, version string) {
	a.Service.Heartbeat = &heartbeat.Service{DB: a.DB, Audit: a.Audit, Keys: a.Keys, Clock: a.Service.Clock, Guard: guard}
	a.Service.Metrics = &metrics.Service{DB: a.DB, Audit: a.Audit, Clock: a.Service.Clock, Version: version, Refuse: a.API.RefuseMetrics}
	a.API.MetricsScrape = a.Service.Metrics
}

type schedulerResult struct {
	at      time.Time
	healthy bool
}

// The watchdog uses its own lane so a stuck schedule cannot conceal failure.
func (a *App) heartbeatPass(interval time.Duration) func(context.Context) {
	clk := a.Service.Clock
	started := clk.Now()
	grace := max(time.Minute, 3*interval)
	var last atomic.Pointer[schedulerResult]
	a.Service.SchedulerResult = func(healthy bool) {
		last.Store(&schedulerResult{at: clk.Now(), healthy: healthy})
	}
	check := func(ctx context.Context) (healthy, ready bool) {
		if held, err := backup.Quarantined(ctx, a.DB.SQL()); err == nil && held {
			return false, false
		}
		seen := last.Load()
		if seen == nil {
			return false, clk.Now().Sub(started) >= grace
		}
		return seen.healthy && clk.Now().Sub(seen.at) < grace && a.API.Healthy(ctx), true
	}
	return func(ctx context.Context) { a.tryHeartbeat(ctx, check) }
}

func (a *App) tryHeartbeat(ctx context.Context, check heartbeat.Health) {
	if a.updateGate != nil {
		release, ok := a.updateGate.enter()
		if !ok {
			return
		}
		defer release()
	}
	if err := a.Service.Heartbeat.Tick(ctx, check); err != nil && ctx.Err() == nil {
		a.Log.Error("could not update heartbeat status")
	}
}
