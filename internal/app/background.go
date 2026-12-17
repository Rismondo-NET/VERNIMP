package app

import (
	"context"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// registerBackground binds each callback to its own cell. Install the watchdog
// hook before dispatch starts. Keep installation work outside the cell group.
func (a *App) registerBackground(ctx context.Context, scheduler *processwork.Scheduler, interval time.Duration) func() {
	g := scheduler.Group(ctx)
	active := func() bool { return a.ID == tenancy.Combined || (a.Available != nil && a.Available()) }
	every := func(lane string, period time.Duration, pass func(context.Context)) {
		g.Every(lane, 0, period, func(ctx context.Context) {
			if active() {
				pass(ctx)
			}
		})
	}
	every("heartbeat", 5*time.Second, a.heartbeatPass(interval))
	destinations := a.destinationPass()
	g.Add("destinations", 0, func(ctx context.Context) time.Duration {
		if !active() {
			return interval
		}
		return destinations(ctx)
	})
	every("schedule", interval, a.Service.SchedulerPass(interval))
	every("notifications", interval, func(ctx context.Context) {
		if err := a.Service.Notifications.Tick(ctx); err != nil && ctx.Err() == nil {
			a.Log.Error("notification scheduler failed")
		}
	})
	g.Every("anchor", anchorEvery, anchorEvery, a.anchorPass)
	if a.Service.Workers != nil {
		every("workers", 10*time.Second, a.sweepWorkers)
	}
	// A listener can stop while the cell stays open for manual ticks or
	// another Run. Drain its work here; only App.Close retires the share.
	return func() { g.Stop(); a.Engine.Wait() }
}
