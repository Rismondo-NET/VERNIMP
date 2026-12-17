package app

import (
	"context"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
)

// registerBackground binds each callback to its own cell. Install the watchdog
// hook before dispatch starts. Keep installation work outside the cell group.
func (a *App) registerBackground(ctx context.Context, scheduler *processwork.Scheduler, interval time.Duration) func() {
	g := scheduler.Group(ctx)
	g.Every("heartbeat", 0, 5*time.Second, a.heartbeatPass(interval))
	g.Add("destinations", 0, a.destinationPass())
	g.Every("schedule", 0, interval, a.Service.SchedulerPass(interval))
	g.Every("notifications", 0, interval, func(ctx context.Context) {
		if err := a.Service.Notifications.Tick(ctx); err != nil && ctx.Err() == nil {
			a.Log.Error("notification scheduler failed")
		}
	})
	g.Every("anchor", anchorEvery, anchorEvery, a.anchorPass)
	if a.Service.Workers != nil {
		g.Every("workers", 0, 10*time.Second, a.sweepWorkers)
	}
	return func() { g.Stop(); a.Engine.Stop() }
}
