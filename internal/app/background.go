package app

import (
	"context"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// A scheduler tick may dispatch asynchronously. The hold covers the tick;
// after excluding new ticks, suspension separately checks the engine's jobs.
func (a *App) enterBackground(ctx context.Context) bool {
	if !a.admission.enter() {
		return false
	}
	if a.ID == tenancy.Combined || a.Available != nil && a.Available() && a.settled(ctx) {
		return true
	}
	a.admission.leave()
	return false
}

// registerBackground binds each callback to its own cell. Install the watchdog
// hook before dispatch starts. Keep installation work outside the cell group.
func (a *App) registerBackground(ctx context.Context, scheduler *processwork.Scheduler, interval time.Duration) func() {
	g := a.group(a.DB.MaintenanceContext(ctx), scheduler)
	every := func(lane string, period time.Duration, pass func(context.Context)) {
		g.Every(lane, 0, period, func(ctx context.Context) {
			if !a.enterBackground(ctx) {
				return
			}
			defer a.admission.leave()
			pass(ctx)
		})
	}
	every("heartbeat", 5*time.Second, a.heartbeatPass(interval))
	if a.Platform != nil && a.ID != tenancy.Combined {
		// Entries and exits that this tenant could not record at once.
		every("sessions", 5*time.Second, func(ctx context.Context) {
			if err := a.Audit.ReplaySessionsSoon(ctx, a.Platform.DB.SQL(), string(a.ID)); err != nil && !errors.Is(err, store.ErrBusy) && ctx.Err() == nil {
				a.Log.Error("the entries and exits of this tenant are not all in its log yet; the next pass tries again", "error", err)
			}
		})
	}
	destinations := a.destinationPass()
	g.Add("destinations", 0, func(ctx context.Context) time.Duration {
		if !a.enterBackground(ctx) {
			return interval
		}
		defer a.admission.leave()
		return destinations(ctx)
	})
	schedule := a.Service.SchedulerPass(interval)
	every("schedule", interval, func(ctx context.Context) {
		if !a.work.enter() {
			return // the server restarts as soon as the running jobs finished their step
		}
		defer a.work.leave()
		schedule(ctx)
	})
	every("notifications", interval, func(ctx context.Context) {
		if err := a.Service.Notifications.Tick(ctx); err != nil && ctx.Err() == nil {
			a.Log.Error("notification scheduler failed")
		}
	})
	// Each cleanup keeps its own daily schedule in the database.
	every("cleanup", time.Hour, func(ctx context.Context) {
		if err := errors.Join(a.Service.CleanupExpired(ctx), a.Service.CleanupHistory(ctx)); err != nil && ctx.Err() == nil {
			a.Log.Error("cleanup failed", "error", err)
		}
	})
	// The first look asks nobody, so it does not wait for the listeners.
	names := a.Service.NameChecks()
	g.Add("names", 0, func(ctx context.Context) time.Duration {
		if !a.enterBackground(ctx) {
			return time.Minute
		}
		defer a.admission.leave()
		return names(ctx)
	})
	// Audit quarantine must still retry its outstanding platform hold even
	// when Available is false. Only a state transition blocks this lane.
	g.Every("anchor", anchorEvery, anchorEvery, func(ctx context.Context) {
		if !a.admission.enter() {
			return
		}
		defer a.admission.leave()
		a.anchorPass(ctx)
	})
	if a.Service.Workers != nil {
		every("workers", 10*time.Second, a.sweepWorkers)
	}
	// A listener can stop while the cell stays open for manual ticks or
	// another Run. Drain its work here; only App.Close retires the share.
	return func() { g.Stop(); a.Engine.Wait() }
}
