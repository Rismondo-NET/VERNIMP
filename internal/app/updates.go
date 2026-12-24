package app

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// Work admitted before the hold may finish. Admissions after it is visible
// fail closed, including if the marker is unreadable. Readiness reports a
// drain only after all admissions and engine passes have left.
//
// The reads of heldRead stay open while the hold lasts, because they are how an
// operator finds out what is going on. None is admitted as work: they start
// nothing, call nothing outside and do not hold up a drain.
type updateGate struct {
	mu     sync.Mutex
	active int
	hold   func() (bool, error)
}

func (g *updateGate) enter() (func(), bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if held, err := g.hold(); held || err != nil {
		return nil, false
	}
	g.active++
	return func() { g.mu.Lock(); g.active--; g.mu.Unlock() }, true
}

// heldRead names the only requests the console listener answers during a hold:
// health, the update status (that the hold is in place, since when, and what it
// stops) and the stored expiry warnings. The path is compared as it was sent, so
// an encoded or extended spelling stays closed.
func heldRead(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	switch r.URL.EscapedPath() {
	case "/api/v1/health", "/api/v1/updates", "/api/v1/updates/expiry-warnings":
		return true
	}
	return false
}

func (g *updateGate) handler(next http.Handler, health bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if health && heldRead(r) {
			next.ServeHTTP(w, r)
			return
		}
		release, ok := g.enter()
		if !ok {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "platform update in progress", http.StatusServiceUnavailable)
			return
		}
		defer release()
		next.ServeHTTP(w, r)
	})
}

func (a *App) wireUpdates(opt Options, guard *netguard.Guard) error {
	u := &updates.Service{DB: a.Platform.DB, Audit: a.Platform.Audit, Keys: a.Platform.Keys, Clock: a.Service.Clock, Version: opt.Version, Repository: a.Config.UpdateRepository,
		PublicSource: a.Config.UpdateRepository == updates.PublicRepository && a.fileConfig.UpdateRepository != updates.PublicRepository, CanCheck: a.Service.CheckUpdateAllowed, CanInstall: a.Service.CanInstallUpdate}
	a.Service.Updates = u
	if !opt.ManagedUpdates {
		return nil
	}
	u.Dir, u.TokenDir = updates.Directory, updates.Runtime
	if u.Repository != "" {
		source, err := updates.NewGitHub(u.Repository, opt.Clock, guard)
		if err != nil {
			return err
		}
		u.Source = source
	}
	g := &updateGate{hold: func() (bool, error) { return updates.Hold(u.Dir) }}
	a.updateGate = g
	a.Service.UpdateHold = g.hold
	canRun := a.Engine.CanRun
	a.Engine.CanRun = func(ctx context.Context) (bool, error) {
		if held, err := g.hold(); held || err != nil {
			return false, err
		}
		return canRun(ctx)
	}
	a.Service.UpdateWork = g.enter
	// Notifications are held with everything else, with two exceptions, both
	// the case where the hold is itself what the operator must be told: the root
	// status says that a step after the commit point keeps failing (the update
	// can no longer be rolled back), or the hold has outlived any plausible
	// update (the alert is update_hold_stuck). The outbox does not tell the
	// messages apart, so whatever is queued goes out then; it is outbound only.
	a.Service.Notifications.UpdateWork = func() (func(), bool) {
		if release, ok := g.enter(); ok {
			return release, true
		}
		if updates.ForwardRetryingNow(u.Dir) || updates.HoldStuckNow(u.Dir, a.Service.Clock.Now()) {
			return func() {}, true
		}
		return nil, false
	}
	a.API.UpdateDrained = func(ctx context.Context) bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.active != 0 {
			return false
		}
		ok, err := a.Service.UpdateDrained(ctx)
		return err == nil && ok
	}
	return nil
}

func (a *App) checkUpdates(ctx context.Context) {
	for ctx.Err() == nil {
		// Outside the gate on purpose: it reports the hold that closes the gate.
		if err := a.Service.Updates.ObserveHold(ctx); err != nil && ctx.Err() == nil {
			a.Log.Error("could not record the update hold alert")
		}
		if release, ok := a.updateGate.enter(); ok {
			if err := a.Service.Updates.RecordOutcome(ctx); err != nil && ctx.Err() == nil {
				a.Log.Error("could not record root updater outcome")
			}
			_ = a.Service.Updates.Check(ctx, "system:update", true)
			release()
		}
		if a.Service.Clock.Sleep(ctx, time.Minute) != nil {
			return
		}
	}
}
