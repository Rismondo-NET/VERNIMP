package app

import (
	"context"
	"net"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// serve takes ownership of the listener and runs once per process. On error
// the process must exit without Close, release or retry. Forced listener
// shutdown can leave handlers using the vault and locks. Only a proven drain
// may release them in this process. A supervisor must observe a clean exit
// before accepting the confirmation.
func (s splitRuntimeStore) serve(ctx context.Context, a *App, opt Options, listener net.Listener) (confirmed [32]byte, reload bool, err error) {
	if listener == nil {
		return confirmed, false, tenancy.ErrUnavailable
	}
	defer listener.Close()
	if a == nil || a.initialPair == nil || a.initialPair.storage != s ||
		ctx == nil || ctx.Err() != nil || !opt.Split || opt.ManagedUpdates || opt.Version != a.initialPair.version {
		return confirmed, false, tenancy.ErrUnavailable
	}
	if opt.live != nil {
		run, cancel := context.WithCancel(ctx)
		defer cancel()
		stop, e := opt.live.monitor(run, a, opt.Clock)
		if e != nil {
			opt.Log.Error("tenant checkpoint unavailable at startup; keep stopped and check the external start storage")
			return confirmed, false, tenancy.ErrUnavailable
		}
		a.API.CheckpointStatus = opt.live.observation
		done := make(chan struct{})
		go func() {
			defer close(done)
			var pending time.Time
			warned := false
			for opt.Clock.Sleep(run, time.Second) == nil {
				switch opt.live.status.Load() {
				case liveBlocked:
					cancel()
					return
				case livePublished:
					pending = time.Time{}
					warned = false
				default:
					now := opt.Clock.Now()
					if pending.IsZero() {
						pending = now
					}
					if !warned && now.Sub(pending) >= time.Minute {
						opt.Log.Warn("no tenant recovery checkpoint observed for one minute; check work, database size and external storage before stopping")
						warned = true
					}
				}
			}
		}()
		reload, err = a.RunUntilReload(run, listener)
		cancel()
		<-done
		if !stop() {
			opt.Log.Error("tenant checkpoint storage failed; commits blocked; keep stopped and inspect the external start storage")
			return confirmed, false, tenancy.ErrUnavailable
		}
		opt.live = nil
	} else {
		reload, err = a.RunUntilReload(ctx, listener)
	}
	if err != nil || !reload && ctx.Err() == nil {
		return confirmed, false, tenancy.ErrUnavailable
	}
	// Listener and scheduler have joined. The service stop signal cancelled
	// ctx, so the final checkpoint needs its own bounded lifetime.
	stopCtx, cancel := clock.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	rows, err := store.ListTenants(stopCtx, a.Platform.DB.SQL())
	if err != nil {
		return confirmed, false, tenancy.ErrUnavailable
	}
	if !a.initialPair.matchesRegistry(a.splitBase, rows) {
		// The handoff can advance anchors. Check both stores first and
		// repeat the checks in stop after taking ownership of the new cells.
		if !s.readyForHandoff(stopCtx, a.initialPair.runtimeParent) {
			return confirmed, false, tenancy.ErrUnavailable
		}
		// A just-created or newly suspended cell must first complete its
		// ordinary locked handoff. No new listener or scheduler is started.
		next, err := a.reloadForStop(stopCtx, opt)
		if err != nil {
			return confirmed, false, tenancy.ErrUnavailable
		}
		a = next
	}
	record, err := s.stop(stopCtx, a)
	digest := record.digest()
	if err != nil || stopCtx.Err() != nil || digest == [32]byte{} {
		return confirmed, false, tenancy.ErrUnavailable
	}
	return digest, reload && ctx.Err() == nil, nil
}

func (s splitRuntimeStore) readyForHandoff(ctx context.Context, previous [32]byte) bool {
	slot, dir, err := s.open(ctx)
	if err != nil {
		return false
	}
	defer slot.Key.Zero()
	ok := slot.CheckWritable(ctx, previous) == nil && writableStopDirectory(dir)
	return dir.Close() == nil && ok && ctx.Err() == nil
}
