package app

import (
	"context"
	"net/netip"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	// listenerRetryMax bounds the growing wait between two looks at an address
	// that could not be opened at the start.
	listenerRetryMax = 10 * time.Minute
	// listenerRestarts is how many restarts such an address may cause within
	// listenerRestartsIn. An address that comes and goes, or that opens in the
	// check and not at the start, never keeps the server restarting.
	listenerRestarts   = 5
	listenerRestartsIn = 24 * time.Hour
)

// listenerTries counts the restarts that closed listeners caused. It is kept
// in the console record, because every restart is a new App.
type listenerTries struct {
	Restarts int   `json:"restarts"`
	SinceMs  int64 `json:"since_ms"`
}

// current drops a count that is over, or that a corrected clock put into the
// future.
func (l listenerTries) current(now time.Time) listenerTries {
	if past := now.Sub(store.T(l.SinceMs)); past < 0 || past >= listenerRestartsIn {
		return listenerTries{}
	}
	return l
}

// tryClosedListener restarts the server once an address that was missing at
// the start is there, for example because the network came up later. Before
// that it makes the choice of the next start: a restart that would hold the
// address again is not worth the interruption.
func (a *App) tryClosedListener(ctx context.Context) {
	if len(a.closedListeners) == 0 || a.listenerTries.Restarts >= listenerRestarts {
		return
	}
	wait := min(listenerRetry<<a.listenerTries.Restarts, listenerRetryMax)
	for a.settings.Clock.Sleep(ctx, wait) == nil {
		wait = min(2*wait, listenerRetryMax)
		key, err := a.reopenable(ctx)
		if err != nil || key == "" {
			if err != nil && ctx.Err() == nil {
				a.Log.Error("a closed listener could not be checked", "error", err.Error())
			}
			continue
		}
		now := a.settings.Clock.Now()
		next := a.listenerTries.current(now)
		if next.Restarts == 0 {
			next.SinceMs = store.Ms(now)
		}
		next.Restarts++
		a.listenerTries = next
		if err := a.recordConsole(); err != nil {
			// Without the count the restarts would have no bound.
			a.Log.Error("the server does not restart for a listener, because this cannot be recorded", "error", err.Error())
			continue
		}
		a.Log.Info("a listener that was closed can be opened now; the server restarts to use it", "listener", listenerNames[key], "setting", key)
		a.requestReload()
		return
	}
}

// reopenable is a closed listener that the next start would open.
func (a *App) reopenable(ctx context.Context) (string, error) {
	if a.restarting.Load() {
		return "", nil
	}
	if a.cells() == nil {
		if held, err := a.Service.UpdatePending(); err != nil || held {
			return "", err
		}
	}
	row, err := store.GetServerSettings(ctx, a.Platform.DB.SQL())
	if err != nil || row.Trial != nil { // a trial is not interrupted
		return "", err
	}
	next, err := chooser{file: a.fileConfig, opt: a.settingsOptions, open: a.openBeside}.choose(ctx, row, a.settings.Clock.Now())
	if err != nil {
		return "", err
	}
	for _, key := range []string{"listen", "worker_listen"} {
		if _, was := a.closedListeners[key]; was && next.plan.Held[key] == "" && listenAddresses(next.cfg)[key] != listenAddresses(a.Config)[key] {
			return key, nil
		}
	}
	return "", nil
}

// openBeside tries an address while this server keeps its own ones open.
func (a *App) openBeside(ctx context.Context, address string) error {
	for _, own := range listenAddresses(a.Config) {
		if address == own {
			return nil
		}
		if sameSocket(address, own) {
			// This server holds the port itself and gives it up at the
			// restart. Only the address can be checked now.
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			address = netip.AddrPortFrom(ap.Addr(), 0).String()
			break
		}
	}
	return tryListen(ctx, address)
}
