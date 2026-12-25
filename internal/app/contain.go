package app

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"runtime"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
)

// passNames say what a background task does, for the alert about one that
// ended with an internal error. The key is its lane or loop.
var passNames = map[string]string{
	"heartbeat":           "the watch over the renewal schedule",
	"sessions":            "the entries and exits in the audit log",
	"destinations":        "the check of notification addresses",
	"schedule":            "the schedule of renewals, deliveries and checks",
	"notifications":       "the delivery of notifications",
	"cleanup":             "the daily cleanup",
	"names":               "the check of names for the next renewal",
	"anchor":              "the backup copy of the audit head",
	"workers":             "the watch over the agents",
	"installation":        "the tasks of the installation",
	"disk":                "the watch over the disk space",
	"validation":          "the validation listeners",
	"est":                 "the EST listener",
	"updates":             "the check for updates",
	"sign-in certificate": "the watch over the sign-in certificate",
	"console certificate": "the renewal of the console certificate",
	"checkpoint":          "the recovery record of the tenants",
}

// passFailed raises one alert for the tenant, or for the installation, whose
// task ended with an internal error or was stopped because it took too long.
// The place is only in the service log.
func (a *App) passFailed(ctx context.Context, pass string, p *processwork.Panic) {
	defer processwork.Contain(ctx, nil)
	message := "Internal error in " + passNames[pass] + ". VERNIMP tries again with growing waits. The log of the service has the place."
	if p.Late {
		message = "VERNIMP stopped " + passNames[pass] + " after 15 minutes, because it took too long. A server that it asks may be slow. VERNIMP tries again with growing waits."
		a.Log.Error("a background task was stopped because it took too long", "task", pass)
	} else {
		a.Log.Error("a background task ended with an internal error", "task", pass, "error", p.What, "stack", p.Stack)
	}
	if err := a.Audit.RaiseAlert(context.WithoutCancel(ctx), a.DB.SQL(), "system", "task:"+pass, engine.ConditionPassPanicked, message); err != nil {
		a.Log.Error("the alert about a background task could not be saved", "task", pass, "error", err)
	}
}

func (a *App) passWorked(ctx context.Context, pass string) {
	var open bool
	err := a.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE object_type='system' AND object_id=? AND condition=? AND state='open')`,
		"task:"+pass, engine.ConditionPassPanicked).Scan(&open)
	if err == nil && open {
		err = a.Audit.CloseAlert(ctx, a.DB.SQL(), "system", "task:"+pass, engine.ConditionPassPanicked)
	}
	if err != nil && ctx.Err() == nil {
		a.Log.Error("the alert about a background task could not be closed", "task", pass, "error", err)
	}
}

// keep runs a loop of the installation. One that panics starts again.
func (a *App) keep(ctx context.Context, name string, loop func(context.Context)) {
	a.passWorked(ctx, name)
	processwork.Keep(ctx, a.Service.Clock, loop, func(p *processwork.Panic) { a.passFailed(ctx, name, p) }, func() { a.passWorked(ctx, name) })
}

func (a *App) group(ctx context.Context, s *processwork.Scheduler) *processwork.Group {
	g := s.Group(ctx)
	g.Failed, g.Worked = a.passFailed, a.passWorked
	return g
}

// logPanics logs a panic in a request handler as an error. See logPanic.
func (a *App) logPanics(listener string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer logPanic(a.Log, listener)
		next.ServeHTTP(w, r)
	})
}

// logPanic is deferred directly where a request is answered. net/http would write
// a panic, with a value that can quote the request, to the log for failed
// handshakes, which is only kept at debug level. The connection still ends like
// after any panic, and net/http says nothing more about it. The log gets the type
// of the panic and the places in the code, never a value or an argument.
func logPanic(log *slog.Logger, listener string) {
	v := recover()
	if v == nil {
		return
	}
	if v != http.ErrAbortHandler { // the usual way to end an answer early
		calls := make([]uintptr, 64)
		frames := runtime.CallersFrames(calls[:runtime.Callers(2, calls)])
		var stack strings.Builder
		for more := true; more; {
			var f runtime.Frame
			f, more = frames.Next()
			fmt.Fprintf(&stack, "%s %s:%d\n", f.Function, f.File, f.Line)
		}
		log.Error("a request ended with an internal error", "listener", listener, "error", fmt.Sprintf("panic of type %T", v), "stack", stack.String())
	}
	panic(http.ErrAbortHandler)
}
