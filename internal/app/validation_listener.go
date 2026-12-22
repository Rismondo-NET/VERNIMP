package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/challenge"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// ConditionValidationListener is the alert of a configured validation listener
// (HTTP-01 or TLS-ALPN-01) that this server cannot open.
const ConditionValidationListener = "validation_listener_closed"

// validationRetry is how often a listener that could not be opened is tried.
const validationRetry = 30 * time.Second

// validationIndex holds the answers for CAs of the whole process. The addresses
// are public on purpose, so they are not held to the rule for the console's.
func validationIndex(cfg Config, opt Options) (*challenge.Index, error) {
	used := map[string]string{cfg.Listen: "listen", cfg.WorkerListen: "worker_listen"}
	for _, l := range []struct{ key, address string }{{"http_validation_listen", cfg.HTTPValidationListen}, {"tls_validation_listen", cfg.TLSValidationListen}} {
		if l.address == "" {
			continue
		}
		if err := CheckListenAddress(l.address, true); err != nil {
			return nil, fmt.Errorf("config: %s: %w", l.key, err)
		}
		if other := used[l.address]; other != "" {
			return nil, fmt.Errorf("config: %s and %s name the same address", other, l.key)
		}
		used[l.address] = l.key
	}
	x := opt.Validation
	if x == nil {
		x = &challenge.Index{}
	}
	x.Clock, x.HTTPListen, x.TLSListen = opt.Clock, cfg.HTTPValidationListen, cfg.TLSValidationListen
	return x, nil
}

// validationProviders are the listeners of the server as the cell may use them.
func (a *App) validationProviders() []dnsprovider.Definition {
	return a.validation.Definitions(challenge.Cell{Allow: a.validationName, Problem: a.validationProblem(), Available: a.Cell.Available})
}

// serveValidation keeps the configured listeners open until ctx ends. One that
// cannot be opened, for example because a web server has the port, is an alert
// and is tried again: the console and everything else keep running.
func (a *App) serveValidation(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.keepValidation(ctx, "http_validation", a.Config.HTTPValidationListen, a.serveHTTPValidation)
	}()
	a.keepValidation(ctx, "tls_validation", a.Config.TLSValidationListen, a.validation.ServeTLS)
	<-done
}

func (a *App) keepValidation(ctx context.Context, object, address string, serve func(context.Context, net.Listener) error) {
	closeAlert := func() {
		if err := a.Audit.CloseAlert(ctx, a.DB.SQL(), "system", object, ConditionValidationListener); err != nil && ctx.Err() == nil {
			a.Log.Error("closing the validation listener alert failed", "error", err.Error())
		}
	}
	if address == "" {
		closeAlert()
		return
	}
	for ctx.Err() == nil {
		l, err := net.Listen("tcp", address)
		if err == nil {
			closeAlert()
			err = serve(ctx, challenge.Bounded(l))
		}
		if ctx.Err() != nil {
			return
		}
		a.Log.Error("the validation listener is not open", "setting", object+"_listen", "address", address, "error", err.Error())
		if err := a.Audit.RaiseAlert(ctx, a.DB.SQL(), "system", object, ConditionValidationListener,
			"The validation listener on "+address+" ("+object+"_listen) is not open, so a CA cannot check names through it. Certificates that depend on it are not renewed."); err != nil && ctx.Err() == nil {
			a.Log.Error("opening the validation listener alert failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
		case <-a.Service.Clock.After(validationRetry):
		}
	}
}

// serveHTTPValidation gives a client one short request per connection. The
// handler is the whole surface: no mux, no redirect, no file, no log entry.
func (a *App) serveHTTPValidation(ctx context.Context, l net.Listener) error {
	srv := &http.Server{Handler: a.validation, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		MaxHeaderBytes: 8 << 10, DisableGeneralOptionsHandler: true, ErrorLog: slog.NewLogLogger(a.Log.Handler(), slog.LevelDebug)}
	srv.SetKeepAlivesEnabled(false)
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// validationProblem says why a tenant cannot use the listeners. Every tenant
// shares their addresses, and a name that leads there says nothing about whose
// it is, so only the default tenant answers through them.
func (a *App) validationProblem() string {
	if a.sharedBudget == nil || a.Cell.Default {
		return ""
	}
	return "the validation listeners of this server answer for the default tenant only; use a DNS provider for these names"
}

func (a *App) validationName(context.Context, string) error {
	if problem := a.validationProblem(); problem != "" {
		return remote.Errorf(remote.Terminal, "%s", problem)
	}
	return nil
}
