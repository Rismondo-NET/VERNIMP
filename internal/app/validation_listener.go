package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/challenge"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/serversettings"
)

// ConditionValidationListener is the alert of a configured validation listener
// (HTTP-01 or TLS-ALPN-01) that this server cannot open.
const ConditionValidationListener = "validation_listener_closed"

// ConditionListenerFull is the alert of an open listener that had to close new
// connections, because too many were open.
const ConditionListenerFull = "listener_full"

const (
	// listenerRetry is how often a listener that could not be opened is tried,
	// and how often one that is open is looked at.
	listenerRetry = 30 * time.Second
	// listenerQuiet is how long no connection was closed before the alert ends.
	listenerQuiet = 10 * time.Minute
)

// validationIndex holds the answers for CAs of the whole process and checks the
// optional listeners. Those for validation are public on purpose, so they are not
// held to the rule for the console's.
func checkValidationListeners(cfg Config) error {
	used := map[string]string{cfg.Listen: "listen", cfg.WorkerListen: "worker_listen"}
	for _, l := range []struct {
		key, address string
		public       bool
	}{{"est_listen", cfg.ESTListen, cfg.AllowPublicListen}, {"http_validation_listen", cfg.HTTPValidationListen, true}, {"tls_validation_listen", cfg.TLSValidationListen, true}} {
		if l.address == "" {
			continue
		}
		if err := CheckListenAddress(l.address, l.public); err != nil {
			return fmt.Errorf("config: %s: %w", l.key, err)
		}
		if other := used[l.address]; other != "" {
			return fmt.Errorf("config: %s and %s name the same address", other, l.key)
		}
		used[l.address] = l.key
	}
	return nil
}

func validationIndex(cfg Config, opt Options) (*challenge.Index, error) {
	if err := checkValidationListeners(cfg); err != nil {
		return nil, err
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
		a.keep(ctx, "http validation", func(ctx context.Context) {
			a.keepValidation(ctx, "http_validation", a.Config.HTTPValidationListen, a.serveHTTPValidation)
		})
	}()
	a.keep(ctx, "tls validation", func(ctx context.Context) {
		a.keepValidation(ctx, "tls_validation", a.Config.TLSValidationListen, a.validation.ServeTLS)
	})
	<-done
}

func (a *App) keepValidation(ctx context.Context, object, address string, serve func(context.Context, net.Listener) error) {
	a.keepListener(ctx, object, address,
		func() error {
			return a.Audit.CloseAlert(ctx, a.DB.SQL(), "system", object, ConditionValidationListener)
		},
		func() error {
			return a.Audit.RaiseAlert(ctx, a.DB.SQL(), "system", object, ConditionValidationListener,
				"The validation listener on "+address+" ("+listenerPlace(object)+") is not open, so a CA cannot check names through it. Certificates that depend on it are not renewed.")
		}, serve)
}

// listenerPlace is where the console sets the address of a listener.
func listenerPlace(object string) string {
	d, _ := serversettings.Find(object + "_listen")
	return "Settings > Server settings > " + d.Place()
}

// keepListener opens an optional listener and tries again when that fails or
// serving ends: the console and everything else keep running meanwhile.
func (a *App) keepListener(ctx context.Context, object, address string, closeAlert, raiseAlert func() error, serve func(context.Context, net.Listener) error) {
	setting := object + "_listen"
	alert := func(change func() error) {
		if err := change(); err != nil && ctx.Err() == nil {
			a.Log.Error("the alert of a listener was not updated", "setting", setting, "error", err.Error())
		}
	}
	notFull := func() error {
		return a.Audit.CloseAlert(ctx, a.DB.SQL(), "system", object, ConditionListenerFull)
	}
	if address == "" {
		alert(closeAlert)
		alert(notFull)
		return
	}
	// watch raises an alert while l turns connections away.
	watch := func(served context.Context, l *challenge.BoundedListener) {
		last, open := a.Service.Clock.Now(), true // possibly since before a restart
		for {
			select {
			case <-served.Done():
				return
			case <-a.Service.Clock.After(listenerRetry):
			}
			if l.Full() {
				last, open = a.Service.Clock.Now(), true
				alert(func() error {
					return a.Audit.RaiseAlert(ctx, a.DB.SQL(), "system", object, ConditionListenerFull,
						"The listener on "+address+" ("+listenerPlace(object)+") closed new connections, because too many were open in total or from one private address. Some devices or CAs have to try again.")
				})
			} else if open && a.Service.Clock.Now().Sub(last) >= listenerQuiet {
				alert(notFull)
				open = false
			}
		}
	}
	for ctx.Err() == nil {
		l, err := net.Listen("tcp", address)
		if err == nil {
			alert(closeAlert)
			bounded := challenge.Bounded(l)
			served, stop := context.WithCancel(ctx)
			var watching sync.WaitGroup
			watching.Go(func() { defer processwork.Contain(ctx, nil); watch(served, bounded) })
			err = serve(ctx, bounded)
			stop()
			watching.Wait()
		}
		if ctx.Err() != nil {
			return
		}
		a.Log.Error("a listener is not open", "setting", setting, "address", address, "error", err.Error())
		alert(raiseAlert)
		select {
		case <-ctx.Done():
		case <-a.Service.Clock.After(listenerRetry):
		}
	}
}

// serveHTTPValidation gives a client one short request per connection. The
// handler is the whole surface: no mux, no redirect, no file, no log entry.
func (a *App) serveHTTPValidation(ctx context.Context, l net.Listener) error {
	srv := &http.Server{Handler: a.logPanics("http_validation", a.validation), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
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

func (a *App) validationName(ctx context.Context, name string) error {
	if problem := a.validationProblem(); problem != "" {
		return remote.Errorf(remote.Terminal, "%s", problem)
	}
	if a.sharedBudget == nil {
		return nil // an installation without tenants
	}
	return a.shared.listenerName(ctx, name)
}
