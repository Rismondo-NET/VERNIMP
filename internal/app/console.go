package app

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The console's own certificate, used when tls_cert and tls_key are not
// configured: issued by the internal CA for every entry of allowed_hosts, kept
// by the server itself and taken into use without a restart.
const (
	// ConsoleCertificateValidity is how long each console certificate is valid.
	ConsoleCertificateValidity = 90 * 24 * time.Hour
	// ConsoleRenewBefore is how long before expiry the server renews it.
	ConsoleRenewBefore = 30 * 24 * time.Hour
	// ConsoleRetryEvery is the wait after a failed renewal.
	ConsoleRetryEvery = time.Hour
	// ConditionConsoleCertificate is the alert condition of a console
	// certificate that could not be renewed.
	ConditionConsoleCertificate = "console_certificate"

	consoleObject  = "console-certificate"
	consolePurpose = "console-key"
	// consoleLongest bounds one sleep, so that a clock that jumped is noticed.
	consoleLongest = 24 * time.Hour
)

// ErrNoInternalCA is returned when the console is to use a certificate of the
// internal CA and the installation has none.
var ErrNoInternalCA = errors.New("this installation has no internal CA, and tls_cert is not configured: run `vernimpd init` first")

// consoleHosts is allowed_hosts as the certificate names them: lower case, in
// a fixed order, each a DNS name or an IP address.
func consoleHosts(allowed []string) ([]string, error) {
	hosts := make([]string, 0, len(allowed))
	for _, h := range allowed {
		hosts = append(hosts, strings.ToLower(strings.TrimSpace(h)))
	}
	if _, _, err := internalca.SplitHosts(hosts); err != nil {
		return nil, fmt.Errorf("allowed_hosts: %w", err)
	}
	slices.Sort(hosts)
	return hosts, nil
}

// ensureConsoleCertificate makes the certificate the console serves current. A
// certificate that names exactly allowed_hosts and is not within
// ConsoleRenewBefore of its end is used as it is; otherwise a new one is
// issued. When the current one still serves and only the renewal fails, it stays
// in use and the error is returned, so that the caller can say so.
//
// It returns when the next renewal is due.
func (a *App) ensureConsoleCertificate(ctx context.Context) (due time.Time, issued bool, err error) {
	row, err := store.GetConsoleCertificate(ctx, a.Platform.DB.SQL())
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return time.Time{}, false, err
	}
	var loaded bool
	if err == nil {
		// Keep a readable pair available even if a peer won't trust it. A
		// failed console renewal must not stop managed certificate work.
		if cert, lerr := a.loadConsoleKey(ctx, row); lerr == nil {
			a.console.Store(cert)
			loaded = true
		} else {
			a.Log.Error("the stored console certificate cannot be used", "error", lerr.Error())
		}
	}
	if a.CA == nil {
		return time.Time{}, false, ErrNoInternalCA
	}
	all, err := consoleHosts(a.Config.AllowedHosts)
	if err != nil {
		return time.Time{}, false, err
	}
	// The internal CA signs for the names it may sign. A name it cannot sign (one
	// added to allowed_hosts after the CA was made) no longer fails the renewal of
	// the others; it is served by a managed certificate or has none, and is
	// reported as such (see checkConsoleNames).
	hosts, unsigned := a.splitSignable(all)
	if len(hosts) == 0 {
		return time.Time{}, false, errors.New("the internal CA of this installation may sign none of the allowed names of the console")
	}
	now := a.Service.Clock.Now()
	due = row.NotAfter.Add(-ConsoleRenewBefore)
	if loaded && slices.Equal(row.Hosts, hosts) && !now.Before(row.NotBefore) && now.Before(due) {
		return due, false, nil
	}
	cert, notAfter, ierr := a.issueConsoleCertificate(ctx, hosts, unsigned, now)
	if ierr != nil {
		return time.Time{}, false, ierr
	}
	a.console.Store(cert)
	due = notAfter.Add(-ConsoleRenewBefore)
	if !due.After(now) {
		// The CA ends before this certificate could be renewed early: waiting
		// for the due time would renew in a loop. refreshConsoleCertificate
		// says what is wrong.
		due = now.Add(consoleLongest)
	}
	return due, true, nil
}

func (a *App) loadConsoleKey(ctx context.Context, row store.ConsoleCertificate) (*tls.Certificate, error) {
	key, err := a.Platform.Keys.Get(ctx, a.Platform.DB.SQL(), row.KeySecretID, consoleObject, consolePurpose)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair([]byte(row.CertPEM), key.Reveal())
	if err != nil {
		return nil, errors.New("the stored console key does not belong to the stored console certificate")
	}
	return &cert, nil
}

func (a *App) issueConsoleCertificate(ctx context.Context, hosts, unsigned []string, now time.Time) (*tls.Certificate, time.Time, error) {
	issued, err := a.CA.IssueServer(hosts, now, ConsoleCertificateValidity)
	if err != nil {
		return nil, time.Time{}, err
	}
	var row store.ConsoleCertificate
	err = a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		sid, err := a.Platform.Keys.Put(ctx, tx, consoleObject, consolePurpose, issued.Key)
		if err != nil {
			return err
		}
		row = store.ConsoleCertificate{Hosts: hosts, CertPEM: string(issued.CertPEM), KeySecretID: sid, Serial: issued.Serial,
			Fingerprint: issued.Fingerprint, NotBefore: issued.NotBefore, NotAfter: issued.NotAfter, IssuedAt: now}
		old, err := store.PutConsoleCertificate(ctx, tx, row)
		if err != nil {
			return err
		}
		if old != "" {
			if err := store.DeleteSecret(ctx, tx, old); err != nil {
				return err
			}
		}
		detail := map[string]any{"hosts": hosts, "notAfter": issued.NotAfter.UTC().Format(time.RFC3339)}
		if len(unsigned) > 0 {
			detail["notSignable"] = unsigned
		}
		return a.Platform.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "console_certificate.issued", ObjectType: "console_certificate",
			ObjectID: issued.Serial, Detail: detail})
	})
	if err != nil {
		return nil, time.Time{}, err
	}
	cert, err := a.loadConsoleKey(ctx, row)
	if err != nil {
		return nil, time.Time{}, err
	}
	return cert, issued.NotAfter, nil
}

// refreshConsoleCertificate is one round of keeping the certificate: it makes
// it current, opens the alert when that failed and closes it when it worked.
// next is how long to wait for the following round.
func (a *App) refreshConsoleCertificate(ctx context.Context) (next time.Duration, err error) {
	due, _, err := a.ensureConsoleCertificate(ctx)
	if err != nil {
		msg := "The console's own certificate could not be renewed: " + err.Error() + "."
		if cur := a.console.Load(); cur != nil && cur.Leaf != nil {
			msg += " The current certificate stays in use and runs out on " + cur.Leaf.NotAfter.UTC().Format("2006-01-02") + "."
		}
		msg += " The server tries again every hour."
		if aerr := a.Platform.Audit.RaiseAlert(ctx, a.Platform.DB.SQL(), "system", "console", ConditionConsoleCertificate, msg); aerr != nil {
			a.Log.Error("opening the console certificate alert failed", "error", aerr.Error())
		}
		a.Log.Error("renewing the console certificate failed", "error", err.Error())
		return ConsoleRetryEvery, err
	}
	now := a.Service.Clock.Now()
	if end := a.CA.Certificate().NotAfter; end.Sub(now) < 2*ConsoleRenewBefore {
		msg := "The internal CA's certificate runs out on " + end.UTC().Format("2006-01-02") +
			". The console's certificate cannot last beyond that date, and this release cannot replace the CA."
		if aerr := a.Platform.Audit.RaiseAlert(ctx, a.Platform.DB.SQL(), "system", "console", ConditionConsoleCertificate, msg); aerr != nil {
			a.Log.Error("opening the console certificate alert failed", "error", aerr.Error())
		}
		return min(max(due.Sub(now), time.Minute), consoleLongest), nil
	}
	if aerr := a.Platform.Audit.CloseAlert(ctx, a.Platform.DB.SQL(), "system", "console", ConditionConsoleCertificate); aerr != nil {
		a.Log.Error("closing the console certificate alert failed", "error", aerr.Error())
	}
	a.checkConsoleNames(ctx)
	next = due.Sub(now)
	if end, ok := a.nextManagedEnd(); ok {
		// A managed certificate that ends leaves its names to the internal CA or
		// to nothing: look again then, not at the next renewal.
		next = min(next, end.Sub(now)+time.Second)
	}
	return min(max(next, time.Minute), consoleLongest), nil
}

// keepConsoleCertificate renews the console certificate when it is due, until
// ctx ends. The first round has already run at start and said when it is due.
func (a *App) keepConsoleCertificate(ctx context.Context, due time.Time) {
	for a.Service.Clock.Sleep(ctx, due.Sub(a.Service.Clock.Now())) == nil {
		next, _ := a.refreshConsoleCertificate(ctx)
		due = a.Service.Clock.Now().Add(next)
	}
}

// ConsoleCertificate is the certificate the console serves right now: nil when
// tls_cert is configured or the server is not serving.
func (a *App) ConsoleCertificate() *tls.Certificate { return a.console.Load() }
