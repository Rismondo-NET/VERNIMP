package app

import (
	"context"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// In tenant mode the platform database holds the alerts about the server and
// the registry. They reach platform administrators in the console and through
// their own channels. No tenant reads them or sends them.

// claimAlertQuiet is how long after the last refused attempt the alert about a
// device of another tenant stays open. No event ends it: the refused tenant
// simply stops trying.
const claimAlertQuiet = 7 * 24 * time.Hour

func (a *App) wireInstallation(opt Options, publicURL string) error {
	p := a.Platform
	n, err := notify.New(p.DB, opt.Clock, p.Audit, p.Keys, &netguard.Guard{LoopbackForTests: opt.LoopbackForTests}, publicURL)
	if err != nil {
		return err
	}
	n.ForInstallation()
	p.Audit.Observe(n.Observe)
	a.API.Installation = &httpapi.Server{Auth: p.Auth, Audit: p.Audit, Clock: opt.Clock, Log: opt.Log,
		Service: &lifecycle.Service{DB: p.DB, Audit: p.Audit, Clock: opt.Clock, Keys: p.Keys, Notifications: n}}
	if opt.live != nil {
		a.API.Installation.Service.ConsoleBackup = lifecycle.NewInstallationBackup(a.backupFolder(), a.chainAlert.Load, a.backupInstallation)
	}
	return nil
}

// settleInstallation runs once per start, after the tenants opened and before
// the first request.
func (a *App) settleInstallation(ctx context.Context) error {
	p := a.Platform
	for _, child := range a.cells() {
		if !child.Default {
			continue
		}
		if err := closeCombinedAlerts(ctx, child); err != nil {
			return err
		}
		if err := backup.AdoptInstallationLimit(ctx, p.DB, p.Audit, child.DB.SQL()); err != nil {
			return err
		}
	}
	if pair := a.initialPair; pair != nil && pair.live != nil {
		at, found, err := pair.live.file.readCopyReceipt(pair.storage.binding())
		if err != nil {
			// The alert then opens in time. A broken receipt is no reason to stop.
			a.Log.Error("the record of the last installation export cannot be used")
		} else if found {
			if err := backup.RecordCopy(ctx, p.DB, p.Audit, a.Service.Clock, at); err != nil {
				return err
			}
		}
	}
	return nil
}

// closeCombinedAlerts closes the alerts about the server that the combined
// installation left in its first tenant. Nothing there would close them, and a
// tenant administrator cannot act on them. The platform raises its own.
func closeCombinedAlerts(ctx context.Context, child *App) error {
	alerts, err := store.ListAlertsByState(ctx, child.DB.SQL(), "open")
	if err != nil {
		return err
	}
	for _, al := range alerts {
		installation := al.ObjectType == "sign_in" || al.ObjectType == "release"
		if al.ObjectType == "system" {
			switch al.ObjectID {
			case diskObject, "console", "backup", "platform_updates":
				installation = true
			}
		}
		if !installation {
			continue
		}
		// Its channels must not report as solved what the platform still reports.
		if err := child.Audit.CloseAlertWithReason(notify.WithLocalAlerts(ctx), child.DB.SQL(), al.ObjectType, al.ObjectID, al.Condition, "reported for the installation"); err != nil {
			return err
		}
	}
	return nil
}

// installationPass keeps the alerts that depend on time and sends messages.
func (a *App) installationPass(ctx context.Context) {
	p, svc := a.Platform, a.API.Installation.Service
	ctx = p.DB.MaintenanceContext(ctx)
	if a.initialPair != nil && a.initialPair.live != nil && !a.chainAlert.Load() {
		a.dailyBackup(ctx)
		if err := backup.CheckInstallation(ctx, p.DB, p.Audit, svc.Clock); err != nil && ctx.Err() == nil {
			a.Log.Error("the age of the installation backup could not be checked")
		}
	}
	a.refuseDamagedNetworks(ctx)
	for _, c := range a.cells() {
		if c.shared != nil && !a.chainAlert.Load() && c.admission.enter() {
			c.shared.follow(ctx)
			c.admission.leave()
		}
	}
	a.refreshAgentRoots(ctx)
	if err := a.closeQuietClaims(ctx); err != nil && ctx.Err() == nil {
		a.Log.Error("the alerts about refused devices could not be checked")
	}
	// Without a channel there is nothing to send, and an idle pass would
	// only disturb the recovery checkpoint.
	send, err := svc.Notifications.HasChannels(ctx)
	if err == nil && send {
		err = svc.Notifications.Tick(ctx)
	}
	if err != nil && ctx.Err() == nil {
		a.Log.Error("installation notifications failed")
	}
}

func (a *App) closeQuietClaims(ctx context.Context) error {
	p := a.Platform
	if a.chainAlert.Load() {
		return nil
	}
	alerts, err := store.ListAlertsByState(ctx, p.DB.SQL(), "open")
	if err != nil {
		return err
	}
	for _, al := range alerts {
		if al.Condition != store.ConditionDeviceClaimed || p.Keys.Clock.Now().Sub(al.Updated) < claimAlertQuiet {
			continue
		}
		if err := p.Audit.CloseAlertWithReason(ctx, p.DB.SQL(), al.ObjectType, al.ObjectID, al.Condition, "no refused attempt for seven days"); err != nil {
			return err
		}
	}
	return nil
}
