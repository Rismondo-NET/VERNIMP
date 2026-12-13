package app

import (
	"context"
	"database/sql"
	"errors"
	"math/rand/v2"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/heartbeat"
	"github.com/Rismondo-NET/VERNIMP/internal/metrics"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

func (a *App) wireMonitoring(guard *netguard.Guard, version string) {
	a.Service.Heartbeat = &heartbeat.Service{DB: a.DB, Audit: a.Audit, Keys: a.Keys, Clock: a.Service.Clock, Guard: guard}
	a.Service.Metrics = &metrics.Service{DB: a.DB, Audit: a.Audit, Clock: a.Service.Clock, Version: version, Refuse: a.API.RefuseMetrics}
	a.API.MetricsScrape = a.Service.Metrics
}

func (a *App) backfillDestinationAddresses(ctx context.Context) error {
	held, err := backup.Quarantined(ctx, a.DB.SQL())
	if err != nil {
		return err
	}
	if !held {
		err = errors.Join(a.Service.Heartbeat.BackfillPrivateAddresses(ctx), a.Service.Notifications.BackfillPrivateAddresses(ctx))
	} else {
		err = a.Service.Notifications.BeginPrivateAddressHolds(ctx)
	}
	return errors.Join(err, a.refreshDestinationAlert(ctx))
}

func (a *App) refreshDestinationAlert(ctx context.Context) error {
	return a.DB.Tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT 'Notification channel ' || name,private_addresses_unusable
			FROM notification_channels WHERE deleted=0 AND private_addresses_pending=1
			UNION ALL SELECT 'Heartbeat',0 FROM heartbeat_settings WHERE private_addresses_pending=1 ORDER BY 1`)
		if err != nil {
			return err
		}
		defer rows.Close()
		var pending, unusable []string
		for rows.Next() {
			var name string
			var needsEdit bool
			if err := rows.Scan(&name, &needsEdit); err != nil {
				return err
			}
			if needsEdit {
				unusable = append(unusable, name)
			} else {
				pending = append(pending, name)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		var pendingMessage, unusableMessage string
		if len(pending) != 0 {
			pendingMessage = "Delivery is on hold for " + strings.Join(pending, ", ") + ". Add the allowed private addresses or wait for DNS to recover."
		}
		if len(unusable) != 0 {
			unusableMessage = "Delivery is on hold for " + strings.Join(unusable, ", ") + ". Edit each channel and save a usable destination."
		}
		if err := a.updateDestinationAlert(ctx, tx, cause.DestinationAddressesPending, pendingMessage); err != nil {
			return err
		}
		return a.updateDestinationAlert(ctx, tx, cause.NotificationChannelUnusable, unusableMessage)
	})
}

func (a *App) updateDestinationAlert(ctx context.Context, tx *sql.Tx, condition, message string) error {
	if message == "" {
		return a.Audit.CloseAlert(ctx, tx, "system", "destinations", condition)
	}
	var previous string
	err := tx.QueryRowContext(ctx, `SELECT message FROM alerts WHERE object_type='system' AND object_id='destinations'
		AND condition=? AND state='open'`, condition).Scan(&previous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if previous == message {
		return nil
	}
	return a.Audit.RaiseAlertEpisode(ctx, tx, "system", "destinations", condition, message, nil)
}

func (a *App) retryDestinationBackfill(ctx context.Context) {
	clk := a.Service.Clock
	for delay := 15 * time.Second; ctx.Err() == nil; delay = min(delay*2, 2*time.Minute) {
		var pending bool
		err := a.DB.SQL().QueryRowContext(ctx, `SELECT
			EXISTS(SELECT 1 FROM notification_channels WHERE deleted=0 AND private_addresses_pending=1 AND private_addresses_unusable=0)
			OR EXISTS(SELECT 1 FROM heartbeat_settings WHERE private_addresses_pending=1)
			OR EXISTS(SELECT 1 FROM alerts WHERE object_type='system' AND object_id='destinations'
				AND condition IN (?,?) AND state='open')`, cause.DestinationAddressesPending, cause.NotificationChannelUnusable).Scan(&pending)
		if err == nil && !pending {
			return
		}
		jitter := time.Duration(rand.Int64N(int64(delay / 4)))
		wait := delay + jitter
		if delay == 2*time.Minute {
			wait = delay - jitter // keep varying the wait at the cap
		}
		if err := clk.Sleep(ctx, wait); err != nil {
			return
		}
		a.tryDestinationBackfill(ctx)
	}
}

func (a *App) tryDestinationBackfill(ctx context.Context) {
	if a.updateGate != nil {
		release, ok := a.updateGate.enter()
		if !ok {
			return
		}
		defer release()
	}
	if err := a.backfillDestinationAddresses(ctx); err != nil && ctx.Err() == nil {
		a.Log.Error("could not update pending destination addresses")
	}
}

type schedulerResult struct {
	at      time.Time
	healthy bool
}

// monitorScheduler runs separately from the scheduler, so a stuck scheduler
// can cause a failure signal instead of looking healthy until it returns.
func (a *App) monitorScheduler(ctx context.Context, interval time.Duration) func() {
	clk := a.Service.Clock
	started := clk.Now()
	grace := max(time.Minute, 3*interval)
	var last atomic.Pointer[schedulerResult]
	a.Service.SchedulerResult = func(healthy bool) {
		last.Store(&schedulerResult{at: clk.Now(), healthy: healthy})
	}
	check := func(ctx context.Context) (healthy, ready bool) {
		if held, err := backup.Quarantined(ctx, a.DB.SQL()); err == nil && held {
			return false, false
		}
		seen := last.Load()
		if seen == nil {
			return false, clk.Now().Sub(started) >= grace
		}
		return seen.healthy && clk.Now().Sub(seen.at) < grace && a.API.Healthy(ctx), true
	}
	return func() {
		for ctx.Err() == nil {
			a.tryHeartbeat(ctx, check)
			if err := clk.Sleep(ctx, 5*time.Second); err != nil {
				return
			}
		}
	}
}

func (a *App) tryHeartbeat(ctx context.Context, check heartbeat.Health) {
	if a.updateGate != nil {
		release, ok := a.updateGate.enter()
		if !ok {
			return
		}
		defer release()
	}
	if err := a.Service.Heartbeat.Tick(ctx, check); err != nil && ctx.Err() == nil {
		a.Log.Error("could not update heartbeat status")
	}
}
