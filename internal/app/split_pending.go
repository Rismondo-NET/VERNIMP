package app

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/splitpreflight"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The caller fences admission first. A queue is not proof of a stopped
// engine, and a stopped engine does not settle a remote intent.
func (a *App) drainedForHandoff(ctx context.Context, checkpoint bool) bool {
	if a.Engine.Running() != 0 || a.chainAlert.Load() {
		return false
	}
	q := a.DB.SQL()
	if held, err := a.restored.blocks(ctx, q, string(a.ID)); err != nil || held {
		return false
	}
	return handoffWorkSafe(ctx, q, checkpoint)
}

// A supervised stop, a restart or a read-only directory sign-in accepts work
// that is over or waits for a known next turn. Nothing here resolves an
// intent, changes a timer or calls the scheduler. A suspension takes the
// tenant out of service for an unknown time and needs all of it settled. The
// operation of an agent is, once a person closed its request as unknown.
func handoffWorkSafe(ctx context.Context, q store.Querier, checkpoint bool) bool {
	if work, err := splitpreflight.ListUnfinished(ctx, q, 1); err != nil || len(work) != 0 {
		return false
	}
	if checkpoint {
		return true
	}
	var busy bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.jobs WHERE state IN ('running','queued'))
		OR EXISTS(SELECT 1 FROM main.steps WHERE state IN ('intended','unknown','waiting','retry'))
		OR EXISTS(SELECT 1 FROM main.worker_operations w WHERE w.state<>'reported' AND NOT (w.state='unknown' AND EXISTS(
			SELECT 1 FROM main.adcs_requests r JOIN main.jobs j ON j.id=r.job_id WHERE r.job_id=w.job_id AND r.state='failed' AND j.state='cancelled')))
		OR EXISTS(SELECT 1 FROM main.worker_agent_updates WHERE state NOT IN ('succeeded','rolled_back','cancelled'))
		OR EXISTS(SELECT 1 FROM main.notification_outbox WHERE state IN ('sending','unknown'))
		OR EXISTS(SELECT 1 FROM main.acme_orders WHERE state IN ('creating','finalizing','open'))
		OR EXISTS(SELECT 1 FROM main.acme_revocations WHERE state='unknown')
		OR EXISTS(SELECT 1 FROM main.dns_records WHERE state<>'removed')
		OR EXISTS(SELECT 1 FROM main.adcs_requests WHERE state IN ('submitting','pending','parked','unknown'))
		OR EXISTS(SELECT 1 FROM main.deployment_bindings WHERE state IN ('binding','restoring'))
		OR EXISTS(SELECT 1 FROM main.service_apply_journal a WHERE `+store.OpenServiceApply+`)`).Scan(&busy)
	return err == nil && !busy
}
