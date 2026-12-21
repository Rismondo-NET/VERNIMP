package app

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The caller fences admission first. A queue is not proof of a stopped
// engine, and a stopped engine does not settle a remote intent.
func (a *App) drainedForHandoff(ctx context.Context, checkpoint bool) bool {
	if a.Engine.Running() != 0 || a.chainAlert.Load() {
		return false
	}
	q := a.DB.SQL()
	if held, err := backup.Quarantined(ctx, q); err != nil || held {
		return false
	}
	return handoffWorkSafe(ctx, q, checkpoint)
}

// Only an active tenant entering a supervised stop can retain known pending
// work. Bind retries and polls to their runnable job and open orders to the
// issuing job. Nothing here resolves an intent, changes a timer or calls the
// scheduler. The stop pins the entire database and its audit head.
func handoffWorkSafe(ctx context.Context, q store.Querier, checkpoint bool) bool {
	var busy bool
	err := q.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM main.jobs WHERE state='running' OR (state='queued' AND NOT ?1))
		OR EXISTS(SELECT 1 FROM main.steps s WHERE s.state IN ('intended','unknown')
			OR (s.state IN ('waiting','retry') AND NOT (
				?1 AND ((s.state='retry' AND s.outcome='failed_retryable') OR (s.state='waiting' AND s.outcome='waiting'))
				AND s.next_run_ms>0 AND EXISTS(SELECT 1 FROM main.jobs j
					WHERE j.id=s.job_id AND j.state='queued' AND j.next_run_ms=s.next_run_ms))))
		OR EXISTS(SELECT 1 FROM main.worker_operations WHERE state <> 'reported')
		OR EXISTS(SELECT 1 FROM main.worker_agent_updates WHERE state NOT IN ('succeeded','rolled_back','cancelled'))
		OR EXISTS(SELECT 1 FROM main.notification_outbox WHERE state IN ('sending','unknown'))
		OR EXISTS(SELECT 1 FROM main.acme_orders o WHERE o.state IN ('creating','finalizing')
			OR (o.state='open' AND NOT (
				?1 AND o.order_url<>'' AND o.finalize_url<>'' AND o.finalize_sent_ms IS NULL
				AND EXISTS(SELECT 1 FROM main.jobs j WHERE j.id=o.job_id AND j.state='queued'
					AND j.kind='issue' AND j.subject_type='certificate' AND j.subject_id=o.certificate_id))))
		OR EXISTS(SELECT 1 FROM main.acme_revocations WHERE state = 'unknown')
		OR EXISTS(SELECT 1 FROM main.dns_records d WHERE d.state <> 'removed' AND NOT (
			?1 AND d.state='created' AND EXISTS(SELECT 1 FROM main.acme_orders o WHERE o.id=d.order_id AND o.state='open')))
		OR EXISTS(SELECT 1 FROM main.adcs_requests WHERE state IN ('submitting','pending','parked','unknown'))
		OR EXISTS(SELECT 1 FROM main.deployment_bindings WHERE state IN ('binding','restoring'))
		OR EXISTS(SELECT 1 FROM main.service_apply_journal WHERE state IN ('intended','applied','restart'))`, checkpoint).Scan(&busy)
	return err == nil && !busy
}
