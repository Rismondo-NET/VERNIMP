package app

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// Only a refusal before invoking the writer is safe to report as a conflict.
// The callback itself or read-back may return the same error after a commit.
func (a *App) tenantTransition(ctx context.Context, id, from, to string, commit func() error) (bool, error) {
	if commit == nil {
		return false, store.ErrConflict
	}
	attempted := false
	restart, err := a.changeTenantState(ctx, id, from, to, func() error {
		attempted = true
		return commit()
	})
	if !attempted && err == tenancy.ErrUnavailable {
		return false, store.ErrConflict
	}
	return restart, err
}

// changeTenantState is a split-root operation. commit owns the only platform
// write transaction: reauthorize, compare the requested transition, invalidate
// sessions and audit atomically. Never enter here holding that transaction.
// A published generation stays fenced even if reactivated before restart.
func (a *App) changeTenantState(ctx context.Context, id, from, to string, commit func() error) (restartRequired bool, err error) {
	if a.splitCells == nil || a.registry == nil || a.chainAlert.Load() || commit == nil || ctx.Err() != nil {
		return false, tenancy.ErrUnavailable
	}
	suspend := from == "active" && to == "suspended"
	if !suspend && !(from == "suspended" && to == "active") {
		return false, store.ErrConflict
	}
	var child *App
	for _, b := range a.splitCells {
		if string(b.ID) == id {
			child = b
			break
		}
	}
	if child != nil {
		if !child.stateChange.TryLock() {
			return false, tenancy.ErrUnavailable
		}
		defer child.stateChange.Unlock()
	}
	q := a.Platform.DB.SQL()
	before, err := store.GetTenant(ctx, q, id)
	if err != nil || !cellpath.ValidID(id) {
		return false, tenancy.ErrUnavailable
	}
	if before.Default || before.State != from {
		return false, store.ErrConflict
	}
	if held, err := backup.Quarantined(ctx, q); err != nil || held {
		return false, tenancy.ErrUnavailable
	}
	if held, err := tenantChainHeld(ctx, q, id); err != nil || held {
		return false, tenancy.ErrUnavailable
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil || before.SchemaVersion != latest || (child != nil && (child.Platform != a.Platform ||
		child.Generation != before.Generation || child.Default != before.Default || child.chainAlert.Load())) {
		return false, tenancy.ErrUnavailable
	}
	if suspend {
		// An absent cell may have failed startup with work outstanding. Never
		// infer that it is idle just because no request can resolve it.
		if child == nil || !child.Available() || !child.admission.closeIdle() {
			return false, tenancy.ErrUnavailable
		}
		if !child.idleForSuspension(ctx) || ctx.Err() != nil || a.chainAlert.Load() {
			child.admission.reopen()
			return false, tenancy.ErrUnavailable
		}
	} else if child != nil && child.admission.open() {
		// A direct database edit is not evidence of an earlier drain.
		return false, tenancy.ErrUnavailable
	}

	commitErr := commit()
	// A failed response does not prove rollback. Reopen only the unchanged
	// active generation. An unreadable or unexpected outcome stays closed.
	after, readErr := store.GetTenant(context.WithoutCancel(ctx), q, id)
	same := readErr == nil && after.Generation == before.Generation && after.Default == before.Default && after.SchemaVersion == before.SchemaVersion
	if suspend {
		if same && after.State == from && after.StateSince.Equal(before.StateSince) {
			child.admission.reopen()
		} else {
			// No ticker can enter, and no pass was running. Retire this
			// generation's share, including any unclaimed FIFO turn.
			child.Engine.Stop()
		}
	}
	if commitErr != nil {
		return false, commitErr
	}
	if !same || after.State != to {
		return false, tenancy.ErrUnavailable
	}
	return !suspend, nil
}

// The admission fence must already exclude requests and scheduler callbacks.
// A tick can return before its engine goroutines. Expiry of a lease, a parked
// job or a stopped worker listener is not proof of a known external outcome.
func (a *App) idleForSuspension(ctx context.Context) bool {
	if a.Engine.Running() != 0 || a.chainAlert.Load() {
		return false
	}
	q := a.DB.SQL()
	if held, err := backup.Quarantined(ctx, q); err != nil || held {
		return false
	}
	var busy bool
	err := q.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM jobs WHERE state IN ('running','queued'))
		OR EXISTS(SELECT 1 FROM steps WHERE state IN ('intended','unknown','waiting','retry'))
		OR EXISTS(SELECT 1 FROM worker_operations WHERE state <> 'reported')
		OR EXISTS(SELECT 1 FROM worker_agent_updates WHERE state NOT IN ('succeeded','rolled_back','cancelled'))
		OR EXISTS(SELECT 1 FROM notification_outbox WHERE state IN ('sending','unknown'))
		OR EXISTS(SELECT 1 FROM acme_orders WHERE state IN ('creating','open','finalizing'))
		OR EXISTS(SELECT 1 FROM acme_revocations WHERE state = 'unknown')
		OR EXISTS(SELECT 1 FROM dns_records WHERE state <> 'removed')
		OR EXISTS(SELECT 1 FROM adcs_requests WHERE state IN ('submitting','pending','parked','unknown'))
		OR EXISTS(SELECT 1 FROM deployment_bindings WHERE state IN ('binding','restoring'))
		OR EXISTS(SELECT 1 FROM service_apply_journal WHERE state IN ('intended','applied','restart'))`).Scan(&busy)
	return err == nil && !busy
}
