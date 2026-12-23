package authn

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// TenantTransition coordinates runtime admission with the durable change.
// No platform transaction is held while work drains. A failed commit may have
// an unknown outcome; the coordinator must not blindly resume work or retry.
type TenantTransition func(ctx context.Context, id, from, to string, commit func() error) (bool, error)

// TenantFence closes or opens a tenant for new work around commit.
type TenantFence func(ctx context.Context, id string, commit func() error) error

// tenantStateEvent is a change that the tenant's own journal repeats
// (audit.ReplayTenantStates).
func tenantStateEvent(actor, action string, row store.Tenant, detail map[string]any) audit.Event {
	d := map[string]any{"correlationId": store.NewID("pair"), "generation": row.Generation}
	for k, v := range detail {
		d[k] = v
	}
	return audit.Event{Actor: actor, Action: action, ObjectType: "tenant", ObjectID: row.ID, Detail: d}
}

func endTenantSessions(ctx context.Context, tx *sql.Tx, id string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sign_in_flows WHERE state IN ('pending','exchanging','confirmed') AND session_hash IN (SELECT id_hash FROM sessions WHERE active_tenant_id=?)`, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE active_tenant_id=?`, id)
	return err
}

// BeginTenantSuspension ends every session of the tenant and lets nothing new
// start. It does not wait for running work. FinishTenantSuspension follows
// when nothing runs any more.
func (s *Service) BeginTenantSuspension(ctx context.Context, token, active, target string, fence TenantFence) error {
	return s.fencedChange(ctx, target, active, fence, func() error {
		return s.registryChange(ctx, token, active, func(tx *sql.Tx, actor string) error {
			row, err := store.GetTenant(ctx, tx, target)
			if err != nil {
				return err
			}
			if row.Default || row.State != "active" {
				return store.ErrConflict
			}
			if held, err := store.TenantSuspendingNow(ctx, tx, target); err != nil || held {
				return errors.Join(store.ErrConflict, err)
			}
			if err := store.BeginTenantTransition(ctx, tx, store.TenantTransition{TenantID: target, Kind: store.TenantSuspending, Actor: actor, Started: s.Clock.Now()}); err != nil {
				return err
			}
			if err := endTenantSessions(ctx, tx, target); err != nil {
				return err
			}
			return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "tenant.suspending", ObjectType: "tenant", ObjectID: target})
		})
	})
}

// CancelTenantSuspension takes a suspension back while its work still ends.
func (s *Service) CancelTenantSuspension(ctx context.Context, token, active, target string, fence TenantFence) error {
	return s.fencedChange(ctx, target, active, fence, func() error {
		return s.registryChange(ctx, token, active, func(tx *sql.Tx, actor string) error {
			row, err := store.GetTenant(ctx, tx, target)
			if err != nil {
				return err
			}
			if row.State != "active" {
				return store.ErrConflict
			}
			if err := store.EndTenantTransition(ctx, tx, target, store.TenantSuspending); err != nil {
				return err
			}
			return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "tenant.suspension_cancelled", ObjectType: "tenant", ObjectID: target})
		})
	})
}

func (s *Service) fencedChange(ctx context.Context, target, active string, fence TenantFence, commit func() error) error {
	if !s.PlatformOnly() || fence == nil {
		return store.ErrNotFound
	}
	if target == "" || target == active {
		return store.ErrConflict
	}
	return fence(ctx, target, commit)
}

// FinishTenantSuspension closes a tenant in which nothing runs any more. The
// person who asked for the suspension is its actor. parked says what the tenant
// keeps for its reactivation, as counts, or is nil when nobody could count it.
func (s *Service) FinishTenantSuspension(ctx context.Context, id string, parked *store.TenantWork) error {
	if !s.PlatformOnly() {
		return store.ErrNotFound
	}
	ctx = audit.WithoutActingTeam(ctx)
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		change, err := store.GetTenantTransition(ctx, tx, id)
		if err != nil {
			return err
		}
		row, err := store.GetTenant(ctx, tx, id)
		if err != nil {
			return err
		}
		if change.Kind != store.TenantSuspending || row.Default {
			return store.ErrConflict
		}
		if err := store.EndTenantTransition(ctx, tx, id, store.TenantSuspending); err != nil {
			return err
		}
		if err := store.ChangeTenantState(ctx, tx, id, "active", "suspended", s.Clock.Now()); err != nil {
			return err
		}
		if err := endTenantSessions(ctx, tx, id); err != nil {
			return err
		}
		var kept map[string]any
		if parked != nil {
			kept = map[string]any{"waitingJobs": parked.Waiting, "unconfirmedJobs": parked.Unconfirmed}
		}
		return s.Audit.AppendTx(ctx, tx, tenantStateEvent(change.Actor, "tenant.suspended", row, kept))
	})
}

// ReactivateTenant puts a suspended tenant back into service.
func (s *Service) ReactivateTenant(ctx context.Context, token, active, target string, transition TenantTransition) (bool, error) {
	if !s.PlatformOnly() || transition == nil {
		return false, store.ErrNotFound
	}
	if target == active || target == "" {
		return false, store.ErrConflict
	}
	const from, to = "suspended", "active"
	var before store.Tenant
	if err := s.registryChange(ctx, token, active, func(tx *sql.Tx, actor string) error {
		var err error
		if before, err = store.GetTenant(ctx, tx, target); err != nil {
			return err
		}
		if before.Default || before.State != from {
			return store.ErrConflict
		}
		return nil
	}); err != nil {
		return false, err
	}
	attempted, committed := false, false
	restart, err := transition(ctx, target, from, to, func() error {
		if attempted {
			return store.ErrConflict
		}
		attempted = true
		err := s.registryChange(ctx, token, active, func(tx *sql.Tx, actor string) error {
			row, err := store.GetTenant(ctx, tx, target)
			if err != nil {
				return err
			}
			if row.Default || row.Generation != before.Generation || !row.StateSince.Equal(before.StateSince) || row.State != from {
				return store.ErrConflict
			}
			if err := store.ChangeTenantState(ctx, tx, target, from, to, s.Clock.Now()); err != nil {
				return err
			}
			return s.Audit.AppendTx(ctx, tx, tenantStateEvent(actor, "tenant.reactivated", row, nil))
		})
		committed = err == nil
		return err
	})
	if err != nil {
		return false, err
	}
	if !committed {
		return false, store.ErrConflict
	}
	return restart, nil
}

// DeleteTenant starts the deletion of a suspended tenant. name is what the
// person typed; proof is their fresh sign-in for exactly this request. Nothing
// is removed before due.
func (s *Service) DeleteTenant(ctx context.Context, token, active, target, name string, proof *TenantProof) (due time.Time, err error) {
	if !s.PlatformOnly() {
		return due, store.ErrNotFound
	}
	err = s.registryChange(ctx, token, active, func(tx *sql.Tx, actor string) error {
		if err := proof.admitPlatform(tx, s, token, active, actor); err != nil {
			return err
		}
		row, err := store.GetTenant(ctx, tx, target)
		if err != nil {
			return err
		}
		if row.Default || row.State != "suspended" || row.Name != name || target == active {
			return store.ErrConflict
		}
		days, err := store.TenantDeletionDays(ctx, tx)
		if err != nil {
			return err
		}
		now := s.Clock.Now()
		due = store.T(store.Ms(now.AddDate(0, 0, days)))
		if err := store.ChangeTenantState(ctx, tx, target, "suspended", "deleting", now); err != nil {
			return err
		}
		if err := store.BeginTenantTransition(ctx, tx, store.TenantTransition{TenantID: target, Kind: store.TenantDeleting, Actor: actor, Started: now, Due: due}); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "tenant.deletion_requested", ObjectType: "tenant", ObjectID: target,
			Detail: map[string]any{"name": row.Name, "waitDays": days, "due": due.UTC().Format(time.RFC3339), "confirmationId": proof.ID}})
	})
	return due, err
}

// RestoreTenant takes a deletion back that is still waiting, also one without a
// date. The tenant stays suspended.
func (s *Service) RestoreTenant(ctx context.Context, token, active, target string) error {
	if !s.PlatformOnly() {
		return store.ErrNotFound
	}
	return s.registryChange(ctx, token, active, func(tx *sql.Tx, actor string) error {
		if err := store.EndTenantTransition(ctx, tx, target, store.TenantDeleting); err != nil && !errors.Is(err, store.ErrConflict) {
			return err
		}
		if err := store.ChangeTenantState(ctx, tx, target, "deleting", "suspended", s.Clock.Now()); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "tenant.deletion_cancelled", ObjectType: "tenant", ObjectID: target})
	})
}

// FinishTenantDeletion removes a tenant from the platform when its wait is
// over: its key, members, roles, routes and networks. The history keeps who
// asked, when, and which tenant it was.
func (s *Service) FinishTenantDeletion(ctx context.Context, id string) error {
	if !s.PlatformOnly() {
		return store.ErrNotFound
	}
	ctx = audit.WithoutActingTeam(ctx)
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		row, err := store.GetTenant(ctx, tx, id)
		if err != nil {
			return err
		}
		change, err := store.GetTenantTransition(ctx, tx, id)
		if err != nil {
			return err
		}
		if change.Kind != store.TenantDeleting || change.Due.IsZero() || s.Clock.Now().Before(change.Due) {
			return store.ErrConflict
		}
		if err := endTenantSessions(ctx, tx, id); err != nil {
			return err
		}
		if err := store.TombstoneTenant(ctx, tx, id, s.Clock.Now()); err != nil {
			return err
		}
		alerts, err := store.ListAlertsByState(ctx, tx, "open")
		if err != nil {
			return err
		}
		for _, a := range alerts {
			if a.ObjectType != "tenant" || a.ObjectID != id {
				continue
			}
			if err := s.Audit.CloseAlertWithReason(ctx, tx, "tenant", id, a.Condition, "the tenant was deleted"); err != nil {
				return err
			}
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "tenant.deleted", ObjectType: "tenant", ObjectID: id,
			Detail: map[string]any{"name": row.Name, "requestedBy": change.Actor, "requestedAt": change.Started.UTC().Format(time.RFC3339)}})
	})
}

// SetTenantDeletionDays changes the wait of later deletions.
func (s *Service) SetTenantDeletionDays(ctx context.Context, token, active string, previous, days int) error {
	return s.registryChange(ctx, token, active, func(tx *sql.Tx, actor string) error {
		if err := store.SetTenantDeletionDays(ctx, tx, previous, days); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "tenant.deletion_wait_changed", ObjectType: "instance",
			Detail: map[string]any{"previousDays": previous, "days": days}})
	})
}
