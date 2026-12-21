package authn

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// TenantTransition coordinates runtime admission with the durable change.
// No platform transaction is held while work drains. A failed commit may have
// an unknown outcome; the coordinator must not blindly resume work or retry.
type TenantTransition func(ctx context.Context, id, from, to string, commit func() error) (bool, error)

func (s *Service) ChangeTenantState(ctx context.Context, token, active, target, from, to string, transition TenantTransition) (bool, error) {
	if !s.PlatformOnly() || transition == nil {
		return false, store.ErrNotFound
	}
	if target == active || target == "" || !(from == "active" && to == "suspended" || from == "suspended" && to == "active") {
		return false, store.ErrConflict
	}
	var generation int
	var since int64
	if err := s.registryChange(ctx, token, active, func(tx *sql.Tx, actor string) error {
		row, err := store.GetTenant(ctx, tx, target)
		if err != nil {
			return err
		}
		if row.Default || row.State != from {
			return store.ErrConflict
		}
		generation, since = row.Generation, store.Ms(row.StateSince)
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
			if row.Default || row.Generation != generation || store.Ms(row.StateSince) != since || row.State != from {
				return store.ErrConflict
			}
			if err := store.ChangeTenantState(ctx, tx, target, from, to, s.Clock.Now()); err != nil {
				return err
			}
			action := "tenant.reactivated"
			if to == "suspended" {
				action = "tenant.suspended"
				if _, err := tx.ExecContext(ctx, `DELETE FROM sign_in_flows WHERE state IN ('pending','exchanging','confirmed') AND session_hash IN (SELECT id_hash FROM sessions WHERE active_tenant_id=?)`, target); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE active_tenant_id=?`, target); err != nil {
					return err
				}
			}
			return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: "tenant", ObjectID: target, Detail: map[string]any{"correlationId": store.NewID("pair"), "generation": generation}})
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
