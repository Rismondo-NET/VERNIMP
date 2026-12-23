package app

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// catchUpTenant brings a tenant in line with what the platform committed while
// the tenant did not serve: ended sessions, states, networks, device claims,
// public addresses, and the accounts with their tokens and approvals.
//
// openCell runs it at a start and restoreTenant before the same runtime opens
// again. Whatever has to happen between the check of a tenant's database and
// its first request belongs here and in neither of them. The caller keeps the
// tenant closed, has verified both audit chains and stores the audit head
// afterwards, because most steps can write events. After an error the tenant
// must not open; every step can run again at the next start.
func (a *App) catchUpTenant(ctx context.Context, b *App) error {
	ctx = audit.WithoutActingTeam(ctx)
	platform, id := a.Platform.DB.SQL(), string(b.ID)
	if err := b.Audit.ReplaySessions(ctx, platform, id); err != nil {
		return err
	}
	if err := b.Audit.ReplayTenantStates(ctx, platform, id, b.Generation); err != nil {
		return err
	}
	networks, err := a.setStoredNetworks(ctx, b)
	if err != nil {
		return err
	}
	if err := b.Service.UseTenantNetworks(ctx, networks); err != nil {
		return err
	}
	if err := b.Audit.ReplayTenantNetworks(ctx, platform, id); err != nil {
		return err
	}
	if err := b.claimRecordedDevices(ctx); err != nil {
		return err
	}
	if err := b.Service.Addresses.Repair(ctx); err != nil {
		return tenancy.ErrUnavailable
	}
	if err := a.Platform.Auth.ReconcileTenantUsers(ctx, b.accountDatabase()); err != nil {
		return tenancy.ErrUnavailable
	}
	return b.reconcileCell(ctx)
}

// accountDatabase is this tenant for a change of accounts on the platform.
func (b *App) accountDatabase() authn.TenantDatabase {
	return authn.TenantDatabase{ID: string(b.ID), DB: b.DB, Audit: b.Audit,
		ApproverChanged: func(ctx context.Context, tx *sql.Tx, actor, user string, lost bool) error {
			_, err := b.Approvals.ApproverChanged(ctx, tx, actor, user, lost)
			return err
		}}
}
