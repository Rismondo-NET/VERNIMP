package authn

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/directory"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// How access that a directory no longer gives ends in the tenants:
//
//   - The platform decides alone and at once. No tenant is asked before the
//     commit, so a busy one stops nothing and an unrelated one is not touched.
//   - A tenant's file is never opened while the platform's write lock is held.
//     Whoever writes to a tenant opens its transaction first and reads the
//     platform inside it: the last writer has then read the latest state.
//   - The same transaction writes an audit entry for each account that names
//     the tenants concerned (recordWithdrawal). Tokens and unused approvals in
//     those tenants still rest on the lost role.
//   - Each tenant follows in SettleTenant: right after the commit if it is
//     open, otherwise before its next request or background pass (Owed), and
//     after a restart before it opens (ReconcileTenantUsers). Until then it
//     grants nothing.
//
// What the platform has committed is never answered as a failure.

// recordWithdrawal writes what u loses between two states of its access and
// returns the tenants concerned. tx is the transaction that takes it away.
func (s *Service) recordWithdrawal(ctx context.Context, tx *sql.Tx, actor, why string, u store.User, before, after directory.Targets) ([]string, error) {
	rows, err := store.ListTenants(ctx, tx)
	if err != nil {
		return nil, err
	}
	left := map[string]string{}
	var tenants []string
	for _, row := range rows {
		have, role := before.RoleFor(row.ID), after.RoleFor(row.ID)
		if row.State == "deleted" || !authz.ValidAccountRole(have) || !lowered(have, role) {
			continue
		}
		left[row.ID] = ""
		if authz.ValidAccountRole(role) {
			left[row.ID] = string(role)
		}
		tenants = append(tenants, row.ID)
	}
	return tenants, s.appendWithdrawal(ctx, tx, actor, why, u, left)
}

func (s *Service) appendWithdrawal(ctx context.Context, tx *sql.Tx, actor, why string, u store.User, left map[string]string) error {
	if len(left) == 0 {
		return nil
	}
	for id := range left {
		s.owe(id, false)
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: store.AccessWithdrawn, ObjectType: "user", ObjectID: u.ID,
		Detail: map[string]any{"username": u.Username, "why": why, "correlationId": store.NewID("pair"), "tenants": left}})
}

// lowered reports whether role gives less than have.
func lowered(have, role authz.Role) bool {
	return !authz.ValidAccountRole(role) || have != role && directory.Highest(have, role) == have
}

// duty is what a tenant has to follow. n is never given twice.
type duty struct {
	n    int
	full bool // the logs do not name everything: compare the accounts
}

// owe notes, inside the platform transaction and before it commits, that a
// tenant has something to follow. After a rollback there is nothing to do and
// SettleTenant finds that out.
func (s *Service) owe(tenant string, full bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.owed == nil {
		s.owed = map[string]duty{}
	}
	s.duties++
	s.owed[tenant] = duty{s.duties, full || s.owed[tenant].full}
}

// Owed reports whether a tenant must run SettleTenant before it serves.
func (s *Service) Owed(tenant string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.owed[tenant].n != 0
}

// duty reads what a tenant owes. The platform's write lock is held for a
// moment, so that every transaction that owed it has ended: what the tenant
// reads from now on contains all of it.
func (s *Service) duty(ctx context.Context, tenant string) (d duty, err error) {
	if !s.Owed(tenant) {
		return d, nil
	}
	err = s.DB.Tx(ctx, func(*sql.Tx) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		d = s.owed[tenant]
		return nil
	})
	return d, err
}

// done ends d unless something was added in the meantime.
func (s *Service) done(tenant string, d duty) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.owed[tenant].n == d.n {
		delete(s.owed, tenant)
	}
}

// SettleTenant applies in an open tenant what the platform has committed for
// it. The caller holds no transaction. After an error the tenant must not
// serve; the next call tries again. ErrTenantBusy means that the tenant is not
// open at the moment, which has its own reason and its own alert, and
// store.ErrBusy that something else holds its database: this never waits long.
func (s *Service) SettleTenant(ctx context.Context, cell TenantDatabase) error {
	ctx = audit.WithoutActingTeam(context.WithoutCancel(ctx))
	if !s.Audit.MatchesTenant(ctx, s.DB.SQL(), cell.ID, cell.DB, cell.Audit) {
		return ErrTenantBusy
	}
	d, err := s.duty(ctx, cell.ID)
	if err != nil {
		return err
	}
	if d.full {
		err = s.reconcileUsers(ctx, cell, cell.DB.TxSoon)
	} else {
		var complete bool
		if complete, err = s.settleTenant(ctx, cell, cell.DB.TxSoon); err == nil && !complete {
			return nil // see settleTenant
		}
	}
	if err == nil {
		s.done(cell.ID, d)
	}
	return err
}

type tenantWrite func(context.Context, func(*sql.Tx) error) error

// settleTenant is not complete when only the entry about the tenant's own
// directory is missing. It grants nothing, so the tenant stays open and tries
// again.
func (s *Service) settleTenant(ctx context.Context, cell TenantDatabase, write tenantWrite) (complete bool, err error) {
	open, err := store.TenantCatchUps(ctx, s.DB.SQL(), cell.DB.SQL(), cell.ID)
	if err != nil || len(open) == 0 {
		return err == nil, err
	}
	// Two requests can find the same entries. The second one looks again
	// inside its transaction and finds them recorded.
	follow := func(lost bool, apply func(*sql.Tx, store.TenantCatchUp) error) error {
		return write(ctx, func(ct *sql.Tx) error {
			open, err := store.TenantCatchUps(ctx, s.DB.SQL(), ct, cell.ID)
			if err != nil {
				return err
			}
			for _, c := range open {
				if (c.Action == store.AccessWithdrawn) == lost {
					if err := apply(ct, c); err != nil {
						return err
					}
				}
			}
			return nil
		})
	}
	is := func(c store.TenantCatchUp) bool { return c.Action == store.AccessWithdrawn }
	if slices.ContainsFunc(open, is) {
		if err := follow(true, func(ct *sql.Tx, c store.TenantCatchUp) error { return s.withdraw(ctx, ct, cell, c) }); err != nil {
			return false, err
		}
	}
	if slices.ContainsFunc(open, func(c store.TenantCatchUp) bool { return !is(c) }) {
		return follow(false, func(ct *sql.Tx, c store.TenantCatchUp) error {
			return cell.Audit.AppendTx(ctx, ct, audit.Event{Actor: c.Actor, Action: c.Action, ObjectType: c.ObjectType, ObjectID: c.ObjectID, Detail: c.Detail})
		}) == nil, nil
	}
	return true, nil
}

// withdraw ends the tokens and the unused approvals that an account has in one
// tenant and brings its copy in line with the role it has by now.
func (s *Service) withdraw(ctx context.Context, ct *sql.Tx, cell TenantDatabase, c store.TenantCatchUp) error {
	detail := map[string]any{"why": c.Detail["why"], "correlationId": c.Correlation}
	if c.Role != "" {
		detail["role"] = c.Role
	}
	have, err := store.GetUser(ctx, ct, c.ObjectID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	// An account that never worked here has nothing to lose. The entry says so
	// without its name, and keeps a later copy from being taken for this one.
	if err == nil {
		detail["username"] = have.Username
		if err := s.withdrawCopy(ctx, ct, cell.ID, have); err != nil {
			return err
		}
		if err := store.RevokeUserMCPTokens(ctx, ct, have.ID, s.Clock.Now()); err != nil {
			return err
		}
		if err := cell.ApproverChanged(ctx, ct, c.Actor, have.ID, true); err != nil {
			return err
		}
	}
	return cell.Audit.AppendTx(ctx, ct, audit.Event{Actor: c.Actor, Action: store.AccessWithdrawn, ObjectType: "user", ObjectID: c.ObjectID, Detail: detail})
}

func (s *Service) withdrawCopy(ctx context.Context, ct *sql.Tx, tenant string, have store.User) error {
	u, err := store.GetUser(ctx, s.DB.SQL(), have.ID)
	if errors.Is(err, store.ErrNotFound) {
		return store.WithdrawTenantUser(ctx, ct, have.ID, "", false)
	}
	if err != nil {
		return err
	}
	if !u.Disabled && !u.Retired && !u.Deleted() {
		access, err := storedAccess(ctx, s.DB.SQL(), u)
		if err != nil {
			return err
		}
		if role := access.RoleFor(tenant); authz.ValidAccountRole(role) {
			if err := store.PutTenantUser(ctx, ct, u, string(role)); !errors.Is(err, store.ErrConflict) {
				return err
			}
		}
	}
	return store.WithdrawTenantUser(ctx, ct, have.ID, "", u.Retired)
}

// followUp lets the tenants that a committed change concerns follow at once.
// One that is busy, closed or fails does it before it serves again.
func (f *Federation) followUp(ctx context.Context, tenants []string) {
	ctx = context.WithoutCancel(ctx)
	for _, id := range tenants {
		if f.Tenant == nil {
			return
		}
		cell, release, open, err := f.Tenant(ctx, id)
		if err != nil || !open {
			continue
		}
		if cell.ID == id {
			_ = f.Service.SettleTenant(ctx, cell) // still owed after an error
		}
		release()
	}
}
