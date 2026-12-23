package authn

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func recoveryAdmin(ctx context.Context, q store.Querier, u store.User) (bool, error) {
	target, err := store.AccessTarget(ctx, q)
	if err != nil {
		return false, err
	}
	if target == "" {
		return u.Role == string(authz.Admin), nil
	}
	return store.LocalPlatformAdmin(ctx, q, u.ID)
}

func recoveryCount(ctx context.Context, q store.Querier) (int, error) {
	target, err := store.AccessTarget(ctx, q)
	if err != nil {
		return 0, err
	}
	if target == "" {
		return store.CountLocalAdmins(ctx, q)
	}
	return store.CountLocalPlatformAdmins(ctx, q)
}

// PlatformAdmin checks that an account administers the platform now. It returns
// authz.ErrRole when it does not and store.ErrNotFound when there is none.
func PlatformAdmin(ctx context.Context, q store.Querier, id string) error {
	return requirePlatformAdmin(ctx, q, id)
}

// Combined account handlers already authorize the legacy admin. In a prepared
// file that role may apply only to one tenant; re-read platform authority.
func requirePlatformAdmin(ctx context.Context, q store.Querier, actor string) error {
	target, err := store.AccessTarget(ctx, q)
	if err != nil || target == "" {
		return err
	}
	u, err := store.GetUser(ctx, q, actor)
	if err != nil {
		return err
	}
	allowed, _, err := accountSignInPolicy(ctx, q, u)
	if err != nil {
		return err
	}
	if !allowed || u.Role != string(authz.Admin) {
		return authz.ErrRole
	}
	access, err := storedAccess(ctx, q, u)
	if err != nil {
		return err
	}
	if access.RoleFor(store.PlatformTarget) != authz.Admin {
		return authz.ErrRole
	}
	return nil
}

// A new local tenant administrator is not a platform administrator. Only
// conversion carries over the old combined admin's dual authority.
func (s *Service) localRole(ctx context.Context, tx *sql.Tx, id, role string) error {
	target, err := store.AccessTarget(ctx, tx)
	if err != nil || target == "" {
		return err
	}
	memberships, err := store.LocalMemberships(ctx, tx, id)
	if err != nil {
		return err
	}
	if len(memberships) != 0 {
		if err := store.DeleteOpenConfirmations(ctx, tx, id); err != nil {
			return err
		}
	}
	for _, m := range memberships {
		if role == "" || m.Target == target || (m.Target == store.PlatformTarget && role != string(authz.Admin)) {
			if err := store.RemoveTenantMember(ctx, tx, id, m.Target); err != nil {
				return err
			}
		}
	}
	if role == "" {
		return nil
	}
	return store.CreateTenantMember(ctx, tx, store.TenantMember{UserID: id, Target: target, Role: role, Created: s.Clock.Now()})
}

func localPolicy(ctx context.Context, q store.Querier, u store.User, restricted bool) (bool, error) {
	target, err := store.AccessTarget(ctx, q)
	if err != nil {
		return false, err
	}
	if target == "" {
		return !restricted || u.Role == string(authz.Admin), nil
	}
	access, err := storedAccess(ctx, q, u)
	if err != nil {
		return false, err
	}
	return (!restricted || access.RoleFor(store.PlatformTarget) == authz.Admin) && access.RoleFor(target) == authz.Role(u.Role), nil
}
