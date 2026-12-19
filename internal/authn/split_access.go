package authn

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// TenantAccess is an internal, single-cell administration binding. Do not run
// the prepared-copy combinedTx path against a platform or pass a platform
// transaction to a tenant approval service. No split HTTP route exposes this.
type TenantAccess struct {
	Platform        *Service
	Target          string
	Generation      int
	DB              *store.DB
	Audit           *audit.Writer
	ApproverChanged AccessChange
}

func (a TenantAccess) AddMember(ctx context.Context, actor, user, role string) error {
	return a.edit(ctx, actor, user, nil, role, false)
}

func (a TenantAccess) RemoveMember(ctx context.Context, actor, user string) error {
	return a.edit(ctx, actor, user, nil, "", true)
}

func (a TenantAccess) AddMapping(ctx context.Context, actor string, m store.TenantRoleMapping) error {
	if m.Target != a.Target {
		return store.ErrConflict
	}
	return a.edit(ctx, actor, "", &m, m.Role, false)
}

func (a TenantAccess) RemoveMapping(ctx context.Context, actor string, claim store.DirectoryClaim) error {
	return a.edit(ctx, actor, "", &store.TenantRoleMapping{DirectoryClaim: claim}, "", true)
}

func (a TenantAccess) edit(ctx context.Context, actor, user string, mapping *store.TenantRoleMapping, role string, remove bool) error {
	s := a.Platform
	if s == nil || !s.PlatformOnly() || a.Target == store.PlatformTarget || a.Target == "" || a.ApproverChanged == nil || (!remove && !authz.ValidAccountRole(authz.Role(role))) {
		return store.ErrConflict
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.sessionProjection(ctx, tx); err != nil {
			return err
		}
		if err := requirePlatformAdmin(ctx, tx, actor); err != nil {
			return err
		}
		t, err := store.GetTenant(ctx, tx, a.Target)
		if err != nil || t.Generation != a.Generation || !s.Audit.MatchesTenant(ctx, tx, a.Target, a.DB, a.Audit) {
			return store.ErrConflict
		}
		ids := []string{user}
		action := "access.member_added"
		switch {
		case mapping != nil && remove:
			action = "access.mapping_removed"
			ids, err = store.ClaimUsers(ctx, tx, mapping.DirectoryClaim)
			if err == nil {
				err = store.RemoveTenantRoleMapping(ctx, tx, a.Target, mapping.DirectoryClaim)
			}
		case mapping != nil:
			action = "access.mapping_added"
			mapping.Created = s.Clock.Now()
			ids, err = store.ClaimUsers(ctx, tx, mapping.DirectoryClaim)
			if err == nil {
				err = store.CreateTenantRoleMapping(ctx, tx, *mapping)
			}
		case remove:
			action = "access.member_removed"
			err = store.RemoveTenantMember(ctx, tx, user, a.Target)
		default:
			err = store.CreateTenantMember(ctx, tx, store.TenantMember{UserID: user, Target: a.Target, Role: role, Created: s.Clock.Now()})
		}
		if err != nil {
			return err
		}
		var revoke []string
		for _, id := range ids {
			u, err := store.GetUser(ctx, tx, id)
			if err != nil || u.External() != (mapping != nil) {
				return store.ErrConflict
			}
			if !remove {
				continue
			}
			left, err := storedAccess(ctx, tx, u)
			if err != nil {
				return err
			}
			if left.RoleFor(a.Target) != authz.Admin {
				revoke = append(revoke, id)
			}
		}
		// Stage the authoritative event before the cell transaction, but only
		// commit it with the grant after the cell commits. A crash can leave an
		// intent and conservative approval revocations, never a new grant.
		ctx = audit.WithoutActingTeam(ctx)
		e := audit.Event{Actor: actor, Action: action, ObjectType: "access", ObjectID: a.Target,
			Detail: map[string]any{"correlationId": store.NewID("pair"), "affected": len(ids)}}
		if user != "" {
			e.Detail["user"] = user
		}
		if role != "" {
			e.Detail["role"] = role
		}
		if err := s.Audit.AppendTx(ctx, tx, e); err != nil {
			return err
		}
		return a.DB.Tx(ctx, func(cell *sql.Tx) error {
			e.Outcome = "intended"
			if err := a.Audit.AppendTx(ctx, cell, e); err != nil {
				return err
			}
			for _, id := range revoke {
				if err := a.ApproverChanged(ctx, cell, actor, id, true); err != nil {
					return err
				}
			}
			return nil
		})
	})
}
