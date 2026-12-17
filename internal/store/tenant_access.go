package store

import (
	"context"
	"database/sql"
	"time"
)

// PlatformTarget is explicit. A missing target is never a platform grant.
const PlatformTarget = "platform"

type TenantMember struct {
	UserID, Target, Role string
	Created              time.Time
}

func CreateTenantMember(ctx context.Context, q Querier, m TenantMember) error {
	return platformChange(q.ExecContext(ctx, `INSERT INTO tenant_members(user_id,target,tenant_id,role,created_ms)
		SELECT ?,?,nullif(?,'platform'),?,? WHERE ?='platform' OR EXISTS(SELECT 1 FROM tenants WHERE id=? AND state<>'deleted')`,
		m.UserID, m.Target, m.Target, m.Role, Ms(m.Created), m.Target, m.Target))
}

func ListTenantMembers(ctx context.Context, q Querier, target string) ([]TenantMember, error) {
	return platformList(ctx, q, func(r platformRow) (TenantMember, error) {
		var m TenantMember
		var created int64
		err := r.Scan(&m.UserID, &m.Target, &m.Role, &created)
		m.Created = T(created)
		return m, err
	}, `SELECT user_id,target,role,created_ms FROM tenant_members WHERE target=? ORDER BY user_id`, target)
}

func RemoveTenantMember(ctx context.Context, q Querier, user, target string) error {
	// A directory mapping cannot substitute for the local recovery account.
	return platformChange(q.ExecContext(ctx, `DELETE FROM tenant_members WHERE user_id=? AND target=?
		AND (target<>'platform' OR EXISTS (
			SELECT 1 FROM tenant_members m JOIN users u ON u.id=m.user_id
			WHERE m.target='platform' AND m.role='admin' AND u.id<>?
			AND u.disabled=0 AND u.idp_subject=''))`, user, target, user))
}

type DirectoryClaim struct{ Source, Kind, Value string }

type TenantRoleMapping struct {
	DirectoryClaim
	Target, DisplayName, Role string
	Created                   time.Time
}

// Both save limits and the insert share a write statement. A platform mapping
// counts toward the installation limit but is not a tenant mapping.
func CreateTenantRoleMapping(ctx context.Context, q Querier, m TenantRoleMapping) error {
	return platformChange(q.ExecContext(ctx, `INSERT INTO tenant_role_mappings(target,tenant_id,source,kind,value,display_name,role,created_ms)
		SELECT ?,nullif(?,'platform'),?,?,?,?,?,? WHERE (SELECT count(*) FROM tenant_role_mappings)<1024
		AND (?='platform' OR (EXISTS(SELECT 1 FROM tenants WHERE id=? AND state<>'deleted')
		AND (SELECT count(*) FROM tenant_role_mappings WHERE target=?)<32))`,
		m.Target, m.Target, m.Source, m.Kind, m.Value, m.DisplayName, m.Role, Ms(m.Created), m.Target, m.Target, m.Target))
}

func ListTenantRoleMappings(ctx context.Context, q Querier, target string) ([]TenantRoleMapping, error) {
	return platformList(ctx, q, func(r platformRow) (TenantRoleMapping, error) {
		var m TenantRoleMapping
		var created int64
		err := r.Scan(&m.Target, &m.Source, &m.Kind, &m.Value, &m.DisplayName, &m.Role, &created)
		m.Created = T(created)
		return m, err
	}, `SELECT target,source,kind,value,display_name,role,created_ms FROM tenant_role_mappings WHERE target=? ORDER BY source,kind,value`, target)
}

func RemoveTenantRoleMapping(ctx context.Context, q Querier, target string, c DirectoryClaim) error {
	return platformChange(q.ExecContext(ctx, `DELETE FROM tenant_role_mappings WHERE target=? AND source=? AND kind=? AND value=?`, target, c.Source, c.Kind, c.Value))
}

// ReplacePlatformVerifiedGroups replaces the entire verified snapshot, not a
// union with earlier sign-ins. Return any error to the transaction owner.
func ReplacePlatformVerifiedGroups(ctx context.Context, tx *sql.Tx, user string, claims []DirectoryClaim, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM platform_verified_groups WHERE user_id=?`, user); err != nil {
		return err
	}
	for _, c := range claims {
		if _, err := tx.ExecContext(ctx, `INSERT INTO platform_verified_groups(user_id,source,kind,value,verified_ms) VALUES(?,?,?,?,?)`, user, c.Source, c.Kind, c.Value, Ms(now)); err != nil {
			return mapUnique(err)
		}
	}
	return nil
}

type PlatformVerifiedGroup struct {
	DirectoryClaim
	Verified time.Time
}

func ListPlatformVerifiedGroups(ctx context.Context, q Querier, user string) ([]PlatformVerifiedGroup, error) {
	return platformList(ctx, q, func(r platformRow) (PlatformVerifiedGroup, error) {
		var g PlatformVerifiedGroup
		var verified int64
		err := r.Scan(&g.Source, &g.Kind, &g.Value, &verified)
		g.Verified = T(verified)
		return g, err
	}, `SELECT source,kind,value,verified_ms FROM platform_verified_groups WHERE user_id=? ORDER BY source,kind,value`, user)
}
