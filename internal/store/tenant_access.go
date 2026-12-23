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
			AND u.disabled=0 AND u.idp_subject='' AND u.retired=0 AND u.role='admin'
			AND u.team_only=0 AND u.request_only=0))`, user, target, user))
}

type DirectoryClaim struct{ Source, Kind, Value string }

type TenantRoleMapping struct {
	DirectoryClaim
	Target, DisplayName, Role string
	Created                   time.Time
}

// tenantDirectoryMapping holds for a mapping of a tenant's own LDAP directory
// (ldapClaimPrefix). Its administrators fill that list, so it counts for itself.
const tenantDirectoryMapping = `source='ldap' AND instr(value,'/')>0`

// One directory maps at most 32 claims for one target, and all directories of
// the installation at most 1024. What a tenant enters for its own directory
// takes no room from the others. Test and insert under one write lock.
func CreateTenantRoleMapping(ctx context.Context, q Querier, m TenantRoleMapping) error {
	return platformChange(q.ExecContext(ctx, `INSERT INTO tenant_role_mappings(target,tenant_id,source,kind,value,display_name,role,created_ms)
		SELECT ?1,nullif(?1,'platform'),?2,?3,?4,?5,?6,?7
		WHERE (?1='platform' OR EXISTS(SELECT 1 FROM tenants WHERE id=?1 AND state<>'deleted'))
		AND (?2='ldap' AND instr(?4,'/')>0 OR (SELECT count(*) FROM tenant_role_mappings WHERE NOT (`+tenantDirectoryMapping+`))<1024)
		AND (SELECT count(*) FROM tenant_role_mappings WHERE target=?1 AND source=?2
			AND (source<>'ldap' OR substr(value,1,instr(value,'/'))=substr(?4,1,instr(?4,'/'))))<32`,
		m.Target, m.Source, m.Kind, m.Value, m.DisplayName, m.Role, Ms(m.Created)))
}

// AccessTarget returns the single projection target during preparation. A
// combined database never switches authority merely because a row exists.
func AccessTarget(ctx context.Context, q Querier) (string, error) {
	var role, target string
	err := q.QueryRowContext(ctx, `SELECT role, coalesce((SELECT id FROM tenants WHERE is_default=1 AND state='active'),'') FROM database_role WHERE singleton=1`).Scan(&role, &target)
	if err != nil || role == "combined" {
		return "", err
	}
	if role != "platform" || target == "" {
		return "", ErrConflict
	}
	return target, nil
}

func LocalPlatformAdmin(ctx context.Context, q Querier, id string) (bool, error) {
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_members m JOIN users u ON m.user_id=u.id
		WHERE m.target='platform' AND m.role='admin' AND u.id=? AND u.idp_subject='' AND u.disabled=0 AND u.retired=0)`, id).Scan(&ok)
	return ok, err
}

func CountLocalPlatformAdmins(ctx context.Context, q Querier) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM tenant_members m JOIN users u ON m.user_id=u.id
		WHERE m.target='platform' AND m.role='admin' AND u.idp_subject='' AND u.disabled=0 AND u.retired=0
		AND u.role='admin' AND u.team_only=0 AND u.request_only=0`).Scan(&n)
	return n, err
}

// RestrictToPlatformAdmins ends existing local credentials as well as denying
// new logins. A tenant administrator is not a break-glass account.
func RestrictToPlatformAdmins(ctx context.Context, tx *sql.Tx, now time.Time) error {
	const restricted = `SELECT id FROM users u WHERE u.idp_subject='' AND NOT EXISTS (
		SELECT 1 FROM tenant_members m WHERE m.user_id=u.id AND m.target='platform' AND m.role='admin')`
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id IN (`+restricted+`)`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE mcp_tokens SET revoked_ms=?,revoked_reason='account' WHERE revoked_ms IS NULL AND user_id IN (`+restricted+`)`, Ms(now))
	return err
}

func LocalMemberships(ctx context.Context, q Querier, id string) ([]TenantMember, error) {
	return platformList(ctx, q, func(r platformRow) (TenantMember, error) {
		m := TenantMember{UserID: id}
		err := r.Scan(&m.Target, &m.Role)
		return m, err
	}, `SELECT target,role FROM tenant_members WHERE user_id=? ORDER BY target`, id)
}

func ClaimUsers(ctx context.Context, q Querier, c DirectoryClaim) ([]string, error) {
	return platformList(ctx, q, func(r platformRow) (string, error) {
		var id string
		err := r.Scan(&id)
		return id, err
	}, `SELECT user_id FROM platform_verified_groups WHERE source=? AND kind=? AND value=? ORDER BY user_id`, c.Source, c.Kind, c.Value)
}

func DeleteOpenConfirmations(ctx context.Context, tx *sql.Tx, user string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM sign_in_flows WHERE user_id=? AND purpose IN ('approval','update_install','administration') AND state IN ('pending','exchanging','confirmed')`, user)
	return err
}

func ListTenantRoleMappings(ctx context.Context, q Querier, target string) ([]TenantRoleMapping, error) {
	return listMappings(ctx, q, ` WHERE target=? ORDER BY source,kind,value`, target)
}

// AllRoleMappings is bounded by the installation save limit.
func AllRoleMappings(ctx context.Context, q Querier) ([]TenantRoleMapping, error) {
	return listMappings(ctx, q, ` ORDER BY target,source,kind,value`)
}

func listMappings(ctx context.Context, q Querier, suffix string, args ...any) ([]TenantRoleMapping, error) {
	return platformList(ctx, q, func(r platformRow) (TenantRoleMapping, error) {
		var m TenantRoleMapping
		var created int64
		err := r.Scan(&m.Target, &m.Source, &m.Kind, &m.Value, &m.DisplayName, &m.Role, &created)
		m.Created = T(created)
		return m, err
	}, `SELECT target,source,kind,value,display_name,role,created_ms FROM tenant_role_mappings`+suffix, args...)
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
