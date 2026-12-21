package store

import (
	"context"
	"database/sql"
	"strings"
)

// SplitCellDirectoryBinding identifies a possible external projection, not a
// grant. Leave UserRole empty for lookup; supply the observed role for revoke.
// These are internal identity inputs; do not log or return the binding.
type SplitCellDirectoryBinding struct {
	PlatformInstanceID, TenantID, CellInstanceID    string
	UserID, IDPTenant, IDPSubject, Source, UserRole string
}

// RevokeSplitCellDirectory removes only this account's cached team groups in
// the caller's immediate tenant writer. Pass authn.SourceDirectory separately
// as a trusted source constant. The caller verifies identity, authorization,
// file/schema and the live platform generation, and serializes re-verification.
// Zero is success only for a bound account with no cache. The count is not a
// commit: coordinate MCP, approval and audit work separately and roll back the
// whole transaction on any error. Reconcile an uncertain commit before retry.
func RevokeSplitCellDirectory(ctx context.Context, tx *sql.Tx, binding SplitCellDirectoryBinding, directorySource string) (int64, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || !binding.valid(directorySource) || !cellDirectoryWriter(ctx, tx) {
		return 0, ErrConflict
	}
	before, count, ok := binding.state(ctx, tx)
	if !ok || ctx.Err() != nil {
		return 0, ErrConflict
	}
	if count == 0 {
		return 0, nil
	}
	if !binding.remove(ctx, tx, before, count) {
		return 0, ErrConflict
	}
	return count, nil
}

func (b SplitCellDirectoryBinding) valid(directorySource string) bool {
	switch b.UserRole {
	case "admin", "operator", "viewer", TeamOnlyRole, RequestOnlyRole:
		return b.validIdentity(directorySource)
	default:
		return false
	}
}

func (b SplitCellDirectoryBinding) validIdentity(directorySource string) bool {
	if !splitAdminID(b.PlatformInstanceID, "inst_") || !splitAdminID(b.CellInstanceID, "inst_") ||
		b.PlatformInstanceID == b.CellInstanceID || !splitAdminID(b.TenantID, "tenant_") || !splitAdminID(b.UserID, "usr_") ||
		directorySource == "" || directorySource == "local" || directorySource == LDAPIdentityTenant ||
		strings.TrimSpace(directorySource) != directorySource || strings.ContainsRune(directorySource, 0) {
		return false
	}
	if b.IDPTenant == LDAPIdentityTenant {
		// LDAP stores a canonical UUID or a hex-encoded 16-byte object ID.
		return b.Source == LDAPIdentityTenant && (directoryGroupID(b.IDPSubject) ||
			len(b.IDPSubject) == 32 && strings.Trim(b.IDPSubject, "0123456789abcdef") == "" && strings.Trim(b.IDPSubject, "0") != "")
	}
	return b.Source == directorySource && directoryGroupID(b.IDPTenant) && directoryGroupID(b.IDPSubject)
}

func cellDirectoryWriter(ctx context.Context, tx *sql.Tx) bool {
	plan, ok := SplitTablePlan("verified_team_groups")
	if !ok || plan != SplitKeepTenant {
		return false
	}
	var readOnly, ignored, deferred bool
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly ||
		tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignored) != nil || ignored ||
		tx.QueryRowContext(ctx, `PRAGMA defer_foreign_keys`).Scan(&deferred) != nil || deferred ||
		!inactiveCheck(ctx, tx, `PRAGMA foreign_keys`) || !inactiveCheck(ctx, tx, cellDirectorySchema) {
		return false
	}
	// Match the shipped cache table including its source CHECK, binary key
	// and sole outgoing FK. Do not duplicate the provider list here.
	const prefix = "CREATE TABLE verified_team_groups ("
	body, err := migrationFS.ReadFile("migrations/0042_owner_teams.sql")
	_, tail, found := strings.Cut(strings.ReplaceAll(string(body), "\r\n", "\n"), prefix)
	definition, _, ended := strings.Cut(tail, ";")
	return err == nil && found && ended && inactiveCheck(ctx, tx, `SELECT replace(sql,char(13)||char(10),char(10))=?
		FROM main.sqlite_schema WHERE type='table' AND name='verified_team_groups'`, prefix+definition)
}

// No incoming FK (even if empty) or trigger may observe the delete. TEMP
// triggers can target main. Do not accept a shadow of a pragma table either.
const cellDirectorySchema = `SELECT NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
	AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND sql GLOB 'CREATE TABLE *'
		AND name IN ('database_role','instance','users','verified_team_groups'))=4
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name COLLATE NOCASE IN ('pragma_foreign_key_list','pragma_foreign_key_check'))
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name COLLATE NOCASE='verified_team_groups')
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema m JOIN main.pragma_foreign_key_list(m.name,'main') f
		WHERE m.type='table' AND f."table" COLLATE NOCASE='verified_team_groups')
	AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check('verified_team_groups','main'))`

func (b SplitCellDirectoryBinding) state(ctx context.Context, tx *sql.Tx) (int64, int64, bool) {
	role, team, request := storedUserRole(b.UserRole)
	var changes, count int64
	err := tx.QueryRowContext(ctx, cellDirectoryState, b.PlatformInstanceID, b.TenantID, b.CellInstanceID,
		b.UserID, b.IDPTenant, b.IDPSubject, b.Source, role, team, request, LDAPIdentityTenant).Scan(&changes, &count)
	return changes, count, err == nil
}

// Both lookup outcomes, the delete and its readback require this exact cell.
const cellDirectoryLink = `(SELECT count(*) FROM main.database_role)=1 AND EXISTS(SELECT 1 FROM main.database_role
		WHERE singleton=1 AND typeof(singleton)='integer' AND role COLLATE BINARY='tenant'
		AND typeof(preparing)='integer' AND preparing=0 AND typeof(platform_instance_id)='text'
		AND platform_instance_id COLLATE BINARY=?1 AND typeof(tenant_id)='text' AND tenant_id COLLATE BINARY=?2)
	AND (SELECT count(*) FROM main.instance)=1 AND EXISTS(SELECT 1 FROM main.instance
		WHERE id=1 AND typeof(id)='integer' AND typeof(instance_id)='text' AND instance_id COLLATE BINARY=?3)`

// The ID and the provider pair must select exactly the same single row.
// Keep disabled accounts eligible for revocation. No other source may remain
// under this user: TeamGrants resolves all cached sources for external users.
const cellDirectoryState = `SELECT total_changes(),count(*) FROM main.verified_team_groups
	WHERE user_id COLLATE BINARY=?4
	HAVING count(*)=count(*) FILTER (WHERE typeof(user_id)='text' AND typeof(source)='text' AND source COLLATE BINARY=?7
		AND typeof(principal)='text' AND principal<>'' AND principal=trim(principal) AND instr(principal,char(0))=0)
	AND ` + cellDirectoryLink + `
	AND (SELECT count(*) FROM main.users WHERE id COLLATE BINARY=?4
		OR (idp_tenant COLLATE BINARY=?5 AND idp_subject COLLATE BINARY=?6))=1
	AND EXISTS(SELECT 1 FROM main.users WHERE typeof(id)='text' AND id COLLATE BINARY=?4
		AND typeof(idp_tenant)='text' AND idp_tenant COLLATE BINARY=?5 AND typeof(idp_subject)='text' AND idp_subject COLLATE BINARY=?6
		AND typeof(password_hash)='text' AND password_hash COLLATE BINARY=''
		AND typeof(idp_login)='text' AND instr(idp_login,char(0))=0 AND (?5=?11 OR idp_login COLLATE BINARY='')
		AND (directory_verified_ms IS NULL OR typeof(directory_verified_ms)='integer')
		AND typeof(disabled)='integer' AND disabled IN (0,1) AND typeof(retired)='integer' AND retired=0
		AND role COLLATE BINARY=?8 AND typeof(team_only)='integer' AND team_only=?9
		AND typeof(request_only)='integer' AND request_only=?10)`

func (b SplitCellDirectoryBinding) remove(ctx context.Context, tx *sql.Tx, before, count int64) bool {
	// ReplaceVerifiedTeamGroups deletes all sources and can insert grants.
	// Here the sole statement is a source-bound delete with a direct count.
	result, err := tx.ExecContext(ctx, `DELETE FROM main.verified_team_groups
		WHERE user_id COLLATE BINARY=? AND source COLLATE BINARY=?`, b.UserID, b.Source)
	if err != nil {
		return false
	}
	removed, err := result.RowsAffected()
	if err != nil || removed != count {
		return false
	}
	after, remaining, ok := b.state(ctx, tx)
	return ok && remaining == 0 && after-before == count && ctx.Err() == nil
}
