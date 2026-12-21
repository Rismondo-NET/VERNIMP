package store

import (
	"context"
	"database/sql"
)

// DisableSplitCellDirectory is only for independently confirmed full loss of
// access in this cell. The caller fences admission, verifies file, schema and
// generation, and supplies the role observed in this same immediate writer
// and authn.SourceDirectory. It owns all other withdrawals, audit and commit.
// Roll back the whole transaction on error. False without error means this
// exact projection was already disabled, not that other work is complete.
func DisableSplitCellDirectory(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, directorySource string) (bool, error) {
	if !b.valid(directorySource) {
		return false, ErrConflict
	}
	lookup := b
	lookup.UserRole = ""
	p, err := LookupSplitCellDirectory(ctx, tx, lookup, directorySource)
	if err != nil || p.State != SplitCellDirectoryPresent || p.UserRole != b.UserRole {
		return false, ErrConflict
	}
	if plan, ok := SplitTablePlan("users"); !ok || plan != SplitUsers || !splitUserTriggers(ctx, tx) ||
		!inactiveCheck(ctx, tx, cellDisableSchema) || ctx.Err() != nil {
		return false, ErrConflict
	}
	if p.Disabled {
		return false, nil
	}
	// The shipped triggers update even sessions with empty confirmations.
	// Do not clear a session or a sign-in test as a side effect of this step.
	var before int64
	if tx.QueryRowContext(ctx, `SELECT total_changes()
		WHERE NOT EXISTS(SELECT 1 FROM main.sessions WHERE user_id=?1 OR cast(user_id AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.sign_in_settings WHERE (tenant_id=?2 AND tested_subject=?3)
			OR (cast(tenant_id AS TEXT)=?2 AND cast(tested_subject AS TEXT)=?3))`,
		b.UserID, b.IDPTenant, b.IDPSubject).Scan(&before) != nil {
		return false, ErrConflict
	}
	return b.disable(ctx, tx, directorySource, before)
}

// Lookup already excludes TEMP objects and FK pragma shadows. The only
// supported incoming user references target the immutable ID, not disabled.
const cellDisableSchema = `SELECT (SELECT count(*) FROM main.sqlite_schema
		WHERE type='table' AND sql GLOB 'CREATE TABLE *' AND name IN ('sessions','sign_in_settings'))=2
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name COLLATE NOCASE='pragma_table_xinfo'
		OR (type='trigger' AND tbl_name COLLATE NOCASE IN ('sessions','sign_in_settings')))
	AND (SELECT count(*)=14 AND max(hidden)=0 AND group_concat(name,',' ORDER BY cid)=
		'id,username,password_hash,role,disabled,created_ms,idp_tenant,idp_subject,display_name,directory_verified_ms,idp_login,team_only,request_only,retired'
		FROM main.pragma_table_xinfo('users','main'))
	AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_list('users','main'))
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema m JOIN main.pragma_foreign_key_list(m.name,'main') f
		WHERE m.type='table' AND f."table" COLLATE NOCASE='users' AND (f."to" IS NOT 'id' OR f.on_update<>'NO ACTION'))
	AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main') WHERE parent COLLATE NOCASE='users')`

func (b SplitCellDirectoryBinding) disable(ctx context.Context, tx *sql.Tx, directorySource string, before int64) (bool, error) {
	role, team, request := storedUserRole(b.UserRole)
	result, err := tx.ExecContext(ctx, `UPDATE OR ABORT main.users SET disabled=1
		WHERE disabled=0 AND retired=0 AND id COLLATE BINARY=? AND idp_tenant COLLATE BINARY=?
		AND idp_subject COLLATE BINARY=? AND role COLLATE BINARY=? AND team_only=? AND request_only=?`,
		b.UserID, b.IDPTenant, b.IDPSubject, role, team, request)
	if err != nil {
		return false, ErrConflict
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 || !inactiveCheck(ctx, tx, `SELECT total_changes()-?=1`, before) {
		return false, ErrConflict
	}
	want := SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: b.UserRole, Disabled: true}
	b.UserRole = ""
	if got, err := LookupSplitCellDirectory(ctx, tx, b, directorySource); err != nil || got != want {
		return false, ErrConflict
	}
	return true, nil
}
