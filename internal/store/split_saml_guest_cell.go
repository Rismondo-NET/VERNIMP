package store

import (
	"context"
	"database/sql"
	"time"
)

// StageSplitSAMLGuestCell inserts a disabled first projection, never a grant.
// Pass an empty UserRole, authn.SourceDirectory and a positive creation time
// pinned to whole milliseconds. The caller must authenticate the handoff, independently
// bind the platform identity and provider pair, prove novelty and no open work,
// and fence admission and generation through fresh readback of the verified file
// and schema. Use this as the first mutation in the immediate cell writer, append
// correlated audit in that same Tx and roll back the whole Tx on any error.
// Never replay an uncertain commit.
func StageSplitSAMLGuestCell(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, directorySource string, created time.Time) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !b.samlGuestIdentity(directorySource, created) || !splitSAMLMode(ctx, tx, false) {
		return ErrConflict
	}
	p, err := LookupSplitCellDirectory(ctx, tx, b, directorySource)
	if err != nil || p.State != SplitCellDirectoryAbsent {
		return ErrConflict
	}
	if plan, ok := SplitTablePlan("mcp_tokens"); !ok || plan != SplitKeepTenant || !inactiveCheck(ctx, tx, cellMCPSchema) ||
		!inactiveCheck(ctx, tx, cellDisableSchema) || !splitUserTriggers(ctx, tx) || !samlGuestLayout(ctx, tx) {
		return ErrConflict
	}
	var before int64
	if tx.QueryRowContext(ctx, `SELECT total_changes() WHERE NOT EXISTS(SELECT 1 FROM main.users WHERE `+samlGuestKeys+`)`,
		b.UserID, b.IDPTenant, b.IDPSubject, b.Source).Scan(&before) != nil {
		return ErrConflict
	}
	// The schema requires a legacy role. Requester itself allows requests:
	// only its disabled encoding is acceptable here. Never copy the assignment.
	role, team, request := storedUserRole(RequestOnlyRole)
	result, err := tx.ExecContext(ctx, `INSERT OR ABORT INTO main.users(
		id,username,password_hash,role,disabled,created_ms,idp_tenant,idp_subject,display_name,
		directory_verified_ms,idp_login,team_only,request_only,retired)
		VALUES(?,?,'',?,1,?,?,?,'',NULL,'',?,?,0)`, b.UserID, b.Source+":"+b.IDPTenant+":"+b.IDPSubject,
		role, Ms(created), b.IDPTenant, b.IDPSubject, team, request)
	if platformChange(result, err) != nil || !inactiveCheck(ctx, tx, `SELECT total_changes()-?=1`, before) {
		return ErrConflict
	}
	want := SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, Disabled: true, UserRole: RequestOnlyRole}
	if got, err := LookupSplitCellDirectory(ctx, tx, b, directorySource); err != nil || got != want || !b.samlGuestClean(ctx, tx, created) {
		return ErrConflict
	}
	return nil
}

// CheckStagedSplitSAMLGuestCell requires the same independent inputs (time at
// store millisecond precision) and a fresh query-only snapshot after commit.
// A matching row cannot establish freshness, origin or authorization. Verify
// both audit receipts and the handoff separately under the same fence.
func CheckStagedSplitSAMLGuestCell(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, directorySource string, created time.Time) error {
	if !b.samlGuestIdentity(directorySource, created) {
		return ErrConflict
	}
	b.UserRole = RequestOnlyRole
	if CheckSplitCellDirectoryWithdrawal(ctx, tx, b, directorySource) != nil || !samlGuestLayout(ctx, tx) || !b.samlGuestClean(ctx, tx, created) {
		return ErrConflict
	}
	return nil
}

func (b SplitCellDirectoryBinding) samlGuestIdentity(directorySource string, created time.Time) bool {
	return b.UserRole == "" && b.IDPTenant != LDAPIdentityTenant && b.validIdentity(directorySource) &&
		Ms(created) > 0 && created.Equal(T(Ms(created)))
}

func samlGuestLayout(ctx context.Context, tx *sql.Tx) bool {
	// Unlike absence, a present ID would satisfy an unknown inbound FK. Require
	// exactly the nine user links covered by cellDirectoryNoReferences. The
	// shared cellDisableSchema already checks the target and update action.
	const refs = `SELECT count(*)=9 AND count(DISTINCT m.name||'.'||f."from") FILTER (WHERE f.seq=0 AND
		(m.name,f."from") IN (('sessions','user_id'),('mcp_tokens','user_id'),('mcp_tokens','created_by'),
		('verified_team_groups','user_id'),('certificate_requests','requester_id'),('certificate_requests','reviewer_id'),
		('alert_clearances','user_id'),('tenant_members','user_id'),('platform_verified_groups','user_id')))=9
		FROM main.sqlite_schema m JOIN main.pragma_foreign_key_list(m.name,'main') f
		WHERE m.type='table' AND f."table" COLLATE NOCASE='users'`
	return inactiveCheck(ctx, tx, splitSAMLAccountIndex, splitSAMLIdentityIndex) && splitDirectoryLayout(ctx, tx) && inactiveCheck(ctx, tx, refs)
}

// Also refuse detached names, byte-equivalent BLOBs and case variants. Only
// the exact binary identity checked by lookup/withdrawal can be accepted.
const samlGuestKeys = `cast(id AS TEXT) COLLATE NOCASE=?1
	OR (cast(idp_tenant AS TEXT) COLLATE NOCASE=?2 AND cast(idp_subject AS TEXT) COLLATE NOCASE=?3)
	OR cast(username AS TEXT) COLLATE NOCASE=(?4||':'||?2||':'||?3)`

// Lookup/withdrawal checked the raw role, disabled state and provider binding.
// A first projection must additionally be free of even revoked or past links.
func (b SplitCellDirectoryBinding) samlGuestClean(ctx context.Context, tx *sql.Tx, created time.Time) bool {
	const exact = `SELECT count(*)=1 AND count(*) FILTER (WHERE id COLLATE BINARY=?1
		AND typeof(username)='text' AND username COLLATE BINARY=(?4||':'||?2||':'||?3)
		AND typeof(created_ms)='integer' AND created_ms=?5 AND directory_verified_ms IS NULL
		AND display_name COLLATE BINARY='')=1 FROM main.users WHERE ` + samlGuestKeys
	return inactiveCheck(ctx, tx, exact, b.UserID, b.IDPTenant, b.IDPSubject, b.Source, Ms(created)) &&
		inactiveCheck(ctx, tx, cellDirectoryNoReferences, b.UserID, b.IDPTenant, b.IDPSubject) && ctx.Err() == nil
}
