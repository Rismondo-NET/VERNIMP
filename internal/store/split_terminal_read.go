package store

import (
	"context"
	"database/sql"
)

// CheckSplitTerminal reads the caller's post-CAS writer or fresh query-only
// snapshot without changing it. expectedTag is the borrowed terminal phase tag.
// PreviousMS is checked for ordering only: the CAS replaced changed_ms with
// NextMS, so the prior timestamp must be proved by independent evidence.
// The caller verifies freshness, file and schema, authenticates the order,
// approval and phase, and checks history, audit and the external outcome.
// A match by itself proves neither commit nor permission to start.
func CheckSplitTerminal(ctx context.Context, tx *sql.Tx, s SplitTerminal, expectedTag []byte) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !s.valid() || len(expectedTag) != 32 {
		return ErrConflict
	}
	// OpenReadOnly sets query_only but need not enable FK enforcement.
	var readOnly, foreignKeys bool
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil {
		return ErrConflict
	}
	if !readOnly && (tx.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys) != nil || !foreignKeys) {
		return ErrConflict
	}
	var ok bool
	if tx.QueryRowContext(ctx, splitTerminalRead, s.AttemptID, s.InstallationID, s.ApprovalID,
		s.To, 4, s.AdmittedMS, s.NextMS, expectedTag, s.Role.Role, s.Role.TenantID,
		s.Role.PlatformInstanceID, s.InstanceID).Scan(&ok) != nil || !ok || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// The first eight parameters are exactly splitPhaseMatch, shared with the
// CAS. Other terminal attempts may exist; the open slot is file-wide.
const splitTerminalRead = `WITH matched AS (
	SELECT 1 FROM main.split_attempts WHERE ` + splitPhaseMatch + `
	AND typeof(order_body)='blob' AND length(order_body) BETWEEN 1 AND 16384
	AND typeof(order_tag)='blob' AND length(order_tag)=32
)
SELECT (SELECT count(*) FROM matched)=1
	AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name='split_attempts' COLLATE NOCASE)
	AND NOT EXISTS(` + splitTerminalOpen + `)
	AND (SELECT count(*) FROM main.database_role)=1 AND EXISTS(
		SELECT 1 FROM main.database_role WHERE singleton=1 AND role=?9 COLLATE BINARY
		AND typeof(preparing)='integer' AND preparing=0
		AND tenant_id IS nullif(?10,'') COLLATE BINARY AND platform_instance_id IS nullif(?11,'') COLLATE BINARY)
	AND (SELECT count(*) FROM main.instance)=1 AND EXISTS(
		SELECT 1 FROM main.instance WHERE id=1 AND typeof(instance_id)='text' AND instance_id=?12 COLLATE BINARY)
	AND (SELECT count(*) FROM main.approvals WHERE used_by=?1 COLLATE BINARY)=1
	AND EXISTS(SELECT 1 FROM main.approvals WHERE id=?3 COLLATE BINARY AND kind='single_use'
		AND state='used' AND used_by=?1 COLLATE BINARY AND typeof(used_ms)='integer' AND used_ms>0 AND used_ms<=?6)`
