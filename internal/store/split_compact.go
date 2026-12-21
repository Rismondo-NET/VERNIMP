package store

import (
	"context"
	"database/sql"
)

// CheckSplitCompact checks the logical SQLite state of the inactive F cell.
// The caller supplies the independently expected linked tenant role and IDs,
// holds the offline locks, verifies file, schema and authenticated evidence,
// and opens a fresh OpenReadOnly transaction. This cannot establish freshness,
// a compaction operation, physical erasure or the state of any WAL.
func CheckSplitCompact(ctx context.Context, tx *sql.Tx, role DatabaseRole, cellInstanceID, attemptID, approvalID string) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !inactiveCheck(ctx, tx, `PRAGMA query_only`) ||
		!splitCompactBound(ctx, tx, role, cellInstanceID, attemptID, approvalID) {
		return ErrConflict
	}
	var free int64
	if tx.QueryRowContext(ctx, `PRAGMA main.freelist_count`).Scan(&free) != nil || free != 0 ||
		!splitCompactIntegrity(ctx, tx) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Both the offline writer and the independent reader require exactly F.
// Only the reader requires an empty freelist; neither can infer an effect.
func splitCompactBound(ctx context.Context, tx *sql.Tx, role DatabaseRole, cellInstanceID, attemptID, approvalID string) bool {
	var ignoreChecks bool
	if role.Role != "tenant" || !splitAdminID(cellInstanceID, "inst_") || cellInstanceID == role.PlatformInstanceID ||
		tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignoreChecks) != nil || ignoreChecks {
		return false
	}
	// The F profile requires an empty TEMP schema, singleton role and instance,
	// and no main.foreign_key_check rows even when FK enforcement is off.
	const cell = `SELECT i.instance_id=? COLLATE BINARY
		AND typeof(s.admitted_ms)='integer' AND s.admitted_ms>0
		AND typeof(s.changed_ms)='integer' AND s.changed_ms>=s.admitted_ms
		AND typeof(s.order_body)='blob' AND length(s.order_body) BETWEEN 1 AND 16384
		AND typeof(s.order_tag)='blob' AND length(s.order_tag)=32
		AND typeof(s.phase_tag)='blob' AND length(s.phase_tag)=32
		FROM main.instance i, main.split_attempts s WHERE i.id=1`
	return CheckSplitInactive(ctx, tx, role, role.PlatformInstanceID, attemptID, approvalID) == nil &&
		inactiveCheck(ctx, tx, cell, cellInstanceID)
}

func splitCompactIntegrity(ctx context.Context, tx *sql.Tx) bool {
	rows, err := tx.QueryContext(ctx, `PRAGMA main.integrity_check`)
	return err == nil && splitCompactIntegrityOK(rows)
}

// Only a single "ok" is success. Never return diagnostic text from the file.
func splitCompactIntegrityOK(rows *sql.Rows) bool {
	defer rows.Close()
	var result string
	return rows.Next() && rows.Scan(&result) == nil && result == "ok" && !rows.Next() && rows.Err() == nil
}
