package store

import (
	"context"
	"database/sql"
)

// CheckSplitPublishSource reads the inactive synthetic Q before copying or on
// an isolated copy. The caller opens each snapshot afresh under offline locks,
// verifies file and schema, and compares the authenticated preparation, audit
// and inventory MAC. Q has no attempt or approval rows: those two IDs are
// checked for shape only. A match proves neither copy equality nor publication.
func CheckSplitPublishSource(ctx context.Context, tx *sql.Tx, installationID, attemptID, approvalID, tenantID, adminID string) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !splitAdminID(tenantID, "tenant_") || !splitAdminID(adminID, "usr_") {
		return ErrConflict
	}
	var ignoreChecks bool
	if !inactiveCheck(ctx, tx, `PRAGMA query_only`) ||
		tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignoreChecks) != nil || ignoreChecks {
		return ErrConflict
	}
	// The Q profile checks the complete TEMP inventory and foreign_key_check,
	// independently of FK enforcement on the read-only connection. Reuse the
	// writer's pre-transition bindings, never its transition.
	q := DatabaseRole{Role: "platform", Preparing: true}
	if CheckSplitInactive(ctx, tx, q, installationID, attemptID, approvalID) != nil ||
		!inactiveCheck(ctx, tx, splitPlatformFinishSchema) ||
		!inactiveCheck(ctx, tx, splitPublishBindings, true, installationID, tenantID, adminID) {
		return ErrConflict
	}
	rows, err := tx.QueryContext(ctx, `PRAGMA main.integrity_check`)
	if err != nil || !splitCompactIntegrityOK(rows) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Check the two boxes of the sole tenant key directly as well as their
// relationship to Q. Only the boolean result leaves SQLite.
const splitPublishBindings = `SELECT EXISTS(` + splitPlatformFinishState + `)
	AND EXISTS(SELECT 1 FROM main.tenant_keys WHERE tenant_id=?3 COLLATE BINARY
		AND typeof(wrapped_dek)='blob' AND length(wrapped_dek)=60
		AND typeof(ciphertext)='blob' AND length(ciphertext)=60)`
