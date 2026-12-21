package store

import (
	"context"
	"database/sql"
)

// FinishSplitPlatform clears preparing only for the inactive synthetic Q.
// The caller owns the exclusive writer, verifies F, publication, file, schema
// and the Q inventory MAC, and appends A in this same transaction. Q stores
// neither attempt nor approval: their binding comes from that external proof.
// Roll back the whole transaction on any error. Success is not a commit or
// permission to start; reconcile an uncertain commit before proceeding.
func FinishSplitPlatform(ctx context.Context, tx *sql.Tx, installationID, attemptID, approvalID, tenantID, adminID string) error {
	preparing := DatabaseRole{Role: "platform", Preparing: true}
	active := DatabaseRole{Role: "platform"}
	// SetDatabaseRole uses an unqualified name. CheckSplitInactive also
	// requires an empty TEMP schema, so no shadow can intercept its update.
	if !splitAdminID(tenantID, "tenant_") || !splitAdminID(adminID, "usr_") ||
		CheckSplitInactive(ctx, tx, preparing, installationID, attemptID, approvalID) != nil {
		return ErrConflict
	}
	var readOnly, foreignKeys int
	var before, after int64
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly != 0 ||
		tx.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys) != nil || foreignKeys != 1 ||
		!inactiveCheck(ctx, tx, splitPlatformFinishSchema) ||
		tx.QueryRowContext(ctx, splitPlatformFinishState, true, installationID, tenantID, adminID).Scan(&before) != nil {
		return ErrConflict
	}
	// SetDatabaseRole checks the full old link and one affected row. Count
	// indirect changes too, and read back main without coalescing NULL links.
	if SetDatabaseRole(ctx, tx, preparing, active) != nil ||
		tx.QueryRowContext(ctx, splitPlatformFinishState, false, installationID, tenantID, adminID).Scan(&after) != nil ||
		after-before != 1 || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Migration 0095 defines no triggers or FK edges on the sole write target.
const splitPlatformFinishSchema = `SELECT NOT EXISTS(
	SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name='database_role' COLLATE NOCASE)
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema m JOIN main.pragma_foreign_key_list(m.name,'main') f
		WHERE m.type='table' AND (m.name='database_role' COLLATE NOCASE OR f."table"='database_role' COLLATE NOCASE))`

// Bind the sole default tenant and administrator to the caller's intent, not
// just to one another. No routes or claims are projected by this helper.
const splitPlatformFinishState = `SELECT total_changes() FROM main.database_role
	WHERE singleton=1 AND role='platform' COLLATE BINARY AND typeof(preparing)='integer' AND preparing=?1
	AND tenant_id IS NULL AND platform_instance_id IS NULL AND (SELECT count(*) FROM main.database_role)=1
	AND EXISTS(SELECT 1 FROM main.instance WHERE id=1 AND instance_id=?2 COLLATE BINARY)
	AND (SELECT count(*) FROM main.tenants)=1
	AND EXISTS(SELECT 1 FROM main.tenants WHERE id=?3 COLLATE BINARY AND is_default=1 AND state='active' AND generation=1)
	AND EXISTS(SELECT 1 FROM main.users WHERE id=?4 COLLATE BINARY AND role='admin' AND disabled=0 AND retired=0)
	AND NOT EXISTS(SELECT 1 FROM main.tenant_routes) AND NOT EXISTS(SELECT 1 FROM main.device_claims)`
