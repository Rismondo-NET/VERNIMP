package store

import (
	"context"
	"database/sql"
)

// ReadSplitAccessPolicy inventories the stored combined row, including child
// preferences masked by parent switches. It does not compute effective access.
// The caller supplies the expected installation and a verified query-only
// snapshot. On error the zero policy is invalid, not a permissive default.
func ReadSplitAccessPolicy(ctx context.Context, source *sql.Tx, installationID string) (AccessPolicy, error) {
	return splitPolicyRow(ctx, source, installationID, "combined", 0)
}

// CheckStagedSplitAccessPolicy compares the stored revision and all five
// switches exactly in separate combined and preparing-platform snapshots.
// This checks preservation only, not enforcement: server configuration,
// tenant restrictions and Windows host/group choices are separate inputs.
// The caller verifies files, schemas, freshness, audit and inventory evidence.
// Neither a match nor a stricter target substitutes for the bootstrap gates.
func CheckStagedSplitAccessPolicy(ctx context.Context, source, target *sql.Tx, installationID string) error {
	if source == target {
		return ErrConflict
	}
	from, err := ReadSplitAccessPolicy(ctx, source, installationID)
	if err != nil {
		return ErrConflict
	}
	to, err := splitPolicyRow(ctx, target, installationID, "platform", 1)
	if err != nil || from != to || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

func splitPolicyRow(ctx context.Context, tx *sql.Tx, installationID, role string, preparing int) (AccessPolicy, error) {
	if ctx == nil || !splitAdminID(installationID, "inst_") || !splitSourceReady(ctx, tx, "access_policy", SplitAccessPolicy) {
		return AccessPolicy{}, ErrConflict
	}
	return splitPolicySnapshot(ctx, tx, installationID, role, preparing)
}

// Both callers first validate transaction mode and the installation ID.
func splitPolicySnapshot(ctx context.Context, tx *sql.Tx, installationID, role string, preparing int) (AccessPolicy, error) {
	var ignored bool
	if tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignored) != nil || ignored ||
		!inactiveCheck(ctx, tx, splitPolicyShape, installationID, role, preparing) {
		return AccessPolicy{}, ErrConflict
	}
	// GetAccessPolicy uses an unqualified name and scans into Go booleans.
	// Require a real main table, no TEMP objects and exact integer storage first.
	p, err := GetAccessPolicy(ctx, tx)
	if err != nil || ctx.Err() != nil {
		return AccessPolicy{}, ErrConflict
	}
	return p, nil
}

const splitPolicyShape = `SELECT NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
	AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND name IN ('database_role','instance','access_policy'))=3
	AND (SELECT count(*) FROM main.database_role)=1 AND EXISTS(
		SELECT 1 FROM main.database_role WHERE singleton=1 AND typeof(singleton)='integer'
		AND role=?2 COLLATE BINARY AND typeof(preparing)='integer' AND preparing=?3
		AND tenant_id IS NULL AND platform_instance_id IS NULL)
	AND (SELECT count(*) FROM main.instance)=1 AND EXISTS(
		SELECT 1 FROM main.instance WHERE id=1 AND typeof(id)='integer'
		AND typeof(instance_id)='text' AND instance_id=?1 COLLATE BINARY)
	AND (SELECT count(*)=7 AND count(*) FILTER (WHERE hidden=0 AND type='INTEGER')=7
		FROM main.pragma_table_xinfo('access_policy','main'))
	AND (SELECT count(*) FROM main.access_policy)=1 AND EXISTS(
		SELECT 1 FROM main.access_policy WHERE typeof(singleton)='integer' AND singleton=1
		AND typeof(revision)='integer' AND revision>0
		AND typeof(requests_disabled)='integer' AND requests_disabled IN (0,1)
		AND typeof(grants_disabled)='integer' AND grants_disabled IN (0,1)
		AND typeof(adoption_disabled)='integer' AND adoption_disabled IN (0,1)
		AND typeof(unassigned_disabled)='integer' AND unassigned_disabled IN (0,1)
		AND typeof(windows_destinations_disabled)='integer' AND windows_destinations_disabled IN (0,1))`
