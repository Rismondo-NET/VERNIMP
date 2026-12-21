package store

import (
	"context"
	"database/sql"
)

// StageSplitAccessPolicy preserves the combined row in the caller's fresh,
// unpublished platform writer after StageSplitUpdates and before the first
// audit event. The caller owns both transactions, locks and verifies the files,
// schemas and prior staging steps, and rolls back the whole writer on error.
// A matching migration seed needs no write. This neither commits nor changes
// eligibility under the separate bootstrap checks.
func StageSplitAccessPolicy(ctx context.Context, source, target *sql.Tx, installationID string) error {
	if target == nil || source == target {
		return ErrConflict
	}
	want, err := ReadSplitAccessPolicy(ctx, source, installationID)
	if err != nil {
		return ErrConflict
	}
	var readOnly, foreignKeys int
	if target.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly != 0 ||
		target.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys) != nil || foreignKeys != 1 {
		return ErrConflict
	}
	seed := AccessPolicy{Revision: 1}
	current, err := splitPolicySnapshot(ctx, target, installationID, "platform", 1)
	if err != nil || current != seed || !splitBeforeRegistryReady(ctx, source, target) ||
		!inactiveCheck(ctx, target, `SELECT NOT EXISTS(SELECT 1 FROM main.sign_in_settings)`) {
		return ErrConflict
	}
	if want == seed {
		return nil
	}

	var before, after int64
	if target.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before) != nil {
		return ErrConflict
	}
	result, err := target.ExecContext(ctx, `UPDATE main.access_policy SET revision=?, requests_disabled=?,
		grants_disabled=?, adoption_disabled=?, unassigned_disabled=?, windows_destinations_disabled=?
		WHERE singleton=1 AND revision=1 AND requests_disabled=0 AND grants_disabled=0
		AND adoption_disabled=0 AND unassigned_disabled=0 AND windows_destinations_disabled=0`,
		want.Revision, want.RequestsDisabled, want.GrantsDisabled, want.AdoptionDisabled,
		want.UnassignedDisabled, want.WindowsDestinationsDisabled)
	if platformChange(result, err) != nil {
		return ErrConflict
	}
	got, err := splitPolicySnapshot(ctx, target, installationID, "platform", 1)
	if err != nil || got != want || target.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&after) != nil ||
		after-before != 1 || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Check the staging boundary, not just the preparing bit. Compare the projected
// updater state (not the original request) in the same snapshots as the policy.
// Each stage checks the sign_in_settings singleton separately (absent or exact).
func splitBeforeRegistryReady(ctx context.Context, source, target *sql.Tx) bool {
	if CheckSplitInventory(ctx, target) != nil || !inactiveCheck(ctx, target, splitBeforeRegistryUnused) {
		return false
	}
	from, err := splitUpdatesSource(ctx, source)
	if err != nil {
		return false
	}
	to, ok := splitUpdatesTarget(ctx, target)
	return ok && to == from.staged() && ctx.Err() == nil
}

// No trigger or FK edge belongs to the policy singleton. Tenant access rows,
// host exceptions and prior history do not belong on a new platform.
const splitBeforeRegistryUnused = `SELECT NOT EXISTS(SELECT 1 FROM main.audit_log)
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_sequence WHERE name='audit_log' COLLATE NOCASE)
	AND NOT EXISTS(SELECT 1 FROM main.split_attempts) AND NOT EXISTS(SELECT 1 FROM main.approvals)
	AND NOT EXISTS(SELECT 1 FROM main.sessions) AND NOT EXISTS(SELECT 1 FROM main.sign_in_flows)
	AND NOT EXISTS(SELECT 1 FROM main.bootstrap) AND NOT EXISTS(SELECT 1 FROM main.mcp_tokens)
	AND NOT EXISTS(SELECT 1 FROM main.team_member_sources) AND NOT EXISTS(SELECT 1 FROM main.verified_team_groups)
	AND NOT EXISTS(SELECT 1 FROM main.ldap_sign_in)
	AND NOT EXISTS(SELECT 1 FROM main.idempotent_answers)
	AND NOT EXISTS(SELECT 1 FROM main.worker_hosts) AND NOT EXISTS(SELECT 1 FROM main.windows_destination_groups)
	AND ` + splitPolicyNoEdges

const splitPolicyNoEdges = `NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name='access_policy' COLLATE NOCASE)
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema m JOIN main.pragma_foreign_key_list(m.name,'main') f
		WHERE m.type='table' AND (m.name='access_policy' COLLATE NOCASE OR f."table"='access_policy' COLLATE NOCASE))`
