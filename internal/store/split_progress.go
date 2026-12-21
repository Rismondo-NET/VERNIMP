package store

import (
	"context"
	"database/sql"
)

// AdvanceSplitPhase reserves exactly one forward step in the caller's verified
// combined writer. revision is the old revision. Both tags are borrowed opaque
// bytes; the caller authenticates the order and phase and checks the deadline.
// Roll back the entire transaction on error. Success is not a commit or proof
// of an external effect; reconcile an uncertain outcome before proceeding.
func AdvanceSplitPhase(ctx context.Context, tx *sql.Tx, attemptID, installationID, approvalID, from, to string, revision, admittedMS, previousMS, nextMS int64, oldTag, newTag []byte) error {
	if tx == nil || ctx.Err() != nil || !splitAdminID(attemptID, "split_") ||
		!splitAdminID(installationID, "inst_") || !splitAdminID(approvalID, "apv_") ||
		len(oldTag) != 32 || len(newTag) != 32 || admittedMS <= 0 || previousMS < admittedMS || nextMS < previousMS {
		return ErrConflict
	}
	validStep := (from == "admitted" && to == "publishing_intent" && revision == 0 && previousMS == admittedMS) ||
		(from == "publishing_intent" && to == "backup_started" && revision == 1) ||
		(from == "backup_started" && to == "staging_started" && revision == 2)
	if !validStep {
		return ErrConflict
	}

	var readOnly, foreignKeys int
	var ready bool
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly != 0 ||
		tx.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys) != nil || foreignKeys != 1 ||
		tx.QueryRowContext(ctx, splitProgressReady, installationID).Scan(&ready) != nil || !ready {
		return ErrConflict
	}

	const advance = `UPDATE main.split_attempts SET phase=?, revision=revision+1, changed_ms=?, phase_tag=? WHERE ` + splitPhaseMatch
	result, err := tx.ExecContext(ctx, advance, to, nextMS, newTag,
		attemptID, installationID, approvalID, from, revision, admittedMS, previousMS, oldTag)
	if err != nil {
		return ErrConflict
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrConflict
	}

	const readback = `SELECT count(*) FROM main.split_attempts WHERE ` + splitPhaseMatch
	var matched int
	if tx.QueryRowContext(ctx, readback, attemptID, installationID, approvalID, to, revision+1,
		admittedMS, nextMS, newTag).Scan(&matched) != nil || matched != 1 || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Use the same exact predicate for the old state and the independent readback.
const splitPhaseMatch = `attempt_id=? COLLATE BINARY AND installation_id=? COLLATE BINARY AND approval_id=? COLLATE BINARY
	AND phase=? COLLATE BINARY AND revision=? AND admitted_ms=? AND changed_ms=? AND phase_tag=?
	AND typeof(revision)='integer' AND typeof(admitted_ms)='integer' AND typeof(changed_ms)='integer'
	AND typeof(phase_tag)='blob'`

// The caller verifies the schema. In particular, a connection-local trigger
// must not turn this single-row reservation into writes to other records.
const splitProgressReady = `SELECT (SELECT count(*) FROM main.database_role)=1 AND EXISTS(
	SELECT 1 FROM main.database_role WHERE singleton=1 AND role='combined' COLLATE BINARY AND preparing=0
	AND tenant_id IS NULL AND platform_instance_id IS NULL)
	AND (SELECT count(*) FROM main.instance)=1 AND EXISTS(
	SELECT 1 FROM main.instance WHERE id=1 AND typeof(instance_id)='text' AND instance_id=? COLLATE BINARY)
	AND (SELECT count(*) FROM main.split_attempts WHERE phase NOT IN ('aborted','completed'))=1
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name='split_attempts' COLLATE NOCASE)
	AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger' AND tbl_name='split_attempts' COLLATE NOCASE)`
