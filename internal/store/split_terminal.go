package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
)

// SplitTerminal names the verified original file at the end of recovery.
// InstallationID always identifies the original installation. For completed,
// InstanceID is the distinct cell instance and Role carries both links. For
// aborted, InstanceID is InstallationID and Role is the unlinked combined role.
type SplitTerminal struct {
	AttemptID, InstallationID, ApprovalID string
	Role                                  DatabaseRole
	InstanceID, To                        string
	AdmittedMS, PreviousMS, NextMS        int64
}

func (s SplitTerminal) valid() bool {
	if !splitAdminID(s.AttemptID, "split_") || !splitAdminID(s.InstallationID, "inst_") ||
		!splitAdminID(s.ApprovalID, "apv_") || s.AdmittedMS <= 0 || s.PreviousMS < s.AdmittedMS || s.NextMS < s.PreviousMS {
		return false
	}
	switch s.To {
	case "completed":
		return s.Role.Role == "tenant" && !s.Role.Preparing && s.Role.PlatformInstanceID == s.InstallationID &&
			splitAdminID(s.Role.TenantID, "tenant_") && splitAdminID(s.InstanceID, "inst_") && s.InstanceID != s.InstallationID
	case "aborted":
		return s.Role == (DatabaseRole{Role: "combined"}) && s.InstanceID == s.InstallationID
	default:
		return false
	}
}

// FinishSplitPhase compares only staging_started/3 and records one terminal
// phase at revision 4. The caller owns the exclusive writer, verifies file,
// schema, inventory, authenticated order, approval, phases and outcome evidence,
// and couples the audit event to this transaction. Both phase tags are borrowed.
// Roll back the entire transaction on any error, including readback failure.
// Success is neither a commit nor permission to start. Never replay an uncertain commit.
func FinishSplitPhase(ctx context.Context, tx *sql.Tx, s SplitTerminal, oldTag, newTag []byte) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !s.valid() || len(oldTag) != 32 || len(newTag) != 32 ||
		subtle.ConstantTimeCompare(oldTag, newTag) == 1 {
		return ErrConflict
	}
	var readOnly, foreignKeys int
	var before int64
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly != 0 ||
		tx.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys) != nil || foreignKeys != 1 ||
		tx.QueryRowContext(ctx, splitTerminalReady, s.Role.Role, s.Role.TenantID, s.Role.PlatformInstanceID,
			s.InstanceID, s.ApprovalID, s.AttemptID).Scan(&before) != nil {
		return ErrConflict
	}

	const finish = `UPDATE main.split_attempts SET phase=?, revision=4, changed_ms=?, phase_tag=? WHERE ` + splitPhaseMatch + `
		AND typeof(order_body)='blob' AND length(order_body) BETWEEN 1 AND 16384
		AND typeof(order_tag)='blob' AND length(order_tag)=32`
	if platformChange(tx.ExecContext(ctx, finish, s.To, s.NextMS, newTag,
		s.AttemptID, s.InstallationID, s.ApprovalID, "staging_started", 3, s.AdmittedMS, s.PreviousMS, oldTag)) != nil {
		return ErrConflict
	}

	// RowsAffected only counts direct changes. Check the connection delta as
	// well and require both the exact terminal row and an empty open slot.
	const readback = `SELECT total_changes(), count(*)=1 AND NOT EXISTS(` + splitTerminalOpen + `)
		FROM main.split_attempts WHERE ` + splitPhaseMatch
	var after int64
	var matched bool
	if tx.QueryRowContext(ctx, readback, s.AttemptID, s.InstallationID, s.ApprovalID,
		s.To, 4, s.AdmittedMS, s.NextMS, newTag).Scan(&after, &matched) != nil ||
		!matched || after-before != 1 || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Count across the whole original file, not just this installation or order.
const splitTerminalOpen = `SELECT 1 FROM main.split_attempts WHERE phase IS NULL OR phase COLLATE BINARY NOT IN ('aborted','completed')`

const splitTerminalReady = `SELECT total_changes() WHERE
	(SELECT count(*) FROM main.database_role)=1 AND EXISTS(
		SELECT 1 FROM main.database_role WHERE singleton=1 AND role=?1 COLLATE BINARY
		AND typeof(preparing)='integer' AND preparing=0
		AND tenant_id IS nullif(?2,'') COLLATE BINARY AND platform_instance_id IS nullif(?3,'') COLLATE BINARY)
	AND (SELECT count(*) FROM main.instance)=1 AND EXISTS(
		SELECT 1 FROM main.instance WHERE id=1 AND typeof(instance_id)='text' AND instance_id=?4 COLLATE BINARY)
	AND EXISTS(SELECT 1 FROM main.approvals WHERE id=?5 COLLATE BINARY AND kind='single_use'
		AND state='used' AND used_by=?6 COLLATE BINARY)
	AND (SELECT count(*) FROM main.approvals WHERE used_by=?6 COLLATE BINARY)=1
	AND (SELECT count(*) FROM (` + splitTerminalOpen + `))=1
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name='split_attempts' COLLATE NOCASE)
	AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger' AND tbl_name='split_attempts' COLLATE NOCASE)`
