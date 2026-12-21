package store

import (
	"context"
	"database/sql"
)

// SplitRestartClass describes the original file's register, never permission
// to start, resume, repeat or undo a migration. Even Empty is only local evidence.
type SplitRestartClass uint8

const (
	SplitRestartUnknown  SplitRestartClass = iota // refusal or unreadable state
	SplitRestartEmpty                             // combined, no attempts
	SplitRestartOpen                              // one open attempt, possibly after aborts
	SplitRestartTerminal                          // aborts only, or a completed flip after zero or more aborts
)

// ClassifySplitRestart reads a caller-owned, fresh query-only snapshot before
// initialization. Supply the expected file role (including links) and its local
// instance ID. After the flip the installation is the platform link, not the
// cell's instance. Platforms and newly provisioned cells are not originals.
// Missing schema, including a pre-register database, is not an empty register.
// The caller checks file ownership, schema, freshness, authenticated orders,
// approvals, phases, audit history and external evidence separately.
func ClassifySplitRestart(ctx context.Context, tx *sql.Tx, role DatabaseRole, instanceID string) (SplitRestartClass, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || !splitAdminID(instanceID, "inst_") || role.Preparing {
		return SplitRestartUnknown, ErrConflict
	}
	installation := instanceID
	switch role.Role {
	case "combined":
		if role.TenantID != "" || role.PlatformInstanceID != "" {
			return SplitRestartUnknown, ErrConflict
		}
	case "tenant":
		installation = role.PlatformInstanceID
		if !splitAdminID(role.TenantID, "tenant_") || !splitAdminID(installation, "inst_") || installation == instanceID {
			return SplitRestartUnknown, ErrConflict
		}
	default:
		return SplitRestartUnknown, ErrConflict
	}
	var ignored bool
	if !inactiveCheck(ctx, tx, `PRAGMA query_only`) ||
		tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignored) != nil || ignored ||
		!inactiveCheck(ctx, tx, splitRestartIdentity, role.Role, role.TenantID, role.PlatformInstanceID, instanceID) {
		return SplitRestartUnknown, ErrConflict
	}

	// Count the entire file, not just rows for the expected installation or
	// the partial unique index. A bad historical row invalidates every class.
	var total, valid, aborted, completed int64
	if tx.QueryRowContext(ctx, splitRestartHistory, installation, role.Role).Scan(&total, &valid, &aborted, &completed) != nil ||
		valid != total || ctx.Err() != nil {
		return SplitRestartUnknown, ErrConflict
	}
	if role.Role == "tenant" && total-aborted != 1 {
		return SplitRestartUnknown, ErrConflict
	}
	switch total - aborted - completed {
	case 0:
		if total == 0 {
			return SplitRestartEmpty, nil
		}
		return SplitRestartTerminal, nil
	case 1:
		return SplitRestartOpen, nil
	default:
		return SplitRestartUnknown, ErrConflict
	}
}

const splitRestartIdentity = `SELECT NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
	AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table'
		AND name IN ('database_role','instance','split_attempts','approvals'))=4
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name='split_attempts' COLLATE NOCASE)
	AND (SELECT count(*) FROM main.database_role)=1 AND EXISTS(
		SELECT 1 FROM main.database_role WHERE singleton=1 AND typeof(singleton)='integer'
		AND role=?1 COLLATE BINARY AND typeof(preparing)='integer' AND preparing=0
		AND tenant_id IS nullif(?2,'') COLLATE BINARY AND platform_instance_id IS nullif(?3,'') COLLATE BINARY)
	AND (SELECT count(*) FROM main.instance)=1 AND EXISTS(
		SELECT 1 FROM main.instance WHERE id=1 AND typeof(id)='integer'
		AND typeof(instance_id)='text' AND instance_id=?4 COLLATE BINARY)
	AND NOT EXISTS(SELECT 1 FROM main.approvals a WHERE (a.used_by GLOB 'split_*'
		OR (a.action='activate_tenant_separation' AND (a.state='used' OR a.used_ms IS NOT NULL)))
		AND NOT EXISTS(SELECT 1 FROM main.split_attempts s
			WHERE s.attempt_id=a.used_by COLLATE BINARY AND s.approval_id=a.id COLLATE BINARY))`

// Match the local shape of approval.SplitPhase, not its authenticated window.
// Aborts predate any subsequent flip and can follow any of the four open phases.
// Keep opaque order and tag bytes in SQLite. FILTER counts only true, never NULL.
const splitRestartHistory = `SELECT count(*), count(*) FILTER (WHERE
	typeof(s.attempt_id)='text' AND length(s.attempt_id)=30 AND instr(s.attempt_id,char(0))=0
	AND substr(s.attempt_id,1,6)='split_' AND substr(s.attempt_id,7) NOT GLOB '*[^0-9a-f]*'
	AND typeof(s.approval_id)='text' AND length(s.approval_id)=28 AND instr(s.approval_id,char(0))=0
	AND substr(s.approval_id,1,4)='apv_' AND substr(s.approval_id,5) NOT GLOB '*[^0-9a-f]*'
	AND typeof(s.installation_id)='text' AND s.installation_id=?1 COLLATE BINARY
	AND typeof(s.order_body)='blob' AND length(s.order_body) BETWEEN 1 AND 16384
	AND typeof(s.order_tag)='blob' AND length(s.order_tag)=32
	AND typeof(s.phase_tag)='blob' AND length(s.phase_tag)=32
	AND typeof(s.admitted_ms)='integer' AND s.admitted_ms>0
	AND typeof(s.changed_ms)='integer' AND s.changed_ms>=s.admitted_ms
	AND typeof(s.revision)='integer' AND typeof(s.phase)='text'
	AND CASE s.phase COLLATE BINARY
		WHEN 'admitted' THEN ?2='combined' AND s.revision=0 AND s.changed_ms=s.admitted_ms
		WHEN 'publishing_intent' THEN ?2='combined' AND s.revision=1
		WHEN 'backup_started' THEN ?2='combined' AND s.revision=2
		WHEN 'staging_started' THEN s.revision=3
		WHEN 'completed' THEN ?2='tenant' AND s.revision=4
		WHEN 'aborted' THEN s.revision BETWEEN 1 AND 4
		ELSE 0 END
	AND a.kind='single_use' AND a.state='used' AND a.action='activate_tenant_separation'
	AND a.used_by=s.attempt_id COLLATE BINARY AND typeof(a.used_ms)='integer' AND a.used_ms BETWEEN 1 AND s.admitted_ms),
	count(*) FILTER (WHERE s.phase='aborted' COLLATE BINARY), count(*) FILTER (WHERE s.phase='completed' COLLATE BINARY)
	FROM main.split_attempts s LEFT JOIN main.approvals a ON a.id=s.approval_id COLLATE BINARY
	HAVING count(*)=count(DISTINCT s.attempt_id COLLATE BINARY)
	AND count(*)=count(DISTINCT s.approval_id COLLATE BINARY)`
