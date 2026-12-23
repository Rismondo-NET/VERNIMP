package store

import (
	"context"
	"database/sql"
	"math"
)

// The audit history before the conversion order is carried unchanged. Its hash
// chain, external anchor and head prove that it was not altered; what an event
// says is never a condition. Only the events the conversion itself appends are
// compared exactly, and everything that must hold for the tenant is read from
// the current tables.

// splitLastBootstrap is the position of the last event of an initialization.
// A combined installation cannot have an administrator with a shorter history.
const splitLastBootstrap = 5

// CheckSplitSource checks the current state of a combined installation before
// it is admitted. The caller authenticates the session, the schema and the
// complete audit chain in this same snapshot and separately checks the
// certificates, credentials and unfinished work. This grants no authority.
func CheckSplitSource(ctx context.Context, tx *sql.Tx, actor string) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !splitAdminID(actor, "usr_") {
		return ErrConflict
	}
	installation, ok := splitUsersInstance(ctx, tx, "combined", 0)
	if !ok || CheckSplitAdministrator(ctx, tx, installation, actor) != nil ||
		!splitCurrentMigrations(ctx, tx) || !splitOriginalInventory(ctx, tx, "combined") ||
		!inactiveCheck(ctx, tx, inactiveIdentity, "combined", false, "", "", installation) ||
		!inactiveCheck(ctx, tx, inactiveAuthority) || !inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM main.split_attempts)`) {
		return ErrConflict
	}
	head, ok := splitContiguousHead(ctx, tx)
	if !ok || head < splitLastBootstrap || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// splitOriginalBoundary returns the last event before the approval of this
// conversion. The approval row and its event must name the same administrator.
func splitOriginalBoundary(ctx context.Context, tx *sql.Tx, approvalID string) (int64, bool) {
	var count, first int64
	err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(a.seq),0) FROM main.audit_log a
		JOIN main.approvals p ON p.id=a.object_id COLLATE BINARY
		WHERE a.action='approval.created' AND a.object_type='approval' AND a.object_id=?1 AND a.outcome='ok'
		AND p.action='activate_tenant_separation' AND a.actor=p.created_by COLLATE BINARY`, approvalID).Scan(&count, &first)
	return first - 1, err == nil && count == 1 && first > splitLastBootstrap && first < math.MaxInt64-8
}

// splitContiguousHead requires one row per position and the matching counter.
func splitContiguousHead(ctx context.Context, tx *sql.Tx) (int64, bool) {
	var head int64
	var ok bool
	err := tx.QueryRowContext(ctx, `SELECT max(seq),min(seq)=1 AND count(*)=max(seq)
		AND (SELECT count(*)=1 AND typeof(seq)='integer' AND seq=(SELECT max(seq) FROM main.audit_log)
			FROM main.sqlite_sequence WHERE name='audit_log') FROM main.audit_log`).Scan(&head, &ok)
	return head, err == nil && ok
}

// splitOriginalInventory checks the names of all tables, the file-local
// singletons and what the role may not hold. How many rows an installation
// gathered in any other table is its own business.
func splitOriginalInventory(ctx context.Context, tx *sql.Tx, role string) bool {
	if role != "combined" && role != "tenant" || CheckSplitInventory(ctx, tx) != nil ||
		!inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)`) {
		return false
	}
	for _, name := range [...]string{
		"database_role", "instance", "heartbeat_settings", "metrics_access", "setup_guide", "access_policy",
		"policy", "discovery_policy", "monitor_policy", "discovery_network_policy", "device_address_policy",
		"issuance_settings", "worker_agent_update_policy", "mcp_settings",
	} {
		if !inactiveCheck(ctx, tx, `SELECT count(*)=1 FROM main."`+name+`"`) {
			return false
		}
	}
	if role == "combined" {
		return ctx.Err() == nil
	}
	for name, class := range tableClasses {
		plan, ok := SplitTablePlan(name)
		if !ok {
			return false
		}
		if (class == platformOnly || plan == SplitDiscard) && !inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM main."`+name+`")`) {
			return false
		}
	}
	// Installation credentials never remain readable in the tenant's file.
	return inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM main.secrets
		WHERE object_id IN ('internal-ca','console-certificate','`+splitDirectoryObject+`')
		OR purpose IN ('internal-ca-key','console-key','`+splitDirectoryPurpose+`','`+splitUpdatePurpose+`'))`) && ctx.Err() == nil
}

// splitCurrentMigrations requires the exact migration list of this release.
func splitCurrentMigrations(ctx context.Context, tx *sql.Tx) bool {
	latest, err := LatestSchemaVersion()
	return err == nil && inactiveMigrations(ctx, tx, latest)
}

// The three admission events immediately follow the source head.
const splitThroughAuthorization = ` FROM main.audit_log a JOIN main.approvals p ON p.id=?3
	WHERE a.seq>?5 AND a.outcome='ok' AND ((a.actor=p.created_by COLLATE BINARY AND (
			(a.seq=?5+1 AND a.action='approval.created' AND a.object_type='approval' AND a.object_id=?3) OR
			(a.seq=?5+2 AND a.action='approval.used' AND a.object_type='approval' AND a.object_id=?3) OR
			(a.seq=?5+3 AND a.action='migration.authorized' AND a.object_type='split_attempt' AND a.object_id=?2)))`

const localAdmissionAudit = `SELECT count(*)=3 AND ?4='combined' AND ?1<>''
	AND (SELECT max(seq) FROM main.audit_log)=?5+3` + splitThroughAuthorization + `)`

// B, F and C also require both backup events; F and C require the flip.
const inactiveOriginalAudit = `SELECT count(*)=5+(?4='tenant')` + splitThroughAuthorization + ` OR
		(a.actor='system:migration' AND (
			(a.seq=?5+4 AND a.action='migration.backup_publish_intent' AND a.object_type='instance' AND a.object_id=?1) OR
			(a.seq=?5+5 AND a.action='migration.backup_created' AND a.object_type='instance' AND a.object_id=?1) OR
			(a.seq=?5+6 AND ?4='tenant' AND a.action='migration.flipped' AND a.object_type='split_attempt' AND a.object_id=?2))))`
