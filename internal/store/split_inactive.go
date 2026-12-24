package store

import (
	"context"
	"database/sql"
)

// CheckSplitInactive checks the file at one exact boundary: B
// (backed-up combined), F (flipped tenant, after its audit event), or Q
// (preparing platform). The data an installation gathered before the order is
// not compared with an expected profile; the projections bind it. It reads the caller's snapshot, including an uncommitted
// writer, and never repairs it. This is not permission to commit or start.
// The caller checks the exact file/schema, authenticated order, phase, audit
// chain, keys and projections. In particular Q has no attempt or approval row:
// only its independently authenticated preparation binds those two IDs.
func CheckSplitInactive(ctx context.Context, tx *sql.Tx, role DatabaseRole, installationID, attemptID, approvalID string) error {
	return checkSplitProfile(ctx, tx, role, installationID, attemptID, approvalID, false)
}

// CheckSplitLocalAdmission reads the combined writer after registration and
// removal of the sole confirming session, before commit. The caller owns the
// transaction and authenticates the session, plan, register and audit chain.
// On failure it must roll back the entire admission, not repair the snapshot.
func CheckSplitLocalAdmission(ctx context.Context, tx *sql.Tx, installationID, attemptID, approvalID string) error {
	return checkSplitProfile(ctx, tx, DatabaseRole{Role: "combined"}, installationID, attemptID, approvalID, true)
}

func checkSplitProfile(ctx context.Context, tx *sql.Tx, role DatabaseRole, installationID, attemptID, approvalID string, admission bool) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !splitAdminID(installationID, "inst_") ||
		!splitAdminID(attemptID, "split_") || !splitAdminID(approvalID, "apv_") {
		return ErrConflict
	}
	switch role.Role {
	case "combined", "platform":
		if role.Preparing != (role.Role == "platform") || role.TenantID != "" || role.PlatformInstanceID != "" {
			return ErrConflict
		}
	case "tenant":
		if role.Preparing || role.PlatformInstanceID != installationID || !splitAdminID(role.TenantID, "tenant_") {
			return ErrConflict
		}
	default:
		return ErrConflict
	}
	// A new migration is covered by the table, column and secret coverage
	// tests; the file itself must carry exactly this release's list.
	latest, err := LatestSchemaVersion()
	if err != nil || !inactiveMigrations(ctx, tx, latest) ||
		!inactiveCheck(ctx, tx, inactiveIdentity, role.Role, role.Preparing, role.TenantID, role.PlatformInstanceID, installationID) {
		return ErrConflict
	}
	if role.Role != "tenant" &&
		(!inactiveCheck(ctx, tx, splitLocalInput+splitSAMLLocalPart+splitLocalRules, splitLocalVerifierPrefix) || !inactiveCheck(ctx, tx, inactiveAuthority)) {
		return ErrConflict
	}
	if role.Role == "platform" {
		if admission || !platformInventory(ctx, tx, 2) || !platformSeeds(ctx, tx) ||
			!inactiveCheck(ctx, tx, inactivePlatform, installationID, latest) || ctx.Err() != nil {
			return ErrConflict
		}
		return nil
	}
	h0, ok := splitOriginalBoundary(ctx, tx, approvalID)
	audit := inactiveOriginalAudit
	if admission {
		if role.Role != "combined" || !localAdmissionWriter(ctx, tx, h0+3) {
			return ErrConflict
		}
		audit = localAdmissionAudit
	}
	if head, contiguous := splitContiguousHead(ctx, tx); !ok || !contiguous || head-h0 != splitOriginalEvents(role.Role, admission) ||
		!splitOriginalInventory(ctx, tx, role.Role) ||
		role.Role == "combined" && (!migrationAccounts(ctx, tx) || !inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM main.sessions)`)) ||
		!inactiveCheck(ctx, tx, inactiveOriginal, installationID, attemptID, approvalID, admission) ||
		!inactiveCheck(ctx, tx, audit, installationID, attemptID, approvalID, role.Role, h0) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Events after the source head at each boundary of the original file.
func splitOriginalEvents(role string, admission bool) int64 {
	switch {
	case admission:
		return 3
	case role == "tenant":
		return 6
	}
	return 5
}

func localAdmissionWriter(ctx context.Context, tx *sql.Tx, seq int64) bool {
	var queryOnly, dirty, deferred, ignored bool
	return tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&queryOnly) == nil && !queryOnly &&
		tx.QueryRowContext(ctx, `PRAGMA read_uncommitted`).Scan(&dirty) == nil && !dirty &&
		tx.QueryRowContext(ctx, `PRAGMA defer_foreign_keys`).Scan(&deferred) == nil && !deferred &&
		tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignored) == nil && !ignored &&
		inactiveCheck(ctx, tx, `PRAGMA foreign_keys`) &&
		inactiveCheck(ctx, tx, `SELECT count(*)=1 AND typeof(seq)='integer' AND seq=?
			FROM main.sqlite_sequence WHERE name='audit_log'`, seq)
}

func inactiveMigrations(ctx context.Context, tx *sql.Tx, latest int) bool {
	want, err := migrationList()
	if err != nil || want[len(want)-1].version != latest {
		return false
	}
	rows, err := tx.QueryContext(ctx, `SELECT version,name,typeof(name)='text' AND applied_ms=0
		FROM main.schema_migrations ORDER BY version`)
	if err != nil {
		return false
	}
	defer rows.Close()
	for _, m := range want {
		var got migration
		var seed bool
		if !rows.Next() || rows.Scan(&got.version, &got.name, &seed) != nil || !seed || got != m {
			return false
		}
	}
	return !rows.Next() && rows.Err() == nil
}

// platformInventory requires the exact row counts of a platform that was
// written by this conversion alone and never started. events counts its audit
// rows: two while preparing, three once activated.
func platformInventory(ctx context.Context, tx *sql.Tx, events int) bool {
	if !inactiveCheck(ctx, tx, `SELECT count(*)=? AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
		FROM main.sqlite_schema WHERE type='table'`, len(tableClasses)) {
		return false
	}
	counts := map[string]int{
		"database_role": 1, "instance": 1, "tenants": 1, "tenant_keys": 1, "audit_log": events,
		"internal_ca": 1, "console_certificate": 1, "agent_console_address": 1, "platform_updates": 1, "server_settings": 1,
		"heartbeat_settings": 1, "metrics_access": 1, "setup_guide": 1, "access_policy": 1,
		"policy": 1, "discovery_sources": 2, "discovery_policy": 1, "monitor_policy": 1,
		"discovery_network_policy": 1, "device_address_policy": 1, "issuance_settings": 1,
		"worker_agent_update_policy": 1, "mcp_settings": 1,
	}
	if !splitPlatformAccounts(ctx, tx, counts) {
		return false
	}
	return splitProfileTables(ctx, tx, func(name string) (int, bool) {
		return counts[name], name != "sqlite_sequence" && name != "schema_migrations"
	})
}

const inactiveIdentity = `SELECT EXISTS(SELECT 1 FROM main.database_role r, main.instance i, main.users u
	WHERE r.singleton=1 AND r.role=?1 AND r.preparing=?2
	AND r.tenant_id IS nullif(?3,'') AND r.platform_instance_id IS nullif(?4,'')
	AND i.id=1 AND typeof(i.instance_id)='text' AND typeof(i.created_ms)='integer'
	AND length(i.instance_id)=29 AND instr(i.instance_id,char(0))=0 AND substr(i.instance_id,1,5)='inst_'
	AND substr(i.instance_id,6) NOT GLOB '*[^0-9a-f]*' AND (i.instance_id<>?5)=(r.role='tenant')
	AND typeof(u.id)='text' AND length(u.id)=28 AND instr(u.id,char(0))=0 AND substr(u.id,1,4)='usr_'
	AND substr(u.id,5) NOT GLOB '*[^0-9a-f]*' AND u.role='admin' AND u.disabled=0 AND u.retired=0
	AND u.team_only=0 AND u.request_only=0 AND u.idp_tenant='' AND u.idp_subject='' AND u.idp_login=''
	AND u.directory_verified_ms IS NULL AND typeof(u.display_name)='text' AND typeof(u.created_ms)='integer'
	AND typeof(u.username)='text' AND length(u.username) BETWEEN 1 AND 64 AND instr(u.username,char(0))=0
	AND u.username GLOB '[a-z0-9]*' AND u.username NOT GLOB '*[^a-z0-9._-]*'
	AND typeof(u.password_hash)='text' AND (u.password_hash='')=(r.role='tenant'))
	AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main'))
	AND EXISTS(SELECT 1 FROM main.secrets WHERE object_id='kek-check' AND purpose='kek-check')
	AND NOT EXISTS(SELECT 1 FROM main.secrets s WHERE (s.key_version=1 AND ` + splitEnvelopeShape + `
		AND typeof(s.id)='text' AND length(s.id)=28 AND instr(s.id,char(0))=0
		AND substr(s.id,1,4)='sec_' AND substr(s.id,5) NOT GLOB '*[^0-9a-f]*') IS NOT TRUE)`

const inactiveAuthority = `SELECT EXISTS(SELECT 1 FROM main.internal_ca c JOIN main.secrets s ON s.id=c.key_secret_id
	WHERE c.id=1 AND s.object_id='internal-ca' AND s.purpose='internal-ca-key')
	AND EXISTS(SELECT 1 FROM main.console_certificate c JOIN main.secrets s ON s.id=c.key_secret_id
	WHERE c.id=1 AND s.object_id='console-certificate' AND s.purpose='console-key')`
