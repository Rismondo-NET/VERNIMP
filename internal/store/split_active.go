package store

import (
	"context"
	"database/sql"
	"math"
)

// CheckSplitActive reads the synthetic platform immediately after activation,
// not a running platform. A names the attempt but has no approval row: only
// the approval ID's form can be checked here. The caller opens a fresh reader
// under offline locks, verifies file and schema, and independently checks the
// approval, D/F, time, audit chain and inventory MAC. This is not start authority.
func CheckSplitActive(ctx context.Context, tx *sql.Tx, installationID, attemptID, approvalID, tenantID, adminID string) error {
	return checkSplitActive(ctx, tx, installationID, attemptID, approvalID, tenantID, adminID, 11, "")
}

// CheckSplitActiveAtFlip requires the caller's independently authenticated F
// head in addition to CheckSplitActive's platform checks. F is H0+6. The
// platform cannot establish the local history, which stays in the cell.
func CheckSplitActiveAtFlip(ctx context.Context, tx *sql.Tx, installationID, attemptID, approvalID, tenantID, adminID string, flipSeq int64, flipHash string) error {
	// H0=7 cannot contain both a completed session and the final login.
	// Reserve the next sequence for C.
	if flipSeq < 11 || flipSeq == 13 || flipSeq >= math.MaxInt || len(flipHash) != 64 {
		return ErrConflict
	}
	return checkSplitActive(ctx, tx, installationID, attemptID, approvalID, tenantID, adminID, flipSeq, flipHash)
}

func checkSplitActive(ctx context.Context, tx *sql.Tx, installationID, attemptID, approvalID, tenantID, adminID string, flipSeq int64, flipHash string) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !splitAdminID(installationID, "inst_") ||
		!splitAdminID(attemptID, "split_") || !splitAdminID(approvalID, "apv_") ||
		!splitAdminID(tenantID, "tenant_") || !splitAdminID(adminID, "usr_") {
		return ErrConflict
	}
	var ignoreChecks bool
	if !inactiveCheck(ctx, tx, `PRAGMA query_only`) ||
		tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignoreChecks) != nil || ignoreChecks {
		return ErrConflict
	}

	// Keep Q strict. Reuse its data predicates (including foreign_key_check)
	// with preparing=false and check the third event separately.
	const latest = 105
	const prefix = "$argon2id$v=19$m=65536,t=2,p=4$"
	if !splitActiveInventory(ctx, tx) || !inactiveMigrations(ctx, tx, latest) ||
		!inactiveCheck(ctx, tx, inactiveIdentity, "platform", false, "", "", installationID) ||
		!inactiveSeeds(ctx, tx, "platform") || !inactiveCheck(ctx, tx, splitLocalInput+splitSAMLLocalPart+splitLocalRules, prefix) ||
		!inactiveCheck(ctx, tx, inactiveAuthority) || !inactiveCheck(ctx, tx, inactivePlatform, installationID, latest) ||
		!inactiveCheck(ctx, tx, splitPlatformFinishSchema) ||
		!inactiveCheck(ctx, tx, splitPublishBindings, false, installationID, tenantID, adminID) ||
		!inactiveCheck(ctx, tx, splitActiveAudit, attemptID, flipSeq, flipHash) {
		return ErrConflict
	}
	rows, err := tx.QueryContext(ctx, `PRAGMA main.integrity_check`)
	if err != nil || !splitCompactIntegrityOK(rows) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// The Q allowlist plus one audit row. CheckSplitInventory is for a combined
// source and would incorrectly require the platform registry to be empty.
func splitActiveInventory(ctx context.Context, tx *sql.Tx) bool {
	if !inactiveCheck(ctx, tx, `SELECT count(*)=? AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
		FROM main.sqlite_schema WHERE type='table'`, len(tableClasses)) {
		return false
	}
	counts := make(map[string]int)
	if !splitPlatformAccounts(ctx, tx, counts) {
		return false
	}
	return splitProfileTables(ctx, tx, func(name string) (int, bool) {
		switch name {
		case "schema_migrations", "sqlite_sequence":
			return 0, false
		case "users", "tenant_members", "secrets", "tenant_role_mappings", "sign_in_settings":
			return counts[name], true
		case "database_role", "instance", "tenants", "tenant_keys", "internal_ca", "console_certificate",
			"agent_console_address", "platform_updates", "heartbeat_settings", "metrics_access", "setup_guide",
			"access_policy", "policy", "discovery_policy", "monitor_policy", "discovery_network_policy",
			"device_address_policy", "issuance_settings", "worker_agent_update_policy", "mcp_settings":
			return 1, true
		case "discovery_sources":
			return 2, true
		case "audit_log":
			return 3, true
		}
		return 0, true
	})
}

// Q still occupies seq 1 and 2. Match a nonempty pin to the validated
// lowercase, nonzero hash; only the legacy seq-11 reader omits that pin.
const splitActiveAudit = `WITH activation AS (
	SELECT *,json_extract(detail,'$.plan_sha256') AS digest,json_extract(detail,'$.flip_hash') AS flip
	FROM main.audit_log WHERE seq=3
)
SELECT (SELECT count(*)=count(DISTINCT name COLLATE BINARY) FROM main.sqlite_sequence)
	AND EXISTS(SELECT 1 FROM main.sqlite_sequence WHERE name='audit_log' AND typeof(seq)='integer' AND seq=3)
	AND EXISTS(SELECT 1 FROM activation a JOIN main.audit_log q ON q.seq=2
		WHERE a.actor='system:migration' AND a.action='platform.activated'
		AND a.object_type='split_attempt' AND a.object_id=?1 COLLATE BINARY AND a.outcome='ok'
		AND typeof(a.ts_ms)='integer' AND a.ts_ms>0 AND typeof(q.ts_ms)='integer' AND a.ts_ms>=q.ts_ms
		AND a.prev_hash=q.hash COLLATE BINARY AND typeof(q.hash)='text' AND q.hash<>''
		AND typeof(a.hash)='text' AND a.hash<>'' AND a.hash<>q.hash
		AND typeof(a.digest)='text' AND length(a.digest)=64 AND instr(a.digest,char(0))=0
		AND a.digest NOT GLOB '*[^0-9a-f]*' AND a.digest<>hex(zeroblob(32))
		AND typeof(a.flip)='text' AND length(a.flip)=64 AND instr(a.flip,char(0))=0
		AND a.flip NOT GLOB '*[^0-9a-f]*' AND a.flip<>hex(zeroblob(32))
		AND ((?2=11 AND ?3='') OR a.flip=?3 COLLATE BINARY)
		AND a.detail=json_object('flip_hash',a.flip,'flip_seq',?2,'plan_sha256',a.digest,'version',1) COLLATE BINARY)`
