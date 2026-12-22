// Package splitpreflight reports database-side obstacles to splitting a combined installation.
package splitpreflight

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/identitysource"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Check reads the caller's consistent, read-only view. Only fixed codes leave
// this boundary. An empty list is NOT approval: the caller still owns file
// identity, exact schema/history, KEK and audit verification, updater and disk
// evidence, authorization, drain and a fresh check under the hold. The
// caller checks for an empty register before admission or verifies its
// own registered attempt when rechecking an already admitted migration.
func Check(ctx context.Context, q *sql.Tx) []string {
	if q == nil || ctx == nil || ctx.Err() != nil {
		return []string{"db_evidence_unavailable"}
	}
	// Shared store readers resolve ordinary table names. Reject other
	// namespaces before reading any evidence from this connection.
	var isolated bool
	if q.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
		AND NOT EXISTS(SELECT 1 FROM pragma_database_list WHERE name NOT IN ('main','temp'))`).Scan(&isolated) != nil || !isolated {
		return []string{"db_evidence_unavailable"}
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		return []string{"db_evidence_unavailable"}
	}
	version, err := store.SchemaVersion(ctx, q)
	if err != nil || version != latest {
		return []string{"schema_not_current"}
	}
	role, err := store.GetDatabaseRole(ctx, q)
	if err != nil || role != (store.DatabaseRole{Role: "combined"}) {
		return []string{"not_combined"}
	}

	var blockers []string
	for _, check := range []struct {
		code, query string
		args        []any
	}{
		{"instance_missing", `SELECT NOT EXISTS(SELECT 1 FROM instance WHERE id=1
			AND typeof(instance_id)='text' AND trim(instance_id)<>'' AND instance_id=trim(instance_id)
			AND instr(instance_id,char(0))=0 AND instance_id NOT GLOB '*[^a-zA-Z0-9._-]*')`, nil},
		{"local_admin_missing", noRecoveryAdmin, []any{verifierPrefix}},
		{"restore_quarantine", `SELECT EXISTS(SELECT 1 FROM alerts WHERE object_type='system'
			AND object_id='restore' AND condition='restored' AND state='open')`, nil},
		{"audit_hold", `SELECT EXISTS(SELECT 1 FROM alerts WHERE state='open' AND
			((object_type='system' AND object_id='audit' AND condition='audit_chain') OR condition='tenant_audit_chain'))`, nil},
		{"update_unresolved", updateUnresolved, nil},
		{"directory_login_unsupported", `SELECT EXISTS(SELECT 1 FROM sign_in_settings WHERE active<>0)
			OR EXISTS(SELECT 1 FROM ldap_sign_in WHERE active<>0)`, nil},
		// RunUntilReload does not load managed console selections in split mode.
		{"managed_console_unsupported", `SELECT EXISTS(SELECT 1 FROM console_selections)`, nil},
		// The existing cell gets a new instance ID. A resolved slot uses its ARN
		// directly, but RejectACMSlot leaves a tag that BeginACMSlot must match.
		// Imports with an outstanding fingerprint are already work_pending.
		{"acm_slot_instance_bound", `SELECT EXISTS(SELECT 1 FROM acm_slots
			WHERE coalesce(arn,'')='' AND pending_fingerprint='')`, nil},
		{"split_metadata_present", splitMetadata, []any{store.DeviceClaimKeyPurpose}},
		{"work_pending", pendingWork, nil},
	} {
		var blocked bool
		if err := q.QueryRowContext(ctx, check.query, check.args...).Scan(&blocked); err != nil {
			return append(blockers, "db_evidence_unavailable")
		}
		if blocked {
			blockers = append(blockers, check.code)
		}
	}
	if ctx.Err() != nil {
		return append(blockers, "db_evidence_unavailable")
	}
	return blockers
}

// Accept only the format currently written by authn.hash. Check the shape of
// the unpadded salt and verifier in SQLite; neither is returned to the caller.
// This is evidence of a usable record, not proof of password possession.
const verifierPrefix = "$argon2id$v=19$m=65536,t=2,p=4$"

const noRecoveryAdmin = `WITH eligible AS (
	SELECT substr(password_hash,length(?1)+1) AS body FROM users
	WHERE role='admin' AND disabled=0 AND retired=0 AND team_only=0 AND request_only=0
	AND idp_subject='' AND idp_tenant='' AND idp_login=''
	AND typeof(id)='text' AND id=trim(id) AND id<>'' AND instr(id,char(0))=0
	AND typeof(username)='text' AND length(username) BETWEEN 1 AND 64 AND instr(username,char(0))=0
	AND username GLOB '[a-z0-9]*' AND username NOT GLOB '*[^a-z0-9._-]*'
	AND typeof(password_hash)='text' AND substr(password_hash,1,length(?1))=?1
	AND length(CAST(password_hash AS BLOB))=length(?1)+66
)
SELECT NOT EXISTS(SELECT 1 FROM eligible WHERE length(body)=66
	AND substr(body,1,22) NOT GLOB '*[^A-Za-z0-9+/]*' AND substr(body,23,1)='$'
	AND substr(body,24) NOT GLOB '*[^A-Za-z0-9+/]*')`

// RecordOutcome can mark even Recovery required as observed. Require a
// matching terminal root observation or a persisted explicit reconciliation.
// A cleared request can still have an older observed_request.
const updateUnresolved = `SELECT
	EXISTS(SELECT 1 FROM alerts WHERE object_type='system' AND object_id='platform_updates'
		AND condition IN ('update_hold_stuck','update_forward_retrying') AND state='open')
	OR NOT EXISTS(SELECT 1 FROM platform_updates AS p WHERE one=1 AND (
		(request_id='' AND request_action='' AND request_ms=0 AND request_version=''
			AND request_resolution='' AND request_installed_version='' AND request_resolved_ms=0)
		OR (trim(request_id)<>'' AND request_resolved_ms>0 AND
			(request_resolution='failure_checked' OR
			(request_resolution='Installed outside the console' AND trim(request_installed_version)<>'')))
		OR (trim(request_id)<>'' AND request_action IN ('prepare','install','cancel')
			AND request_resolution='' AND observed_request=request_id AND
			(SELECT json_extract(detail,'$.state') FROM audit_log
			 WHERE object_type='system' AND object_id='platform_updates' AND action='update.root_result'
			 AND json_extract(detail,'$.request_id')=p.request_id ORDER BY seq DESC LIMIT 1)
			 IN ('Update failed', CASE request_action WHEN 'prepare' THEN 'Ready to install'
				WHEN 'install' THEN 'Update complete' WHEN 'cancel' THEN 'Update available' END))
	))`

// Platform memberships and role mappings can exist without a tenant row.
const splitMetadata = `SELECT EXISTS(SELECT 1 FROM tenants)
	OR EXISTS(SELECT 1 FROM tenant_keys)
	OR EXISTS(SELECT 1 FROM tenant_members)
	OR EXISTS(SELECT 1 FROM tenant_role_mappings)
	OR EXISTS(SELECT 1 FROM platform_verified_groups g WHERE g.source<>'` + identitysource.Directory + `' OR NOT EXISTS(
 SELECT 1 FROM users u JOIN sign_in_settings s ON s.active=1 AND s.tenant_id=u.idp_tenant WHERE u.id=g.user_id AND u.idp_subject<>''))
	OR EXISTS(SELECT 1 FROM tenant_routes)
	OR EXISTS(SELECT 1 FROM tenant_networks)
	OR EXISTS(SELECT 1 FROM device_claims)
	OR EXISTS(SELECT 1 FROM backup_sets)
	OR EXISTS(SELECT 1 FROM backup_set_members)
	OR EXISTS(SELECT 1 FROM sessions WHERE active_tenant_id IS NOT NULL)
	OR EXISTS(SELECT 1 FROM secrets WHERE purpose=?)`

// A registered host is not work. Conversely a terminal parent job is not
// enough to dismiss an outstanding hand-off, intent or unknown outcome.
const pendingWork = `SELECT EXISTS(SELECT 1 FROM jobs WHERE state NOT IN ('succeeded','failed','cancelled','needs_attention'))
	OR EXISTS(SELECT 1 FROM steps WHERE state IN ('intended','unknown','waiting','retry'))
	OR EXISTS(SELECT 1 FROM worker_operations WHERE state<>'reported')
	OR EXISTS(SELECT 1 FROM worker_agent_updates WHERE state NOT IN ('succeeded','rolled_back','cancelled'))
	OR EXISTS(SELECT 1 FROM notification_outbox WHERE state NOT IN ('sent','parked','cancelled'))
	OR EXISTS(SELECT 1 FROM acme_orders WHERE state NOT IN ('valid','abandoned','failed'))
	OR EXISTS(SELECT 1 FROM acme_revocations WHERE state='unknown')
	OR EXISTS(SELECT 1 FROM dns_records WHERE state<>'removed')
	OR EXISTS(SELECT 1 FROM adcs_requests WHERE state IN ('submitting','unknown','pending','parked'))
	OR EXISTS(SELECT 1 FROM deployments WHERE state NOT IN ('succeeded','failed','needs_attention','rolled_back','superseded'))
	OR EXISTS(SELECT 1 FROM deployment_bindings WHERE state IN ('binding','restoring'))
	OR EXISTS(SELECT 1 FROM acm_slots WHERE pending_fingerprint<>'')
	OR EXISTS(SELECT 1 FROM certificate_requests WHERE state IN ('approved','running'))
	OR EXISTS(SELECT 1 FROM discovery_scan_attempts WHERE outcome='intended')
	OR EXISTS(SELECT 1 FROM discovery_ct_calls WHERE outcome='intended')
	OR EXISTS(SELECT 1 FROM service_apply_journal WHERE state NOT IN ('confirmed','superseded'))`
