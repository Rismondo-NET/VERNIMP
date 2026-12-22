package store

import (
	"context"
	"database/sql"
)

// platformSeeds requires the untouched defaults of a platform that has not
// been started. Only the rows the conversion moves there may differ; each of
// them is compared with the source where it is staged.
func platformSeeds(ctx context.Context, tx *sql.Tx) bool {
	return inactiveCheck(ctx, tx, inactiveCommonSeeds) && inactiveCheck(ctx, tx, inactiveSchedulerSeeds) &&
		inactiveCheck(ctx, tx, inactivePlatformSeeds) && platformUpdates(ctx, tx) && ctx.Err() == nil
}

// platformInventory already requires exactly one row per singleton. Never
// coalesce nullable history into the unused value or parse arbitrary settings.
const inactiveCommonSeeds = `SELECT EXISTS(SELECT 1 FROM main.heartbeat_settings
	WHERE id=1 AND enabled=0 AND url_secret_id IS NULL AND interval_minutes=5 AND failure_suffix='/fail'
	AND generation=0 AND next_attempt_ms=0 AND last_attempt_ms IS NULL AND last_success_ms IS NULL
	AND result='' AND cause='' AND http_status=0 AND private_addresses='[]' AND private_addresses_pending=0)
	AND EXISTS(SELECT 1 FROM main.metrics_access WHERE id=1 AND token_hash IS NULL
		AND include_certificate_names=0 AND changed_ms IS NULL)
	AND EXISTS(SELECT 1 FROM main.mcp_settings WHERE singleton=1 AND mcp_enabled=0
		AND lab_approval_required=1 AND production_approval_required=1 AND directory_verification_days=7)`

const inactiveSchedulerSeeds = `SELECT EXISTS(SELECT 1 FROM main.policy WHERE id=1 AND auto_rollback=1
	AND renewal_attempts=5 AND renewal_spacing_ms=43200000 AND dns_fixed_delay_ms=60000
	AND approval_notice_days=7 AND backup_max_age_days=7 AND retention_grace_days=14 AND cleanup_enabled=0)
	AND EXISTS(SELECT 1 FROM main.worker_agent_update_policy WHERE id=1 AND automatic=0
		AND production_default='automatic' AND production_parallel_limit=1 AND migration_restore_seq=0)
	AND EXISTS(SELECT 1 FROM main.issuance_settings WHERE singleton=1 AND version=0 AND defaults_hash='' AND selection='')
	AND EXISTS(SELECT 1 FROM main.discovery_network_policy WHERE singleton=1 AND version=0 AND defaults_hash='' AND allowlist='')
	AND EXISTS(SELECT 1 FROM main.monitor_policy WHERE id=1 AND expiry_days='[30,14,7]')
	AND EXISTS(SELECT 1 FROM main.discovery_policy WHERE id=1 AND expiring_days=14)
	AND EXISTS(SELECT 1 FROM main.discovery_sources WHERE id='network_scan' AND kind='network_scan'
		AND name='Network scans' AND settings='{}' AND revision=1 AND ct_token_secret_id IS NULL AND ct_endpoint_revision=1)
	AND EXISTS(SELECT 1 FROM main.discovery_sources WHERE id='ct_crtsh' AND kind='ct_log'
		AND name='crt.sh' AND settings='{"baseUrl":"https://crt.sh/"}' AND revision=1
		AND ct_token_secret_id IS NULL AND ct_endpoint_revision=1)`

const inactivePlatformSeeds = `SELECT EXISTS(SELECT 1 FROM main.setup_guide WHERE id=1 AND fresh=1 AND shown=0 AND step='welcome'
		AND steps_json='{}' AND version=0 AND finished=0 AND updated_by IS NULL AND updated_ms IS NULL)
	AND EXISTS(SELECT 1 FROM main.device_address_policy WHERE singleton=1 AND defaults_digest='' AND last_change=''
		AND typeof(revision)='text' AND length(revision)=32 AND instr(revision,char(0))=0
		AND revision NOT GLOB '*[^0-9a-f]*')`

// platformUpdates requires the staged projection: policy and inert
// observations, never a request that the root updater could act on.
func platformUpdates(ctx context.Context, tx *sql.Tx) bool {
	h, ok := splitUpdateRow(ctx, tx, "platform", 1)
	if !ok {
		h, ok = splitUpdateRow(ctx, tx, "platform", 0)
	}
	if !ok || !h.clean {
		return false
	}
	h.clean = false
	return h == h.staged() && (h.observed == "" || splitUpdateID.MatchString(h.observed))
}
