package store

import (
	"context"
	"database/sql"
)

// LoadDeviceAddresses hashes [{"lab":[],"production":[],"staging":[]},null]
// in the synthetic site. Q was migrated, not started. A different installation
// baseline needs an independently supplied expectation, not a relaxed pattern.
const inactiveDeviceDigest = "8ce0b180f68997092a6073529ad085ed9c8f443b4b0466331aee73d4007671ea"

func inactiveSeeds(ctx context.Context, tx *sql.Tx, role string) bool {
	if !inactiveCheck(ctx, tx, inactiveCommonSeeds) || !inactiveCheck(ctx, tx, inactiveSchedulerSeeds) {
		return false
	}
	if role != "tenant" && !inactiveCheck(ctx, tx, inactivePlatformSeeds) {
		return false
	}
	if role == "platform" {
		return inactiveCheck(ctx, tx, `SELECT defaults_digest='' AND last_change=''
			AND typeof(revision)='text' AND length(revision)=32 AND instr(revision,char(0))=0
			AND revision NOT GLOB '*[^0-9a-f]*' FROM main.device_address_policy WHERE singleton=1`)
	}
	return inactiveCheck(ctx, tx, `SELECT defaults_digest=? AND last_change=''
		AND typeof(revision)='text' AND length(revision)=28 AND instr(revision,char(0))=0
		AND substr(revision,1,4)='net_' AND substr(revision,5) NOT GLOB '*[^0-9a-f]*'
		FROM main.device_address_policy WHERE singleton=1`, inactiveDeviceDigest)
}

// inactiveInventory already requires exactly one row per singleton. Never
// coalesce nullable history into the unused value or parse arbitrary settings.
const inactiveCommonSeeds = `SELECT EXISTS(SELECT 1 FROM main.heartbeat_settings
	WHERE id=1 AND enabled=0 AND url_secret_id IS NULL AND interval_minutes=5 AND failure_suffix='/fail'
	AND generation=0 AND next_attempt_ms=0 AND last_attempt_ms IS NULL AND last_success_ms IS NULL
	AND result='' AND cause='' AND http_status=0 AND private_addresses='[]' AND private_addresses_pending=0)
	AND EXISTS(SELECT 1 FROM main.metrics_access WHERE id=1 AND token_hash IS NULL
		AND include_certificate_names=0 AND changed_ms IS NULL)
	AND EXISTS(SELECT 1 FROM main.setup_guide WHERE id=1 AND fresh=1 AND shown=0 AND step='welcome'
		AND steps_json='{}' AND version=0 AND finished=0 AND updated_by IS NULL AND updated_ms IS NULL)
	AND EXISTS(SELECT 1 FROM main.access_policy WHERE singleton=1 AND revision=1 AND requests_disabled=0
		AND grants_disabled=0 AND adoption_disabled=0 AND unassigned_disabled=0 AND windows_destinations_disabled=0)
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

const inactivePlatformSeeds = `SELECT EXISTS(SELECT 1 FROM main.agent_console_address WHERE singleton=1
	AND selected_url='' AND server_url='' AND saved_default='' AND version=0)
	AND EXISTS(SELECT 1 FROM main.platform_updates WHERE one=1 AND daily=1 AND token_id IS NULL
		AND candidate='' AND checked_ms=0 AND next_ms=0 AND failure='' AND request_id=''
		AND request_action='' AND request_ms=0 AND observed_request='' AND request_version=''
		AND request_resolution='' AND request_installed_version='' AND request_resolved_ms=0 AND check_repository=''
		AND typeof(policy_revision)='text' AND length(policy_revision)=32 AND instr(policy_revision,char(0))=0
		AND policy_revision NOT GLOB '*[^0-9a-f]*')`
