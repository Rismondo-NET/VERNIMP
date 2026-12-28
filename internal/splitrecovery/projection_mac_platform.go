package splitrecovery

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"hash"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Fixed local-only v1 inventory. Only unique keys determine the order; no
// rowid, implicit scan order, collation inherited from a name, or SELECT *.
func preparingTables() []projectionTable {
	return []projectionTable{
		{"database_role", "singleton:i role:t tenant_id:t? platform_instance_id:t? preparing:i", "singleton", 1},
		{"instance", "id:i instance_id:t created_ms:i", "id", 1},
		{"schema_migrations", "version:i name:t applied_ms:i", "version", -1},
		{"audit_log", "seq:i ts_ms:i actor:t action:t object_type:t object_id:t outcome:t detail:t prev_hash:t hash:t", "seq", 2},
		{"tenants", "id:t name:t is_default:i state:t generation:i schema_version:i created_ms:i state_ms:i backup_retention_days:i?", "id COLLATE BINARY", 1},
		{"tenant_keys", "tenant_id:t version:i wrapping_version:i wrapped_dek:b ciphertext:b state:t created_ms:i recovery_ms:i?", "tenant_id COLLATE BINARY,version", 1},
		{"users", "id:t username:t password_hash:t role:t disabled:i created_ms:i idp_tenant:t idp_subject:t display_name:t directory_verified_ms:i? idp_login:t team_only:i request_only:i retired:i", "id COLLATE BINARY", -1},
		{"tenant_members", "user_id:t target:t tenant_id:t? role:t created_ms:i", "user_id COLLATE BINARY,target COLLATE BINARY", -1},
		{"internal_ca", "id:i cert_pem:t fingerprint:t key_secret_id:t not_before_ms:i not_after_ms:i created_ms:i", "id", 1},
		{"console_certificate", "id:i hosts:t cert_pem:t key_secret_id:t serial:t fingerprint:t not_before_ms:i not_after_ms:i issued_ms:i", "id", 1},
		// checkPlatformBindings fixes the count: three plus the moved credentials.
		{"secrets", "id:t object_id:t purpose:t key_version:i wrapped_dek:b ciphertext:b created_ms:i", "id COLLATE BINARY", -1},
		{"agent_console_address", "singleton:i selected_url:t server_url:t saved_default:t version:i", "singleton", 1},
		{"server_settings", "singleton:i revision:i saved:t trial:t reverted:t", "singleton", 1},
		{"platform_updates", "one:i daily:i token_id:t? candidate:t checked_ms:i next_ms:i failure:t request_id:t request_action:t request_ms:i observed_request:t request_version:t request_resolution:t request_installed_version:t request_resolved_ms:i policy_revision:t check_repository:t", "one", 1},

		// Local migration seeds in the common schema are not empty tables.
		{"access_policy", "singleton:i revision:i requests_disabled:i grants_disabled:i adoption_disabled:i unassigned_disabled:i windows_destinations_disabled:i", "singleton", 1},
		{"heartbeat_settings", "id:i enabled:i url_secret_id:t? interval_minutes:i failure_suffix:t generation:i next_attempt_ms:i last_attempt_ms:i? last_success_ms:i? result:t cause:t http_status:i private_addresses:t private_addresses_pending:i", "id", 1},
		{"metrics_access", "id:i token_hash:b? include_certificate_names:i changed_ms:i?", "id", 1},
		{"setup_guide", "id:i fresh:i shown:i step:t steps_json:t version:i finished:i updated_by:t? updated_ms:i?", "id", 1},
		{"policy", "id:i auto_rollback:i renewal_attempts:i renewal_spacing_ms:i dns_fixed_delay_ms:i approval_notice_days:i backup_max_age_days:i retention_grace_days:i cleanup_enabled:i retention_lab_key_days:i? retention_lab_record_days:i? retention_staging_key_days:i? retention_staging_record_days:i? retention_production_key_days:i? retention_production_record_days:i? retention_next_ms:i? retention_last:t history_days:i? history_next_ms:i? history_last:t renewal_share:i? redelivery:i redelivery_attempts:i continue_held:i inspect_days:i confirm_again:t", "id", 1},
		{"discovery_sources", "id:t kind:t name:t settings:t revision:i ct_token_secret_id:t? ct_endpoint_revision:i", "id COLLATE BINARY", 2},
		{"discovery_policy", "id:i expiring_days:i", "id", 1},
		{"mcp_settings", "singleton:i mcp_enabled:i lab_approval_required:i production_approval_required:i directory_verification_days:i", "singleton", 1},
		{"worker_agent_update_policy", "id:i automatic:i production_default:t production_parallel_limit:i migration_restore_seq:i", "id", 1},
		{"monitor_policy", "id:i expiry_days:t", "id", 1},
		{"discovery_network_policy", "singleton:i version:i defaults_hash:t allowlist:t", "singleton", 1},
		{"device_address_policy", "singleton:i defaults_digest:t revision:t last_change:t", "singleton", 1},
		{"issuance_settings", "singleton:i version:i defaults_hash:t selection:t", "singleton", 1},
	}
}

// Only identifiers compiled into this list enter SQL. No fallback policy for
// new tables, and no reading the contents of unexpected rows. SQLite's own
// sqlite_sequence is not an application inventory.
const preparingEmpty = `
	sessions sign_in_settings sign_in_flows ldap_sign_in tenant_ldap_sign_in bootstrap tenant_role_mappings platform_verified_groups
	tenant_routes tenant_networks device_claims backup_sets backup_set_members
	tenant_transitions tenant_deletion_policy
	console_permits console_keys listener_names shared_console_adoption
	jobs steps journal idempotent_answers approvals alerts alert_clearances notification_alert_state
	notification_alert_throttle notification_channels notification_collected notification_deferred_alerts
	notification_outbox notification_reminders notification_rule_channels notification_rules notification_secrets notification_silence
	production_agent_release_halts split_attempts observations notification_renewals notification_renewal_bindings
	verified_team_groups teams team_member_sources team_ca_profiles team_dns_profiles team_connection_profiles
	certificates versions ca_reissues ca_reissue_items certificate_revisions certificate_requests certificate_public_csrs certificate_local_keys certificate_templates
	certificate_template_versions certificate_caa_evidence csr_enrollments csr_request_results request_links
	renewal_info ca_profiles private_acme_profiles acme_orders acme_revocations leaked_keys ca_time_observations adcs_profiles adcs_profile_agents
	adcs_revocation_evidence adcs_revocation_lists
	adcs_requests manual_certificate_profiles manual_certificate_requests issuing_ca_crl_failures
	issuing_ca_crl_restore_margin issuing_ca_generations issuing_ca_policy_versions issuing_ca_profiles issuing_ca_requests issuing_ca_revocations
	issuing_ca_root_drafts issuing_ca_versions dns_profiles dns_records connection_profiles pending_connection_certificates secret_stores secret_store_credentials
	consumers archived_consumer_holds delivery_blackouts delivery_blackout_consumers bindings binding_switches delivery_windows deployments deployment_bindings deployment_binding_evidence
	acm_slots service_apply_journal host_certificate_choices host_pauses device_addresses worker_hosts worker_enrolments worker_bulk_codes
	worker_operations worker_observations host_roots worker_agent_updates windows_destination_groups device_requests
	device_request_proposals acmes_profiles acmes_accounts acmes_eab acmes_orders acmes_authorizations acmes_challenges
	acmes_enrollment_grants acmes_validation_failures scep_profiles scep_credentials scep_challenges scep_requests scep_device_proofs discovery_claims discovery_ct_calls discovery_ct_cursors
	discovery_ct_entries discovery_ct_fallback_cursors discovery_ct_pacing discovery_ct_polls discovery_ct_watch_issuances
	discovery_ct_watches discovery_imports discovery_scan_attempts discovery_scan_jobs discovery_sightings discovery_ssh_hosts discovery_ssh_files
	monitored_endpoints monitor_observations mcp_tokens console_selections report_provider customer_reports customer_report_notes
	customer_report_sends customer_report_files customer_report_policy customer_report_labels system_setups`

// PrepareMigrationAccess writes exactly this detail at seq 2 when it converts
// the sign-in settings; a local-only preparation writes the empty object.
const directoryPreparedDetail = `{"directoryMigration":true}`

// platformAccessMode reads only the bounded seq 2 detail. Any other value is
// refused; the stream and bindings still check the event and its settings.
func platformAccessMode(ctx context.Context, tx *sql.Tx) (directory, ok bool) {
	var detail []byte
	defer func() { clear(detail) }()
	if tx.QueryRowContext(ctx, `SELECT CAST(detail AS BLOB) FROM main.audit_log WHERE seq=2
		AND typeof(detail)='text' AND length(CAST(detail AS BLOB))<=64`).Scan(&detail) != nil {
		return false, false
	}
	switch string(detail) {
	case "{}":
		return false, true
	case directoryPreparedDetail:
		return true, true
	}
	return false, false
}

// The directory inventory moves exactly the sign-in settings and the role
// mappings out of the required-empty set.
// Flows, sessions, verified group caches and LDAP stay required empty.
func preparingInventoryTables(directory bool) ([]projectionTable, []string) {
	tables, empty := preparingTables(), strings.Fields(preparingEmpty)
	if !directory {
		return tables, empty
	}
	tables = append(tables,
		projectionTable{"sign_in_settings", "id:i version:i tenant_id:t client_id:t local_sign_in:t active:i secret_id:t certificate_pem:t pending_secret_id:t pending_certificate_pem:t tested_secret_id:t tested_ms:i? updated_ms:i session_minutes:i role_sources:t tested_redirect_uri:t tested_subject:t protocol:t login_label:t saml_entity_id:t saml_signing_certificate:t", "id", 1},
		projectionTable{"tenant_role_mappings", "target:t tenant_id:t? source:t kind:t value:t display_name:t role:t created_ms:i", "target COLLATE BINARY,source COLLATE BINARY,kind COLLATE BINARY,value COLLATE BINARY", projectionAnyRows})
	kept := empty[:0:0]
	for _, name := range empty {
		if name != "sign_in_settings" && name != "tenant_role_mappings" {
			kept = append(kept, name)
		}
	}
	return tables, kept
}

// Both mode-checked entry points must stream the exact same preparing Q.
func preparingInventory(ctx context.Context, tx *sql.Tx, p Prepared, version uint32, directory bool, h hash.Hash) bool {
	tables, empty := preparingInventoryTables(directory)
	var ok bool
	// Reject other roles and installations before reading any verifier bytes.
	if tx.QueryRowContext(ctx, `SELECT count(*)=?1 AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
		AND EXISTS(SELECT 1 FROM main.database_role WHERE singleton=1 AND role='platform' AND preparing=1
			AND tenant_id IS NULL AND platform_instance_id IS NULL)
		AND EXISTS(SELECT 1 FROM main.instance WHERE id=1 AND instance_id=?2)
		FROM main.sqlite_schema WHERE type='table' AND name<>'sqlite_sequence'`,
		len(tables)+len(empty), p.Intent.InstallationID).Scan(&ok) != nil || !ok {
		return false
	}
	projectionNumber(h, int64(len(tables)))
	for _, t := range tables {
		if !t.write(ctx, tx, h) {
			return false
		}
	}
	projectionNumber(h, int64(len(empty)))
	for _, table := range empty {
		if tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM main."`+table+`")
			FROM main.sqlite_schema WHERE type='table' AND name=?`, table).Scan(&ok) != nil || !ok {
			return false
		}
		projectionBytes(h, []byte(table))
		projectionNumber(h, 0)
	}
	return checkPlatformBindings(ctx, tx, p, version, directory)
}

// Q and A share the exact Q prefix, tenant, grants, authority and envelope.
// Each caller fixes the role and row counts and bounds the typed fields first.
func checkPlatformBindings(ctx context.Context, tx *sql.Tx, p Prepared, version uint32, directory bool) bool {
	var ok bool
	latest, err := store.LatestSchemaVersion()
	i := p.Intent
	mode := 0
	if directory {
		mode = 1
	}
	if err != nil || tx.QueryRowContext(ctx, platformBindings, i.InstallationID, i.TenantID, i.TenantName,
		i.AdminID, latest, version, p.PlatformHead.Hash, mode).Scan(&ok) != nil || !ok ||
		audit.CheckSnapshot(ctx, tx, p.PlatformHead.Seq, p.PlatformHead.Hash) != nil {
		return false
	}
	// The structural rules above admit no foreign shape. The store compares
	// every grant and mapping with the rules applied to these exact settings.
	if directory && store.CheckAccountMigrationPlatform(ctx, tx, i.TenantID, i.AdminID) != nil {
		return false
	}
	var sealed vault.Sealed
	err = tx.QueryRowContext(ctx, `SELECT wrapping_version,wrapped_dek,ciphertext FROM main.tenant_keys`).
		Scan(&sealed.KeyVersion, &sealed.WrappedDEK, &sealed.Ciphertext)
	defer clear(sealed.WrappedDEK)
	defer clear(sealed.Ciphertext)
	if err != nil {
		return false
	}
	body, err := json.Marshal(sealed)
	defer clear(body)
	return err == nil && sha256.Sum256(body) == p.CellEnvelopeSHA256
}

const platformBindings = `SELECT
	(SELECT max(version) FROM main.schema_migrations)=?5
	AND EXISTS(SELECT 1 FROM main.tenants WHERE id=?2 AND name COLLATE BINARY=?3 AND is_default=1
		AND state='active' AND generation=1 AND schema_version=?5 AND backup_retention_days IS NULL)
	AND EXISTS(SELECT 1 FROM main.tenant_keys WHERE tenant_id=?2 AND version=1 AND state='active'
		AND wrapping_version=?6 AND recovery_ms IS NULL AND length(wrapped_dek)=60 AND length(ciphertext)=60)
	AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=1 AND actor='system' AND action='platform.preparing'
		AND object_type='instance' AND object_id=?1 AND outcome='ok')
	AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=2 AND actor=?4 AND action='access.prepared'
		AND object_type='tenant' AND object_id=?2 AND outcome='ok' AND hash=?7)
	AND EXISTS(SELECT 1 FROM main.users WHERE id=?4 AND disabled=0 AND retired=0 AND role='admin' AND team_only=0 AND request_only=0
		AND idp_login='' AND ((idp_tenant='' AND idp_subject='') OR
            (?8=1 AND idp_subject<>'' AND idp_tenant=(SELECT tenant_id FROM main.sign_in_settings WHERE active=1))))
	AND NOT EXISTS(SELECT 1 FROM main.users WHERE (idp_login<>'' AND idp_tenant<>'ldap') OR directory_verified_ms IS NOT NULL OR CASE
		WHEN idp_subject='' THEN idp_tenant<>'' OR (password_hash='')<>(retired=1)
		ELSE (?8=0 AND idp_tenant<>'ldap') OR password_hash<>'' END)
	AND (SELECT count(*) FROM main.tenant_members)=(SELECT count(*) FROM main.users WHERE idp_subject='' AND retired=0)
		+(SELECT count(*) FROM main.users WHERE idp_subject='' AND retired=0 AND disabled=0 AND role='admin' AND team_only=0 AND request_only=0)
	AND NOT EXISTS(SELECT 1 FROM main.users u WHERE u.idp_subject='' AND u.retired=0 AND (NOT EXISTS(
		SELECT 1 FROM main.tenant_members m WHERE m.user_id=u.id AND m.target=?2 AND m.tenant_id=?2
		AND m.role=CASE WHEN u.request_only=1 THEN 'requester' WHEN u.team_only=1 THEN 'scoped' ELSE u.role END)
		OR (u.disabled=0 AND u.role='admin' AND u.team_only=0 AND u.request_only=0 AND NOT EXISTS(
		SELECT 1 FROM main.tenant_members m WHERE m.user_id=u.id AND m.target='platform' AND m.tenant_id IS NULL AND m.role='admin'))))
	AND (SELECT count(*) FROM main.sign_in_settings)=?8
	AND NOT EXISTS(SELECT 1 FROM main.tenant_role_mappings m WHERE ?8=0 OR m.source<>'entra'
		OR NOT ((m.target=?2 AND m.tenant_id=?2) OR (m.target='platform' AND m.tenant_id IS NULL AND m.role='admin'))
		OR (m.role='admin')<>EXISTS(SELECT 1 FROM main.tenant_role_mappings o WHERE o.source=m.source AND o.kind=m.kind
			AND o.value=m.value AND o.display_name=m.display_name AND o.role='admin' AND o.created_ms=m.created_ms
			AND o.target=CASE WHEN m.target='platform' THEN ?2 ELSE 'platform' END))
	AND (SELECT count(*) FROM main.secrets)=3+(SELECT count(*) FROM (` + signInSecretRefs + `) r WHERE r.id<>'')
		+(SELECT count(token_id) FROM main.platform_updates)
	AND NOT EXISTS(SELECT 1 FROM main.platform_updates u WHERE u.token_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM main.secrets s
		WHERE s.id=u.token_id AND s.purpose='platform-update-token'))
	AND NOT EXISTS(SELECT 1 FROM (` + signInSecretRefs + `) r WHERE r.id<>'' AND NOT EXISTS(SELECT 1 FROM main.secrets s
		WHERE s.id=r.id AND s.object_id='sign-in' AND s.purpose='sign_in_certificate'))
	AND EXISTS(SELECT 1 FROM main.secrets WHERE object_id='kek-check' AND purpose='kek-check')
	AND EXISTS(SELECT 1 FROM main.internal_ca c JOIN main.secrets s ON c.key_secret_id=s.id
		WHERE c.id=1 AND s.object_id='internal-ca' AND s.purpose='internal-ca-key')
	AND EXISTS(SELECT 1 FROM main.console_certificate c JOIN main.secrets s ON c.key_secret_id=s.id
		WHERE c.id=1 AND s.object_id='console-certificate' AND s.purpose='console-key')
	AND NOT EXISTS(SELECT 1 FROM main.secrets WHERE key_version NOT BETWEEN 1 AND 4294967295
		OR length(wrapped_dek)<>60 OR length(ciphertext)<=28)
	AND EXISTS(SELECT 1 FROM main.platform_updates WHERE one=1 AND candidate='' AND failure=''
		AND request_id='' AND request_action='' AND request_ms=0 AND request_version='' AND request_resolution=''
		AND request_installed_version='' AND request_resolved_ms=0)
	AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main'))`

// Distinct Entra credential references of the settings row; ” means none.
// A SAML test marker in tested_secret_id names no secret. The core secrets
// above have other purposes, so the count is exact.
const signInSecretRefs = `SELECT id FROM (SELECT secret_id AS id FROM main.sign_in_settings
	UNION SELECT pending_secret_id FROM main.sign_in_settings
	UNION SELECT tested_secret_id FROM main.sign_in_settings)
	WHERE NOT (id GLOB 'saml:*' AND length(id)=69 AND substr(id,6) NOT GLOB '*[^0-9a-f]*')`
