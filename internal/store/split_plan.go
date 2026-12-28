package store

// SplitDisposition describes ownership at combined -> split, not executable
// SQL or permission to migrate. Zero is invalid. Special dispositions require
// their own handlers; none implies a generic copy of an every-file table.
type SplitDisposition uint8

const (
	SplitKeepTenant   SplitDisposition = iota + 1 // Existing content stays in the default tenant only.
	SplitMovePlatform                             // Transfer to platform only, preserving references to its secrets.
	SplitDiscard                                  // Ephemeral authority or cached response; retain in neither file.
	SplitNewPlatform                              // Require empty source, then derive new platform data.
	SplitRequireEmpty                             // Require empty source and leave empty at conversion.

	// File-local metadata and trust boundaries.
	SplitDatabaseRole  // Preparing platform and linked default tenant; never copy combined.
	SplitSchemaHistory // Each file keeps its own verified migration history.
	SplitSQLiteManaged // No application transfer of SQLite's counters.
	SplitInstance      // Distinct identities; account for external instance bindings first.
	SplitUsers         // Platform identities; credential-free tenant projection.
	SplitAudit         // Preserve the original tenant chain intact; start a separate platform chain.
	SplitSecrets       // Partition by validated owner and references; rewrap only tenant data.

	// These decisions are not row-transfer rules. Preserve tenant history and
	// restrictions; never infer platform authority, delivery routes or policy.
	SplitApprovals     // Reconcile scope and consumption; never promote tenant grants.
	SplitAlerts        // Resolve installation vs tenant conditions together with clearances.
	SplitNotifications // Attribute channels, dependencies and history without replaying sends.
	SplitHeartbeat     // Resolve destination ownership; do not duplicate a sender.
	SplitMetrics       // Scope access and routes; do not promote an existing token.
	SplitSetup         // Separate installation progress from tenant steps.
	SplitAccessPolicy  // Preserve installation limits; tenant policy may only narrow them.
	SplitReleaseHalts  // Preserve host-linked stops; determine global scope separately.
)

// SplitTablePlan accepts only exact schema names with the expected ownership.
// A false result must stop planning, including for a newly classified table.
// A true result identifies a disposition, not an implemented handler.
func SplitTablePlan(name string) (SplitDisposition, bool) {
	return splitTablePlan(name, tableClasses[name])
}

func splitTablePlan(name string, class tableClass) (SplitDisposition, bool) {
	switch class {
	case platformOnly:
		switch name {
		case "sign_in_settings", "ldap_sign_in", "internal_ca", "console_certificate",
			"agent_console_address", "platform_updates", "server_settings":
			return SplitMovePlatform, true
		case "sessions", "sign_in_flows", "bootstrap", "platform_verified_groups":
			// Require an existing recovery admin; never re-enable first-admin enrollment.
			return SplitDiscard, true
		case "tenants", "tenant_keys", "tenant_members", "tenant_routes", "device_claims":
			// Fresh registry, wrapped key and explicit grants; rebuild indexes from the cell.
			return SplitNewPlatform, true
		case "tenant_role_mappings":
			// PrepareMigrationAccess can derive default-tenant mappings from inactive profiles.
			return SplitNewPlatform, true
		case "tenant_networks", "tenant_ldap_sign_in", "backup_sets", "backup_set_members",
			"tenant_transitions", "tenant_deletion_policy",
			"console_permits", "console_keys", "listener_names", "shared_console_adoption":
			return SplitRequireEmpty, true
		}
	case everyFile:
		switch name {
		case "database_role":
			return SplitDatabaseRole, true
		case "schema_migrations":
			return SplitSchemaHistory, true
		case "sqlite_sequence":
			return SplitSQLiteManaged, true
		case "instance":
			return SplitInstance, true
		case "users":
			return SplitUsers, true
		case "audit_log":
			return SplitAudit, true
		case "secrets":
			return SplitSecrets, true
		case "jobs", "steps", "journal":
			// Drained work stays with its original history. No platform replay.
			return SplitKeepTenant, true
		case "policy":
			// The platform starts with the defaults. StageConfirmAgain carries
			// over how often people confirm.
			return SplitKeepTenant, true
		case "idempotent_answers":
			return SplitDiscard, true
		case "approvals":
			return SplitApprovals, true
		case "alerts", "alert_clearances":
			return SplitAlerts, true
		case "notification_alert_state", "notification_alert_throttle", "notification_channels",
			"notification_collected", "notification_deferred_alerts", "notification_outbox",
			"notification_reminders", "notification_rule_channels", "notification_rules", "notification_secrets", "notification_silence":
			return SplitNotifications, true
		case "heartbeat_settings":
			return SplitHeartbeat, true
		case "metrics_access":
			return SplitMetrics, true
		case "setup_guide":
			return SplitSetup, true
		case "access_policy":
			return SplitAccessPolicy, true
		case "production_agent_release_halts":
			return SplitReleaseHalts, true
		}
	case tenantOnly:
		// Enumerate even retained tables: assigning a class alone must not opt
		// a new table into a migration that has not considered its contents.
		switch name {
		case "verified_team_groups":
			return SplitDiscard, true
		case "split_attempts", "observations", "notification_renewals", "notification_renewal_bindings",
			"teams", "team_member_sources", "team_ca_profiles",
			"team_dns_profiles", "team_connection_profiles",
			"certificates", "versions", "ca_reissues", "ca_reissue_items", "certificate_revisions", "certificate_requests",
			"certificate_public_csrs", "certificate_local_keys", "certificate_templates", "certificate_template_versions",
			"certificate_caa_evidence", "csr_enrollments", "csr_request_results", "request_links",
			"renewal_info", "issuance_settings", "ca_profiles", "private_acme_profiles",
			"acme_orders", "acme_revocations", "leaked_keys", "ca_time_observations", "adcs_profiles", "adcs_profile_agents", "adcs_requests",
			"adcs_revocation_lists", "adcs_revocation_evidence", "manual_certificate_profiles", "manual_certificate_requests", "issuing_ca_crl_failures",
			"issuing_ca_crl_restore_margin", "issuing_ca_generations", "issuing_ca_policy_versions", "issuing_ca_profiles",
			"issuing_ca_requests", "issuing_ca_revocations", "issuing_ca_root_drafts", "issuing_ca_versions",
			"dns_profiles", "dns_records", "connection_profiles", "pending_connection_certificates", "secret_stores", "secret_store_credentials",
			"consumers", "archived_consumer_holds", "delivery_blackouts", "delivery_blackout_consumers", "bindings", "binding_switches", "delivery_windows", "deployments",
			"deployment_bindings", "deployment_binding_evidence", "acm_slots", "service_apply_journal",
			"host_certificate_choices", "host_pauses", "device_addresses", "device_address_policy", "worker_hosts", "worker_enrolments",
			"worker_bulk_codes", "worker_operations", "worker_observations", "host_roots", "worker_agent_updates",
			"worker_agent_update_policy", "windows_destination_groups", "device_requests", "device_request_proposals",
			"acmes_profiles", "acmes_accounts", "acmes_eab", "acmes_orders", "acmes_authorizations",
			"acmes_challenges", "acmes_enrollment_grants", "acmes_validation_failures", "discovery_claims",
			"scep_profiles", "scep_credentials", "scep_challenges", "scep_requests", "scep_device_proofs",
			"discovery_sources", "discovery_sightings", "discovery_ssh_hosts", "discovery_ssh_files", "discovery_scan_attempts", "discovery_scan_jobs",
			"discovery_imports", "discovery_network_policy", "discovery_policy",
			"discovery_ct_calls", "discovery_ct_cursors", "discovery_ct_entries", "discovery_ct_fallback_cursors",
			"discovery_ct_pacing", "discovery_ct_polls", "discovery_ct_watch_issuances", "discovery_ct_watches",
			"report_provider", "customer_reports", "customer_report_notes", "customer_report_sends",
			"customer_report_files", "customer_report_policy", "customer_report_labels", "system_setups",
			"monitor_policy", "monitored_endpoints", "monitor_observations", "mcp_settings", "mcp_tokens",
			"console_selections":
			return SplitKeepTenant, true
		}
	}
	return 0, false
}
