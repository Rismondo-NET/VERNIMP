package workerchan

import (
	"regexp"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

// UnknownReason stands for a reason this server has no name for. What the host
// sent instead is not kept.
const UnknownReason = "unknown"

// DatabaseUnconfirmed says that the files are being delivered and the agent
// still needs the database to confirm them on a new connection.
const DatabaseUnconfirmed = "linux_database_unconfirmed"

// The reason codes an agent reports: WorkerFailureCodes in worker/windows/State.ps1.
// A test keeps the two lists together. The pattern,
// where there is one, is what the detail of that reason has to match, as the
// agent's own log requires.
var reasonDetails = map[string]*regexp.Regexp{
	cause.LocalKeyMissing:                        nil,
	"local_key_unreadable":                       nil,
	"binding_ldaps_restored":                     nil,
	"binding_ldaps_restore_not_serving":          nil,
	"worker_role_consent_required":               nil,
	"binding_ldaps_dc_unavailable":               nil,
	"binding_ldaps_probe_unavailable":            nil,
	"binding_ldaps_store_unavailable":            nil,
	"binding_ldaps_store_empty":                  nil,
	"binding_ldaps_store_ambiguous":              nil,
	"binding_ldaps_selection_uncertain":          nil,
	"binding_ldaps_intent_unsettled":             nil,
	"binding_ldaps_certificate_name":             nil,
	"binding_ldaps_previous_key_missing":         nil,
	"binding_ldaps_store_write_failed":           nil,
	"binding_ldaps_refresh_failed":               nil,
	"binding_ldaps_initialize_pending":           nil,
	"binding_ldaps_initialize_reverted":          nil,
	"binding_ldaps_initialize_recovery_unproven": nil,
	"binding_ldaps_initialize_write_failed":      nil,
	// The agent removed its own NTDS entry, but the place was not shown back
	// as before the setup: changed (entries of others, or port 636 shows
	// something else) or unknown (the probe could not tell).
	"binding_ldaps_initialize_return_unproven": regexp.MustCompile(`^(changed|unknown)$`),
	"binding_initialize_prestate_changed":      nil,
	"binding_initialize_target_unusable":       nil,
	"worker_initialize_consent_required":       nil,
	"binding_winrm_unavailable":                nil,
	"binding_winrm_listener_missing":           nil,
	"binding_winrm_set_failed":                 nil,
	"binding_winrm_shared_port":                nil,
	"binding_iis_ssl_mode_mismatch":            nil,
	"binding_sstp_unavailable":                 nil,
	"binding_sstp_selection_uncertain":         nil,
	"binding_sstp_shared_port":                 nil,
	"binding_sstp_set_failed":                  nil,
	"binding_sstp_http_sys_changed":            nil,
	"binding_rds_module_missing":               nil,
	"binding_rds_role_missing":                 nil,
	"binding_rds_deployment_not_local":         nil,
	"binding_rds_web_shared_port":              nil,
	"binding_rds_set_failed":                   nil,
	"binding_https_role_scope_changed":         nil,
	"binding_http_sys_app_missing":             nil,
	"binding_http_sys_app_reserved":            nil,
	"binding_http_sys_app_set_failed":          nil,
	"binding_http_sys_app_not_applied":         nil,
	"binding_http_sys_app_unsettled":           nil,
	"binding_service_set_failed":               nil,
	"binding_service_blocked":                  serviceNames,
	"binding_service_changed":                  serviceNames,
	"binding_service_unreadable":               serviceNames,
	"binding_service_not_restored":             serviceNames,
	"binding_service_restart_left":             serviceNames,
	"binding_service_stop_refused":             nil,
	"binding_service_unfinished":               nil,
	"binding_service_too_many":                 nil,
	"binding_sql_topology_unknown":             nil,
	"binding_service_restored":                 nil,
	"binding_service_down":                     serviceNames,
	"binding_service_dependents":               serviceNames,
	"binding_service_stop_uncertain":           serviceNames,
	"binding_service_key":                      nil,
	"binding_service_identity":                 nil,
	"binding_service_key_type":                 nil,
	"binding_sql_instance_missing":             nil,
	"binding_sql_clustered":                    nil,
	"binding_service_unbound":                  nil,
	"binding_service_copies_differ":            nil,
	"binding_service_shared_port":              nil,
	"binding_service_settings_changed":         serviceNames,
	"binding_report_server_missing":            nil,
	"binding_management_service_missing":       nil,
	"binding_federation_unavailable":           nil,
	"binding_adfs_not_primary":                 nil,
	"binding_adfs_farm_unreadable":             nil,
	"binding_adfs_farm_differs":                serviceNames,
	"binding_adfs_node_not_ready":              serviceNames,
	"binding_adfs_node_differs":                serviceNames,
	"binding_adfs_key_access":                  serviceNames,
	"binding_adfs_mode_unclear":                federationPlaces,
	"binding_adfs_node_unchanged":              serviceNames,
	"binding_adfs_out_of_time":                 nil,
	"binding_adfs_record_missing":              nil,
	"binding_nps_missing":                      nil,
	"binding_nps_not_running":                  nil,
	"binding_nps_policy_missing":               nil,
	"binding_nps_unsupported":                  nil,
	"binding_nps_unreadable":                   nil,
	"binding_nps_files":                        nil,
	"binding_nps_subject":                      nil,
	"binding_nps_not_applied":                  nil,
	"binding_nps_stopped":                      nil,
	"binding_nps_replaced":                     nil,
	"binding_nps_differs":                      nil,
	"binding_nps_changed":                      nil,
	"binding_nps_held":                         policyDetail,
	"binding_nps_record_missing":               nil,
	"binding_exchange_missing":                 nil,
	"binding_exchange_shell":                   exchangeDetail,
	"binding_exchange_not_used":                nil,
	"binding_exchange_untrusted":               exchangeDetail,
	"binding_exchange_loses":                   exchangeDetail,
	"binding_exchange_moves":                   exchangeDetail,
	"binding_exchange_unclear":                 exchangeDetail,
	"binding_exchange_named":                   exchangeDetail,
	"binding_exchange_internal":                nil,
	"binding_exchange_unexpected":              exchangeDetail,
	"binding_exchange_no_answer":               exchangeDetail,
	"binding_exchange_not_taken":               exchangeDetail,
	"binding_exchange_not_back":                exchangeDetail,
	"binding_exchange_unreadable":              exchangeDetail,
	"binding_exchange_record_missing":          nil,
	"binding_certificate_names":                nil,
	"binding_http_sys_extended_unreadable":     nil,
	"binding_http_sys_extended_changed":        nil,
	"adcs_directory_unavailable":               nil,
	"trust_blocked":                            nil,
	"trust_root_distrusted":                    nil,
	"trust_root_invalid":                       nil,
	"trust_root_not_used":                      nil,
	"trust_root_unfinished":                    nil,
	"trust_root_write_failed":                  nil,
	"dns_worker_module_missing":                nil,
	"dns_worker_read_failed":                   nil,
	"dns_worker_write_unknown":                 nil,
	"dns_worker_zone_refused":                  nil,
	"worker_read_only":                         nil,
	"powershell_logging_active":                nil,
	"import_leaf_selected":                     nil,
	"import_selection_unreadable":              nil,
	"import_leaf_foreign_key":                  nil,
	"import_exchange_leaf":                     nil,
	"binding_http_sys_rdgw":                    nil,
	"binding_http_sys_foreign_owner":           hostAndPort,
	"binding_http_sys_absent_specific_ip":      nil,
	"binding_http_sys_absent_sni":              hostAndPort,
	"binding_http_sys_sni_shadows":             hostAndPort,
	"binding_http_sys_unreadable":              nil,
	"binding_http_sys_rdgw_unconfigured":       nil,
	"binding_http_sys_other_changed":           wildcardEntries,
	"binding_http_sys_other_unverified":        wildcardEntries,
	"binding_iis_write_held":                   addressAndPort,
	"binding_iis_other_changed":                nil,
	"binding_iis_other_unverified":             nil,
	"binding_iis_commit_failed":                nil,
	"binding_iis_tls_flags_unsupported":        regexp.MustCompile(`^disable_[a-z0-9_]{1,32}(\+disable_[a-z0-9_]{1,32}){0,4}$`),
	"binding_certificate_not_delivered":        nil,
	"binding_certificate_validity":             nil,
	"binding_certificate_usage":                nil,
	"binding_shared_iis_endpoint":              nil,
	"binding_failed":                           exceptionType,
	"pfx_failed":                               exceptionType,
	"operation_failed":                         exceptionType,
	"artifact_unavailable":                     nil,
	"binding_certificate_missing_or_ambiguous": nil,
	"binding_clear_requires_operator":          nil,
	"binding_desired_key_missing":              nil,
	"binding_iis_endpoint_invalid":             nil,
	"binding_iis_not_applied":                  nil,
	"binding_invalid_hash":                     nil,
	"binding_other_store":                      nil,
	"binding_place_missing_or_ambiguous":       nil,
	"binding_previous_mismatch":                nil,
	"binding_rdgw_not_configured":              nil,
	"binding_rdgw_set":                         nil,
	"binding_rdp_custom_account":               nil,
	"binding_rdp_key_access_denied":            nil,
	"binding_rdp_key_acl_read_not_found":       nil,
	"binding_rdp_key_acl_write_not_found":      nil,
	"binding_rdp_key_file":                     nil,
	"binding_rdp_key_provider":                 nil,
	"binding_rdp_listener_not_found":           nil,
	"binding_rdp_policy_or_invalid":            nil,
	"binding_readback_mismatch":                nil,
	"binding_role_missing":                     nil,
	"binding_role_missing_or_ambiguous":        nil,
	"binding_role_state_unknown":               nil,
	"binding_site_missing":                     nil,
	"binding_ssl_flags":                        nil,
	"binding_unknown":                          nil,
	"identity_required":                        nil,
	"hold_state_unreadable":                    nil,
	"inventory_certificate_expiry":             nil,
	"inventory_limit":                          nil,
	"lease_expired":                            nil,
	"operation_refused":                        nil,
	"pfx_chain_limit":                          nil,
	"pfx_concurrent_leaf":                      nil,
	"pfx_key_mismatch":                         nil,
	"pfx_missing_leaf":                         nil,
	"pfx_provider_link":                        nil,
	"pfx_store_readback":                       nil,
	"pfx_type":                                 nil,
	"pfx_unexpected_key":                       nil,
	"pfx_unexpected_leaf":                      nil,
	"protocol_content_type":                    nil,
	"protocol_field":                           nil,
	"protocol_ip":                              nil,
	"protocol_missing":                         nil,
	"protocol_object":                          nil,
	"protocol_port":                            nil,
	"protocol_request_size":                    nil,
	"protocol_retry_after":                     nil,
	"protocol_route":                           nil,
	"protocol_size":                            nil,
	"protocol_value":                           nil,
	"protocol_version":                         nil,
	"tls_certificate_missing":                  nil,
	"tls_certificate_name":                     nil,
	"tls_certificate_root":                     nil,
	"tls_certificate_usage":                    nil,
	"tls_certificate_validity":                 nil,
	"transport_not_connected":                  nil,
	"transport_redirect":                       nil,
	"transport_timeout":                        nil,
}

var (
	linuxConfigTestDetail = regexp.MustCompile(`^exit status [1-9][0-9]{0,2}$`)
	hostAndPort           = regexp.MustCompile(`^[a-z0-9.-]{1,253}:[0-9]{1,5}$`)
	wildcardEntries       = regexp.MustCompile(`^(0\.0\.0\.0|\[::\]):[0-9]{1,5}(\+(0\.0\.0\.0|\[::\]):[0-9]{1,5})?$`)
	addressAndPort        = regexp.MustCompile(`^(\*|\[[0-9a-f:.]{2,45}\]|([0-9]{1,3}\.){3}[0-9]{1,3}):[0-9]{1,5}$`)
	// Windows services that ran before a held change and did not run when the
	// agent held it, or servers of an AD FS farm.
	serviceNames = regexp.MustCompile(`^[A-Za-z0-9_.$#-]+(\+[A-Za-z0-9_.$#-]+){0,31}$`)
	// Host names and ports where AD FS has a certificate, each with its SHA-1
	// thumbprint and the day it expires where the agent could read them, and the
	// port that AD FS is set to for user sign-in.
	federationPlaces = regexp.MustCompile(`^[a-z0-9._-]+:[0-9]{1,5}(=[0-9a-f]{40}(=[0-9]{8})?)?(\+[a-z0-9._-]+:[0-9]{1,5}(=[0-9a-f]{40}(=[0-9]{8})?)?){0,7}(\+clientport=[0-9]{1,5})?$`)
	exceptionType    = regexp.MustCompile(`^(System|Microsoft)\.[A-Za-z0-9_.+]{0,170}Exception$`)
)

// policyDetail is the name of a network policy, by the rule of policyName.
var policyDetail = regexp.MustCompile(`^[^\p{Cc}\p{Cf}\p{Co}\p{Zl}\p{Zp}\x{FFFD}]{1,256}$`)

// exchangeDetail names a service of Exchange, an authority or a command, as the
// agent writes it ($script:WorkerExchangeDetail in worker/windows/State.ps1).
var exchangeDetail = regexp.MustCompile(`^[A-Za-z0-9 _.,()*-]{1,256}$`)

// maxReasonDetail bounds what is stored of a detail, whatever its pattern
// allows. A longer one is left out; the log on the host has it in full.
const maxReasonDetail = 2048

// KnownReason reports whether the server has a name for the code.
func KnownReason(code string) bool {
	switch code {
	case "path_not_allowed", "unit_not_allowed", "linux_config_test_failed", "linux_activation_unknown", "linux_activation_failed", "linux_file_set_changed", "linux_first_certificate_is_ca", "linux_previous_files_not_restorable", "linux_password_unavailable",
		"linux_file_owner_not_allowed", "linux_chain_not_allowed", "linux_container_not_ready", "linux_certificate_not_seen", DatabaseUnconfirmed, "linux_database_needs_attention",
		cause.TrustPermissionOff, cause.TrustUnsupported, cause.TrustRecordUnclear:
		return true
	}
	_, ok := reasonDetails[code]
	return ok
}

// normalized is what is stored of a failed report: codes from the list, any
// other as "unknown", and a detail only if it is what that code allows.
func (f FailureReason) normalized() FailureReason {
	if f.Reason == "" {
		return f
	}
	if !KnownReason(f.Reason) {
		f.Reason = UnknownReason
	}
	pattern := reasonDetails[f.Reason]
	if f.Reason == "linux_config_test_failed" {
		pattern = linuxConfigTestDetail
	}
	if pattern == nil || len(f.Detail) > maxReasonDetail || !pattern.MatchString(f.Detail) {
		f.Detail = ""
	}
	f.Also = slices.Clone(f.Also)
	for i, code := range f.Also {
		if !KnownReason(code) {
			f.Also[i] = UnknownReason
		}
	}
	return f
}
