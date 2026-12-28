package store

// First field is the consumer's primary key (the second binary sort key
// after secret ID). Resolve indirect owners in main, never from caller data.
// The ownership rule separately checks the expected purpose and class.
func retainedReferenceFields(slot string) (string, bool) {
	switch slot {
	case "heartbeat_settings.url_secret_id":
		return `r.id`, true
	case "notification_secrets.secret_id":
		return `r.channel_id,r.field`, true
	case "platform_updates.token_id",
		"sign_in_settings.secret_id", "sign_in_settings.pending_secret_id", "sign_in_settings.tested_secret_id",
		"sign_in_flows.credential_id", "ldap_sign_in.bind_secret_id", "tenant_ldap_sign_in.bind_secret_id":
		return "", true
	case "ca_profiles.account_key_secret_id", "ca_profiles.eab_hmac_secret_id",
		"dns_profiles.credential_secret_id", "secret_stores.credential_secret_id", "discovery_ssh_hosts.key_secret_id", "discovery_sources.ct_token_secret_id", "connection_profiles.auth_secret_id":
		return `r.id`, true
	case "secret_store_credentials.secret_id":
		return `r.store_id`, true
	case "pending_connection_certificates.secret_id":
		return `r.connection_id,(SELECT c.auth_secret_id FROM main.connection_profiles c WHERE c.id=r.connection_id)`, true
	case "acme_orders.key_secret_id":
		return `r.id,r.certificate_id,r.job_id,r.ca_profile_id`, true
	case "versions.key_secret_id":
		return `r.id,r.order_id,r.certificate_id`, true
	case "manual_certificate_requests.key_secret_id":
		return `r.id,r.certificate_id,ifnull(r.version_id,0)`, true
	case "adcs_requests.key_secret_id":
		return `r.job_id,r.ca_profile_id,COALESCE(r.host_id,(SELECT p.host_id FROM main.adcs_profiles p WHERE p.ca_profile_id=r.ca_profile_id)),
			(SELECT c.id FROM main.jobs j JOIN main.certificates c ON c.id=j.subject_id WHERE j.id=r.job_id)`, true
	case "acmes_eab.secret_id":
		return `r.id,r.profile_id,(SELECT p.ca_id FROM main.acmes_profiles p WHERE p.id=r.profile_id)`, true
	case "scep_credentials.secret_id":
		return `r.id,r.kind,r.profile_id,(SELECT p.ca_id FROM main.scep_profiles p WHERE p.id=r.profile_id)`, true
	case "issuing_ca_requests.key_secret_id", "issuing_ca_root_drafts.key_secret_id":
		return `r.ca_profile_id,CASE WHEN typeof(r.generation)='integer' AND r.generation>0 THEN r.generation END`, true
	case "issuing_ca_generations.key_secret_id":
		return `r.id,r.ca_profile_id,CASE WHEN typeof(r.generation)='integer' AND r.generation>0 THEN r.generation END,
			(SELECT p.kind FROM main.issuing_ca_profiles p WHERE p.ca_profile_id=r.ca_profile_id AND p.kind IN ('root','subordinate'))`, true
	case "issuing_ca_versions.key_secret_id":
		return `r.version_id,r.generation_id,(SELECT v.certificate_id FROM main.versions v WHERE v.id=r.version_id)`, true
	case "issuing_ca_crl_failures.key_secret_id":
		return `r.key_secret_id,r.ca_profile_id`, true
	case "issuing_ca_crl_restore_margin.key_secret_id":
		return `r.key_secret_id`, true
	case "worker_operations.password_secret_id":
		return retainedOperationFields, true
	default:
		return "", false
	}
}

// Inspections have no delivery. If there is one, bind its complete consumer
// chain as well as the operation's own host and job. Never use call_key.
// A consumer that was removed or moved since, and a deleted host, are ordinary
// history: their connection is recorded as it is now, 0 for none.
const retainedOperationFields = `r.id,r.host_id,r.job_id,
	(SELECT j.subject_type FROM main.jobs j WHERE j.id=r.job_id AND j.subject_type IN ('worker_host','binding','deployment','certificate')),
	(SELECT j.subject_id FROM main.jobs j WHERE j.id=r.job_id),
	CASE WHEN json_type(r.operation,'$.kind') IS NULL THEN 0
		WHEN json_extract(r.operation,'$.kind') IN ('inventory','import_pfx','bind','read_binding','remove_old',
			'preflight_binding','initialize_binding') THEN json_extract(r.operation,'$.kind') END,
	(SELECT ifnull(h.connection_id,0) FROM main.worker_hosts h WHERE h.id=r.host_id),
	ifnull(r.delivery_id,0),
	CASE WHEN r.delivery_id IS NULL THEN 0 ELSE (SELECT d.consumer_id FROM main.deployments d WHERE d.id=r.delivery_id) END,
	CASE WHEN r.delivery_id IS NULL THEN 0 ELSE (SELECT d.version_id FROM main.deployments d WHERE d.id=r.delivery_id) END,
	CASE WHEN r.delivery_id IS NULL THEN 0 ELSE (SELECT d.certificate_id FROM main.deployments d WHERE d.id=r.delivery_id) END,
	CASE WHEN r.delivery_id IS NULL THEN 0 ELSE (SELECT ifnull(c.connection_profile_id,0) FROM main.deployments d
		JOIN main.consumers c ON c.id=d.consumer_id WHERE d.id=r.delivery_id) END`
