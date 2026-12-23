package cause

// WorkerBindSideEffect: the write is in place, and the host that made it
// reported it failed afterwards. The evidence carries the host's own code.
const WorkerBindSideEffect = "worker_bind_written_with_side_effect"

// WorkerRefusedByHost: the host refused a change for a reason it names. Nothing
// was written.
const WorkerRefusedByHost = "worker_refused_by_host"

const (
	HostSuspended        = "host_suspended_after_restore"
	HostIdentityExpired  = "host_identity_expired"
	HostIdentityExpiring = "host_identity_expiring"
	HostRevoked          = "host_revoked"
	HostInspectOnly      = "host_inspect_only"
	WorkerBindingShared  = "worker_binding_shared"
	IISPayloadRequired   = "binding_iis_payload_required"
	WorkerReportedExpiry = "worker_reported_expiry"
	GatewayRestartNeeded = "rdgw_restart_may_be_needed"
	WorkerImportRefused  = "worker_import_not_completed"
	WorkerBindRefused    = "worker_bind_not_completed"
)

// HTTPSysAppPayloadRequired: the host's agent does not know this binding kind yet.
const HTTPSysAppPayloadRequired = "binding_http_sys_app_payload_required"

const (
	// ServiceTargetPayloadRequired is the same for the services with a
	// certificate selection of their own.
	ServiceTargetPayloadRequired = "binding_service_payload_required"
	// ServiceKeyType: the service cannot use the key of the certificate. The
	// server says it at a pairing, the agent for an installed key.
	ServiceKeyType = "binding_service_key_type"
	// ServiceRestartNeeded: the service has the new selection and reads it
	// only when it starts.
	ServiceRestartNeeded = "service_restart_needed"
)

func init() {
	registerFixedSentences(map[string]string{
		HTTPSysAppPayloadRequired: "Certificates of other HTTP.sys applications require Windows worker payload 1.1.40 or later. Update the agent and wait for the host to poll before retrying.",

		ServiceTargetPayloadRequired: "This Windows service requires Windows worker payload 1.1.41 or later. Update the agent and wait for the host to poll before retrying.",

		HostSuspended:       "The restore suspended this worker; an administrator must compare its key fingerprint and reinstate it.",
		HostIdentityExpired: "Deliveries are waiting because the worker identity expired; enroll and confirm the host again.",
		HostRevoked:         "The worker was revoked; deliveries are parked until an approved host is available.",
		HostInspectOnly:     "This host is in inspect-only mode; an administrator can switch it to delivery.",
		WorkerBindingShared: "This IIS binding shares its HTTP.sys certificate with another binding; changing it would affect both. VERNIMP did not change it further.",
		IISPayloadRequired:  "The selected IIS binding mode requires Windows worker payload 1.1.23 or later. Update the payload and wait for the host to poll before retrying.",
	})
	registerSentences(map[string]func(Cause, bool) string{
		HostIdentityExpiring: func(c Cause, _ bool) string {
			return "The agent has not renewed its identity, which expires on " + text(c.Evidence, "notAfter") + ". After that it cannot connect and the host has to enroll and be confirmed again."
		},
		WorkerImportRefused: func(c Cause, _ bool) string {
			return "The worker reported that import did not complete; check local read-only mode, artifact availability and the Windows certificate store before retrying." + hostReported(c.Evidence)
		},
		WorkerReportedExpiry: func(c Cause, _ bool) string {
			ev := c.Evidence
			return "The worker reported that the previous certificate expired on " + text(ev, "notAfter") + "; the server has no expiry of its own and did not restore it."
		},
		WorkerBindRefused: func(c Cause, _ bool) string {
			ev := c.Evidence
			if restore, _ := ev["restore"].(bool); restore {
				return "The worker could not restore the previous certificate. Check the current selection and the previous certificate's key before retrying." + hostReported(ev)
			}
			return "The worker reported that binding did not complete; check local read-only mode, whether the agent imported the certificate, shared endpoints and the actual previous selection before retrying." + hostReported(ev)
		},
		WorkerBindSideEffect: func(c Cause, _ bool) string {
			ev := c.Evidence
			return sideEffectSentence(ev)
		},
		WorkerRefusedByHost: func(c Cause, _ bool) string {
			ev := c.Evidence
			return refusalSentence(ev)
		},
		ServiceRestartNeeded: func(Cause, bool) string {
			return "The new certificate is selected, and the service still serves the previous one. It reads the selection only when it starts. Restart the service at a suitable time, then retry the check. To let the agent restart it on the next delivery, allow the restart under Windows service roles of the host."
		},
		GatewayRestartNeeded: func(c Cause, _ bool) string {
			ev := c.Evidence
			at := endpointSuffix(ev)
			return "The gateway reports the new selection but still serves the previous certificate" + at + "; a gateway service restart in a maintenance window may be needed."
		},
	})
}

// The refusals of the agent: what it refused and what to do about it.
var hostRefusals = map[string]struct{ what, next string }{
	"path_not_allowed":                    {"a certificate path is outside the Linux host's configured scope or cannot be opened safely", "Check the path and its parent permissions on the host."},
	"unit_not_allowed":                    {"the service unit or profile is outside the Linux host's configured scope", "Check the configured unit and profile on the host."},
	"linux_config_test_failed":            {"the Linux service configuration test failed and the previous files were restored", "Run the service's configuration test on the host and correct its configuration before retrying."},
	"linux_activation_failed":             {"the service did not reload, restart or keep running, so the agent restored the previous files and tried to activate them again", "Check the service's journal on the host and correct the cause before retrying."},
	"linux_container_not_ready":           {"the container is not ready for a restart, so the agent restored the previous files and did not restart it", "Run sudo journalctl -u 'vernimp-config-test@*' -n 20 on the host. It names the cause: another container under the same name, a container that does not run, or files that it does not read from a bind mount."},
	"linux_file_set_changed":              {"the Linux certificate files do not match the previous selection or the agent's delivery record", "Review the current files and previous delivery on the host."},
	"linux_file_owner_not_allowed":        {"a file owner or group is outside the Linux host's delivery scope", "Check the file's numeric UID and GID against the binding and the host's scope."},
	"linux_chain_not_allowed":             {"the certificate chain is unsuitable for delivery to the Linux host", "Check that the chain contains only the issuing intermediates, in order, and leave the root out."},
	"linux_password_unavailable":          {"the host's PKCS#12 password is unavailable", "Check the password reference on this host's binding."},
	"worker_read_only":                    {"the host is set to read-only, so it imports and binds nothing", "A host administrator turns delivery on by running the installer again with -EnableDelivery; then retry."},
	"powershell_logging_active":           {"PowerShell Module Logging or Transcription is on there, or whether it is cannot be read", "Turn it off for that host by policy, or leave the host read-only; then retry."},
	"import_leaf_foreign_key":             {"the certificate is already installed with a key VERNIMP did not deliver", "Check what uses it and remove it on the host, or deliver a new certificate."},
	"import_leaf_selected":                {"the RDP listener or RD Gateway uses the installed certificate, and importing would replace its key", "Select another certificate there by hand, then retry."},
	"adcs_directory_unavailable":          {"the agent could not read the certificate authorities in Active Directory", "Check that the computer is joined to the domain and reaches a domain controller, then detect again. You can also enter the CA and the template name."},
	"import_selection_unreadable":         {"the RDP listener or RD Gateway selection cannot be read, so whether the installed certificate is in use is unknown", "Check those roles on the host, then retry."},
	"binding_http_sys_rdgw":               {"RD Gateway uses this HTTPS port, so it is not bound through IIS", "Set the gateway's certificate with an rdgw binding."},
	"binding_http_sys_foreign_owner":      {"the HTTP.sys entry of this endpoint belongs to another application than IIS", "Find its owner with netsh http show sslcert; deliver to that application, or move the IIS binding to another port."},
	"binding_http_sys_absent_specific_ip": {"this address has no HTTP.sys entry yet, and creating one would take precedence over other users of the port", "Assign the first certificate by hand, then retry."},
	"binding_http_sys_absent_sni":         {"HTTP.sys has no entry for this host name and port", "Check what else uses the port and assign the first certificate by hand, then retry."},
	"binding_http_sys_sni_shadows":        {"another application owns the 0.0.0.0 or [::] entry of this port, and clients that send this host name would get the IIS certificate instead", "Check netsh http show sslcert; this host name cannot be delivered on that port while that entry exists."},
	"binding_http_sys_unreadable":         {"the HTTP.sys entry or the RD Gateway configuration cannot be read", "Check both on the host, then retry."},
	"binding_http_sys_rdgw_unconfigured":  {"RD Gateway is installed but not configured, so an IIS binding on its port (443 unless changed) is refused", "Configure the gateway and set its certificate with an rdgw binding, or remove the role and retry."},
	"binding_iis_write_held":              {"an earlier write to this address and port did not pass its checks and is on hold", "On the host, check netsh http show sslcert and the IIS bindings, release the hold with Clear-WorkerHold.ps1, then retry."},
	"binding_iis_tls_flags_unsupported":   {"the IIS binding has TLS settings that this delivery cannot keep", "Assign the first certificate in IIS by hand, then deliver again. An agent before 1.1.40 refuses every binding with these settings. Update it first."},
	"binding_certificate_not_delivered":   {"the certificate was not delivered by this worker, or its key link has changed", "Deliver the certificate again; if it was installed by hand, remove it first."},
	"binding_certificate_validity":        {"the certificate is not valid at the host's time", "Check the host's clock and the certificate's dates, then retry."},
	"binding_certificate_usage":           {"the certificate is not usable for server authentication", "Issue a certificate for server authentication."},
	"binding_shared_iis_endpoint":         {"another IIS binding shares this HTTP.sys entry, so the change would also change it", "Give the binding its own address, port or SNI host name, or assign the certificate by hand."},

	"binding_http_sys_extended_unreadable": {"extended settings of an HTTP.sys registration on this port, such as HTTP/2 limits, cannot be read, so whether a change keeps them cannot be checked", "Check netsh http show sslcert on the host, then retry or assign the certificate by hand."},
}

// IsHostRefusal reports whether the code is a refusal with words of its own.
func IsHostRefusal(code string) bool {
	_, ok := hostRefusals[code]
	return ok
}

func refusalSentence(ev map[string]any) string {
	code := text(ev, "hostReason")
	refusal, ok := hostRefusals[code]
	if !ok {
		return "The host refused the change (" + code + ")."
	}
	s := "The host refused the change: " + refusal.what + " (" + code + detailOf(ev) + ")."
	if restore, _ := ev["restore"].(bool); restore {
		s = "The previous certificate was not restored: " + refusal.what + " (" + code + detailOf(ev) + ")."
	}
	s += " " + refusal.next
	if held, _ := ev["held"].(bool); held && code != "binding_iis_write_held" {
		s += heldWords
	}
	return s
}

func detailOf(ev map[string]any) string {
	if d := text(ev, "hostDetail"); d != "" {
		return ", " + d
	}
	return ""
}

const heldWords = " The host holds further IIS writes to this address and port until its administrator releases the hold on the host."

// The agent's other reason codes that have words here; any other is shown as its code.
var hostReasons = map[string]string{
	"linux_activation_unknown":          "the Linux agent could not establish whether service activation completed. Check the file transaction and service state on the host",
	"binding_http_sys_other_changed":    "another HTTP.sys entry of the port changed too",
	"binding_http_sys_other_unverified": "another HTTP.sys entry of the port could not be read back",
	"binding_iis_other_changed":         "something else in the IIS configuration changed too",
	"binding_iis_other_unverified":      "the IIS configuration could not be read back",
	"binding_iis_commit_failed":         "the IIS certificate write failed, and part of the change may have been written",
	"binding_iis_not_applied":           "IIS and HTTP.sys did not confirm the requested certificate selection",
	"binding_http_sys_extended_changed": "extended settings of an HTTP.sys entry on the port are different or could not be read back",
	"hold_state_unreadable":             "the agent could not read holds.json to check IIS write holds",
}

func hostReason(code string) string {
	if refusal, ok := hostRefusals[code]; ok {
		return refusal.what + " (" + code + ")"
	}
	if words := hostReasons[code]; words != "" {
		return words + " (" + code + ")"
	}
	return code
}

// hostReported is what the host said about a failed bind, as sentences to follow
// another one; empty when it said nothing.
func hostReported(ev map[string]any) string {
	code := text(ev, "hostReason")
	if code == "" {
		return ""
	}
	s := " The host's reason: " + hostReason(code)
	if d := text(ev, "hostDetail"); d != "" {
		s += " [" + d + "]"
	}
	if also, ok := ev["hostAlso"].([]string); ok {
		for _, c := range also {
			s += "; " + hostReason(c)
		}
	} else if also, ok := ev["hostAlso"].([]any); ok { // read back from the store
		for _, c := range also {
			if name, ok := c.(string); ok {
				s += "; " + hostReason(name)
			}
		}
	}
	s += "."
	if held, _ := ev["held"].(bool); held {
		s += heldWords
	}
	return s
}

func sideEffectSentence(ev map[string]any) string {
	s := "The certificate was written, but the host then reported a side effect or a failed check, so this does not count as delivered."
	if restore, _ := ev["restore"].(bool); restore {
		s = "The previous certificate was written back, but the host then reported a side effect or a failed check."
	}
	return s + " Nothing was undone: check worker.log on that host, and for IIS netsh http show sslcert, before retrying." + hostReported(ev)
}
