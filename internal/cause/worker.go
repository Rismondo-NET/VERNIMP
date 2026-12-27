package cause

import "regexp"

// WorkerBindSideEffect: the write is in place, and the host that made it
// reported it failed afterwards. The evidence carries the host's own code.
const WorkerBindSideEffect = "worker_bind_written_with_side_effect"

// NetworkPolicyServerStopped: the certificate is selected, but the service that
// should use it does not run.
const NetworkPolicyServerStopped = "binding_nps_stopped"

// NetworkPolicyServerNotRunning: the service does not run, so what a policy has
// is neither confirmed nor changed.
const NetworkPolicyServerNotRunning = "binding_nps_not_running"

// NetworkPolicyServerReplaced: the change was made, and the policy has another
// certificate since.
const NetworkPolicyServerReplaced = "binding_nps_replaced"

// BindingReplaced: the agent reported the change done, and the place of a
// service has another certificate since. Somebody changed it, often back to the
// former one on purpose, so the same attempt does not write it again.
const BindingReplaced = "binding_replaced"

// SaysWritten reports whether the cause means that the write is in place, though
// the host reported it failed. A reason of a host among them says itself what is
// left to do, so it replaces the general cause.
func SaysWritten(code string) bool {
	return code == WorkerBindSideEffect || code == NetworkPolicyServerStopped
}

// WorkerRefusedByHost: the host refused a change for a reason it names. Nothing
// was written.
const WorkerRefusedByHost = "worker_refused_by_host"

const (
	HostSuspended        = "host_suspended_after_restore"
	HostIdentityExpired  = "host_identity_expired"
	HostIdentityExpiring = "host_identity_expiring"
	HostIdentityCopied   = "host_identity_copied"
	HostIdentityReturned = "host_identity_returned"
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
	// FederationNodeNotReady: another server of an AD FS farm has no copy of the
	// certificate yet. The delivery waits for it.
	FederationNodeNotReady = "binding_adfs_node_not_ready"
	// FederationFarmUnreadable: a server of the farm does not answer.
	FederationFarmUnreadable = "binding_adfs_farm_unreadable"
	// federationModeUnclear: which command changes the farm is not certain. Its
	// detail names places, not servers.
	federationModeUnclear = "binding_adfs_mode_unclear"
	// FederationHostMissing: the list of farm servers does not name the host of
	// the binding. FederationNodeRestricted: it names an enrolled one that may
	// not be changed through that host. Only the server says these.
	FederationHostMissing    = "binding_adfs_host_missing"
	FederationNodeRestricted = "binding_adfs_node_restricted"
	// FederationNodeShortName: a host is enrolled with a name without its domain
	// that is the first label of a farm server, so it can be that server.
	FederationNodeShortName = "binding_adfs_node_short_name"
	// ServiceRestartNeeded: the service has the new selection and reads it
	// only when it starts.
	ServiceRestartNeeded = "service_restart_needed"
	// LocalKeyMissing: the computer that made the key of a version has lost it.
	LocalKeyMissing = "local_key_missing"
	// ExchangeElsewhere: every port on the computer presents the new certificate,
	// and the address that VERNIMP checks still the previous one.
	ExchangeElsewhere = "exchange_elsewhere"
)

func init() {
	registerFixedSentences(map[string]string{
		HTTPSysAppPayloadRequired: "Certificates of other HTTP.sys applications require Windows worker payload 1.1.40 or later. Update the agent and wait for the computer to poll before retrying.",

		ServiceTargetPayloadRequired: "This Windows service requires a newer Windows worker payload: 1.1.48 or later for the mail services of Exchange, 1.1.46 or later for Network Policy Server, 1.1.43 or later for AD FS, 1.1.41 or later for the others. Update the agent and wait for the computer to poll before retrying.",

		HostSuspended:       "The restore paused this computer. An administrator must compare its key fingerprint and resume it.",
		HostRevoked:         "The computer was removed. Deliveries to it are parked until an approved computer is available.",
		HostInspectOnly:     "This computer is in inspect-only mode; an administrator can switch it to delivery.",
		WorkerBindingShared: "This IIS binding shares its HTTP.sys certificate with another binding; changing it would affect both. VERNIMP did not change it further.",
		IISPayloadRequired:  "The selected IIS binding mode requires Windows worker payload 1.1.23 or later. Update the payload and wait for the computer to poll before retrying.",
	})
	registerSentences(map[string]func(Cause, bool) string{
		HostIdentityExpired: func(c Cause, _ bool) string {
			switch c.Evidence["recovery"] {
			case "setup":
				return "Deliveries wait because the identity of the agent on this computer has expired. As far as this server knows, this version of the agent cannot get a new one. Run the current setup on the computer. It updates the agent and keeps its key."
			case "reinstate":
				return "Deliveries wait because the identity of the agent on this computer expired more than 30 days ago. An administrator has to compare and resume the computer."
			}
			return "Deliveries wait because the identity of the agent on this computer has expired. The agent gets a new one by itself when it reaches this server within 30 days; after that an administrator has to compare and resume it."
		},
		// Which of the two is the host is not known here: whichever renewed first goes on.
		HostIdentityCopied: func(c Cause, _ bool) string {
			return "Two computers use one key, both from the address " + text(c.Evidence, "address") + ". One goes on, the other showed an older identity and gets nothing. Find out which one is the right one."
		},
		HostIdentityReturned: func(c Cause, _ bool) string {
			return "This computer came back from " + text(c.Evidence, "address") + " and got a new identity, " + text(c.Evidence, "ended") + " after its last one had ended. If nobody brought this computer back, remove it."
		},
		HostIdentityExpiring: func(c Cause, _ bool) string {
			if c.Evidence["recovery"] == "setup" {
				return "The agent has not renewed its identity, which expires on " + text(c.Evidence, "notAfter") + ". As far as this server knows, this version of the agent cannot get a new one after that. Update the agent before that date."
			}
			return "The agent has not renewed its identity, which expires on " + text(c.Evidence, "notAfter") + ". If the agent stays away for 30 days after that, an administrator has to compare and resume it."
		},
		FederationHostMissing: func(c Cause, _ bool) string {
			return "The list of AD FS servers does not contain this computer, " + text(c.Evidence, "enrolledHost") + ". Name every server of the farm with its complete DNS name, this one included. If this computer joined with a short name, let it join again with its complete one."
		},
		FederationNodeRestricted: func(c Cause, _ bool) string {
			return farmNotRestored(c.Evidence) + "The primary AD FS server changes every server of the farm, and these may not be changed through it: " + text(c.Evidence, "servers") + ". Such a server is in inspect-only mode, suspended or blocks deliveries itself, or it is a production server and this computer is not. Change that on the page of that computer before retrying."
		},
		FederationNodeShortName: func(c Cause, _ bool) string {
			return farmNotRestored(c.Evidence) + "A computer joined with a short name that matches a server of the AD FS farm: " + text(c.Evidence, "servers") + ". VERNIMP cannot tell whether it is that server, so its settings may be passed over. Let that computer join again with its complete DNS name before retrying, or remove it if it no longer exists."
		},
		LocalKeyMissing: func(c Cause, _ bool) string {
			what, where := "The key for this version", text(c.Evidence, "computer")
			if n := text(c.Evidence, "version"); n != "" {
				what = "The key for version " + n
			}
			if where == "" {
				where = "the computer"
			}
			return what + " is no longer on " + where + ". Renew the certificate."
		},
		WorkerImportRefused: func(c Cause, _ bool) string {
			return "The agent reported that import did not complete; check local read-only mode, artifact availability and the Windows certificate store before retrying." + hostReported(c.Evidence)
		},
		WorkerReportedExpiry: func(c Cause, _ bool) string {
			ev := c.Evidence
			return "The agent reported that the previous certificate expired on " + text(ev, "notAfter") + "; the server has no expiry of its own and did not restore it."
		},
		WorkerBindRefused: func(c Cause, _ bool) string {
			ev := c.Evidence
			if restore, _ := ev["restore"].(bool); restore {
				return "The agent could not restore the previous certificate. Check the current selection and the previous certificate's key before retrying." + hostReported(ev)
			}
			return "The agent reported that it could not select the certificate; check local read-only mode, whether the agent imported the certificate, shared addresses and the actual previous selection before retrying." + hostReported(ev)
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
			return "The new certificate is selected, and the service still serves the previous one. It reads the selection only when it starts. Restart the service at a suitable time, then retry the check. To let the agent restart it on the next delivery, allow the restart under Windows service roles of the computer."
		},
		ExchangeElsewhere: func(Cause, bool) string {
			return "The mail services of Exchange present the new certificate on the computer itself, but the address that VERNIMP checks still presents the previous one. Another server or a load balancer answers there. Correct the address of the place, then retry the check."
		},
		GatewayRestartNeeded: func(c Cause, _ bool) string {
			ev := c.Evidence
			at := endpointSuffix(ev)
			return "The gateway reports the new selection but still serves the previous certificate" + at + "; a gateway service restart in a maintenance window may be needed."
		},
	})
}

// farmNotRestored begins the refusal of a rollback. The servers were read just
// before it, and all of them had the certificate of the delivery.
func farmNotRestored(evidence map[string]any) string {
	if restore, _ := evidence["restore"].(bool); restore {
		return "The previous certificate was not put back. Every server of the AD FS farm still uses the new one. "
	}
	return ""
}

// The refusals of the agent: what it refused and what to do about it.
var hostRefusals = map[string]struct{ what, next string }{
	"path_not_allowed":                    {"a certificate path is outside the Linux computer's configured scope or cannot be opened safely", "Check the path and its parent permissions on the computer."},
	"unit_not_allowed":                    {"the service unit or profile is outside the Linux computer's configured scope", "Check the configured unit and profile on the computer."},
	"linux_config_test_failed":            {"the Linux service configuration test failed and the previous files were restored", "Run the service's configuration test on the computer and correct its configuration before retrying."},
	"linux_activation_failed":             {"the service did not accept the new files or did not keep running, so the agent restored the previous files", "Check the service's journal and correct the cause before retrying. For MySQL and MariaDB, the database rejected the reload. The agent sent no second reload. Run sudo journalctl -u vernimp-agent.service -n 20 on the computer."},
	"linux_container_not_ready":           {"the container is not ready for a restart, so the agent restored the previous files and did not restart it", "Run sudo journalctl -u 'vernimp-config-test@*' -n 20 on the computer. It names the cause: another container under the same name, a container that does not run, or files that it does not read from a bind mount."},
	"linux_certificate_not_seen":          {"the agent could not confirm the database certificate, key or running file paths, so nothing was changed", "Check that the database runs, that ssl_cert and ssl_key name these files and that the key matches. Check the socket login with sudo vernimp-agent allow --service mysql --unit UNIT --database-account ACCOUNT using the account shown by sudo vernimp-agent status."},
	"linux_database_unconfirmed":          {"the database delivery is not confirmed", "The agent checks again on delivery polls. Check the database, its file paths and the account in sudo vernimp-agent status. See sudo journalctl -u vernimp-agent.service -n 20 on the computer."},
	"linux_database_needs_attention":      {"the agent needs help to finish the database delivery", "Run sudo vernimp-agent diagnostics. Check the files, permissions and running database settings. If automatic retries ended, load the delivered files as a database administrator, then retry the delivery."},
	"linux_file_set_changed":              {"the Linux certificate files do not match the previous selection or the agent's delivery record", "Review the current files and previous delivery on the computer."},
	"linux_first_certificate_is_ca":       {"the first certificate in the file at this place is a CA, so the agent does not replace it", "Put the certificate of the service first in the file. A self-signed certificate that is marked as a CA is replaced only if it is alone in the file, is not marked for signing certificates or revocation lists and its private key is at the same place."},
	"linux_previous_files_not_restorable": {"a rollback could not put the current files back, so it changed nothing", "Correct the files at this place on the computer, then retry. There must be a private key beside the certificate that belongs to it. The key needs mode 0600, 0640, 0400 or 0440, and the account of the service must be able to read both files."},
	"linux_file_owner_not_allowed":        {"the file permissions are outside the computer's scope or would prevent the service from reading the files", "Check the owner, group and mode against the allowed directory and service account. For MySQL and MariaDB, sudo journalctl -u vernimp-agent.service -n 20 names an unreadable file."},
	"linux_chain_not_allowed":             {"the certificate chain is unsuitable for delivery to the Linux computer", "Check that the chain contains only the issuing intermediates, in order, and leave the root out."},
	"local_key_unreadable":                {"the agent cannot read the record or private key for this certificate", "On Windows, check the agent's state folder and SYSTEM access to its CNG keys. On Linux, check that the files in /var/lib/vernimp-agent belong to root and have mode 0600. Retry after repair. If the key cannot be restored, renew the certificate."},
	"linux_password_unavailable":          {"the computer's PKCS#12 password is unavailable", "Check the password reference on this computer's place."},
	"worker_read_only":                    {"the computer is set to read-only, so it imports and binds nothing", "An administrator of the computer turns delivery on by running the installer again with -EnableDelivery; then retry."},
	"powershell_logging_active":           {"PowerShell Module Logging or Transcription is on there, or whether it is cannot be read", "Turn it off for that computer by policy, or leave the computer read-only; then retry."},
	"import_exchange_leaf":                {"the certificate is already in the certificate store, but without its private key. With the key, Exchange would use it at once, before anything is checked", "Remove it from the store, then deliver again."},
	"import_leaf_foreign_key":             {"the certificate is already installed with a key VERNIMP did not deliver", "Check what uses it and remove it on the computer, or deliver a new certificate."},
	"import_leaf_selected":                {"the RDP listener or RD Gateway uses the installed certificate, and importing would replace its key", "Select another certificate there by hand, then retry."},
	"adcs_directory_unavailable":          {"the agent could not read the certificate authorities in Active Directory", "Check that the computer is joined to the domain and reaches a domain controller, then detect again. You can also enter the CA and the template name."},
	"import_selection_unreadable":         {"the RDP listener or RD Gateway selection cannot be read, so whether the installed certificate is in use is unknown", "Check those roles on the computer, then retry."},
	"binding_http_sys_rdgw":               {"RD Gateway uses this HTTPS port, so it is not bound through IIS", "Set the gateway's certificate with an RD Gateway place."},
	"binding_http_sys_foreign_owner":      {"the HTTP.sys entry of this endpoint belongs to another application than IIS", "Find its owner with netsh http show sslcert; deliver to that application, or move the IIS binding to another port."},
	"binding_http_sys_absent_specific_ip": {"this address has no HTTP.sys entry yet, and creating one would take precedence over other users of the port", "Assign the first certificate by hand, then retry."},
	"binding_http_sys_absent_sni":         {"HTTP.sys has no entry for this host name and port", "Check what else uses the port and assign the first certificate by hand, then retry."},
	"binding_http_sys_sni_shadows":        {"another application owns the 0.0.0.0 or [::] entry of this port, and clients that send this host name would get the IIS certificate instead", "Check netsh http show sslcert; this host name cannot be delivered on that port while that entry exists."},
	"binding_http_sys_unreadable":         {"the HTTP.sys entry or the RD Gateway configuration cannot be read", "Check both on the computer, then retry."},
	"binding_http_sys_rdgw_unconfigured":  {"RD Gateway is installed but not configured, so an IIS binding on its port (443 unless changed) is refused", "Configure the gateway and set its certificate with an RD Gateway place, or remove the role and retry."},
	"binding_iis_write_held":              {"an earlier write to this address and port did not pass its checks and is on hold", "On the computer, check netsh http show sslcert and the IIS bindings. Release the hold there, then retry. To release it, run in an elevated console: " + HostScript("Clear-WorkerHold")},
	"binding_iis_tls_flags_unsupported":   {"the IIS binding has TLS settings that this delivery cannot keep", "Assign the first certificate in IIS by hand, then deliver again. An agent before 1.1.40 refuses every binding with these settings. Update it first."},
	"binding_certificate_not_delivered":   {"the certificate was not delivered by this agent, or its key link has changed", "Deliver the certificate again; if it was installed by hand, remove it first."},
	"binding_certificate_validity":        {"the certificate is not valid at the computer's time", "Check the computer's clock and the certificate's dates, then retry."},
	"binding_certificate_usage":           {"the certificate is not usable for server authentication", "Issue a certificate for server authentication."},
	"binding_shared_iis_endpoint":         {"another IIS binding uses the same HTTP.sys entry, or its address has no entry of its own, so the change would also change its certificate", "On the computer, compare the IIS bindings with netsh http show sslcert. If a binding with an address has no entry, select its certificate in IIS once, then retry. Otherwise give the place its own address, port or SNI host name. An agent before 1.1.46 refuses every site that answers on all addresses and on 127.0.0.1 at the same port. Update it first."},

	"binding_http_sys_extended_unreadable": {"extended settings of an HTTP.sys registration on this port, such as HTTP/2 limits, cannot be read, so whether a change keeps them cannot be checked", "Check netsh http show sslcert on the computer, then retry or assign the certificate by hand."},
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
		return "The computer refused the change (" + code + ")."
	}
	s := "The computer refused the change: " + refusal.what + " (" + code + detailOf(ev) + ")."
	if restore, _ := ev["restore"].(bool); restore {
		s = "The previous certificate was not restored: " + refusal.what + " (" + code + detailOf(ev) + ")."
	}
	s += " " + refusal.next
	if held, _ := ev["held"].(bool); held && code != "binding_iis_write_held" {
		s += heldWords
	}
	return s
}

// placeFacts is what the agent read about a place of AD FS. The console shows it
// beside the place; a sentence names the place alone.
var placeFacts = regexp.MustCompile(`=[0-9a-f]{40}(=[0-9]{8})?|\+clientport=[0-9]{1,5}$`)

func namesOf(ev map[string]any) string {
	return placeFacts.ReplaceAllString(text(ev, "hostDetail"), "")
}

func detailOf(ev map[string]any) string {
	if d := namesOf(ev); d != "" {
		return ", " + d
	}
	return ""
}

const heldWords = " The computer holds further IIS writes to this address and port until its administrator releases the hold on the computer."

// The agent's other reason codes that have words here; any other is shown as its code.
var hostReasons = map[string]string{
	"linux_activation_unknown":          "the Linux agent could not establish whether service activation completed. Check the file transaction and service state on the computer",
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
	s := " The computer's reason: " + hostReason(code)
	if d := namesOf(ev); d != "" {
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
	s := "The certificate was written, but the computer then reported a side effect or a failed check, so this does not count as delivered."
	if restore, _ := ev["restore"].(bool); restore {
		s = "The previous certificate was written back, but the computer then reported a side effect or a failed check."
	}
	return s + " Nothing was undone: check worker.log on that computer, and for IIS netsh http show sslcert, before retrying." + hostReported(ev)
}
