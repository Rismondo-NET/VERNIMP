package cause

import "strings"

// Codes carried by Windows worker operation reports.
const (
	AgentArtifactUnavailable                  = "artifact_unavailable"
	AgentBindingCertificateMissingOrAmbiguous = "binding_certificate_missing_or_ambiguous"
	AgentBindingClearRequiresOperator         = "binding_clear_requires_operator"
	AgentBindingDesiredKeyMissing             = "binding_desired_key_missing"
	AgentBindingIISEndpointInvalid            = "binding_iis_endpoint_invalid"
	AgentBindingIISNotApplied                 = "binding_iis_not_applied"
	AgentBindingInvalidHash                   = "binding_invalid_hash"
	AgentBindingOtherStore                    = "binding_other_store"
	AgentBindingPlaceMissingOrAmbiguous       = "binding_place_missing_or_ambiguous"
	AgentBindingPreviousMismatch              = "binding_previous_mismatch"
	AgentBindingRDPCustomAccount              = "binding_rdp_custom_account"
	AgentBindingRDPKeyAccessDenied            = "binding_rdp_key_access_denied"
	AgentBindingRDPKeyACLReadNotFound         = "binding_rdp_key_acl_read_not_found"
	AgentBindingRDPKeyACLWriteNotFound        = "binding_rdp_key_acl_write_not_found"
	AgentBindingRDPKeyFile                    = "binding_rdp_key_file"
	AgentBindingRDPKeyProvider                = "binding_rdp_key_provider"
	AgentBindingRDPListenerNotFound           = "binding_rdp_listener_not_found"
	AgentBindingRDPPolicyOrInvalid            = "binding_rdp_policy_or_invalid"
	AgentBindingRDGWNotConfigured             = "binding_rdgw_not_configured"
	AgentBindingRDGWSet                       = "binding_rdgw_set"
	AgentBindingReadbackMismatch              = "binding_readback_mismatch"
	AgentBindingRoleMissing                   = "binding_role_missing"
	AgentBindingRoleMissingOrAmbiguous        = "binding_role_missing_or_ambiguous"
	AgentBindingRoleStateUnknown              = "binding_role_state_unknown"
	AgentBindingSiteMissing                   = "binding_site_missing"
	AgentBindingSSLFlags                      = "binding_ssl_flags"
	AgentBindingUnknown                       = "binding_unknown"
	AgentHoldStateUnreadable                  = "hold_state_unreadable"
	AgentIdentityRequired                     = "identity_required"
	AgentInventoryCertificateExpiry           = "inventory_certificate_expiry"
	AgentInventoryLimit                       = "inventory_limit"
	AgentLeaseExpired                         = "lease_expired"
	AgentOperationRefused                     = "operation_refused"
	AgentPFXChainLimit                        = "pfx_chain_limit"
	AgentPFXConcurrentLeaf                    = "pfx_concurrent_leaf"
	AgentPFXKeyMismatch                       = "pfx_key_mismatch"
	AgentPFXMissingLeaf                       = "pfx_missing_leaf"
	AgentPFXProviderLink                      = "pfx_provider_link"
	AgentPFXStoreReadback                     = "pfx_store_readback"
	AgentPFXType                              = "pfx_type"
	AgentPFXUnexpectedKey                     = "pfx_unexpected_key"
	AgentPFXUnexpectedLeaf                    = "pfx_unexpected_leaf"
	AgentProtocolContentType                  = "protocol_content_type"
	AgentProtocolField                        = "protocol_field"
	AgentProtocolIP                           = "protocol_ip"
	AgentProtocolMissing                      = "protocol_missing"
	AgentProtocolObject                       = "protocol_object"
	AgentProtocolPort                         = "protocol_port"
	AgentProtocolRequestSize                  = "protocol_request_size"
	AgentProtocolRetryAfter                   = "protocol_retry_after"
	AgentProtocolRoute                        = "protocol_route"
	AgentProtocolSize                         = "protocol_size"
	AgentProtocolValue                        = "protocol_value"
	AgentProtocolVersion                      = "protocol_version"
	AgentTLSCertificateMissing                = "tls_certificate_missing"
	AgentTLSCertificateName                   = "tls_certificate_name"
	AgentTLSCertificateRoot                   = "tls_certificate_root"
	AgentTLSCertificateUsage                  = "tls_certificate_usage"
	AgentTLSCertificateValidity               = "tls_certificate_validity"
	AgentTransportNotConnected                = "transport_not_connected"
	AgentTransportRedirect                    = "transport_redirect"
	AgentTransportTimeout                     = "transport_timeout"
	AgentOperationFailed                      = "operation_failed"
)

var agentFailureSentences = map[string]string{
	// The first setup of a binding (binding_initialization.go).
	InitializePending:                         "The domain controller has an unfinished LDAPS setup. Resume the original job. If it can no longer run and NTDS Personal is empty, ask an administrator of the computer to run this in an elevated console there. It checks the store and port 636 before closing the record: " + HostScript("Clear-WorkerHold", "-LdapsSetup"),
	InitializeReturnUnproven:                  "The agent removed its entry from NTDS Personal but could not confirm that LDAPS returned to its previous state. Check the store and the certificate served on port 636, then run the first setup check again.",
	InitializeReverted:                        "The agent removed its own entry from NTDS Personal and confirmed the previous state on port 636. Check LDAPS setup again before starting over.",
	InitializeRecoveryUnproven:                "The agent could not confirm that it removed the entry it had added to the NTDS Personal store. Inspect the store and port 636 on the domain controller before retrying the same first setup.",
	InitializeWriteFailed:                     "The agent could not add the certificate to the empty NTDS Personal store, and the store shows that nothing was added.",
	InitializePrestateChanged:                 "The domain controller changed since the last check. The agent did not change the selection. Check LDAPS setup again.",
	InitializeTargetUnusable:                  "VERNIMP’s own copy of the certificate on the domain controller is missing or cannot be used. The certificate must be valid, name this domain controller exactly, allow server authentication and have a working private key.",
	InitializeConsentRequired:                 "The computer needs local consent for first setup. On the domain controller, open VERNIMP Setup and allow first setup, then check again.",
	"binding_ldaps_restored":                  "LDAPS could not serve the requested certificate. The worker restored the previous NTDS certificate and confirmed it on port 636.",
	"binding_ldaps_restore_not_serving":       "The worker could not confirm the previous LDAPS certificate on port 636. Check the NTDS store and LDAPS listener before retrying.",
	"worker_role_consent_required":            "This service may not be changed on the computer yet. Open the computer under Systems and allow the role of the service in Services the agent may change.",
	"binding_ldaps_dc_unavailable":            "The NTDS service is unavailable or the selected DNS name does not identify this domain controller. Check NTDS and the place’s DC FQDN.",
	"binding_ldaps_probe_unavailable":         "The worker could not read the leaf on the domain controller’s local LDAPS listener. Check TCP 636 and the current LDAPS certificate.",
	"binding_ldaps_store_unavailable":         "The worker could not open the NTDS Personal store. Check the AD DS role and access to the service store.",
	"binding_ldaps_store_empty":               "NTDS Personal is empty. LDAPS may still serve a certificate from Local Computer Personal. Choose Check LDAPS setup on the place to see what port 636 serves.",
	"binding_ldaps_store_ambiguous":           "The NTDS Personal store has more than one certificate. Check which certificate the controller serves and resolve the extra entries before retrying.",
	"binding_ldaps_selection_uncertain":       "The NTDS Personal store and port 636 show different selections. Check the service store and refresh the LDAPS selection before retrying.",
	"binding_ldaps_intent_unsettled":          "A previous LDAPS change is unresolved. Leave one certificate with a working key in the NTDS Personal store, refresh LDAPS, and confirm port 636 serves that certificate before retrying.",
	"binding_ldaps_certificate_name":          "The certificate does not name this domain controller. Deliver a leaf with the controller’s exact DNS name.",
	"binding_ldaps_previous_key_missing":      "The served LDAPS certificate has no usable key in Local Computer Personal. Make that certificate and its existing key available there before a rotation.",
	"binding_ldaps_store_write_failed":        "The NTDS store write did not finish. Inspect the NTDS Personal store and port 636 before attempting recovery.",
	"binding_ldaps_refresh_failed":            "AD DS did not confirm the no-restart certificate refresh. Inspect the NTDS Personal store, the local LDAP refresh permission, and port 636.",
	"binding_winrm_unavailable":               "The worker could not read the local WinRM configuration. Check the WinRM service and permissions.",
	"binding_winrm_listener_missing":          "Windows did not return exactly one HTTPS listener for that address. Check the listener address in WinRM.",
	"binding_winrm_set_failed":                "WinRM did not confirm the listener update. Inspect that HTTPS listener and its policy before retrying.",
	"binding_winrm_shared_port":               "This WinRM HTTPS listener shares a port or its HTTP.sys certificate registration belongs to another application. Use a dedicated WinRM HTTPS listener before retrying.",
	"binding_iis_ssl_mode_mismatch":           "The IIS binding mode differs from the pairing. Check the SNI setting of the binding in IIS and update the pairing before retrying.",
	"binding_sstp_unavailable":                "The worker could not read the active RRAS SSTP configuration. Check that Routing and Remote Access is running.",
	"binding_sstp_selection_uncertain":        "RRAS and HTTP.sys do not confirm a single SSTP certificate. Check the RRAS security settings and wildcard SSL registrations on TCP 443.",
	"binding_sstp_shared_port":                "The TCP 443 registrations do not match the selected SSTP ownership. Review IIS, SNI, central certificate store, and IP-specific registrations.",
	"binding_sstp_set_failed":                 "RRAS did not confirm the SSTP certificate update. Check RRAS and the HTTP.sys registrations before retrying.",
	"binding_sstp_http_sys_changed":           "RRAS did not preserve the expected HTTP.sys registrations and settings. Inspect the TCP 443 registrations before retrying.",
	"binding_rds_module_missing":              "Windows could not load its RemoteDesktop module. Check that the Remote Desktop Services management tools are installed.",
	"binding_rds_role_missing":                "The local RDS deployment did not report the selected certificate role. Check the Connection Broker and role services.",
	"binding_rds_deployment_not_local":        "The RDS deployment includes servers outside this computer. Review its members before changing any deployment certificate.",
	"binding_rds_web_shared_port":             "The RD Web Access registration is missing, shared, or changed unexpectedly. Inspect the RDWeb site and HTTP.sys TCP 443 bindings.",
	"binding_rds_set_failed":                  "Remote Desktop Services did not confirm the role certificate update. Check the selected role in the local deployment.",
	"binding_https_role_scope_changed":        "The HTTPS registrations changed during a role update. Inspect and repair the HTTPS registrations of this port before retrying.",
	"binding_http_sys_app_missing":            "HTTP.sys has no registration with this address, port and application ID. Compare the place with netsh http show sslcert on the computer and correct it before retrying.",
	"binding_http_sys_app_reserved":           "IIS, RD Gateway or another Windows role uses this HTTP.sys registration or keeps its own copy of the selection. Renew the certificate through that role.",
	"binding_http_sys_app_set_failed":         "HTTP.sys did not accept the new certificate for this registration. Check the registration and the application on the computer before retrying.",
	"binding_http_sys_app_not_applied":        "HTTP.sys does not show exactly the requested change on this port. Compare all registrations of the port with netsh http show sslcert before retrying.",
	"binding_http_sys_app_unsettled":          "An earlier change on this port is unfinished, and the port does not show the registrations recorded before it. Compare netsh http show sslcert on the computer and repair the port, or release the change after checking. Then read the place again. To release it, run in an elevated console there: " + HostScript("Clear-WorkerHold", "-HttpSysApp"),
	"binding_http_sys_extended_changed":       "HTTP.sys has the new certificate, but extended settings of a registration on this port, such as HTTP/2 limits, are different or could not be read back. Compare netsh http show sslcert with the intended settings and restore them. Then release the hold in an elevated console there. For IIS: " + HostScript("Clear-WorkerHold") + " For an HTTP.sys application: " + HostScript("Clear-WorkerHold", "-HttpSysApp"),
	"binding_service_set_failed":              "The change did not complete. The configuration of the service shows the same state as before. Check the service on the computer before retrying.",
	"binding_service_restored":                "The service did not keep running with the new certificate. The agent put the previous selection back, and the service runs. Check the event log of the service before retrying.",
	"binding_service_down":                    "The service does not run. Check the event log on the computer and start the service now. If it does not start with the selected certificate, select the previous one.",
	"binding_service_dependents":              "The service runs, but a service that depends on it did not start again. Start that service on the computer now.",
	"binding_service_stop_uncertain":          "A certificate change was interrupted while the agent stopped a service. The service is stopped, and the agent does not know who stopped it, so it does not start it. Check it on the computer and start it.",
	"binding_service_stop_refused":            "The service, or one that depends on it, did not stop or was not in a state to be restarted. The previous selection is in place, and nothing that ran before is left stopped. Check these services on the computer, then deliver again.",
	"binding_service_changed":                 "The configuration of the service is not the one that the agent read or wrote. Somebody else changed it, so the agent does not change it. Check the certificate of the service on the computer.",
	"binding_service_unreadable":              "The agent cannot read the complete configuration of the service, so it does not know which certificate is in use and does not change it. Check on the computer that the service and its management interface answer.",
	"binding_service_not_restored":            "The change did not complete, and the agent could not put the previous state back. Set the certificate of the service with its own configuration tool now.",
	"binding_service_blocked":                 "A certificate change was interrupted. The previous certificate has to be selected again, and the agent is not allowed to write on this computer now. It continues when the computer is in deliver mode, has the role for this service and has no local block.",
	"binding_service_restart_left":            "The agent cannot prove that the service runs with the selected certificate. Somebody may have changed its network settings after its last start. Restart the service on the computer, then the agent.",
	"binding_service_unfinished":              "A certificate change of this service was interrupted. The agent settles it at its next start, or with the next delivery.",
	"binding_service_too_many":                "The service has more bindings than the agent reads completely, so it changes nothing. Change the certificate with the configuration tool of the service.",
	"binding_sql_topology_unknown":            "The agent cannot tell whether this SQL Server instance belongs to a failover cluster or an availability group, so it must not restart it. Nothing was changed. Remove the role Restart SQL Server from this computer, deliver again, and restart the instance yourself.",
	"binding_service_key":                     "The account of the service could not be given read access to the private key. Check the logon account of the service.",
	"binding_service_identity":                "This Windows service has no identity of its own, so read access to the private key would go to an account that other services can use too. Give the service its own identity on the host with sc.exe sidtype <service> unrestricted, restart it and deliver again.",
	ServiceKeyType:                            "This service needs an RSA key that is stored in the older Windows key provider, and this certificate has another key. Choose a certificate with an RSA key. If this one has an RSA key already, renew it and deliver the new version: the agent then stores the key in the form that the service needs.",
	"binding_sql_instance_missing":            "SQL Server has no instance with this name on the computer. Compare the instance name with SQL Server Configuration Manager.",
	"binding_sql_clustered":                   "This SQL Server instance belongs to a failover cluster. Set its certificate with SQL Server Configuration Manager.",
	"binding_service_unbound":                 "The service has no certificate binding yet. Create the first one on the computer with the configuration tool of the service, then read the place again.",
	"binding_service_copies_differ":           "The service and HTTP.sys do not name the same certificate everywhere. Select one certificate for all bindings of the service with its own configuration tool, then read the place again.",
	"binding_service_shared_port":             "The agent cannot show that this address and port belong to this service alone. IIS, another Windows role or another program has a registration or a URL reservation there. Compare netsh http show sslcert and netsh http show urlacl on the computer.",
	"binding_service_settings_changed":        "The certificate is in place, but settings of the HTTP.sys registration of the service, such as client certificates or TLS limits, are different from before the change or could not be read back. Compare netsh http show sslcert on the computer with the intended settings and restore them.",
	"binding_report_server_missing":           "The computer has no report server with this name, or it has more than one version of it. Compare the name with Report Server Configuration Manager.",
	"binding_management_service_missing":      "The IIS Management Service is not installed on this computer.",
	"binding_federation_unavailable":          "AD FS or Web Application Proxy is not installed on this computer, or its commands do not answer. Check that its services run.",
	"binding_adfs_not_primary":                "This computer is not the primary AD FS server. Only the primary one changes the certificate, for every server of the farm. Create the AD FS place on the primary server, and on this computer a Windows Certificate Store place.",
	FederationFarmUnreadable:                  "The agent could not read the AD FS farm or one of its servers. It works as SYSTEM: AD FS has to run and accept that account for its administration (AllowSystemServiceAdministration or AllowLocalAdminsServiceAdministration), the farm behavior level has to be 2016 or later, and every other server has to accept PowerShell remoting from the computer account of this one.",
	"binding_adfs_farm_differs":               "The AD FS farm does not have the servers that this place names, so nobody approved a change of all of them. Create the place again with the present servers.",
	FederationNodeNotReady:                    "Another server of the AD FS farm does not have this certificate with its private key yet. Deliver it there with a Windows Certificate Store place. The delivery to AD FS waits for that.",
	"binding_adfs_node_differs":               "The servers of the AD FS farm do not use the same certificate. Select the one you want on the primary server, with the command that keeps the present sign-in mode: Set-AdfsAlternateTlsClientBinding if Get-AdfsSslCertificate shows certauth on port 443, otherwise Set-AdfsSslCertificate. The other command switches the mode of the whole farm and restarts AD FS.",
	"binding_adfs_key_access":                 "The AD FS service cannot read the private key of the new certificate on every server of the farm. Give NT SERVICE\\adfssrv read access to that key, then deliver again.",
	federationModeUnclear:                     "The places of AD FS do not show how users sign in with a certificate: on certauth and port 443, or on another port such as 49443. Nothing was changed, because the wrong command would switch the whole farm and restart AD FS. If both are there, one is left over from an earlier switch, usually the one with the older certificate. Remove it on every server with netsh http delete sslcert hostnameport=<name>:<port>, check Get-AdfsSslCertificate, and deliver again. If neither is there, set the certificate once yourself.",
	"binding_adfs_node_unchanged":             "The AD FS command ended without an error, but a server of the farm did not take the new certificate. The previous certificate is back on every server. Check the AD FS event log and PowerShell remoting on the server that did not follow, then deliver again.",
	"binding_adfs_out_of_time":                "The farm took too long to change, and the time of the operation was over before the service communications certificate could follow. The previous certificate is back on every server. Check why a server answers slowly, then deliver again.",
	"binding_adfs_record_missing":             "The record of AD FS changes is missing on this computer, for example after an incomplete restore, so a change may have stopped halfway. Restore service-changes-2.jsonl, or check the certificate on every server of the farm and release the change. To release it, run in an elevated console on this computer: " + HostScript("Clear-WorkerHold", "-ServiceChange"),
	"binding_nps_missing":                     "Network Policy Server is not installed on this computer.",
	NetworkPolicyServerNotRunning:             "Network Policy Server does not run on this computer, so the agent can neither confirm nor change the certificate of a policy. The agent never starts it. Start it on the computer with Start-Service -Name IAS. If it does not keep running, read its event log.",
	"binding_nps_policy_missing":              "Network Policy Server has no network policy with this name and an EAP certificate. Somebody renamed or deleted it, or it no longer uses EAP. Read the computer again and choose the present policy.",
	"binding_nps_unsupported":                 "The agent can change a policy only if it has exactly one certificate for Protected EAP (PEAP). This one uses another EAP type or several, or another policy has the same name. Select its certificate in the console nps.msc.",
	"binding_nps_unreadable":                  "Windows did not export or import the configuration of Network Policy Server, or the agent could not read the export. Open nps.msc on the computer and check that it shows the policies. Until the agent can read the configuration, it changes no policy.",
	"binding_nps_files":                       "The agent could not create or delete its temporary export of Network Policy Server, which holds the shared secrets of RADIUS clients, or something else lies in its folder. The agent makes only folders with the name VERNIMP-Worker-NPS- and 32 hexadecimal digits in System32\\config\\systemprofile in the Windows folder of the computer, each with only the file configuration.xml. Look at anything else there before you remove it. Only SYSTEM can read the file. An administrator of the computer can list and delete the folder. A virus scanner can hold the file for a moment.",
	"binding_nps_subject":                     "The subject of this certificate is empty. Network Policy Server needs a certificate with a common name. Issue it with one, then deliver the new version.",
	"binding_nps_not_applied":                 "Network Policy Server did not take the change. Its configuration is the one from before. Check the policy in nps.msc.",
	NetworkPolicyServerStopped:                "The agent selected the certificate in the network policy, but Network Policy Server did not run afterwards, and then nobody can sign in through it. The agent never starts it. Start it on the computer with Start-Service -Name IAS. If it does not keep running, read its event log.",
	NetworkPolicyServerReplaced:               "The agent selected the certificate, but afterwards the network policy had another one or was gone. Somebody else changed it. Check the policy in nps.msc and decide which certificate belongs there.",
	BindingReplaced:                           "The agent selected the certificate, but afterwards the service had another one, perhaps the former certificate that somebody selected again on purpose. VERNIMP did not select it a second time. Check the service on the computer and decide which certificate belongs there.",
	"binding_nps_differs":                     "The configuration of Network Policy Server is not the one from before the change and not exactly the one that the agent wrote. Somebody edited it during the delivery, or the import changed more than the certificate. The agent changes no policy on this computer until this is released. In nps.msc compare the network policies, RADIUS clients and connection request policies with your documentation or a backup, and select the certificate you want in the policy. Then run " + HostScript("Clear-WorkerHold", "-ServiceChange") + " in an elevated console on this computer.",
	"binding_nps_changed":                     "Somebody changed the configuration of Network Policy Server directly before the import. The agent changed nothing. Finish the work in nps.msc first.",
	"binding_nps_held":                        "A change of a network policy on this computer is not settled. Each import replaces the whole configuration, so the agent changes no policy until then. To see the change and why it is open, run " + HostScript("Status-Worker") + " in an elevated console on the computer. Compare the policy in nps.msc, then run " + HostScript("Clear-WorkerHold", "-ServiceChange") + " there to release the change.",
	"binding_nps_record_missing":              "The record of changes to Network Policy Server is missing on this computer, for example after an incomplete restore, so a change may have stopped halfway. Restore service-changes-3.jsonl, or check in nps.msc that each network policy has the certificate you want, and run " + HostScript("Clear-WorkerHold", "-ServiceChange") + " in an elevated console on this computer.",
	"binding_exchange_missing":                "This computer has no Exchange Server 2019 or Subscription Edition with the mailbox role. The agent does not manage Edge servers or older versions.",
	"binding_exchange_shell":                  "A command of Exchange failed on this computer or did not answer. Check that the Exchange services run and that the Exchange Management Shell opens there. Then retry the delivery.",
	"binding_exchange_not_used":               "No mail service of this computer uses the certificate that is to be replaced, or it is no longer in the certificate store with its key. Nothing was changed. Inspect the computer, then choose the certificate that is in use now.",
	"binding_exchange_untrusted":              "This computer does not trust the new certificate, so Exchange would not use it. Nothing was changed. Add the missing certificate of the authority to the computer, then retry the delivery.",
	"binding_exchange_loses":                  "A mail service uses the old certificate and would not get the new one. Nothing was changed. Exchange looks for the exact name of the service, and a connector that names its certificate takes the one with the highest thumbprint. Issue the certificate with every name of the old one, or remove another certificate that Exchange would take instead.",
	"binding_exchange_moves":                  "A mail service uses another certificate and would change to the new one, because the new one has its name. Nothing was changed. Leave that name out of the certificate, or give the service another name in Exchange.",
	"binding_exchange_unclear":                "The agent cannot tell which certificate a mail service would take. Nothing was changed. Two certificates with its name began at the same moment, or one has ended and is still in the certificate store. Remove the one that nothing needs, then retry the delivery.",
	"binding_exchange_named":                  "A connector names its certificate by issuer and subject, and those of the new certificate are different. Nothing was changed. Issue the certificate with the same issuer and subject, or remove the name from the connector in Exchange. Then retry the delivery.",
	"binding_exchange_internal":               "Exchange does not say which certificate its servers use between each other. The agent never hides that one, so it changed nothing. Check in the Exchange Management Shell that Get-TransportService shows InternalTransportCertificateThumbprint, then retry the delivery.",
	"binding_exchange_unexpected":             "A mail service shows another certificate than the settings of Exchange say. Nothing was changed. Restart that service, then retry the delivery.",
	"binding_exchange_no_answer":              "A mail port did not answer the agent, so it could not check that port after the change either. Nothing was changed. Check that the service runs, then retry the delivery.",
	"binding_exchange_not_taken":              "Exchange did not take the new certificate, and the previous one is in use again. The new certificate is hidden again, unless IIS or the connection between Exchange servers uses it. If it stays visible, check the connectors between servers. The access to its key that the agent gave NETWORK SERVICE stays. Read the event log of the computer, then retry the delivery.",
	"binding_exchange_not_back":               "The delivery failed, and the agent put the previous settings of Exchange back. But a mail port does not answer or does not show its former certificate yet. The agent asks it again by itself and changes no mail service until then. If it stays like this, restart the service of this port.",
	"binding_exchange_unreadable":             "The agent could not read the Exchange settings or services it needs. Check that the Exchange services run and the Exchange Management Shell opens. An unfinished change stays on hold. The agent checks it again automatically. If a connector was removed after a completed delivery, there is nothing to release. The next certificate version uses the current connectors.",
	"binding_exchange_record_missing":         "The record of changes to the mail services of Exchange is missing on this computer, for example after an incomplete restore, so a change may have stopped halfway. Restore service-changes-4.jsonl, or check the certificate of each connector, of IMAP and of POP, and run " + HostScript("Clear-WorkerHold", "-ServiceChange") + " in an elevated console on this computer. Check every service it lists before you type CLEAR. It releases all of them.",
	"binding_certificate_names":               "The certificate lacks a host name that the service uses now. Renew it with every name of the service, then deliver the new version.",
	AgentArtifactUnavailable:                  "The Windows agent could not download the certificate. Check the worker connection and artifact response, then retry the delivery to get a new artifact lease.",
	AgentBindingCertificateMissingOrAmbiguous: "The selected certificate is missing or ambiguous. Check the selected thumbprint against LocalMachine\\My. Restore the matching certificate or correct the selection on the computer.",
	AgentBindingClearRequiresOperator:         "Clearing the Windows certificate selection requires an administrator. Check the place and restore its previous unbound state on the computer if that is still the intended selection. Then inspect the computer again.",
	AgentBindingDesiredKeyMissing:             "The selected version has no usable machine key. Check that the requested certificate and its private key are installed in LocalMachine\\My. For a rollback, recover the original certificate and key before retrying.",
	AgentBindingIISEndpointInvalid:            "An IIS HTTPS endpoint could not be interpreted. Inspect the IIS HTTPS bindings for invalid or unsupported IP, port or host name syntax, then correct the entry on the computer.",
	AgentBindingIISNotApplied:                 "IIS and HTTP.sys did not confirm the requested certificate selection. Compare the exact IIS binding and HTTP.sys SSL registration before releasing a hold or retrying.",
	AgentBindingInvalidHash:                   "Windows returned an invalid certificate thumbprint. Inspect the role’s certificate selection and correct it on the computer before retrying.",
	AgentBindingOtherStore:                    "The IIS binding selects a certificate outside the Personal store. Review the existing store and selection in IIS. The agent can manage only places using LocalMachine\\My.",
	AgentBindingPlaceMissingOrAmbiguous:       "The IIS binding selector is missing or ambiguous. Check the HTTPS site, IP, port and host name in IIS, then match the place in VERNIMP to one exact existing entry.",
	AgentBindingPreviousMismatch:              "The place no longer holds the certificate VERNIMP expected. Read the computer again before retrying.",
	AgentBindingRDPCustomAccount:              "Remote Desktop Services uses an unsupported service account. Check the TermService logon account. The agent grants key access only to Network Service.",
	AgentBindingRDPKeyAccessDenied:            "An ACL denies the Remote Desktop listener access to the private key. Review the key file ACL and resolve the conflicting deny entry with the administrator of the computer.",
	AgentBindingRDPKeyACLReadNotFound:         "Windows reported the Remote Desktop private-key file missing while reading its permissions. Check the certificate’s machine key and confirm its ACL can be read under the agent’s account.",
	AgentBindingRDPKeyACLWriteNotFound:        "Windows reported the Remote Desktop private-key file missing while granting Network Service access. Check the certificate’s machine key and its current ACL before retrying.",
	AgentBindingRDPKeyFile:                    "The Remote Desktop private-key file could not be identified safely. Check the machine key container and file type for the selected certificate before granting the listener access.",
	AgentBindingRDPKeyProvider:                "The Remote Desktop private key uses an unsupported provider. Use a supported Windows machine software key provider for the listener certificate.",
	AgentBindingRDPListenerNotFound:           "Windows could not find the RDP-Tcp listener during a read or update. Check that Remote Desktop Services exposes the listener through its management provider and read the current selection before retrying.",
	AgentBindingRDPPolicyOrInvalid:            "Group policy or an invalid certificate selection controls RDP-Tcp. Inspect the RDP-Tcp certificate policy and thumbprint on the computer. Correct the controlling policy or selection before trying again.",
	AgentBindingRDGWNotConfigured:             "The Remote Desktop Gateway role is unconfigured. Complete RD Gateway setup on the computer before delivering to the gateway.",
	AgentBindingRDGWSet:                       "Remote Desktop Gateway reported failure while setting the certificate. Check the gateway’s configured selection and HTTPS listener before retrying or rolling back.",
	AgentBindingReadbackMismatch:              "Windows did not read back the requested certificate. Inspect the role’s configured selection and the certificate served on the wire. For IIS, check HTTP.sys and the exact HTTPS binding before retrying.",
	AgentBindingRoleMissing:                   "The Windows management component is missing. Check that IIS and its management components are installed on the intended computer.",
	AgentBindingRoleMissingOrAmbiguous:        "The Windows role did not resolve to one setting. Inspect the RD Gateway or RDP-Tcp management instance and check that the type of the place matches the role installed on the computer.",
	AgentBindingRoleStateUnknown:              "The Windows role state could not be established. Check the role’s WMI provider and its configuration on the computer before retrying.",
	AgentBindingSiteMissing:                   "The IIS site is missing or ambiguous. Check the IIS site name, including case, and update the selector to match the intended site.",
	AgentBindingSSLFlags:                      "The IIS SSL flags are unsupported. Inspect sslFlags in IIS. Use a regular HTTPS binding without flags, or an SNI binding with a host name. Manage Central Certificate Store bindings separately.",
	AgentBindingUnknown:                       "This type of Windows place is unsupported. Check the type and the server and agent versions before trying again.",
	AgentHoldStateUnreadable:                  "The Windows agent could not read holds.json. Check the file and inspect the affected IIS registrations before releasing a hold.",
	AgentIdentityRequired:                     "The Windows agent lacks a client identity. Check the enrollment of the computer and the status of the agent before retrying.",
	AgentInventoryCertificateExpiry:           "The Windows inventory contains a certificate with an unsupported expiry date. Inspect the certificate stores of the computer and the requested selections for invalid certificate dates.",
	AgentInventoryLimit:                       "The Windows certificate inventory exceeds the reporting limit. Review the computer’s certificate inventory. Remove obsolete entries only after checking their use, or inspect a specific managed certificate.",
	AgentLeaseExpired:                         "The worker lease ran out. Check that the computer responds and wait for VERNIMP to read back the operation before retrying.",
	AgentOperationRefused:                     "The Windows agent refused an unsupported operation. Check the agent and server versions and use an operation supported by both.",
	AgentPFXChainLimit:                        "The certificate bundle contains too many intermediates. Review the certificate chain and remove unnecessary certificates from the source bundle.",
	AgentPFXConcurrentLeaf:                    "The Windows certificate store changed during import. Inspect the matching leaf and its key in LocalMachine\\My. Resolve the concurrent change before retrying the import.",
	AgentPFXKeyMismatch:                       "The Windows private key could not prove it matches the certificate. Check the certificate’s key association and provider. Use a matching certificate and key before retrying.",
	AgentPFXMissingLeaf:                       "The certificate bundle has no end-entity certificate. Check the source certificate and rebuild the delivery bundle with the requested leaf.",
	AgentPFXProviderLink:                      "The Windows private-key link is unsupported. Inspect the certificate’s provider metadata and key association on the computer before retrying.",
	AgentPFXStoreReadback:                     "Windows did not read back the imported certificate and key. Inspect LocalMachine\\My and its key association. Check the report of the computer before retrying.",
	AgentPFXType:                              "The delivered artifact is not a PKCS#12 bundle. Check the server’s artifact response and the source certificate before retrying.",
	AgentPFXUnexpectedKey:                     "An additional certificate in the bundle has a private key. Use a bundle with one leaf private key and public issuing certificates only.",
	AgentPFXUnexpectedLeaf:                    "The certificate bundle does not match the requested leaf and key. Check the staged version, bundle fingerprint and private-key association before retrying.",
	AgentProtocolContentType:                  "The worker endpoint returned an unexpected content type. Check that the agent connects directly to the private worker listener and inspect its artifact response.",
	AgentProtocolField:                        "A worker protocol field failed validation. Check that the server and agent versions support the same operation fields.",
	AgentProtocolIP:                           "A worker protocol address failed validation. Check that the selector uses a canonical IP address or the IIS wildcard.",
	AgentProtocolMissing:                      "A required worker protocol field was missing. Check the server and agent versions and inspect the operation issued to the computer.",
	AgentProtocolObject:                       "An unexpected object reached the worker. Check the protocol versions and whether the agent can read its state files before retrying.",
	AgentProtocolPort:                         "The worker received an invalid port. Review the configured endpoint and select a port from 1 through 65535.",
	AgentProtocolRequestSize:                  "The worker request exceeded the protocol size limit. Check the worker and server versions and inspect the requested operation before retrying.",
	AgentProtocolRetryAfter:                   "The worker endpoint returned an invalid retry interval. Check the private worker listener and any configuration that can rewrite response headers.",
	AgentProtocolRoute:                        "The agent did not recognize the worker route. Check that the server and agent versions support the requested operation.",
	AgentProtocolSize:                         "The worker response size was invalid. Check the private worker listener’s response and the size of the staged artifact.",
	AgentProtocolValue:                        "A worker protocol value failed validation. Check the selector of the place and the server and agent versions before retrying.",
	AgentProtocolVersion:                      "The worker protocol versions did not match. Check that the agent connects to the private worker listener and that the installed versions are compatible.",
	AgentTLSCertificateMissing:                "The worker endpoint presented no certificate. Check the certificate served by the private worker listener.",
	AgentTLSCertificateName:                   "The worker endpoint certificate does not cover its address. Check the worker URL and the certificate’s subject alternative names.",
	AgentTLSCertificateRoot:                   "The worker could not verify the endpoint against its pinned root. Compare the installation root fingerprint with trusted records and check the served chain.",
	AgentTLSCertificateUsage:                  "The worker endpoint certificate has incompatible key usage. Check the worker listener’s certificate and its server-authentication usage.",
	AgentTLSCertificateValidity:               "The worker endpoint certificate is outside its validity period. Check the clock of the computer and the certificate validity on the private worker listener.",
	AgentTransportNotConnected:                "The Windows agent could not connect to the worker listener. Check listener reachability from the computer, including name resolution and port.",
	AgentTransportRedirect:                    "The worker listener returned a redirect. Configure the agent to connect directly to the private worker HTTPS listener.",
	AgentTransportTimeout:                     "The worker listener did not respond in time. Check listener reachability and server load before retrying.",
}

func init() {
	registerSentence(AgentOperationFailed, func(c Cause, _ bool) string {
		next := " Check the reason and the computer before retrying."
		if refusal, ok := hostRefusals[text(c.Evidence, "hostReason")]; ok {
			next = " " + refusal.next
		}
		return "The agent could not read what this step needs on the computer." + hostReported(c.Evidence) + next
	})
	for code, sentence := range agentFailureSentences {
		registerSentence(code, func(c Cause, _ bool) string {
			s := sentence
			if code == BindingReplaced && text(c.Evidence, "selected") == "none" {
				s = "The agent selected the certificate, but afterwards the service had no certificate. VERNIMP did not select it a second time. Check the service on the computer and decide which certificate belongs there."
			}
			if restore, _ := c.Evidence["restore"].(bool); restore && !SaysWritten(code) && code != NetworkPolicyServerReplaced && code != BindingReplaced {
				s = "The worker could not restore the previous certificate. " + s
			}
			// The agent sends names with these reasons only.
			if names := namesOf(c.Evidence); names != "" && code == federationModeUnclear {
				s += " Places found: " + strings.ReplaceAll(names, "+", ", ") + "."
			} else if names != "" && strings.HasPrefix(code, "binding_adfs_") {
				s += " Servers: " + strings.ReplaceAll(names, "+", ", ") + "."
			} else if names != "" && code == "binding_nps_held" {
				s = strings.Replace(s, "a network policy", "the network policy “"+text(c.Evidence, "hostDetail")+"”", 1)
			} else if names != "" && strings.HasPrefix(code, "binding_exchange_") {
				what := "Service"
				switch code {
				case "binding_exchange_shell":
					what = "Command"
				case "binding_exchange_named":
					what = "Connectors"
				case "binding_exchange_untrusted":
					what = "Missing authority"
				case "binding_exchange_unreadable":
					what = "Not read"
				}
				s += " " + what + ": " + names + "."
			} else if names != "" && strings.HasPrefix(code, "binding_service_") {
				s += " These services ran before the change and did not run when the agent checked: " + strings.ReplaceAll(names, "+", ", ") + ". Start them in this order before you release the change on the computer."
			}
			if held, _ := c.Evidence["held"].(bool); held {
				s += heldWords
			}
			return s
		})
	}
}

// AgentFailureCause returns the specific cause for an operation reason with
// a sentence of its own. Older refusal and side-effect causes retain their
// existing codes and evidence.
func AgentFailureCause(reason string) string {
	if _, ok := agentFailureSentences[reason]; ok {
		return reason
	}
	return ""
}
