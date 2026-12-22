(() => {
  'use strict';
  const { register } = window.Vernimp.causes;
  const labels = {
    binding_ldaps_restored: "The previous LDAPS certificate was restored",
    binding_ldaps_restore_not_serving: "The previous LDAPS certificate could not be confirmed on port 636",
    worker_role_consent_required: "This Windows service role is not allowed",
    binding_ldaps_dc_unavailable: "Windows could not identify the selected domain controller",
    binding_ldaps_probe_unavailable: "The local LDAPS listener did not present a readable certificate",
    binding_ldaps_store_unavailable: "Windows could not open NTDS Personal",
    binding_ldaps_store_empty: "NTDS Personal needs an initial LDAPS certificate",
    binding_ldaps_store_ambiguous: "NTDS Personal contains multiple certificates",
    binding_ldaps_selection_uncertain: "NTDS Personal and port 636 report different certificates",
    binding_ldaps_intent_unsettled: "The previous LDAPS change needs repair",
    binding_ldaps_certificate_name: "The certificate does not name this domain controller",
    binding_ldaps_previous_key_missing: "The previous LDAPS certificate has no usable machine key",
    binding_ldaps_store_write_failed: "The NTDS certificate store update did not finish",
    binding_ldaps_refresh_failed: "AD DS did not confirm the LDAPS refresh",
    binding_winrm_unavailable: "The local WinRM configuration is unavailable",
    binding_winrm_listener_missing: "The selected WinRM HTTPS listener is missing or ambiguous",
    binding_winrm_set_failed: "WinRM did not confirm the HTTPS listener update",
    binding_winrm_shared_port: "WinRM needs a dedicated HTTPS listener",
    binding_iis_ssl_mode_mismatch: "The IIS binding mode differs from the pairing",
    binding_iis_payload_required: "This IIS binding mode needs Windows worker payload 1.1.23 or later",
    binding_http_sys_app_payload_required: "HTTP.sys applications need Windows worker payload 1.1.40 or later",
    binding_http_sys_app_missing: "HTTP.sys has no matching registration",
    binding_http_sys_app_reserved: "Another Windows role uses this HTTP.sys registration",
    binding_http_sys_app_set_failed: "HTTP.sys did not accept the new certificate",
    binding_http_sys_app_not_applied: "HTTP.sys does not show the requested change",
    binding_http_sys_app_unsettled: "An earlier change on this port is unfinished",
    binding_http_sys_extended_changed: "Extended HTTP.sys settings changed with the certificate",
    binding_service_payload_required: "This Windows service needs Windows worker payload 1.1.41 or later",
    binding_service_set_failed: "The service configuration did not take the new certificate",
    binding_service_restored: "The service did not run with the new certificate, and the previous one was restored",
    binding_service_down: "The service does not run",
    binding_service_dependents: "A service that depends on the restarted one did not start again",
    binding_service_stop_uncertain: "A service is stopped, and it is unknown whether the agent stopped it",
    binding_service_stop_refused: "A service did not stop, and the previous certificate is in place",
    binding_service_changed: "Somebody else changed the certificate settings of the service",
    binding_service_unreadable: "The configuration of the service cannot be read completely",
    binding_service_not_restored: "The previous certificate could not be put back",
    binding_service_blocked: "The previous certificate has to come back, and the agent may not write on this host",
    binding_service_restart_left: "The service may still run with another certificate",
    binding_service_unfinished: "A certificate change of the service was interrupted",
    binding_service_too_many: "The service has more bindings than the agent can read",
    binding_sql_topology_unknown: "It is unknown whether this SQL Server instance belongs to a cluster",
    binding_service_key: "The service account cannot read the private key",
    binding_service_identity: "The service has no identity of its own",
    binding_service_key_type: "The service cannot use the key of this certificate",
    binding_sql_instance_missing: "SQL Server has no instance with this name",
    binding_sql_clustered: "This SQL Server instance belongs to a failover cluster",
    binding_service_unbound: "The service has no certificate binding yet",
    binding_service_copies_differ: "The service uses more than one certificate",
    binding_service_shared_port: "The port may not belong to this service alone",
    binding_service_settings_changed: "Settings of the service registration changed",
    binding_report_server_missing: "The host has no report server with this name",
    binding_management_service_missing: "The IIS Management Service is not installed",
    binding_federation_unavailable: "Web Application Proxy does not answer",
    binding_certificate_names: "The certificate lacks a name of the service",
    binding_sstp_unavailable: "The RRAS SSTP configuration is unavailable",
    binding_sstp_selection_uncertain: "RRAS and HTTP.sys report different SSTP selections",
    binding_sstp_shared_port: "The port 443 registrations do not match the selected SSTP owner",
    binding_sstp_set_failed: "RRAS did not confirm the SSTP certificate update",
    binding_sstp_http_sys_changed: "The SSTP update changed the expected HTTP.sys registrations",
    binding_rds_module_missing: "The RemoteDesktop module is unavailable",
    binding_rds_role_missing: "The selected local RDS role is unavailable",
    binding_rds_deployment_not_local: "The RDS deployment includes servers outside the enrolled host",
    binding_rds_web_shared_port: "The RD Web Access registration is missing, shared, or changed",
    binding_rds_set_failed: "RDS did not confirm the role certificate update",
    binding_https_role_scope_changed: "The HTTPS registrations changed during the role update",
  };
  // A retry repeats the same request. Where the host answered with a fact that a retry cannot change
  // (which domain controller, what NTDS Personal holds, which certificate the role selects, local
  // consent), the next step says what has to change first and no Retry is offered. The delivery can
  // be started again once that is done.
  const fixed = (text) => ({ retry: false, step: () => ({ text }) });
  // The agent holds the change until the service shows a state the agent knows again.
  // It names the services that ran before the change and did not run when it checked.
  const held = (text) => ({ retry: false, step: (c) => {
    const left = String(c?.evidence?.hostDetail || '').split('+').filter(Boolean).join(', ');
    const start = left ? ` These services ran before the change and did not run when the agent checked: ${left}. Start them in this order before you release the change.` : '';
    return { text: `${text}${start} Then start the agent service again or deliver again: the agent checks once more. Status-Worker.ps1 on the host shows both states, and Clear-WorkerHold.ps1 -ServiceChange releases the change without that check.` };
  } });
  // Pairs, not an object literal: the label table above is the one list of codes (internal/cause checks it).
  const steps = Object.fromEntries([
    ['worker_role_consent_required', fixed('Nothing was changed. Open Hosts, choose the computer and review Windows service roles. Wait for the agent to confirm before retrying.')],
    ['binding_ldaps_dc_unavailable', fixed('Nothing was changed. Check that this host is the domain controller named in the binding and that AD DS runs there, then deliver again.')],
    ['binding_ldaps_certificate_name', fixed('Nothing was changed. Choose a certificate that contains the domain controller’s exact DNS name, then deliver again.')],
    ['binding_ldaps_store_ambiguous', fixed('Nothing was changed. Leave one LDAPS certificate in NTDS Personal on the host, then deliver again.')],
    ['binding_ldaps_previous_key_missing', fixed('Nothing was changed. The certificate selected today has no usable machine key, so it could not be restored after a failure. Repair it on the host, then deliver again.')],
    // NTDS Personal empty is no failure of the host: it is the place a first setup starts from. The check on
    // the binding tells apart a domain controller that already serves a certificate (it can be adopted) from
    // one that serves nothing (a first activation). Nothing is concluded from this answer alone.
    ['binding_ldaps_store_empty', {
      retry: false,
      step: (c, ctx = {}) => {
        const text = c.evidence?.servedFingerprint
          ? 'Port 636 serves a certificate, but NTDS Personal is empty, so AD DS takes it from another store. Nothing was changed. Check LDAPS setup on the binding: if the served certificate can be adopted, an administrator pins it in NTDS Personal as a separate, approved first setup.'
          : 'NTDS Personal is empty and port 636 presented no certificate VERNIMP could read. Nothing was changed. That alone does not show that LDAPS is off. Check LDAPS setup on the binding to find out what the domain controller serves and whether a first activation is possible.';
        return ctx.setupHref ? { text, want: 'link', href: ctx.setupHref, label: 'Check LDAPS setup' } : { text };
      },
    }],
    // Uncertain: the two readings disagree, so VERNIMP neither repeats nor guesses.
    ['binding_ldaps_selection_uncertain', {
      retry: false,
      step: (_c, ctx = {}) => {
        const text = 'NTDS Personal and port 636 report different certificates, so the current selection is uncertain. Nothing further was written. Check which certificate the domain controller serves (Check live), settle NTDS Personal on the host, then deliver again.';
        return ctx.setupHref ? { text, want: 'link', href: ctx.setupHref, label: 'Check LDAPS setup' } : { text };
      },
    }],
    ['binding_sstp_selection_uncertain', fixed('RRAS and HTTP.sys report different selections, so the current state is uncertain. Nothing further was written. Settle the SSTP certificate on the host, then deliver again.')],
    ['binding_winrm_shared_port', fixed('Nothing was changed. Give WinRM its own HTTPS listener on the host, then deliver again.')],
    ['binding_winrm_listener_missing', fixed('Nothing was changed. Create exactly one WinRM HTTPS listener for this binding on the host, then deliver again.')],
    ['binding_sstp_shared_port', fixed('Nothing was changed. Make the port 443 registrations match the selected SSTP owner on the host, then deliver again.')],
    ['binding_rds_module_missing', fixed('Nothing was changed. Install the RemoteDesktop PowerShell module on the host, then deliver again.')],
    ['binding_rds_role_missing', fixed('Nothing was changed. The selected RDS role is not on this host. Choose a role that exists here, then deliver again.')],
    ['binding_rds_deployment_not_local', fixed('Nothing was changed. This RDS deployment includes other servers; VERNIMP changes only the enrolled host. Manage it there, or bind a local role.')],
    ['binding_iis_ssl_mode_mismatch', fixed('Nothing was changed. Align the IIS binding mode with the pairing, or create a new binding for the current mode.')],
    ['binding_http_sys_app_payload_required', fixed('Nothing was changed. Update the agent on this host, wait for it to check in, then deliver again.')],
    ['binding_http_sys_app_missing', fixed('Nothing was changed. Compare the binding with netsh http show sslcert on the host. VERNIMP replaces an existing registration and never creates one.')],
    ['binding_http_sys_app_reserved', fixed('Nothing was changed. Use the binding type of the role that owns this registration.')],
    ['binding_http_sys_app_unsettled', fixed('Nothing further was written. Compare netsh http show sslcert on the host and repair the port, or run Clear-WorkerHold.ps1 -HttpSysApp there after checking. Then read the binding again.')],
    ['binding_http_sys_extended_changed', fixed('The new certificate is in place. Compare the settings of the registrations on this port with netsh http show sslcert and restore them. Then release the hold on the host with Clear-WorkerHold.ps1, with -HttpSysApp for an HTTP.sys application.')],
    ['binding_service_payload_required', fixed('Nothing was changed. Update the agent on this host, wait for it to check in, then deliver again.')],
    ['binding_service_restored', fixed('The service runs with the previous certificate. Read the event log of the service on the host to find out why it refused the new one. A new delivery restarts the service again.')],
    ['binding_service_down', held('Start the service on the host now. Its event log says why it does not run. If it does not start with the selected certificate, select the previous one.')],
    ['binding_service_dependents', held('Start the stopped service on the host. The restarted service itself runs.')],
    ['binding_service_stop_uncertain', held('Check the stopped service on the host and start it. If it does not start, set the previous certificate and start it again.')],
    ['binding_service_stop_refused', fixed('The service runs with the previous certificate. Check on the host which service does not stop or is paused, then deliver again. Or remove the restart role and restart the service yourself.')],
    ['binding_service_changed', held('The agent wrote nothing more. Check the certificate of the service on the host and set the one you want.')],
    ['binding_service_unreadable', held('The agent wrote nothing more. Check on the host that the service and its management interface answer.')],
    ['binding_service_not_restored', held('Set the certificate of the service on the host now, with its own configuration tool.')],
    ['binding_service_blocked', held('Check the mode of this host, its service roles and a local block. The agent continues when it may write again. If the host is to stay as it is, set the certificate of the service on the host yourself.')],
    ['binding_service_restart_left', held('Restart the service on the host at a suitable time and do not change its network settings after that. Nothing proves that it uses the selected certificate: it was not restarted, or somebody changed its network settings after its last start.')],
    ['binding_service_too_many', fixed('Nothing was changed. Change the certificate on the host with the configuration tool of the service.')],
    ['binding_sql_topology_unknown', fixed('Nothing was changed. Open Hosts, remove the role Restart SQL Server and deliver again. Then restart the instance yourself.')],
    ['binding_service_identity', fixed('Nothing was changed. Run sc.exe sidtype with the name of the service and unrestricted on the host, restart the service, then deliver again.')],
    ['binding_service_key_type', fixed('Nothing was changed. Choose a certificate with an RSA key for this service. If this one has an RSA key already, renew it and deliver the new version.')],
    ['binding_sql_instance_missing', fixed('Nothing was changed. Compare the instance name with SQL Server Configuration Manager. Upper and lower case count.')],
    ['binding_sql_clustered', fixed('Nothing was changed. Set the certificate of a clustered instance with SQL Server Configuration Manager on the cluster.')],
    ['binding_service_unbound', fixed('Nothing was changed. Create the first certificate binding with the configuration tool of the service, then read the binding again.')],
    ['binding_service_copies_differ', fixed('Nothing was changed. Select one certificate for all bindings of the service with its own configuration tool, then read the binding again.')],
    ['binding_service_shared_port', fixed('Nothing was changed. Compare netsh http show sslcert and netsh http show urlacl on the host. Give the service a port of its own, or change its certificate with its own configuration tool.')],
    ['binding_service_settings_changed', held('Compare netsh http show sslcert on the host with the intended settings and restore them.')],
    ['binding_report_server_missing', fixed('Nothing was changed. Compare the name with Report Server Configuration Manager.')],
    ['binding_management_service_missing', fixed('Nothing was changed. Install the service on the host, or remove this binding.')],
    ['binding_federation_unavailable', fixed('Nothing was changed. Check on the host that the role is installed and its services run, then deliver again.')],
    ['binding_certificate_names', fixed('Nothing was changed. Renew the certificate with every name that the service uses, then deliver the new version.')],
    ['binding_iis_payload_required', fixed('Nothing was changed. Update the agent on this host, then deliver again.')],
  ]);

  register(Object.fromEntries(Object.entries(labels).map(([code, short]) => [
    code, steps[code] ? { icon: 'alert', short, ...steps[code] }
      : { icon: 'alert', short, retryable: true, step(_cause, ctx) { return { want: ctx.retry ? 'retry' : '' }; } },
  ])));
})();
