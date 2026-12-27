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
    binding_http_sys_app_payload_required: "HTTP.sys applications need Windows agent payload 1.1.40 or later",
    binding_http_sys_app_missing: "HTTP.sys has no matching registration",
    binding_http_sys_app_reserved: "Another Windows role uses this HTTP.sys registration",
    binding_http_sys_app_set_failed: "HTTP.sys did not accept the new certificate",
    binding_http_sys_app_not_applied: "HTTP.sys does not show the requested change",
    binding_http_sys_app_unsettled: "An earlier change on this port is unfinished",
    binding_http_sys_extended_changed: "Extended HTTP.sys settings changed with the certificate",
    binding_service_payload_required: "This Windows service needs a newer Windows agent",
    binding_service_set_failed: "The service configuration did not take the new certificate",
    binding_service_restored: "The service did not run with the new certificate, and the previous one was restored",
    binding_service_down: "The service does not run",
    binding_service_dependents: "A service that depends on the restarted one did not start again",
    binding_service_stop_uncertain: "A service is stopped, and it is unknown whether the agent stopped it",
    binding_service_stop_refused: "A service did not stop, and the previous certificate is in place",
    binding_service_changed: "Somebody else changed the certificate settings of the service",
    binding_service_unreadable: "The configuration of the service cannot be read completely",
    binding_service_not_restored: "The previous certificate could not be put back",
    binding_service_blocked: "The previous certificate has to come back, and the agent may not write on this computer",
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
    binding_report_server_missing: "The computer has no report server with this name",
    binding_management_service_missing: "The IIS Management Service is not installed",
    binding_federation_unavailable: "AD FS or Web Application Proxy does not answer",
    binding_adfs_not_primary: "This computer is not the primary AD FS server",
    binding_adfs_farm_unreadable: "The AD FS farm or one of its servers cannot be read",
    binding_adfs_farm_differs: "The AD FS farm has other servers than the place names",
    binding_adfs_node_not_ready: "Another AD FS server does not have the certificate yet",
    binding_adfs_node_differs: "The AD FS servers do not use the same certificate",
    binding_adfs_mode_unclear: "The sign-in mode of AD FS is not certain",
    binding_adfs_node_unchanged: "An AD FS server did not take the certificate",
    binding_adfs_out_of_time: "The AD FS farm took too long to change",
    binding_adfs_record_missing: "The record of AD FS changes is missing on the computer",
    binding_adfs_key_access: "AD FS cannot read the private key on every server",
    binding_adfs_host_missing: "The list of AD FS servers does not contain this computer",
    binding_adfs_node_restricted: "An AD FS server may not be changed through this computer",
    delivery_window_closed: "Nothing new is delivered at this time",
    binding_adfs_node_short_name: "A computer with a short name may be an AD FS server",
    binding_nps_missing: "Network Policy Server is not installed on this computer",
    binding_nps_not_running: "Network Policy Server does not run",
    binding_nps_policy_missing: "Network Policy Server has no such network policy",
    binding_nps_unsupported: "The agent cannot change this network policy",
    binding_nps_unreadable: "The configuration of Network Policy Server cannot be read",
    binding_nps_files: "A temporary export of Network Policy Server could not be deleted",
    binding_nps_subject: "The subject of the certificate is empty",
    binding_nps_not_applied: "Network Policy Server did not take the change",
    binding_nps_stopped: "Network Policy Server did not run after the change",
    binding_nps_replaced: "Somebody else changed the network policy afterwards",
    binding_replaced: "The service had another certificate afterwards",
    binding_nps_differs: "The configuration of Network Policy Server is not the expected one",
    binding_nps_changed: "Somebody changed Network Policy Server at the same moment",
    binding_nps_held: "A change of a network policy is not settled",
    binding_nps_record_missing: "The record of changes to Network Policy Server is missing on the computer",
    binding_exchange_missing: "The computer has no Exchange Server that the agent can manage",
    binding_exchange_shell: "A command of Exchange failed",
    binding_exchange_not_used: "No mail service of Exchange uses the certificate to replace",
    binding_exchange_untrusted: "The computer does not trust the certificate",
    binding_exchange_loses: "A mail service of Exchange would not get the new certificate",
    binding_exchange_moves: "A mail service of Exchange with another certificate would change too",
    binding_exchange_unclear: "The certificate that Exchange would take is not certain",
    binding_exchange_named: "A connector of Exchange names another issuer or subject",
    binding_exchange_internal: "Exchange does not say which certificate its servers use between each other",
    binding_exchange_unexpected: "A mail service of Exchange shows an unexpected certificate",
    binding_exchange_no_answer: "A mail port of Exchange does not answer",
    binding_exchange_not_back: "A mail port of Exchange does not show its former certificate yet",
    binding_exchange_not_taken: "Exchange did not take the certificate",
    binding_exchange_unreadable: "The agent could not read everything about Exchange",
    binding_exchange_record_missing: "The record of changes to Exchange is missing on the computer",
    binding_certificate_names: "The certificate lacks a name of the service",
    binding_sstp_unavailable: "The RRAS SSTP configuration is unavailable",
    binding_sstp_selection_uncertain: "RRAS and HTTP.sys report different SSTP selections",
    binding_sstp_shared_port: "The port 443 registrations do not match the selected SSTP owner",
    binding_sstp_set_failed: "RRAS did not confirm the SSTP certificate update",
    binding_sstp_http_sys_changed: "The SSTP update changed the expected HTTP.sys registrations",
    binding_rds_module_missing: "The RemoteDesktop module is unavailable",
    binding_rds_role_missing: "The selected local RDS role is unavailable",
    binding_rds_deployment_not_local: "The RDS deployment includes servers outside the enrolled computer",
    binding_rds_web_shared_port: "The RD Web Access registration is missing, shared, or changed",
    binding_rds_set_failed: "RDS did not confirm the role certificate update",
    binding_https_role_scope_changed: "The HTTPS registrations changed during the role update",
  };
  // A retry repeats the same request. Where the host answered with a fact that a retry cannot change
  // (which domain controller, what NTDS Personal holds, which certificate the role selects, local
  // consent), the next step says what has to change first and no Retry is offered. The delivery can
  // be started again once that is done.
  const fixed = (text, commands) => ({ retry: false, step: () => ({ text, commands }) });
  // The names a refusal carries: servers of an AD FS farm, places with a certificate, or services.
  const named = (c) => String(c?.evidence?.hostDetail || '').split('+').filter(Boolean);
  const list = (names) => names.length < 3 ? names.join(' and ') : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
  // A name goes into a command only when it cannot mean anything else there.
  const server = (name) => /^[a-z0-9._-]+(?::[0-9]+)?$/i.test(name);
  const service = (name) => /^[\w$.@ -]+$/.test(name);
  const { hostScript, HOST_SCRIPT_HINT: script, releaseCommand } = window.Vernimp.causes;
  // Indented by six: internal/cause reads the lines with four as labels.
  const PLACES = {
      host: (ctx, label) => ctx.host?.href && { href: ctx.host.href, label: label || `Open ${ctx.host.hostname}` },
      hosts: (_ctx, label) => ({ href: '#hosts', label: label || 'Open Agents' }),
      consumer: (ctx, label) => ctx.consumerHref && { href: ctx.consumerHref, label: label || 'Open system' },
      certificate: (ctx, label) => ctx.certificateHref && { href: ctx.certificateHref, label: label || 'Open certificate' },
  };
  /**
   * A Windows service that a person has to repair. `say` finishes the sentence "AD FS on fs1.example.test: …",
   * `text` is the repair. `main` names the page where VERNIMP offers it ('binding' is the page's own button).
   * `commands` are the ones for the host. `again` false: a retry of the same delivery can never succeed.
   * `keep` says how to keep what a person selected on the host, where Check again would change it.
   */
  const tooShort = 'The maintenance window is shorter than 15 minutes, so this change does not fit. Make it longer.';
  const repair = (say, text, { again = true, main = '', label = '', commands, compare, advice, waits, keep } = {}) => ({
      retry: false, again, waits, names: true,
      say: (c) => typeof say === 'function' ? say(named(c), c) : say,
      step: (c, ctx = {}) => {
        const names = named(c);
        const words = typeof text === 'function' ? text(names, c, ctx) : text;
        return {
          text: words, advice: advice?.(names),
          after: again && !(waits && ctx.queued) ? window.Vernimp.ui.html`Then check again. VERNIMP reads first and continues the delivery if the cause is gone.${c.evidence?.opensAt
            ? window.Vernimp.ui.html` It does not check by itself before the ${c.evidence.blackout ? 'blackout period ends' : 'maintenance window opens'}, ${window.Vernimp.ui.when(c.evidence.opensAt)}.` : c.evidence?.windowTooShort && !waits ? ` It does not check by itself. ${tooShort}` : ''}` : '', keep: keep?.(c) || '',
          commands: commands?.(names, ctx) || [], compare: compare?.(names), main: main === 'binding', want: '', primary: true,
          ...(PLACES[main] ? { want: 'link', ...PLACES[main](ctx, label) } : {}),
        };
      },
  });
  // A rollback that was refused leaves the new certificate in place.
  const unchanged = (c) => c.evidence?.restore ? 'The previous certificate was not put back. Every server still uses the new one.' : 'Nothing was changed.';
  // The script lists every open change of a service and releases them together.
  const releaseServices = (title, { hint = script, ...more } = {}) => releaseCommand(title, '-ServiceChange', { ...more, hint: `${hint} Check every service it lists before you type CLEAR. It releases all of them.`.trim() });
  // The agent holds the change until the service shows a state the agent knows again.
  // It names the services that ran before the change and did not run when it checked.
  const held = (say, text, { commands, ...more } = {}) => repair(say, (names) => {
    const stopped = names.length ? ` ${list(names)} ran before the change and ${names.length > 1 ? 'do' : 'does'} not run now. Start ${names.length > 1 ? 'them in this order' : 'it'}.` : '';
    return `${typeof text === 'function' ? text(names) : text}${stopped} Until this is settled, the agent changes nothing on this service.`;
  }, { ...more, commands: (names) => [
    ...(commands || []),
    ...(names.length && names.every(service) ? [{ title: names.length > 1 ? 'Start the services' : 'Start the service', text: names.map((name) => `Start-Service -Name '${name}'`).join('\n') }] : []),
    { title: 'Compare the state before and after the change', text: hostScript('Status-Worker'), hint: script, folded: true },
    releaseServices('Keep the present state instead', { hint: `Releases without another check. Make sure that every service runs. ${script}`, folded: true }),
  ] });
  const remoting = (names) => names.filter(server).map((name) => ({ title: `Check PowerShell remoting to ${name}`, text: `Test-WSMan -ComputerName ${name}` }));
  const certificates = { title: 'Show the certificate places of AD FS', text: 'Get-AdfsSslCertificate' };
  const registrations = { title: 'Show the certificate registrations', text: 'netsh http show sslcert' };
  const exports = "Get-ChildItem \"$env:SystemRoot\\System32\\config\\systemprofile\" -Directory -Force -Filter 'VERNIMP-Worker-NPS-*'";
  // Somebody can have selected the former certificate to let people sign in. Check again repeats the delivery.
  const former = (c, where = ' in nps.msc') => c.evidence?.restore || c.evidence?.deliveryCode !== undefined ? ''
    : `If you selected the former certificate${where}, Check again selects the new one. To keep the former one, choose Roll back. To keep it at the next renewal too, then choose Remove this place… on the page of the system.`;
  // Exchange decides by itself which certificate a service gets. What decides stands beside the names here.
  const mailLeaves = { title: 'Show the certificates that Exchange sees', text: 'Get-ExchangeCertificate | Format-List Thumbprint,Services,CertificateDomains,NotBefore,NotAfter,Status', hint: 'Run it in the Exchange Management Shell.' };
  const receivers = { title: 'Show the names of the receive connectors', text: 'Get-ReceiveConnector -Server $env:COMPUTERNAME | Format-List Name,Bindings,Fqdn,TlsCertificateName', hint: 'Run it in the Exchange Management Shell.' };
  const shell = { hint: 'Run it in the Exchange Management Shell.' };
  const openChange = (title = 'Keep the present state instead') => [{ title: 'Compare the state before and after the change', text: hostScript('Status-Worker'), hint: script, folded: true },
    releaseServices(title, { hint: `Releases without another check. Make sure that every mail service has the right certificate. ${script}`, folded: true })];
  const mailService = (names, otherwise = 'a mail service') => names[0] || otherwise;
  const startNPS = () => [{ title: 'Start the service', text: "Start-Service -Name 'IAS'" }];
  // The import of one policy replaces the configuration of all of them.
  const policyHeld = (c) => c.evidence?.hostDetail ? `“${c.evidence.hostDetail}”` : 'a network policy';
  const elsewhere = 'Set this certificate with the configuration tool of the service. VERNIMP cannot change it here.';
  /**
   * What the agent read about user sign-in with certificates. AD FS keeps it on certauth and port 443, or on another
   * port, and a farm that was switched once still has the place of the old way. The console recommends the place
   * to remove only where the facts agree, and says what they do not show.
   */
  function signIn(parts) {
    const { chip } = window.Vernimp.ui;
    const port = Number(parts.find((part) => part.startsWith('clientport='))?.slice(11)) || 0;
    const places = parts.filter((part) => !part.startsWith('clientport=')).map((part) => {
      const [place, thumbprint = '', day = ''] = part.split('=');
      return { place, thumbprint, expires: day && `${day.slice(0, 4)}-${day.slice(4, 6)}-${day.slice(6)}T12:00:00Z`, day };
    });
    const known = parts.some((part) => part.includes('='));
    const certauth = places.filter((p) => /^certauth\..+:443$/.test(p.place));
    const ported = places.filter((p) => !p.place.endsWith(':443'));
    const both = certauth.length > 0 && ported.length > 0;
    const pair = both && certauth.length === 1 && ported.length === 1 ? [certauth[0], ported[0]] : null;
    const set = both && port ? places.find((p) => p.place.endsWith(':' + port) && (port !== 443 || p === certauth[0])) : null;
    const older = pair && pair[0].day && pair[1].day && pair[0].day !== pair[1].day ? pair[pair[0].day < pair[1].day ? 0 : 1] : null;
    let left = null;
    let why = '';
    if (pair && set) {
      const other = pair.find((p) => p !== set);
      if (older === set) why = `AD FS is set to port ${port}, but the certificate there expires earlier. The facts disagree, so VERNIMP cannot tell which one is in use.`;
      else [left, why] = [other, `AD FS is set to port ${port} for user sign-in${older ? ', and this certificate expires earlier' : ''}.`];
    } else if (older && !port) [left, why] = [older, 'Its certificate expires earlier. AD FS renews only the place in use. VERNIMP could not read which port AD FS is set to.'];
    else if (both) why = 'What VERNIMP read does not show which one is in use.';
    const compare = known && places.map((p) => ({
      place: p.place, thumbprint: p.thumbprint, expires: p.expires,
      note: p === set ? chip('success', 'Port that AD FS is set to') : p === left ? chip('warning', 'Probably left over') : '',
    }));
    return { both, left, why, port, compare };
  }
  const farmList = (names) => names.length ? [{ title: 'Servers of the farm now', text: names.join(', ') }] : [];
  // Pairs, not an object literal: the label table above is the one list of codes (internal/cause checks it).
  const steps = Object.fromEntries([
    ['worker_role_consent_required', repair('this service may not be changed on the computer yet', () => window.Vernimp.ui.may('manage')
      ? 'Nothing was changed. Allow the role of this service and wait until the agent confirms it.'
      : 'Nothing was changed. Ask an administrator to allow the role of this service on the computer.', { main: 'host', label: 'Review service roles' })],
    ['binding_ldaps_dc_unavailable', fixed('Nothing was changed. Check that this computer is the domain controller named in the place and that AD DS runs there, then deliver again.')],
    ['binding_ldaps_certificate_name', fixed('Nothing was changed. Choose a certificate that contains the domain controller’s exact DNS name, then deliver again.')],
    ['binding_ldaps_store_ambiguous', fixed('Nothing was changed. Leave one LDAPS certificate in NTDS Personal on the computer, then deliver again.')],
    ['binding_ldaps_previous_key_missing', fixed('Nothing was changed. The certificate selected today has no usable machine key, so it could not be restored after a failure. Repair it on the computer, then deliver again.')],
    // NTDS Personal empty is no failure of the host: it is the place a first setup starts from. The check on
    // the binding tells apart a domain controller that already serves a certificate (it can be adopted) from
    // one that serves nothing (a first activation). Nothing is concluded from this answer alone.
    ['binding_ldaps_store_empty', {
      retry: false,
      step: (c, ctx = {}) => {
        const text = c.evidence?.servedFingerprint
          ? 'Port 636 serves a certificate, but NTDS Personal is empty, so AD DS takes it from another store. Nothing was changed. Check LDAPS setup on the place: if the served certificate can be adopted, an administrator pins it in NTDS Personal as a separate, approved first setup.'
          : 'NTDS Personal is empty and port 636 presented no certificate VERNIMP could read. Nothing was changed. That alone does not show that LDAPS is off. Check LDAPS setup on the place to find out what the domain controller serves and whether a first activation is possible.';
        return ctx.setupHref ? { text, want: 'link', href: ctx.setupHref, label: 'Check LDAPS setup' } : { text };
      },
    }],
    // Uncertain: the two readings disagree, so VERNIMP neither repeats nor guesses.
    ['binding_ldaps_selection_uncertain', {
      retry: false,
      step: (_c, ctx = {}) => {
        const text = 'NTDS Personal and port 636 report different certificates, so the current selection is uncertain. Nothing further was written. Check which certificate the domain controller serves (Check live), settle NTDS Personal on the computer, then deliver again.';
        return ctx.setupHref ? { text, want: 'link', href: ctx.setupHref, label: 'Check LDAPS setup' } : { text };
      },
    }],
    ['binding_sstp_selection_uncertain', fixed('RRAS and HTTP.sys report different selections, so the current state is uncertain. Nothing further was written. Settle the SSTP certificate on the computer, then deliver again.')],
    ['binding_winrm_shared_port', fixed('Nothing was changed. Give WinRM its own HTTPS listener on the computer, then deliver again.')],
    ['binding_winrm_listener_missing', fixed('Nothing was changed. Create exactly one WinRM HTTPS listener for this place on the computer, then deliver again.')],
    ['binding_sstp_shared_port', fixed('Nothing was changed. Make the port 443 registrations match the selected SSTP owner on the computer, then deliver again.')],
    ['binding_rds_module_missing', fixed('Nothing was changed. Install the RemoteDesktop PowerShell module on the computer, then deliver again.')],
    ['binding_rds_role_missing', fixed('Nothing was changed. The selected RDS role is not on this computer. Choose a role that exists here, then deliver again.')],
    ['binding_rds_deployment_not_local', fixed('Nothing was changed. This RDS deployment includes other servers; VERNIMP changes only the enrolled computer. Manage it there, or choose a local role.')],
    ['binding_iis_ssl_mode_mismatch', fixed('Nothing was changed. Align the mode of the IIS binding with the place, or create a new place for the current mode.')],
    ['binding_http_sys_app_payload_required', fixed('Nothing was changed. Update the agent on this computer, wait for it to check in, then deliver again.')],
    ['binding_http_sys_app_missing', fixed('Nothing was changed. Compare the place with netsh http show sslcert on the computer. VERNIMP replaces an existing registration and never creates one.')],
    ['binding_http_sys_app_reserved', fixed('Nothing was changed. Use the type of place of the role that owns this registration.')],
    ['binding_http_sys_app_unsettled', fixed('Nothing further was written. Compare the registrations on the computer and repair the port. If the port is right as it is, release the change. Then read the place again.', [registrations, releaseCommand('Release the change', '-HttpSysApp')])],
    ['binding_http_sys_extended_changed', fixed('The new certificate is in place. Compare the settings of the registrations on this port and restore them. Then release the hold on the computer.', [registrations, releaseCommand('Release the hold of an IIS website'), releaseCommand('Release the hold of an HTTP.sys application', '-HttpSysApp', { hint: '' })])],
    ['binding_service_payload_required', repair('the agent is too old for this service', (_n, _c, ctx) => `Nothing was changed. Update the agent to ${ctx.kind === 'exchange' ? '1.1.48' : ctx.kind === 'nps' ? '1.1.46' : ctx.kind === 'adfs' ? '1.1.43' : '1.1.41'} or later and wait until it checks in.`, { main: 'host', label: 'Update the Windows agent' })],
    ['binding_service_restored', repair('the service did not run with the new certificate', 'The previous certificate is back and the service runs. Its event log says why it refused the new one. When the delivery continues, the service restarts again.')],
    ['binding_service_down', held('the service does not run', (names) => `${names.length ? '' : 'Start it now. '}Its event log says why it stopped. If it does not start, select the previous certificate first.`)],
    ['binding_service_dependents', held('a service that depends on it did not start again', 'Start the stopped service.')],
    ['binding_service_stop_uncertain', held('a service is stopped, perhaps by the agent', 'Check it and start it. If it does not start, select the previous certificate first.')],
    ['binding_service_stop_refused', repair('a service did not stop', 'The service runs with the previous certificate. Check which service does not stop or is paused. Or take away the restart role and restart the service yourself.')],
    ['binding_service_changed', held('somebody else changed its certificate settings', 'The agent wrote nothing more. Set the certificate you want.')],
    ['binding_service_unreadable', held('its configuration cannot be read', 'The agent wrote nothing more. Check that the service and its management interface answer.')],
    ['binding_service_not_restored', held('the previous certificate could not be put back', 'Set the certificate of the service now, with its own configuration tool.')],
    ['binding_service_blocked', held('the agent may not put the previous certificate back', 'Allow delivery and the role of this service on the computer, and remove a local block. Or set the certificate there yourself.', { main: 'host' })],
    ['binding_service_restart_left', held('it may still run with another certificate', 'Restart the service at a suitable time and change none of its network settings after that.')],
    ['binding_service_too_many', repair('it has more places than the agent can read', elsewhere, { again: false })],
    ['binding_sql_topology_unknown', repair('it is unknown whether the instance belongs to a cluster', 'Nothing was changed. Take away the role Restart SQL Server, and restart the instance yourself after the delivery.', { main: 'host', label: 'Review service roles' })],
    ['binding_service_identity', repair('the service has no identity of its own', 'Nothing was changed. Give it one and restart it.', { commands: (_n, ctx) => {
      const name = ctx.kind === 'sql_server' && service(ctx.instance || '') ? ctx.instance === 'MSSQLSERVER' ? 'MSSQLSERVER' : `MSSQL$${ctx.instance}` : '';
      return name ? [{ title: 'Give the service its own identity', text: `sc.exe sidtype '${name}' unrestricted` }] : [];
    } })],
    ['binding_service_key_type', repair('it cannot use the key of this certificate', 'Nothing was changed. Renew the certificate with an RSA key, then deliver the new version.', { again: false, main: 'certificate' })],
    ['binding_sql_instance_missing', repair('there is no instance with this name', 'Nothing was changed. Remove this place and add it again with the name that SQL Server Configuration Manager shows. Upper and lower case count.', { again: false, main: 'binding' })],
    ['binding_sql_clustered', repair('the instance belongs to a failover cluster', 'Nothing was changed. Set this certificate with SQL Server Configuration Manager on the cluster. VERNIMP cannot change it here.', { again: false })],
    ['binding_service_unbound', repair('it has no certificate yet', 'Nothing was changed. Select the first certificate with the configuration tool of the service.')],
    ['binding_service_copies_differ', repair('it uses more than one certificate', 'Nothing was changed. Select one certificate for all its bindings, with the configuration tool of the service.')],
    ['binding_service_shared_port', repair('its port may belong to another service too', 'Nothing was changed. Give the service a port of its own.', { commands: () => [registrations, { title: 'Show the reserved addresses', text: 'netsh http show urlacl' }] })],
    ['binding_service_settings_changed', held('settings of its registration changed', 'Compare them with the settings you want and restore them.', { commands: [registrations] })],
    ['binding_report_server_missing', repair('there is no report server with this name', 'Nothing was changed. Remove this place and add it again with the name that Report Server Configuration Manager shows.', { again: false, main: 'binding' })],
    ['binding_management_service_missing', repair('the service is not installed', 'Nothing was changed. Install it on the computer. If you do not need it, remove this place.')],
    ['binding_adfs_not_primary', repair('this is not the primary server of the farm', 'Nothing was changed. Only the primary server changes the certificate, so create the AD FS place there. This server needs the certificate in its Windows Certificate Store.', { again: false, main: 'hosts', commands: () => [{ title: 'Find the primary server', text: 'Get-AdfsSyncProperties' }] })],
    ['binding_adfs_farm_unreadable', repair((names) => names.length ? `${list(names)} cannot be read` : 'the farm or one of its servers cannot be read',
      'Nothing was changed. Check that AD FS runs on every server, and that each one accepts PowerShell remoting from this one.',
      { waits: true, commands: (names) => [{ title: 'Read the farm', text: 'Get-AdfsFarmInformation' }, ...remoting(names)] })],
    ['binding_adfs_farm_differs', repair('the farm has other servers than this place names', 'Nothing was changed. Remove this place and add it again with the present servers.', { again: false, main: 'binding', commands: farmList })],
    ['binding_adfs_node_not_ready', repair((names, c) => `${names.length ? list(names) : 'another server of the farm'} ${names.length > 1 ? 'do' : 'does'} not have this certificate yet`,
      (names) => `AD FS still uses the previous certificate. Deliver this one to the Windows Certificate Store on ${names.length ? list(names) : 'every server of the farm'}.`,
      { waits: true, main: 'certificate', label: 'Show destinations' })],
    ['binding_adfs_node_differs', repair('the servers do not use the same certificate', (names) => `Nothing was changed. ${names.length ? `${list(names)} ${names.length > 1 ? 'differ' : 'differs'} from this server. ` : ''}Select the certificate you want: with Set-AdfsAlternateTlsClientBinding if the list shows certauth on port 443, otherwise with Set-AdfsSslCertificate. The other command switches the sign-in mode of the whole farm.`, { commands: () => [certificates] })],
    ['binding_adfs_mode_unclear', repair('the sign-in mode is not certain', (names) => {
      const { both, port } = signIn(names);
      if (!both) return `Nothing was changed. AD FS has no certificate for user sign-in, neither on certauth and port 443 nor on another port.${port ? ` It is set to port ${port}.` : ''} Set the certificate once yourself.`;
      return 'Nothing was changed. AD FS has two places where users sign in with a certificate. It uses only one of them, and the other one has to go.';
    }, {
      advice: (names) => {
        const { both, left, why } = signIn(names);
        if (!both) return null;
        return left ? { title: 'Recommended.', text: `Remove ${left.place}. ${why}`, open: 'Not certain: whether somebody still signs in there.' }
          : { title: 'No recommendation.', text: why, open: 'Find out which place your users need, and remove the other one.' };
      },
      compare: (names) => signIn(names).compare,
      commands: (names) => {
        const { both, left, compare } = signIn(names);
        const remove = (place, title, folded) => ({ title, text: `netsh http delete sslcert hostnameport=${place}`, folded,
          hint: folded ? 'Run it on every server of the farm. User sign-in with certificates stops at this place.' : '' });
        const look = { title: 'Look at AD FS yourself first', text: 'Get-AdfsSslCertificate\nGet-AdfsProperties | Select-Object TlsClientPort', folded: !!left || !!compare };
        if (left && server(left.place)) return [remove(left.place, 'On every server of the farm, in an elevated console and in a maintenance window', false), look];
        const places = both ? names.filter((name) => !name.startsWith('clientport=')).map((name) => name.split('=')[0]).filter((name) => server(name) && (/^certauth\./.test(name) || !name.endsWith(':443'))) : [];
        return [look, ...places.map((place) => remove(place, `If ${place} is left over`, true))];
      },
    })],
    ['binding_adfs_node_unchanged', repair((names) => `${names.length ? list(names) : 'a server of the farm'} did not take the certificate`, 'The previous certificate is back on every server. Check the AD FS event log there, and PowerShell remoting from the primary server.', { commands: remoting })],
    ['binding_adfs_out_of_time', repair('the farm took too long to change', 'The previous certificate is back on every server. Check why a server answers slowly.')],
    ['binding_adfs_record_missing', repair('the record of its changes is missing', 'A change may have stopped halfway. Restore service-changes-2.jsonl in the state folder of the agent. If you do not have it, compare the certificates on every server, set the one you want, and release the change.', { commands: () => [certificates,
      { title: 'Show the service communications certificate', text: 'Get-AdfsCertificate -CertificateType Service-Communications' },
      releaseServices('Release the change without the record', { folded: true })] })],
    ['binding_adfs_key_access', repair((names) => `the service cannot read the new private key${names.length ? ` on ${list(names)}` : ''}`, 'Give NT SERVICE\\adfssrv read access to the key there.')],
    ['binding_adfs_host_missing', repair('its list of servers does not contain this computer', (_n, c) => `Nothing was changed. Remove this place and add it again with every server of the farm, ${c.evidence?.enrolledHost || 'this one'} included. If this computer joined with a short name, let it join with its complete one first.`, { again: false, main: 'binding' })],
    ['binding_adfs_node_restricted', repair((_n, c) => `${c.evidence?.servers || 'a server of the farm'} may not be changed through this computer`, (_n, c) => `${unchanged(c)} Allow delivery there, on the page of that computer or in the local settings of the agent. If one is a production server, this computer has to join as production too.`, { main: 'hosts' })],
    ['binding_adfs_node_short_name', repair((_n, c) => `a computer that joined with a short name may be ${c.evidence?.servers || 'a server of the farm'}`, (_n, c) => `${unchanged(c)} Let that computer join again with its complete DNS name, so that its settings count. If it no longer exists, remove it.`, { main: 'hosts' })],
    ['binding_nps_missing', repair('Network Policy Server is not installed here', 'Nothing was changed. Remove this place if the service moved to another computer, and add it there.', { again: false, main: 'binding' })],
    ['binding_nps_not_running', repair('the service does not run', 'VERNIMP cannot confirm or change the certificate until it runs, and the agent never starts it. Start it. If it does not keep running, read its event log.', { waits: true, commands: startNPS, keep: former })],
    ['binding_nps_policy_missing', repair('there is no such network policy with an EAP certificate', (_n, _c, ctx) => `Nothing was changed. Somebody renamed or deleted ${ctx.policy ? `“${ctx.policy}”` : 'it'}, or it no longer uses EAP. Give it its former name in nps.msc, or remove this place and add the present policy.`, { waits: true, main: 'binding' })],
    ['binding_nps_unsupported', repair('the policy has another sign-in method than the agent can change', 'Nothing was changed. The policy needs exactly one certificate for Protected EAP (PEAP), and no other policy may have the same name. Otherwise select the certificate in nps.msc and remove this place.', { waits: true, main: 'binding' })],
    ['binding_nps_unreadable', repair('Windows did not export or import the configuration', 'Open nps.msc on the computer and check that it shows the policies. Until the agent can read the configuration, it changes no policy here.', { waits: true })],
    ['binding_nps_files', repair('the temporary export could not be created or deleted', 'The agent makes only folders named VERNIMP-Worker-NPS- and 32 hexadecimal digits, each with only the file configuration.xml. It holds the shared secrets of the RADIUS clients in clear text. A virus scanner can hold it for a moment, or something else is there. Look at anything else before you remove it. Only SYSTEM can read the file. An administrator can list and delete the folder.', { waits: true, commands: () => [
      { title: 'Show the folders and what is in them, in an elevated console', text: `${exports} | Get-ChildItem -Force` }] })],
    ['binding_nps_subject', repair('the certificate has no common name', 'Nothing was changed. Clients do not accept a certificate with an empty subject here. Issue it with a common name, then deliver the new version.', { again: false, main: 'certificate' })],
    ['binding_nps_not_applied', repair('the service did not take the change', 'Its configuration is the one from before. Check the policy in nps.msc.')],
    ['binding_nps_stopped', repair('the agent selected the certificate, but then the service did not run', 'Nobody can sign in through it while it does not run, and the agent never starts it. If it does not keep running, read its event log.', { waits: true, commands: startNPS, keep: former })],
    ['binding_replaced', repair((_n, c) => c.evidence?.selected === 'none' ? 'the agent selected the certificate, but afterwards it had no certificate' : 'the agent selected the certificate, but afterwards it had another certificate',
      (_n, c) => `${c.evidence?.selected === 'none' ? 'The agent read no certificate there.' : 'Perhaps somebody selected the former one again on purpose.'} VERNIMP did not select it a second time. Check the service on the computer and decide which certificate belongs there.`, { keep: (c) => former(c, '') })],
    ['binding_nps_replaced', repair('the agent selected the certificate, but then somebody else changed the policy', 'It has another certificate now, or it is gone. Check it in nps.msc and decide which certificate belongs there.', { keep: former })],
    ['binding_nps_differs', repair('the configuration of Network Policy Server is not the expected one', 'It is neither the one from before the change nor exactly the one that the agent wrote. Somebody edited it during the delivery, or the import changed more than the certificate. Until this is released, the agent changes no policy on this computer. In nps.msc compare the network policies, RADIUS clients and connection request policies with your documentation or a backup, and select the certificate you want in the policy. Then release the change.', { keep: former, commands: () => [releaseServices('Release the change')] })],
    ['binding_nps_changed', repair('somebody changed the configuration at the same moment', 'The agent changed nothing. Finish the work in nps.msc first.')],
    ['binding_nps_held', repair((_n, c) => `the change of ${policyHeld(c)} is not settled`, (_n, c) => `Each import replaces the configuration of all policies, so the agent changes none until then. In nps.msc check ${policyHeld(c)} and select the certificate you want there. Then release the change.`, { commands: () => [
      { title: 'Show the change and why it is open', text: hostScript('Status-Worker'), hint: script },
      releaseServices('Release the change', { hint: '' })] })],
    ['binding_nps_record_missing', repair('the record of changes to Network Policy Server is missing', 'A change may have stopped halfway. Restore service-changes-3.jsonl in the state folder of the agent. If you do not have it, check in nps.msc that each network policy has the certificate you want, and release the change.', { commands: () => [releaseServices('Release the change without the record', { folded: true })] })],
    ['binding_exchange_missing', repair('there is no Exchange Server 2019 or Subscription Edition with the mailbox role', 'Nothing was changed. The agent does not manage Edge servers or older versions.', { again: false, main: 'binding' })],
    ['binding_exchange_shell', repair((names) => names.length ? `the Exchange command ${names[0]} failed` : 'a command of Exchange failed', 'Check that the Exchange services run and that the Exchange Management Shell opens on the computer.', { waits: true })],
    ['binding_exchange_not_used', repair('no mail service uses the certificate to replace', 'Nothing was changed. Somebody replaced it already, or it is no longer in the certificate store with its key. Inspect the computer. Then remove this place and add it again with the certificate that is in use now.', { waits: true, main: 'binding' })],
    ['binding_exchange_untrusted', repair('the computer does not trust the new certificate', (names) => `Nothing was changed. Exchange would not use the certificate. Install the certificate of ${names[0] || 'its authority'} on the computer: a root under Trusted Root Certification Authorities, any other under Intermediate Certification Authorities.`, { waits: true })],
    ['binding_exchange_loses', repair((names) => `${mailService(names)} would not get the new certificate`, 'Nothing was changed. The new certificate lacks the exact name of this service, or Exchange would take another certificate that has it. A wildcard counts only for IMAP and POP. A connector that names its certificate takes the one with the highest thumbprint for that name. Issue the certificate with every name of the old one, or remove the other certificate from the computer.', { waits: true, main: 'certificate', commands: () => [receivers, mailLeaves] })],
    ['binding_exchange_moves', repair((names) => `${mailService(names)} uses another certificate and would change to the new one`, 'Nothing was changed. The new certificate has the name of this service. Leave that name out of the certificate, or give the service another name in Exchange.', { waits: true, main: 'certificate', commands: () => [receivers, mailLeaves] })],
    ['binding_exchange_unclear', repair((names) => `it is not certain which certificate ${mailService(names)} would take`, 'Nothing was changed. Two certificates with its name began at the same moment, or one has ended and is still on the computer. Remove the one that nothing needs.', { waits: true, commands: () => [mailLeaves] })],
    ['binding_exchange_named', repair((names) => names.length ? `the new certificate has another issuer or subject than these connectors name: ${names.join(', ')}` : 'the new certificate has another issuer or subject than a connector names', (names) => `${/ and [0-9]+ more$/.test(names[0] || '') ? 'This list is not complete. The first command shows all of them. ' : ''}VERNIMP changed nothing and does not write to connectors. Issue the certificate as these connectors name it, or let an Exchange administrator remove the name from each of them. Exchange then looks for the FQDN of the connector, which has to be in the certificate. In a hybrid deployment with Exchange Online, keep the name: install the new certificate and choose it in the Hybrid Configuration Wizard instead.`, { waits: true, commands: () => [
      { hint: 'Run it in the Exchange Management Shell. It shows the exact names, and the Guid for the commands below.', title: 'Show the connectors that name a certificate', text: 'Get-ReceiveConnector -Server $env:COMPUTERNAME | Where-Object TlsCertificateName | Format-List Name,Guid,Fqdn,TlsCertificateName\nGet-SendConnector | Where-Object TlsCertificateName | Format-List Name,Guid,Fqdn,TlsCertificateName' },
      { ...shell, title: 'Remove the name from a receive connector', text: "Set-ReceiveConnector -Identity '<Guid>' -TlsCertificateName $null", folded: true },
      { title: 'Remove the name from a send connector', text: "Set-SendConnector -Identity '<Guid>' -Fqdn '<name in the certificate>' -TlsCertificateName $null", hint: 'Run it in the Exchange Management Shell. It counts for every server that uses the connector.', folded: true }] })],
    ['binding_exchange_internal', repair('Exchange does not say which certificate its servers use between each other', 'Nothing was changed. The agent never hides that certificate, so it has to know which one it is. If the command shows no thumbprint, set the certificate in Exchange first.', { waits: true, commands: () => [
      { ...shell, title: 'Show the certificate between the servers', text: 'Get-TransportService -Identity $env:COMPUTERNAME | Format-List Name,InternalTransportCertificateThumbprint' }] })],
    ['binding_exchange_unexpected', repair((names) => `${mailService(names)} shows another certificate than the settings of Exchange say`, 'Nothing was changed. Restart this service of Exchange at a suitable time.', { waits: true })],
    ['binding_exchange_no_answer', repair((names) => `${mailService(names)} did not answer`, 'Nothing was changed. The agent could not check this port after the change either. Check that the service of Exchange behind it runs.', { waits: true })],
    ['binding_exchange_not_back', repair((names) => `${mailService(names, 'a mail port')} does not show its former certificate yet`, 'The delivery failed, and the agent put the previous settings back. It asks this port again by itself. Until the port shows its former certificate, the agent changes no mail service here. If it stays like this, restart the service of Exchange behind the port.', { waits: true, commands: () => openChange() })],
    ['binding_exchange_not_taken', repair((names) => `${mailService(names, 'Exchange')} did not take the new certificate`, 'The previous certificate is in use again. The new one is hidden again, unless IIS or the connection between Exchange servers uses it. If it stays visible, check the connectors between servers. The access to its key that the agent gave NETWORK SERVICE stays. The event log of the computer says why Exchange refused the certificate.')],
    ['binding_exchange_unreadable', repair((names) => `the agent could not read ${{ 'settings of Exchange': 'the settings of Exchange', 'certificate store': 'the certificate store', 'certificate between the servers': 'which certificate the servers use between each other', 'access to the key': 'who has access to the key' }[names[0]] || names[0] || 'everything it needs'}`, 'Check that the Exchange services run and the Exchange Management Shell opens. An unfinished change stays on hold. The agent checks it again automatically. Compare the original and current settings before releasing it. On a repeat of a completed delivery, there is nothing to release. If a connector was removed permanently, the next certificate version uses the current connectors.', { waits: true, commands: () => openChange('Only for an unfinished change — keep the present state') })],
    ['binding_exchange_record_missing', repair('the record of changes to Exchange is missing', 'A change may have stopped halfway. Restore service-changes-4.jsonl in the state folder of the agent. If you do not have it, check the certificate of each connector, of IMAP and of POP, and release the change.', { commands: () => [receivers, mailLeaves, releaseServices('Release the change without the record', { folded: true })] })],
    ['delivery_window_closed', repair((_n, c) => c.evidence?.windowTooShort ? 'the maintenance window is too short' : c.evidence?.blackout ? `the blackout period “${c.evidence.blackout}” began before the change` : 'the maintenance window closed before the change', (_n, c) => c.evidence?.windowTooShort ? tooShort : c.evidence?.opensAt
      ? window.Vernimp.ui.html`Nothing was changed. The ${c.evidence.removal ? 'removal' : 'delivery'} continues by itself ${window.Vernimp.ui.when(c.evidence.opensAt)}.${c.evidence.removal ? '' : ` To deliver earlier, ${!c.evidence.started ? 'choose Deliver now' : c.evidence.blackout ? 'end the blackout period' : 'change the maintenance window of the system'}.`}`
      : 'Nothing was changed. The maintenance window cannot be read. Set it again on the system.', { waits: true, main: 'consumer' })],
    ['binding_federation_unavailable', repair('the service does not answer', 'Nothing was changed. Check that the role is installed and that its services run.')],
    ['binding_certificate_names', repair('the certificate lacks a name of the service', 'Nothing was changed. Renew the certificate with every name that the service uses, then deliver the new version.', { again: false, main: 'certificate' })],
    ['binding_iis_payload_required', fixed('Nothing was changed. Update the agent on this computer, then deliver again.')],
  ]);

  register(Object.fromEntries(Object.entries(labels).map(([code, short]) => [
    code, steps[code] ? { icon: 'alert', short, ...steps[code] }
      : { icon: 'alert', short, retryable: true, step(_cause, ctx) { return { want: ctx.retry ? 'retry' : '' }; } },
  ])));
})();
