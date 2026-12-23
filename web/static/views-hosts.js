// Worker hosts: identity is reviewed against the fingerprint on the host, never prefilled. A host is
// read-only until an administrator switches it to deliver; what it reports is shown as reported.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, $, put, title, panel, chip, table, fit, empty, when, dateTime, button, linkButton, may, roleReason, openModal, closeModal, toast } = ui;
  const adminButton = (label, action, id, tone) => button(label, { action, data: { id }, tone, allowed: may('manage'), reason: roleReason('manage') });
  // A host action can start from another page (a certificate, a consumer, a request): the host is then
  // the one that page already read, never a guess.
  const hostOnPage = (data, id) => [data?.worker, data?.admin?.machine, ...(data?.rows || []).map((r) => r.consumer?.worker)]
    .find((h) => h?.id === id && h.hostname) || null;
  const getHost = (id) => V.current.data?.hosts?.find((h) => h.id === id) || (V.current.data?.host?.id === id && V.current.data.host.hostname ? V.current.data.host : null) || hostOnPage(V.current.data, id);
  const hostNameOK = (s) => s.length <= 253 && s.split('.').every((part) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part));

  const providerLabels = { personal_store: 'Machine personal store', iis: 'IIS', http_sys: 'HTTP.sys', rdgw: 'RD Gateway',
    rdp_listener: 'RDP listener', winrm_https: 'WinRM HTTPS', sstp: 'SSTP', ldaps: 'LDAPS', rds_role: 'RDS deployment roles',
    http_sys_app: 'HTTP.sys application', reporting_services: 'Report server', sql_server: 'SQL Server', sql_server_restart: 'Restart SQL Server', wmsvc: 'IIS Management Service', wap: 'Web Application Proxy', tomcat: 'Tomcat snapshot', exchange: 'Exchange', adfs: 'AD FS' };
  // The Windows service catalogue: a name, and how its certificate is renewed. The keys are the ones
  // the agent reports (worker/windows/Services.ps1). iis: the site's own IIS binding carries it.
  const throughIIS = 'Renews with the IIS binding of the same site.';
  const storeThen = (step) => `Detected only. VERNIMP can install the certificate in the Windows certificate store. Then ${step}`;
  const catalogue = {
    iis_ftp: ['IIS FTP', storeThen('select it under FTP SSL Settings in IIS Manager.')],
    iis_ccs: ['IIS central certificate store', 'Detected only. IIS reads these certificates as files from a share. Replace the file there.'],
    wmsvc: ['IIS Management Service', 'Renews with a binding for the management service.'],
    wsus: ['WSUS', throughIIS],
    mecm: ['Configuration Manager site system', throughIIS],
    rd_web: ['RD Web Access', throughIIS],
    adcs_web: ['AD CS web services', throughIIS],
    storefront: ['Citrix StoreFront', throughIIS],
    reporting_services: ['SQL Server Reporting Services', 'Renews with a binding for this report server.'],
    wap: ['Web Application Proxy', 'The sign-in certificate renews with a binding for Web Application Proxy on every proxy server. Published applications keep their own selection: assign the new certificate with Set-WebApplicationProxyApplication.'],
    direct_access: ['DirectAccess (IP-HTTPS)', storeThen('select it in the Remote Access Management console.')],
    http_sys_app: ['HTTP.sys application', 'Renews with a binding for this registration. If the application sets its certificate again when it starts, change it there too.'],
    nps: ['Network Policy Server', storeThen('select it in the EAP settings of each network policy and restart the service.')],
    sql_server: ['SQL Server', 'Renews with a binding for this instance. The instance serves the new certificate after a restart.'],
    hyperv_replica: ['Hyper-V Replica', storeThen('select it in the replication settings of the host and of each replicated machine.')],
    smb_quic: ['SMB over QUIC', storeThen('map it to the server name with Set-SmbServerCertificateMapping.')],
    ikev2: ['Routing and Remote Access (IKEv2)', 'Detected only. The agent does not read which certificate IKEv2 uses. Check it on the host.'],
    admin_center: ['Windows Admin Center', 'Detected only. The agent does not read its certificate. Change it with the Windows Admin Center setup.'],
    entra_connector: ['Microsoft Entra private network connector', 'Renewed by the connector itself. Expiry here means that the connector stopped renewing it.'],
    entra_connect: ['Microsoft Entra Connect', 'Detected only. The agent does not read its certificates.'],
    prtg: ['PRTG', 'Detected only. PRTG reads certificate files from its program folder. Replace them there.'],
    horizon: ['Horizon Connection Server', storeThen('give it the friendly name vdm, remove that name from the old one and restart the service.')],
    veeam: ['Veeam Backup & Replication', 'Detected only. The agent does not read its certificate. Change it in the Veeam console.'],
    citrix_broker: ['Citrix Delivery Controller', 'Detected only. An HTTPS registration of this service appears as an HTTP.sys application.'],
    web_hosting_store: ['Certificate store Web Hosting', 'An IIS binding that uses this store is listed under IIS.'],
    service_stores: ['Certificate store of a service', 'Detected only. Replace the certificate in the store of that service.'],
  };
  const catalogueNotes = { automatic: 'No certificate selected. The service chooses or creates one itself.', missing: 'The selected certificate is not in a certificate store the agent can read.',
    no_tls: 'No certificate configured.', central_store: 'From the IIS central certificate store.' };
  /** Uses of one leaf in the service catalogue, in the shape of the discovery uses. */
  const catalogueUses = (discovery, fp) => (discovery?.services || []).flatMap((s) => (s.uses || [])
    .filter((u) => u.fingerprint && sameFingerprint(u.fingerprint, fp)).map((u) => ({ provider: s.service, place: u.place })));
  const catalogueLabel = (key) => providerLabels[key] || catalogue[key]?.[0] || key;
  function serviceCatalogue(discovery, h, services = []) {
    if (!discovery?.services) return html`<h3>Other services with certificates</h3>
      <p>Not reported. Windows agent 1.1.40 or later also looks for SQL Server, NPS, Web Application Proxy, FTP and other services. Update the agent, then choose Inspect host.</p>`;
    const states = { present: 'Installed · certificate not read', unavailable: 'Could not read', partial: 'Partly read', truncated: 'More entries than shown' };
    const rows = discovery.services.flatMap((s) => {
      const service = html`${catalogueLabel(s.service)}${states[s.state] && html`<small>${states[s.state]}</small>`}`;
      const renewal = catalogue[s.service]?.[1] || 'Detected only.';
      const setup = (u) => V.model.CATALOGUE_KINDS.includes(s.service) && u.fingerprint && serviceActions(h, { ...u, provider: s.service }, services);
      if (!s.uses?.length) return [{ at: Infinity, cells: [service, html`<span class="muted">No location reported</span>`, html`<span class="muted">Unknown</span>`, html`<span class="muted">Not reported</span>`, renewal] }];
      return s.uses.map((u) => {
        const expiry = u.not_after ? ui.expiryState(u.not_after) : null;
        return { at: Date.parse(u.not_after) || Infinity, cells: [service, html`<span class="break">${String(u.place).replace(/(:\d+):$/, '$1')}</span>`,
          u.fingerprint ? ui.leafIdentity(u.fingerprint, [], null, h) : catalogueNotes[u.note] || 'No certificate identified',
          u.not_after ? html`${when(u.not_after)}${expiry.tone !== 'success' && html` ${chip(expiry.tone, expiry.label)}`}` : html`<span class="muted">Not reported</span>`, setup(u) ? html`<p>${renewal}</p>${setup(u)}` : renewal] };
      });
    }).sort((a, b) => a.at - b.at);
    return html`<h3>Other services with certificates</h3>
      ${rows.length ? html`<p>Read from the local configuration, soonest expiry first. Only a live check shows what a service presents.</p>
        ${table(['Service', 'Location', 'Certificate', fit('Expires'), 'Renewal'], rows.map((r) => r.cells), 'Other services with certificates')}`
        : html`<p>The agent found none of the other services it knows.</p>`}`;
  }
  const roleKeys = ['http_sys_app', 'iis', 'ldaps', 'rdgw', 'rdp_listener', 'rds_role', 'reporting_services', 'sql_server', 'sql_server_restart', 'sstp', 'wap', 'winrm_https', 'wmsvc'];
  // A restart is allowed separately from the change of the certificate. What it does to users is said where it is chosen.
  const restartNotes = { sql_server_restart: 'Lets the agent restart the instance after it changed the certificate. Every connection to its databases ends.' };
  // The agent has to know a role before it can be allowed. Older agents do not know these.
  const roleVersions = { wap: '1.1.41', http_sys_app: '1.1.40', reporting_services: '1.1.41', sql_server: '1.1.41', sql_server_restart: '1.1.41', wmsvc: '1.1.41' };
  // The settings on the computer never allow these. The agent refuses them without a choice made here.
  const consoleOnly = roleKeys.filter((k) => roleVersions[k] === '1.1.41' && !restartNotes[k]);
  const newServices = (h) => consoleOnly.filter((k) => !knowsRole(h, k)).map((k) => providerLabels[k]).join(', ');
  const knowsRole = (h, k) => !roleVersions[k] || (/^\d+\.\d+\.\d+$/.test(h.windows_payload_version || '') &&
    h.windows_payload_version.localeCompare(roleVersions[k], 'en', { numeric: true }) >= 0);
  V.windowsRoleName = (k) => providerLabels[k];
  const roleNames = (value) => roleKeys.filter((k) => value?.split('+').includes(k)).map((k) => providerLabels[k]).join(', ') || 'None';
  const destinationLabels = (p) => ({
    inherit: `Use ${p.groupId ? 'group default · ' + p.groupName : 'system default'} (${(p.groupChoice || p.default) === 'host' ? 'suggestions allowed' : 'console administrator chooses'})`,
    admin: 'Console administrator chooses',
    host: 'Local Windows administrator can suggest a destination',
  });
  function destinationPolicy(h) {
    const p = h.destinationPolicy;
    if (!p || h.linux || h.state !== 'active' || !may('manage') || api.isSample()) return '';
    const labels = destinationLabels(p);
    const effective = p.choice === 'inherit' ? p.groupChoice || p.default : p.choice;
    const state = p.locked ? 'Paused' : effective === 'host' ? 'Tray suggestions allowed' : labels.admin;
    return html`<details class="destination" id="host-request-policy">
      <summary>Certificate requests · ${state}</summary>
      ${p.groupId && html`<p>Windows host group · <strong>${p.groupName}</strong>. ${p.choice === 'inherit' ? 'This host follows the group.' : 'The individual host setting takes precedence.'}</p>`}
      <p>Use the current Windows service and tray for suggestions. Scheduled tasks cannot offer this choice. If a service is missing, choose Inspect host. A console administrator still reviews each request and authorizes delivery separately.</p>
      ${p.locked ? html`<p>Certificate requests are off. Saved setting · ${labels[p.choice]}</p>`
        : html`<fieldset><legend>Destination for new requests on ${h.hostname}</legend>
          ${Object.entries(labels).map(([value, label]) => html`<label class="check">
            <input type="radio" name="request-destination-policy" value="${value}" ${value === p.choice && html`checked`} /><span>${label}</span>
          </label>`)}
          ${button('Review setting…', { action: 'host-destination-policy', data: { id: h.id } })}
        </fieldset>`}
      <p><a href="#settings/users">Manage Windows host groups and system settings</a></p>
    </details>`;
  }

  V.actions.register('host-destination-policy', (el) => {
    const h = getHost(el.dataset.id);
    const p = h?.destinationPolicy;
    if (!p || p.locked || h.linux || h.state !== 'active' || !may('manage') || api.isSample()) return;
    const choice = el.closest('fieldset').querySelector('input[name="request-destination-policy"]:checked')?.value;
    if (!['inherit', 'admin', 'host'].includes(choice)) return;
    if (choice === p.choice) return toast('This setting is already saved.');
    const labels = destinationLabels(p);
    const policy = { feature: 'hostDestination', hostId: h.id, choice, revision: p.revision };
    return V.confirm.dialog({
      heading: `Change certificate requests on ${h.hostname}?`,
      body: html`<p>Current setting · ${labels[p.choice]}</p><p>New setting · <strong>${labels[choice]}</strong></p>
        <p>Applies to new requests. Pending requests, service roles and delivery permissions stay the same.</p>`,
      confirm: 'Save setting',
      change: { action: 'access.configure', policy },
      send: (proof) => api.call('changeAccessPolicy', { body: { ...policy, ...proof } }),
      done() {
        toast('Setting saved. Compatible agents receive it at the next check-in.');
        V.app.reload();
      },
    });
  });

  // The host detail has already loaded each visible consumer with its saved bindings.
  function roleImpact(before, after, services) {
    const removed = roleKeys.filter((k) => before?.split('+').includes(k) && !after.split('+').includes(k));
    if (!removed.length) return '';
    const affected = [];
    for (const c of services || []) for (const b of c.bindings || []) {
      const needs = [b.kind];
      if ((b.kind === 'sstp' && b.params?.['option.sstp_owner'] === 'IIS wildcard') ||
          (b.kind === 'rds_role' && b.params?.role === 'RDWebAccess')) needs.push('iis');
      if (b.kind === 'rds_role' && b.params?.role === 'RDRedirector') needs.push('rdp_listener');
      const lost = removed.filter((k) => needs.includes(k));
      if (lost.length) affected.push(html`<li class="break"><strong>${c.name}</strong> · ${b.label}
        <small>${b.certificateName} · Requires ${roleNames(lost.join('+'))}</small></li>`);
    }
    return html`<div class="notice"><strong>Removing ${roleNames(removed.join('+'))}</strong>
      ${affected.length ? html`<p>These bindings need the roles you are removing. Future deliveries and rollbacks can stop here.</p>
        <ul class="spaced-list">${affected}</ul>` : html`<p>No affected bindings are visible in this host view.</p>`}
      <p>Installed certificates stay in place. Check for changes made since you opened this page.</p></div>`;
  }

  function windowsRoles(h) {
    if (h.linux || !h.agent_version || h.state !== 'active') return '';
    const report = h.windows_role_report;
    const saved = h.windows_roles;
    const pending = report && report !== 'blocked' && saved && report !== 'managed:' + saved;
    const current = report?.split(':')[1];
    const selected = (saved || current || '-').split('+');
    return panel('Windows service roles', html`
      ${!report ? html`<p>Roles not reported. Use the Windows agent service with worker 1.1.35 or later. A scheduled task cannot receive role changes.</p>`
        : report === 'blocked' ? html`<p class="notice">Delivery to Windows services is disabled on this computer. Only a local administrator can lift that block.</p>`
        : html`<p>${report.startsWith('local:') ? 'Local settings' : 'Agent confirmed'} · <strong>${roleNames(current)}</strong></p>`}
      ${!current && saved && html`<p>Saved in the console · <strong>${roleNames(saved)}</strong>. This selection applies again when the agent can accept it.</p>
        ${saved !== '-' && h.mode === 'deliver' && may('manage') && !api.isSample() && button('Revoke saved roles…', { action: 'review-host-roles', data: { id: h.id, revoke: 'all' } })}`}
      ${pending && html`<p class="notice" role="status">Saved in the console · ${roleNames(saved)}. Waiting for the agent to confirm.</p>`}
      ${h.mode !== 'deliver' ? html`<p>Inspect only is on. Allow delivery before changing service roles.</p>`
        : may('manage') && current && !api.isSample() && html`<details class="destination" id="host-service-roles">
          <summary>Edit service roles</summary>
          <fieldset><legend>Allow certificate changes on ${h.hostname}</legend>
          ${roleKeys.filter((k) => knowsRole(h, k)).map((k) => html`<label class="${restartNotes[k] ? 'check dependent' : 'check'}"><input type="checkbox" name="service-role" value="${k}" ${selected.includes(k) && html`checked`} /><span>${providerLabels[k]}${restartNotes[k] && html`<small>${restartNotes[k]}</small>`}</span></label>`)}
          <p>Shared SSTP bindings and RD Web Access also need IIS. RD Redirector also needs RDP listener.${!knowsRole(h, 'http_sys_app') && ' HTTP.sys applications need Windows agent 1.1.40 or later.'}${newServices(h) && ` These need Windows agent 1.1.41 or later: ${newServices(h)}.`}</p>
          ${knowsRole(h, 'sql_server') && html`<p>Only this selection can allow ${consoleOnly.map((k) => providerLabels[k]).join(', ')}. The local settings of the computer never do.</p>`}
          <p>Uncheck a service to stop future changes. Installed certificates stay in place. Store-only delivery is separate.</p>
          ${button('Review changes…', { action: 'review-host-roles', data: { id: h.id } })}
          </fieldset></details>`}`, { id: 'windows-service-roles' });
  }

  V.actions.register('review-host-roles', (el) => {
    const h = getHost(el.dataset.id);
    const revoke = el.dataset.revoke === 'all' && h?.windows_roles && h.windows_roles !== '-';
    if (!may('manage') || h?.mode !== 'deliver' || (!revoke && !h.windows_role_report?.includes(':')) || h.linux) return;
    const selected = revoke ? [] : [...el.closest('fieldset').querySelectorAll('input[name="service-role"]:checked')].map((e) => e.value);
    const roles = roleKeys.filter((k) => selected.includes(k) && (!restartNotes[k] || selected.includes(k.replace(/_restart$/, '')))).join('+') || '-';
    const previous = h.windows_roles || '';
    if (roles === previous) return toast('The selected roles are already saved.');
    const report = h.windows_role_report || '';
    const named = { type: 'worker_host', id: h.id };
    V.approvals.perform({
      heading: `Change service roles on ${h.hostname}`, confirm: 'Save roles', hasKey: false, noDefault: true,
      subjects: [{ ...named, name: h.hostname, environment: h.environment }], confirmObject: named,
      question: { action: 'enable_worker_delivery', workerHostId: h.id, windowsRoles: roles },
      body: html`<p>Current selection · ${roleNames(previous || report.split(':')[1])}</p>
        <p>Allow changes to <strong>${roleNames(roles)}</strong></p>
        ${!previous && report.startsWith('local:') && html`<p class="notice">Older agents did not distinguish a local refusal from permission that was never set. Confirm that this computer should accept the selected roles. A local block set with worker 1.1.35 or later still takes priority.</p>`}
        ${roleImpact(previous || report.split(':')[1], roles, V.current.data.services)}
        <p>The console will control these service roles. A previously approved delivery may use them on the next check-in. This does not approve any new delivery.</p>`,
      request: () => ['setHostRoles', { params: { id: h.id }, body: { roles, previous, report } }],
      done: revoke ? 'Saved roles revoked. Existing certificates remain in place.' : 'Roles saved. Refresh this host after the next agent check-in to confirm.', after: () => V.app.reload(),
    });
  });

  function usageReport(discovery, h, services = []) {
    if (!discovery) return html`<p>Service discovery was not reported. Check the Windows agent version and run Inspect host. Certificates without a reported binding may still be in use.</p>`;
    const coverage = Object.entries(discovery.coverage);
    const scope = {
      exchange: 'Local IIS settings plus service assignments from the Exchange snapshot. SMTP connector matches are candidates. Verify them separately.',
      adfs: 'Local TLS bindings and public service, token signing and decryption certificates, including rollover identities.',
      ldaps: 'NTDS candidates and local listener observations are separate. A server-side probe is still required.',
      tomcat: 'Local snapshot of configured connectors. Refresh the snapshot after any change. An alias candidate may never be served.',
      rds_role: 'Role assignments from the local broker snapshot. Check other deployments separately.',
    };
    const incomplete = coverage.filter(([,state]) => !['read', 'absent'].includes(state));
    const uses = [...discovery.uses].sort((a, b) => a.provider.localeCompare(b.provider) || a.place.localeCompare(b.place));
    const stateWords = { absent: 'Not installed', unavailable: 'Could not read', partial: 'Partly read', truncated: 'Result limit reached', unsupported: 'Not supported' };
    const stateText = (k, v) => v === 'read' ? (uses.some((u) => u.provider === k) || k === 'personal_store' ? 'Read' : 'Read · no references') : stateWords[v] || v;
    const noUses = h?.linux
      ? discovery.coverage.tomcat === 'read' ? 'No certificate references in the Tomcat snapshot.' : 'The Tomcat snapshot is unavailable or incomplete.'
      : 'No service references reported.';
    return html`<h3>${h?.linux ? 'Tomcat snapshot' : 'Bindings and certificate use on this host'}</h3>
      <p>Only a separate server probe verifies the endpoint. A missing reference does not prove that a certificate is unused.</p>
      ${incomplete.length > 0 && html`<p class="notice">Incomplete inspection · ${incomplete.map(([k, v]) => `${providerLabels[k] || k} (${v})`).join(', ')}</p>`}
      <details><summary>Inspection coverage</summary>
        ${table(['Source', 'Result', 'Scope'], coverage.map(([k, v]) => [providerLabels[k] || k, stateText(k, v), scope[k] || 'Local configuration']), 'Inspection coverage')}</details>
      ${uses.length ? table(['Service', 'Location or observation', 'Certificate', 'Actions'], uses.map((u) => [
        providerLabels[u.provider] || u.provider, html`<span class="break">${String(u.place).replace(/(:\d+):$/, '$1')}</span>${u.shared && html`<small>Shared registration</small>`}`,
        u.fingerprint ? ui.leafIdentity(u.fingerprint, [], null, h) : 'No leaf identified',
        serviceActions(h, u, services),
      ]), 'Discovered service settings') : html`<p>${noUses}</p>`}
      ${!h?.linux && serviceCatalogue(discovery, h, services)}`;
  }

  // ---- Linux services -------------------------------------------------------------------------
  // The agent reads which certificate files the services on a host use. The
  // report grants nothing: paths and units are allowed on the host only.
  const linuxReasons = {
    variable: 'a value uses a variable', include_missing: 'an included file is missing', file_unreadable: 'a configuration file cannot be read',
    syntax: 'a file has an unexpected syntax', limit: 'a size, count or time limit was reached', relative_path: 'a relative path has no known directory',
    included_command: 'part of the configuration comes from a command', other_format: 'TLS can also be set in a file of another format',
    config_not_found: 'the service runs, but its configuration was not found', key_unmatched: 'the private key of a certificate is not clear',
    home_directory: 'the agent has no access to home directories', external_source: 'a certificate comes from another source',
    path_characters: 'a path contains characters that cannot be shown',
  };
  const linuxBlockers = {
    path_not_allowed: 'The directory is not allowed on this host.', unit_not_allowed: 'The service is not allowed on this host.',
    owner_not_allowed: 'The file owner is outside the allowed scope. Allow its UID and GID for the directory.',
    shared_directory: 'The directory is reserved. Move the files to a directory for this service.',
    symbolic_link: 'The path contains a symbolic link. Set the path of the file itself in the service configuration.',
    directory_access: 'The directory or file must belong to root, without write access for others.',
    path_characters: 'The path contains characters that a delivery refuses.',
    file_extension: 'The file name needs the extension .pem, .crt, .cer, .cert or .key, or .p12 or .pfx for PKCS#12.',
    java_keystore: 'The agent does not write JKS keystores. Convert it to PKCS#12.', nss_database: 'The certificate is in an NSS database, which the agent neither reads nor changes. Monitor the LDAPS port to see which certificate it uses and to get expiry warnings.',
    key_unknown: 'The configuration does not name a private key file.', key_order: 'This service needs the key before the certificate in the same file. Use separate files.',
    acme_client: 'An ACME client on this host manages these files. The service needs other paths first.',
    unit_missing: 'No single systemd unit was found for this service.', separate_adapter: 'Add this system under Consumers as its own connection type.',
    own_ca: 'The service renews this certificate from its own CA.', container: 'Containers use this file. The agent does not restart containers here.',
    container_name: 'The name of this container does not fit a grant.', container_managed: 'Swarm or Kubernetes manages this container and replaces it. Deliver the certificate there.',
    container_stopped: 'This container does not run, and a delivery does not start it.', container_changed: 'Another container has this name now. Check it, then allow it again on the host.',
    container_copy: 'Harbor writes this file itself. Use the certificate that harbor.yml names.',
    container_stop_timeout: 'This container has a stop timeout above 15 seconds. The agent cannot wait that long.',
    unit_not_supported: 'The agent has no verified test and activation for this unit.',
    no_live_check: 'VERNIMP cannot check this certificate over the network, so it cannot confirm a delivery that restarts the service. To install only the files, use a binding for Linux PEM certificate and key files, then restart the service yourself.',
    no_unit_reload: 'This service needs a command other than systemd to load a certificate.', unresolved: 'The path of the certificate is not known.',
  };
  // Zabbix has a live check, but not every setup presents the certificate.
  const linuxByHand = ' To install only the files, use a binding for Linux PEM certificate and key files, then restart the service yourself.';
  const zabbixAgentNote = 'With its current settings, the agent does not present this certificate on its port. A live check needs an address in Server and cert in TLSAccept.' + linuxByHand;
  const linuxCheckNotes = {
    'zabbix-server': 'VERNIMP cannot check this server. It is part of a high-availability cluster, where only the active node answers, or it has no trappers.' + linuxByHand,
    'zabbix-proxy': 'This proxy has no trappers, so VERNIMP cannot check its certificate.' + linuxByHand,
    'zabbix-agent': zabbixAgentNote, 'zabbix-agent2': zabbixAgentNote,
  };
  // strongSwan finds the key by its content, so no setting can name it.
  const swanKeyNote = 'strongSwan finds the private key by its content, and the agent does not open keys. It names a key only if there is exactly one key file without a password and one certificate. Otherwise, enter the path of the key in the binding yourself.';
  // What a restart does to the users. The host administrator has to name it in the command.
  const linuxInterrupts = { openvpn: 'ends the connections of all users', freeradius: 'stops sign-ins to the network for a moment' };
  const linuxUncheckedNotes = {
    strongswan: ' Existing tunnels keep running with the previous certificate until they authenticate again. The reload also succeeds if strongSwan cannot use the certificate or key.',
    freeradius: ' Devices check the issuer and the name of this certificate when they sign in. If they do not trust the new one, they lose access to the network.',
  };
  const linuxFileStates = {
    missing: 'The file does not exist', unreadable: 'The file cannot be read', password_required: 'The file needs a password', unsupported: 'The format is not supported',
    no_certificate: 'The file contains no certificate', issuer_first: 'The first certificate in the file is an issuer', unresolved: 'The path is not known',
  };
  const linuxStates = { running: 'Running', stopped: 'Stopped', absent: 'No unit loaded', unknown: 'State unknown' };
  const linuxProtocols = { smtp_starttls: 'SMTP STARTTLS', postgresql_starttls: 'PostgreSQL', ftp_starttls: 'FTP with TLS', zabbix_tls: 'Zabbix TLS' };
  const linuxServicesOf = (h) => {
    const report = h?.linux && h.observations?.inventory?.result?.linux_services;
    return report && Array.isArray(report.services) ? report : null;
  };
  const linuxUses = (h, fp) => (linuxServicesOf(h)?.services || []).flatMap((s) => (s.uses || [])
    .filter((u) => sameFingerprint(u.fingerprint, fp)).map((u) => ({ s, u })));
  // Shown only for a path that needs no quoting in a shell.
  const plainPath = (s) => /^\/[a-zA-Z0-9._/-]{1,252}$/.test(s || '');
  // These go away when the service reads its files from a directory of its own.
  const linuxMoves = ['symbolic_link', 'acme_client', 'shared_directory', 'directory_access', 'path_characters', 'file_extension', 'java_keystore'];
  const needsHostSteps = (u) => !!u.certificate && !!u.blockers?.some((b) => linuxMoves.includes(b));
  // Harbor always needs a person, also when its files stay where they are.
  const hasHostSteps = (s, u) => needsHostSteps(u) || s.id === 'harbor' && !!u.certificate;
  const linuxBlocker = (s, b) => (b === 'no_live_check' && linuxCheckNotes[s.id]) || (b === 'key_unknown' && s.id === 'strongswan' && swanKeyNote) || (b === 'container' && s.id === 'harbor'
    && 'Harbor copies this certificate with its own script and must be restarted as a whole. VERNIMP can deliver the files. Then run the script on the host.') || linuxBlockers[b] || b;
  function linuxCommands(s, u) {
    const commands = [];
    // The steps for the host already contain the commands, in their order.
    if (s.check === 'unsupported' || u.blockers?.includes('no_live_check') || needsHostSteps(u)) return commands;
    if (u.blockers?.includes('path_not_allowed') || u.blockers?.includes('owner_not_allowed')) {
      const dirs = new Map();
      for (const [name, file] of [[u.certificate, u.certificate_file], [u.key, u.key_file], [u.chain, null]]) {
        if (!plainPath(name)) continue;
        const dir = name.slice(0, name.lastIndexOf('/')) || '/';
        const owner = dirs.get(dir) || { uids: [0], gids: [0] };
        dirs.set(dir, { uids: [...owner.uids, Number(file?.uid) || 0], gids: [...owner.gids, Number(file?.gid) || 0] });
      }
      // Every distinct owner, because the agent refuses any other one.
      const ids = (list) => [...new Set(list)].sort((a, b) => a - b).join(',');
      for (const [dir, { uids, gids }] of dirs)
        commands.push(`sudo vernimp-agent allow --path ${dir}${ids(uids) !== '0' || ids(gids) !== '0' ? ` --uids ${ids(uids)} --gids ${ids(gids)}` : ''}`);
    }
    if (u.container) {
      const docker = /^vernimp-container@([a-zA-Z0-9][a-zA-Z0-9_.-]{0,82})\.service$/.exec(u.unit || '');
      const allow = docker ? `--container ${docker[1]}` : /^[a-zA-Z0-9][a-zA-Z0-9:_.-]*\.service$/.test(u.unit || '') && `--quadlet ${u.unit}`;
      if (allow && u.blockers?.some((b) => b === 'unit_not_allowed' || b === 'container_changed')) commands.push('sudo vernimp-agent allow ' + allow);
    } else if (u.blockers?.includes('unit_not_allowed') && /^[a-z0-9_-]+$/.test(s.id) && /^[a-zA-Z0-9:_.@-]+\.service$/.test(u.unit || s.unit || ''))
      commands.push(`sudo vernimp-agent allow --service ${s.id} --unit ${u.unit || s.unit}${u.kind === 'pkcs12_unit' ? ' --profile pkcs12_unit' : ''}${linuxInterrupts[s.id] ? ' --action restart' : ''}`);
    return commands;
  }
  /** The steps for the host administrator. The server fills them in from the latest inspection. */
  function hostStepsView(plan) {
    const commands = [];
    const command = (text) => {
      commands.push(text);
      return html`<div class="host-command"><pre class="update-command">${text}</pre>${button('Copy', { data: { copy: commands.length - 1 } })}</div>`;
    };
    const line = (l) => [
      html`<span class="break">${l.file || 'Unit'}</span>${l.line > 0 ? html`<small>Line ${l.line}</small>` : l.file?.startsWith('/') && html`<small>The search above shows the line</small>`}`,
      html`<code class="break">${l.current}</code>`,
      html`<code class="break">${l.new}</code>${l.written && html`<small>Whole setting: <code class="break">${l.written}</code></small>`}`,
    ];
    const step = (s) => html`<li><h3>${s.title}</h3><p>${s.text}</p>
      ${(s.commands || []).map((c) => html`${c.text && html`<p>${c.text}</p>`}${command(c.command)}`)}
      ${s.lines?.length > 0 && table(['File', 'Replace', 'With'], s.lines.map(line), 'Paths to replace')}
      ${s.undo && html`<details><summary>Undo this step</summary><p>${s.undo.text}</p>${(s.undo.commands || []).map(command)}</details>`}</li>`;
    const markup = html`<h2 id="modal-title">${plan.convert ? 'Convert the keystore of' : plan.directory || plan.unavailable ? 'Move the certificate files of' : 'Deliver the certificate files of'} ${plan.label}</h2>
      ${plan.unavailable ? html`<p class="notice">${plan.unavailable}</p><p>The file is <code class="break">${plan.certificate}</code>.</p>`
        : html`<p>A root administrator does these steps on the host, in this order. VERNIMP does not run them. The service keeps its certificate until VERNIMP delivers a new one.</p>
      <dl class="definition">${plan.containers ? html`<div><dt>Restarted by a delivery</dt><dd class="break">${plan.containers}</dd></div>` : plan.unit && html`<div><dt>Service</dt><dd class="break">${plan.unit}</dd></div>`}
        <div><dt>Current file</dt><dd class="break">${plan.certificate}</dd></div>
        ${plan.directory && html`<div><dt>New directory</dt><dd class="break">${plan.directory}</dd></div>`}
        ${plan.not_after && html`<div><dt>Certificate expires</dt><dd>${dateTime(plan.not_after)}</dd></div>`}</dl>
      <ol class="host-steps">${plan.steps.map(step)}</ol>`}
      <div class="dialog-footer"><button type="button" id="host-steps-close">Close</button></div>`;
    return { markup, commands };
  }

  V.actions.register('linux-host-steps', async (el) => {
    if (!may('read') || api.isSample()) return;
    const { id, service, certificate, key = '', chain = '', unit = '' } = el.dataset;
    const root = openModal(html`<h2 id="modal-title">Steps for the host</h2><p role="status">Loading the steps…</p>`, { wide: true });
    const dialog = root.closest('dialog');
    const heading = $('#modal-title', root);
    let view;
    try {
      const host = await api.call('hostServiceSteps', { params: { id } });
      const plan = (host.serviceSteps || []).find((p) => p.service === service && p.certificate === certificate && (p.key || '') === key && (p.chain || '') === chain && (!unit || p.unit === unit));
      view = plan ? hostStepsView(plan) : { commands: [], markup: html`<h2 id="modal-title">Steps for the host</h2>
        <p class="notice">The latest inspection no longer lists this certificate. Close this and reload the host.</p>
        <div class="dialog-footer"><button type="button" id="host-steps-close">Close</button></div>` };
    } catch (error) {
      view = { commands: [], markup: html`<h2 id="modal-title">Steps for the host</h2><p class="notice">The steps could not be loaded. ${error.message}</p>
        <div class="dialog-footer"><button type="button" id="host-steps-close">Close</button></div>` };
    }
    // Another dialog can have opened while the request ran.
    if (!dialog?.open || $('#modal-title', root) !== heading) return;
    put(root, view.markup);
    $('#host-steps-close', root).onclick = closeModal;
    root.querySelectorAll('[data-copy]').forEach((copy) => {
      copy.onclick = async () => {
        try { await navigator.clipboard.writeText(view.commands[Number(copy.dataset.copy)]); toast('Command copied.'); }
        catch { toast('Could not copy. Select the command and copy it.'); }
      };
    });
  });

  // Several containers can read one file. A delivery restarts only its own.
  function containerActivation(s, u) {
    const others = [...new Set((s.uses || []).filter((x) => x.container && x.unit !== u.unit && x.certificate === u.certificate).map((x) => x.container))];
    return `A delivery restarts the container ${u.container}. It is unavailable for a short time.` +
      (others.length ? ` ${others.join(', ')} ${others.length > 1 ? 'read' : 'reads'} the same file and must be restarted by hand.` : '') +
      ' The agent cannot test this configuration first.';
  }
  /** Nothing confirms this delivery, so the text says what it does and what stays unknown. */
  function uncheckedActivation(s, u) {
    const unit = linuxUnit(s, u) || s.label;
    const others = [...new Set((s.uses || []).filter((x) => x.unit && x.unit !== u.unit && x.certificate === u.certificate).map((x) => x.unit))];
    return (s.action === 'reload' ? `A delivery reloads ${unit}.` : `A delivery restarts ${unit}, which ${linuxInterrupts[s.id] || 'interrupts its connections'}.`) +
      (others.length ? ` ${others.join(', ')} ${others.length > 1 ? 'read' : 'reads'} the same file and must be ${s.action}ed by hand.` : '') +
      (linuxUncheckedNotes[s.id] || '') +
      (s.config_test ? '' : ' The agent cannot test this configuration first.') +
      (s.action === 'reload' ? '' : ' If the service does not keep running for 8 seconds after that, the agent restores the previous files. If systemd gives no clear answer, the agent changes nothing more on this host until you check it.') +
      ' VERNIMP cannot see over the network which certificate this service uses, so a delivery is never verified. To install only the files, use a binding for Linux PEM certificate and key files.';
  }
  const linuxActivation = (s, u) => u.container ? containerActivation(s, u) : s.check === 'none' ? uncheckedActivation(s, u) : !s.action ? '' : (s.id === 'gitlab' ? 'A delivery reloads the nginx of GitLab. The other parts of GitLab keep running. If GitLab renews this certificate through its own Let\u2019s Encrypt integration, turn that off first.'
    : s.action === 'reload' ? `A delivery reloads ${s.unit || s.label}.`
    : `A delivery restarts ${s.unit || s.label}, which interrupts its connections.`) +
    (s.config_test ? '' : ' The agent cannot test this configuration first.');
  const linuxCheckGap = linuxBlockers.no_live_check;

  // Docker itself is the unit of the row. A binding names the container.
  // OpenVPN has a unit for each configuration file.
  // Without a unit of its own, a file has none. The unit of the service is that of another file.
  const linuxNoUnit = (u) => !!u.blockers?.includes('unit_missing');
  const linuxUnit = (s, u) => (u.container || linuxNoUnit(u) ? u.unit : u.unit || s.unit) || '';

  /**
   * The binding a consumer would use for one place in a service configuration.
   * params names the place. fill holds the other file settings of the form.
   */
  function linuxSuggestion(s, u) {
    const params = { unit: linuxUnit(s, u) };
    const fill = {};
    const settings = (role, file, standard) => {
      if (!file) return;
      if (file.uid) fill[role + '_uid'] = String(file.uid);
      if (file.gid) fill[role + '_gid'] = String(file.gid);
      // A mode the agent refuses is left out, so that the default applies.
      if (file.mode !== standard && (standard === '0644' ? /^06[04][04]$/ : /^06[04]0$/).test(file.mode)) fill[role + '_mode'] = file.mode;
    };
    const role = u.kind === 'pkcs12_unit' ? 'pkcs12' : u.layout === 'combined' ? 'combined'
      : u.chain && u.chain !== u.certificate ? 'certificate' : 'fullchain';
    const separate = role === 'certificate' || role === 'fullchain';
    params[role + '_path'] = u.certificate;
    settings(role, u.certificate_file, separate ? '0644' : '0600');
    if (role === 'certificate') fill.chain_path = u.chain;
    if (separate) {
      fill.key_path = u.key;
      settings('key', u.key_file, '0600');
    }
    const protocol = Object.hasOwn(linuxProtocols, s.check) && linuxProtocols[s.check];
    const smtp = s.check === 'smtp_starttls';
    let reason = '';
    if (s.check === 'none') reason = u.kind === 'unchecked_unit' ? '' : linuxCheckGap;
    else if (s.check !== 'tls' && (!protocol || u.kind !== 'generic_unit')) reason = linuxCheckGap;
    else if (smtp && (s.unit !== 'postfix.service' || role !== 'fullchain' || Object.keys(fill).some((k) => /_[ug]id$/.test(k))))
      reason = 'The live check for SMTP STARTTLS needs postfix.service with a separate full chain and key that belong to root.';
    else if (protocol) {
      // The SMTP check accepts only the default modes.
      if (smtp) for (const k of Object.keys(fill)) if (k !== 'key_path') delete fill[k];
      fill['option.probe_protocol'] = s.check;
    }
    return { params, fill, reason, port: smtp ? 25 : u.port || s.port, sni: u.names?.find((n) => hostNameOK(n)) || '',
      note: linuxActivation(s, u) + (protocol ? ` The live check uses ${protocol}.` : '') };
  }

  /** The names of a reported leaf in one line. The certificate table below shows the rest. */
  function leafNames(h, fp) {
    const d = reportedDetails(h.observations.inventory.result.certificates?.find((c) => sameFingerprint(c.fingerprint, fp)) || {});
    const names = d?.dns?.length ? d.dns : [d?.cn || d?.name].filter(Boolean);
    if (!names.length) return 'SHA-256 ' + partial(fp);
    return names.slice(0, 3).join(', ') + (names.length > 3 ? ` and ${names.length - 3} more` : '');
  }

  // The name in the configuration of the service, or the name of the host.
  const ldapsAddress = (h, u) => {
    const name = [...(u.names || []), h.hostname].find((n) => hostNameOK(n));
    return name && u.port ? `${name}:${u.port}` : '';
  };

  function linuxServicesReport(h) {
    const report = linuxServicesOf(h);
    const heading = html`<h3>Services with certificates</h3>`;
    if (!report) return html`${heading}<p>This inspection has no service list. Update the agent, then choose Inspect host.</p>`;
    if (report.status === 'off') return html`${heading}<p>Service inspection is off on this host. To turn it on, run <code class="break">sudo vernimp-agent allow --service-inspection on</code> on the host and inspect it again.</p>`;
    if (report.status === 'unavailable') return html`${heading}<p class="notice">The agent could not report its services. Run <code class="break">sudo vernimp-agent services</code> on the host to see them.</p>`;
    const partly = (s) => s.reasons?.length > 0 && html`<small>Partly read · ${s.reasons.map((r) => linuxReasons[r] || r).join('; ')}</small>`;
    const service = (s, unit) => html`<strong>${s.label}</strong><small><span class="break">${unit || s.unit || 'No single unit'}</span> · ${linuxStates[s.state] || s.state}</small>`;
    const delivery = (s, u) => {
      if (u.blockers?.length) return u.blockers.map((b) => html`<div>${linuxBlocker(s, b)}</div>`);
      if (!u.kind) return 'Not available';
      return linuxSuggestion(s, u).reason || html`${chip('success', 'Allowed on this host')}<small>${linuxActivation(s, u)}</small>`;
    };
    const rows = report.services.flatMap((s) => (s.uses || []).map((u) => {
      const commands = linuxCommands(s, u);
      return [
        html`${service(s, linuxNoUnit(u) ? 'No single unit' : !u.container && u.unit)}${u.container && html`<small class="break">Container ${u.container}</small>`}${partly(s)}`,
        html`${u.fingerprint ? html`<span class="break">${leafNames(h, u.fingerprint)}</span>` : linuxFileStates[u.state] || 'No certificate read'}
          ${u.certificate && html`<small><code class="break">${u.certificate}</code></small>`}
          ${u.config && html`<small class="break">Set in ${u.config}${u.line > 0 && `, line ${u.line}`}</small>`}`,
        html`${delivery(s, u)}
          ${commands.length > 0 && html`<details><summary>Commands for the host</summary>${commands.map((c) => html`<div><code class="break">${c}</code></div>`)}</details>`}
          ${hasHostSteps(s, u) && h.id && may('read') && !api.isSample() && html`<div class="actions">${button(html`Steps for the host…<span class="visually-hidden"> for ${s.label}, ${u.certificate}</span>`,
            { action: 'linux-host-steps', data: { id: h.id, service: s.id, certificate: u.certificate, key: u.key || '', chain: u.chain || '', unit: !u.container && u.unit || '' } })}</div>`}`,
        u.blockers?.includes('nss_database') && may('manage') && !api.isSample() && ldapsAddress(h, u)
          ? button(html`Monitor expiry…<span class="visually-hidden"> of ${ldapsAddress(h, u)}</span>`, { action: 'monitor-add', data: { address: ldapsAddress(h, u), protocol: 'ldaps', name: `${s.label} ${u.unit || ''}`.trim() } }) :
        // A report at its size limit can name a file without listing its certificate.
        u.fingerprint && h.id && may('read') && !api.isSample() && h.observations.inventory.job_id &&
          h.observations.inventory.result.certificates?.some((c) => sameFingerprint(c.fingerprint, u.fingerprint))
          ? html`<a href="${reviewHref(h, u.fingerprint)}">${may('manage') ? 'Manage with VERNIMP' : 'See dependencies'}<span class="visually-hidden"> for ${s.label}, ${u.certificate}</span></a>` : '',
      ];
    }));
    const without = report.services.filter((s) => !s.uses?.length);
    const pending = report.services.some((s) => s.uses?.some((u) => linuxCommands(s, u).length));
    return html`${heading}
      <p>Read from the service configurations on this host. Private keys are not part of the report.</p>
      ${report.status === 'partial' && html`<p class="notice">Some configurations were not read completely. The list can miss certificates.</p>`}
      ${report.status === 'truncated' && html`<p class="notice">A limit was reached, so the list is incomplete. Run <code class="break">sudo vernimp-agent services</code> on the host to check there.</p>`}
      ${rows.length ? html`<div id="linux-services">${table(['Service', 'Certificate', 'Delivery', ''], rows, 'Services with certificates on this host')}</div>`
        : html`<p>No service configuration with a certificate was found.</p>`}
      ${pending && html`<p>A root administrator runs the commands on the host. They allow later deliveries and change no service. Then choose Inspect host again.</p>`}
      ${without.length > 0 && html`<details><summary>Services without a certificate · ${without.length}</summary>
        ${table(['Service', 'Result'], without.map((s) => [service(s), partly(s) || 'No certificate is configured.']), 'Services without a certificate')}</details>`}`;
  }

  // ---- words ----------------------------------------------------------------------------------
  const STATE = {
    pending: ['warning', 'Waiting for your review'],
    active: ['success', 'Active'],
    suspended: ['warning', 'Paused after restore'],
    revoked: ['neutral', 'Revoked'],
  };
  const reviewHref = (host, fp) => `#hosts/${encodeURIComponent(host.id)}/certificates/${fp.toLowerCase()}?inspection=${encodeURIComponent(host.observations.inventory.job_id)}`;
  function serviceActions(h, use, services) {
    const inventory = h?.observations?.inventory;
    if (h?.id && inventory?.job_id && may('manage') && !api.isSample() && /^[a-f0-9]{64}$/i.test(use.fingerprint) &&
        inventory.result?.certificates?.some(c => sameFingerprint(c.fingerprint, use.fingerprint)))
      return linkButton('Manage with VERNIMP', reviewHref(h, use.fingerprint));
    if (h?.linux || !roleKeys.includes(use.provider) || !use.fingerprint || !h.connection_profile_id ||
        h.state !== 'active' || !may('manage') || api.isSample()) return '';
    const found = services.flatMap((c) => (c.bindings || []).filter((b) => b.kind === use.provider &&
      b.versions?.some((v) => sameFingerprint(v.fingerprint, use.fingerprint))).map((b) => ({ c, b })));
    // A shared leaf can occur on several listeners. A fingerprint alone
    // cannot tell which site a binding belongs to.
    const review = found.map(({ c, b }) => html`<a href="#consumers/${encodeURIComponent(c.id)}?binding=${encodeURIComponent(b.id)}">Review ${c.name} · ${b.label || b.kind}</a>`);
    // A reference is a proposal only. The binding editor validates the service,
    // the certificate and the target. It never trusts a free-form display name.
    const query = new URLSearchParams({ kind: use.provider, place: use.provider });
    const free = services.filter((c) => !V.model.consumerConflict(c, { kind: use.provider }));
    const options = free.length ? free.map((c) => linkButton(free.length === 1 ? 'Set up delivery…' : c.name, `#consumers/${encodeURIComponent(c.id)}/bind?${query}`))
      : [linkButton('Add a consumer', `#consumers/new?connection=${encodeURIComponent(h.connection_profile_id)}&${query}`)];
    if (review.length) return html`<div>${review}</div><details><summary>Set up another binding…</summary>${options}</details>`;
    return options.length === 1 ? options[0] : html`<details><summary>Set up delivery…</summary>${options}</details>`;
  }

  const MODE = {
    inspect: ['info', 'Inspect only'],
    deliver: ['success', 'Delivers certificates'],
  };
  const MODE_SENTENCE = {
    inspect: 'For certificate work, VERNIMP only reads from this host. It checks which certificates are installed and what each binding serves.',
    deliver: 'VERNIMP delivers the certificates it has been approved to deliver to this host, private keys included.',
  };
  const REASON = {
    host_suspended_after_restore: 'This instance was restored from a backup. Compare the key fingerprint on the host with the one VERNIMP holds, then reinstate it. Deliveries to it wait until you do.',
    host_revoked: 'The host was revoked or rejected. It has to enroll again.',
    host_identity_expired: 'The host’s identity expired. It has to enroll again and be confirmed.',
  };
  const KIND = { iis: 'IIS', rdgw: 'Remote Desktop Gateway', rdp_listener: 'Remote Desktop listener' };
  const UPDATE_POLICY = { off: 'Off', manual: 'Manual', automatic: 'Automatic' };
  const UPDATE_STATE = {
    queued: 'Queued', leased: 'Offered to the host', downloaded: 'Waiting for the replacement to connect',
    succeeded: 'Connected on the new version', rolled_back: 'Previous version restored', cancelled: 'Cancelled before download',
    unknown: 'No outcome reported',
  };
  const hostState = (h, silent) => {
    if (h.state === 'active' && silent) return chip('warning', 'Silent');
    return chip(...(STATE[h.state] || ['neutral', h.state]));
  };
  const modeChip = (h) => {
    if (h.mode !== 'deliver' || h.linux) return chip(...(MODE[h.mode] || ['neutral', h.mode || 'Not reported']));
    if (h.windows_role_report === 'blocked') return chip('warning', 'Service changes blocked');
    if (h.windows_roles && h.windows_role_report !== 'managed:' + h.windows_roles) return chip('warning', 'Role change pending');
    if (h.windows_roles === '-') return chip('info', 'Store only');
    return chip(...MODE.deliver);
  };
  // A Linux file may be shared or copied. Associate a unit only with the
  // same path and SHA-256, and never render the password reference or key.
  const certificatePath = (p) => p?.certificate_path || p?.fullchain_path || p?.combined_path || p?.pkcs12_path;
  const linuxBinding = ({ params } = {}) => html`<span class="break">${params?.unit || 'Files only'}</span><small><code class="break">${certificatePath(params) || 'Certificate path unavailable'}</code></small>`;
  const bindingWords = (b) => {
    const params = Object.entries(b?.params || {}).map(([k, v]) => `${k.replace(/_/g, ' ')} ${v}`).join(', ');
    return `${KIND[b?.kind] || b?.kind || 'Binding'}${params ? `: ${params}` : ''}`;
  };
  /** First and last eight characters: enough to recognise a key, not enough to copy it into the field below. */
  const partial = (fp) => `${fp.slice(0, 8)}…${fp.slice(-8)}`;

  // ---- the list -------------------------------------------------------------------------------
  const restoreOpen = (alerts) => !!V.backup?.restoreIsOpen(alerts);
  /** A pending host that asked to enroll without any code: an administrator adopts it into an environment. */
  const adoption = (h) => h.state === 'pending' && h.enrollmentMethod === 'adoption';
  const ENVIRONMENTS = [['lab', 'Lab'], ['staging', 'Staging'], ['production', 'Production']];
  /** An adoption request from a network in no configured environment waits as Unassigned. */
  const hostEnvironment = (h) => h.unassigned ? chip('neutral', 'Unassigned') : ui.environment(h.environment);
  /** Adoption off, or this request is unassigned and unassigned adoption is off. */
  const adoptionBlocked = (h) => h.adoptionDisabled || (h.unassigned && h.unassignedAdoptionDisabled);
  /** The short form of the key fingerprint the agent shows: four groups of four. */
  const matchCode = (h) => h.matchCode || (h.fingerprint || '').slice(0, 16).toUpperCase().replace(/(.{4})(?=.)/g, '$1 ');
  /** How a pending host enrolled, in the words of the list and the review dialog. Unreported: nothing. */
  const enrollmentWords = (h) => {
    if (h.state !== 'pending') return '';
    return enrollmentMethod(h);
  };
  /** The same for any host: a host that used a bulk code names it, also after the code was deleted. */
  const enrollmentMethod = (h) => {
    if (h.enrollmentMethod === 'adoption' && h.state !== 'pending') return 'Adopted without a code';
    if (h.enrollmentMethod === 'adoption') return h.unassigned ? 'Adoption request from an unassigned network' : 'Adoption request without a code';
    if (h.enrollmentMethod === 'bulk') return h.bulkCodeName ? `Bulk code ${h.bulkCodeName}` : 'Bulk code';
    return '';
  };
  const waiting = (pending, requests) => {
    if (pending === requests) return pending === 1 ? 'One adoption request waits for review.' : `${pending} adoption requests wait for review.`;
    const hosts = pending === 1 ? 'One host waits for review.' : `${pending} hosts wait for review.`;
    if (!requests) return hosts;
    return `${hosts.slice(0, -1)}, ${requests === 1 ? 'one of them an adoption request' : `${requests} of them adoption requests`} without a code.`;
  };
  const renameButton = (h) => may('manage') && !api.isSample() && ['active', 'suspended'].includes(h.state)
    && adminButton(html`Rename…<span class="visually-hidden"> ${h.hostname}</span>`, 'rename-host', h.id);
  V.actions.register('rename-host', (el) => {
    const h = getHost(el.dataset.id);
    if (!h || !renameButton(h)) return;
    const currentName = h.display_name || '';
    const root = openModal(html`<h2 class="break" id="modal-title">Rename ${h.hostname}</h2>
      <p>Only the label in Hosts changes. The computer name, connection and certificate bindings stay the same.</p>
      <div id="rename-host-form"></div>`);
    V.forms.mount($('#rename-host-form', root), {
      id: 'rename-host', labelledBy: 'modal-title', submit: 'Save name', onCancel: closeModal,
      fields: [{ name: 'name', label: 'Display name', type: 'text', value: currentName,
        hint: `Leave blank to show only ${h.hostname}.`,
        validate: (v) => {
          const label = String(v || '').trim();
          return !label || /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/.test(label) ? ''
            : 'Start with a letter or digit. Use up to 64 letters, digits, spaces, dots, hyphens or underscores.';
        } }],
      onSubmit: ({ name }) => api.call('renameHost', { params: { id: h.id }, body: { currentName, name: String(name || '').trim() } }),
      onSuccess() { closeModal(); toast('Host name saved.'); return V.app.reload(); },
    });
  });
  const inspectRow = (h) => h?.state === 'active' && may('deploy') && !api.isSample() &&
    button(html`Inspect host<span class="visually-hidden"> ${h.hostname}</span>`,
      { action: 'inspect-host', data: { id: h.id, report: 'host' } });
  const rowActions = (h, restoring) => {
    if (adoption(h) && adoptionBlocked(h)) return html`<small>${h.adoptionDisabled ? 'Adoption is disabled.' : 'Adoption from unassigned networks is disabled.'} Install with a code.</small>${adminButton('Reject…', 'reject-host', h.id)}`;
    if (adoption(h)) return adminButton('Adopt…', 'adopt-host', h.id, 'primary');
    if (h.state === 'pending') return adminButton('Review…', 'review-host', h.id, 'primary');
    if (h.state === 'suspended') {
      const reinstate = button('Reinstate…', { action: 'reinstate-host', data: { id: h.id }, tone: 'primary',
        allowed: may('manage') && !restoring, reason: restoring ? 'Acknowledge the restore first: a host is reinstated only after that.' : roleReason('manage') });
      const rename = renameButton(h);
      return rename ? ui.rowMenu(`host-actions-${h.id}`, h.hostname, reinstate,
        html`${rename}${adminButton('Remove host…', 'revoke-host', h.id, 'danger')}`) : reinstate;
    }
    if (h.state === 'active') {
      const inspect = inspectRow(h);
      const rename = renameButton(h);
      return rename ? ui.rowMenu(`host-actions-${h.id}`, h.hostname, inspect,
        html`${rename}${adminButton('Remove host…', 'revoke-host', h.id, 'danger')}`) : inspect;
    }
    return '';
  };
  const platforms = { 'windows-amd64': 'Windows x64', 'linux-amd64': 'Linux x64', 'linux-arm64': 'Linux ARM64' };
  // In tenant mode a download names the tenant of the page in a header, which a plain link cannot.
  const packageLink = (label, platform, { format, workerName, className = '' } = {}) => V.app?.session?.activeTenantId
    ? V.fileButton(format === 'configured' ? 'agentConfigured' : format === 'exe' ? 'agentInstaller' : 'agentZip', label, { platform, workerName, primary: className.includes('primary') })
    : html`<a class="${className}" download href="/api/v1/agent-packages/${encodeURIComponent(platform)}${format && `?format=${format}`}${workerName && `&workerName=${encodeURIComponent(workerName)}`}">${label}</a>`;
  // The license asks for the source next to every download of the agent (AGPL-3.0, section 6).
  const packageSource = (list) => {
    const sources = [...new Map(list.filter((p) => /^https:\/\//.test(p.source || '')).map((p) => [p.source, p])).values()];
    return html`<p class="muted agent-source">The agent is free software. ${sources.map((p) =>
      html`<a href="${p.source}" target="_blank" rel="noopener noreferrer">Source code of version ${p.version}</a> · `)}<a href="../legal/" target="_blank" rel="noopener">${sources.length ? 'License' : 'License and source'}</a></p>`;
  };
  // The Windows wizard takes a code but does not require one. Without a code the host arrives as an
  // adoption request; either way it gets nothing until an administrator reviews it here.
  // Codes travel in files, never as arguments: process auditing and deployment tools can record command lines.
  const codeFileWhy = 'Codes go in a protected file because the system and deployment tools can record command lines.';
  function setupHelp({ packages = [], workerPort, workerNames = [], adoptionDisabled = false } = {}) {
    // The server can offer a host without a code to one tenant only.
    const codeNeeded = V.ui.inTenant() ? ' A host in a network that several tenants use, or that is assigned to none, needs a code.' : '';
    const windowsCode = adoptionDisabled
      ? html`Adoption is disabled. Use a one-use code from <strong>Add a host</strong> or a bulk code.`
      : html`An enrollment code is optional in the wizard. Enter a one-use code from <strong>Add a host</strong> or a bulk code if you have one. Without a code, the host arrives here as an adoption request.${codeNeeded}`;
    const port = Number(workerPort);
    const linuxEnrollment = adoptionDisabled
      ? html`Adoption is disabled. Run <code>sudo vernimp-agent enroll</code> and enter a one-use or bulk code at the hidden prompt.`
      : html`Run <code>sudo vernimp-agent enroll --adopt</code> to request adoption. If you have a code, run <code>sudo vernimp-agent enroll</code> and enter it at the hidden prompt.${codeNeeded}`;
    const names = (workerNames || []).filter((name) => typeof name === 'string' && hostNameOK(name));
    const named = names.find((name) => name === location.hostname) || names[0];
    const validPort = Number.isInteger(port) && port > 0 && port <= 65535;
    const example = `https://${named || 'worker.example.test'}:${validPort ? port : '<port>'}`;
    const available = packages?.filter((p) => Object.hasOwn(platforms, p.platform)) || [];
    const choices = available.length ? available : Object.keys(platforms).map((platform) => ({ platform }));
    const configured = named && validPort && available.filter((p) => p.platform !== 'windows-amd64' || p.setup_sha256);
    if (configured?.length) {
      const downloads = (host) => configured.map((p) => packageLink(`${platforms[p.platform]} · ${p.version} (.zip)`, p.platform, { format: 'configured', workerName: host, className: 'button' }));
      return html`<h3>1. Download a configured installer</h3>
        <p>Ready for <strong class="break">${example}</strong>. Each ZIP includes the worker address and public root certificate. The one-use code stays separate.</p>
        <div class="actions">${downloads(named)}</div>
        ${packageSource(configured)}
        ${names.length > 1 && html`<details><summary>Use another worker address</summary>${names.filter((n) => n !== named).map((n) =>
          html`<p class="break">https://${n}:${port}</p><div class="actions">${downloads(n)}</div>`)}</details>`}
        <h3>2. Connect this computer</h3>
        <p>Extract the entire ZIP into a new administrator-only folder. Keep <code>vernimp-setup.json</code> next to the installer. Compare the worker address and root SHA-256 with a trusted administrator before continuing.</p>
        ${V.app.internalCaFingerprint && html`<p>Root SHA-256<br><code class="break">${V.app.internalCaFingerprint}</code></p>`}
        ${configured.some((p) => p.platform === 'windows-amd64') && html`<p><strong>Windows</strong> · Run <code>VERNIMP-Setup.exe</code> as administrator. Check the detected DNS name. ${windowsCode}</p>`}
        ${configured.some((p) => p.platform === 'windows-amd64') && html`<details class="destination">
          <summary>Silent Windows installation</summary>
          <p>Run as administrator with the setup JSON beside the installer. Replace HEX with the independently verified root SHA-256.</p>
          <code class="break">VERNIMP-Setup.exe /S /ROOTSHA256=HEX${adoptionDisabled ? ' /CODEFILE="PATH"' : ''}</code>
          <p>${adoptionDisabled ? 'Replace PATH with a protected local file that holds the one-use or bulk code.' : html`To request adoption, omit <code>/CODEFILE</code>. To use a one-use or bulk code, add <code>/CODEFILE="PATH"</code> with a protected local file that holds the code.`} ${codeFileWhy} Remove the file after use. Reopen setup on the computer to compare its match code before you adopt or confirm it here.</p>
          <p>${adoptionDisabled ? 'In the interactive wizard, enter the code when setup asks for it.' : 'In the interactive wizard, the code prompt is optional.'}</p>
        </details>`}
        ${configured.filter((p) => p.platform !== 'windows-amd64').map((p) => html`<details class="destination">
          <summary>${platforms[p.platform]} installation</summary>
          <p>On a systemd host, make the binary executable. Add <code>--hostname server.example.test</code> if the local name is incomplete.</p>
          <code class="break">sudo ./vernimp-agent-${p.platform} install --setup ./vernimp-setup.json</code>
          <p>${linuxEnrollment} Check <code>sudo vernimp-agent status</code> after confirmation.</p>
          <p>For silent installation, add <code>--silent --root-sha256 HEX</code> with the independently verified root fingerprint. ${adoptionDisabled ? html`Add <code>--code-file PATH</code> with a root-only file that holds the code.` : html`To request adoption, omit <code>--code-file</code>. To use a one-use or bulk code, add <code>--code-file PATH</code> with a root-only file that holds the code.`} ${codeFileWhy} Remove the file after setup.</p>
          <p>${adoptionDisabled ? 'Enrolling by hand, enter the code at the hidden prompt.' : 'Enrolling by hand, a code is optional. Without one, use the adoption command above.'}</p>
        </details>`)}
        <details class="destination"><summary>Verify downloads or install manually</summary>
          <p>Compare the executable with a trusted release record. SHA256SUMS in the ZIP detects damage only.</p>
          ${available.map((p) => html`<p>${platforms[p.platform]} · SHA-256<br><code class="break">${p.setup_sha256 || p.binary_sha256}</code><br>
            ${p.setup_sha256 && html`${packageLink('Download Windows installer (.exe)', 'windows-amd64', { format: 'exe' })} · `}
            ${packageLink(`${platforms[p.platform]} support ZIP`, p.platform)}</p>`)}
          ${packageSource(available)}
          <a download="vernimp-internal-ca.pem" href="/api/v1/internal-ca">Download the internal root certificate</a>
        </details>`;
    }
    return html`<h3>1. Check the worker address</h3>
      ${named && validPort ? html`<p><code class="break">${example}</code><br>Covered by the worker certificate. Confirm the machine can reach it before setup.</p>
        ${names.length > 1 && html`<details><summary>Other names on this certificate</summary>${names.filter((n) => n !== named).map((n) => html`<p><code class="break">https://${n}:${port}</code></p>`)}</details>`}`
        : html`<p>Replace <code class="break">${example}</code> with the private HTTPS address from the server administrator. Its name must match the worker certificate.</p>`}
      ${!validPort && html`<p class="notice">No worker port was reported. Check that the private worker listener is enabled before creating a code. Open Settings → Console address → Server settings for the address and setup steps.</p>`}
      <h3>2. Prepare the machine</h3>
      <p><a download="vernimp-internal-ca.pem" href="/api/v1/internal-ca">Download the internal root certificate</a>. Compare its SHA-256 through a separate trusted channel. Keep the PEM file for setup.</p>
      ${V.app.internalCaFingerprint && html`<p>Root SHA-256<br><code class="break">${V.app.internalCaFingerprint}</code></p>`}
      ${!available.length && html`<p class="notice">This server has no installed agent packages. Check the installed release manifest and worker listener. A development checkout does not provide downloads.</p>`}
      ${choices.map((p) => {
        const windows = p.platform === 'windows-amd64';
        const binary = windows ? 'vernimp-agent.exe' : 'vernimp-agent-' + p.platform;
        if (windows && p.setup_sha256) return html`<div class="destination">
          <h4>Windows x64 · ${p.version}</h4>
          <div class="actions">${packageLink('Download Windows installer (.exe)', 'windows-amd64', { format: 'exe', className: 'button primary' })}</div>
          ${packageSource([p])}
          <ol class="spaced-list">
            <li>On a new host, verify the installer and run it as an administrator. Enter the worker HTTPS address, choose the root PEM and confirm its SHA-256.</li>
            <li>Check the proposed Windows DNS name. ${windowsCode}</li>
            <li>Without a code, setup installs the service right away and can be closed. Compare the match code in <strong>Hosts</strong> and adopt the host. With a code, compare the public key, confirm the host and return to the wizard to install the service. Hosts start in inspect mode.</li>
          </ol>
          <details><summary>Verify the download and review requirements</summary>
            <p>Installer SHA-256<br><code class="break">${p.setup_sha256}</code></p>
            <p>Compare with the release build record. Windows PowerShell 5.1 and .NET Framework 4.8 are required. Script execution policy still applies. Update an enrolled host from its Agent updates panel.</p>
            ${packageLink('Download support ZIP', 'windows-amd64')}
          </details></div>`;
        return html`<details class="destination" name="agent-platform">
          <summary>${platforms[p.platform]}${p.version ? ' · ' + p.version : ''} — ${p.version ? 'Download and install' : 'Installation steps'}</summary>
          ${p.version && html`<div class="actions">${packageLink(`Download ${platforms[p.platform]} ZIP`, p.platform, { className: 'button' })}</div>
            ${packageSource([p])}
            <p>${binary} · SHA-256<br><code class="break">${p.binary_sha256}</code></p>
            <p>Verify the executable against the matching private release manifest. Check scripts against that release’s source. SHA256SUMS in the ZIP detects damage but cannot prove who published it.</p>`}
          ${windows ? html`<ol class="spaced-list">
            <li>Use a new host and elevated Windows PowerShell 5.1. Save the root PEM beside the extracted files. If your policy permits, use Properties → Unblock on the verified ZIP before extraction. Extract into a folder writable only by Administrators and SYSTEM. Keep the system execution policy in place.</li>
            <li>Use <strong>Add a host</strong> to create a code. From that folder, substitute the worker address and independently verified root fingerprint.<p><code class="break">.\\Setup-Agent.ps1 -ServerUrl '${example}' -UseWindowsDnsName -RootFingerprint '&lt;verified SHA-256&gt;'</code></p>
              Compare the displayed DNS name and suffix before entering the code at the hidden prompt. For an explicit name, replace <code>-UseWindowsDnsName</code> with <code>-HostName 'server.example.test'</code>.</li>
            <li>Confirm the pending host as described below. Once active, run <code>.\\vernimp-agent.exe install</code> from the same folder to switch to the Windows service. Check <code>.\\vernimp-agent.exe status</code>.</li>
          </ol>` : html`<ol class="spaced-list">
            <li>On a systemd host, extract into a root-owned folder and save the root PEM there. Make the binary executable. Replace both example names, then install from that folder.<p><code class="break">sudo ./${binary} install --server ${example} --hostname server.example.test --root ./vernimp-internal-ca.pem</code></p></li>
            <li>${linuxEnrollment}</li>
            <li>Confirm the pending host as described below. Check <code>sudo vernimp-agent status</code>. Run <code>sudo vernimp-agent services</code> to list the services that use a certificate. Approve directories and service units locally before allowing delivery.</li>
          </ol>`}
        </details>`;
      })}`;
  }

  const confirmHost = html`<h3>3. Confirm the host</h3><p>In <strong>Hosts</strong>, choose <strong>Review</strong> or, for a host enrolled without a code, <strong>Adopt</strong>. Compare its name, source IP and match code (for a code: the public key fingerprint) with the machine. Confirm only a match. A pending host gets no work and no keys until then. Wait for <strong>Active</strong> and a recent contact, then choose <strong>Inspect host</strong>. New hosts start in inspect mode.</p>`;

  const installerData = () => {
    const data = V.current.data;
    const source = data?.values?.hosts;
    return source ? { packages: source.agent_packages, workerPort: source.worker_port, workerNames: source.worker_names, adoptionDisabled: source.adoptionDisabled } : data || {};
  };

  V.actions.register('agent-downloads', () => {
    const data = installerData();
    openModal(html`<h2 id="modal-title">Download an agent</h2>
      <p>Choose your platform. Every new host waits for your confirmation before it can receive work.</p>
      ${setupHelp(data)}${confirmHost}
      <div class="dialog-footer">${adminButton('Add a host…', 'add-host', '', 'primary')}</div>`);
  });

  // ---- bulk enrollment codes ------------------------------------------------------------------
  // A bulk code lets several machines ask to enroll. It never grants anything by itself: every host
  // that uses it waits as pending for the same fingerprint review as a one-use code.
  const NAME_MAX = 64;
  const codeExpired = (c) => !!c.expiresAt && !(Date.parse(c.expiresAt) > ui.clock.now());
  const codeState = (c) => {
    if (c.revokedAt) return html`${chip('neutral', 'Revoked')}<small>${dateTime(c.revokedAt)}</small>`;
    if (codeExpired(c)) return chip('neutral', 'Expired');
    return chip('success', 'Active');
  };
  const codeIdentity = (c) => html`<p>${ui.environment(c.environment)} · Created ${dateTime(c.createdAt)}</p>`;
  const codeActions = (c) => html`${!c.revokedAt && !codeExpired(c) ? adminButton('Revoke…', 'revoke-enrollment-code', c.id, 'danger') : ''}
    ${adminButton('Delete…', 'delete-enrollment-code', c.id, 'danger')}`;
  // A device is listed by its host ID, never matched by name: two machines can report the same name.
  // Pending means the machine submitted a request; active and suspended mean an administrator confirmed it.
  const DEVICE_STAGE = {
    pending: 'Submitted · waiting for review',
    active: 'Confirmed',
    suspended: 'Confirmed · paused after restore',
    expired: 'Confirmed previously · enroll again to reconnect',
    request_expired: 'No longer available for review',
    revoked: 'Removed or rejected',
  };
  const codeDevices = (c) => (Array.isArray(c.devices) ? c.devices : []).filter((d) => d && typeof d.id === 'string' && d.id);
  function devicesCell(c) {
    const devices = codeDevices(c);
    if (!devices.length) return html`<span class="muted">None</span>`;
    const confirmed = devices.filter((d) => d.state === 'active').length;
    const paused = devices.filter((d) => d.state === 'suspended').length;
    const submitted = devices.filter((d) => d.state === 'pending').length;
    const counts = [confirmed && `${confirmed} active`, paused && `${paused} paused`, submitted && `${submitted} waiting for review`].filter(Boolean).join(', ');
    const names = new Map();
    for (const d of devices) names.set(d.hostname, (names.get(d.hostname) || 0) + 1);
    const sorted = [...devices].sort((a, b) => String(a.hostname).localeCompare(String(b.hostname)) || a.id.localeCompare(b.id));
    return html`<details class="code-devices"><summary>${devices.length === 1 ? '1 device' : `${devices.length} devices`}${counts && html`<small>${counts}</small>`}</summary>
      <ul class="spaced-list" aria-label="Devices that used ${c.name}">${sorted.map((d) => {
        const [tone, label] = STATE[d.state] || (d.state === 'expired' ? ['warning', 'Identity expired']
          : d.state === 'request_expired' ? ['neutral', 'Request expired'] : ['neutral', 'Unknown']);
        return html`<li><a href="#hosts/${encodeURIComponent(d.id)}"><strong class="break">${d.hostname || 'Unnamed host'}</strong></a>
          ${names.get(d.hostname) > 1 && html`<small>Host ID ${d.id}</small>`}
          ${chip(tone, label)}<small>${DEVICE_STAGE[d.state] || 'State reported by the server'}</small></li>`;
      })}</ul></details>`;
  }
  function codesPanel({ items, error }) {
    const create = adminButton('New bulk code…', 'new-enrollment-code', '');
    const intro = html`<p>Several machines can enroll with one bulk code. Each machine still waits here as pending until you review its key fingerprint. Use <strong>Add a host</strong> for a single machine.</p>`;
    if (error) return panel('Bulk enrollment codes', html`${intro}<p class="notice" role="status" id="enrollment-codes-error">Bulk codes could not be read. ${error}</p>`, { id: 'enrollment-codes' });
    const byDate = (a, b) => String(b.createdAt).localeCompare(String(a.createdAt));
    const live = [...items].sort((a, b) => Number(!!a.revokedAt) - Number(!!b.revokedAt) || byDate(a, b));
    const uses = (c) => (Number.isInteger(c.uses) ? String(c.uses) : 'Not reported');
    return panel('Bulk enrollment codes', html`${intro}${live.length
      ? table(['Name', fit('Environment'), fit('Created'), fit('Expires'), fit('Uses'), 'Devices', fit('State'), ''], live.map((c) => [
          html`<strong class="break">${c.name}</strong>`, ui.environment(c.environment), dateTime(c.createdAt),
          c.expiresAt ? dateTime(c.expiresAt) : 'No expiry', uses(c), devicesCell(c), codeState(c), codeActions(c),
        ]), 'Bulk enrollment codes')
      : empty('No bulk codes', 'Create one before you install the agent on several machines. Revoke it when the rollout is done.', create)}`,
    { id: 'enrollment-codes', count: live.length, actions: live.length ? create : '' });
  }

  /** Shows a new bulk code once. The code lives only in this dialog's text node and is cleared on close. */
  function showBulkCode(root, result) {
    const dialog = root.closest('dialog');
    put(root, html`<h2 id="modal-title">Bulk code ${result.name}</h2>
      <p class="notice"><strong>Copy this code before closing.</strong> It cannot be shown again. Do not put it in a URL, command line, script or log.</p>
      <p><code class="break" id="bulk-code"></code></p><div class="actions"><button id="copy-bulk-code" type="button">Copy code</button></div>
      <dl class="definition"><div><dt>Environment</dt><dd>${ui.environment(result.environment)}</dd></div>
        <div><dt>Expires</dt><dd>${result.expiresAt ? dateTime(result.expiresAt) : html`No expiry<small>It works until you revoke it.</small>`}</dd></div></dl>
      <p>Enter the code only where agent setup asks for an enrollment code. Every machine that uses it appears in <strong>Hosts</strong> as pending and waits for your review.</p>
      <div class="dialog-footer"><button type="button" class="primary" id="bulk-code-close">Close and discard the code</button></div>`);
    const code = $('#bulk-code', root);
    code.textContent = result.code;
    result.code = '';
    dialog.addEventListener('close', () => {
      code.textContent = '';
      if (root.contains(code)) put(root, '');
    }, { once: true });
    $('#copy-bulk-code', root).onclick = async () => {
      try { await navigator.clipboard.writeText(code.textContent); toast('Bulk code copied.'); }
      catch { toast('Could not copy. Select the code and copy it before closing.'); }
    };
    $('#bulk-code-close', root).onclick = closeModal;
    $('#copy-bulk-code', root).focus?.();
  }

  V.actions.register('new-enrollment-code', () => {
    if (!may('manage') || api.isSample()) return;
    const root = openModal(html`<h2 id="modal-title">New bulk code</h2>
      <p>Machines that enter this code ask to enroll in the environment you choose. None of them gets work or keys until you review it.</p><div id="bulk-code-form"></div>`);
    const formRoot = $('#bulk-code-form', root);
    V.forms.mount(formRoot, {
      id: 'host-enrollment-code', submit: 'Create bulk code',
      fields: [
        { name: 'name', label: 'Name', type: 'text', required: true, hint: 'Name the rollout, for example the site or the batch of machines.',
          validate: (v) => !v.trim() ? 'Name is required.' : [...v.trim()].length > NAME_MAX ? `Use at most ${NAME_MAX} characters.`
            : /^[A-Za-z0-9][A-Za-z0-9 ._-]*$/.test(v.trim()) ? '' : 'Start with a letter or digit. Use letters, digits, spaces, dots, hyphens or underscores.' },
        V.settingsFields.environment(),
        { name: 'lifetime', label: 'Expiry', type: 'radio', required: true, value: 'expires',
          options: [{ value: 'expires', label: 'Expires at a set time' }, { value: 'never', label: 'No expiry' }],
          hint: 'A code without expiry works until you revoke it.' },
        { name: 'expiresAt', label: 'Expires', type: 'text', inputType: 'datetime-local', required: true, hint: 'Use your local time.',
          showWhen: (v) => v.lifetime !== 'never',
          validate: (v) => new Date(v).getTime() > ui.clock.now() ? '' : 'Choose a time in the future.' },
      ],
      onSubmit(values) {
        const body = { name: values.name.trim(), environment: values.environment };
        if (values.lifetime !== 'never') body.expiresAt = new Date(values.expiresAt).toISOString();
        return api.call('createHostEnrollmentCode', { body });
      },
      async onSuccess(result) {
        if (!root.closest('dialog')?.open || $('#bulk-code-form', root) !== formRoot) {
          result.code = '';
          // A new dialog can reuse the same modal body. Never reveal the
          // previous form's response there or leave an unseen code active.
          try {
            await api.call('revokeHostEnrollmentCode', { params: { id: result.id } });
            toast('The dialog closed before the code appeared. The unused code was revoked.');
          } catch {
            toast('The dialog closed before the code appeared. Check Bulk enrollment codes and revoke the unused code.');
          }
        } else showBulkCode(root, result);
        V.app.reload?.();
      },
    });
    const cancel = document.createElement('button');
    cancel.type = 'button'; cancel.textContent = 'Cancel'; cancel.onclick = closeModal;
    $('.form-actions', root)?.append(cancel);
  });

  V.actions.register('revoke-enrollment-code', (el) => {
    const c = V.current.data?.enrollmentCodes?.items?.find((item) => item.id === el.dataset.id);
    if (!c || c.revokedAt || !may('manage') || api.isSample()) return;
    V.approvals.perform({
      heading: `Revoke ${c.name}`, confirm: 'Revoke code', tone: 'danger', hasKey: false,
      body: html`${codeIdentity(c)}<p>This rejects pending requests made with this code and prevents new ones. Confirmed hosts keep their access. Revocation cannot be undone.</p>`,
      request: () => ['revokeHostEnrollmentCode', { params: { id: c.id } }],
      done: 'Bulk code revoked.', after: () => V.app.reload(),
    });
  });

  V.actions.register('delete-enrollment-code', (el) => {
    const c = V.current.data?.enrollmentCodes?.items?.find((item) => item.id === el.dataset.id);
    if (!c || !may('manage') || api.isSample()) return;
    const usable = !c.revokedAt && !codeExpired(c);
    const waiting = codeDevices(c).filter((d) => d.state === 'pending').length;
    V.approvals.perform({
      heading: `Delete ${c.name}`, confirm: 'Delete code', tone: 'danger', hasKey: false,
      body: html`${codeIdentity(c)}<p>${usable ? 'This revokes the code now.' : 'This code is already inactive.'}
        Deleting it rejects all pending requests.${waiting ? html` <strong>${waiting === 1 ? '1 device is' : `${waiting} devices are`} waiting for review.</strong>` : ''}</p>
        <p>Confirmed hosts keep their access.${codeDevices(c).length ? ' Each host that used this code still shows its name.' : ''} Deletion cannot be undone.</p>`,
      request: () => ['deleteHostEnrollmentCode', { params: { id: c.id } }],
      done: 'Bulk code deleted.', after: () => V.app.reload(),
    });
  });

  V.views.hosts = {
    section: 'hosts', title: 'Hosts',
    holdRefresh: ui.rowMenuOpen,
    async load() {
      // Bulk codes are an administrator's list. Other roles never ask for it, and sample mode has none.
      const codes = may('manage') && !api.isSample()
        ? api.call('hostEnrollmentCodes').then(({ items }) => ({ items: items || [] }), (error) => {
            if (error.status === 401 || error.updateHold) throw error;
            return { error: error.message };
          })
        : null;
      const [{ hosts, agent_updates, agent_packages, worker_port, worker_names, adoptionDisabled, unassignedAdoptionDisabled }, { alerts }, { connectionProfiles }, enrollmentCodes] =
        await Promise.all([...['hosts', 'alerts', 'connectionProfiles'].map((n) => api.call(n)), codes]);
      return { hosts: (hosts || []).map(h => ({ ...h, adoptionDisabled, unassignedAdoptionDisabled })), adoptionDisabled, updates: agent_updates, alerts, connectionProfiles, packages: agent_packages || [], workerPort: worker_port, workerNames: worker_names, enrollmentCodes };
    },
    render({ hosts: allHosts, updates, alerts, connectionProfiles, enrollmentCodes, adoptionDisabled, workerPort, workerNames }) {
      const hosts = allHosts.filter(h => h.state !== 'revoked');
      const removed = allHosts.filter(h => h.state === 'revoked');
      const add = adminButton('Add a host…', 'add-host', '', 'primary');
      const downloads = may('manage') && !api.isSample() && adminButton('Download agent', 'agent-downloads', '');
      const restoring = restoreOpen(alerts);
      const suspended = hosts.filter((h) => h.state === 'suspended');
      const pending = hosts.filter((h) => h.state === 'pending');
      const requests = pending.filter(adoption);
      const silentHosts = new Set(alerts.filter(a => a.state === 'open' && a.condition === 'host_silent').map(a => a.objectId));
      const connections = new Map(connectionProfiles.map(p => [p.id, p]));
      const stateWords = (h) => h.state === 'active' && silentHosts.has(h.id) ? 'Silent' : STATE[h.state]?.[1] || h.state;
      const environmentWords = (h) => h.unassigned ? 'Unassigned' : ui.ENVIRONMENTS[h.environment] || h.environment;
      return html`${title('Hosts', 'Install the agent, enroll the host and inspect its services. A consumer links a service to its certificate.', html`${may('read') && linkButton('LDAPS overview', '#hosts?show=ldaps')}${downloads}${hosts.length ? add : ''}`)}
        ${may('manage') && !api.isSample() && (!workerPort
          ? html`<p class="notice">No agent port was reported. ${V.ui.settingLink('#settings/address', 'Check the private agent listener', 'Ask the server administrator to check the private agent listener')} before enrolling computers.</p>`
          : !workerNames?.length ? html`<p class="notice">No eligible DNS name was reported for the agent certificate. ${V.ui.settingLink('#settings/address', 'Review the server names and agent listener', 'Ask the server administrator to review the server names and agent listener')} before using a configured installer.</p>`
          : V.ui.settingOpen('address') && html`<p class="hint">Windows tray links unavailable? <a href="#settings/address">Choose the console address for agents</a>.</p>`)}
        ${suspended.length > 0 && html`<p class="notice" id="hosts-suspended">${suspended.length === 1 ? 'One host is' : `${suspended.length} hosts are`} paused after a restore. Deliveries to ${suspended.length === 1 ? 'it wait' : 'them wait'} until ${restoring ? 'the restore is acknowledged and ' : ''}an administrator has compared the key fingerprint on ${suspended.length === 1 ? 'the host' : 'each host'} and reinstated ${suspended.length === 1 ? 'it' : 'them'}.${restoring && html` ${V.ui.settingLink('#settings/backup', 'Review the restore', '')}`}</p>`}
        ${pending.length > 0 && html`<p class="hint" id="hosts-pending">${waiting(pending.length, requests.length)} A pending host gets no work and no keys until an administrator confirms it. It then starts in Inspect only.</p>`}
        ${panel('Enrolled hosts', hosts.length ? V.tables.list('host', hosts, {
          caption: 'Enrolled hosts', noun: 'hosts', placeholder: 'Search host, address, version or connection', sort: 'name',
          search: (h) => [h.display_name, h.hostname, h.address, h.state, stateWords(h), h.mode, MODE[h.mode]?.[1], h.agent_version, UPDATE_POLICY[h.agent_update_policy],
            connections.get(h.connection_profile_id)?.name, enrollmentWords(h), environmentWords(h), h.environment],
          filters: [
            { id: 'state', label: 'Filter by state', all: 'All states', value: stateWords },
            { id: 'environment', label: 'Filter by environment', all: 'All environments', value: environmentWords },
            { id: 'mode', label: 'Filter by mode', all: 'All modes', value: (h) => MODE[h.mode]?.[1] },
          ],
          columns: [
            { id: 'name', label: 'Host', locked: true, value: (h) => h.display_name || h.hostname, cell: (h) => {
              const connection = connections.get(h.connection_profile_id);
              const method = enrollmentWords(h);
              return html`<a href="#hosts/${h.id}"><strong>${h.display_name || h.hostname}</strong></a>${h.display_name && html`<small>${h.hostname}</small>`}<small>${h.address}</small>${method && html`<small>${method}</small>`}${connection && html`<small>Target connection: ${connection.name}</small>`}`;
            } },
            { id: 'state', label: 'State', type: 'severity', value: (h) => h.state === 'active' && silentHosts.has(h.id) ? 3 : V.tables.urgency(STATE[h.state]?.[0] || 'neutral'), cell: (h) => {
              const silent = silentHosts.has(h.id);
              return html`${hostState(h, silent)}<small>${hostEnvironment(h)}</small>${silent && html`<small>Check the agent is running and can reach the worker HTTPS address.</small>`}${h.state === 'suspended' && html`<small>Deliveries to it wait.</small>`}`;
            } },
            { id: 'mode', label: 'Mode', value: (h) => h.state === 'active' || h.state === 'suspended' ? MODE[h.mode]?.[1] : '',
              cell: (h) => h.state === 'active' || h.state === 'suspended' ? modeChip(h) : html`<span class="muted">Not applicable</span>` },
            { id: 'version', label: 'Agent', value: (h) => h.agent_version, cell: (h) => html`${h.agent_version || 'Not reported'}<small>Last seen ${when(h.last_seen, { none: 'Never' })}</small><small>Update policy · ${UPDATE_POLICY[h.agent_update_policy] || 'Unavailable'}</small>` },
            V.tables.plain('address', 'Address', (h) => h.address, { type: 'ip' }),
            V.tables.time('seen', 'Last seen', (h) => h.last_seen),
            { id: 'environment', label: 'Environment', optional: true, value: environmentWords, cell: hostEnvironment },
            V.tables.plain('connection', 'Target connection', (h) => connections.get(h.connection_profile_id)?.name),
            V.tables.plain('platform', 'Platform', (h) => h.linux ? 'Linux' : h.agent_version ? 'Windows' : ''),
            V.tables.time('enrolled', 'Enrolled', (h) => h.created),
            V.tables.time('identity', 'Agent certificate expires', (h) => h.not_after, 'Not known', { first: 'asc' }),
            { id: 'actions', label: 'Actions', locked: true, cell: (h) => html`<div class="row-actions">${rowActions(h, restoring)}</div>` },
          ],
        }) : empty('No hosts enrolled', may('manage')
          ? adoptionDisabled ? 'Download the agent and use Add a host to create an enrollment code. Adoption is disabled.'
            : 'Download the agent and request adoption from Windows setup or Linux. To prepare a one-use code instead, choose Add a host.'
          : 'Ask a VERNIMP administrator to enroll the Windows or Linux machine. Its first connection appears here for review.', may('manage') ? add : ''), { count: hosts.length })}
        ${may('manage') && !api.isSample() && enrollmentCodes && codesPanel(enrollmentCodes)}
        ${removed.length > 0 && html`<details class="destination"><summary>Removed and rejected hosts (${removed.length})</summary>
          <p>These agent identities have been revoked. Enroll again to reconnect a machine.</p>
          ${V.tables.list('removed-host', removed, {
            caption: 'Removed and rejected hosts', noun: 'hosts', placeholder: 'Search host or address', sort: '-seen', prefix: 'removed', quiet: true,
            search: (h) => [h.hostname, h.address],
            columns: [
              { id: 'host', label: 'Host', locked: true, value: (h) => h.hostname, cell: (h) => html`<a href="#hosts/${h.id}">${h.hostname}</a>` },
              { id: 'address', label: 'Last address', type: 'ip', value: (h) => h.address, cell: (h) => h.address },
              { id: 'seen', label: 'Last seen', type: 'date', value: (h) => h.last_seen, cell: (h) => when(h.last_seen, { none: 'Never' }) },
              ...(may('manage') && !api.isSample() ? [{ id: 'actions', label: 'Actions', locked: true, fit: true, cell: (h) => adminButton(html`Delete permanently…<span class="visually-hidden"> ${h.hostname}</span>`, 'delete-host', h.id) }] : []),
            ],
          })}</details>`}
        ${updates && panel('Agent updates', html`<dl class="definition">
          <div><dt>Version in this release</dt><dd>${updates.available_version || 'Unavailable'}</dd></div>
          <div><dt>Automatic updates</dt><dd>${updates.automatic_updates ? 'On' : 'Off'}<small>Applies to lab and staging hosts set to Automatic.</small></dd></div>
        </dl>`, {
          actions: adminButton(updates.automatic_updates ? 'Pause automatic updates for lab and staging…' : 'Enable automatic updates for lab and staging…', 'automatic-agent-updates', ''),
        })}`;
    },
  };

  // ---- one host -------------------------------------------------------------------------------
  const observed = (iso) => (iso ? when(iso) : 'Not known');
  const updatePanel = (h, restoring) => {
    const updates = h.agent_updates;
    if (!updates) return '';
    const production = h.environment === 'production';
    const off = h.agent_update_policy === 'off';
    const exhausted = updates.policy_cause?.code === 'agent_update_retries_exhausted';
    const busy = ['queued', 'leased', 'downloaded'].includes(updates.latest?.state);
    const why = restoring ? 'Acknowledge the restore first.'
      : h.state !== 'active' ? 'Only an active host can update.'
      : !h.agent_update_supported ? 'The running agent has not reported support for console updates.'
      : !updates.available_version || !updates.available_sha256 ? 'This release has no agent for this platform.'
      : updates.available_version === h.agent_version ? 'This host is already on the available version.'
      : updates.policy_cause ? updates.policy_cause.sentence
      : busy ? 'An update for this host is in progress.'
      : production && h.agent_update_policy === 'automatic' ? 'Set Manual to approve a specific update.' : '';
    const actions = html`
      ${!off && !exhausted && button('Update agent…', { action: 'update-host-agent', data: { id: h.id }, allowed: may('manage') && !why, reason: may('manage') ? why : roleReason('manage') })}
      ${!exhausted && adminButton('Change update policy…', 'host-agent-update-policy', h.id)}`;
    return panel('Agent updates', html`<dl class="definition">
      <div><dt>Version in this release</dt><dd>${updates.available_version || 'Unavailable'}
        ${off && updates.update_available && html`<small>A newer release is available.</small>`}</dd></div>
      ${h.linux && updates.available_sha256 && html`<div><dt>Offered SHA-256</dt><dd><code class="break">${updates.available_sha256}</code>
        <small>Check the version and SHA-256 against a trusted release record. A root administrator must approve each version on this host.</small>
        <code class="break">sudo vernimp-agent allow --update-sha256 HEX --update-version VERSION</code></dd></div>`}
      <div><dt>Update policy</dt><dd>${UPDATE_POLICY[h.agent_update_policy] || 'Unavailable'}
        ${production && h.agent_update_policy_source && html`<small>${h.agent_update_policy_source === 'override' ? 'Host override' : 'Server default'}</small>`}
        ${off && html`<small>Updates are off on this host.</small>`}
        ${updates.policy_cause && !exhausted && html`<small>${updates.policy_cause.sentence}</small>`}
        ${!production && h.agent_update_policy === 'automatic' && !updates.automatic_updates && html`<small>Automatic updates are off for lab and staging.</small>`}</dd></div>
      ${updates.latest && html`<div><dt>Last update</dt><dd role="status">${UPDATE_STATE[updates.latest.state]}<small>${updates.latest.automatic ? 'Automatic' : 'Manual'} · Version ${updates.latest.version} · ${when(updates.latest.updated_at)}</small>${updates.latest.cause && html`<small>${updates.latest.cause.sentence}</small>`}</dd></div>`}
    </dl>${exhausted && V.causes.block({ code: updates.policy_cause.code, summary: updates.policy_cause.sentence, severity: 'warning' }, {
      retry: button('Set to Manual…', { action: 'host-agent-update-policy', data: { id: h.id, policy: 'manual' },
        allowed: may('manage'), reason: roleReason('manage') }),
    })}`, { actions });
  };
  /** The open delivery alerts of this host's consumers whose cause says that the host holds the place. */
  const onHost = (c, connection) => !!connection && c.adapterType === connection.adapter &&
    (c.connectionProfileId ? c.connectionProfileId === connection.id : c.connection === `${connection.host}:${connection.port}`);
  const reportedHolds = (alerts, consumers, connection) => {
    if (!connection) return [];
    const own = new Map(consumers.filter((c) => onHost(c, connection)).map((c) => [c.id, c]));
    return alerts.filter((a) => a.state === 'open' && a.condition.startsWith('deploy_failed:') && own.has(a.objectId) && V.causes.holds(a.cause))
      .map((alert) => ({ alert, consumer: own.get(alert.objectId) }));
  };

  // ---- installed certificates ---------------------------------------------------------------------
  // What the host reported about each certificate is display text only: the fingerprint identifies it.
  // details missing means none were supplied (an older agent or inspection, or the report's size
  // budget); details {} means the agent looked and found nothing it may show. Every value is escaped
  // by html; anything that is not the documented type is left out rather than shown.
  const text = (v) => (typeof v === 'string' ? v.trim() : '');
  function reportedDetails(c) {
    if (c.details === undefined || c.details === null) return null;
    const d = typeof c.details === 'object' && !Array.isArray(c.details) ? c.details : {};
    const dns = Array.isArray(d.dns_names) ? d.dns_names.map(text).filter(Boolean) : [];
    const out = { name: text(d.name), issuer: text(d.issuer), dns, more: d.more_dns_names === true && dns.length > 0 };
    if (text(d.friendly_name)) out.friendly = text(d.friendly_name);
    if (text(d.common_name)) out.cn = text(d.common_name);
    out.empty = !out.name && !out.issuer && !dns.length && !out.friendly && !out.cn;
    return out;
  }
  const sameFingerprint = (a, b) => !!a && !!b && String(a).toLowerCase() === String(b).toLowerCase();
  const placeWords = (u) => html`<span class="break">${catalogueLabel(u.provider)} · ${String(u.place).replace(/(:\d+):$/, '$1')}</span>`;
  // Soonest expiry first, as on Certificates; a certificate without a reported expiry goes last.
  const byExpiry = (a, b) => (Date.parse(a.not_after) || Infinity) - (Date.parse(b.not_after) || Infinity);

  /** Filter text against one row: every word must appear; a fingerprint may be typed with colons or spaces. */
  function inventoryMatch(rowText, query) {
    const q = String(query || '').trim().toLowerCase();
    if (!q) return true;
    const t = String(rowText || '').toLowerCase();
    const compact = q.replace(/[\s:]/g, '');
    if (/^[0-9a-f]{8,}$/.test(compact) && t.replace(/[\s:]/g, '').includes(compact)) return true;
    return q.split(/\s+/).every((word) => t.includes(word));
  }
  let inventoryQuery = { host: '', value: '' };

  function installedCertificates(h, inventory, certs, knownVersions) {
    const discovery = inventory.result?.discovery;
    const reported = certs.map((c) => ({ c, d: reportedDetails(c) }));
    const noneNamed = reported.length > 0 && reported.every(({ d }) => d === null);
    const rows = [...reported].sort((x, y) => byExpiry(x.c, y.c)).map(({ c, d }) => {
      const known = knownVersions.get(String(c.fingerprint || '').toLowerCase());
      const expiry = c.not_after ? ui.expiryState(c.not_after) : null;
      // Where the same inspection saw this certificate in use, so nobody compares fingerprints by eye.
      const uses = (discovery?.uses || []).filter((u) => sameFingerprint(u.fingerprint, c.fingerprint)).concat(catalogueUses(discovery, c.fingerprint));
      const units = h.linux ? (h.observations?.bindings || []).filter(({ binding, result, job_id }) =>
        inventory.job_id && job_id === inventory.job_id && binding?.params?.unit && sameFingerprint(result?.fingerprint, c.fingerprint) &&
        c.paths?.includes(certificatePath(binding.params))) : [];
      const configured = linuxUses(h, c.fingerprint).filter(({ s, u }, i, all) => all.findIndex((x) => x.s === s && (u.container || x.u.unit === u.unit)) === i &&
        !units.some((b) => b.binding.params.unit === linuxUnit(s, u)));
      const names = d === null
        ? html`<span class="muted">Name not reported</span>`
        : d.empty
          ? html`<span class="muted">No name to show</span><small>The host found no name it may show for this certificate.</small>`
          : html`${d.friendly && html`<strong class="break">${d.friendly}</strong><small>Windows friendly name</small>`}
            ${d.cn ? html`<div class="break">CN ${d.cn}</div>` : d.name ? html`<strong class="break">${d.name}</strong>` : html`<span class="muted">No subject name</span>`}
            ${d.issuer && html`<small class="break">Issuer: ${d.issuer}</small>`}
            ${d.dns.length > 0 && html`<small class="break">DNS: ${d.dns.join(', ')}${d.more && html` <span title="The certificate has more DNS names than the host reports.">+ more</span>`}</small>`}`;
      const record = known
        ? html`<small class="installed-record">VERNIMP certificate: <a href="#certificates/${encodeURIComponent(known.id)}">${known.name}</a>, version ${known.number}</small>`
        : html`<small class="installed-record muted">No matching version in this host’s bindings</small>`;
      const paired = known?.bindings?.length > 0 && html`<small class="installed-record">VERNIMP binding: ${known.bindings.map((b, i) =>
        html`${i > 0 && ', '}<a href="#consumers/${encodeURIComponent(b.consumerId)}?binding=${encodeURIComponent(b.bindingId)}">${b.consumer}</a>`)}</small>`;
      return [
        html`<span class="visually-hidden">Reported by the host: </span>${names}${record}
          <span class="installed-fingerprint">${h.linux ? 'SHA-256 ' : html`<span class="visually-hidden">Fingerprint </span>`}${ui.fingerprint(c.fingerprint)}</span>${c.paths?.map((path) => html`<small><code class="break">${path}</code></small>`)}`,
        html`${units.map((b) => html`<span class="break">${b.binding.params.unit}</span><small>Binding read ${when(b.observed_at)}</small>`)}
          ${uses.map((u) => html`${placeWords(u)}<br>`)}${configured.map(({ s, u }) => html`<div class="break">${s.label}${!linuxNoUnit(u) && (!u.container && u.unit || s.unit) && ` · ${!u.container && u.unit || s.unit}`}</div>`)}
          ${!uses.length && !units.length && !configured.length && (h.linux ? html`<span class="muted">No service reference reported</span>`
            : discovery ? html`<span class="muted">Not seen in a service binding</span>` : html`<span class="muted">Not reported</span>`)}${paired}
          ${h.id && inventory.job_id && /^[a-f0-9]{64}$/i.test(c.fingerprint) && may('read') && !api.isSample() && html`<div><a href="${reviewHref(h, c.fingerprint)}">${may('manage') ? 'Manage with VERNIMP' : 'See dependencies'}<span class="visually-hidden"> for ${partial(c.fingerprint)}</span></a></div>`}`,
        c.not_after ? html`${when(c.not_after)}${expiry && expiry.tone !== 'success' && html` ${chip(expiry.tone, expiry.label === 'Renewal due' ? 'Expiring soon' : expiry.label)}`}`
          : html`<span class="muted">Not reported</span>`,
      ];
    });
    const filter = certs.length > 5 && html`<div class="list-filter installed-filter">
        <label class="visually-hidden" for="installed-filter">Filter installed certificates</label>
        <input id="installed-filter" type="search" placeholder="Filter by name, issuer, DNS name, or fingerprint" autocomplete="off" spellcheck="false" aria-describedby="installed-filter-count" />
        <span class="muted" id="installed-filter-count" role="status"></span></div>`;
    return html`<p>Read ${when(inventory.observed_at)}.${certs.length > 0 && ` ${certs.length === 1 ? 'One certificate' : `${certs.length} certificates`}, soonest expiry first.`}</p>
      ${certs.length > 0 && html`<p class="muted" id="installed-note">${h.linux
        ? 'The agent can also find files installed outside VERNIMP. A unit appears here when its binding or its service configuration names this certificate.'
        : 'Name, issuer and DNS names are as the host reported them. The fingerprint identifies each certificate; “VERNIMP certificate” is the version VERNIMP issued with that fingerprint.'}</p>`}
      ${noneNamed && html`<p class="notice" id="installed-unnamed">Names were not part of this inspection. Inspect the host again: an agent that supports it then reports each certificate’s name, issuer and DNS names. Older agents report fingerprints only.</p>`}
      ${certs.length ? html`${filter}<div id="installed-certificates">${table(['Certificate', h.linux ? 'Service references' : 'Used by', fit('Expires')], rows, 'Certificates the host reported')}</div>
          <p id="installed-filter-empty" hidden>No installed certificate matches the filter. <button type="button" class="link" id="installed-filter-clear">Clear filter</button></p>`
        : h.linux ? html`<p>No certificates were reported in the allowed PEM files. Check the local delivery scope below.</p>`
          : html`<p>The host reported no certificates.</p>`}`;
  }

  /** Filters the installed certificates as people type; the text is kept while the page refreshes. */
  function bindInventoryFilter(main, hostId) {
    const input = main.querySelector('#installed-filter');
    if (!input) return;
    const rows = [...main.querySelectorAll('#installed-certificates tbody tr')];
    const count = main.querySelector('#installed-filter-count');
    const none = main.querySelector('#installed-filter-empty');
    const apply = () => {
      let shown = 0;
      for (const row of rows) {
        const match = inventoryMatch(row.textContent, input.value);
        row.hidden = !match;
        if (match) shown++;
      }
      count.textContent = input.value.trim() ? `${shown} of ${rows.length}` : '';
      none.hidden = shown > 0;
    };
    if (inventoryQuery.host === hostId) input.value = inventoryQuery.value;
    input.addEventListener('input', () => {
      inventoryQuery = { host: hostId, value: input.value };
      apply();
    });
    main.querySelector('#installed-filter-clear').onclick = () => {
      input.value = '';
      inventoryQuery = { host: hostId, value: '' };
      apply();
      input.focus();
    };
    apply();
  }
  V.hostInventory = { reportedDetails, inventoryMatch, usageReport, catalogue };

  // A review is tied to one immutable inspection ID and SHA-256. A subject
  // name alone can never connect an installed certificate to a service.
  const belongsTo = (c, profile) => !!profile?.id && c.connectionProfileId === profile.id && c.adapterType === profile.adapter;
  const selectorKey = (b) => JSON.stringify([b.kind, Object.keys(b.params || {}).sort()
    .filter((key) => !(b.kind === 'iis' && key === 'option.iis_ssl_mode' && b.params[key] === 'Auto'))
    .map((key) => [key, b.params[key]])]);

  // Discovery descriptions are untrusted. Only recognise the complete formats
  // emitted by the agent. These are form suggestions, never binding requests.
  function windowsSuggestion(use, host) {
    const place = text(use.place);
    const portOK = p => /^[1-9]\d{0,4}$/.test(p) && Number(p) <= 65535;
    const ipOK = ip => {
      if (ip === '*') return true;
      if (!(ip.includes(':') ? /^[\da-f:]+$/i : /^\d{1,3}(?:\.\d{1,3}){3}$/).test(ip)) return false;
      try {
        const name = ip.includes(':') ? '[' + ip + ']' : ip;
        return new URL('https://' + name).hostname === name;
      } catch { return false; }
    };
    switch (use.provider) {
      case 'iis': {
        const m = /^([a-zA-Z0-9][a-zA-Z0-9 _.-]{0,63}) (\*|[\d.]+|\[[a-fA-F0-9:]+\]):(\d+):([a-zA-Z0-9.-]*)$/.exec(place);
        if (!m || m[1] !== m[1].trim() || !portOK(m[3])) return;
        const ip = m[2].replace(/^\[|\]$/g, '').toLowerCase();
        const hostname = m[4].toLowerCase();
        if (!ipOK(ip) || (hostname && !hostNameOK(hostname))) return;
        return { params: { site: m[1], ip, port: m[3], hostname }, port: m[3] };
      }
      case 'winrm_https': {
        const m = /^(\*|IP:([\da-fA-F:.]+)):(\d+)$/.exec(place);
        if (m && portOK(m[3]) && (!m[2] || ipOK(m[2]))) return { params: { address: m[1] }, port: m[3] };
        return;
      }
      case 'rds_role': {
        const m = /^RDS (RDWebAccess|RDRedirector|RDPublishing) deployment$/.exec(place);
        if (m) return { params: { role: m[1] } };
        return;
      }
      case 'ldaps':
        if (place.toLowerCase() === 'local tls ' + host.hostname.toLowerCase() + ':636')
          return { params: { dc_fqdn: host.hostname } };
        return;
      case 'rdgw': {
        const m = /^RD Gateway HTTPS (\d+) RPC \d+$/.exec(place);
        return { params: {}, port: m && portOK(m[1]) ? m[1] : undefined };
      }
      case 'http_sys_app': {
        const m = /^(ip ([\d.]+|\[[a-f\d:]+\])|sni ([a-zA-Z\d.-]+)):(\d+) app ([a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12})$/.exec(place);
        const address = m && (m[3]?.toLowerCase() || m[2].replace(/^\[|\]$/g, ''));
        if (!m || !portOK(m[4]) || !(m[3] ? hostNameOK(address) : ipOK(address))) return;
        return { params: { address, port: m[4], app_id: m[5] }, port: m[4] };
      }
      case 'sql_server': {
        const m = /^Instance ([A-Za-z_#][A-Za-z0-9_#$]{0,15})$/.exec(place);
        // Named instances have no fixed port.
        return m ? { params: { instance: m[1] }, port: m[1] === 'MSSQLSERVER' ? '1433' : undefined } : undefined;
      }
      case 'reporting_services': {
        // One binding covers every application of the report server.
        const m = /^([A-Za-z0-9_]{1,64}) [A-Za-z0-9]{1,64} \S.*:(\d{1,5})$/.exec(place);
        return m ? { params: { instance: m[1] }, port: m[2] } : undefined;
      }
      case 'sstp': return { params: {}, port: '443' };
      case 'wmsvc': return { params: {}, port: /^Port (\d{1,5})$/.exec(place)?.[1] };
      case 'rdp_listener': return { params: {} };
    }
  }

  // Delivery options, secret references and key paths don't identify a
  // listener. Never put them into a proposed binding or navigation state.
  function serviceKey({ kind, params = {} }) {
    const fields = { iis: ['site', 'ip', 'port', 'hostname'], winrm_https: ['address'], rds_role: ['role'], http_sys_app: ['address', 'port', 'app_id'], sql_server: ['instance'], reporting_services: ['instance'] };
    const parts = roleKeys.includes(kind)
      ? (fields[kind] || []).map(k => text(params?.[k]).toLowerCase())
      : [params?.unit || '', certificatePath(params)];
    return JSON.stringify([kind, ...parts]);
  }

  function adoptionRows({ host, leaf, services, adapter }) {
    const { inventory, bindings } = host.observations;
    const discovery = inventory.result.discovery;
    const linux = host.linux;
    const rows = new Map();
    const local = services.flatMap(c => c.bindings.map(b => ({ c, b })));
    function add(kind, label, suggestion, reason, shared, more = {}) {
      const manifest = adapter.binding_kinds?.find(k => k.kind === kind && k.agent_platform === (linux ? 'linux' : 'windows'));
      if (!manifest) reason = 'This host has no supported binding for this service.';
      else if (!linux && host.windows_role_report === 'blocked') reason = 'Blocked on this computer by local policy.';
      const params = suggestion?.params || {};
      const key = suggestion ? serviceKey({ kind, params }) : JSON.stringify([kind, label, reason]);
      const paired = suggestion && local.find(({ b }) => serviceKey(b) === key);
      const previous = rows.get(key);
      if (previous) {
        previous.shared ||= shared;
        if (!previous.port) previous.port = suggestion?.port;
        return;
      }
      rows.set(key, { key, kind, label, params, port: suggestion?.port, shared, reason, paired, ...more });
    }
    const configured = linuxUses(host, leaf.fingerprint);
    for (const { s, u } of configured) {
      const label = [u.container ? `Container ${u.container}` : linuxUnit(s, u), u.certificate].filter(Boolean).join(' · ') || linuxStates[s.state] || 'No unit';
      const blocked = (u.blockers || []).map((b) => linuxBlocker(s, b)).join(' ') + (hasHostSteps(s, u) ? ' The page of the host has the steps.' : '');
      if (!u.kind || !linuxUnit(s, u) || !u.certificate) {
        // Without a binding kind the service is only explained.
        const key = JSON.stringify(['service', s.id, label]);
        rows.set(key, { key, kind: '', service: s.label, label, params: {}, reason: blocked || linuxBlockers.unresolved });
        continue;
      }
      const { params, fill, reason, port, sni, note } = linuxSuggestion(s, u);
      add(u.kind, label, { params, port }, blocked || reason, false, { service: s.label, fill, sni, note });
    }
    const apps = catalogueUses(discovery, leaf.fingerprint).filter((u) => V.model.CATALOGUE_KINDS.includes(u.provider));
    for (const use of [...(discovery?.uses || []), ...(linux ? [] : apps)]) {
      if (!apps.includes(use) && !sameFingerprint(use.fingerprint, leaf.fingerprint)) continue;
      // The service list names the same connector with its unit.
      if (use.provider === 'tomcat' && configured.some(({ s }) => s.id === 'tomcat')) continue;
      const kind = use.provider;
      const suggested = !linux && roleKeys.includes(kind) && windowsSuggestion(use, host);
      const reason = !apps.includes(use) && !['read', 'partial', 'truncated'].includes(discovery.coverage?.[kind])
        ? 'Inspection incomplete. Inspect the host again.'
        : !suggested ? kind === 'ldaps' ? 'Only an identified local listener on port 636 can be selected.'
          : 'The exact destination is unknown. Check the configuration on the host.' : '';
      add(kind, use.place, suggested, reason, use.shared);
    }
    for (const read of bindings || []) {
      if (read.kind !== 'read_binding' || read.job_id !== inventory.job_id || !read.binding ||
          !sameFingerprint(read.result?.fingerprint, leaf.fingerprint)) continue;
      const { kind, params = {} } = read.binding;
      if (!linux && !roleKeys.includes(kind)) continue;
      if (linux && (!params?.unit || !leaf.paths?.includes(certificatePath(params)))) continue;
      const allowed = !linux || (linux.units?.includes(params.unit) &&
        (kind !== 'pkcs12_unit' || linux.pkcs12_units?.includes(params.unit)) &&
        (kind !== 'openclaw_gateway' || linux.openclaw_units?.includes(params.unit)) &&
        (kind !== 'unchecked_unit' || linux.unchecked_units?.includes(params.unit)));
      const keys = linux ? ['unit', 'certificate_path', 'fullchain_path', 'combined_path', 'pkcs12_path']
        : ['site', 'ip', 'port', 'hostname', 'role', 'address', 'app_id', 'dc_fqdn', 'instance'];
      const safe = Object.fromEntries(keys.filter(k => typeof params?.[k] === 'string').map(k => [k, params[k]]));
      const fields = adapter.binding_kinds?.find(k => k.kind === kind)?.params || [];
      const reason = !allowed ? 'The unit is outside the host’s allowed services.'
        : !linux && fields.some(k => !Object.hasOwn(safe, k)) ? 'The binding read lacks a complete selector.' : '';
      add(kind, Object.values(safe).filter(Boolean).join(' · ') || 'Binding read', { params: safe, port: safe.port }, reason, read.result.shared);
    }
    return [...rows.values()];
  }

  const availableCertificate = c => c.id && !c.paused && !c.archived && !c.source && !c.keyDeliveryRestricted &&
    !['revoked', 'expired'].includes(c.state) && (!c.notAfter || Date.parse(c.notAfter) > ui.clock.now());
  const openServices = data => (data.rows || []).filter(r => !r.reason && !r.paired);
  const localConsumers = data => data.services.filter(c => !c.paused && !c.systemManaged &&
    (!c.agentPlatform || c.agentPlatform === (data.host.linux ? 'linux' : 'windows')));

  async function loadCertificateReview({ id, fingerprint, inspection }) {
    if (!may('read') || api.isSample()) return { stale: true };
    const get = (name, id) => api.call(name, { params: { id } });
    const host = await get('hostCertificateReview', id);
    const inventory = host.observations?.inventory;
    const matches = (inventory?.result?.certificates || []).filter((c) => typeof c.fingerprint === 'string' && sameFingerprint(fingerprint, c.fingerprint));
    if (host.id !== id || host.observations?.host_id !== id || !inspection || inspection !== inventory?.job_id ||
        !/^[a-f0-9]{64}$/i.test(fingerprint) || matches.length !== 1) return { host, stale: true };
    const leaf = matches[0];
    const map = host.certificateMatches;
    const ids = map?.[fingerprint.toLowerCase()] ?? [];
    const partial = { host, leaf, incomplete: true, services: [], records: [] };
    if (!map || typeof map !== 'object' || Array.isArray(map) || !Array.isArray(ids) ||
        ids.some((id) => !id || typeof id !== 'string')) return partial;
    try {
      const [job, { connectionProfiles }, { consumers }, { adapters }, records] = await Promise.all([
        get('job', inspection), api.call('connectionProfiles'), api.call('consumers'), api.call('adapters'),
        Promise.all(ids.map((cert) => get('certificateWithDestinations', cert))),
      ]);
      const profile = connectionProfiles.find((p) => p.id === host.connection_profile_id);
      const adapter = adapters.find((a) => a.type === profile?.adapter && a.capabilities?.async_external_actor);
      const local = consumers.filter((c) => belongsTo(c, profile));
      const services = await Promise.all(local.map((c) => get('consumer', c.id)));
      if ((host.connection_profile_id && !profile) || services.some((c, i) => c.id !== local[i].id || !belongsTo(c, profile) || !Array.isArray(c.bindings)) ||
          records.some((r, i) => r.id !== ids[i] || r.archived || !r.versions?.some((v) => sameFingerprint(v.fingerprint, fingerprint)) ||
            !Array.isArray(r.destinations) || r.totalBindings !== r.destinations.reduce((n, c) =>
              n + c.bindings.filter((b) => b.certificateId === r.id).length, 0))) return partial;
      const complete = job.id === inspection && job.kind === 'inspect_host' && job.subjectType === 'worker_host' &&
        job.subjectId === host.id && job.state === 'succeeded';
      const data = { host, leaf, profile, adapter, records, services, complete };
      if (may('manage') && complete && host.state === 'active' && adapter && Date.parse(inventory.observed_at) <= ui.clock.now()) {
        data.rows = adoptionRows(data);
        if (openServices(data).length) {
          try {
            const { certificates } = await api.call('certificates');
            if (Array.isArray(certificates)) data.certificates = certificates;
          } catch (error) {
            if (error.status === 401 || error.updateHold) throw error;
          }
        }
      }
      return data;
    } catch (error) {
      if (error.status === 401 || error.updateHold) throw error;
      return partial;
    }
  }

  function managedDependencies({ records, services, profile, rows }, leaf, reads) {
    // A pairing is distinct from an inspection read and from a live probe.
    // Keep a single row per binding, even when more than one fact applies.
    const affected = new Map();
    const add = (c, b, fact) => {
      const key = JSON.stringify([c.id, b.id]);
      if (!affected.has(key)) affected.set(key, { c, b, facts: [] });
      affected.get(key).facts.push(fact);
    };
    for (const record of records) for (const c of record.destinations) for (const b of c.bindings) {
      if (b.certificateId === record.id) add(c, b, 'Paired with this certificate record');
    }
    const selected = new Set(reads.map((o) => selectorKey(o.binding)));
    for (const c of services) for (const b of c.bindings || []) {
      if (selected.has(selectorKey(b))) add(c, b, 'Same selector and fingerprint in this inspection');
      const evidence = V.model.dependencyEvidence(b, ui.clock.now());
      const { place, rollback, superseded, recorded } = evidence;
      const matches = (fp) => sameFingerprint(fp, leaf.fingerprint);
      if (!b.endpoints?.length && !superseded && matches(place?.configuredFingerprint) && recorded(place.configuredReadAt))
        add(c, b, html`Configured ${when(place.configuredReadAt)}`);
      for (const e of b.endpoints || []) {
        if (e.bindingId && e.bindingId !== b.id) continue;
        const name = V.model.addressOf(e) + (e.sni && e.sni !== e.host ? ' · SNI ' + e.sni : '');
        if (!superseded && matches(e.configuredFingerprint) && recorded(e.configuredReadAt))
          add(c, b, html`${name} · Configured ${when(e.configuredReadAt)}`);
        if (V.model.noLiveCheck(b) || place?.readBackOnly) continue;
        const { probe, problem } = evidence.liveCheck(e);
        if (!problem && matches(probe.servedFingerprint)) {
          add(c, b, html`${name} · ${rollback ? 'Observed after rollback' : 'Served'} ${when(probe.checkedAt)}`);
          continue;
        }
        // Earlier observations are useful when retiring a certificate. Do
        // not attribute a failed check or an unrelated listener to it.
        const earlier = [probe, e].find((o) => o && !o.error && o.chainResult !== 'unreachable' &&
          matches(o.servedFingerprint) && recorded(o.checkedAt));
        if (earlier) add(c, b, html`${name} · Historical check ${when(earlier.checkedAt)}<small>${problem || 'Different certificate after rollback'}</small>`);
      }
    }
    for (const { paired } of rows || []) {
      if (paired && !affected.has(JSON.stringify([paired.c.id, paired.b.id])))
        add(paired.c, paired.b, 'Service settings match the inspection. Check the installed version separately.');
    }
    return [...affected.values()].map(({ c, b, facts }) => [
      html`<a href="#consumers/${encodeURIComponent(c.id)}?binding=${encodeURIComponent(b.id)}">${c.name} · ${b.label || b.kind}</a>
        <small>${belongsTo(c, profile) ? 'On this host' : 'Other destination'}${c.paused && ' · Paused'}</small>`,
      html`<a href="#certificates/${encodeURIComponent(b.certificateId)}">${b.certificateName || b.certificateId}</a>`,
      html`${facts.map((fact) => html`<div class="break">${fact}</div>`)}`,
    ]);
  }

  function installedVersion(data, certificate) {
    const record = data.records.find(r => r.id === certificate.id);
    const versions = record?.versions.filter(v => sameFingerprint(v.fingerprint, data.leaf.fingerprint)) || [];
    return versions.find(v => v.number === certificate.currentVersion) || versions[0];
  }

  function renewalPlan(data, c) {
    const version = installedVersion(data, c);
    const manual = c.renewalSource === 'manual';
    const gap = { both: 'renewal and delivery', renew: 'renewal', deliver: 'delivery' };
    return html`<p class="break"><strong>${c.name}</strong> · ${c.caProfile || 'See issuer on certificate'} · ${c.environment}
      <br>${!version ? 'Replacement. The installed certificate and its key stay on the host.'
        : version.number === c.currentVersion ? 'Current version ' + version.number + ' matches. Reuse this record without a new order.'
        : 'Earlier version ' + version.number + ' matches. The record now points to version ' + c.currentVersion + '. Check before delivery.'}
      <br>Certificate names · ${c.names?.join(', ') || 'Not reported'}
      <br>${manual ? 'CSR preparation' : 'Renewal'} · ${ui.certificateSchedule(c)}. ${V.views.certificate.renewalTiming(c)}
      ${manual ? 'Send each CSR to your CA and upload the signed chain.'
        : c.acmePreauthorizedOnly ? 'The CA must still recognize every name at renewal. VERNIMP makes no DNS changes.'
        : c.dnsProfiles?.length > 0 && html`DNS validation · ${c.dnsProfiles.map(p => p.name).join(', ')}.`}
      ${gap[c.approvalGap] && html`<br>Standing approval needed for ${gap[c.approvalGap]} by ${when(c.approvalNeededBy)}.`}
    </p>`;
  }

  function savedSteps(data, saved) {
    const binding = saved.bindingId && data.services.find(c => c.id === saved.consumer)?.bindings
      .find(b => b.id === saved.bindingId && b.certificateId === saved.certificate);
    return html`<div role="status" tabindex="-1" id="adoption-saved" class="break">
      <p><strong>${saved.binding ? html`Binding saved for ${saved.label}.`
        : saved.manual ? 'Request saved.' : 'Certificate defined.'}</strong>
        ${!saved.binding && 'Review the selected services one binding at a time.'}
        ${saved.manual ? saved.unissued ? 'Download the CSR and return the signed chain on the certificate page. Repeat at each renewal.'
          : 'Check when the next CSR is due. Arrange signing and upload the chain each time.'
          : html`${saved.unissued ? 'Review the first issue separately. Issuing can start delivery to existing bindings.' : 'Review the current version before delivery.'}
            Check the renewal schedule and any required standing approval for the intended bindings.`}
        After delivery, use Check live.</p>
      <div class="actions"><a href="#certificates/${encodeURIComponent(saved.certificate)}">Open certificate</a>
        ${binding && html`<a href="#consumers/${encodeURIComponent(saved.consumer)}?binding=${encodeURIComponent(binding.id)}">Review saved binding</a>`}</div>
    </div>`;
  }

  // Keep the checklist in memory only, scoped to this navigation. A refresh
  // preserves choices but always derives completion from the server.
  const selections = new WeakMap();
  function adoptionPanel(data, route) {
    const { host, rows, certificates, records } = data;
    if (!rows) return html`<p>Check that the host is active, connected and has a successful inspection with a valid time.</p>`;
    const saved = selections.get(route)?.saved;
    const available = openServices(data);
    const reportedRoles = host.windows_role_report?.split(':')[1];
    const consumers = localConsumers(data);
    const offered = (certificates || []).filter(availableCertificate).map(c => {
      const version = installedVersion(data, c);
      const current = version && version.number === c.currentVersion;
      const label = current ? 'Matches this fingerprint · Current version ' + c.currentVersion
        : version ? 'Earlier version ' + version.number + ' installed · Current version ' + c.currentVersion
        : c.currentVersion ? 'Replacement · Version ' + c.currentVersion : 'Not issued yet';
      return { c, label, priority: current ? 0 : version ? 1 : 2 };
    }).sort((a, b) => a.priority - b.priority);
    return html`<div id="adoption" tabindex="-1">
      <div id="adoption-list">
        ${saved && savedSteps(data, saved)}
        ${records.length ? html`<p class="break"><strong>Known fingerprint</strong> · ${records.map(c => {
          const v = installedVersion(data, c);
          return html`<a href="#certificates/${encodeURIComponent(c.id)}">${c.name}</a> · ${v.number === c.currentVersion
            ? 'Current version ' + v.number : 'Earlier version ' + v.number + ', now version ' + c.currentVersion}. `;
        })}Review the existing record before defining a replacement.</p>`
          : html`<p><strong>Unknown fingerprint</strong> · No visible, unarchived record matches.
            ${available.length > 0 && 'To replace an external certificate, choose a managed certificate, compare issuers or request manual signing.'}
            This review leaves the installed key on the host.</p>`}
        ${host.mode !== 'deliver' && html`<p class="notice">This host is inspect only. An administrator must allow delivery separately.</p>`}
        ${!host.linux && html`<p>${reportedRoles ? html`Windows roles reported for delivery · ${roleNames(reportedRoles)}.`
          : 'Check allowed Windows service roles on the host before delivery.'} Saving a binding does not change host permissions.</p>`}
        ${rows.some(r => r.paired || r.reason) && html`<ul class="plain">${rows.filter(r => r.paired || r.reason).map(r =>
          html`<li class="break"><strong>${r.service || providerLabels[r.kind] || V.model.placeLabel(r)}</strong> · ${r.label}
            <small>${r.paired ? html`Already managed · ${r.paired.c.name} · ${r.paired.b.certificateName || r.paired.b.certificateId}${r.paired.c.paused && ' · Paused'}` : r.reason}</small></li>`)}</ul>`}
        ${!available.length ? html`<p>No open services with an identified destination. Review the references and affected bindings below.</p>`
          : !certificates ? html`<p role="alert">Couldn’t load certificate choices. Reload before continuing.</p>`
          : !consumers.length && data.services.length ? html`<p>The consumers on this host are paused or incompatible. Review them under Consumers.</p>`
          : html`<fieldset><legend>Open services on ${host.hostname}</legend>
            <p>Choose one or more services. Review each binding separately. Saving a binding permits this consumer to receive the private key.</p>
            ${available.map((r, i) => html`<label class="check">
              <input type="checkbox" name="adopt-service" value="${i}" />
              <span class="break"><strong>${r.service || V.model.placeLabel(r)}</strong> · ${r.label}
                ${r.shared && html`<small>Shared registration. Check the other listeners before delivery.</small>`}
                ${r.note && html`<small>${r.note}</small>`}</span></label>`)}
          </fieldset>
          ${consumers.length ? html`<div class="field"><label for="adoption-consumer">Consumer on this host</label>
            <select id="adoption-consumer">${consumers.length > 1 && html`<option value="">Choose a consumer…</option>`}
              ${consumers.map(c => html`<option value="${c.id}">${c.name} · ${c.environment}</option>`)}
              <option value="${ANOTHER_CONSUMER}">Add another consumer…</option></select></div>`
            : html`<p>Add a consumer for this host before setting up bindings.</p>`}
          <div class="field"><label for="adoption-source">Certificate for the selected services</label>
            <select id="adoption-source" aria-describedby="adoption-names"><option value="">Choose a certificate or issuer…</option>
              ${offered.map(({ c, label }) => html`<option value="cert:${c.id}">${c.name} · ${c.environment} · ${label}</option>`)}
              <option value="certificate-new">Compare issuers for a replacement…</option>
              <option value="manual-certificate-new">Create a manual CSR…</option>
            </select>
            <p class="hint">${!offered.length && 'No available certificate. '}Paused, expired, revoked and key-restricted certificates are excluded. Check that the names cover every service.</p>
          </div>
          <div id="adoption-names" aria-live="polite" class="break"></div>
          <p id="adoption-count" role="status" tabindex="-1"></p>
          <div class="actions"><button type="button" class="primary" id="adoption-next" disabled>Review next service…</button></div>`}
      </div>
      <div id="adoption-step" hidden></div>
    </div>`;
  }

  function suggestedNames(leaf) {
    const details = reportedDetails(leaf);
    const names = details?.dns.length ? details.dns : [details?.cn];
    return [...new Set(names.filter(Boolean).map(n => n.toLowerCase().replace(/\.$/, ''))
      .filter(n => !/^\d+(?:\.\d+){3}$/.test(n) && hostNameOK(n.replace(/^\*\./, ''))))];
  }

  const ANOTHER_CONSUMER = '+new';
  function bindAdoption(main, data, route) {
    const next = $('#adoption-next', main);
    if (!next || !may('manage') || api.isSample()) return;
    const list = $('#adoption-list', main);
    const step = $('#adoption-step', main);
    const count = $('#adoption-count', main);
    const consumer = $('#adoption-consumer', main);
    const source = $('#adoption-source', main);
    const boxes = [...list.querySelectorAll('[name="adopt-service"]')];
    const rows = openServices(data);
    const state = selections.get(route) || { selected: new Set() };
    selections.set(route, state);
    if (state.consumer && consumer && localConsumers(data).some(c => c.id === state.consumer)) consumer.value = state.consumer;
    if (state.source) source.value = state.source;
    for (const box of boxes) box.checked = state.selected.has(rows[box.value].key);
    const update = () => {
      state.selected = new Set(boxes.filter(b => b.checked).map(b => rows[b.value].key));
      state.source = source.value;
      state.consumer = consumer?.value;
      const chosen = data.certificates.find(c => state.source === 'cert:' + c.id);
      put($('#adoption-names', main), chosen ? renewalPlan(data, chosen)
        : source.value === 'manual-certificate-new' ? 'VERNIMP prepares a fresh CSR before expiry. You arrange signing and upload the chain each time.'
        : source.value === 'certificate-new' ? 'Review name coverage, proof and renewal before defining a replacement. Issuance is separate.' : '');
      const row = rows.find(r => state.selected.has(r.key));
      const another = state.consumer === ANOTHER_CONSUMER;
      const conflict = row && V.model.consumerConflict(localConsumers(data).find(c => c.id === state.consumer), row);
      count.textContent = state.selected.size + ' selected · ' + rows.length + ' open' + (row ? ' · Next: ' + row.label : '') +
        (conflict === 'reserved' ? '. This consumer is only for SQL Server. Choose or add another one.' : conflict ? '. SQL Server needs a consumer of its own. Choose or add another one.' : '');
      next.textContent = !consumer || another ? 'Add consumer…' : source.value === 'certificate-new' ? 'Compare issuers…'
        : source.value === 'manual-certificate-new' ? 'Review manual CSR…' : 'Review next service…';
      next.disabled = !row || !!consumer && !another && (!consumer.value || !source.value || !!conflict);
    };
    list.onchange = update;
    update();
    const active = () => step.isConnected && !V.app.expired && may('manage') && !api.isSample() && V.current.params === route;
    const cancel = () => {
      put(step, '');
      step.hidden = true;
      list.hidden = false;
      next.focus();
    };
    next.onclick = async () => {
      if (!active() || next.disabled || list.hidden) return;
      const row = rows.find(r => state.selected.has(r.key));
      const another = state.consumer === ANOTHER_CONSUMER;
      const id = another ? '' : state.consumer;
      const certificate = state.source.startsWith('cert:') ? state.source.slice(5) : '';
      const selected = data.certificates.find(c => c.id === certificate);
      const identity = c => JSON.stringify([c.currentVersion, c.caProfileId, c.environment, c.names, c.keyPolicy]);
      const expected = selected && identity(selected);
      const unchanged = c => c.id === certificate && availableCertificate(c) && identity(c) === expected;
      const name = !id ? 'consumer-new' : certificate ? 'binding-new' : state.source;
      if (!['consumer-new', 'certificate-new', 'manual-certificate-new', 'binding-new'].includes(name)) return;
      const editor = V.views[name];
      list.hidden = true;
      step.hidden = false;
      put(step, html`<p role="status">Checking the inspection and bindings…</p>`);
      const check = async body => {
        if (body && serviceKey(body) !== row.key)
          throw new api.ApiError('The service selection changed. Cancel and select the intended service from the checklist.');
        const fresh = await loadCertificateReview(route);
        const open = new Set(openServices(fresh).map(r => r.key));
        if (!active() || !fresh.certificates || fresh.profile.id !== data.profile.id || fresh.host.hostname !== data.host.hostname ||
            !open.has(row.key) || (name !== 'binding-new' && [...state.selected].some(key => !open.has(key))) ||
            (id ? !localConsumers(fresh).some(c => c.id === id && !V.model.consumerConflict(c, row)) : !another && fresh.services.length) ||
            (certificate && !fresh.certificates.some(unchanged)))
          throw new api.ApiError('The inspection, service or selection changed. Reload the host and review the open services again.');
        return fresh;
      };
      const failed = error => {
        if (!active()) return;
        put(step, html`<p role="alert">${V.forms.explain(error, { write: false })}</p>
          <button type="button" data-return>Back to open services</button>`);
        $('[data-return]', step).onclick = cancel;
        $('[data-return]', step).focus();
      };
      try {
        const fresh = await check();
        const params = { id, consumer: id, connection: fresh.profile.id, certificate, kind: row.kind,
          place: name === 'binding-new' ? row.kind + '?' + new URLSearchParams(row.params) : row.kind };
        const options = { labelledBy: 'adoption-heading', onCancel: cancel, beforeSave: check, suggestedNames: suggestedNames(fresh.leaf),
          onSaved: async result => {
            if (!active()) return;
            if (name === 'consumer-new') state.consumer = result.id;
            else {
              const binding = name === 'binding-new';
              state.saved = { binding, bindingId: binding && result.id, consumer: id, label: row.label,
                certificate: binding ? certificate : result.id, unissued: !binding || !selected.currentVersion,
                manual: binding ? selected.renewalSource === 'manual' : name === 'manual-certificate-new' };
              if (!binding) state.source = 'cert:' + result.id;
            }
            put(step, html`<p role="status">Saved. Refreshing open services…</p>`);
            await V.app.reload();
            if (step.isConnected) put(step, html`<p role="alert">Saved. Reload before continuing.</p>`);
            else if (V.current.params === route) ($('#adoption-saved', main) || $('#adoption-count', main) || $('#adoption', main) || main).focus();
          } };
        const showEditor = (input, choice) => {
          if (!active()) return;
          const unavailable = editor.unavailable?.(input, params);
          put(step, html`<h3 id="adoption-heading" tabindex="-1">${editor.title} · ${fresh.host.hostname}</h3>
            ${name === 'binding-new' ? html`<p class="break">${row.service || V.model.placeLabel(row)} · ${row.label}${row.shared && ' · Shared registration'}</p>
              ${renewalPlan(fresh, selected)}
              ${row.note && html`<p>${row.note}</p>`}
              <p>Check the service, endpoint and certificate names. This step pairs the certificate with ${input.consumer.name}. Delivery is separate.</p>`
              : name !== 'consumer-new' && html`<p class="break">Selected services · ${rows.filter(r => state.selected.has(r.key)).map(r => r.label).join(', ')}</p>
                <p class="break">${choice ? html`<strong>${choice.profile.name}</strong> · ${choice.type} · ${choice.profile.environment}. ${choice.renewal}`
                  : 'Generate a new key and CSR. Send the CSR to your CA and upload its signed chain at each renewal.'}</p>
                <p>Review the DNS names reported by the host. ${reportedDetails(fresh.leaf)?.more && 'Some names were omitted.'} Saving here does not issue or deliver a certificate.</p>`}
            ${unavailable ? html`${unavailable}<button type="button" data-return>Back to open services</button>`
              : html`<div id="${name === 'manual-certificate-new' ? 'manual-csr-form-host' : 'form-host'}"></div>`}`);
          if (unavailable) $('[data-return]', step).onclick = cancel;
          else editor.bind(step, input, params, options);
          $('h3', step).focus();
        };
        let input;
        if (name === 'consumer-new') {
          input = { adapters: [fresh.adapter], connectionProfiles: [fresh.profile], hosts: [fresh.host] };
        } else if (name === 'manual-certificate-new') {
          input = { name: options.suggestedNames[0]?.replace(/^\*\./, '').slice(0, 64) };
        } else if (name === 'certificate-new') {
          input = await editor.load(params);
          if (!active()) return;
          await V.hostIssuers.compare(step, input, options.suggestedNames, {
            active, cancel, choose(choice) {
              try {
                options.suggestedDnsProfileIds = choice.dns;
                options.beforeSave = async values => {
                  if (!active()) throw new api.ApiError('Return to the host and review the selection again.');
                  await V.hostIssuers.recheck(choice, input, values);
                  await check();
                };
                showEditor({ ...input, caProfiles: [choice.profile] }, choice);
              } catch (error) { failed(error); }
            },
          });
          return;
        } else {
          input = await editor.load(params);
          if (!active()) return;
          const manifest = input.adapters?.find(a => a.type === fresh.adapter.type);
          const kind = manifest?.binding_kinds?.find(k => k.kind === row.kind);
          const cert = input.certificates.find(unchanged);
          if (!kind || !cert || input.agent?.id !== fresh.host.id || !belongsTo(input.consumer, fresh.profile) ||
              input.consumer.id !== id || input.consumer.paused || input.consumer.systemManaged || input.local ||
              (!fresh.host.linux && input.inspectionJob !== route.inspection))
            throw new api.ApiError('The binding is no longer available on this host. Reload the review.');
          input.certificates = [cert];
          input.adapters = [{ ...manifest, binding_kinds: [kind] }];
          options.adoption = { beforeSave: check, endpoints: row.port ? [{ host: fresh.host.hostname, port: Number(row.port),
            sni: row.params.hostname || row.sni || '' }] : undefined, params: row.fill };
        }
        showEditor(input);
      } catch (error) { failed(error); }
    };
  }

  function setupForKind(kind, { services, profile, host, adapter }) {
    if (!adapter || !profile || !kind) return 'Review separately';
    const platform = host.linux ? 'linux' : 'windows';
    const supports = (c) => V.model.bindingKinds(c, adapter).some((k) => k.kind === kind && k.agent_platform === platform);
    if (!supports({ agentPlatform: platform })) return 'Inspection only';
    if (!host.linux && roleKeys.includes(kind) && host.windows_role_report === 'blocked') return 'Blocked on this computer';
    const query = new URLSearchParams({ kind, place: kind });
    const apart = (c) => V.model.consumerConflict(c, { kind });
    const add = html`<a href="#consumers/new?${new URLSearchParams({ connection: profile.id, kind, place: kind })}">Add a consumer…</a>`;
    if (services.every(apart)) return add;
    return html`${services.filter((c) => !apart(c)).map((c) => {
      if (c.paused || c.systemManaged || !supports(c)) return html`<div><a href="#consumers/${encodeURIComponent(c.id)}">${c.name}</a> · ${c.paused ? 'Paused' : 'Unavailable'}</div>`;
      const target = new URLSearchParams({ consumer: c.id, kind, place: kind });
      return html`<details><summary>Set up for ${c.name}…</summary>
        <div><a href="#consumers/${encodeURIComponent(c.id)}/bind?${query}">Choose a managed certificate…</a></div>
        <div><a href="#certificates/new?${target}">Request a new certificate…</a></div>
        <div><a href="#certificates/manual/new?${target}">Create a manual CSR…</a></div></details>`;
    })}`;
  }

  V.views['host-certificate'] = {
    section: 'hosts', parent: ['hosts', 'Hosts'], title: 'Certificate dependencies',
    load: loadCertificateReview,
    bind: bindAdoption,
    holdRefresh: () => !!$('#adoption-list[hidden]'),
    render(data, route) {
      const { host: h, leaf, records, complete, incomplete, adapter } = data;
      const back = linkButton('Back to host', h ? '#hosts/' + encodeURIComponent(h.id) : '#hosts');
      if (data.stale) return empty('Choose the certificate again', 'The latest inspection no longer matches this selection.', back);
      const inventory = h.observations.inventory;
      const details = reportedDetails(leaf);
      const discovery = inventory.result.discovery;
      const coverage = discovery?.coverage || {};
      const expected = h.linux ? ['tomcat'] : ['personal_store', 'http_sys', ...roleKeys.filter((k) => !roleVersions[k]), 'exchange', 'adfs'];
      const gaps = [...new Set([...expected, ...Object.keys(coverage)])].filter((k) => !['read', 'absent'].includes(coverage[k]));
      const unidentified = discovery?.uses?.filter((u) => !u.fingerprint).length || 0;
      const matches = (fp) => sameFingerprint(fp, leaf.fingerprint);
      const uses = (discovery?.uses || []).filter((u) => matches(u.fingerprint));
      const observations = (h.observations.bindings || []).filter((o) => o.kind === 'read_binding' && o.binding && matches(o.result?.fingerprint));
      const reads = observations.filter((o) => o.job_id === inventory.job_id &&
        (!h.linux || leaf.paths?.includes(certificatePath(o.binding.params))));
      const dependencies = managedDependencies(data, leaf, reads);
      const proposals = new Set();
      const references = uses.map((u) => {
        let kind = !h.linux && roleKeys.includes(u.provider) ? u.provider : '';
        if (h.linux && u.provider === 'tomcat' && h.linux.pkcs12_units?.some((unit) => h.linux.units?.includes(unit))) kind = 'pkcs12_unit';
        const supported = kind && ['read', 'partial', 'truncated'].includes(coverage[u.provider]);
        if (supported && (kind === 'pkcs12_unit' || (kind === 'iis' && !windowsSuggestion(u, h)))) proposals.add(kind);
        return [providerLabels[u.provider] || u.provider,
          html`<span class="break">${u.place}</span>${u.shared && html`<small>Shared registration</small>`}`,
          supported ? V.model.placeLabel({ kind }) : 'Review separately'];
      });
      for (const { s, u } of linuxUses(h, leaf.fingerprint)) references.push([s.label,
        html`<span class="break">${u.container ? `Container ${u.container}` : linuxUnit(s, u) || 'No single unit'}</span><small><code class="break">${u.certificate}</code></small>${u.config && html`<small class="break">Set in ${u.config}</small>`}`,
        u.blockers?.length ? 'Not ready for delivery' : 'Service configuration']);
      for (const u of catalogueUses(discovery, leaf.fingerprint))
        references.push([catalogueLabel(u.provider), html`<span class="break">${u.place}</span>`, catalogue[u.provider]?.[1] || 'Review separately']);
      for (const { binding, result, observed_at } of reads) {
        const { kind, params } = binding;
        if (h.linux && adapter?.binding_kinds?.some((k) => k.kind === kind && k.agent_platform === 'linux') &&
            (!params?.unit || h.linux.units?.includes(params.unit)) &&
            (kind !== 'pkcs12_unit' || h.linux.pkcs12_units?.includes(params?.unit)) &&
            (kind !== 'openclaw_gateway' || h.linux.openclaw_units?.includes(params?.unit)) &&
            (kind !== 'unchecked_unit' || h.linux.unchecked_units?.includes(params?.unit)) &&
            !data.rows?.some(r => r.kind === kind && (r.paired || !r.reason))) proposals.add(kind);
        const label = [params?.site, params?.hostname, params?.port, params?.role].filter(Boolean).join(' · ');
        references.push([V.model.placeLabel(binding), h.linux ? linuxBinding(binding)
          : html`<span class="break">${label}</span><small>Binding read ${when(observed_at)}</small>`,
          result.shared ? 'Shared binding' : 'Binding read']);
      }
      const managed = records.flatMap((r) => r.versions.filter((v) => matches(v.fingerprint)).map((v) => [
        html`<a href="#certificates/${encodeURIComponent(r.id)}">${r.name}</a>${r.paused && ' · Paused'}`,
        `Version ${v.number} · ${v.number === r.currentVersion ? 'Current' : 'Earlier'}`, r.caProfile || 'See record',
        r.source || r.keyDeliveryRestricted || v.importRestriction ? 'Restricted' : `${r.totalBindings} paired`,
      ]));
      const admin = may('manage') && !api.isSample();
      const setup = admin && !!data.rows && (!openServices(data).length || !!data.certificates);
      if (h.linux && leaf.paths?.length) proposals.add('pem_files');
      if (!h.linux && coverage.personal_store === 'read') proposals.add('windows_store');
      return html`${title(admin ? 'Manage with VERNIMP' : 'Certificate dependencies', h.hostname, back)}
        <p>Inspected ${when(inventory.observed_at)} · <a href="#jobs/${encodeURIComponent(inventory.job_id)}">Inspection job</a></p>
        <p class="break"><strong>${details?.cn || details?.name || details?.friendly || 'Installed certificate'}</strong>
          ${details?.issuer && html` · Issued by ${details.issuer}`}
          ${details?.dns.length > 0 && html`<br>DNS names · ${details.dns.join(', ')}${details.more && ' · More names omitted'}`}
          <br>SHA-256 ${ui.fingerprint(leaf.fingerprint)}
          ${leaf.paths?.map((path) => html`<br><code>${path}</code>`)}</p>
        ${incomplete ? html`<p class="notice">Couldn’t load all dependencies. Reload the page before planning delivery.</p>`
          : !complete && html`<p class="notice">The inspection hasn’t completed successfully. Check the job and inspect this host again.</p>`}
        ${admin && !incomplete && complete && panel('Set up certificate management', adoptionPanel(data, route))}
        ${panel('Service references', html`
          <p>These observations share the fingerprint. A service can appear more than once. Only a separate live check confirms what it serves.</p>
          ${references.length ? table(['Service', 'Observation', 'Review'], references, 'Service references for this fingerprint')
            : html`<p>No matching references reported. The certificate may still be in use.</p>`}
          ${!discovery ? html`<p class="notice">The agent did not report service discovery.</p>`
            : gaps.length > 0 && html`<p class="notice">Incomplete coverage · ${gaps.map((k) => `${providerLabels[k] || k} (${coverage[k] || 'not reported'})`).join(', ')}</p>`}
          ${unidentified > 0 && html`<p>References without a fingerprint · ${unidentified}. Review them on the host.</p>`}
          ${observations.length > reads.length && html`<p>Excluded binding reads from a different inspection or certificate path · ${observations.length - reads.length}.</p>`}
          ${uses.some((u) => u.provider === 'tomcat') && html`<p>Confirm the connector, alias and file before choosing a service. A snapshot can include unused candidates.</p>`}`)}
        ${!incomplete && panel('Managed certificates', managed.length
          ? table(['Certificate', 'Matching version', 'Issuer profile', 'Delivery'], managed, 'Matching certificate versions')
          : html`<p>No active certificate record matches this fingerprint.</p>`)}
        ${!incomplete && panel('Affected bindings', html`<p>Includes all destinations of matching records and matching reads on this host. A pairing alone does not establish which version is installed. Historical checks show earlier use only.</p>
          ${dependencies.length ? table(['Consumer and binding', 'Paired certificate', 'Evidence'], dependencies, 'Affected bindings')
            : html`<p>No matching managed bindings found.</p>`}`)}
        ${setup && proposals.size > 0 && html`<details class="destination"><summary>Other setup options</summary>
            <p>For a separate copy or a reference without an exact selector, enter the settings manually. These links leave the checklist.</p>
            ${table(['Destination type', 'Next step'], [...proposals].map((kind) =>
              [V.model.placeLabel({ kind }), setupForKind(kind, data)]), 'Delivery setup options')}
            <p class="muted">Saving a copy in a store or file alone does not switch a service.</p></details>`}`;
    },
  };

  V.views.host = {
    section: 'hosts', parent: ['hosts', 'Hosts'], title: (d) => d.host?.hostname || 'Agent diagnostics',
    bind: (main, data) => bindInventoryFilter(main, data?.host?.id || ''),
    busy: () => inspecting(),
    holdRefresh: () => !!$('#host-request-policy[open]') || !!$('#host-service-roles[open]'),
    async load({ id, diagnostics }) {
      if (diagnostics) {
        // A tray link is only a hint. Never pick an arbitrary enrollment.
        const { hosts } = await api.call('hosts');
        const matches = hosts.filter((h) => ['active', 'suspended'].includes(h.state) &&
          h.hostname?.toLowerCase() === diagnostics.toLowerCase());
        if (matches.length !== 1) return { unresolved: diagnostics };
        id = matches[0].id;
      }
      await followInspections();
      const [host, { alerts }, { connectionProfiles }, { consumers }] = await Promise.all([api.call('host', { params: { id } }), api.call('alerts'), api.call('connectionProfiles'), api.call('consumers')]);
      const connection = connectionProfiles.find((p) => p.id === host.connection_profile_id);
      const services = await Promise.all(consumers.filter((c) => onHost(c, connection))
        .map((c) => api.call('consumer', { params: { id: c.id } })));
      // Fingerprints the host reported, named where they are a version VERNIMP issued for one of its bindings,
      // with the bindings on this host that pair that certificate.
      const known = new Map();
      for (const service of services) for (const b of service.bindings || []) for (const v of b.versions || []) {
        if (!v.fingerprint) continue;
        const key = String(v.fingerprint).toLowerCase();
        const entry = known.get(key) || { id: b.certificateId, name: b.certificateName, number: v.number, bindings: [] };
        entry.bindings.push({ consumerId: service.id, consumer: service.name, bindingId: b.id, label: b.label });
        known.set(key, entry);
      }
      return { host, alerts, connectionProfiles, consumers, services, known: [...known] };
    },
    render({ host: h, alerts, connectionProfiles, consumers, services = [], known = [], unresolved }, route = {}) {
      if (unresolved) return empty('Choose the enrolled host', `No unique active or paused host matches ${unresolved}.`, linkButton('View hosts', '#hosts'));
      const obs = h.observations || { inventory: null, bindings: [] };
      const connection = connectionProfiles.find((p) => p.id === h.connection_profile_id);
      const restoring = restoreOpen(alerts);
      const silent = alerts.some((a) => a.state === 'open' && a.condition === 'host_silent' && a.objectId === h.id);
      const inspectable = h.state === 'active';
      const actions = html`${renameButton(h)}${inspectable && may('manage') && !api.isSample() && linkButton('Request certificate…', '#requests?host=' + encodeURIComponent(h.hostname))}
        ${button('Inspect host', { action: 'inspect-host', data: { id: h.id }, tone: inspectable ? 'primary' : '', allowed: may('deploy') && inspectable, reason: !inspectable ? 'Only an active host can be inspected.' : roleReason('deploy') })}
        ${(h.state === 'active' || h.state === 'suspended') && (h.mode === 'deliver'
          ? button('Switch to inspect only…', { action: 'host-mode', data: { id: h.id, mode: 'inspect' }, allowed: may('deploy'), reason: roleReason('deploy') })
          : button('Allow delivery…', { action: 'host-mode', data: { id: h.id, mode: 'deliver' }, allowed: may('manage') && h.state === 'active', reason: h.state !== 'active' ? 'Only an active host can be switched to delivery.' : roleReason('manage') }))}
        ${h.state === 'suspended' && button('Reinstate…', { action: 'reinstate-host', data: { id: h.id }, tone: 'primary', allowed: may('manage') && !restoring, reason: restoring ? 'Acknowledge the restore first: a host is reinstated only after that.' : roleReason('manage') })}
        ${h.state === 'pending' && rowActions(h, restoring)}`;
      const certs = obs.inventory?.result?.certificates || [];
      const knownVersions = new Map(known);
      const holds = h.state === 'pending' || h.linux ? null : reportedHolds(alerts, consumers, connection);
      return html`${route.back && html`<p class="back-link"><a href="${route.back}">← Back${route.from ? ` to ${route.from}` : ''}</a></p>`}
        ${title(h.display_name ? `${h.display_name} (${h.hostname})` : h.hostname, h.linux ? `Linux agent (${h.linux.arch})` : h.agent_version ? 'Windows agent' : 'Host agent', actions)}
        ${inspectionStatus(h.id)}
        ${windowsRoles(h)}
        ${panel('Agent diagnostics', html`<dl class="facts">
          <div><dt>Agent</dt><dd>${hostState(h, silent)} ${modeChip(h)}<small>${h.agent_version || 'Version unknown'}</small></dd></div>
          <div><dt>Last contact</dt><dd>${when(h.last_seen, { none: 'Never' })}</dd></div>
          <div><dt>Last inspection</dt><dd>${when(obs.inventory?.observed_at, { none: 'Never' })}</dd></div>
          ${obs.inventory && html`<div><dt>Certificates</dt><dd>${certs.length}</dd></div>`}
          ${obs.inventory?.result.discovery && html`<div><dt>${h.linux ? 'Tomcat references' : 'Service references'}</dt><dd>${h.linux && obs.inventory.result.discovery.coverage.tomcat !== 'read' && !obs.inventory.result.discovery.uses.length ? 'Unknown' : obs.inventory.result.discovery.uses.length}</dd></div>`}
        </dl>
        ${h.linux ? html`<p id="host-observed-note">The last inspection is not a live check. Only <strong>Check live</strong> in VERNIMP confirms what a service presents.</p>
          <p>With Linux agent 0.1.29 or later, check downloads, installed files and pending changes by running <code class="break">sudo vernimp-agent diagnostics</code> on this host. It works offline.</p>`
          : html`<p class="muted" id="host-observed-note">The last inspection is not a live check. Inspect host reads certificates and service settings without changing them.</p>`}
        ${obs.inventory ? html`
          ${!h.linux && usageReport(obs.inventory.result.discovery, h, services)}
          ${h.linux && linuxServicesReport(h)}
          <h3>${!h.linux ? 'Installed certificates' : linuxServicesOf(h) ? 'Certificates in files' : 'Certificates in allowed PEM files'}</h3>
          ${installedCertificates(h, obs.inventory, certs, knownVersions)}
          ${h.linux && obs.inventory.result.discovery && usageReport(obs.inventory.result.discovery, h)}`
          : empty('Nothing reported yet', h.state === 'active' ? 'Choose Inspect host to see certificates and bindings.' : 'A host has to be active before it can be inspected.')}
        ${obs.bindings?.length > 0 && html`<h3>Last successful binding reads</h3><p class="muted">These readings can predate the latest inspection. A removed binding can still appear here.</p>
          ${table(['Binding', 'Reported selection', fit('Read')], obs.bindings.map((b) => [h.linux ? linuxBinding(b.binding) : bindingWords(b.binding),
            b.result?.fingerprint ? html`${ui.leafIdentity(b.result.fingerprint, [], null, h)}${b.result.shared && html`<small>The certificate belongs to a shared HTTP.sys address and port.</small>`}` : html`<span class="muted">No certificate reported</span>`,
            when(b.observed_at)]), 'Most recent successful read for each binding')}`}`, { id: 'agent-diagnostics' })}
        ${connection && panel('Services and certificates', services.length
          ? table(['Consumer', 'Binding', 'Certificate', 'Delivery'], services.flatMap((c) => {
              const link = html`<a href="#consumers/${c.id}">${c.name}</a>`;
              return c.bindings.length ? c.bindings.map((b) => {
                const d = V.model.bindingDelivery(b);
                return [link,
                  html`<a href="#consumers/${c.id}?binding=${encodeURIComponent(b.id)}">${b.label}</a>
                    ${b.endpoints?.map((e) => html`<small>${e.host}:${e.port}${e.sni && e.sni !== e.host && ` · SNI ${e.sni}`}</small>`)}`,
                  html`<a href="#certificates/${b.certificateId}">${b.certificateName}</a>`,
                  html`${chip(...V.model.bindingLabel(b))}${d && html`<small><a href="#deployments/${d.id}">Delivery of version ${d.versionNumber}</a></small>`}`];
              }) : [[link, 'No binding yet', '—', '—']];
            }), 'Managed services on this host')
          : empty('No managed services', 'Inspect the host to find certificate uses. Add a consumer to manage a service and bind its certificate.',
              inspectable && may('manage') ? linkButton('Add a consumer', `#consumers/new?connection=${encodeURIComponent(connection.id)}`) : ''))}
        ${panel('This host', html`<dl class="definition">
          <div><dt>State</dt><dd>${hostState(h, silent)}<small>${REASON[h.state_reason] || (h.state === 'pending' ? (adoption(h) ? 'Compare the name and match code with the computer’s own screen before adopting. Until then it gets no work and no keys.' : 'Review the key fingerprint against the host’s own screen before confirming. Until then it gets no work and no keys.') : h.state === 'active' && silent ? 'It has not asked for work recently. Check that the agent is running and can reach the worker HTTPS address.' : '')}${h.state_reason && !REASON[h.state_reason] ? `Reason: ${h.state_reason.replace(/_/g, ' ')}` : ''}</small></dd></div>
          <div><dt>Console mode</dt><dd id="host-mode">${modeChip(h)}<small>${MODE_SENTENCE[h.mode] || 'The server did not report a mode.'}${!h.linux && ' Check Windows service roles for individual permissions.'}</small></dd></div>
          ${MODE[h.legacy_local_mode] && html`<div><dt>Previous local mode</dt><dd>${MODE[h.legacy_local_mode][1]}<small>Reported during the move from the script worker.</small></dd></div>`}
          <div><dt>Environment</dt><dd>${hostEnvironment(h)}${adoption(h) && html`<small>${h.unassigned ? 'The source address belongs to no configured environment. Choose one when you adopt the host.' : 'Determined by the host’s source address.'}</small>`}${h.reviewedAddress && html`<small>Adopted from an unassigned network. Only ${h.reviewedAddress} may connect for this host.</small>`}</dd></div>
          ${h.adcs_permission && html`<div><dt>AD CS certificate requests</dt><dd>${{ on: 'Allowed on this computer', file: 'Limited by a local file', invalid: 'Local file cannot be used', off: 'Not allowed on this computer' }[h.adcs_permission]}<small>${V.adcs.PERMISSION[h.adcs_permission]?.[1] || 'A local administrator allowed it. The CAs that name this host decide which templates it uses.'}</small></dd></div>`}
          ${enrollmentMethod(h) && html`<div><dt>Enrollment</dt><dd>${enrollmentMethod(h)}</dd></div>`}
          <div><dt>Source address</dt><dd>${h.address}</dd></div>
          <div><dt>Key fingerprint</dt><dd>${h.state === 'pending' && html`<span class="match-code small">${matchCode(h)}</span><small>Match code. The agent shows the same four groups.</small>`}${ui.fingerprint(h.fingerprint)}</dd></div>
          <div><dt>Agent version</dt><dd>${h.agent_version || 'Not reported'}</dd></div>
          ${h.windows_payload_version && html`<div><dt>Windows worker scripts</dt><dd>${h.windows_payload_version}</dd></div>`}
          <div><dt>Last seen</dt><dd>${when(h.last_seen, { none: 'Never' })}</dd></div>
          <div><dt>Identity valid until</dt><dd>${observed(h.not_after)}</dd></div>
          <div><dt>Last renewed</dt><dd>${observed(h.last_renewed)}${!h.last_renewed && html`<small>The server does not know when this host’s identity was last renewed.</small>`}</dd></div>
          <div><dt>Target connection</dt><dd>${connection ? html`<a href="#consumers/connections/${connection.id}">${connection.name}</a>` : 'None yet'}</dd></div>
          <div><dt>Enrolled</dt><dd>${when(h.created)}</dd></div>
        </dl>
        ${destinationPolicy(h)}
        ${may('manage') && html`<details class="destination"><summary>Local setup and removal</summary>
          ${h.linux ? html`<p>On this computer, run <code class="break">sudo vernimp-agent status</code> to check its connection, mode and local permissions.</p>`
            : html`<p>For the Windows agent service, open the tray and review Windows service roles above. Only for a scheduled task, run <code>Status-Worker.ps1</code> as administrator.</p>
              <p>If LDAPS already serves a certificate and delivery is allowed, choose <strong>Check LDAPS setup…</strong> on the binding to select it in the console. For first activation or older agents, reopen <code>VERNIMP-Setup.exe</code> as administrator and review <strong>First LDAPS setup on this domain controller</strong>. Consent ends after 24 hours or the first completed setup. Then check the binding again.</p>`}
          <p>Before removal, pause deliveries and let work and updates finish. Resolve any unfinished setup first. Removing the host here revokes its identity. ${h.linux
            ? html`To uninstall locally, run <code class="break">sudo vernimp-agent uninstall</code>.`
            : 'To uninstall locally, open Programs and Features and select VERNIMP Agent → Uninstall.'}</p>
        </details>`}`, { actions: may('manage') && ['active', 'suspended'].includes(h.state) ? adminButton('Remove host…', 'revoke-host', h.id, 'danger')
          : may('manage') && h.state === 'revoked' && !api.isSample() ? adminButton('Delete permanently…', 'delete-host', h.id, 'danger') : '' })}
        ${h.linux && panel('Local certificate delivery scope', html`<dl class="definition">
          <div><dt>Allowed directories</dt><dd>${h.linux.paths.length ? h.linux.paths.map((path) => html`<div><code class="break">${path}</code> · ${h.linux.direct_paths?.includes(path) ? 'Direct files only' : 'Includes subdirectories'}</div>`) : 'None reported'}</dd></div>
          <div><dt>Allowed systemd units</dt><dd>${h.linux.units.length ? h.linux.units.map((unit) => html`<div><code>${unit}</code>${h.linux.pkcs12_units?.includes(unit) && ' · PKCS#12 activation allowed'}${h.linux.openclaw_units?.includes(unit) && ' · OpenClaw Gateway TLS allowed'}${h.linux.unchecked_units?.includes(unit) && ' · Delivery without a live check allowed'}</div>`) : 'None reported'}</dd></div>
        </dl><p>On the host, a root administrator grants each directory with <code class="break">vernimp-agent allow --path DIRECTORY</code> and each service separately with <code class="break">vernimp-agent allow --service SERVICE --unit UNIT</code>. For a service the agent does not know, use <code class="break">vernimp-agent allow --unit UNIT --profile PROFILE</code>. Review the reported scope here after the next check-in.</p>`, {
          actions: h.state === 'active' ? adminButton('Store PKCS#12 password…', 'linux-pfx-password', h.id) : '',
        })}
        ${updatePanel(h, restoring)}
        ${holds && panel('Holds on this host', html`<div id="host-holds">
          ${holds.length ? table(['Place', 'The host’s code', 'Delivery to', 'Alert open since'], holds.map(({ alert, consumer }) => [
            alert.cause.evidence?.binding ? V.causes.placeWords(alert.cause.evidence.binding) : 'Not named',
            alert.cause.evidence?.hostReason ? html`<code>${alert.cause.evidence.hostReason}</code>` : 'Not named',
            html`<a href="#consumers/${consumer.id}">${consumer.name}</a>`, when(alert.openedAt),
          ]), 'Holds that failed deliveries reported') : html`<p>No delivery alert currently reports a local hold on this host.</p>`}
          ${holds.length > 0 && html`<p class="muted">While a place is held, the host refuses further IIS writes there.</p>`}
          <details class="destination" ${holds.length ? 'open' : ''}><summary>Check local holds on the host</summary>
            <p class="muted">The console cannot tell whether a hold is still active. A host administrator can run <code>Clear-WorkerHold.ps1</code> on this computer to review the affected addresses. Check each IIS binding before confirming a release. For scheduled tasks, <code>Status-Worker.ps1</code> also lists holds.</p></details></div>`, holds.length ? { count: holds.length } : {})}`;
    },
  };

  V.actions.register('linux-pfx-password', (el) => {
    const h = getHost(el.dataset.id);
    if (!h?.linux || h.state !== 'active') return;
    const root = openModal(html`<h2 id="modal-title">Store a PKCS#12 password for ${h.hostname}</h2><div id="linux-password-form"></div>`);
    V.forms.mount($('#linux-password-form', root), {
      id: 'linux-password', submit: 'Store password',
      fields: [{ name: 'password', label: 'PKCS#12 password', type: 'secret', required: true }],
      clearAfterAttempt: ['password'],
      onSubmit: (body) => api.call('createLinuxPFXPassword', { params: { id: h.id }, body }),
      onSuccess: ({ password_secret_id }) => {
        put(root, html`<h2 id="modal-title">Password stored</h2>
          <p>Copy this reference into <strong>Password reference</strong> when you create the PKCS#12 binding.</p>
          <p><code class="break">${password_secret_id}</code></p>
          <div class="dialog-footer">
            <button type="button" id="linux-password-copy">Copy reference</button>
            <button type="button" class="primary" id="linux-password-done">Done</button>
          </div>`);
        $('#linux-password-done', root).onclick = closeModal;
        const copy = $('#linux-password-copy', root);
        copy.onclick = async () => {
          try { await navigator.clipboard.writeText(password_secret_id); toast('Password reference copied.'); }
          catch { toast('Select the reference text and copy it before closing.'); }
        };
        copy.focus();
      },
    });
  });

  // ---- the approval a host action needs -------------------------------------------------------
  // The server's own preview answers for enable_worker_delivery. Confirming and reinstating spend a
  // confirm_worker approval, which that preview does not accept yet (the server says the action is not
  // one the gate knows). The need the server's admission enforces is stated here instead, and any
  // single-use approval that already names this host is recognised as covering it.
  const workerHostNeed = (h, action) => async () => {
    const named = [{ type: 'worker_host', id: h.id }];
    const need = { action, required: 'single_use', production: h.environment === 'production', productionObjects: [], named, covered: false, coveredBy: '', coveredByKind: '', places: [], message: '', declared: true };
    // Fail closed: a host from an unassigned network, or one without a known environment, is never
    // adopted without a named approval, whatever the console thinks the preview would have said.
    if (h.unassigned || !['lab', 'staging', 'production'].includes(h.environment)) return need;
    if (h.environment !== 'production') return { ...need, required: 'none', production: false };
    try {
      const { approvals } = await api.call('approvals');
      const held = approvals.find((a) => a.kind === 'single_use' && a.state === 'active' && !a.usedAt && a.action === action && a.objects?.length === 1 && a.objects[0].type === 'worker_host' && a.objects[0].id === h.id);
      if (held) return { ...need, covered: true, coveredBy: held.id, coveredByKind: 'single_use' };
    } catch { /* the approval is asked for below */ }
    return need;
  };

  // ---- adding a host --------------------------------------------------------------------------
  V.actions.register('add-host', () => {
    const root = openModal(html`<h2 id="modal-title">Add a host</h2><p>Prepare the machine first. Create the one-use code when you’re ready to enter it. The host appears as pending only after the agent submits the code. Windows setup can also enroll without a code: that host appears as an adoption request.</p>
      <details class="destination"><summary>Download and install the agent</summary>${setupHelp(installerData())}${confirmHost}</details><div id="host-form"></div>`);
    V.forms.mount($('#host-form', root), {
      id: 'host-enrollment', submit: 'Create enrollment code',
      fields: [
        { name: 'hostname', label: 'Host name', type: 'text', required: true, hint: 'Use the full lower-case DNS name you’ll enter on the machine. Windows can read its name and suffix during setup. Later renames require review.', validate: (v) => hostNameOK(v) ? '' : 'Use a lower-case DNS hostname with letters, digits and hyphens.' },
        { name: 'address', label: 'Source IP address', type: 'text', required: true, hint: 'Enter the IPv4 or IPv6 address the worker listener will see when this machine connects. It must be allowed in this environment.' },
        V.settingsFields.environment(),
      ],
      onSubmit: (body) => api.call('createEnrolment', { body }),
      onSuccess(result) {
        if (!root.closest('dialog').open || !$('#host-enrollment', root)) { result.code = ''; return; }
        const expires = Date.parse(result.expires_at);
        put(root, html`<h2 id="modal-title">Enrollment code</h2><p class="notice"><strong>Copy this code before closing.</strong> It cannot be shown again. Do not put it in a URL, command line or log.</p>
          <p><code class="break" id="enrollment-code"></code></p><div class="actions"><button id="copy-enrollment" type="button">Copy code</button></div>
          <p id="enrollment-expiry"></p>
          <p>Enter the code only at the Windows setup prompt or the Linux <code>sudo vernimp-agent enroll</code> prompt. Close this dialog to review the pending host.</p>
          <details class="destination"><summary>Installation steps and root fingerprint</summary>${setupHelp(installerData())}</details>${confirmHost}
          <div class="dialog-footer"><button type="button" class="primary" id="enrollment-close">Close and discard the code</button></div>`);
        const code = $('#enrollment-code', root);
        const copy = $('#copy-enrollment', root);
        const clock = $('#enrollment-expiry', root);
        const dialog = root.closest('dialog');
        code.textContent = result.code;
        result.code = '';
        const tick = () => {
          const left = expires - ui.clock.now();
          if (!(left > 0)) { clock.textContent = 'This code expired or its expiry could not be read. Close this dialog and create a new enrollment.'; code.textContent = ''; copy.disabled = true; }
          else {
            const seconds = Math.ceil(left / 1000);
            const remaining = seconds >= 60 ? `${Math.ceil(seconds / 60)} ${seconds <= 60 ? 'minute' : 'minutes'}` : `${seconds} ${seconds === 1 ? 'second' : 'seconds'}`;
            clock.textContent = `Expires in ${remaining} (${dateTime(new Date(expires).toISOString())}).`;
          }
        };
        tick();
        const timer = setInterval(tick, 1000);
        dialog.addEventListener('close', () => {
          clearInterval(timer);
          code.textContent = '';
          if (root.contains(code)) put(root, '');
        }, { once: true });
        copy.onclick = async () => {
          try { await navigator.clipboard.writeText(code.textContent); toast('Enrollment code copied.'); }
          catch { toast('Could not copy. Select the code and copy it before closing.'); }
        };
        $('#enrollment-close', root).onclick = closeModal;
      },
    });
    const cancel = document.createElement('button');
    cancel.type = 'button'; cancel.textContent = 'Cancel'; cancel.onclick = closeModal;
    $('.form-actions', root).append(cancel);
  });

  // ---- review (confirm a new host) and reinstate (after a restore) ----------------------------
  // Both compare what is typed from the host's own screen with the key VERNIMP holds. Nothing is
  // prefilled, and the held key is shown only in part until the typed one matches it: enough to
  // recognise, not enough to copy into the field.
  // Adoption uses its own dialog (adoptDialog below).
  function reviewDialog(h, mode) {
    const reinstating = mode === 'reinstate';
    const heading = reinstating ? `Reinstate ${h.hostname}` : `Review ${h.hostname}`;
    const intro = reinstating
      ? 'The restore paused this host. Reinstate it only if the host’s screen shows the same name and key fingerprint. Its key and its connection stay as they were.'
      : 'Confirm only if the host’s screen shows the same name and key fingerprint. This host can receive private keys for its approved pairings.';
    const method = enrollmentWords(h);
    const root = openModal(html`<h2 id="modal-title">${heading}</h2><p>${intro}</p>
      <dl class="definition"><div><dt>Name</dt><dd>${h.hostname}</dd></div><div><dt>Source address</dt><dd>${h.address}</dd></div>
        <div><dt>Environment</dt><dd>${ui.environment(h.environment)}</dd></div>
        ${!reinstating && method && html`<div><dt>Enrollment</dt><dd>${method}</dd></div>`}
        <div><dt>${reinstating ? 'Enrolled' : 'Received'}</dt><dd>${when(h.created)}</dd></div>
        ${reinstating && html`<div><dt>Identity valid until</dt><dd>${observed(h.not_after)}</dd></div><div><dt>Last renewed</dt><dd>${observed(h.last_renewed)}</dd></div>`}
        <div><dt>Key fingerprint held</dt><dd><code class="break" id="review-held">${partial(h.fingerprint)}</code><small id="review-held-note">The rest appears when what you type matches.</small></dd></div></dl>
      <form id="host-review">
        <label for="review-fingerprint">Fingerprint from the host’s own screen</label>
        <input id="review-fingerprint" type="text" autocomplete="off" spellcheck="false" aria-describedby="host-match" />
        <p class="field-error" role="status" id="host-match"></p>
        <div class="dialog-footer"><button id="review-close" type="button">Cancel</button>${!reinstating ? adminButton('Reject…', 'reject-host', h.id, 'danger') : ''}<button class="primary" type="submit" id="host-confirm" disabled>Continue to confirmation</button></div></form>`);
    const field = $('#review-fingerprint', root);
    const confirm = $('#host-confirm', root);
    const input = () => field.value.trim().toLowerCase();
    field.oninput = () => {
      const mismatch = input() !== h.fingerprint;
      confirm.disabled = mismatch;
      $('#host-match', root).textContent = mismatch && input() ? 'This is not the key this host created. Do not confirm.' : mismatch ? '' : 'The fingerprints match.';
      $('#review-held', root).textContent = mismatch ? partial(h.fingerprint) : h.fingerprint;
      $('#review-held-note', root).textContent = mismatch ? 'The rest appears when what you type matches.' : 'Complete key fingerprint.';
    };
    $('#review-close', root).onclick = closeModal;
    $('#host-review', root).onsubmit = (event) => {
      event.preventDefault();
      const fingerprint = input();
      if (fingerprint !== h.fingerprint) return;
      const action = 'confirm_worker';
      const named = { type: 'worker_host', id: h.id };
      V.approvals.perform({
        heading: reinstating ? `Reinstate ${h.hostname}` : `Confirm ${h.hostname}`,
        confirm: reinstating ? 'Reinstate host' : 'Confirm host', hasKey: false,
        question: { action, workerHostId: h.id }, fallbackNeed: workerHostNeed(h, action),
        body: reinstating
          ? html`<p>You matched the key fingerprint shown on ${h.hostname}. Reinstating lets the machine ask for work again with the same key and connection.</p>`
          : html`<p>You matched the key fingerprint shown on ${h.hostname}. Confirming allows the machine to ask for work over its own authenticated connection.</p>`,
        subjects: [{ ...named, name: h.hostname, environment: h.environment }],
        confirmObject: named,
        request: () => [reinstating ? 'reinstateHost' : 'confirmHost', { params: { id: h.id }, body: { fingerprint } }],
        done: reinstating ? 'Host reinstated. Deliveries to it can go on.' : 'Host confirmed. Its connection is available for approved pairings.', after: () => V.app.reload(),
      });
    };
  }

  // ---- adopt (a host that asked to enroll without a code) -------------------------------------
  // No transcription: the administrator compares the name, source address and the short match code
  // that the agent shows on its own screen, then adopts deliberately. The request carries the exact
  // key fingerprint this console observed for the pending request, so a request replaced in the
  // meantime is refused rather than adopted. A host from an unassigned network gets its environment
  // here; a known environment is derived from the source address and only shown.
  function adoptDialog(h) {
    const derived = ENVIRONMENTS.find(([value]) => value === h.environment)?.[1];
    if (!h.unassigned && !derived) { toast('This request has no environment. Refresh Hosts and try again.'); return; }
    const observed = h.fingerprint;
    const root = openModal(html`<h2 id="modal-title">Adopt ${h.hostname}</h2>
      <p>This computer asked to join without a code. Adopt it only if you expected it and its screen shows the same name and match code. It starts in Inspect only and receives no keys until you allow delivery.</p>
      <dl class="definition">
        <div><dt>Name</dt><dd>${h.hostname}</dd></div>
        <div><dt>Source address</dt><dd>${h.address}</dd></div>
        <div><dt>Received</dt><dd>${when(h.created)}</dd></div>
        <div><dt>Environment</dt><dd>${h.unassigned
          ? html`${chip('neutral', 'Unassigned network')}<small>The source address belongs to no configured environment. Choose the environment below; adopting always needs a named approval. Only this host, from this address, is allowed after adoption. Your network settings do not change.</small>`
          : html`${ui.environment(h.environment)}<small>Determined by the host’s source address.</small>`}</dd></div>
      </dl>
      <div class="match-panel">
        <p class="match-label" id="adopt-match-label">Match code on the computer</p>
        <p class="match-code" aria-labelledby="adopt-match-label">${matchCode(h)}</p>
        <details class="destination"><summary>Full key fingerprint</summary><code class="break">${observed}</code></details>
      </div>
      <form id="host-adopt">
        ${h.unassigned && html`<div class="field"><label for="adopt-environment">Environment <span class="field-flag">required</span></label>
          <select id="adopt-environment" required aria-describedby="adopt-environment-hint"><option value="" selected>Choose an environment</option>${ENVIRONMENTS.map(([value, label]) => html`<option value="${value}">${label}</option>`)}</select>
          <p class="hint" id="adopt-environment-hint">Adopting a host from an unassigned network always needs a named approval. Production needs a production approval.</p></div>`}
        <label class="check"><input type="checkbox" id="adopt-matched" /><span>The computer shows ${h.hostname} and match code ${matchCode(h)}.</span></label>
        <p class="field-error" role="status" id="adopt-error"></p>
        <div class="dialog-footer"><button id="adopt-close" type="button">Cancel</button>${adminButton('Reject…', 'reject-host', h.id, 'danger')}<button class="primary" type="submit" id="adopt-confirm" disabled>Adopt host</button></div>
      </form>`);
    const picked = () => h.unassigned ? ($('#adopt-environment', root)?.value || '') : h.environment;
    const update = () => { $('#adopt-confirm', root).disabled = !$('#adopt-matched', root).checked || !picked(); };
    $('#adopt-matched', root).onchange = update;
    if (h.unassigned) $('#adopt-environment', root).onchange = update;
    $('#adopt-close', root).onclick = closeModal;
    $('#host-adopt', root).onsubmit = (event) => {
      event.preventDefault();
      const environment = picked();
      if (!$('#adopt-matched', root).checked || !environment) return;
      const environmentName = ENVIRONMENTS.find(([value]) => value === environment)?.[1] || environment;
      const action = 'confirm_worker';
      const named = { type: 'worker_host', id: h.id };
      const question = h.unassigned ? { action, workerHostId: h.id, adoptionEnvironment: environment } : { action, workerHostId: h.id };
      V.approvals.perform({
        heading: `Adopt ${h.hostname}`, confirm: 'Adopt host', hasKey: false,
        question, fallbackNeed: workerHostNeed({ ...h, environment }, action),
        body: html`<p>Adopt ${h.hostname} (${h.address}) in <strong>${environmentName}</strong>, match code ${matchCode(h)}? It starts in Inspect only. Delivery stays off until you allow it.</p>`,
        subjects: [{ ...named, name: h.hostname, environment }, ...(h.unassigned ? [{ type: 'adoption_environment', id: environment, name: environmentName }] : [])],
        confirmObject: named,
        request: () => ['confirmHost', { params: { id: h.id }, body: { fingerprint: observed, environment } }],
        done: 'Host adopted. It starts in Inspect only.', after: () => V.app.reload(),
        recover: (error) => error?.status === 409 ? { message: `${h.hostname} was not adopted.`, detail: `${V.forms.plain(error.message)} Refresh Hosts to see its current state.`,
          action: { label: 'Refresh Hosts', run: () => V.app.reload() } } : null,
      });
    };
    $('#adopt-matched', root).focus();
  }
  V.actions.register('review-host', (el) => {
    const h = getHost(el.dataset.id);
    if (h && h.state === 'pending' && !adoption(h)) reviewDialog(h, 'confirm');
  });
  V.actions.register('adopt-host', (el) => {
    const h = getHost(el.dataset.id);
    if (h && adoption(h) && !adoptionBlocked(h) && may('manage')) adoptDialog(h);
  });
  V.actions.register('reinstate-host', (el) => {
    const h = getHost(el.dataset.id);
    if (h && h.state === 'suspended') reviewDialog(h, 'reinstate');
  });

  // Match the connection identity, never a hostname shared by two enrollments.
  // Keep the preview for the result, as the revoked identity may no longer be listed.
  async function removalImpact(h) {
    if (!h.connection_profile_id) return html`<p>No target connection is recorded for this host.</p>`;
    const { consumers } = await api.call('consumers');
    const local = consumers.filter((c) => c.connectionProfileId === h.connection_profile_id);
    if (!local.length) return html`<p>No consumers use this host’s connection.</p>`;
    const rows = await Promise.all(local.map(async ({ id }) => {
      const c = await api.call('consumer', { params: { id } });
      if (c.id !== id || c.connectionProfileId !== h.connection_profile_id || !Array.isArray(c.bindings))
        throw new api.ApiError('Consumer details changed or are unavailable. Close this dialog and refresh Hosts.');
      const href = `#consumers/${encodeURIComponent(id)}`;
      return html`<li class="break"><a href="${href}">${c.name}</a>
        ${c.bindings.length ? html`<ul>${c.bindings.map((b) => html`<li>
          <a href="${href}?binding=${encodeURIComponent(b.id)}">${b.label || b.kind} · ${b.certificateName}</a>
        </li>`)}</ul>` : html`<small>No bindings</small>`}</li>`;
    }));
    return html`<section aria-labelledby="host-impact"><h3 id="host-impact">Affected consumers and bindings</h3>
      <ul class="spaced-list">${rows}</ul></section>`;
  }

  for (const [action, endpoint, copy] of [
    ['reject', 'rejectHost', 'This request is rejected. This key will not receive work. The machine must enroll again.'],
    ['revoke', 'revokeHost', 'Removing the host revokes its agent identity and stops new work. Existing certificates on the machine, bindings and history stay in place. Deliveries wait until the machine enrolls again. This does not uninstall the agent.'],
  ]) V.actions.register(`${action}-host`, (el) => {
    const h = getHost(el.dataset.id);
    if (!h) return;
    const removing = action === 'revoke';
    const label = removing ? 'Remove' : 'Reject';
    const token = V.current.token;
    let impact;
    const refresh = () => {
      if (token !== V.current.token || V.app.expired) return;
      if (V.current.data?.host) location.hash = '#hosts';
      else return V.app.reload();
    };
    V.approvals.perform({
      heading: `${label} ${h.hostname}`, confirm: `${label} host`, tone: 'danger', hasKey: false,
      body: html`<p>${copy}</p>`,
      noDefault: removing,
      detailsRequired: removing,
      async details() {
        impact = await removalImpact(h);
        return impact;
      },
      confirmationAction: action,
      typedTarget: h.hostname,
      request: () => [endpoint, { params: { id: h.id } }],
      done: removing ? '' : 'Host rejected.',
      showResult: removing && (() => html`<p role="status">Host removed. Its identity was revoked.</p>
        <p>The list reflects the check before removal. Review each affected consumer before resuming delivery.</p>${impact}`),
      after: removing ? () => $('#modal').addEventListener('close', refresh, { once: true }) : refresh,
    });
  });

  /** Only a host whose identity is already revoked is offered for deletion. */
  V.actions.register('delete-host', (el) => {
    const h = getHost(el.dataset.id);
    if (!h || h.state !== 'revoked' || !may('manage') || api.isSample()) return;
    V.approvals.perform({
      heading: `Delete ${h.hostname} permanently?`, confirm: 'Delete permanently', tone: 'danger', hasKey: false, noDefault: true,
      body: html`<p>${h.hostname} disappears from Hosts, with its inspection results and its unused target connection. This cannot be undone.</p>
        <p>The audit log and past deliveries stay. Nothing changes on the machine itself: an installed agent stays there and can enroll again as a new host.</p>`,
      request: () => ['deleteHost', { params: { id: h.id } }],
      done: `${h.hostname} is deleted.`,
      after() {
        if (V.current.data?.host) location.hash = '#hosts';
        else return V.app.reload();
      },
    });
  });

  // ---- inspect and mode -----------------------------------------------------------------------
  // Inspecting only reads, so it starts at once, without a dialog. The page says that it waits for the
  // agent's next check-in and reloads by itself until the job has finished; form choices are kept.
  const inspections = new Map(); // host id -> { jobId, hostname, state }
  const inspectionOf = (id) => inspections.get(id) || null;
  async function followInspections() {
    for (const [id, entry] of inspections) {
      if (!['queued', 'running'].includes(entry.state)) continue;
      try {
        const job = await api.call('job', { params: { id: entry.jobId } });
        entry.state = job.state;
      } catch (error) {
        if (error.status === 401 || error.updateHold) throw error;
        entry.state = 'unknown';
      }
      inspections.set(id, entry);
    }
  }
  const inspecting = () => [...inspections.values()].some((e) => ['queued', 'running'].includes(e.state));
  function inspectionStatus(id) {
    const entry = inspectionOf(id);
    if (!entry) return '';
    const job = html`<a href="#jobs/${encodeURIComponent(entry.jobId)}">View job</a>`;
    if (['queued', 'running'].includes(entry.state)) return html`<p class="inspect-status" role="status" id="inspect-status"><span class="spinner" aria-hidden="true"></span>
      Inspection ${entry.state === 'running' ? 'running' : 'queued'} for ${entry.hostname}. Waiting for the agent’s next check-in; this page updates by itself. ${job}</p>`;
    if (entry.state === 'succeeded') return html`<p class="inspect-status" role="status" id="inspect-status">Inspection of ${entry.hostname} finished. The services below are from that report. ${job}</p>`;
    if (entry.state === 'unknown') return html`<p class="notice" role="status" id="inspect-status">The console could not read the inspection job. ${job}</p>`;
    return html`<p class="notice" role="status" id="inspect-status">The inspection of ${entry.hostname} did not finish. ${job} to see why.</p>`;
  }
  V.hostInspection = { status: inspectionStatus, follow: followInspections, busy: inspecting, rowAction: inspectRow };
  // The approval the console states when the server preview does not know a host action (tests read it too).
  V.hostApprovalNeed = workerHostNeed;
  V.actions.register('inspect-host', async (el) => {
    const id = el.dataset.id;
    const h = getHost(id) || { id, hostname: el.dataset.hostname || 'the host' };
    const fromRow = el.dataset.report === 'host';
    if (!may('deploy') || el.disabled || (fromRow && (h.state !== 'active' || api.isSample()))) return;
    const token = V.current.token;
    el.disabled = true;
    const view = V.views[V.current.name];
    const place = el.closest('.notice, .hint, .empty, .actions') || el.parentElement;
    try {
      const r = await api.call('inspectHost', { params: { id } });
      inspections.set(id, { jobId: r.jobId, hostname: h.hostname, state: 'queued' });
    } catch (error) {
      el.disabled = false;
      if (error.status === 401) return;
      toast(`${h.hostname} was not inspected. ${V.forms.explain(error)}`, { tone: 'error' });
      return;
    }
    if (fromRow) {
      if (token === V.current.token) location.hash = '#hosts/' + encodeURIComponent(id);
      return;
    }
    if (!view?.form) {
      el.disabled = false;
      await V.app.reload();
      return;
    }
    // A form is never redrawn under the person's hands: the status is said in place, and when the
    // report is in, one link reopens the form with the same certificate and destination chosen.
    const status = document.createElement('div');
    place?.after(status);
    el.hidden = true;
    const hash = location.hash;
    const show = () => {
      put(status, inspectionStatus(id));
      const entry = inspectionOf(id);
      if (entry?.state === 'succeeded') {
        const form = document.querySelector('#main form');
        const chosen = new URLSearchParams(hash.split('?')[1] || '');
        const certificate = form?.querySelector('[name="certificateId"]')?.value;
        const kind = form?.querySelector('[name="kind"]')?.value;
        if (certificate && certificate !== '+new') chosen.set('certificate', certificate);
        if (kind) { chosen.set('kind', kind); chosen.set('place', kind); }
        const link = document.createElement('a');
        link.href = hash.split('?')[0] + (chosen.size ? '?' + chosen : '');
        link.textContent = 'Show the inspected services';
        link.className = 'button primary';
        link.id = 'inspect-reload';
        link.onclick = (event) => { event.preventDefault(); history.replaceState(null, '', link.href); V.app.redraw(); };
        status.append(link);
      }
    };
    show();
    const poll = async () => {
      if (location.hash !== hash || !status.isConnected) return;
      try { await followInspections(); } catch { return; }
      show();
      if (inspecting()) setTimeout(poll, 3000);
    };
    setTimeout(poll, 3000);
  });

  V.actions.register('host-mode', (el) => {
    const h = getHost(el.dataset.id);
    const mode = el.dataset.mode;
    if (!h || !['inspect', 'deliver'].includes(mode)) return;
    const named = { type: 'worker_host', id: h.id };
    const delivering = mode === 'deliver';
    V.approvals.perform({
      heading: delivering ? `Allow delivery to ${h.hostname}` : `Switch ${h.hostname} to inspect only`,
      confirm: delivering ? 'Allow delivery' : 'Switch to inspect only', hasKey: false, tone: delivering ? 'primary' : '', noDefault: delivering,
      question: delivering ? { action: 'enable_worker_delivery', workerHostId: h.id } : undefined,
      subjects: [{ ...named, name: h.hostname, environment: h.environment }], confirmObject: named,
      // Allowing delivery is itself the go-ahead for deliveries already waiting for this host: the server
      // queues them at once, without another Deliver step. Every way into this dialog says so here.
      body: delivering
        ? html`<p>Today ${h.hostname} only reads. From now on VERNIMP may send it certificates and their private keys for every approved pairing that uses it.</p>
          <p data-delivery-starts><strong>A certificate version already waiting for ${h.hostname} can start delivering right away</strong>, without another Deliver step. Later versions are delivered as they become due.</p>
          <p class="hint">This does not approve any delivery. A production delivery still needs its own matching approval.</p>`
        : html`<p>VERNIMP stops delivering certificates to ${h.hostname}. <strong>For certificate delivery, any open writing lease for this host is cancelled.</strong></p>`,
      request: () => ['setHostMode', { params: { id: h.id }, body: { mode } }],
      done: delivering ? `Delivery is allowed on ${h.hostname}. A waiting version may already be on its way; its certificate page shows the progress.` : `${h.hostname} is inspect only.`, after: () => V.app.reload(),
    });
  });
  V.actions.register('update-host-agent', (el) => {
    const h = getHost(el.dataset.id);
    const version = h?.agent_updates?.available_version;
    const sha256 = h?.agent_updates?.available_sha256;
    if (!version || !sha256) return;
    const named = { type: 'worker_host', id: h.id };
    V.approvals.perform({
      heading: `Update the agent on ${h.hostname}`, confirm: 'Update agent', hasKey: false,
      question: { action: 'agent_update', workerHostId: h.id, agentVersion: version, agentSha256: sha256 },
      subjects: [{ ...named, name: h.hostname, environment: h.environment }], confirmObject: named,
      body: html`<p>Install agent version <strong>${version}</strong>. The agent service restarts and restores ${h.agent_version} if the replacement cannot connect within 10 minutes.</p>`,
      request: () => ['updateHostAgent', { params: { id: h.id }, body: { version, sha256 } }],
      done: 'Agent update queued. Its progress appears on this host page.', after: () => V.app.reload(),
    });
  });

  V.actions.register('host-agent-update-policy', (el) => {
    const h = getHost(el.dataset.id);
    if (!h) return;
    const production = h.environment === 'production';
    const serverDefault = UPDATE_POLICY[h.agent_updates?.production_default];
    const root = openModal(html`<h2 id="modal-title">Update policy for ${h.hostname}</h2><div id="agent-policy-form"></div>`);
    V.forms.mount($('#agent-policy-form', root), {
      submit: 'Save policy',
      fields: [{ name: 'policy', label: 'Agent software updates', type: 'select', required: true, noPlaceholder: true,
        value: el.dataset.policy || (production && h.agent_update_policy_source === 'default' ? 'inherit' : h.agent_update_policy),
        options: [
          ...(production ? [{ value: 'inherit', label: serverDefault ? `Use server default (${serverDefault})` : 'Use server default' }] : []),
          ...Object.entries(UPDATE_POLICY).map(([value, label]) => ({ value, label })),
        ],
        hint: production ? 'Manual requires a single-use approval for each release. Off blocks agent updates and approvals.'
          : 'Manual requires a single-use approval. Off blocks updates and approvals. Automatic also needs the lab and staging setting.' }],
      onSubmit: ({ policy }) => api.call('setHostAgentUpdatePolicy', { params: { id: h.id }, body: { policy } }),
      onSuccess() { closeModal(); toast('Agent update policy saved.'); V.app.reload(); },
    });
  });

  V.actions.register('automatic-agent-updates', () => {
    const enabled = !V.current.data?.updates?.automatic_updates;
    V.approvals.perform({
      heading: enabled ? 'Turn on automatic updates for lab and staging' : 'Turn off automatic updates for lab and staging',
      confirm: enabled ? 'Turn on automatic updates' : 'Turn off automatic updates', hasKey: false,
      body: enabled
        ? html`<p>Lab and staging hosts whose policy is Automatic can install the agent shipped with this server.</p>`
        : html`<p>New automatic updates pause for lab and staging. An agent that has already downloaded its update can finish.</p>`,
      request: () => ['setAutomaticAgentUpdates', { body: { enabled } }],
      done: enabled ? 'Automatic agent updates are on.' : 'Automatic agent updates are off.', after: () => V.app.reload(),
    });
  });

  void linkButton;
})();
