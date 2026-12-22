// Setup records a review of the installation. Settings and secrets go through
// their existing console forms, including the usual tests and approvals.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, title, put, chip, environment, linkButton, dateTime, button: actionButton, $ } = ui;
  const steps = [
    { id: 'welcome', label: 'Welcome', heading: 'Welcome to VERNIMP' },
    { id: 'administrator', label: 'Administrator', heading: 'Review administrator access', href: '#settings/users' },
    { id: 'platform', label: 'Platform', heading: 'Check the platform', href: '#settings/backup', reads: ['health', 'backupStatus', 'monitoringStatus'] },
    { id: 'signin', label: 'Sign-in', heading: 'Choose how people sign in', href: '#settings/signin', reads: ['signInConfig', 'ldapConfig', 'tenantLDAPConfig'] },
    { id: 'sources', label: 'Certificate sources', heading: 'Choose certificate sources', href: '#settings/ca', reads: ['caProfiles', 'caCatalogue', 'dnsProfiles', 'certificates', 'jobs', 'hosts'] },
    { id: 'dns', label: 'DNS validation', heading: 'Set up DNS validation', href: '#settings/dns', reads: ['dnsProfiles', 'dnsProviders'] },
    { id: 'targets', label: 'Targets', heading: 'Choose where certificates go', href: '#consumers', reads: ['adapters', 'consumers', 'connectionProfiles', 'hosts', 'discoveryScanJobs', 'discoverySources', 'certificates'] },
    { id: 'notifications', label: 'Notifications', heading: 'Choose how to receive alerts', href: '#settings/notifications', reads: ['notificationChannels', 'notificationKinds', 'notificationRules', 'notificationOutbox', 'certificates', 'teams'] },
    { id: 'policies', label: 'Policies', heading: 'Review automation policies', href: '#settings/policy', reads: ['mcpSettings', 'approvals', 'policy', 'discoveryPolicy', 'cleanup'] },
    { id: 'review', label: 'Review', heading: 'Review your setup' },
  ];
  const statusText = { saved: 'Reviewed', deferred: 'Deferred', untouched: 'Not reviewed' };
  const available = () => !api.isSample() && V.app.session?.user?.role === 'admin';
  V.setupGuide = {
    async shouldOpen() {
      if (!available()) return false;
      try {
        const { autoOpen, version } = await api.call('setupGuide');
        if (!autoOpen) return false;
        await api.call('saveSetupGuide', { body: { version, action: 'show' } });
        return true;
      } catch {
        // Availability of the guide does not decide whether the console can open.
        return false;
      }
    },
  };

  const read = (name, params) => api.call(name, { params }).catch(() => null);
  async function load(state, selection = {}) {
    const active = steps.find((step) => state.step === step.id);
    const reads = (active.id === 'review'
      ? ['health', 'backupStatus', 'signInConfig', 'caProfiles', 'dnsProfiles', 'consumers', 'certificates', 'notificationChannels', 'mcpSettings']
      : [...(active.reads || [])]).filter((name) => ui.inTenant() ? !['backupStatus', 'signInConfig', 'ldapConfig'].includes(name) : name !== 'tenantLDAPConfig');
    if (reads.includes('mcpSettings') && api.ENDPOINTS.productionAgentUpdates) reads.push('productionAgentUpdates');
    const values = Object.fromEntries(await Promise.all(reads.map(async (name) => [name, await read(name)])));
    if (active.id === 'sources') {
      const locals = values.caProfiles?.caProfiles.filter((profile) => profile.source === 'vernimp') || [];
      values.issuingCAs = new Map(await Promise.all(locals.map(async ({ id }) => [id, await read('issuingCa', { id })])));
    }
    if (active.id === 'targets' || active.id === 'review') await loadDelivery(values, selection);
    return { state, values, selection, dnsResults: new Map(), testCertificates: new Set() };
  }

  const checkedAt = (value) => value ? dateTime(value) : 'Unavailable';
  const definitions = (rows) => html`<dl class="definition setup-definitions">${rows.map(([name, value]) => html`
    <div><dt>${name}</dt><dd>${value}</dd></div>`)}</dl>`;
  const links = (...items) => html`<div class="actions">${items.map(([label, href]) => linkButton(label, href))}</div>`;
  const inventory = (items) => items == null ? 'Unavailable' : items.length ? `${items.length} configured` : 'None configured';
  const enabled = (value) => value == null ? 'Unavailable' : value ? 'On' : 'Off';
  function signInOrigin(config) {
    try {
      const { protocol, origin } = new URL(config?.redirectUri);
      return protocol === 'https:' ? origin : '';
    } catch {
      return '';
    }
  }
  const section = (heading, explanation, body) => html`<section class="setup-section">
    <h3>${heading}</h3><p>${explanation}</p>${body}</section>`;
  const editor = (id, label) => html`<details class="setup-editor" data-setup-editor name="setup-editor">
    <summary id="setup-${id}-title">${label}</summary><div data-setup-editor-host="${id}"></div></details>`;
  const list = (items, empty, row, name = (item) => item.name) => items == null ? html`<p>Could not load the current settings.</p>`
    : items.length ? html`<ul class="plain setup-inventory">${items.map((item) => html`<li>
      <div><strong>${name(item)}</strong> ${item.environment && environment(item.environment)}</div>${row(item)}</li>`)}</ul>` : html`<p>${empty}</p>`;
  const listHost = (name, body) => html`<div data-setup-list="${name}">${body}</div>`;

  const notificationData = (values) => values.notificationKinds && values.notificationChannels && values.notificationRules && values.notificationOutbox
    ? { ...values.notificationKinds, ...values.notificationChannels, ...values.notificationRules, ...values.notificationOutbox, certificates: values.certificates?.certificates || [], teams: values.teams?.teams || [] }
    : null;
  const dnsState = (profile, results) => {
    if (profile.testCleanup || results.get(profile.id)?.cleanupPending) return html`${chip('warning', 'Check test record')} <a href="#settings/dns">Review cleanup in DNS providers</a>`;
    if (profile.status && profile.status !== 'ok') return chip('warning', profile.statusDetail || 'Needs attention');
    return results.has(profile.id) ? V.dnsTestStatus(results.get(profile.id)) : 'No test result in this guide session';
  };
  const dnsList = (values, results) => list(values.dnsProfiles?.dnsProfiles, 'No DNS providers configured.', (p) => html`
    <p>${p.zones.join(', ')}${values.dnsProviders?.providers.find((d) => d.id === p.provider)?.journaledOnly
      ? ' · Test this DNS profile by issuing a certificate with a test CA.'
      : html` · <span data-dns-result="${p.id}" role="status">${dnsState(p, results)}</span>`}</p>
    ${values.dnsProviders?.providers.some((d) => d.id === p.provider && !d.journaledOnly) &&
      actionButton('Test…', { action: 'test-dns', data: { id: p.id, name: p.name, zones: p.zones.join(' '), challenge: p.challenge || '' } })}`);
  const issuingState = {
    active: 'Active', pending_activation: 'Awaiting activation', waiting_for_signed_certificate: 'Waiting for signed certificate',
  };
  const sourceList = (values) => list(values.caProfiles?.caProfiles, 'No certificate authorities configured.', (p) => {
    const ca = values.issuingCAs?.get(p.id);
    const acme = p.status && p.status !== 'ok' ? p.statusDetail || 'Needs attention'
      : p.accountRegistered ? 'ACME account registered' : 'No ACME account registration recorded';
    const manage = ca?.pendingGeneration ? 'Upload signed certificate…' : ca && !ca.activeGeneration ? 'Activate CA…' : '';
    return html`<p>${p.adcs ? `Microsoft AD CS · ${p.adcs.template}` : p.source === 'vernimp' ? issuingState[ca?.status] || 'Signing state unavailable' : p.source === 'manual' ? 'Manual CSR' : acme}</p>
      ${p.source === 'acme' && actionButton('Test directory…', { action: 'test-ca', data: { id: p.id, name: p.name } })}
      ${manage && actionButton(manage, { action: 'setup-issuing-ca', data: { id: p.id } })}`;
  });
  const nonProduction = (profile) => ['lab', 'staging'].includes(profile.environment);

  // Selections only choose evidence to view. They are never posted to setup
  // or used as permission to issue, pair, probe or push a certificate.
  async function loadDelivery(values, selection) {
    const certificates = values.certificates?.certificates.filter(nonProduction);
    const consumers = values.consumers?.consumers.filter(nonProduction);
    const selected = (rows, id) => id != null ? rows?.find((row) => row.id === id) : rows?.length === 1 ? rows[0] : null;
    const certificate = selected(certificates, selection.certificate);
    const consumer = selected(consumers, selection.consumer);
    const detail = certificate && consumer ? await read('consumer', { id: consumer.id }) : null;
    values.delivery = { certificates, consumers, certificate, consumer, detail };
  }

  function deliveryResult({ certificate: c, consumer, detail }) {
    if (!c || !consumer) return html`<p>Choose a certificate and a consumer to see the next step.</p>`;
    const consumerHref = `#consumers/${encodeURIComponent(consumer.id)}`;
    const certHref = `#certificates/${encodeURIComponent(c.id)}`;
    const open = links(['Open certificate', certHref], ['Open consumer', consumerHref]);
    if (!detail || detail.id !== consumer.id || !nonProduction(detail))
      return html`<p class="notice">The selected consumer could not be confirmed. Refresh before continuing.</p>`;
    if (c.paused || detail.paused || detail.attention)
      return html`<p class="notice">${c.paused ? 'The certificate is paused.' : detail.paused ? 'The consumer is paused.' : 'The consumer needs attention.'}
        Review its settings before continuing.</p>${open}`;
    if (!c.currentVersion || ['expired', 'revoked'].includes(c.state))
      return html`<p>${V.model.setupDelivery(c).note}${c.renewalSource !== 'manual' && ' Review all destinations before issuing. An order can start deliveries to existing bindings.'}</p>${open}`;
    const bindings = detail.bindings.filter((b) => b.certificateId === c.id);
    if (!bindings.length) return html`<p>Version ${c.currentVersion} is available. Add a binding to authorize this service to receive it.
      For a live test, choose a TLS service and confirm its host, port and TLS name (SNI). Choose Save only to preview before delivery. Save and deliver can change the service immediately.</p>
      <div class="actions">${linkButton('Review a new binding', `${consumerHref}/bind?certificate=${encodeURIComponent(c.id)}`, 'primary')}
        ${linkButton('Open certificate', certHref)}</div>`;
    return html`<p>Version ${c.currentVersion} · ${bindings.length} ${bindings.length === 1 ? 'binding' : 'bindings'} on ${detail.name}</p>
      <ul class="plain setup-inventory">${bindings.map((binding) => {
        const d = V.model.bindingDelivery(binding);
        const result = V.model.setupDelivery(c, d, binding);
        const stage = V.model.STAGES.find(([key]) => key === d?.stage)?.[1];
        return html`<li><strong class="break">${binding.label}</strong>
          ${result.ready ? chip('success', 'Verified live') : result.matched ? chip('warning', 'Review trust')
            : chip('neutral', result.readBackOnly ? 'Read-back only' : 'Verification pending')}
          <p>${result.note}</p>
          ${d && html`<p><a href="#deployments/${encodeURIComponent(d.id)}">Delivery of version ${d.versionNumber}</a>
            ${stage && html` · Last recorded stage was ${stage.toLowerCase()}`}
            ${d.jobId && html` · <a href="#jobs/${encodeURIComponent(d.jobId)}">View job</a>`}</p>`}
          ${binding.endpoints?.length > 0 && html`<details><summary>Endpoint evidence (${binding.endpoints.length})</summary>
            ${binding.endpoints.map((e) => html`<p class="break"><strong>${e.host}:${e.port}</strong> · TLS name ${e.sni || e.host}</p>
              ${definitions([
                ['Intended leaf', ui.leafIdentity(binding.versions?.find((v) => v.number === c.currentVersion)?.fingerprint, binding.versions, e)],
                ['Configured leaf', html`${ui.leafIdentity(e.configuredFingerprint, binding.versions, e)}<small>Read ${checkedAt(e.configuredReadAt)}</small>`],
                ['Served leaf', html`${ui.leafIdentity(e.servedFingerprint, binding.versions, e)}<small>Checked ${checkedAt(e.checkedAt)}</small>`],
                ['Chain', e.chainResult?.replaceAll('_', ' ') || 'Not checked'],
                ['TLS name', e.nameMatch == null ? 'Not checked' : e.nameMatch ? 'Matches' : 'Mismatch'],
              ])}`)}
          </details>`}</li>`;
      })}</ul>${open}`;
  }

  function deliveryCheck({ delivery }) {
    const { certificates, consumers, certificate, consumer } = delivery;
    const picker = (id, label, rows, selected) => html`<label>${label}
      <select data-setup-choice="${id}">
        <option value="">Choose a ${id}</option>
        ${rows.map((row) => html`<option value="${row.id}" ${row.id === selected?.id && html`selected`}>
          ${row.name} (${ui.ENVIRONMENTS[row.environment]})</option>`)}
      </select></label>`;
    const body = !certificates || !consumers ? html`<p class="notice">Could not load certificates or consumers. Refresh to try again.</p>`
      : !certificates.length || !consumers.length ? definitions([
        ['Certificate', certificates.length ? 'Available' : html`Choose a <a href="#settings/ca">lab or staging CA</a>.
          For ACME, configure <a href="#settings/dns">DNS validation</a> unless the CA already validated every name on this account. Then <a href="#certificates/new">define a test certificate</a>.`],
        ['Consumer', consumers.length ? 'Available' : html`<a href="#consumers/new">Add a test consumer</a> for the system that will use this certificate.`],
        ['Live check', 'Choose Save only, preview the binding, then choose Deliver and check the served certificate.'],
      ]) : html`<div class="setup-checks">
        ${picker('certificate', 'Certificate', certificates, certificate)}
        ${picker('consumer', 'Consumer', consumers, consumer)}
      </div><div data-delivery-result>${deliveryResult(delivery)}</div>`;
    return html`${body}
      <div class="actions setup-recheck">${actionButton('Refresh delivery status', { action: 'setup-refresh' })}</div>`;
  }

  const firstDelivery = (values) => section('First live delivery',
    'Choose an isolated lab or staging service. Setup checks the last 24 hours of recorded evidence. Selecting a pair never starts delivery or contacts the target.',
    html`<div data-setup-list="delivery" aria-live="polite" aria-relevant="additions text">${deliveryCheck(values)}</div>`);

  function testProfiles(values) {
    const dnsProfiles = values.dnsProfiles?.dnsProfiles.filter(nonProduction) || [];
    const caProfiles = values.caProfiles?.caProfiles.filter((p) => nonProduction(p) && (
      p.source === 'adcs-agent' || p.source === 'acme'
      || (p.source === 'vernimp' && values.issuingCAs?.get(p.id)?.status === 'active')
    )) || [];
    return { caProfiles, dnsProfiles };
  }
  const testCertificates = (data) => data.values.certificates?.certificates
    .filter((certificate) => data.testCertificates.has(certificate.id) && nonProduction(certificate))
    .map((certificate) => ({
      ...certificate,
      issuingCa: data.values.caProfiles?.caProfiles.some((ca) => ca.name === certificate.caProfile && ca.source === 'vernimp'),
    })) || [];
  function issuanceList(data) {
    return list(testCertificates(data), 'No test certificate created in this guide session.', (certificate) => {
      const job = data.values.jobs?.jobs.find((j) => j.kind === 'issue' && j.subjectType === 'certificate' && j.subjectId === certificate.id);
      return html`<p>${certificate.caProfile} · ${certificate.currentVersion ? 'Certificate issued' : job ? `Order ${job.state.replaceAll('_', ' ')}` : 'Not ordered'}</p>
        ${certificate.currentVersion > 0 && html`<p>Continue to Targets to choose a consumer and check live delivery.</p>`}
        <div class="actions">
          ${!certificate.currentVersion && !certificate.totalBindings && !job && data.values.jobs &&
            actionButton('Issue test certificate…', { action: 'issue', data: { id: certificate.id } })}
          ${linkButton('Certificate details', `#certificates/${encodeURIComponent(certificate.id)}`)}
          ${job && linkButton('Review order', `#jobs/${encodeURIComponent(job.id)}`)}
        </div>`;
    });
  }
  const connectionList = (values) => list(values.connectionProfiles?.connectionProfiles, 'No target connections configured.', (p) => {
    const adapter = values.adapters?.adapters.find((a) => a.type === p.adapter);
    const fixed = adapter?.connection;
    const evidence = p.notContactedSinceRestore ? 'Not contacted since restore' : p.deviceIdentity ? 'Identity recorded at contact' : 'Not contacted yet';
    return html`<p>${fixed && p.status === 'ok' ? 'Working' : p.statusDetail || evidence}</p>
      ${fixed && html`<div class="actions">${V.app?.session?.activeTenantId ? V.fileButton('publicCredential', 'Download public credential', { id: p.id }) : html`<a class="button" href="/api/v1/connection-profiles/${encodeURIComponent(p.id)}/credential-certificate" download="vernimp-connection.cer">Download public credential</a>`}
        ${actionButton('Test connection…', { action: 'test-connection', data: { id: p.id } })}
        ${linkButton('Inventory and signing certificate', `#consumers/connections/${encodeURIComponent(p.id)}`)}</div>`}
      ${adapter && !fixed && !adapter.capabilities.async_external_actor && !adapter.capabilities.in_process &&
        html`<div class="actions">${V.connections.testDevice(p)}
          ${linkButton('Manage pinned keys', `#consumers/connections/${encodeURIComponent(p.id)}/pins`)}
          ${linkButton(p.status === 'credential_rejected' ? 'Replace credential…' : 'Manage connection', `#consumers/connections/${encodeURIComponent(p.id)}`)}</div>`}`;
  });
  const consumerList = (values) => list(values.consumers?.consumers, 'No consumers configured.', (item) => html`
    <p>${values.adapters?.adapters.find((a) => a.type === item.adapter)?.display_name || item.adapter}</p>
    <div class="actions">${linkButton('Open consumer', `#consumers/${encodeURIComponent(item.id)}`)}
      ${linkButton('Add a binding', `#consumers/${encodeURIComponent(item.id)}/bind`)}</div>`);
  const hostList = (values) => list(values.hosts?.hosts, 'No hosts enrolled.', (host) => html`
    <p>${host.state === 'active' ? 'Active' : host.state === 'pending' ? 'Awaiting confirmation' : host.state}</p>
    ${linkButton(host.state === 'pending' ? 'Review and confirm host' : 'Open host mode settings', `#hosts/${encodeURIComponent(host.id)}`)}`, (host) => host.hostname);
  function scanList(values, runs = new Map()) {
    const restriction = V.discovery.scanRestriction(values.discoverySources?.scanAllowlist);
    const jobs = list(values.discoveryScanJobs?.items, 'No Discovery scans configured.', (scan) => {
      const run = runs.get(scan.id);
      return html`<p>${run ? html`Scan started. <a href="${run}">View live results</a>` : scan.lastRunState?.replaceAll('_', ' ') || 'No run recorded'}</p>
        <div class="actions">${actionButton('Edit…', { action: 'discovery-edit-scan', data: { id: scan.id } })}
          ${!restriction && actionButton('Run now', { action: 'discovery-run-scan', data: { id: scan.id },
            allowed: !scan.paused && !['queued', 'running'].includes(scan.lastRunState), reason: 'Resume this scan or wait for the current run to finish.' })}</div>`;
    });
    return html`${restriction?.notice}<div class="actions">${linkButton('Monitor endpoints', '#discovery/monitored-endpoints')}
      ${actionButton(restriction ? 'Prepare scan job…' : 'New Discovery scan…', { action: 'discovery-edit-scan', data: { id: '' } })}</div>
      ${jobs}`;
  }
  const notificationsList = (values) => {
    const data = notificationData(values);
    return data ? V.views['settings-notifications'].render(data, { embedded: true }) : html`<p>Could not load the notification settings.</p>`;
  };

  function platform({ health, backupStatus, monitoringStatus }) {
    const backup = backupStatus?.lastBackup;
    const manual = backupStatus?.manualBackup;
    const offset = health?.clockOffset;
    return html`<p>Check that this host is ready to run VERNIMP and that you can recover the installation.</p>
      <div class="setup-checks">
        <div><h3>1. Check the host and recovery</h3>${definitions([
          ['Server', health?.status === 'ok' ? chip('success', 'Answering') : 'Health unavailable'],
          ['Free disk', html`On the host, run <code>df -h</code> for the database and backup volumes. Check that both have room for the database and retained archives.`],
          ['Server clock', html`${checkedAt(health?.serverTime)}<small>${offset
            ? `Recorded difference from a CA: ${offset.seconds} s. Check that the host reports time synchronisation.`
            : 'No CA clock comparison is recorded. Check time synchronisation on the host.'} Run <code>timedatectl show -p NTPSynchronized</code>.</small>`],
          ui.inTenant() ? ['Backup archive', 'Backups cover the whole installation. The server administrator exports them while the service is stopped.'] : ['Backup archive', manual?.lastResult?.outcome === 'unconfirmed'
            ? html`<strong>Last manual backup unconfirmed.</strong><small>Choose Open Backup to check the archive and audit history before starting another backup.</small>`
            : html`${backup ? html`${backup.authenticated ? 'Verified backup' : 'Recorded backup'} at ${checkedAt(backup.createdAt)}` : backupStatus ? 'No backup recorded' : 'Backup status unavailable'}<small>${manual?.state === 'ready' && 'Choose Open Backup, then Back up now to create a local archive. '}Copy the archives and configuration off the host. Store the key separately as described in the runbook.</small>`],
          ['External heartbeat', enabled(monitoringStatus?.heartbeat.enabled)],
          ...(ui.inTenant() ? [] : [['Prometheus metrics', enabled(monitoringStatus?.metrics.enabled)]]),
        ])}</div>
        <div>
          <h3>2. Check console HTTPS and trust</h3>
          <p>Current browser address <code class="break">${location.origin}</code></p>
          ${health?.consoleNamesWithoutCertificate?.length ? html`<p class="notice">No certificate for ${health.consoleNamesWithoutCertificate.join(', ')}.</p>` : ''}
          <p>Open the intended address in each operator's browser and verify the certificate. Compare the internal CA fingerprint through a separate channel before trusting it.</p>
          ${links(['Review server trust', '#settings/trust'], ['Open Backup', '#settings/backup'], ['Configure monitoring', '#settings/monitoring'])}
        </div>
      </div>
      <details class="destination"><summary>Server settings for your first delivery</summary>
        <p>Have the server administrator review <code class="break">/etc/vernimp/vernimpd.json</code> before configuring a target. These settings require a service restart. Choose only the access you need.</p>
        <ul class="spaced-list">
          <li><strong>Agents</strong> need a private <code>worker_listen</code> address. It starts disabled.</li>
          <li><strong>HTTP-01 and TLS-ALPN-01</strong> need <code>http_validation_listen</code> or <code>tls_validation_listen</code>, an address that the CA reaches on port 80 or 443. Both start disabled. DNS validation needs neither.</li>
          <li><strong>EST</strong> needs <code>est_listen</code>, an address that devices reach directly. It starts disabled.</li>
          <li><strong>Staging DNS</strong> needs a test zone in <code>staging_zones</code>. No zones qualify by default.</li>
          <li><strong>Device access</strong> uses <code>lab_networks</code> or <code>staging_device_networks</code> for isolated targets. Empty lists allow no addresses. Production uses a separate approved scope.</li>
        </ul>
      </details>
      <p class="hint">Health and backup records cannot prove clock synchronisation, off-host recovery, client certificate trust or target connectivity.</p>
      <div class="actions setup-recheck"><button type="button" data-setup-action="recheck">Check again</button></div>`;
  }

  function signIn({ signInConfig: config, ldapConfig, tenantLDAPConfig }) {
    return html`${ui.inTenant() && section('Sign-in for the whole installation',
      'The server administrator manages the console address and sign-in with Microsoft. In this tenant, you decide who gets which role.', '')}
      ${ui.inTenant() ? tenantLDAPConfig ? V.views['settings-signin'].render({ tenantLDAPConfig }, { embedded: true }) : html`<p>Could not load the LDAP settings. You can continue with local sign-in.</p>` : html`${section('1. Console address', html`<code class="break" id="setup-console-origin">${signInOrigin(config) || 'Unavailable'}</code>`,
      html`<p>This is the address used for sign-in. In Console address, set up HTTPS for the console, API and MCP, choose the agent link or change the server address.</p>${links(['Console address', '#settings/address'])}`)}
      ${config ? V.views['settings-signin'].render({ ...config, ldapConfig }, { embedded: true }) : html`<p>Could not load the sign-in settings. You can continue with local sign-in.</p>`}`}
      ${section('Teams', html`<p>Assign ${ui.inTenant() ? 'local users' : 'local users and directory groups'} permission to read or manage a team's certificates and consumers.${ui.inTenant() && ' LDAP groups cannot give team access in a tenant.'}</p>`,
        links(['Open Teams', '#settings/teams']))}
      ${section('Requesters', html`<p>Choose the Requester role for local users or directory groups that need My requests and New request.</p>`,
        links(['Open Users', '#settings/users'], ['Open Requests', '#requests']))}`;
  }

  function sources(data) {
    const { values } = data;
    return html`
      ${section('1. Choose a certificate authority',
        html`Start with Let’s Encrypt staging. For an unlisted ACME issuer that supports DNS-01 or existing authorizations, select <strong>Another ACME CA</strong>. Production issuance needs named approval. The optional directory test only reads the directory and needs no approval. Some issuers require External Account Binding.
          If your issuer signs uploaded requests, <a href="#certificates/manual/new">create a manual CSR</a> instead. You’ll need to return the signed certificate at each renewal. Skip this step if you only import certificates.`,
        html`${values.caCatalogue && editor('ca', 'Add an ACME CA')}${editor('issuing-ca', 'Create a VERNIMP CA')}${editor('adcs', 'Add Microsoft AD CS')}`)}
      ${section('2. Review configured sources',
        'For a VERNIMP CA, activate the root or upload the signed certificate for a subordinate. ACME account registration is recorded after first use. To change contact, trust or address settings, edit the profile under Settings → Certificate authorities.',
        html`${listHost('sources', sourceList(values))}
          ${links(['Edit ACME profiles', '#settings/ca'], ['Manage External Account Binding credentials', '#settings/ca'])}`)}
      ${section('3. Check issuance',
        'Create an unbound certificate and issue it explicitly to check signing. For ACME, use a lab or staging DNS provider unless the CA already validated every name on this account. You can leave this test until later.',
        html`${testProfiles(values).caProfiles.length ? editor('test-certificate', 'Define a test certificate') : html`<p>Set up an active lab or staging CA.</p>`}
          ${listHost('issuance', issuanceList(data))}
          ${testCertificates(data).length ? actionButton('Refresh issuance status', { action: 'setup-refresh' }) : ''}`)}
      ${V.views['settings-acme'] && section('4. Offer ACME enrollment',
        'If clients will request certificates from VERNIMP, configure an ACME server profile and its enrollment approvals.',
        links(['ACME server profiles', '#settings/acme']))}
      ${V.views['settings-scep'] && section('5. Offer SCEP or EST enrollment',
        'If printers, network devices or managed clients will request certificates through SCEP or EST, create a profile for them. It issues from an active VERNIMP CA, from Microsoft AD CS through a Windows agent, or from an ACME CA through a DNS provider. EST also needs its own listener on the server.',
        links(['SCEP and EST profiles', '#settings/scep']))}`;
  }

  function dns(values, results) {
    return html`
      ${section('1. Add a DNS provider',
        'DNS-01 proves you control the requested names. Choose a provider and give it access only to the required zones. You can skip this for imports, a VERNIMP CA or ACME orders that only use names already validated by the CA.',
        values.dnsProviders?.providers.length ? editor('dns', 'Add a DNS provider') : html`<p>No DNS provider types are available.</p>`)}
      ${section('2. Test the provider',
        'Test writes a temporary TXT record and checks it using the provider’s supported steps. Open the results to see what happened, including cleanup. Continue when you are ready to choose delivery targets.',
        html`${listHost('dns', dnsList(values, results))}
          ${links(['Replace DNS provider credentials', '#settings/dns'])}`)}`;
  }

  function verificationHint(kind) {
    if (V.model.isUnchecked(kind)) return 'VERNIMP cannot see over the network which certificate this service uses. A delivery is never verified.';
    if (kind.read_back_only) return 'Configuration only. A live TLS check is unavailable.';
    const scope = kind.public_endpoint ? 'public endpoint' : 'endpoint';
    if (kind.endpoint_from_target) return `Target supplies the ${scope} for the live check.`;
    if (kind.endpoint_optional) return `Without an endpoint, only configuration is checked. Add ${kind.public_endpoint ? 'a public' : 'an'} endpoint for a live check.`;
    return kind.public_endpoint ? 'Provide a public endpoint for the live check.' : 'Provide an endpoint for the live check.';
  }

  function serviceGuide(catalogue) {
    if (!catalogue) return html`<p>Could not load supported services. Reopen Targets to try again.</p>`;
    const systems = catalogue.adapters.filter((a) => a.binding_kinds?.length);
    if (!systems.length) return html`<p>No delivery adapters are available. You can still monitor a service below.</p>`;
    return html`<details class="setup-editor" id="setup-services">
      <summary>Find a supported service</summary>
      <label for="setup-service-search">System or service</label>
      <input id="setup-service-search" type="search" placeholder="Search by name" autocomplete="off" spellcheck="false">
      <p class="hint">These options come from installed adapters. Check the target version, permissions and service settings before delivery.</p>
      <p role="status" id="setup-service-status"></p>
      <ul class="plain setup-inventory">${systems.map((a) => html`<li>
        <strong>${a.display_name}</strong>
        <p>${a.capabilities.async_external_actor ? 'Enroll the host and allow the service locally.' :
          a.capabilities.in_process ? 'Use the local console connection.' : 'Add or reuse a connection.'}</p>
        ${a.binding_kinds.map((kind) => html`<p data-service="${kind.kind}">${kind.description || kind.kind}
          <small>${verificationHint(kind)}${kind.affects_control_channel && ' A change affects the management connection.'}</small></p>`)}
      </li>`)}</ul>
    </details>`;
  }

  function bindServiceSearch(guide) {
    const search = $('#setup-service-search', guide);
    const status = $('#setup-service-status', guide);
    const normalize = (s) => s.toLowerCase().replaceAll('#', '').replace(/[_-]/g, ' ');
    search.oninput = () => {
      const words = normalize(search.value).trim().split(/\s+/);
      let count = 0;
      for (const system of guide.querySelectorAll('li')) {
        const name = $('strong', system).textContent;
        const before = count;
        for (const service of system.querySelectorAll('[data-service]')) {
          const index = normalize(`${name} ${service.dataset.service} ${service.textContent}`);
          service.hidden = !words.every((word) => index.includes(word));
          if (!service.hidden) count++;
        }
        system.hidden = count === before;
      }
      status.textContent = count ? `${count} matching ${count === 1 ? 'service' : 'services'}` :
        'No match. Try the service name or file format. For expiry checks, use Monitor endpoints below.';
    };
  }

  function targets(values) {
    const adapters = values.adapters?.adapters || [];
    return html`
      ${section('1. Choose how to connect',
        'Choose one path for your system. For expiry checks alone, use monitoring below.',
        html`${serviceGuide(values.adapters)}<h4>Windows or Linux agent</h4>
          <p>Prepare the package, create a code and enroll from the machine. Confirm the pending host and inspect it before allowing delivery. On Linux, the inspection lists the services that use a certificate and the local commands that allow a delivery.</p>
          <div class="actions">${actionButton('Download agent', { action: 'agent-downloads' })}
            ${actionButton('Add a host…', { action: 'add-host' })}${linkButton('Open Hosts', '#hosts')}</div>
          ${listHost('hosts', hostList(values))}
          <h4>Appliance or cloud API</h4>
            ${links(['Device addresses', '#settings/devices'])}
          <p>Use an existing connection or add one. Confirm its TLS identity and register any required public credential before testing.</p>
          ${adapters.some((a) => !a.capabilities.async_external_actor) && editor('connection', 'Add a target connection')}${listHost('connections', connectionList(values))}
          ${values.connectionProfiles?.connectionProfiles.length > 0 && links(['Manage connections', '#consumers/connections'])}`)}
      ${section('2. Add a consumer',
        'A consumer is the system that receives the certificate. Its binding names the service and authorizes where the key can go. After saving, choose the certificate and consumer below to check progress.',
        html`${adapters.length > 0 && editor('consumer', 'Add a consumer')}${listHost('consumers', consumerList(values))}`)}
      ${firstDelivery(values)}
      ${section('Monitoring and discovery',
        'Monitor a service to track expiry without delivering a certificate.',
        listHost('scans', scanList(values)))}`;
  }

  function notifications(values) {
    return html`
      ${section('1. Choose a channel',
        'Add a destination for alerts and approval reminders. The channel type determines which credentials are needed. Leave channels empty to keep checking alerts in the console.',
        values.notificationKinds?.kinds.length ? editor('channel', 'Add a notification channel') : html`<p>No notification channel types are available.</p>`)}
      ${section('2. Send a test and review rules',
        'Send one labelled test to confirm how the destination responds, then review the rules. Rules decide what to send, when to send it and which channels receive it.',
        listHost('notifications', notificationsList(values)))}`;
  }

  function policies({ mcpSettings: mcp, approvals, productionAgentUpdates, policy, cleanup }) {
    const standing = approvals?.approvals.filter((item) => item.kind === 'standing' && item.state === 'active');
    const agentModes = { automatic: 'Automatic', manual: 'Manual', off: 'Off' };
    return html`${section('1. Review renewal and rollback',
      `Choose how often VERNIMP retries and when it warns you${ui.inTenant() ? '' : ', including the maximum backup age'}. Turn automatic rollback off if an operator will handle every failed verification.`,
      policy ? editor('policy', 'Edit renewal policy') : html`<p>Could not load the renewal policy.</p>`)}
      ${section('2. Choose how long expired certificates stay',
      'Set a number of days for each environment, or keep everything without limit. Production stays without limit until you set a period and confirm it. The latest version of an active certificate is never deleted.',
      cleanup ? editor('retention', 'Edit certificate retention') : html`<p>Could not load certificate retention.</p>`)}
      ${section('3. Review updates, access and approvals', 'Choose which actions run automatically and when a person must approve them.', html`
      ${definitions([
        ['Agent updates', api.ENDPOINTS.productionAgentUpdates
          ? html`Production default ${agentModes[productionAgentUpdates?.default] || 'unavailable'}.
            Choose Automatic, Manual or Off in ${ui.inTenant() ? 'Agent updates' : 'Platform updates'}. For lab and staging, the automatic switch is under Hosts.`
          : 'Agent update policies become available with the agent updates feature.'],
        ['MCP access', enabled(mcp?.enabled)],
        ['MCP console approvals for lab and staging', enabled(mcp?.labApprovalRequired)],
        ['MCP console approvals for production', enabled(mcp?.productionApprovalRequired)],
        ['Active standing approvals', standing ? String(standing.length) : 'Unavailable'],
      ])}
      <p>Use the MCP settings to switch access or either approval requirement off. Open a certificate to approve unattended renewal for the actions and bindings you choose. Standing approvals have no end date by default. You can set an end date, revoke the approval or pause renewal.</p>
      <p>Set the review period for replaced certificates that are still on devices under Certificate retention on devices. Under Cleanup, you can also choose how long old job records stay. In <a href="#settings/users">Settings → Users</a>, use Certificate requests to allow or block submissions and approvals. Automatic review requires matching rules in the server configuration.</p>
      ${links(['Default renewal time', '#settings/policy'], ['Certificate retention on devices', '#consumers/retention'], ['Cleanup', '#settings/cleanup'], ['Customer report sender', '#settings/reports'], ['Open certificates', '#certificates'], ['Discovery networks and expiry warning', '#discovery/sources'], ['MCP access and approval settings', '#settings/mcp'], ['Review standing approvals', '#approvals'],
        ui.inTenant() ? ['Production agent updates', '#settings/updates'] : ['Platform update schedule and repository access', '#settings/updates'], ...(api.ENDPOINTS.productionAgentUpdates ? [['Hosts', '#hosts']] : []))}`)}`;
  }

  function review(state, values) {
    const deferred = steps.filter((step) => state.steps[step.id] === 'deferred');
    const details = {
      administrator: 'Administrator access',
      platform: ui.inTenant() ? 'Managed on the server' : values.backupStatus?.manualBackup?.lastResult?.outcome === 'unconfirmed' ? 'Last manual backup unconfirmed'
        : values.backupStatus ? (values.backupStatus.lastBackup ? 'Backup recorded' : 'No backup recorded') : 'Backup status unavailable',
      signin: ui.inTenant() ? 'Managed on the server' : signInOrigin(values.signInConfig) || 'Sign-in address unavailable',
      sources: inventory(values.caProfiles?.caProfiles),
      dns: inventory(values.dnsProfiles?.dnsProfiles),
      targets: inventory(values.consumers?.consumers),
      notifications: inventory(values.notificationChannels?.channels),
      policies: `MCP ${enabled(values.mcpSettings?.enabled).toLowerCase()}`,
    };
    return html`<p>${state.finished ? 'Guide finished. These settings reflect the current installation.' : 'Review the current settings. Finishing the guide records your review.'}</p>
      ${firstDelivery(values)}
      <h3>1. Review your settings</h3>
      ${definitions(steps.filter((step) => step.href).map(({ id, label, href }) => [
        ui.settingLink(href, label), details[id],
      ]))}
      <p id="setup-deferred"><strong>Deferred during the guide</strong> ${deferred.length ? deferred.map((step) => step.label).join(', ') : 'None'}</p>
      <h3>2. Finish and open Overview</h3><p>Finishing records your progress and opens Overview. It issues no certificates, starts no deliveries and changes no targets.</p>`;
  }

  function content(data) {
    const { state, values } = data;
    switch (state.step) {
      case 'welcome':
        return html`<p>Start with one isolated service and a test certificate. Keep production credentials and targets separate.</p>
          ${section('From setup to a live check', 'The guide saves your progress. You can return through Settings → Setup guide.', definitions([
            ['Access and recovery', 'Keep a local recovery administrator. Review trust, clock and backup status.'],
            ['Certificate sources', 'Choose a lab or staging CA. For ACME, choose DNS validation or use only names already validated by the CA.'],
            ['Targets', 'Connect the system or enroll an agent. Bind the certificate to the service, preview delivery and check the live leaf.'],
            ['Review', 'Confirm fingerprint, chain and TLS name separately. Finishing the guide only records your progress.'],
          ]))}`;
      case 'administrator':
        return html`${section('1. Confirm your administrator account', state.fresh
          ? 'You chose the administrator’s permanent password during bootstrap. The temporary setup token was used to create the account.'
          : 'This installation already has an administrator. Keep access to the existing account.')}
          ${section('2. Keep recovery access', 'Keep a local recovery administrator before configuring directory sign-in.', links(['Open Users', '#settings/users']))}`;
      case 'platform':
        return platform(values);
      case 'signin':
        return listHost('signin', signIn(values));
      case 'sources':
        return sources(data);
      case 'dns':
        return dns(values, data.dnsResults);
      case 'targets':
        return targets(values);
      case 'notifications':
        return notifications(values);
      case 'policies':
        return policies(values);
      case 'review':
        return review(state, values);
    }
  }

  const button = (action, label, primary = false) => html`<button type="button" data-setup-action="${action}"
    class="${primary ? 'primary' : ''}">${label}</button>`;
  function screen(data) {
    const { state } = data;
    const index = steps.findIndex((step) => step.id === state.step);
    const active = steps[index];
    const first = index === 0;
    const last = index === steps.length - 1;
    return html`<div class="setup-layout" data-setup-step="${active.id}">
      <section class="setup-rail" aria-label="Guide progress">
        <div class="setup-rail-header">
          <p class="setup-progress-label">Guide step ${index + 1} of ${steps.length}</p>
          <button type="button" id="setup-rail-toggle" aria-label="Show steps, current: ${active.label}" aria-expanded="false" aria-controls="setup-steps">${active.label}<span class="setup-chevron" aria-hidden="true"></span></button>
        </div>
        <progress value="${index + 1}" max="${steps.length}" aria-label="Current setup step"></progress>
        <ol class="setup-steps" id="setup-steps">${steps.map((step, i) => {
          const current = i === index;
          const saved = state.steps[step.id] === 'saved';
          const status = current ? last && state.finished ? 'Finished' : 'In progress' : statusText[state.steps[step.id]];
          return html`<li ${current && html`aria-current="step"`}>
            <span class="setup-step-number" aria-hidden="true">${!current && saved ? '✓' : i + 1}</span>
            <span>${step.label}<small>${status}</small></span>
          </li>`;
        })}</ol>
        <p class="setup-rail-note">Reviewed means you visited the step. Check each service separately.</p>
      </section>
      <section class="panel setup-panel" aria-labelledby="setup-heading">
        <h2 id="setup-heading" tabindex="-1">${active.id === 'signin' && ui.inTenant() ? 'Review who can sign in' : active.heading}</h2>
        ${content(data)}
        <p class="error-text" id="setup-error" role="alert" tabindex="-1" hidden></p>
        <p id="setup-status" role="status"></p>
        <div class="setup-footer">
          ${button('pause', 'Finish later')}
          <div class="setup-step-actions">
            ${!first && button('back', 'Back')}
            ${index > 1 && !last && button('defer', 'Set up later')}
            ${active.id === 'administrator' && button('save', 'Save')}
            ${last ? button('finish', 'Finish & open Overview', true) : button('continue', 'Continue', true)}
          </div>
        </div>
      </section>
    </div>`;
  }

  function bind(root, data) {
    const layout = $('.setup-layout', root);
    if (!layout) return;
    const status = $('#setup-status', layout);
    const error = $('#setup-error', layout);
    const controls = [...layout.querySelectorAll('button[data-setup-action]')];
    const nextButton = $('[data-setup-action="continue"]', layout);
    const railToggle = $('#setup-rail-toggle', layout);
    const scanRuns = new Map();
    const savingForms = new Set();
    let busy = false;
    let refreshVersion = 0;
    railToggle.onclick = () => {
      const expanded = railToggle.getAttribute('aria-expanded') === 'false';
      railToggle.setAttribute('aria-expanded', expanded);
      railToggle.setAttribute('aria-label', `${expanded ? 'Hide' : 'Show'} steps, current: ${steps.find((step) => step.id === data.state.step).label}`);
    };
    function syncControls() {
      for (const control of controls) control.disabled = busy || savingForms.size > 0;
    }
    layout.addEventListener('vernimp:form-busy', (event) => {
      if (event.detail) savingForms.add(event.target);
      else {
        savingForms.delete(event.target);
        if (event.target.querySelector('[data-ca-done]')) syncPrimary();
      }
      syncControls();
    });
    function syncPrimary() {
      if (!nextButton) return;
      const activeForm = $('[data-setup-editor][open] form', layout);
      nextButton.type = activeForm ? 'submit' : 'button';
      nextButton.textContent = activeForm ? 'Save & continue' : 'Continue';
      if (activeForm) nextButton.setAttribute('form', activeForm.id);
      else nextButton.removeAttribute('form');
    }
    layout.addEventListener('toggle', (event) => {
      if (event.target.matches('[data-setup-editor]')) syncPrimary();
    }, true);
    const onSaved = (_result, submitter) => {
      if (!layout.isConnected || V.app.expired) return;
      return act(submitter === nextButton ? 'continue' : 'save', true);
    };
    const editors = [
      ['ca', 'settings-ca-new', data.values.caCatalogue],
      ['adcs', 'settings-ca-adcs', data.values.hosts],
      ['issuing-ca', 'issuing-ca-new', data.values.caCatalogue],
      ['dns', 'settings-dns-new', data.values.dnsProviders],
      ['connection', 'connection-new', { adapters: data.values.adapters?.adapters.filter((adapter) => !adapter.capabilities.async_external_actor) }],
      ['consumer', 'consumer-new', { ...data.values.adapters, ...data.values.connectionProfiles, ...data.values.hosts }],
      ['policy', 'settings-policy', data.values.policy],
    ];
    for (const [id, view, settings] of editors) {
      const host = $(`[data-setup-editor-host="${id}"]`, layout);
      if (host) V.views[view].bind(root, settings, {}, { host, onSaved, labelledBy: `setup-${id}-title`, defaultEnvironment: 'staging' });
    }
    const retentionHost = $('[data-setup-editor-host="retention"]', layout);
    if (retentionHost) V.views['settings-cleanup'].bindRetention(retentionHost, data.values.cleanup.certificates, { onSaved, labelledBy: 'setup-retention-title' });
    const channelHost = $('[data-setup-editor-host="channel"]', layout);
    if (channelHost) V.views['settings-notifications'].bindChannel(channelHost, data.values.notificationKinds, { onSaved, labelledBy: 'setup-channel-title' });
    const certificateHost = $('[data-setup-editor-host="test-certificate"]', layout);
    if (certificateHost) V.views['certificate-new'].bind(root, testProfiles(data.values), {}, {
      host: certificateHost, labelledBy: 'setup-test-certificate-title', test: true,
      onSaved(result, submitter) {
        data.testCertificates.add(result.id);
        data.selection.certificate = result.id;
        return onSaved(result, submitter);
      },
    });
    function bindSignIn() {
      const { signInConfig, ldapConfig, tenantLDAPConfig } = data.values;
      if (data.state.step === 'signin' && (signInConfig || tenantLDAPConfig)) V.views['settings-signin'].bind(layout, { ...signInConfig, ldapConfig, tenantLDAPConfig }, {}, { onSaved });
    }
    bindSignIn();
    syncPrimary();
    V.actions.scope(layout, {
      get data() {
        return {
          ...notificationData(data.values), signInConfig: data.values.signInConfig, ldapConfig: data.values.ldapConfig, tenantLDAPConfig: data.values.tenantLDAPConfig,
          connectionProfiles: data.values.connectionProfiles?.connectionProfiles || [],
          scans: data.values.discoveryScanJobs?.items || [], allowlist: data.values.discoverySources?.scanAllowlist, policy: data.values.discoveryPolicy,
          testCertificates: testCertificates(data),
        };
      },
      tested(id, result) {
        data.dnsResults.set(id, result);
        const output = $(`[data-dns-result="${CSS.escape(id)}"]`, layout);
        if (output) put(output, dnsState(data.values?.dnsProfiles?.dnsProfiles?.find((p) => p.id === id) || { id }, data.dnsResults));
      },
      scanned(id, path) {
        scanRuns.set(id, path);
        return refresh();
      },
      reload: data.state.step === 'sources' ? () => redraw(data.state, { success: 'Certificate sources refreshed.' }) : refresh,
    });
    const services = $('#setup-services', layout);
    if (services) bindServiceSearch(services);
    const deliveryHost = $('[data-setup-list="delivery"]', layout);
    if (deliveryHost) deliveryHost.onchange = async (event) => {
      const field = event.target.dataset.setupChoice;
      if (!field) return;
      data.selection[field] = event.target.value;
      const version = ++refreshVersion;
      const updated = { certificates: data.values.certificates, consumers: data.values.consumers };
      const output = $('[data-delivery-result]', deliveryHost);
      // Remove the previous pair's links immediately while its replacement loads.
      put(output, html`<p role="status">Reading delivery evidence…</p>`);
      await loadDelivery(updated, data.selection);
      if (!layout.isConnected || V.app.expired || version !== refreshVersion) return;
      data.values.delivery = updated.delivery;
      put(output, deliveryResult(updated.delivery));
    };
    async function refresh() {
      const version = ++refreshVersion;
      const { values } = await load(data.state, data.selection);
      if (!layout.isConnected || V.app.expired || version !== refreshVersion) return;
      data.values = values;
      for (const [name, render] of [
        ['delivery', deliveryCheck], ['signin', signIn], ['sources', sourceList], ['connections', connectionList], ['consumers', consumerList],
        ['hosts', hostList], ['scans', (values) => scanList(values, scanRuns)], ['notifications', notificationsList],
      ]) {
        const host = $(`[data-setup-list="${name}"]`, layout);
        if (!host) continue;
        const focusedButton = host.contains(document.activeElement) && document.activeElement.matches('button') ? document.activeElement.dataset : null;
        put(host, render(values));
        if (focusedButton?.action) {
          const replacement = [...host.querySelectorAll('[data-action]')].find((button) => button.dataset.action === focusedButton.action && button.dataset.id === focusedButton.id);
          (replacement || nextButton)?.focus();
        }
      }
      bindSignIn();
      syncPrimary();
    }
    function showError(text) {
      error.hidden = false;
      error.textContent = text;
      error.focus();
    }
    async function redraw(state, { focus = '#setup-heading', success = '', conflict = '' } = {}) {
      const next = await load(state, data.selection);
      if (!layout.isConnected || V.app.expired) return;
      next.dnsResults = data.dnsResults;
      next.testCertificates = data.testCertificates;
      V.current.data = next;
      put(root, html`${V.settingsTitle('setup')}${screen(next)}`);
      bind(root, next);
      if (conflict) {
        const notice = $('#setup-error', root);
        notice.hidden = false;
        notice.textContent = conflict;
      }
      if (success) $('#setup-status', root).textContent = success;
      $(conflict ? '#setup-error' : focus, root)?.focus();
      if (focus === '#setup-heading' && !conflict) window.scrollTo(0, 0);
    }
    async function act(action, settingsSaved = false) {
      if (busy || (savingForms.size > 0 && !settingsSaved)) return;
      busy = true;
      error.hidden = true;
      syncControls();
      status.textContent = action === 'recheck' ? 'Checking…' : 'Saving…';
      try {
        if (action === 'recheck') {
          await redraw(await api.call('setupGuide'), { focus: '[data-setup-action="recheck"]', success: 'Platform checks refreshed.' });
          return;
        }
        const body = { version: data.state.version };
        const state = action === 'finish'
          ? await api.call('finishSetupGuide', { body })
          : await api.call('saveSetupGuide', { body: { ...body, action } });
        if (!layout.isConnected) return;
        if (action === 'pause' || action === 'finish') {
          location.hash = '#overview';
          return;
        }
        await redraw(state, action === 'save'
          ? { focus: settingsSaved ? '#setup-heading' : '[data-setup-action="save"]', success: settingsSaved ? 'Settings saved.' : 'Progress saved.' }
          : {});
      } catch (failure) {
        if (!layout.isConnected) return;
        if (failure.setupGuideCurrent) {
          await redraw(failure.setupGuideCurrent, { conflict: `${settingsSaved ? 'Settings saved. ' : ''}Another administrator changed the setup guide. Review the current step before saving again.` });
        } else if (failure.status !== 401) {
          const message = failure.unreachable
            ? 'The server did not confirm the change. Reopen the setup guide to see the last saved progress.'
            : failure.message;
          if (settingsSaved) await redraw(data.state, { conflict: `Settings saved. Setup progress could not be updated. ${message}` });
          else showError(message);
        }
      } finally {
        busy = false;
        if (layout.isConnected) {
          syncControls();
          status.textContent = '';
        }
      }
    }
    for (const control of controls) control.onclick = () => {
      if (control.type !== 'submit') act(control.dataset.setupAction);
    };
  }

  V.actions.register('setup-refresh', (el) => V.actions.context(el)?.reload());

  V.views['settings-setup'] = {
    title: 'Setup guide',
    section: 'settings',
    parent: ['settings/ca', 'Settings'],
    form: true,
    load: async () => available() ? load(await api.call('setupGuide')) : null,
    render: (data) => data ? html`${V.settingsTitle('setup')}${screen(data)}`
      : title('Setup guide', api.isSample() ? 'Open the live console to run the setup guide.' : 'Only administrators can run the setup guide.'),
    bind,
  };
})();
