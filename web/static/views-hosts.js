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
    tomcat: 'Tomcat snapshot', exchange: 'Exchange', adfs: 'AD FS' };
  const roleKeys = ['iis', 'ldaps', 'rdgw', 'rdp_listener', 'rds_role', 'sstp', 'winrm_https'];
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
          ${roleKeys.map((k) => html`<label class="check"><input type="checkbox" name="service-role" value="${k}" ${selected.includes(k) && html`checked`} /><span>${providerLabels[k]}</span></label>`)}
          <p>Shared SSTP bindings and RD Web Access also need IIS. RD Redirector also needs RDP listener.</p>
          <p>Uncheck a service to stop future changes. Installed certificates stay in place. Store-only delivery is separate.</p>
          ${button('Review changes…', { action: 'review-host-roles', data: { id: h.id } })}
          </fieldset></details>`}`, { id: 'windows-service-roles' });
  }

  V.actions.register('review-host-roles', (el) => {
    const h = getHost(el.dataset.id);
    const revoke = el.dataset.revoke === 'all' && h?.windows_roles && h.windows_roles !== '-';
    if (!may('manage') || h?.mode !== 'deliver' || (!revoke && !h.windows_role_report?.includes(':')) || h.linux) return;
    const selected = revoke ? [] : [...el.closest('fieldset').querySelectorAll('input[name="service-role"]:checked')].map((e) => e.value);
    const roles = roleKeys.filter((k) => selected.includes(k)).join('+') || '-';
    const previous = h.windows_roles || '';
    if (roles === previous) return toast('The selected roles are already saved.');
    const report = h.windows_role_report || '';
    const named = { type: 'worker_host', id: h.id };
    V.approvals.perform({
      heading: `Change service roles on ${h.hostname}`, confirm: 'Save roles', hasKey: false, noDefault: true,
      subjects: [{ ...named, name: h.hostname, environment: h.environment }], confirmObject: named,
      question: { action: 'enable_worker_delivery', workerHostId: h.id },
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
      ]), 'Discovered service settings') : html`<p>${noUses}</p>`}`;
  }

  // ---- words ----------------------------------------------------------------------------------
  const STATE = {
    pending: ['warning', 'Waiting for your review'],
    active: ['success', 'Active'],
    suspended: ['warning', 'Paused after restore'],
    revoked: ['neutral', 'Revoked'],
  };
  function serviceActions(h, use, services) {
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
    if (!services.length) return linkButton('Add a consumer', `#consumers/new?connection=${encodeURIComponent(h.connection_profile_id)}&${query}`);
    const options = services.map((c) => linkButton(services.length === 1 ? 'Set up delivery…' : c.name,
      `#consumers/${encodeURIComponent(c.id)}/bind?${query}`));
    if (review.length) return html`<div>${review}</div><details><summary>Set up another binding…</summary>${options}</details>`;
    return services.length === 1 ? options[0] : html`<details><summary>Set up delivery…</summary>${options}</details>`;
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
    if (h.state === 'suspended')
      return html`${button('Reinstate…', { action: 'reinstate-host', data: { id: h.id }, tone: 'primary', allowed: may('manage') && !restoring, reason: restoring ? 'Acknowledge the restore first: a host is reinstated only after that.' : roleReason('manage') })}
        ${adminButton('Remove host…', 'revoke-host', h.id, 'danger')}`;
    if (h.state === 'active') {
      const inspect = inspectRow(h);
      const rename = renameButton(h);
      return rename ? ui.rowMenu(`host-actions-${h.id}`, h.hostname, inspect,
        html`${rename}${adminButton('Remove host…', 'revoke-host', h.id, 'danger')}`) : inspect;
    }
    return '';
  };
  const platforms = { 'windows-amd64': 'Windows x64', 'linux-amd64': 'Linux x64', 'linux-arm64': 'Linux ARM64' };
  // The Windows wizard takes a code but does not require one. Without a code the host arrives as an
  // adoption request; either way it gets nothing until an administrator reviews it here.
  // Codes travel in files, never as arguments: process auditing and deployment tools can record command lines.
  const codeFileWhy = 'Codes go in a protected file because the system and deployment tools can record command lines.';
  function setupHelp({ packages = [], workerPort, workerNames = [], adoptionDisabled = false } = {}) {
    const windowsCode = adoptionDisabled
      ? html`Adoption is disabled. Use a one-use code from <strong>Add a host</strong> or a bulk code.`
      : html`An enrollment code is optional in the wizard. Enter a one-use code from <strong>Add a host</strong> or a bulk code if you have one. Without a code, the host arrives here as an adoption request.`;
    const port = Number(workerPort);
    const linuxEnrollment = adoptionDisabled
      ? html`Adoption is disabled. Run <code>sudo vernimp-agent enroll</code> and enter a one-use or bulk code at the hidden prompt.`
      : html`Run <code>sudo vernimp-agent enroll --adopt</code> to request adoption. If you have a code, run <code>sudo vernimp-agent enroll</code> and enter it at the hidden prompt.`;
    const names = (workerNames || []).filter((name) => typeof name === 'string' && hostNameOK(name));
    const named = names.find((name) => name === location.hostname) || names[0];
    const validPort = Number.isInteger(port) && port > 0 && port <= 65535;
    const example = `https://${named || 'worker.example.test'}:${validPort ? port : '<port>'}`;
    const available = packages?.filter((p) => Object.hasOwn(platforms, p.platform)) || [];
    const choices = available.length ? available : Object.keys(platforms).map((platform) => ({ platform }));
    const configured = named && validPort && available.filter((p) => p.platform !== 'windows-amd64' || p.setup_sha256);
    if (configured?.length) {
      const downloads = (host) => configured.map((p) => html`<a class="button" download
        href="/api/v1/agent-packages/${encodeURIComponent(p.platform)}?format=configured&workerName=${encodeURIComponent(host)}">${platforms[p.platform]} · ${p.version} (.zip)</a>`);
      return html`<h3>1. Download a configured installer</h3>
        <p>Ready for <strong class="break">${example}</strong>. Each ZIP includes the worker address and public root certificate. The one-use code stays separate.</p>
        <div class="actions">${downloads(named)}</div>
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
            ${p.setup_sha256 && html`<a download href="/api/v1/agent-packages/windows-amd64?format=exe">Download Windows installer (.exe)</a> · `}
            <a download href="/api/v1/agent-packages/${p.platform}">${platforms[p.platform]} support ZIP</a></p>`)}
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
          <div class="actions"><a class="button primary" href="/api/v1/agent-packages/windows-amd64?format=exe" download>Download Windows installer (.exe)</a></div>
          <ol class="spaced-list">
            <li>On a new host, verify the installer and run it as an administrator. Enter the worker HTTPS address, choose the root PEM and confirm its SHA-256.</li>
            <li>Check the proposed Windows DNS name. ${windowsCode}</li>
            <li>Without a code, setup installs the service right away and can be closed. Compare the match code in <strong>Hosts</strong> and adopt the host. With a code, compare the public key, confirm the host and return to the wizard to install the service. Hosts start in inspect mode.</li>
          </ol>
          <details><summary>Verify the download and review requirements</summary>
            <p>Installer SHA-256<br><code class="break">${p.setup_sha256}</code></p>
            <p>Compare with the release build record. Windows PowerShell 5.1 and .NET Framework 4.8 are required. Script execution policy still applies. Update an enrolled host from its Agent updates panel.</p>
            <a download href="/api/v1/agent-packages/windows-amd64">Download support ZIP</a>
          </details></div>`;
        return html`<details class="destination" name="agent-platform">
          <summary>${platforms[p.platform]}${p.version ? ' · ' + p.version : ''} — ${p.version ? 'Download and install' : 'Installation steps'}</summary>
          ${p.version && html`<div class="actions"><a class="button" download href="/api/v1/agent-packages/${encodeURIComponent(p.platform)}">Download ${platforms[p.platform]} ZIP</a></div>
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
            <li>Confirm the pending host as described below. Check <code>sudo vernimp-agent status</code>. Approve directories and service units locally before allowing delivery.</li>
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
    const live = items.filter((c) => !c.deletedAt).sort((a, b) => Number(!!a.revokedAt) - Number(!!b.revokedAt) || byDate(a, b));
    const deleted = items.filter((c) => c.deletedAt).sort((a, b) => String(b.deletedAt).localeCompare(String(a.deletedAt)));
    const uses = (c) => (Number.isInteger(c.uses) ? String(c.uses) : 'Not reported');
    const deletedList = deleted.length > 0 && html`<details class="destination" id="deleted-enrollment-codes"><summary>Deleted bulk codes (${deleted.length})</summary>
      <p>These codes no longer work. Hosts confirmed with them keep their access and history.</p>
      ${table(['Name', fit('Environment'), fit('Created'), fit('Deleted'), fit('Uses'), 'Devices'], deleted.map((c) => [
        html`<strong class="break">${c.name}</strong>`, ui.environment(c.environment), dateTime(c.createdAt), dateTime(c.deletedAt), uses(c), devicesCell(c),
      ]), 'Deleted bulk codes')}</details>`;
    return panel('Bulk enrollment codes', html`${intro}${live.length
      ? table(['Name', fit('Environment'), fit('Created'), fit('Expires'), fit('Uses'), 'Devices', fit('State'), ''], live.map((c) => [
          html`<strong class="break">${c.name}</strong>`, ui.environment(c.environment), dateTime(c.createdAt),
          c.expiresAt ? dateTime(c.expiresAt) : 'No expiry', uses(c), devicesCell(c), codeState(c), codeActions(c),
        ]), 'Bulk enrollment codes')
      : empty('No bulk codes', 'Create one before you install the agent on several machines. Revoke it when the rollout is done.', create)}${deletedList}`,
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
    if (!c || c.revokedAt || c.deletedAt || !may('manage') || api.isSample()) return;
    V.approvals.perform({
      heading: `Revoke ${c.name}`, confirm: 'Revoke code', tone: 'danger', hasKey: false,
      body: html`${codeIdentity(c)}<p>This rejects pending requests made with this code and prevents new ones. Confirmed hosts keep their access. Revocation cannot be undone.</p>`,
      request: () => ['revokeHostEnrollmentCode', { params: { id: c.id } }],
      done: 'Bulk code revoked.', after: () => V.app.reload(),
    });
  });

  V.actions.register('delete-enrollment-code', (el) => {
    const c = V.current.data?.enrollmentCodes?.items?.find((item) => item.id === el.dataset.id);
    if (!c || c.deletedAt || !may('manage') || api.isSample()) return;
    const usable = !c.revokedAt && !codeExpired(c);
    const waiting = codeDevices(c).filter((d) => d.state === 'pending').length;
    V.approvals.perform({
      heading: `Delete ${c.name}`, confirm: 'Delete code', tone: 'danger', hasKey: false,
      body: html`${codeIdentity(c)}<p>${usable ? 'This revokes the code now.' : 'This code is already inactive.'}
        Deleting it rejects all pending requests.${waiting ? html` <strong>${waiting === 1 ? '1 device is' : `${waiting} devices are`} waiting for review.</strong>` : ''}</p>
        <p>Confirmed hosts keep their access. You can still see the device list under <strong>Deleted bulk codes</strong>. Deletion cannot be undone.</p>`,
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
      return html`${title('Hosts', 'Install the agent, enroll the host and inspect its services. A consumer links a service to its certificate.', html`${downloads}${hosts.length ? add : ''}`)}
        ${may('manage') && !api.isSample() && (!workerPort
          ? html`<p class="notice">No agent port was reported. <a href="#settings/address">Check the private agent listener</a> before enrolling computers.</p>`
          : !workerNames?.length ? html`<p class="notice">No eligible DNS name was reported for the agent certificate. <a href="#settings/address">Review the server names and agent listener</a> before using a configured installer.</p>`
          : html`<p class="hint">Windows tray links unavailable? <a href="#settings/address">Choose the console address for agents</a>.</p>`)}
        ${suspended.length > 0 && html`<p class="notice" id="hosts-suspended">${suspended.length === 1 ? 'One host is' : `${suspended.length} hosts are`} paused after a restore. Deliveries to ${suspended.length === 1 ? 'it wait' : 'them wait'} until ${restoring ? 'the restore is acknowledged and ' : ''}an administrator has compared the key fingerprint on ${suspended.length === 1 ? 'the host' : 'each host'} and reinstated ${suspended.length === 1 ? 'it' : 'them'}.${restoring ? html` <a href="#settings/backup">Review the restore</a>` : ''}</p>`}
        ${pending.length > 0 && html`<p class="hint" id="hosts-pending">${waiting(pending.length, requests.length)} A pending host gets no work and no keys until an administrator confirms it. It then starts in Inspect only.</p>`}
        ${panel('Enrolled hosts', hosts.length ? table(['Host', fit('Environment'), 'State', fit('Mode'), fit('Last seen'), fit('Agent version'), fit('Update policy'), ''], hosts.map((h) => {
          const silent = alerts.some((a) => a.state === 'open' && a.condition === 'host_silent' && a.objectId === h.id);
          const connection = connectionProfiles.find((p) => p.id === h.connection_profile_id);
          const method = enrollmentWords(h);
          return [html`<a href="#hosts/${h.id}"><strong>${h.display_name || h.hostname}</strong></a>${h.display_name && html`<small>${h.hostname}</small>`}<small>${h.address}</small>${method && html`<small>${method}</small>`}${connection && html`<small>Target connection: ${connection.name}</small>`}`, hostEnvironment(h),
            html`${hostState(h, silent)}${silent && html`<small>Check the agent is running and can reach the worker HTTPS address.</small>`}${h.state === 'suspended' && html`<small>Deliveries to it wait.</small>`}`,
            h.state === 'active' || h.state === 'suspended' ? modeChip(h) : html`<span class="muted">Not applicable</span>`,
            when(h.last_seen, { none: 'Never' }), h.agent_version || 'Not reported', UPDATE_POLICY[h.agent_update_policy] || 'Unavailable',
            html`<div class="row-actions">${h.state === 'suspended' && renameButton(h)}${rowActions(h, restoring)}</div>`];
        }), 'Enrolled hosts') : empty('No hosts enrolled', may('manage')
          ? adoptionDisabled ? 'Download the agent and use Add a host to create an enrollment code. Adoption is disabled.'
            : 'Download the agent and request adoption from Windows setup or Linux. To prepare a one-use code instead, choose Add a host.'
          : 'Ask a VERNIMP administrator to enroll the Windows or Linux machine. Its first connection appears here for review.', may('manage') ? add : ''), { count: hosts.length })}
        ${may('manage') && !api.isSample() && enrollmentCodes && codesPanel(enrollmentCodes)}
        ${removed.length > 0 && html`<details class="destination"><summary>Removed and rejected hosts (${removed.length})</summary>
          <p>These agent identities have been revoked. Enroll again to reconnect a machine.</p>
          ${table(['Host', 'Last address', 'Last seen'], removed.map(h => [
            html`<a href="#hosts/${h.id}">${h.hostname}</a>`, h.address, when(h.last_seen, { none: 'Never' }),
          ]), 'Removed and rejected hosts')}</details>`}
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
  const placeWords = (u) => html`<span class="break">${providerLabels[u.provider] || u.provider} · ${String(u.place).replace(/(:\d+):$/, '$1')}</span>`;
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
      const uses = (discovery?.uses || []).filter((u) => sameFingerprint(u.fingerprint, c.fingerprint));
      const units = h.linux ? (h.observations?.bindings || []).filter(({ binding, result, job_id }) =>
        inventory.job_id && job_id === inventory.job_id && binding?.params?.unit && sameFingerprint(result?.fingerprint, c.fingerprint) &&
        c.paths?.includes(certificatePath(binding.params))) : [];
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
          ${uses.map((u) => html`${placeWords(u)}<br>`)}
          ${!uses.length && !units.length && (h.linux ? html`<span class="muted">No service reference reported</span>`
            : discovery ? html`<span class="muted">Not seen in a service binding</span>` : html`<span class="muted">Not reported</span>`)}${paired}
          ${h.id && inventory.job_id && /^[a-f0-9]{64}$/i.test(c.fingerprint) && may('read') && !api.isSample() && html`<div><a href="#hosts/${encodeURIComponent(h.id)}/certificates/${c.fingerprint.toLowerCase()}?inspection=${encodeURIComponent(inventory.job_id)}">${may('manage') ? 'Review adoption…' : 'See dependencies'}<span class="visually-hidden"> for ${partial(c.fingerprint)}</span></a></div>`}`,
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
        ? 'The agent can also find files installed outside VERNIMP. A unit appears here when its binding reported the same path and SHA-256.'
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
  V.hostInventory = { reportedDetails, inventoryMatch };

  // A review is tied to one immutable inspection ID and SHA-256. Nothing in
  // a subject name, path or service description is a selector for setup.
  const belongsTo = (c, profile) => !!profile?.id && c.connectionProfileId === profile.id && c.adapterType === profile.adapter;
  const selectorKey = (b) => JSON.stringify([b.kind, Object.keys(b.params || {}).sort()
    .filter((key) => !(b.kind === 'iis' && key === 'option.iis_ssl_mode' && b.params[key] === 'Auto'))
    .map((key) => [key, b.params[key]])]);

  async function loadCertificateReview({ id, fingerprint, inspection }) {
    if (!may('read') || api.isSample()) return { stale: true };
    const get = (name, id) => api.call(name, { params: { id } });
    const host = await get('hostCertificateReview', id);
    const inventory = host.observations?.inventory;
    const matches = (inventory?.result?.certificates || []).filter((c) => sameFingerprint(fingerprint, c.fingerprint));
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
      return { host, leaf, profile, adapter, records, services, complete };
    } catch (error) {
      if (error.status === 401 || error.updateHold) throw error;
      return partial;
    }
  }

  function managedDependencies({ records, services, profile }, leaf, reads) {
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
    return [...affected.values()].map(({ c, b, facts }) => [
      html`<a href="#consumers/${encodeURIComponent(c.id)}?binding=${encodeURIComponent(b.id)}">${c.name} · ${b.label || b.kind}</a>
        <small>${belongsTo(c, profile) ? 'On this host' : 'Other destination'}${c.paused && ' · Paused'}</small>`,
      html`<a href="#certificates/${encodeURIComponent(b.certificateId)}">${b.certificateName || b.certificateId}</a>`,
      html`${facts.map((fact) => html`<div class="break">${fact}</div>`)}`,
    ]);
  }

  function setupForKind(kind, { services, profile, host, adapter }) {
    if (!adapter || !profile || !kind) return 'Review separately';
    const platform = host.linux ? 'linux' : 'windows';
    const supports = (c) => V.model.bindingKinds(c, adapter).some((k) => k.kind === kind && k.agent_platform === platform);
    if (!supports({ agentPlatform: platform })) return 'Inspection only';
    if (!host.linux && roleKeys.includes(kind) && host.windows_role_report === 'blocked') return 'Blocked on this computer';
    const query = new URLSearchParams({ kind, place: kind });
    if (!services.length) return html`<a href="#consumers/new?${new URLSearchParams({ connection: profile.id, kind, place: kind })}">Add a consumer…</a>`;
    return html`${services.map((c) => {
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
    render(data) {
      const { host: h, leaf, records, complete, incomplete, adapter } = data;
      const back = linkButton('Back to host', h ? '#hosts/' + encodeURIComponent(h.id) : '#hosts');
      if (data.stale) return empty('Choose the certificate again', 'The latest inspection no longer matches this selection.', back);
      const inventory = h.observations.inventory;
      const details = reportedDetails(leaf);
      const discovery = inventory.result.discovery;
      const coverage = discovery?.coverage || {};
      const expected = h.linux ? ['tomcat'] : ['personal_store', 'http_sys', ...roleKeys, 'exchange', 'adfs'];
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
        if (supported) proposals.add(kind);
        return [providerLabels[u.provider] || u.provider,
          html`<span class="break">${u.place}</span>${u.shared && html`<small>Shared registration</small>`}`,
          supported ? V.model.placeLabel({ kind }) : 'Review separately'];
      });
      for (const { binding, result, observed_at } of reads) {
        const { kind, params } = binding;
        if (h.linux && adapter?.binding_kinds?.some((k) => k.kind === kind && k.agent_platform === 'linux') &&
            (!params?.unit || h.linux.units?.includes(params.unit)) &&
            (kind !== 'pkcs12_unit' || h.linux.pkcs12_units?.includes(params?.unit)) &&
            (kind !== 'openclaw_gateway' || h.linux.openclaw_units?.includes(params?.unit))) proposals.add(kind);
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
      const setup = admin && complete && h.state === 'active' && adapter;
      if (h.linux && leaf.paths?.length) proposals.add('pem_files');
      if (!h.linux && coverage.personal_store === 'read') proposals.add('windows_store');
      return html`${title(admin ? 'Review certificate adoption' : 'Certificate dependencies', h.hostname, back)}
        <p>Inspected ${when(inventory.observed_at)} · <a href="#jobs/${encodeURIComponent(inventory.job_id)}">Inspection job</a></p>
        <p class="break"><strong>${details?.cn || details?.name || details?.friendly || 'Installed certificate'}</strong>
          ${details?.issuer && html` · Issued by ${details.issuer}`}
          ${details?.dns.length > 0 && html`<br>DNS names · ${details.dns.join(', ')}${details.more && ' · More names omitted'}`}
          <br>SHA-256 ${ui.fingerprint(leaf.fingerprint)}
          ${leaf.paths?.map((path) => html`<br><code>${path}</code>`)}</p>
        ${incomplete ? html`<p class="notice">Couldn’t load all dependencies. Reload the page before planning delivery.</p>`
          : !complete && html`<p class="notice">The inspection hasn’t completed successfully. Check the job and inspect this host again.</p>`}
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
        ${admin && !incomplete && complete && panel('Plan delivery', html`
          ${h.mode !== 'deliver' && html`<p class="notice">This host is inspect only. An administrator must allow delivery separately.</p>`}
          ${!h.linux && html`<p>${h.windows_role_report === 'blocked' ? 'A local setting blocks service delivery.' : 'Check allowed Windows service roles on the host before delivery.'}</p>`}
          ${setup && proposals.size ? html`<p>Review each reference separately. Choose an existing certificate or request a new one, then confirm the service settings. This review imports no key and grants no approval.</p>
            ${table(['Destination type', 'Next step'], [...proposals].map((kind) =>
              [V.model.placeLabel({ kind }), setupForKind(kind, data)]), 'Delivery setup options')}
            <p class="muted">Saving a copy in a store or file alone does not switch a service.</p>`
            : html`<p>Check that the host is active and connected, and review its supported services.</p>`}`)}`;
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
          <h3>${h.linux ? 'Certificates in allowed PEM files' : 'Installed certificates'}</h3>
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
          ${enrollmentWords(h) && html`<div><dt>Enrollment</dt><dd>${enrollmentWords(h)}</dd></div>`}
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
        </details>`}`, { actions: may('manage') && ['active', 'suspended'].includes(h.state) ? adminButton('Remove host…', 'revoke-host', h.id, 'danger') : '' })}
        ${h.linux && panel('Local certificate delivery scope', html`<dl class="definition">
          <div><dt>Allowed directories</dt><dd>${h.linux.paths.length ? h.linux.paths.map((path) => html`<div><code class="break">${path}</code> · ${h.linux.direct_paths?.includes(path) ? 'Direct files only' : 'Includes subdirectories'}</div>`) : 'None reported'}</dd></div>
          <div><dt>Allowed systemd units</dt><dd>${h.linux.units.length ? h.linux.units.map((unit) => html`<div><code>${unit}</code>${h.linux.pkcs12_units?.includes(unit) && ' · PKCS#12 activation allowed'}${h.linux.openclaw_units?.includes(unit) && ' · OpenClaw Gateway TLS allowed'}</div>`) : 'None reported'}</dd></div>
        </dl><p>On the host, a root administrator grants each directory with <code class="break">vernimp-agent allow --path DIRECTORY</code> and each service separately with <code class="break">vernimp-agent allow --unit UNIT --profile PROFILE</code>. Review the reported scope here after the next check-in.</p>`, {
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

  for (const [action, endpoint, copy] of [
    ['reject', 'rejectHost', 'This request is rejected. This key will not receive work. The machine must enroll again.'],
    ['revoke', 'revokeHost', 'Removing the host revokes its agent identity and stops new work. Existing certificates on the machine, bindings and history stay in place. Deliveries wait until the machine enrolls again. This does not uninstall the agent.'],
  ]) V.actions.register(`${action}-host`, (el) => {
    const h = getHost(el.dataset.id);
    if (!h) return;
    const label = action === 'reject' ? 'Reject' : 'Remove';
    V.approvals.perform({
      heading: `${label} ${h.hostname}`, confirm: `${label} host`, tone: 'danger', hasKey: false,
      body: html`<p>${copy}</p>`,
      confirmationAction: action,
      typedTarget: h.hostname,
      request: () => [endpoint, { params: { id: h.id } }],
      done: action === 'reject' ? 'Host rejected.' : 'Host removed. Its identity was revoked.', after: () => {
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
