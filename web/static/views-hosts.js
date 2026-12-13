// Worker hosts: identity is reviewed against the fingerprint on the host, never prefilled. A host is
// read-only until an administrator switches it to deliver; what it reports is shown as reported.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, $, put, title, panel, chip, table, fit, empty, when, dateTime, button, linkButton, may, roleReason, openModal, closeModal, toast } = ui;
  const adminButton = (label, action, id, tone) => button(label, { action, data: { id }, tone, allowed: may('manage'), reason: roleReason('manage') });
  const getHost = (id) => V.current.data?.hosts?.find((h) => h.id === id) || (V.current.data?.host?.id === id ? V.current.data.host : null);
  const hostNameOK = (s) => s.length <= 253 && s.split('.').every((part) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part));

  const providerLabels = { personal_store: 'Machine personal store', iis: 'IIS', http_sys: 'HTTP.sys', rdgw: 'RD Gateway',
    rdp_listener: 'RDP listener', winrm_https: 'WinRM HTTPS', sstp: 'SSTP', ldaps: 'LDAPS', rds_role: 'RDS deployment roles',
    tomcat: 'Tomcat snapshot', exchange: 'Exchange', adfs: 'AD FS' };
  function usageReport(discovery) {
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
    const uses = [...discovery.uses].sort((a, b) => a.fingerprint.localeCompare(b.fingerprint) || a.place.localeCompare(b.place));
    return html`<h3>Discovered certificate usage</h3>
      <p>The agent reports local bindings, store candidates and local TLS observations. Only a separate server probe verifies the endpoint. A missing reference does not prove that a certificate is unused.</p>
      ${incomplete.length > 0 && html`<p class="notice">Incomplete inspection · ${incomplete.map(([k, v]) => `${providerLabels[k] || k} (${v})`).join(', ')}</p>`}
      <details><summary>Inspection coverage</summary>
        ${table(['Source', 'Result', 'Scope'], coverage.map(([k, v]) => [providerLabels[k] || k, v, scope[k] || 'Local configuration']), 'Inspection coverage')}</details>
      ${uses.length ? table(['Service', 'Location or observation', 'Reported fingerprint'], uses.map((u) => [
        providerLabels[u.provider] || u.provider, html`<span class="break">${u.place}</span>${u.shared && html`<small>Shared registration</small>`}`,
        u.fingerprint ? ui.fingerprint(u.fingerprint) : 'No leaf identified',
      ]), 'Discovered service settings') : html`<p>No service references reported.</p>`}`;
  }

  // ---- words ----------------------------------------------------------------------------------
  const STATE = {
    pending: ['warning', 'Waiting for your review'],
    active: ['success', 'Active'],
    suspended: ['warning', 'Paused after restore'],
    revoked: ['neutral', 'Revoked'],
  };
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
  const modeChip = (h) => chip(...(MODE[h.mode] || ['neutral', h.mode || 'Not reported']));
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
  /** How a pending host enrolled, in the words of the list and the review dialog. Unreported: nothing. */
  const enrollmentWords = (h) => {
    if (h.state !== 'pending') return '';
    if (h.enrollmentMethod === 'adoption') return 'Adoption request without a code';
    if (h.enrollmentMethod === 'bulk') return h.bulkCodeName ? `Bulk code ${h.bulkCodeName}` : 'Bulk code';
    return '';
  };
  const waiting = (pending, requests) => {
    if (pending === requests) return pending === 1 ? 'One adoption request waits for review.' : `${pending} adoption requests wait for review.`;
    const hosts = pending === 1 ? 'One host waits for review.' : `${pending} hosts wait for review.`;
    if (!requests) return hosts;
    return `${hosts.slice(0, -1)}, ${requests === 1 ? 'one of them an adoption request' : `${requests} of them adoption requests`} without a code.`;
  };
  const rowActions = (h, restoring) => {
    if (adoption(h) && h.adoptionDisabled) return html`<small>Adoption is disabled. Install with a code.</small>${adminButton('Reject…', 'reject-host', h.id)}`;
    if (adoption(h)) return adminButton('Adopt…', 'adopt-host', h.id, 'primary');
    if (h.state === 'pending') return adminButton('Review…', 'review-host', h.id, 'primary');
    if (h.state === 'suspended')
      return html`${button('Reinstate…', { action: 'reinstate-host', data: { id: h.id }, tone: 'primary', allowed: may('manage') && !restoring, reason: restoring ? 'Acknowledge the restore first: a host is reinstated only after that.' : roleReason('manage') })}
        ${adminButton('Remove host…', 'revoke-host', h.id, 'danger')}`;
    if (h.state === 'active') return adminButton('Remove host…', 'revoke-host', h.id, 'danger');
    return '';
  };
  const platforms = { 'windows-amd64': 'Windows x64', 'linux-amd64': 'Linux x64', 'linux-arm64': 'Linux ARM64' };
  // The Windows wizard takes a code but does not require one. Without a code the host arrives as an
  // adoption request; either way it gets nothing until an administrator reviews it here.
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
          <p>${adoptionDisabled ? 'Replace PATH with a protected local code file.' : 'For a one-use or bulk code, add /CODEFILE="PATH" with a protected local code file. Without it, setup requests adoption.'} Remove the file after use. Reopen setup on the computer to compare the key fingerprint before you confirm it here.</p>
        </details>`}
        ${configured.filter((p) => p.platform !== 'windows-amd64').map((p) => html`<details class="destination">
          <summary>${platforms[p.platform]} installation</summary>
          <p>On a systemd host, make the binary executable. Add <code>--hostname server.example.test</code> if the local name is incomplete.</p>
          <code class="break">sudo ./vernimp-agent-${p.platform} install --setup ./vernimp-setup.json</code>
          <p>${linuxEnrollment} Check <code>sudo vernimp-agent status</code> after confirmation.</p>
          <p>For silent installation, add <code>--silent --root-sha256 HEX</code> with the independently verified root fingerprint. ${adoptionDisabled ? 'Supply' : 'To use a code, add'} <code>--code-file PATH</code> with a root-only file. Remove the file after setup.</p>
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
      ${!validPort && html`<p class="notice">No worker port was reported. Check that the private worker listener is enabled before creating a code.</p>`}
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
            <li>Compare the public key in <strong>Hosts</strong> and confirm the pending host. Return to the wizard to install the service in inspect mode.</li>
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

  const confirmHost = html`<h3>3. Confirm the host</h3><p>In <strong>Hosts</strong>, choose <strong>Review</strong> or, for a host enrolled without a code, <strong>Adopt</strong>. Compare its name, source IP and public key fingerprint with the machine. Confirm only a match. A pending host gets no work and no keys until then. Wait for <strong>Active</strong> and a recent contact, then choose <strong>Inspect host</strong>. New hosts start in inspect mode.</p>`;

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
  const codeState = (c) => {
    if (c.revokedAt) return html`${chip('neutral', 'Revoked')}<small>${dateTime(c.revokedAt)}</small>`;
    if (c.expiresAt && !(Date.parse(c.expiresAt) > ui.clock.now())) return chip('neutral', 'Expired');
    return adminButton('Revoke…', 'revoke-enrollment-code', c.id, 'danger');
  };
  function codesPanel({ items, error }) {
    const create = adminButton('New bulk code…', 'new-enrollment-code', '');
    const intro = html`<p>Several machines can enroll with one bulk code. Each machine still waits here as pending until you review its key fingerprint. Use <strong>Add a host</strong> for a single machine.</p>`;
    if (error) return panel('Bulk enrollment codes', html`${intro}<p class="notice" role="status" id="enrollment-codes-error">Bulk codes could not be read. ${error}</p>`, { id: 'enrollment-codes' });
    const sorted = [...items].sort((a, b) => Number(!!a.revokedAt) - Number(!!b.revokedAt) || String(b.createdAt).localeCompare(String(a.createdAt)));
    return panel('Bulk enrollment codes', html`${intro}${sorted.length
      ? table(['Name', fit('Environment'), fit('Created'), fit('Expires'), fit('Uses'), ''], sorted.map((c) => [
          html`<strong class="break">${c.name}</strong>`, ui.environment(c.environment), dateTime(c.createdAt),
          c.expiresAt ? dateTime(c.expiresAt) : 'No expiry', Number.isInteger(c.uses) ? String(c.uses) : 'Not reported', codeState(c),
        ]), 'Bulk enrollment codes')
      : empty('No bulk codes', 'Create one before you install the agent on several machines. Revoke it when the rollout is done.', create)}`,
    { id: 'enrollment-codes', count: sorted.length, actions: sorted.length ? create : '' });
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
      body: html`<p>This rejects pending requests made with this code and prevents new ones. Confirmed hosts keep their access. Revocation cannot be undone.</p>`,
      request: () => ['revokeHostEnrollmentCode', { params: { id: c.id } }],
      done: 'Bulk code revoked.', after: () => V.app.reload(),
    });
  });

  V.views.hosts = {
    section: 'hosts', title: 'Hosts',
    async load() {
      // Bulk codes are an administrator's list. Other roles never ask for it, and sample mode has none.
      const codes = may('manage') && !api.isSample()
        ? api.call('hostEnrollmentCodes').then(({ items }) => ({ items: items || [] }), (error) => {
            if (error.status === 401 || error.updateHold) throw error;
            return { error: error.message };
          })
        : null;
      const [{ hosts, agent_updates, agent_packages, worker_port, worker_names, adoptionDisabled }, { alerts }, { connectionProfiles }, enrollmentCodes] =
        await Promise.all([...['hosts', 'alerts', 'connectionProfiles'].map((n) => api.call(n)), codes]);
      return { hosts: (hosts || []).map(h => adoptionDisabled ? { ...h, adoptionDisabled } : h), adoptionDisabled, updates: agent_updates, alerts, connectionProfiles, packages: agent_packages || [], workerPort: worker_port, workerNames: worker_names, enrollmentCodes };
    },
    render({ hosts: allHosts, updates, alerts, connectionProfiles, enrollmentCodes, adoptionDisabled }) {
      const hosts = allHosts.filter(h => h.state !== 'revoked');
      const removed = allHosts.filter(h => h.state === 'revoked');
      const add = adminButton('Add a host…', 'add-host', '', 'primary');
      const downloads = may('manage') && !api.isSample() && adminButton('Download agent', 'agent-downloads', '');
      const restoring = restoreOpen(alerts);
      const suspended = hosts.filter((h) => h.state === 'suspended');
      const pending = hosts.filter((h) => h.state === 'pending');
      const requests = pending.filter(adoption);
      return html`${title('Hosts', 'Install the agent, enroll the host and inspect its services. A consumer links a service to its certificate.', html`${downloads}${hosts.length ? add : ''}`)}
        ${may('manage') && !api.isSample() && html`<p class="hint">Windows tray links unavailable? <a href="#settings/address">Choose the console address for agents</a>.</p>`}
        ${suspended.length > 0 && html`<p class="notice" id="hosts-suspended">${suspended.length === 1 ? 'One host is' : `${suspended.length} hosts are`} paused after a restore. Deliveries to ${suspended.length === 1 ? 'it wait' : 'them wait'} until ${restoring ? 'the restore is acknowledged and ' : ''}an administrator has compared the key fingerprint on ${suspended.length === 1 ? 'the host' : 'each host'} and reinstated ${suspended.length === 1 ? 'it' : 'them'}.${restoring ? html` <a href="#settings/backup">Review the restore</a>` : ''}</p>`}
        ${pending.length > 0 && html`<p class="hint" id="hosts-pending">${waiting(pending.length, requests.length)} A pending host gets no work and no keys until an administrator confirms it. It then starts in Inspect only.</p>`}
        ${panel('Enrolled hosts', hosts.length ? table(['Host', fit('Environment'), 'State', fit('Mode'), fit('Last seen'), fit('Agent version'), fit('Update policy'), ''], hosts.map((h) => {
          const silent = alerts.some((a) => a.state === 'open' && a.condition === 'host_silent' && a.objectId === h.id);
          const connection = connectionProfiles.find((p) => p.id === h.connection_profile_id);
          const method = enrollmentWords(h);
          return [html`<a href="#hosts/${h.id}"><strong>${h.hostname}</strong></a><small>${h.address}</small>${method && html`<small>${method}</small>`}${connection && html`<small>Target connection: ${connection.name}</small>`}`, ui.environment(h.environment),
            html`${hostState(h, silent)}${silent && html`<small>Check the agent is running and can reach the worker HTTPS address.</small>`}${h.state === 'suspended' && html`<small>Deliveries to it wait.</small>`}`,
            h.state === 'active' || h.state === 'suspended' ? modeChip(h) : html`<span class="muted">Not applicable</span>`,
            when(h.last_seen, { none: 'Never' }), h.agent_version || 'Not reported', UPDATE_POLICY[h.agent_update_policy] || 'Unavailable',
            rowActions(h, restoring)];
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
      ${h.linux && updates.available_sha256 && html`<div><dt>Offered SHA-256</dt><dd><code class="break">${updates.available_sha256}</code><small>On the host, approve only the SHA-256 from the authenticated release’s signed manifest.</small></dd></div>`}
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

  V.views.host = {
    section: 'hosts', parent: ['hosts', 'Hosts'], title: (d) => d.host.hostname,
    async load({ id }) {
      const [host, { alerts }, { connectionProfiles }, { consumers }] = await Promise.all([api.call('host', { params: { id } }), api.call('alerts'), api.call('connectionProfiles'), api.call('consumers')]);
      const connection = connectionProfiles.find((p) => p.id === host.connection_profile_id);
      const services = await Promise.all(consumers.filter((c) => onHost(c, connection))
        .map((c) => api.call('consumer', { params: { id: c.id } })));
      return { host, alerts, connectionProfiles, consumers, services };
    },
    render({ host: h, alerts, connectionProfiles, consumers, services = [] }) {
      const obs = h.observations || { inventory: null, bindings: [] };
      const connection = connectionProfiles.find((p) => p.id === h.connection_profile_id);
      const restoring = restoreOpen(alerts);
      const silent = alerts.some((a) => a.state === 'open' && a.condition === 'host_silent' && a.objectId === h.id);
      const inspectable = h.state === 'active';
      const actions = html`${inspectable && may('manage') && !api.isSample() && linkButton('Request certificate…', '#requests?host=' + encodeURIComponent(h.hostname))}
        ${button('Inspect host', { action: 'inspect-host', data: { id: h.id }, tone: inspectable ? 'primary' : '', allowed: may('deploy') && inspectable, reason: !inspectable ? 'Only an active host can be inspected.' : roleReason('deploy') })}
        ${(h.state === 'active' || h.state === 'suspended') && (h.mode === 'deliver'
          ? button('Switch to inspect only…', { action: 'host-mode', data: { id: h.id, mode: 'inspect' }, allowed: may('deploy'), reason: roleReason('deploy') })
          : button('Allow delivery…', { action: 'host-mode', data: { id: h.id, mode: 'deliver' }, allowed: may('manage') && h.state === 'active', reason: h.state !== 'active' ? 'Only an active host can be switched to delivery.' : roleReason('manage') }))}
        ${h.state === 'suspended' && button('Reinstate…', { action: 'reinstate-host', data: { id: h.id }, tone: 'primary', allowed: may('manage') && !restoring, reason: restoring ? 'Acknowledge the restore first: a host is reinstated only after that.' : roleReason('manage') })}
        ${h.state === 'pending' && rowActions(h, restoring)}`;
      const certs = obs.inventory?.result?.certificates || [];
      const holds = h.state === 'pending' || h.linux ? null : reportedHolds(alerts, consumers, connection);
      return html`${title(h.hostname, h.linux ? `Linux agent (${h.linux.arch})` : h.agent_version ? 'Windows agent' : 'Host agent', actions)}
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
          <div><dt>State</dt><dd>${hostState(h, silent)}<small>${REASON[h.state_reason] || (h.state === 'pending' ? `Review the key fingerprint against the host’s own screen before ${adoption(h) ? 'adopting' : 'confirming'}. Until then it gets no work and no keys.` : h.state === 'active' && silent ? 'It has not asked for work recently. Check that the agent is running and can reach the worker HTTPS address.' : '')}${h.state_reason && !REASON[h.state_reason] ? `Reason: ${h.state_reason.replace(/_/g, ' ')}` : ''}</small></dd></div>
          <div><dt>Console mode</dt><dd id="host-mode">${modeChip(h)}<small>${MODE_SENTENCE[h.mode] || 'The server did not report a mode.'}${!h.linux && ' Windows role changes also need local consent on this host.'}</small></dd></div>
          ${MODE[h.legacy_local_mode] && html`<div><dt>Previous local mode</dt><dd>${MODE[h.legacy_local_mode][1]}<small>Reported during the move from the script worker.</small></dd></div>`}
          <div><dt>Environment</dt><dd>${ui.environment(h.environment)}${adoption(h) && html`<small>Determined by the host’s source address.</small>`}</dd></div>
          ${enrollmentWords(h) && html`<div><dt>Enrollment</dt><dd>${enrollmentWords(h)}</dd></div>`}
          <div><dt>Source address</dt><dd>${h.address}</dd></div>
          <div><dt>Key fingerprint</dt><dd>${ui.fingerprint(h.fingerprint)}</dd></div>
          <div><dt>Agent version</dt><dd>${h.agent_version || 'Not reported'}</dd></div>
          ${h.windows_payload_version && html`<div><dt>Windows worker scripts</dt><dd>${h.windows_payload_version}</dd></div>`}
          <div><dt>Last seen</dt><dd>${when(h.last_seen, { none: 'Never' })}</dd></div>
          <div><dt>Identity valid until</dt><dd>${observed(h.not_after)}</dd></div>
          <div><dt>Last renewed</dt><dd>${observed(h.last_renewed)}${!h.last_renewed && html`<small>The server does not know when this host’s identity was last renewed.</small>`}</dd></div>
          <div><dt>Target connection</dt><dd>${connection ? html`<a href="#consumers/connections/${connection.id}">${connection.name}</a>` : 'None yet'}</dd></div>
          <div><dt>Enrolled</dt><dd>${when(h.created)}</dd></div>
        </dl>`, { actions: may('manage') && ['active', 'suspended'].includes(h.state) ? adminButton('Remove host…', 'revoke-host', h.id, 'danger') : '' })}
        ${h.linux && panel('Local certificate delivery scope', html`<dl class="definition">
          <div><dt>Allowed directories</dt><dd>${h.linux.paths.length ? h.linux.paths.map((path) => html`<div><code class="break">${path}</code> · ${h.linux.direct_paths?.includes(path) ? 'Direct files only' : 'Includes subdirectories'}</div>`) : 'None reported'}</dd></div>
          <div><dt>Allowed systemd units</dt><dd>${h.linux.units.length ? h.linux.units.map((unit) => html`<div><code>${unit}</code>${h.linux.pkcs12_units?.includes(unit) && ' · PKCS#12 activation allowed'}${h.linux.openclaw_units?.includes(unit) && ' · OpenClaw Gateway TLS allowed'}</div>`) : 'None reported'}</dd></div>
        </dl><p>A root administrator changes this scope on the host with <code>vernimp-agent allow</code>.</p>`, {
          actions: h.state === 'active' ? adminButton('Store PKCS#12 password…', 'linux-pfx-password', h.id) : '',
        })}
        ${updatePanel(h, restoring)}
        ${holds && panel('Holds on this host', html`<div id="host-holds">
          ${holds.length ? table(['Place', 'The host’s code', 'Delivery to', 'Alert open since'], holds.map(({ alert, consumer }) => [
            alert.cause.evidence?.binding ? V.causes.placeWords(alert.cause.evidence.binding) : 'Not named',
            alert.cause.evidence?.hostReason ? html`<code>${alert.cause.evidence.hostReason}</code>` : 'Not named',
            html`<a href="#consumers/${consumer.id}">${consumer.name}</a>`, when(alert.openedAt),
          ]), 'Holds that failed deliveries reported') : html`<p>No open delivery alert of this host reports a hold. That does not show that there is none.</p>`}
          <p class="muted">${holds.length ? 'While a place is held, the host refuses further IIS writes there. ' : ''}The host does not send the server its holds or say when one is released. To see the holds in force, run <code>Status-Worker.ps1</code> in an elevated console on the host; <code>Clear-WorkerHold.ps1</code> releases them, after you have checked the binding.</p></div>`, holds.length ? { count: holds.length } : {})}
        ${panel('What this host reported', html`<p class="muted" id="host-observed-note">Reported by the host the last time it was inspected. This is not a live check by VERNIMP: opening this page does not contact the host.</p>
          <h3>Installed certificates</h3>
          ${obs.inventory ? html`<p>Read ${when(obs.inventory.observed_at)}.</p>${certs.length ? table(['Fingerprint', fit('Expires')], certs.map((c) => [html`${ui.fingerprint(c.fingerprint)}${c.paths?.map((path) => html`<small><code>${path}</code></small>`)}`, when(c.not_after)]), 'Certificates the host reported') : html`<p>The host reported no certificates.</p>`}`
            : empty('Nothing reported yet', h.state === 'active' ? 'Press “Inspect host” to ask the host what is installed. It only reads.' : 'A host has to be active before it can be inspected.')}
          ${obs.inventory && (!h.linux || obs.inventory.result.discovery) && usageReport(obs.inventory.result.discovery)}
          <h3>Bindings registered in VERNIMP</h3>
          ${obs.bindings?.length ? table(['Binding', 'Reported selection', fit('Read')], obs.bindings.map((b) => [bindingWords(b.binding),
            b.result?.fingerprint ? html`${ui.fingerprint(b.result.fingerprint)}${b.result.shared && html`<small>The certificate belongs to a shared HTTP.sys address and port.</small>`}` : html`<span class="muted">No certificate reported</span>`,
            when(b.observed_at)]), 'Selections reported by the host at the last inspection') : html`<p>No binding has been read yet.</p>`}`)}`;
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
    const need = { action, required: 'single_use', production: true, productionObjects: [], named, covered: false, coveredBy: '', coveredByKind: '', places: [], message: '', declared: true };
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
  // Adoption also confirms the environment derived from the source network.
  function reviewDialog(h, mode) {
    const reinstating = mode === 'reinstate';
    const adopting = mode === 'adopt';
    const heading = reinstating ? `Reinstate ${h.hostname}` : adopting ? `Adopt ${h.hostname}` : `Review ${h.hostname}`;
    const intro = reinstating
      ? 'The restore paused this host. Reinstate it only if the host’s screen shows the same name and key fingerprint. Its key and its connection stay as they were.'
      : adopting
        ? 'This machine asked to enroll without a code. Adopt it only if you expected it and its screen shows the same name and key fingerprint. Until then it gets no work and no keys. It starts in Inspect only.'
        : 'Confirm only if the host’s screen shows the same name and key fingerprint. This host can receive private keys for its approved pairings.';
    const environmentName = ENVIRONMENTS.find(([value]) => value === h.environment)?.[1];
    const method = enrollmentWords(h);
    const root = openModal(html`<h2 id="modal-title">${heading}</h2><p>${intro}</p>
      <dl class="definition"><div><dt>Name</dt><dd>${h.hostname}</dd></div><div><dt>Source address</dt><dd>${h.address}</dd></div>
        <div><dt>Environment</dt><dd>${ui.environment(h.environment)}${adopting && html`<small>${environmentName ? 'Determined by the host’s source address.' : 'Unknown environment. Refresh Hosts before adopting.'}</small>`}</dd></div>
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
      confirm.disabled = mismatch || (adopting && !environmentName);
      $('#host-match', root).textContent = mismatch && input() ? 'This is not the key this host created. Do not confirm.' : mismatch ? '' : 'The fingerprints match.';
      $('#review-held', root).textContent = mismatch ? partial(h.fingerprint) : h.fingerprint;
      $('#review-held-note', root).textContent = mismatch ? 'The rest appears when what you type matches.' : 'Complete key fingerprint.';
    };
    $('#review-close', root).onclick = closeModal;
    $('#host-review', root).onsubmit = (event) => {
      event.preventDefault();
      const fingerprint = input();
      if (fingerprint !== h.fingerprint) return;
      const environment = h.environment;
      if (adopting && !environmentName) return;
      const action = 'confirm_worker';
      const named = { type: 'worker_host', id: h.id };
      const target = { ...h, environment };
      V.approvals.perform({
        heading: reinstating ? `Reinstate ${h.hostname}` : `${adopting ? 'Adopt' : 'Confirm'} ${h.hostname}`,
        confirm: reinstating ? 'Reinstate host' : adopting ? 'Adopt host' : 'Confirm host', hasKey: false,
        question: { action, workerHostId: h.id }, fallbackNeed: workerHostNeed(target, action),
        body: reinstating
          ? html`<p>You matched the key fingerprint shown on ${h.hostname}. Reinstating lets the machine ask for work again with the same key and connection.</p>`
          : adopting
            ? html`<p>You matched the key fingerprint shown on ${h.hostname}. Adopt this host in <strong>${environmentName}</strong>? It starts in Inspect only.</p>`
            : html`<p>You matched the key fingerprint shown on ${h.hostname}. Confirming allows the machine to ask for work over its own authenticated connection.</p>`,
        subjects: [{ ...named, name: h.hostname, environment }],
        confirmObject: named,
        request: () => [reinstating ? 'reinstateHost' : 'confirmHost', { params: { id: h.id }, body: adopting ? { fingerprint, environment } : { fingerprint } }],
        done: reinstating ? 'Host reinstated. Deliveries to it can go on.' : adopting ? 'Host adopted. It starts in Inspect only.' : 'Host confirmed. Its connection is available for approved pairings.', after: () => V.app.reload(),
      });
    };
  }
  V.actions.register('review-host', (el) => {
    const h = getHost(el.dataset.id);
    if (h && h.state === 'pending' && !adoption(h)) reviewDialog(h, 'confirm');
  });
  V.actions.register('adopt-host', (el) => {
    const h = getHost(el.dataset.id);
    if (h && adoption(h) && !h.adoptionDisabled && may('manage')) reviewDialog(h, 'adopt');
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
  V.actions.register('inspect-host', (el) => {
    const h = getHost(el.dataset.id);
    if (!h) return;
    V.approvals.perform({
      heading: `Inspect ${h.hostname}`, confirm: 'Inspect host',
      body: html`<p>VERNIMP asks the host what is installed and reads each binding once. It only reads: nothing is delivered and nothing on the host changes. The host has to be running and asking for work.</p>`,
      request: () => ['inspectHost', { params: { id: h.id } }],
      showResult: (r) => html`<p id="inspect-result">${r.created === false ? 'An inspection with the same request was already queued.' : 'The inspection is queued.'} The host picks it up when it next asks for work. <a href="#jobs/${r.jobId}">Open the job</a> to follow it.</p>`,
      after: () => V.app.reload(),
    });
  });

  V.actions.register('host-mode', (el) => {
    const h = getHost(el.dataset.id);
    const mode = el.dataset.mode;
    if (!h || !['inspect', 'deliver'].includes(mode)) return;
    const named = { type: 'worker_host', id: h.id };
    const delivering = mode === 'deliver';
    V.approvals.perform({
      heading: delivering ? `Allow delivery to ${h.hostname}` : `Switch ${h.hostname} to inspect only`,
      confirm: delivering ? 'Allow delivery' : 'Switch to inspect only', hasKey: false, tone: delivering ? 'primary' : '',
      question: delivering ? { action: 'enable_worker_delivery', workerHostId: h.id } : undefined,
      subjects: [{ ...named, name: h.hostname, environment: h.environment }], confirmObject: named,
      body: delivering
        ? html`<p><strong>${h.hostname} will receive certificates and their private keys</strong> for every approved pairing that uses it. Today it only reads.</p>`
        : html`<p>VERNIMP stops delivering certificates to ${h.hostname}. <strong>For certificate delivery, any open writing lease for this host is cancelled.</strong></p>`,
      request: () => ['setHostMode', { params: { id: h.id }, body: { mode } }],
      done: delivering ? `${h.hostname} may now receive certificates.` : `${h.hostname} is inspect only.`, after: () => V.app.reload(),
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
