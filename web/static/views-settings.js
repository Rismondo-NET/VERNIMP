// Settings and target connection forms. A stored credential can only be replaced.
// Secrets are written, never read: a stored credential is shown as "Stored" and can only be replaced.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, chip, title, empty, panel, table, fit, environment, may, roleReason, button, linkButton, rowMenu, closeModal, toast, $ } = V.ui;
  const { api } = V;
  const views = (V.views = V.views || {});
  const load = (name, params) => api.call(name, { params });

  // ---- shared pieces --------------------------------------------------------------------------
  V.settingsFields = {
    /** derived: the server works the environment out from the address when the person does not say. */
    environment: (value, { derived = false } = {}) => ({
      name: 'environment',
      label: 'Environment',
      type: 'select',
      required: !derived,
      noPlaceholder: true,
      value: value ?? (derived ? '' : 'staging'),
      options: [
        ...(derived ? [{ value: '', label: 'Let the server decide from the address' }] : []),
        { value: 'lab', label: 'Lab' },
        { value: 'staging', label: 'Staging' },
        { value: 'production', label: 'Production' },
      ],
      hint: 'Production means real certificates or real systems: nothing is ordered, delivered or changed there until an administrator has named it in an approval. Staging is the default, and lab is for throw-away systems.',
    }),
  };

  // One catalogue supplies the index, local navigation and page titles.
  const groups = [
    ['Certificates', [
      ['ca', 'Certificate authorities', 'Issuers, signing templates, CA keys and machine TLS certificates'],
      ['dns', 'DNS providers', 'DNS-01 challenges and zone access'],
      ['policy', 'Renewal policy', 'Renewal timing, retries and rollback'],
      ['acme', 'ACME enrollment', 'Client profiles, accounts and grants'],
      ['scep', 'SCEP and EST', 'Certificates for printers, network devices and managed clients'],
    ]],
    ['Access', [
      ['signin', 'Sign-in', 'Microsoft Entra ID, callback URL and directory login'],
      ['users', 'Users', 'Accounts, roles, certificate requests and host enrollment'],
      ['teams', 'Teams', 'Membership, permissions and resource access'],
      ['trust', 'Trust this server', 'Root certificate and fingerprint'],
    ]],
    ['Operations', [
      ['devices', 'Device addresses', 'Allowed addresses and networks for devices, checks and agents'],
      ['notifications', 'Notifications', 'Microsoft Teams channels, email, webhooks and alert rules'],
      ['reports', 'Customer reports', 'Company name, contact and logo on reports for customers'],
      ['monitoring', 'Monitoring', 'Health checks, heartbeat and metrics'],
      ['backup', 'Backup', 'Backup status, recovery and restore checks'],
      ['cleanup', 'Cleanup', 'How long expired certificates, private keys and old job records stay'],
    ]],
    ['Platform', [
      ['tenants', 'Tenants', 'Registry status, backup retention and display names'],
      ['installation', 'Installation alerts', 'Channels, messages and backup age for the whole installation'],
      ['setup', 'Setup guide', 'Configure this server and verify your first delivery'],
      ['address', 'Console address', 'HTTPS certificate, MCP, Windows agent links and sign-in'],
      ['updates', 'Platform updates', 'Console and agent releases'],
      ['mcp', 'MCP', 'Assistant access and personal tokens'],
    ]],
  ];
  // The updates page of a tenant holds the agent policy only, its monitoring page the heartbeat only.
  const settingWords = ([key, label, detail]) => !V.ui.inTenant() ? [label, detail]
    : key === 'signin' ? [label, 'LDAP directories, directory codes and group mappings'] : key === 'setup' ? [label, 'Configure this tenant and verify your first delivery'] : key === 'updates' ? ['Agent updates', 'Update policy for production hosts'] : key === 'monitoring' ? [label, 'Health checks and heartbeat'] : [label, detail];
  const onServer = () => V.ui.inTenant() && may('manage') && panel('Managed on the server', html`
    <p>These settings cover the whole installation, so they do not appear in a tenant. The runbook describes the steps for the server administrator.</p>
    <dl class="definition" id="settings-on-server">
      <div><dt>Console updates</dt><dd>Installed with <code>vernimp-installer tenant-upgrade</code> while the service is stopped.</dd></div>
      <div><dt>Installation backups</dt><dd>Exported with <code>vernimpd tenant-export-stop</code> while the service is stopped.${V.ui.canManageTenants() && html` <a href="#settings/installation">Last copy and alert limit</a>`}</dd></div>
      <div><dt>Console address</dt><dd>Set with <code>public_url</code> in the server configuration.</dd></div>
      <div><dt>Microsoft sign-in</dt><dd>Carried over by the tenant conversion. It cannot be changed in tenant mode yet.</dd></div>
      <div><dt>Prometheus metrics</dt><dd>The scrape token cannot be changed in tenant mode yet.</dd></div>
    </dl>`);
  function visibleSetting([key]) {
    if (!V.ui.settingOpen(key)) return false;
    if (key === 'tenants') return V.ui.canManageTenants() || V.ui.canConvertTenants();
    if (key === 'installation') return V.ui.canManageTenants();
    if (['setup', 'teams', 'address', 'devices', 'cleanup'].includes(key)) return may('manage') && !api.isSample();
    if (['users', 'signin'].includes(key)) return may('manage');
    return true;
  }
  views.settings = {
    section: 'settings', title: 'Settings', load: async () => ({}),
    render() {
      return html`${title('Settings', '', html`<input type="search" id="settings-search" aria-label="Search settings" placeholder="Search settings" />`)}
        <nav class="settings-index" aria-label="Settings">
          ${groups.map(([heading, items]) => html`<section>
            <h2>${heading}</h2>
            <ul>${items.filter(visibleSetting).map((item) => [item[0], ...settingWords(item)]).map(([key, label, detail]) =>
              html`<li><a href="#settings/${key}"><strong>${label}</strong><span>${detail}</span>
                <svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="m9 6 6 6-6 6" /></svg>
              </a></li>`)}</ul>
          </section>`)}
        </nav>
        <p role="status" id="settings-none" hidden>No matching setting. Try a shorter search.</p>
        ${onServer()}`;
    },
    bind(main) {
      const search = $('#settings-search', main);
      search.addEventListener('input', () => {
        const words = search.value.toLowerCase().trim().split(/\s+/);
        for (const group of main.querySelectorAll('.settings-index section')) {
          const heading = $('h2', group).textContent;
          for (const item of group.querySelectorAll('li')) {
            const text = (heading + ' ' + item.textContent).toLowerCase();
            item.hidden = !words.every((word) => text.includes(word));
          }
          group.hidden = !group.querySelector('li:not([hidden])');
        }
        $('#settings-none', main).hidden = !!$('.settings-index section:not([hidden])', main);
      });
    },
  };
  const settingsTitle = (active, description, actions) => {
    const [, items] = groups.find(([, pages]) => pages.some(([key]) => key === active));
    return html`<div class="settings-path">
        <a href="#settings" class="all-settings"><svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="m14 6-6 6 6 6" /></svg>All settings</a>
        <nav class="section-tabs" aria-label="Settings sections">
          ${items.filter((item) => item[0] === active || visibleSetting(item)).map((item) => [item[0], settingWords(item)[0]]).map(([key, label]) => html`<a href="#settings/${key}" ${key === active && html`aria-current="page"`}>${label}</a>`)}
        </nav>
      </div>
      ${title(settingWords(items.find(([key]) => key === active))[0], description, actions)}`;
  };

  V.settingsTitle = settingsTitle;

  // The registry includes tenants outside the switcher. Its IDs never confer access.
  const registryStates = { active: 'Active', suspended: 'Suspended', deleting: 'Deleting', deleted: 'Deleted' };
  const supervisorReload = 'The supervisor must pause listeners and scheduling, then reload the runtime in the same process. Keep the service running.';
  const editableTenant = (row) => row.state === 'active' || row.state === 'suspended';
  const validTenantId = (id) => typeof id === 'string' && /^[a-z0-9][a-z0-9_-]{0,127}$/.test(id);
  const validTenantName = (name) => /^[\p{L}\p{N}][\p{L}\p{N}\p{M} ._&'()-]{0,127}$/u.test(name);
  const tenantNameHelp = "Start with a letter or number. Use up to 128 letters, numbers, spaces or these symbols: . _ & ' ( ) -";
  const retentionText = (days) => days === 0 ? 'No automatic cleanup' : `${days} ${days === 1 ? 'day' : 'days'}`;
  const environmentName = (value) => V.ui.ENVIRONMENTS[value] || value;
  const networkUse = (n) => n.connections ? 'Agents and connections' : 'Agents only';
  // Only the server knows the networks of a row: the first tenant uses the addresses of the installation.
  const validAssignment = (a) => Array.isArray(a?.networks) && Array.isArray(a.dnsServers) &&
    a.networks.every((n) => typeof n?.network === 'string' && typeof n.environment === 'string' && typeof n.connections === 'boolean') &&
    a.dnsServers.every((d) => typeof d === 'string');
  const validNetworks = (row) => row.networks === undefined || (validAssignment(row) && typeof row.assignmentRevision === 'string' &&
    (row.networksFault === undefined || typeof row.networksFault === 'string'));
  const sameAssignment = (...rows) => new Set(rows.map((a) =>
    JSON.stringify([a.networks.map((n) => [n.network, n.environment, n.connections]), a.dnsServers]))).size === 1;
  const canAssignNetworks = (row) => editableTenant(row) && row.isDefault === false && Array.isArray(row.networks);
  function networkCell(row) {
    if (!row.networks) return row.isDefault && html`<span class="muted">Installation settings</span>`;
    if (row.networksFault) return html`<strong>Damaged</strong><p class="break">${row.networksFault}</p>`;
    if (!row.networks.length) return html`<span class="muted">None</span>`;
    const more = row.networks.length - 3;
    return html`${row.networks.slice(0, 3).map((n) => html`<div><code class="break">${n.network}</code>
      <small>${environmentName(n.environment)}${!n.connections && ' · Agents only'}</small></div>`)}${more > 0 && html`<small>and ${more} more</small>`}`;
  }
  const networkList = (rows, dnsServers = []) => html`<ul class="plain">${rows.map((n) =>
    html`<li><code class="break">${n.network}</code> · ${environmentName(n.environment)} · ${networkUse(n)}</li>`)}
    ${dnsServers.length > 0 && html`<li>DNS for ACME validation · <code class="break">${dnsServers.join(', ')}</code></li>`}</ul>`;

  /** The networks of one tenant as rows. The rows live here, so adding or removing one keeps the others. */
  function networkEditor(host, draft = {}) {
    const rows = (draft.networks || []).map((n) => ({ ...n }));
    let dns = (draft.dnsServers || []).join(', ');
    const focus = (selector) => $(selector, host)?.focus();
    function show() {
      put(host, html`${rows.map((n, i) => html`<fieldset class="tenant-network"><legend class="visually-hidden">Network ${i + 1}</legend>
          <label>Network<input data-network-field="network" data-index="${i}" value="${n.network}" placeholder="10.20.0.0/24" required autocomplete="off" spellcheck="false" autocapitalize="none" /></label>
          <label>Environment<select data-network-field="environment" data-index="${i}" required>
            <option value="">Choose…</option>
            ${['production', 'staging', 'lab'].map((env) => html`<option value="${env}" ${n.environment === env && html`selected`}>${environmentName(env)}</option>`)}</select></label>
          <label>Used by<select data-network-field="connections" data-index="${i}">
            <option value="yes" ${n.connections && html`selected`}>Agents and connections</option>
            <option value="no" ${!n.connections && html`selected`}>Agents only</option></select></label>
          <button type="button" data-remove-network="${i}" aria-label="Remove network ${i + 1}">Remove</button>
        </fieldset>`)}
        <button type="button" data-add-network>Add network</button>
        ${rows.length > 0 && html`<label class="tenant-dns">DNS servers for ACME validation (optional)
          <input data-network-dns value="${dns}" placeholder="10.20.0.53" autocomplete="off" spellcheck="false" autocapitalize="none" aria-describedby="network-dns-help" /></label>
          <p class="hint" id="network-dns-help">Needed only if the tenant uses the ACME server. Enter up to 4 IP addresses inside the networks for connections, separated by commas.</p>`}`);
    }
    host.oninput = host.onchange = ({ target }) => {
      const { networkField: field, index, networkDns } = target.dataset;
      if (networkDns !== undefined) dns = target.value;
      const row = rows[Number(index)];
      if (field && row) row[field] = field === 'connections' ? target.value === 'yes' : target.value;
    };
    host.onclick = ({ target }) => {
      const { addNetwork, removeNetwork } = target.dataset;
      if (addNetwork !== undefined) {
        rows.push({ network: '', environment: '', connections: true });
        show();
        focus(`[data-network-field="network"][data-index="${rows.length - 1}"]`);
      } else if (removeNetwork !== undefined) {
        rows.splice(Number(removeNetwork), 1);
        show();
        focus('[data-add-network]');
      }
    };
    show();
    return {
      /** The entered assignment, or the first thing that is missing. */
      read() {
        for (const [i, n] of rows.entries())
          for (const [field, message] of [['network', 'Enter an address or a network, such as 10.20.0.0/24.'], ['environment', 'Choose an environment for each network.']])
            if (!n[field].trim()) {
              focus(`[data-network-field="${field}"][data-index="${i}"]`);
              return { problem: message };
            }
        return { networks: rows.map((n) => ({ network: n.network.trim(), environment: n.environment, connections: n.connections })),
          dnsServers: rows.length ? dns.split(/[\s,;]+/).filter(Boolean) : [] };
      },
    };
  }
  const networkHelp = html`<p id="networks-help">Hosts with an agent report from these private networks. For connections, this server also reaches devices, monitored endpoints and scans there.
    Two tenants can have the same network for agents. Their hosts then need an enrollment code. A network for connections belongs to one tenant.</p>`;

  const validReview = (r) => typeof r?.revision === 'string' && r.revision && ['stops', 'narrows', 'othersNarrow'].every((k) => typeof r[k] === 'string') &&
    ['unresolved', 'othersUnresolved', 'installation'].every((k) => Number.isSafeInteger(r[k])) && typeof r.unchecked === 'boolean' && validAssignment(r.removed);
  /** What the server found, most serious first. It counts and never names the objects of a tenant. */
  function networkEffect(r) {
    const names = (n) => `${n} saved ${n === 1 ? 'name' : 'names'}`;
    return html`${r.stops && html`<div class="notice"><p><strong>Stops working in this tenant: ${r.stops}</strong></p>
        <p>They stay saved, but VERNIMP refuses them until their network is assigned again. Nothing is delivered to them, and checks and scans of them fail. An alert in the tenant reports it.</p></div>`}
      ${r.narrows && html`<p>Lose some of their allowed addresses in this tenant: ${r.narrows}.</p>`}
      ${r.unchecked && html`<p class="notice">This tenant isn’t open, so its hosts and connections could not be checked. Whatever is outside these networks stops working.</p>`}
      ${r.unresolved > 0 && html`<p>${names(r.unresolved)} in this tenant gave no DNS answer. The effect on ${r.unresolved === 1 ? 'it' : 'them'} is unknown.</p>`}
      ${r.othersNarrow && html`<p>Lose these networks from their allowed addresses in other tenants: ${r.othersNarrow}.</p>`}
      ${r.othersUnresolved > 0 && html`<p>${names(r.othersUnresolved)} in other tenants gave no DNS answer. If one leads into these networks, it stops working there.</p>`}
      ${r.installation > 0 && html`<p>${r.installation} ${r.installation === 1 ? 'channel' : 'channels'} for installation alerts may lead into these networks. Check Installation alerts before you save.</p>`}`;
  }

  function stateAction(row) {
    if (!editableTenant(row) || row.isDefault !== false || row.id === V.app.session.activeTenantId) return '';
    return row.state === 'active' ? 'Suspend' : 'Reactivate';
  }
  function registryRows(rows) {
    if (!rows.length) return empty('No matching tenants', 'Try a different name, ID or status.');
    return table(['Tenant', fit('Status'), 'Networks', 'Backup retention', ''], rows.map((row) => {
      const days = row.backupRetentionDays;
      const action = stateAction(row);
      const others = html`<button type="button" data-rename-tenant="${row.id}" aria-label="Rename ${row.name} (${row.id})">Rename</button>
          <button type="button" data-retention-tenant="${row.id}" aria-label="Edit retention for ${row.name} (${row.id})">Edit retention</button>
          ${action && html`<button type="button" data-state-tenant="${row.id}" aria-label="${action} ${row.name} (${row.id})">${action}</button>`}`;
      return [
        html`<strong class="break"><bdi>${row.state === 'deleted' ? 'Deleted tenant' : row.name}</bdi></strong>
          <small class="break"><bdi>${row.id}</bdi></small>
          ${row.closedReason && html`<p class="break">${row.closedReason}</p>`}`,
        row.closedReason ? html`<strong>Closed</strong>${row.state !== 'active' && html`<small>${registryStates[row.state]}</small>`}` : registryStates[row.state],
        networkCell(row),
        retentionText(days),
        editableTenant(row) && html`<div class="actions">${canAssignNetworks(row)
          ? rowMenu(`tenant-actions-${row.id}`, row.name, html`<button type="button" data-networks-tenant="${row.id}" aria-label="Edit networks for ${row.name} (${row.id})">Edit networks</button>`, others)
          : others}</div>`,
      ];
    }), 'Registered tenants');
  }

  // Even a new navigation must wait for an outstanding write before reading again.
  let pendingRegistryWrite;
  // What was typed into a form the server refused. The next complete list opens the form again, once.
  // It only fills the form: saving needs a new review.
  let keptDraft = null;
  views['settings-tenants'] = {
    section: 'settings', title: 'Tenants', holdRefresh: () => true,
    async load() {
      const session = V.app.session;
      const token = V.current.token;
      if (pendingRegistryWrite) await pendingRegistryWrite.catch(() => {});
      if (session !== V.app.session || token !== V.current.token || !V.ui.canManageTenants())
        throw new Error('Reload the console to check your access.');
      const result = await load('tenants');
      if (!Array.isArray(result?.tenants) || !result.tenants.every((row) => row && typeof row.name === 'string' &&
          validTenantId(row.id) && typeof row.state === 'string' && Object.hasOwn(registryStates, row.state) &&
          (row.closedReason === undefined || typeof row.closedReason === 'string') && validNetworks(row) &&
          Number.isSafeInteger(row.backupRetentionDays) && row.backupRetentionDays >= 0) ||
          new Set(result.tenants.map((row) => row.id)).size !== result.tenants.length)
        throw new Error('The registry returned incomplete information. Reload the list.');
      return { tenants: result.tenants };
    },
    render({ tenants }) {
      if (!V.ui.canManageTenants()) return '';
      const description = `Registry status does not indicate health or grant access. New and reactivated tenants aren’t available immediately. ${supervisorReload}`;
      const reload = html`<button type="button" data-action="reload-view">Reload list</button>
        <button type="button" class="primary" id="new-tenant">Create tenant</button>`;
      const heading = ['scoped', 'requester'].includes(V.ui.role())
        ? title('Tenants', description, reload) : settingsTitle('tenants', description, reload);
      return html`<div class="tenant-registry">${heading}
        <p id="registry-message" role="status" tabindex="-1"></p>
        ${tenants.length ? html`<label>Search by name, ID or status<input id="registry-search" type="search" autocomplete="off" /></label>
          <p id="registry-count" role="status">${tenants.length} registered</p>
          <div id="registry-results">${registryRows(tenants)}</div>` : empty('No registered tenants', 'Choose Create tenant to register the first tenant.')}
      </div>`;
    },
    bind(main, data) {
      if (!V.ui.canManageTenants()) return;
      const { session } = V.app;
      const { activeTenantId } = session;
      const { token, hash } = V.current;
      const current = () => V.ui.canManageTenants() && V.app.session === session && session.activeTenantId === activeTenantId && V.current.token === token &&
        V.current.data === data && location.hash === hash;
      async function refreshRegistry(message) {
        if (!current()) return;
        // Replace the entire snapshot, even on conflict or lost acknowledgement. Never replay the POST.
        const reload = V.app.redraw();
        const next = V.current.token;
        await reload;
        if (V.current.token !== next || session !== V.app.session || session.activeTenantId !== activeTenantId ||
            !V.ui.canManageTenants() || location.hash !== hash) return;
        const notice = $('#registry-message', main);
        if (!notice) return toast(message, { tone: 'info' });
        notice.textContent = message;
        notice.focus();
      }
      const activeForm = (form) => current() && !pendingRegistryWrite && form.isConnected && $('#modal').open;
      const words = (error) => V.forms.plain(error.message);
      const keepDraft = (id, draft, message) => { keptDraft = { session, activeTenantId, id, draft, message }; };
      /** Says why a form is open again, or puts the cursor into its first field. */
      const startForm = (form, first, message) => {
        const alert = $('[role=alert]', form);
        alert.textContent = message;
        (message ? alert : first)?.focus();
      };
      /** Asks the server for the effect and keeps the form open if it refuses. Only Cancel works meanwhile. */
      async function checkNetworks(form, body, stale) {
        const submit = $('[type=submit]', form);
        const alert = $('[role=alert]', form);
        const label = submit.textContent;
        const controls = [submit, ...form.querySelectorAll('input, select, [data-add-network], [data-remove-network]')];
        alert.textContent = '';
        for (const control of controls) control.disabled = true;
        submit.textContent = 'Checking…';
        try {
          const review = await api.call('reviewTenantNetworks', { body });
          if (!activeForm(form)) return null;
          if (!validReview(review)) throw new Error();
          return review;
        } catch (error) {
          if (!activeForm(form)) return null;
          if (stale && error.code === 'networks_changed') {
            await stale(words(error));
            return null;
          }
          alert.textContent = [400, 409].includes(error.status) ? words(error) : 'The networks could not be checked. Nothing was changed. Try again.';
          alert.focus();
          return null;
        } finally {
          for (const control of controls) control.disabled = false;
          submit.textContent = label;
        }
      }
      function createForm(draft = {}, message = '') {
        if (!current() || pendingRegistryWrite) return;
        const root = V.ui.openModal(html`<form class="tenant-registry" id="create-tenant">
          <h2 id="modal-title">Create tenant<span data-installation></span></h2>
          <label>Display name<input id="create-name" required autofocus autocomplete="off" value="${draft.name ?? ''}" aria-describedby="create-name-help" /></label>
          <p id="create-name-help">${tenantNameHelp}</p>
          <label>Administrator login name<input id="create-admin" required autocomplete="off" spellcheck="false" autocapitalize="none" value="${draft.adminUsername ?? ''}" aria-describedby="create-admin-help" /></label>
          <p id="create-admin-help">Use an existing, enabled local administrator account. Directory accounts aren’t supported.</p>
          <label>Backup retention (days)<input id="create-days" required inputmode="numeric" value="${draft.backupRetentionDays ?? ''}" aria-describedby="create-days-help" /></label>
          <p id="create-days-help">Enter 1 to 36500 days, or 0 for no automatic cleanup.</p>
          <h3>Private networks</h3>
          ${networkHelp}
          <p>You can assign networks later. Without them, the tenant reaches public addresses only.</p>
          <div class="tenant-networks" id="create-networks"></div>
          <p role="alert" tabindex="-1"></p>
          <div class="dialog-footer"><button type="button" data-action="cancel-editor">Cancel</button>
            <button class="primary" type="submit">Review tenant</button></div></form>`, { wide: true });
        const form = $('#create-tenant', root);
        const editor = networkEditor($('#create-networks', form), draft);
        startForm(form, $('#create-name', form), message);
        const invalid = (selector, message) => {
          $('[role=alert]', form).textContent = message;
          $(selector, form).focus();
        };
        form.onsubmit = async (event) => {
          event.preventDefault();
          if (!activeForm(form)) return;
          const name = $('#create-name', form).value.trim();
          const adminUsername = $('#create-admin', form).value.trim();
          const days = $('#create-days', form).value.trim();
          if (!validTenantName(name)) return invalid('#create-name', 'Check the length and characters in the name.');
          if (!adminUsername) return invalid('#create-admin', 'Enter the login name of an enabled local administrator account.');
          if (!/^\d+$/.test(days) || Number(days) > 36500) return invalid('#create-days', 'Enter a whole number from 0 to 36500.');
          const body = { name, adminUsername, backupRetentionDays: Number(days) };
          const { problem, networks, dnsServers } = editor.read();
          if (problem) {
            $('[role=alert]', form).textContent = problem;
            return;
          }
          if (!networks.length) return reviewTenant(body);
          const review = await checkNetworks(form, { networks, dnsServers });
          if (review) reviewTenant({ ...body, networks, dnsServers, networksRevision: review.revision }, review);
        };
      }
      function reviewTenant(body, review) {
        const { name, adminUsername, backupRetentionDays, networks = [], dnsServers } = body;
        const root = V.ui.openModal(html`<form class="tenant-registry" id="confirm-tenant">
          <h2 id="modal-title">Review tenant<span data-installation></span></h2>
          <p>Create this tenant and grant the local account administrator access?</p>
          <p class="break">New tenant: <strong><bdi>${name}</bdi></strong></p>
          <p class="break">Administrator login: <strong><bdi>${adminUsername}</bdi></strong></p>
          <p>Backup retention: ${retentionText(backupRetentionDays)}</p>
          ${networks.length ? html`<h3>Private networks</h3>${networkList(networks, dnsServers)}${networkEffect(review)}` : html`<p>Private networks: None. You can assign them later with Edit networks.</p>`}
          <p>The new tenant won’t be available immediately. ${supervisorReload} You’ll stay in your current tenant.</p>
          <div class="dialog-footer"><button type="button" id="edit-tenant" autofocus>Back</button>
            <button class="primary" type="submit">Create tenant</button></div></form>`);
        const form = $('#confirm-tenant', root);
        const back = $('#edit-tenant', form);
        back.onclick = () => { if (activeForm(form)) createForm(body); };
        back.focus();
        let sent = false;
        form.onsubmit = async (event) => {
          event.preventDefault();
          if (sent || !activeForm(form)) return;
          sent = true;
          closeModal();
          put(main, html`<p role="status">Creating tenant…</p>`);
          let message = 'Creation not confirmed. A matching name does not confirm administrator access. Preserve the evidence and check the registry and administrator assignment. Do not repeat the request.';
          try {
            pendingRegistryWrite = api.call('createTenant', { body });
            const answer = await pendingRegistryWrite;
            if (validTenantId(answer?.id) && answer.name === name && answer.state === 'active' &&
                answer.backupRetentionDays === backupRetentionDays && answer.restartRequired === true)
              message = `Created ${name} (${answer.id}) in the registry. ${supervisorReload} Check tenant access separately.`;
          } catch (error) {
            // Only an answer that rules the tenant out opens the form again. After a lost one it may exist.
            if (error.status >= 400 && !error.outcomeUnknown) {
              message = `The tenant was not created. ${words(error)}`;
              if (error.status === 400 && !networks.length) message = 'Creation rejected. Check the name, enabled local administrator account and backup retention.';
              if (error.status === 409 && !networks.length) message = 'The tenant was not created. Check for a conflicting name and the local administrator account.';
              keepDraft('', body, message);
            }
          } finally {
            pendingRegistryWrite = null;
          }
          await refreshRegistry(message);
        };
      }
      $('#new-tenant', main).onclick = () => createForm();
      if (keptDraft) {
        const { id, draft, message, ...from } = keptDraft;
        const row = id && data.tenants.find((item) => item.id === id);
        keptDraft = null;
        if (from.session === session && from.activeTenantId === activeTenantId) {
          if (!id) createForm(draft, message);
          else if (row && canAssignNetworks(row) && (row.networksFault || !sameAssignment(row, draft))) editNetworks(row, draft, message);
        }
      }
      if (!data.tenants.length) return;
      const search = $('#registry-search', main);
      const results = $('#registry-results', main);
      search.oninput = () => {
        if (!current()) return;
        const words = search.value.trim().toLowerCase().split(/\s+/);
        const matches = data.tenants.filter(({ id, name, state, closedReason }) => {
          const text = `${id} ${state === 'deleted' ? '' : name} ${state} ${closedReason ? 'closed' : ''}`.toLowerCase();
          return words.every((word) => text.includes(word));
        });
        $('#registry-count', main).textContent = `${matches.length} of ${data.tenants.length} registered`;
        put(results, registryRows(matches));
      };
      function confirmState(row) {
        const action = stateAction(row);
        if (!action) return;
        const { id, state: previousState, name } = row;
        const suspending = previousState === 'active';
        const state = suspending ? 'suspended' : 'active';
        const root = V.ui.openModal(html`<form class="tenant-registry" id="tenant-state">
          <h2 class="break" id="modal-title">${action} <bdi>${name}</bdi>?</h2>
          <p class="break">Tenant ID: <bdi>${id}</bdi></p>
          <p id="state-impact">${suspending
            ? 'Suspension stops automatic certificate renewals. Certificates may expire while this tenant is suspended.'
            : `This marks the tenant active in the registry. Renewals won’t resume immediately. ${supervisorReload}`}</p>
          <p>You’ll stay in your current tenant.</p>
          <div class="dialog-footer"><button type="button" id="cancel-state" data-action="cancel-editor" autofocus>Cancel</button>
            <button type="submit" class="primary" aria-describedby="state-impact">${action} tenant</button></div></form>`);
        const form = $('#tenant-state', root);
        $('#cancel-state', form).focus();
        let sent = false;
        form.onsubmit = async (event) => {
          event.preventDefault();
          if (sent || !activeForm(form) || row.id !== id || row.name !== name || row.state !== previousState ||
              !data.tenants.includes(row) || !stateAction(row)) return;
          sent = true;
          closeModal();
          put(main, html`<p role="status">${suspending ? 'Suspending' : 'Reactivating'} tenant…</p>`);
          let message = `Status change for ${id} not confirmed. Preserve the evidence and check the registry and service. Do not repeat the request.`;
          try {
            pendingRegistryWrite = api.call('setTenantState', { body: { id, previousState, state } });
            const answer = await pendingRegistryWrite;
            if (answer?.id === id && answer.state === state && answer.restartRequired === !suspending) {
              message = `The registry recorded ${id} as ${state}.`;
              if (!suspending) message += ` ${supervisorReload} Check tenant availability and certificate renewals separately.`;
            }
          } catch (error) {
            if (error.status === 409) message = `Status change for ${id} not confirmed. Review the latest registry status. Do not repeat the request.`;
          } finally {
            pendingRegistryWrite = null;
          }
          await refreshRegistry(message);
        };
      }
      function editNetworks(row, draft = row, message = '') {
        if (!canAssignNetworks(row)) return;
        const { id, name } = row;
        const root = V.ui.openModal(html`<form class="tenant-registry" id="tenant-networks" aria-describedby="networks-help">
          <h2 class="break" id="modal-title">Private networks of <bdi>${name}</bdi><span data-installation></span></h2>
          ${networkHelp}
          ${row.networksFault && html`<p class="notice">${row.networksFault}</p>`}
          ${draft !== row && !row.networksFault && html`<h3>Assigned now</h3>${row.networks.length ? networkList(row.networks, row.dnsServers) : html`<p>None</p>`}
            <h3>Your entries</h3>`}
          <div class="tenant-networks" id="edit-networks"></div>
          <p role="alert" tabindex="-1"></p>
          <div class="dialog-footer"><button type="button" data-action="cancel-editor">Cancel</button>
            <button class="primary" type="submit">Review networks</button></div></form>`, { wide: true });
        const form = $('#tenant-networks', root);
        const host = $('#edit-networks', form);
        const editor = networkEditor(host, draft);
        startForm(form, $('input, [data-add-network]', host), message);
        form.onsubmit = async (event) => {
          event.preventDefault();
          if (!activeForm(form) || !data.tenants.includes(row)) return;
          const { problem, ...next } = editor.read();
          if (problem || (!row.networksFault && sameAssignment(next, row))) {
            $('[role=alert]', form).textContent = problem || 'Nothing changed yet.';
            return;
          }
          const review = await checkNetworks(form, { id, assignmentRevision: row.assignmentRevision, ...next }, async (message) => {
            keepDraft(id, next, message);
            closeModal();
            await refreshRegistry(message);
          });
          if (review) reviewNetworks(row, next, review);
        };
      }
      function reviewNetworks(row, next, review) {
        const { id, name } = row;
        const { removed } = review; // Compared with the networks saved at the time of the review.
        const root = V.ui.openModal(html`<form class="tenant-registry" id="confirm-networks">
          <h2 class="break" id="modal-title">Save the networks of <bdi>${name}</bdi>?<span data-installation></span></h2>
          <p class="break">Tenant ID: <bdi>${id}</bdi></p>
          ${networkEffect(review)}
          <h3>Assigned after saving</h3>
          ${next.networks.length ? networkList(next.networks, next.dnsServers) : html`<p>None. The tenant reaches public addresses only.</p>`}
          ${removed.networks.length + removed.dnsServers.length > 0 && html`<h3>Removed or changed</h3>${networkList(removed.networks, removed.dnsServers)}`}
          <p>The change applies at once and is recorded in the history of the tenant.${removed.networks.some((n) => n.connections) && ' Devices that the tenant has connected to stay reserved for it.'}</p>
          <div class="dialog-footer"><button type="button" id="back-networks" autofocus>Back</button>
            <button class="primary" type="submit">Save networks</button></div></form>`, { wide: true });
        const form = $('#confirm-networks', root);
        const back = $('#back-networks', form);
        back.onclick = () => { if (activeForm(form)) editNetworks(row, next); };
        back.focus();
        let sent = false;
        form.onsubmit = async (event) => {
          event.preventDefault();
          if (sent || !activeForm(form) || !data.tenants.includes(row) || !canAssignNetworks(row)) return;
          sent = true;
          closeModal();
          put(main, html`<p role="status">Saving networks…</p>`);
          let message = `The networks of ${id} are not confirmed. Check the networks assigned now before making another change.`;
          let saved = false;
          try {
            pendingRegistryWrite = api.call('setTenantNetworks', { body: { id, revision: review.revision, ...next } });
            const answer = await pendingRegistryWrite;
            saved = answer?.id === id && answer.networks?.length === next.networks.length && typeof answer.restartRequired === 'boolean';
            if (saved) message = `Saved the networks of ${name}.${answer.restartRequired ? ' The running tenant could not take all of them. Restart the service.' : ''}`;
          } catch (error) {
            if (error.status >= 400 && !error.outcomeUnknown) message = `The networks were not saved. ${words(error)}`;
          } finally {
            pendingRegistryWrite = null;
          }
          if (!saved) keepDraft(id, next, message);
          await refreshRegistry(message);
        };
      }
      function editRetention(row) {
        const { id, name, backupRetentionDays: previousDays } = row;
        const root = V.ui.openModal(html`<form class="tenant-registry" id="tenant-retention">
          <h2 id="modal-title">Edit backup retention</h2>
          <p class="break"><strong><bdi>${name}</bdi></strong> (<bdi>${id}</bdi>)</p>
          <p>Current retention: ${retentionText(previousDays)}</p>
          <label>Backup retention (days)<input id="retention-days" required inputmode="numeric" value="${previousDays}" aria-describedby="retention-help" /></label>
          <p id="retention-help">Enter 0 to turn off automatic cleanup. Saving does not delete backups. A shorter period can remove older backups at the next cleanup.</p>
          <div id="retention-zero" hidden><label class="check"><input type="checkbox" id="confirm-zero" /> Turn off automatic cleanup for this tenant</label></div>
          <p role="alert"></p>
          <div class="dialog-footer"><button type="button" data-action="cancel-editor">Cancel</button>
            <button class="primary" type="submit">Save retention</button></div></form>`);
        const form = $('#tenant-retention', root);
        const input = $('#retention-days', form);
        const confirm = $('#confirm-zero', form);
        const alert = $('[role=alert]', form);
        input.focus();
        input.oninput = () => {
          alert.textContent = '';
          confirm.checked = false;
          $('#retention-zero', form).hidden = !/^0+$/.test(input.value.trim()) || previousDays === 0;
        };
        let sent = false;
        form.onsubmit = async (event) => {
          event.preventDefault();
          if (sent || !activeForm(form) || !data.tenants.includes(row) || !editableTenant(row) ||
              row.id !== id || row.name !== name || row.backupRetentionDays !== previousDays) return;
          const raw = input.value.trim();
          const days = Number(raw);
          if (!/^\d+$/.test(raw) || !Number.isSafeInteger(days) || days === previousDays) {
            alert.textContent = 'Enter a different whole number of days, starting at 0.';
            return input.focus();
          }
          if (days === 0 && !confirm.checked) {
            $('#retention-zero', form).hidden = false;
            alert.textContent = 'Confirm that you want to turn off automatic cleanup.';
            return confirm.focus();
          }
          sent = true;
          closeModal();
          put(main, html`<p role="status">Saving backup retention…</p>`);
          let message = `Backup retention for ${id} not confirmed. Check the registry before making another change.`;
          try {
            pendingRegistryWrite = api.call('setTenantRetention', { body: { id, previousDays, days } });
            const answer = await pendingRegistryWrite;
            if (answer?.id === id && answer.backupRetentionDays === days)
              message = `Saved backup retention for ${id}: ${retentionText(days)}.`;
          } catch (error) {
            if (error.status === 409) message = 'The registry changed. Review the current retention before editing again.';
            if (error.status === 400) message = 'Retention not accepted. Check the number of days.';
          } finally {
            pendingRegistryWrite = null;
          }
          await refreshRegistry(message);
        };
      }
      results.onclick = (event) => {
        const target = event.target.closest('[data-rename-tenant], [data-state-tenant], [data-retention-tenant], [data-networks-tenant]');
        if (!target || !current() || pendingRegistryWrite) return;
        const { stateTenant, renameTenant, retentionTenant, networksTenant } = target.dataset;
        const row = data.tenants.find((item) => item.id === (stateTenant ?? retentionTenant ?? networksTenant ?? renameTenant));
        if (!row || !editableTenant(row)) return;
        if (stateTenant !== undefined) return confirmState(row);
        if (retentionTenant !== undefined) return editRetention(row);
        if (networksTenant !== undefined) return editNetworks(row);
        const root = V.ui.openModal(html`<form class="tenant-registry" id="rename-tenant">
          <h2 id="modal-title">Rename tenant</h2>
          <p class="break">Changing <strong><bdi>${row.name}</bdi></strong>. The tenant ID stays <bdi>${row.id}</bdi>.</p>
          <label>New display name<input required autofocus autocomplete="off" value="${row.name}" aria-describedby="rename-help" /></label>
          <p id="rename-help">${tenantNameHelp}</p>
          <p role="alert"></p>
          <div class="dialog-footer"><button type="button" data-action="cancel-editor">Cancel</button>
            <button class="primary" type="submit">Rename tenant</button></div></form>`);
        const form = $('#rename-tenant', root);
        const input = $('input', form);
        let sent = false;
        form.onsubmit = async (event) => {
          event.preventDefault();
          if (sent || !activeForm(form)) return;
          const name = input.value.trim();
          if (name === row.name || !validTenantName(name)) {
            $('[role=alert]', form).textContent = name === row.name ? 'Enter a different name.' : 'Check the length and characters in the name.';
            input.focus();
            return;
          }
          sent = true;
          closeModal();
          put(main, html`<p role="status">Renaming tenant…</p>`);
          let message = 'Rename not confirmed. Check the current name before making another change.';
          try {
            pendingRegistryWrite = api.call('renameTenant', { body: { id: row.id, previousName: row.name, name } });
            const answer = await pendingRegistryWrite;
            if (answer?.id === row.id && answer.name === name) message = `Renamed ${row.id} to ${name}.`;
          } catch (error) {
            if (error.status === 409) message = 'The registry changed or the name is in use. Review the list before renaming.';
            if (error.status === 400) message = 'Name not accepted. Check the spelling and choose a different name.';
          } finally {
            pendingRegistryWrite = null;
          }
          await refreshRegistry(message);
        };
      };
    },
  };

  // ---- combined installation: one-time conversion to tenants ---------------------------------
  // The same page and address as the registry. A combined installation has no tenant in its session, so
  // local and Microsoft Entra administrators see this. The server decides readiness and words every obstacle.
  const CONVERSION_PAGES = {
    '#settings/updates': 'Open Platform updates', '#settings/users': 'Open Users', '#settings/signin': 'Open Sign-in',
    '#settings/address': 'Open Console address', '#settings/ca': 'Open Certificate authorities', '#settings/notifications': 'Open Notifications',
    '#alerts': 'Open Alerts', '#jobs': 'Open Jobs',
  };
  const consoleAddress = (link) => link === undefined || (typeof link === 'string' && /^#[a-z]+(\/[A-Za-z0-9_-]+)*$/.test(link));
  const validBlockers = (rows) => Array.isArray(rows) && rows.length > 0 && rows.every((b) => b &&
    ['code', 'title', 'action'].every((key) => typeof b[key] === 'string' && b[key]) && consoleAddress(b.link) &&
    (b.objects === undefined || (Array.isArray(b.objects) && b.objects.every((o) => o && typeof o.label === 'string' && consoleAddress(o.link)))));
  /** Everything the server found, in the order in which it makes sense to act. */
  function conversionBlockers(rows) {
    return html`<ul class="plain conversion-blockers">${rows.map((b) => html`<li>
      <h3>${b.title}</h3>
      <p>${b.action}</p>
      ${b.objects?.length && html`<ul>${b.objects.map((o) => html`<li class="break">${o.link ? html`<a href="${o.link}">${o.label}</a>` : o.label}</li>`)}
        ${b.more && html`<li>More of these exist. The list continues when these are cleared.</li>`}</ul>`}
      ${b.link && html`<div class="actions">${linkButton(CONVERSION_PAGES[b.link] || 'Open page', b.link)}</div>`}
    </li>`)}</ul>`;
  }
  const conversionCount = (n) => (n === 1 ? 'One thing has to be cleared before the conversion.' : `${n} things have to be cleared before the conversion.`);
  const conversionHeading = (actions = '') => settingsTitle('tenants', 'Convert this combined installation to tenants.', actions);
  const checkAgain = html`<button type="button" data-action="reload-view">Check again</button>`;
  let pendingConversion;
  const sessionMethods = { local: 'Local account', entra: 'Microsoft Entra', ldap: 'LDAP' };
  function conversionSessions(rows) {
    return html`<p role="status"><strong>Other signed-in sessions (${rows.length})</strong></p>
      <p>Only your current session can stay signed in for conversion. Idle sessions and closed browsers can still count until expiry.</p>
      ${table(['Account', 'Sign-in method', 'Signed in', 'Last activity', 'Expires'], rows.map(row => [
        html`<strong class="break"><bdi>${row.name}</bdi></strong>`, sessionMethods[row.source], V.ui.when(row.createdAt),
        html`${V.ui.when(row.lastSeenAt)}<small>${row.idle ? 'Idle' : 'Recent'}</small>`, V.ui.when(row.expiresAt),
      ]), 'Other unexpired sessions')}
      <div class="actions"><button type="button" id="sign-out-others">Sign out all other sessions…</button></div>`;
  }
  const conversionView = {
    async load() {
      const session = V.app.session;
      const token = V.current.token;
      if (pendingConversion) await pendingConversion.catch(() => {});
      if (session !== V.app.session || token !== V.current.token || !V.ui.canConvertTenants())
        throw new Error('Reload the console to check your access.');
      const result = await load('tenantConversion');
      if (typeof result?.ready !== 'boolean' || typeof result.reason !== 'string' ||
          result.ready !== (result.reason === 'ready') || (!result.ready && (!validBlockers(result.blockers) || result.blockers[0].code !== result.reason)))
        throw new Error('The conversion check returned an incomplete answer. Check again.');
      if (result.reason === 'other_sessions') {
        const { otherSessions, revision } = result;
        if (!Array.isArray(otherSessions) || !otherSessions.length || typeof revision !== 'string' || !/^[0-9a-f]{64}$/.test(revision) ||
            !otherSessions.every(row => row && typeof row.name === 'string' && Object.hasOwn(sessionMethods, row.source) &&
              typeof row.idle === 'boolean' && [row.createdAt, row.lastSeenAt, row.expiresAt].every(t => typeof t === 'string' && Number.isFinite(Date.parse(t)))))
          throw new Error('The session list is incomplete. Check again.');
        return { ready: false, reason: result.reason, blockers: result.blockers, otherSessions, revision };
      }
      return { ready: result.ready, reason: result.reason, blockers: result.blockers };
    },
    render({ ready, reason, blockers, otherSessions }) {
      if (!V.ui.canConvertTenants()) return '';
      if (reason === 'other_sessions')
        return html`<div class="tenant-registry">${conversionHeading(checkAgain)}${conversionSessions(otherSessions)}
          ${blockers.length > 1 && conversionBlockers(blockers.slice(1))}</div>`;
      const body = ready
        ? html`<p role="status">This installation can be converted.</p>
          <ul>
            <li>The service goes offline during the conversion. Afterwards you sign in again.</li>
            <li>All active administrators will manage the platform. Other accounts keep their roles in the first tenant. Disabled and retired accounts stay inactive.</li>
            <li>From then on, updates and backups run offline.</li>
            <li>Make a current backup first. In an LXC container or VM, restoring a complete snapshot can silently bring back old data and deleted keys. For independent rollback protection, use the external storage procedure in the runbook instead of converting here.</li>
          </ul>`
        : html`<p role="status"><strong>${conversionCount(blockers.length)}</strong></p>${conversionBlockers(blockers)}`;
      return html`<div class="tenant-registry">${conversionHeading(html`${checkAgain}${ready && html`<button type="button" class="primary" id="convert-tenants">Convert to tenants…</button>`}`)}
        ${body}</div>`;
    },
    bind(main, data) {
      if (!V.ui.canConvertTenants() || data.accepted) return;
      const { session } = V.app;
      const { token, hash } = V.current;
      const current = () => V.ui.canConvertTenants() && V.app.session === session && V.current.token === token && V.current.data === data && location.hash === hash;
      if (data.reason === 'other_sessions') {
        $('#sign-out-others', main).onclick = () => {
          if (!current() || pendingConversion) return;
          V.confirm.dialog({
            heading: 'Sign out all other sessions?',
            body: html`<p>Everyone on the list will be signed out and may lose unsaved work. Your current session stays signed in. Conversion won’t start automatically.</p>`,
            confirm: 'Sign out all other sessions', danger: true,
            change: { action: 'sign_out_others', revision: data.revision },
            async send(proof) {
              if (!current() || pendingConversion) return V.forms.CANCELLED;
              try {
                pendingConversion = api.call('signOutOthers', { body: { revision: data.revision, ...proof } });
                return await pendingConversion;
              } catch (error) {
                if (error.status === 409) throw new api.ApiError('The session list changed. Close this dialog and choose Check again.', { status: 409 });
                throw error;
              } finally {
                pendingConversion = null;
              }
            },
            done() {
              if (!current()) return;
              toast('Other sessions signed out.');
              V.app.redraw();
            },
          });
        };
        return;
      }
      if (!data.ready) return;
      const activeForm = (form) => current() && !pendingConversion && form.isConnected && $('#modal').open;
      $('#convert-tenants', main).onclick = () => {
        if (!current() || pendingConversion) return;
        const microsoft = V.confirm.microsoft();
        const root = V.ui.openModal(html`<form class="tenant-registry" id="convert-form">
          <h2 id="modal-title">Convert to tenants</h2>
          <p>The service goes offline during conversion and restarts automatically on success. Sign in again afterwards.</p>
          <label>Tenant name<input id="convert-name" required autofocus autocomplete="off" aria-describedby="convert-name-help" /></label>
          <p id="convert-name-help">${tenantNameHelp}</p>
          ${microsoft ? V.confirm.note() : html`<label>Current password<input id="convert-password" type="password" required autocomplete="current-password" /></label>`}
          <label class="check"><input type="checkbox" id="convert-ack" /><span>I have a current backup. I understand that restoring a complete snapshot of this server can silently bring back old data and deleted keys.</span></label>
          <p role="alert"></p>
          <div class="dialog-footer"><button type="button" data-action="cancel-editor">Cancel</button>
            <button class="primary" type="submit">${microsoft ? 'Confirm with Microsoft and go offline' : 'Convert and go offline'}</button></div></form>`);
        const form = $('#convert-form', root);
        $('#convert-name', form).focus();
        const invalid = (selector, message) => {
          $('[role=alert]', form).textContent = message;
          $(selector, form).focus();
        };
        let sent = false;
        form.onsubmit = async (event) => {
          event.preventDefault();
          if (sent || !activeForm(form)) return;
          const name = $('#convert-name', form).value.trim();
          const passwordField = $('#convert-password', form);
          const password = passwordField?.value;
          if (!validTenantName(name)) return invalid('#convert-name', 'Check the length and characters in the name.');
          if (!microsoft && !password) return invalid('#convert-password', 'Enter your current password.');
          if (!$('#convert-ack', form).checked) return invalid('#convert-ack', 'Confirm the backup and the snapshot risk to continue.');
          sent = true;
          let proof;
          if (microsoft) {
            const submit = $('button[type=submit]', form);
            submit.disabled = true;
            try {
              proof = await V.confirm.proof({ body: { action: 'convert_tenants', name, acknowledged: true }, host: form });
              if (proof === V.forms.CANCELLED || !activeForm(form)) return;
              if ($('#convert-name', form).value.trim() !== name || !$('#convert-ack', form).checked)
                return invalid('#convert-name', 'The details changed. Review them and confirm again.');
            } catch (error) {
              if (activeForm(form)) invalid('button[type=submit]', error.message);
              return;
            } finally {
              submit.disabled = false;
              sent = false;
            }
          } else {
            proof = { password };
            passwordField.value = '';
          }
          closeModal();
          put(main, html`<div class="tenant-registry">${conversionHeading()}<p role="status">Sending the request…</p></div>`);
          let outcome = 'unknown';
          let refused;
          try {
            pendingConversion = api.call('startTenantConversion', { body: { name, ...proof, acknowledged: true } });
            const answer = await pendingConversion;
            if (answer?.state === 'accepted') {
              outcome = 'accepted';
            }
          } catch (error) {
            if (error.status === 409) {
              outcome = 'conflict';
              refused = validBlockers(error.conversionBlockers) ? error.conversionBlockers : null;
            }
            else if (error.status === 400 || error.status === 403) outcome = 'rejected';
          } finally {
            pendingConversion = null;
          }
          if (!current()) return;
          put(main, html`<div class="tenant-registry">${conversionHeading()}${conversionResult(outcome, refused)}</div>`);
          $('#conversion-message', main)?.focus();
        };
      };
    },
  };
  function conversionResult(outcome, refused) {
    const words = {
      accepted: 'Request accepted. The service will go offline during conversion. Sign in again after it restarts and open Settings → Tenants to check the result. Don’t repeat the request.',
      conflict: 'The server did not accept the request because the installation changed or another action is running. Reload to see the current state. The console doesn’t retry.',
      rejected: 'The server did not accept the details. Reload and review them, then start again if the page still offers it.',
      unknown: 'The outcome is unknown. The service may already be going offline. Wait a moment, then reload to see the current state. Don’t repeat the request.',
    };
    return html`<p id="conversion-message" role="status" tabindex="-1">${refused ? `The conversion did not start. ${conversionCount(refused.length)}` : words[outcome]}</p>
      ${refused && conversionBlockers(refused)}
      ${outcome !== 'accepted' && html`<div class="actions"><button type="button" class="primary" data-action="reload-view">Reload</button></div>`}`;
  }
  // One address for both: the registry for a split installation, the conversion for a combined one.
  const registryView = views['settings-tenants'];
  const tenantsPage = () => (V.ui.canConvertTenants() ? conversionView : registryView);
  views['settings-tenants'] = {
    ...registryView,
    load: (...args) => tenantsPage().load(...args),
    render: (...args) => tenantsPage().render(...args),
    bind: (...args) => tenantsPage().bind(...args),
  };

  const STATUS_WORDS = {
    ok: ['success', 'Working'],
    credential_rejected: ['error', 'Credential rejected'],
  };
  const statusChip = (p, normal = STATUS_WORDS.ok) => {
    const [tone, text] = p.status === 'ok' ? normal : STATUS_WORDS[p.status] || ['warning', p.status];
    return html`${chip(tone, text)}${p.statusDetail && html`<small>${p.statusDetail}</small>`}`;
  };
  const addButton = (label, href, any) => (may('manage') ? linkButton(label, href, any ? '' : 'primary') : '');

  /** A secret that is typed once and sent once. JSON objects are sent as objects, anything else as text. */
  const parseCredential = (text) => {
    try {
      const value = JSON.parse(text);
      return value && typeof value === 'object' && !Array.isArray(value) ? value : text;
    } catch {
      return text;
    }
  };

  function settingsDialog({ id = 'secret-form', heading, intro, fields, summary, submit, done, request, afterSave }) {
    const root = V.ui.openEditor(heading, { description: intro });
    const host = $('#form-host', root);
    if (host.querySelector('form')) return V.ui.focusEditor(root);
    V.forms.mount(host, {
      id,
      labelledBy: 'modal-title',
      submit,
      fields,
      summary,
      onCancel: () => V.ui.requestModalClose(),
      clearSecrets: true,
      async onSubmit(v, { keyFor }) {
        return request(v, keyFor);
      },
      onSuccess(_result, values) {
        const finish = () => {
          if (!root.isConnected) return;
          closeModal();
          toast(done);
          return V.app.reload();
        };
        return afterSave ? afterSave(host, values, finish) : finish();
      },
    });
    V.ui.focusEditor(root);
  }

  const profileAdmin = () => may('manage') && !api.isSample();
  V.issuanceSettingsButton = () => profileAdmin() && button('DNS and issuance settings…', { action: 'issuance-settings' });

  // Keep the installed address and port together. Each purpose and each
  // pinned zone has its own choices, even when two lists overlap.
  V.actions.register('issuance-settings', async (el) => {
    if (!profileAdmin()) return;
    const data = await load('issuanceSettings');
    if (!el.isConnected || !profileAdmin()) return;
    const { installed, current } = data;
    const fields = [];
    function servers(key, label, options, selected, emptyHint) {
      if (options.length < 2) {
        fields.push({ name: key, type: 'display', flag: false, label, value: selected[0] || emptyHint, mono: !!selected.length });
        return () => selected;
      }
      const names = options.map((_, i) => `${key}_${i}`);
      names.forEach((name, i) => fields.push({
        name, type: 'select', label: `${label} · ${i + 1}`, required: i === 0, placeholder: 'Unused',
        value: selected[i] || '', options: options.map((value) => ({ value, label: value })),
        validate: (value, all) => names.slice(0, i).some((n) => all[n] === value) && 'Choose each server only once in this list.',
      }));
      return (v) => names.map((name) => v[name]).filter(Boolean);
    }
    const recursive = servers('recursive', 'Recursive DNS', installed.recursive, current.recursive,
      'Uses the server’s own DNS when available. Public endpoint checks need an explicit resolver in dns_resolvers.');
    const zones = Object.keys(installed.zoneServers).sort().map((zone, i) => [
      zone, servers(`zone${i}`, `Name server for ${zone}`, installed.zoneServers[zone], current.zoneServers[zone], 'No server pinned.'),
    ]);
    const validation = servers('validation', 'ACME validation', installed.validation, current.validation,
      V.app.session?.activeTenantId ? 'Enrollment checks need private DNS servers. The platform administrator assigns them to an added tenant. The first tenant uses acme_validation_resolvers on this host.'
        : 'Enrollment checks need private DNS servers in acme_validation_resolvers on this host.');
    fields.push({ name: 'grantWarningDays', type: 'number', label: 'Warn before an enrollment grant expires (days)',
      min: 1, max: 90, required: true, value: current.grantWarningDays,
      hint: `Choose 1 to 90 days. The installation default is ${installed.grantWarningDays} days. This only changes reminders.` });
    const list = (items) => items?.length ? items.map((item) => html`<div class="break">${item}</div>`) : 'None';
    settingsDialog({
      id: 'issuance-settings', heading: 'DNS and issuance settings',
      intro: `${data.installationChanged ? 'The installation changed. Review the active choices and warning interval before saving. ' : ''}Choose the servers to use in order. Keep at least one per list. The service checks all selected name servers for each pinned zone.`,
      fields, submit: 'Save settings', done: 'DNS and issuance settings saved.',
      summary: html`<details><summary>Server limits and trust</summary>
        <p>These settings decide where the service can connect and which issuers and zones qualify for staging. Change them in the server configuration and restart the service.</p>
        <dl class="definition">
          <div><dt>Recursive DNS (dns_resolvers)</dt><dd>${list(installed.recursive)}</dd></div>
          <div><dt>Zone pins (dns_zone_servers)</dt><dd>${list(zones.map(([z]) => z + ' → ' + installed.zoneServers[z].join(', ')))}</dd></div>
          <div><dt>ACME validation (acme_validation_resolvers)</dt><dd>${list(installed.validation)}</dd></div>
          <div><dt>Staging zones</dt><dd>${list(data.stagingZones)}</dd></div>
          <div><dt>Staging directories</dt><dd>${list(data.stagingDirectories)}</dd></div>
          <div><dt>Private production directories</dt><dd>${list(Object.entries(data.privateDirectories).map(([url, ip]) => url + ' → ' + ip))}</dd></div>
          <div><dt>Lab root fingerprints (SPKI)</dt><dd>${list(data.trustAnchors.lab)}</dd></div>
          <div><dt>Staging root fingerprints (SPKI)</dt><dd>${list(data.trustAnchors.staging)}</dd></div>
        </dl></details>`,
      request: (v) => api.call('saveIssuanceSettings', { body: {
        revision: data.revision, grantWarningDays: v.grantWarningDays, recursive: recursive(v), validation: validation(v),
        zoneServers: Object.fromEntries(zones.map(([zone, read]) => [zone, read(v)])),
      } }),
    });
  });

  const removeProfile = (p, kind) => profileAdmin() && button('Delete profile…', { action: 'delete-issuer-profile', data: { id: p.id, kind } });
  V.actions.register('delete-issuer-profile', (el) => {
    if (!profileAdmin()) return;
    const dns = el.dataset.kind === 'dns';
    const profiles = dns ? V.current.data.dnsProfiles : V.current.data.caProfiles;
    const p = profiles?.find((profile) => profile.id === el.dataset.id);
    if (!p) return;
    return V.pieces.confirmAction({
      heading: dns ? 'Delete DNS profile' : 'Delete CA profile', confirm: 'Delete profile', tone: 'danger', noDefault: true, hasKey: false,
      body: html`<p>Delete <strong>${p.name}</strong> (${p.environment}) and its saved credentials from this server?
        ${dns ? 'DNS records stay unchanged.' : 'The issuer stays unchanged.'} History is kept. Only unused profiles can be deleted.</p>
        <div class="field"><label for="delete-profile-name">Type ${p.name} to confirm</label>
          <input id="delete-profile-name" autocomplete="off" spellcheck="false" aria-required="true"></div>`,
      request(root) {
        const field = $('#delete-profile-name', root);
        if (field.value !== p.name) {
          field.focus();
          throw new api.ApiError('Type the profile name exactly as shown.');
        }
        return [dns ? 'deleteDnsProfile' : 'deleteCaProfile', { params: { id: p.id }, body: { confirmName: field.value } }];
      },
      done: 'Profile deleted.', after: () => V.app.reload(),
    });
  });

  // ---- certificate authorities ----------------------------------------------------------------
  // The CAs on offer, and what each asks for, come from the server (/ca-catalogue); the console knows
  // no CA by name. External Account Binding (EAB) is the key ID and HMAC key some CAs want before they
  // register an account.
  const caEntry = (entries, id) => entries.find((e) => e.id === id);
  const eabFields = (required, help) => [
    { name: 'eabKid', label: 'EAB key ID', type: 'text', required, hint: help },
    { name: 'eabHmacKey', label: 'EAB HMAC key', type: 'secret', required, hint: 'Stored encrypted, shown to nobody, and cannot be read back.' },
  ];
  const testCAHelp = 'Reads the directory over HTTPS without registering an account or ordering a certificate. No approval is needed, including in production.';
  const testCAField = { name: 'testAfterSave', label: 'Test the directory after saving', type: 'checkbox', hint: testCAHelp };
  const directoryResult = (r) => {
    const advice = {
      ok: 'The server certificate is trusted and the ACME directory is readable. Issuance and renewal still need a separate check.',
      blocked: 'The server blocked this address. Check the directory URL, the environment’s address rules and any private directory pin.',
      untrusted: 'The CA answered, but its HTTPS certificate failed verification. Check the host name, server roots and clock.',
      unreachable: 'The server could not complete the HTTPS request. Check the host name, port and network path.',
      invalid_directory: 'HTTPS is trusted, but the response is not a usable ACME directory. Check the exact URL. Redirects are disabled.',
      rate_limited: 'The CA asked the server to wait. Try again later.',
    };
    return html`<div role="status">${r.result === 'ok' ? chip('success', 'Directory reached') : chip('error', 'Directory test failed')}
      <p>${advice[r.result] || 'Check the directory settings and try again.'}</p>
      <p>${r.accountRegistered ? 'VERNIMP has a registration record for this CA.' : 'VERNIMP has no registration record for this CA.'} The test did not sign in.</p></div>`;
  };

  V.actions.register('test-ca', (el) => {
    if (!profileAdmin()) return;
    return V.pieces.confirmAction({
      heading: `Test ${el.dataset.name}`, body: html`<p>${testCAHelp}</p>`,
      confirm: 'Test directory', tone: 'primary', hasKey: false,
      request: () => ['testCaProfile', { params: { id: el.dataset.id } }],
      showResult: directoryResult,
    });
  });

  // Saving and testing are separate requests. Never offer to repeat the save
  // if only the subsequent read failed.
  async function checkSavedCA(host, id, finish) {
    if (!host.isConnected) return;
    put(host, html`<p role="status">Profile saved. Reading the ACME directory…</p>`);
    const editor = V.ui.activeEditor();
    if (editor?.root.contains(host)) editor.dirty = false;
    let message, passed = false;
    try {
      const result = await api.call('testCaProfile', { params: { id } });
      passed = result.result === 'ok';
      message = directoryResult(result);
    } catch (error) {
      message = html`<p role="alert">Directory test incomplete. ${V.forms.explain(error, { write: false })}</p>`;
    }
    if (!host.isConnected || V.app.expired) return;
    put(host, html`<div class="approval-result"><h3>Profile saved</h3>${message}
      ${!passed && html`<p>Review the saved profile in Settings → Certificate authorities before issuing a certificate.</p>`}
      <div class="dialog-footer"><button type="button" class="primary" data-ca-done>Done</button></div></div>`);
    const done = $('[data-ca-done]', host);
    done.onclick = () => finish(passed);
    done.focus();
  }

  V.actions.register('edit-ca', (el) => {
    if (!profileAdmin()) return;
    const { caProfiles, entries } = V.current.data;
    const p = caProfiles.find((item) => item.id === el.dataset.id && item.source === 'acme');
    const edit = p?.acmeEdit;
    if (!edit) return;
    const fixed = !!caEntry(entries, p.catalogueId)?.directoryUrl;
    const roots = (name, label) => ({ name, label, type: 'textarea', mono: true, rows: 4, value: edit[name], required: !!p.privateDirectory,
      hint: p.privateDirectory ? 'Required for a private directory. Paste public PEM certificates only.' : 'Paste public PEM certificates only. Clear this field to use system trust.' });
    settingsDialog({
      id: 'edit-ca', heading: `Edit ${p.name}`, submit: 'Save profile', done: 'CA profile saved.',
      intro: `This ${p.environment} profile applies to every certificate that uses it. Trust and address changes require a review of pending work and approvals.`,
      fields: [
        { name: 'contactEmail', label: 'Contact email', type: 'text', inputType: 'email', value: p.contactEmail,
          hint: p.accountRegistered ? 'Saving changes the local contact only. Update the registered contact at the CA separately.' : 'Used for new account registration.' },
        { name: 'directoryUrl', label: 'ACME directory URL', type: 'text', inputType: 'url', required: true,
          value: p.directoryUrl, readOnly: fixed || edit.directoryLocked,
          hint: fixed ? 'This catalogue entry fixes the directory.' : edit.directoryLocked ? 'An account key, credential or order locks this directory. Use a separate profile to change it.' : 'Keep the same environment and private directory policy.' },
        ...(p.environment === 'lab' ? [{ name: 'allowLoopback', type: 'checkbox', label: 'Allow this CA at a loopback address', value: p.allowLoopback }] : []),
        roots('tlsRootsPem', 'Roots for the CA’s HTTPS server'),
        roots('issuerRootsPem', 'Roots for issued certificates'),
        testCAField,
      ],
      request: (v) => api.call('updateCaProfile', { params: { id: p.id }, body: {
        revision: edit.revision, directoryUrl: v.directoryUrl, contactEmail: v.contactEmail || '',
        tlsRootsPem: v.tlsRootsPem, issuerRootsPem: v.issuerRootsPem, allowLoopback: !!v.allowLoopback,
      } }),
      afterSave: (host, v, finish) => v.testAfterSave ? checkSavedCA(host, p.id, finish) : finish(),
    });
  });

  const caActions = (p, entry) => {
    // A reset cannot help a refused EAB credential: only another credential can.
    const reset = !p.eabRejected && (p.status !== 'ok' || p.abandonedOrders > 0);
    // Once the CA has an account the credential has done its work.
    // A private directory can require EAB even when its preset normally does not.
    const fixedWithoutEAB = entry?.directoryUrl && entry.eab === 'none';
    const eab = !p.accountRegistered && !fixedWithoutEAB && (p.eabConfigured || entry?.eab === 'required' || p.status === 'credential_rejected');
    const remove = !p.accountRegistered && !p.abandonedOrders && removeProfile(p, 'ca');
    return html`<div class="row-actions">
      ${profileAdmin() && p.source === 'acme' && button('Test…', { action: 'test-ca', data: { id: p.id, name: p.name } })}
      ${profileAdmin() && p.acmeEdit && button('Edit…', { action: 'edit-ca', data: { id: p.id } })}
      ${V.templates.templateButton(p)}
      ${V.caReissue?.button(p)}
      ${eab && button(p.eabConfigured ? 'Replace EAB credential…' : 'Add EAB credential…', { action: 'set-ca-eab', data: { id: p.id, name: p.name, help: entry?.eabHelp || '' }, allowed: may('manage'), reason: roleReason('manage') })}
      ${reset && button('Reset…', { action: 'reset-ca', data: { id: p.id, name: p.name }, allowed: may('manage'), reason: roleReason('manage') })}
      ${remove}
    </div>`;
  };

  // An old job may outlive its profile. Never point to a different row in its place.
  function profileNote(profiles, id) {
    if (!id) return '';
    const profile = profiles.find(p => p.id === id);
    return html`<p class="notice" role="status">${profile
      ? html`Showing <strong>${profile.name}</strong> first.`
      : 'The linked profile is no longer available. Review the current profiles below.'}</p>`;
  }
  const profileFirst = (profiles, id) => id ? [...profiles].sort((a, b) => Number(b.id === id) - Number(a.id === id)) : profiles;

  const caSpec = (cells) => {
    const type = (p) => p.source === 'vernimp' ? 'VERNIMP CA' : p.adcs ? 'Microsoft AD CS' : p.source === 'manual' ? 'Signed by an external CA' : p.directoryUrl;
    const columns = [['name', 'Name', (p) => p.name], ['type', 'Type and directory', type], ['environment', 'Environment', (p) => V.ui.ENVIRONMENTS[p.environment]], ['state', 'State'], ['actions', '']];
    return {
      caption: 'Certificate authorities', noun: 'certificate authorities', placeholder: 'Search name or directory', quiet: true,
      search: (p) => [p.name, type(p), p.contactEmail, p.adcs?.caConfig, p.adcs?.template], filters: [V.tables.environmentFilter],
      columns: columns.map(([id, label, value], at) => ({ id, label, value, fit: at > 1, locked: at === 0 || at === 4, cell: (p) => cells(p)[at] })),
    };
  };

  views['settings-ca'] = {
    section: 'settings',
    title: 'Certificate authorities',
    load: async () => ({ ...(await load('caProfiles')), ...(await load('caCatalogue')) }),
    render({ caProfiles, entries }, { profile } = {}) {
      const actions = html`${addButton('Add an ACME CA', '#settings/ca/new', caProfiles.length)}
        ${may('manage') && linkButton('Add Microsoft AD CS', '#settings/ca/adcs/new')}
        ${may('manage') && linkButton('Create VERNIMP CA', '#settings/ca/vernimp/new')}
        ${V.issuanceSettingsButton()}`;
      return html`${settingsTitle('ca', 'The services that sign certificates. A registered ACME account still needs an issuance and renewal test.', actions)}
        ${profileNote(caProfiles, profile)}
        ${panel('Certificate authorities', caProfiles.length
          ? V.tables.list('ca-profile', profileFirst(caProfiles, profile), caSpec((p) => p.source === 'vernimp' ? [
                html`<a href="${V.issuingCA.href(p.id)}"><strong>${p.name}</strong></a>`,
                'VERNIMP CA',
                environment(p.environment),
                'See CA details',
                html`<div class="row-actions">${V.templates.templateButton(p)}${V.caReissue?.button(p)}</div>`,
              ] : p.adcs ? [
                html`<strong>${p.name}</strong>`,
                html`Microsoft AD CS<small><code class="break">${p.adcs.caConfig}</code> · ${p.adcs.template}</small>`,
                environment(p.environment),
                html`Windows agent<small>${p.adcs.allowClientAuth
                  ? 'Server authentication required, client authentication allowed'
                  : 'Server authentication only'}</small>`,
                html`<div class="row-actions">${V.templates.templateButton(p)}${V.caReissue?.button(p)}${may('manage') && linkButton('Edit', `#settings/ca/adcs/${p.id}`)}${removeProfile(p, 'ca')}</div>`,
              ] : p.source === 'manual' ? [
                html`<strong>${p.name}</strong>`,
                'Signed by an external CA',
                environment(p.environment),
                'Manual CSR',
                '',
              ] : [
                html`<strong>${p.name}</strong><small>${p.contactEmail}</small>`,
                html`<code class="break">${p.directoryUrl}</code>${p.privateDirectory && html`<small>Private ACME · address restricted by the server</small>`}${p.catalogueId && html`<small>${caEntry(entries, p.catalogueId)?.name || p.catalogueId}</small>`}${p.eabConfigured && html`<small>EAB credential stored${p.eabKid && html`, key ID <code class="break">${p.eabKid}</code>`}</small>`}${p.allowLoopback && html`<small>Loopback addresses are allowed (lab).</small>`}`,
                environment(p.environment),
                html`${statusChip(p, p.accountRegistered ? ['success', 'Account registered'] : ['neutral', 'Configured'])}${p.abandonedOrders > 0 && html`<small>${p.abandonedOrders} order${p.abandonedOrders === 1 ? '' : 's'} abandoned</small>`}`,
                caActions(p, caEntry(entries, p.catalogueId)),
              ]))
          : empty('No CA yet', 'A certificate authority signs your certificates. Start with a staging CA.', addButton('Add an ACME CA', '#settings/ca/new')), { count: caProfiles.length })}
        <details class="destination">
          <summary>Choosing a CA for machine TLS certificates</summary>
          <p>Open a VERNIMP CA to check its client authentication policy and ACME enrollment profiles.
            For a dedicated staging CA, choose <strong>TLS client</strong> under <strong>Issued certificate use</strong> and limit the allowed DNS names.</p>
          <p>Microsoft AD CS always requires server authentication here. The template determines whether a certificate also includes client authentication.
            Devices that request certificates themselves use a <a href="#settings/scep">SCEP or EST profile</a>.</p>
        </details>`;
    },
  };

  views['settings-ca-new'] = {
    base: '#settings/ca',
    title: 'New certificate authority',
    description: 'Choose an ACME directory. Use staging to test issuance before adding a production CA.',
    wide: true,
    load: (_route, { entries }) => ({ entries }),
    bind(root, { entries }, _route, { host = $('#form-host', root), labelledBy, onSaved, onCancel } = {}) {
      if (!host) return;
      const labelOf = (entry) => entry.id === 'other' ? 'Another ACME CA (enter the details)' : entry.name;
      const docs = (chosen) => chosen.docsUrl && html`<a href="${chosen.docsUrl}" target="_blank" rel="noreferrer">${chosen.id === 'other' ? 'ACME documentation' : `${chosen.name} documentation`}</a>`;
      const form = V.forms.mount(host, {
        id: 'ca-form',
        labelledBy,
        submit: 'Add certificate authority',
        onCancel,
        columns: !!onCancel,
        summary: onCancel && html`<h3>About this CA</h3><div data-ca-summary></div>`,
        clearSecrets: true,
        redrawOn: ['catalogueId'],
        discardSecretsOn: ['catalogueId'],
        fields: (values) => {
          const chosen = caEntry(entries, values.catalogueId);
          const known = chosen?.directoryUrl;
          const eab = ['required', 'optional'].includes(chosen?.eab);
          return [
          { name: 'catalogueId', label: 'Start from', flag: false, type: 'select', placeholder: 'Choose a CA…', options: entries.map((e) => ({ value: e.id, label: labelOf(e) })),
            hint: !onCancel && chosen && html`${chosen.notes} ${docs(chosen)}` },
          { name: 'name', label: 'Name', type: 'text', required: true, hint: '1 to 64 letters, digits, spaces, dots, hyphens or underscores, starting with a letter or digit.' },
          { name: 'directoryUrl', column: 'right', section: eab && chosen.id !== 'other' ? `Credentials from ${chosen.name}` : 'Directory settings', label: 'ACME directory URL', type: 'text', inputType: 'url', required: true,
            value: known || values.directoryUrl, derivedValue: true, readOnly: !!known,
            hint: known ? 'For a different directory, choose “Another ACME CA” under Start from.' : chosen?.eabHelp,
            validate: (v) => (/^https:\/\/[^\s/]+\S*$/i.test(v) ? '' : 'Enter an https:// address.') },
          ...(eab ? eabFields(chosen.eab === 'required', known ? chosen.eabHelp : '').map((field) => ({ ...field, column: 'right' })) : []),
          { name: 'contactEmail', label: 'Contact email', type: 'text', inputType: 'email', required: true, hint: 'The CA writes here about expiring certificates and problems.', validate: (v) => (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v) ? '' : 'Enter an email address.') },
          chosen?.environment === 'production' ? { name: 'environment', label: 'Environment', type: 'display', flag: false, derivedValue: true, value: 'Production' }
            : V.settingsFields.environment('', { derived: true }),
          { name: 'tlsRootsPem', label: 'Roots that vouch for the CA’s own server', type: 'textarea', advanced: true, mono: true, rows: 3, hint: 'For a private directory, enter the PEM roots that verify its HTTPS server here. The server owner must allow the exact URL and IP in private_acme_directories. Public directories can use system trust.' },
          { name: 'issuerRootsPem', label: 'Roots that issue the certificates', type: 'textarea', advanced: true, mono: true, rows: 3, hint: 'For a private directory, enter the PEM roots that verify the issued certificates here. Fill both fields even if they use the same root. Public issuers can use system trust.' },
          testCAField,
          { name: 'allowLoopback', label: 'Allow this CA at a loopback address (lab only)', type: 'checkbox', showWhen: (v) => v.environment === 'lab', hint: 'For a CA running on this same computer. Never for a real CA.' },
          ];
        },
        onChange(v, name, editorForm) {
          if (name !== 'catalogueId') return;
          editorForm.redraw({ directoryUrl: caEntry(entries, v.catalogueId)?.directoryUrl || '', eabKid: '', environment: '' });
          $('#ca-form-catalogueId', host).focus();
        },
        async onSubmit(v, { keyFor }) {
          const env = caEntry(entries, v.catalogueId)?.environment === 'production' ? 'production' : v.environment;
          const body = { name: v.name, directoryUrl: v.directoryUrl, contactEmail: v.contactEmail, ...(env ? { environment: env } : {}), tlsRootsPem: v.tlsRootsPem || '', issuerRootsPem: v.issuerRootsPem || '', allowLoopback: !!v.allowLoopback,
            ...(v.catalogueId ? { catalogueId: v.catalogueId } : {}), ...(v.eabKid || v.eabHmacKey ? { eabKid: v.eabKid || '', eabHmacKey: v.eabHmacKey || '' } : {}) };
          return api.call('createCaProfile', { body, idempotencyKey: keyFor(body) });
        },
        onSuccess(result, values, submitter) {
          const finish = (passed = true) => {
            if (onSaved) return onSaved(result, passed ? submitter : null);
            location.hash = '#settings/ca';
          };
          if (values.testAfterSave) return checkSavedCA(host, result.id, finish);
          V.forms.created(result, 'CA added.');
          return finish();
        },
      });
      const drawSummary = () => {
        const summary = $('[data-ca-summary]', host);
        if (!summary) return;
        const chosen = caEntry(entries, form.values().catalogueId);
        put(summary, chosen ? html`<p><strong>${chosen.name}</strong>${chosen.environment && html` ${environment(chosen.environment)}`}</p>
          ${chosen.notes && html`<p>${chosen.notes}</p>`}
          ${docs(chosen)}`
          : html`<p>Choose an entry for its setup notes, or enter your own directory URL.</p>`);
      };
      host.addEventListener('change', drawSummary);
      drawSummary();
    },
  };

  views['settings-ca-adcs'] = {
    section: 'settings',
    parent: ['settings/ca', 'Settings'],
    title: ({ profile }) => profile ? 'Edit Microsoft AD CS' : 'Add Microsoft AD CS',
    form: true,
    async load({ id }) {
      const [{ caProfiles }, { hosts }] = await Promise.all([load('caProfiles'), load('hosts')]);
      return { hosts, profile: id ? caProfiles.find((p) => p.id === id && p.adcs) : null };
    },
    render({ profile }, { id } = {}) {
      if (!may('manage')) return noAccess('Microsoft AD CS');
      if (id && !profile) return title('AD CS profile unavailable');
      return html`${title(profile ? 'Edit Microsoft AD CS' : 'Add Microsoft AD CS')}<div id="form-host"></div>`;
    },
    bind(root, { hosts = [], profile = null } = {}, _route, { host = $('#form-host', root), labelledBy, onSaved } = {}) {
      if (!host) return;
      const active = hosts.filter((h) => h.state === 'active' && h.mode === 'deliver' &&
        h.agent_version && !h.linux && h.connection_profile_id && Date.parse(h.not_after) > V.ui.clock.now());
      if (!active.length) {
        put(host, html`<p>Enroll a domain-joined Windows agent, enable delivery and wait for its first check-in.</p>
          <div class="actions">${linkButton('Open Hosts', '#hosts')}${_route?.resume && linkButton('Back to certificate setup', _route.resume)}</div>`);
        return;
      }
      const settings = profile?.adcs || {};
      V.forms.mount(host, {
        id: 'adcs-form', labelledBy, submit: profile ? 'Save changes' : 'Add CA',
        cancel: !onSaved && { href: _route?.resume || '#settings/ca' },
        fields: [
          { name: 'name', label: 'Name', type: 'text', required: true, value: profile?.name },
          V.settingsFields.environment(profile?.environment),
          { name: 'hostId', label: 'Enrolled Windows agent', type: 'select', required: true,
            value: profile ? (active.some(h => h.id === settings.hostId) ? settings.hostId : '') : (active.length === 1 ? active[0].id : ''),
            validate: (id, values) => values.environment !== 'production' && active.find(h => h.id === id)?.environment !== values.environment
              ? 'Choose an agent in the same environment as this CA.' : '',
            options: active.map((h) => ({ value: h.id, label: `${h.hostname} (${h.environment})` })),
            hint: 'Only Windows agents with delivery enabled appear here. The computer account needs permission to enroll on the template.' },
          { name: 'caConfig', label: 'CA configuration', type: 'text', required: true, value: settings.caConfig, placeholder: 'ca.example.net\\Example Issuing CA' },
          { name: 'template', label: 'Template name', type: 'text', required: true, value: settings.template, hint: 'Use the template’s internal name.' },
          { name: 'allowedNames', label: 'Allowed DNS names', type: 'list', rows: 3, value: settings.allowedNames || [], hint: 'One exact name per line. Enter a wildcard explicitly to allow it.' },
          { name: 'allowedSuffixes', label: 'Allowed DNS suffixes', type: 'list', rows: 3, value: settings.allowedSuffixes || [], hint: 'One suffix per line. A suffix allows its subdomains. Enter the suffix itself under Allowed DNS names to allow it too.' },
          { name: 'renewalDays', label: 'Template renewal period in days', type: 'number', min: 0, max: 3650, value: settings.renewalDays || 0, hint: 'Use 0 for timing based on the issued certificate lifetime.' },
          { name: 'allowClientAuth', label: 'Allow client authentication', type: 'checkbox', value: !!settings.allowClientAuth,
            hint: 'Enable only for a dedicated template when these certificates must also authenticate as clients.' },
          { name: 'issuerRootsPem', label: 'Trust anchors (PEM)', type: 'textarea', mono: true, rows: 5, required: true, value: profile?.issuerRootsPem },
        ],
        onSubmit(v, { keyFor }) {
          const body = { ...v, renewalDays: v.renewalDays || 0 };
          return profile ? api.call('updateAdcsProfile', { params: { id: profile.id }, body })
            : api.call('createAdcsProfile', { body, idempotencyKey: keyFor(body) });
        },
        onSuccess(result, _values, submitter) {
          toast(profile ? 'CA profile saved.' : 'CA added.');
          if (onSaved) return onSaved(result, submitter);
          location.hash = _route?.resume || '#settings/ca';
        },
      });
    },
  };

  V.actions.register('reset-ca', (el) =>
    V.pieces.confirmAction({
      heading: `Reset ${el.dataset.name}`,
      body: html`<p>Marks the CA as working again and lets VERNIMP use it. Do this <strong>after</strong> you have dealt with the cause: a rejected account, a rate limit, or an order that was abandoned. This keeps the same account key. It orders nothing by itself.</p>`,
      confirm: 'Reset',
      tone: 'danger',
      done: 'The CA can be used again.',
      request: () => ['resetCaProfile', { params: { id: el.dataset.id } }],
      after: () => V.app.reload(),
      hasKey: false,
    }),
  );

  V.actions.register('set-ca-eab', (el) =>
    settingsDialog({
      heading: `EAB credential of ${el.dataset.name}`,
      intro: 'The CA gives a key ID and an HMAC key. They are used once, to register the account. Anything stored before is discarded.',
      fields: eabFields(true, el.dataset.help || 'You find both in your account at the CA.'),
      submit: 'Save credential',
      done: 'The EAB credential was stored. Retry the work that stopped, or issue the certificate: the account is registered then.',
      request: (v) => api.call('setCaEab', { params: { id: el.dataset.id }, body: { eabKid: v.eabKid, eabHmacKey: v.eabHmacKey } }),
    }),
  );

  // ---- DNS providers --------------------------------------------------------------------------
  // The kinds of provider, and the fields each one needs, come from the server (/dns-providers); the
  // console knows no provider by name. A provider that works only against a lab server says so there.
  const providerName = (catalogue, id) => catalogue.find((x) => x.id === id)?.displayName || id;
  const dnsTestHelp = 'Test this DNS profile by issuing a certificate with a test CA.';

  // Test is the everyday action; replacing a credential is rare and waits behind More, unless the
  // provider refused the stored credential, when replacing it is the next step.
  const dnsRowActions = (p, provider) => {
    if (!may('manage')) return '';
    const replace = button('Replace credential…', { action: 'replace-dns', data: { id: p.id, name: p.name } });
    const edits = profileAdmin() && html`${button(p.challenge ? 'Edit names…' : provider?.singleZone ? 'Edit zone…' : 'Edit zones…', { action: 'edit-dns-zones', data: { id: p.id } })}${removeProfile(p, 'dns')}`;
    if (provider?.journaledOnly) return edits ? rowMenu(`dns-actions-${p.id}`, p.name, replace, edits) : replace;
    const test = button('Test…', { action: 'test-dns', data: { id: p.id, name: p.name, zones: p.zones.join(' '), challenge: p.challenge || '' } });
    if (p.challenge) return edits ? rowMenu(`dns-actions-${p.id}`, p.name, test, edits) : test;
    if (p.testCleanup && profileAdmin()) {
      const review = button('Review cleanup…', { action: 'review-dns-cleanup', data: { id: p.id } });
      return rowMenu(`dns-actions-${p.id}`, p.name, review, html`${replace}${test}`);
    }
    const replaceFirst = p.status === 'credential_rejected';
    return rowMenu(`dns-actions-${p.id}`, p.name, replaceFirst ? replace : test, html`${replaceFirst ? test : replace}${edits}`);
  };

  views['settings-dns'] = {
    section: 'settings',
    title: 'DNS providers',
    load: async () => {
      const [{ dnsProfiles }, { providers }] = await Promise.all([load('dnsProfiles'), load('dnsProviders')]);
      return { dnsProfiles, providers };
    },
    render({ dnsProfiles, providers }, { profile } = {}) {
      const actions = html`${addButton('Add a DNS provider', '#settings/dns/new', dnsProfiles.length)}${V.issuanceSettingsButton()}`;
      return html`${settingsTitle('dns', 'How VERNIMP proves to an ACME CA that you control a name: with a temporary DNS record, or with an answer from this server.', actions)}
        ${profileNote(dnsProfiles, profile)}
        ${panel('DNS providers', dnsProfiles.length
          ? V.tables.list('dns-profile', profileFirst(dnsProfiles, profile), {
              caption: 'DNS providers', noun: 'DNS providers', placeholder: 'Search name, provider or zone', quiet: true,
              search: (p) => [p.name, providerName(providers, p.provider), p.zones],
              filters: [V.tables.environmentFilter],
              columns: [
                { id: 'name', label: 'Name', locked: true, value: (p) => p.name, cell: (p) => html`<strong>${p.name}</strong>` },
                { id: 'provider', label: 'Provider', value: (p) => providerName(providers, p.provider), cell: (p) => html`${providerName(providers, p.provider)}${providers.find((x) => x.id === p.provider)?.labOnly && html`<small>Lab only</small>`}${providers.find((x) => x.id === p.provider)?.journaledOnly && html`<small>${dnsTestHelp}</small>`}` },
                { id: 'zones', label: 'Zones or names', value: (p) => p.zones[0], cell: (p) => p.zones.join(', ') },
                V.tables.environmentColumn(),
                { id: 'state', label: 'State', fit: true, cell: (p) => html`${p.testCleanup && chip('warning', 'Check test record')}${(!p.testCleanup || p.status !== 'ok') && statusChip(p, ['neutral', 'Configured'])}` },
                { id: 'actions', label: '', locked: true, cell: (p) => html`<div class="row-actions">${dnsRowActions(p, providers.find((x) => x.id === p.provider))}</div>` },
              ],
            })
          : empty('No DNS provider yet', 'ACME uses a DNS provider to verify names. AD CS and the built-in CA can issue without one.', addButton('Add a DNS provider', '#settings/dns/new')), { count: dnsProfiles.length })}`;
    },
  };

  const credentialName = (field) => `credential_${field}`;
  function dnsFields(chosen) {
    return (chosen?.fields || []).map((f) => chosen.id === 'acme-dns' && f.name === 'accounts' ? ({
      name: credentialName(f.name), label: 'acme-dns registrations', type: 'accountRows', required: true,
      hint: 'Use one registration for example.org and *.example.org. Create the CNAME shown for each registration. The two most recent TXT values stay until replaced.',
    }) : ({
      name: credentialName(f.name),
      label: f.description || f.name,
      type: f.choices ? 'select' : f.number ? 'number' : f.multiline ? (f.secret ? 'secretText' : 'textarea') : (f.secret ? 'secret' : 'text'),
      options: f.choices,
      value: f.default,
      min: f.number?.min,
      max: f.number?.max,
      showWhen: f.showWhen && ((v) => {
        const controlling = chosen.fields.find((field) => field.name === f.showWhen.field);
        return (v[credentialName(f.showWhen.field)] ?? controlling?.default) === f.showWhen.value;
      }),
      required: f.required || Boolean(f.showWhen || f.number),
      hint: f.choices?.length === 0 ? f.emptyHint : [f.hint, f.secret && 'Stored encrypted. You can replace it after saving.'].filter(Boolean).join(' '),
    }));
  }

  function dnsCredential(chosen, v) {
    const credential = {};
    for (const f of chosen?.fields || []) {
      const value = v[credentialName(f.name)];
      if (Array.isArray(value)) credential[f.name] = Object.fromEntries(value.map(({ domain, ...registration }) => [domain, registration]));
      else if (value === 0 || value) credential[f.name] = value;
    }
    return credential;
  }

  // Keep the API's array shape even when the provider takes a single zone.
  const singleZoneField = (value) => ({
    name: 'zones', label: 'Zone', type: 'text', required: true, value,
    hint: 'Enter one zone, such as example.org. Use a separate profile for each zone. The server decides the environment from the zone.',
    validate: (zone) => /[\s,;]/.test(zone) ? 'Enter exactly one zone.' : '',
  });
  const namesField = (value) => ({
    name: 'zones', label: 'Names', type: 'list', required: true, rows: 3, value,
    hint: 'One name per line, for example www.example.net. Each entry also covers the names below it. The server decides the environment from the names: staging when each one is in a staging zone, production otherwise.',
    validate: (names) => names.some((name) => name.startsWith('*')) ? 'Enter names without *. A wildcard needs a DNS provider.' : '',
  });
  const sentence = (text) => text ? text[0].toUpperCase() + text.slice(1) + '.' : '';
  const zoneList = (zones) => Array.isArray(zones) ? zones : [zones];

  views['settings-dns-new'] = {
    base: '#settings/dns',
    title: 'New DNS provider',
    description: 'Give VERNIMP a credential that can manage challenge records in the zones you list, or let this server answer the CA itself.',
    load: (_route, { providers }) => ({ providers }),
    unavailable: ({ providers }) => !providers.length && html`<p>This server offers no DNS provider.</p>`,
    bind(root, { providers }, _route, { host = $('#form-host', root), labelledBy, onSaved, onCancel } = {}) {
      if (!host) return;
      V.forms.mount(host, {
        id: 'dns-form',
        labelledBy,
        submit: 'Add DNS provider',
        onCancel,
        clearSecrets: true,
        redrawOn: ['provider'],
        discardSecretsOn: ['provider'],
        fields: (values) => {
          const chosen = providers.find((x) => x.id === values.provider);
          return [
            { name: 'name', label: 'Name', type: 'text', required: true, hint: '1 to 64 letters, digits, spaces, dots, hyphens or underscores, starting with a letter or digit.' },
            { name: 'provider', label: 'Provider', type: 'picker', required: true, placeholder: 'Choose a provider…', search: 'Search providers', noun: 'provider', value: providers.length === 1 ? providers[0].id : '',
              validate: (id) => sentence(providers.find((x) => x.id === id)?.problem),
              options: providers.map((x) => ({ value: x.id, label: x.labOnly ? `${x.displayName} (lab only)` : x.displayName, group: x.common ? 'Most used' : 'All other providers' })),
              hint: [chosen?.labOnly ? 'This provider works only against a server in the lab, so what you add here is a lab provider.'
                : [sentence(chosen?.problem), chosen?.help].filter(Boolean).join(' ') || 'What VERNIMP asks for below depends on the provider.', chosen?.tested].filter(Boolean).join(' ') },
            chosen?.challenge ? namesField() : chosen?.singleZone ? singleZoneField() : { name: 'zones', label: 'Zones', type: 'list', required: true, rows: 3, hint: chosen?.labOnly
                ? 'One zone per line, for example example.net. Only names inside these zones can be proven with this provider.'
                : 'One zone per line, for example example.net. Only names inside these zones can be proven with this provider. The server decides the environment from the zones: staging when every zone is one the server lists as a staging zone, production otherwise. In production nothing is ordered, delivered or changed until an administrator has named it in an approval.' },
            ...dnsFields(chosen),
            { name: 'allowLoopback', label: 'Allow this provider at a loopback address (lab only)', type: 'checkbox', showWhen: (v) => !!providers.find((x) => x.id === v.provider)?.labOnly, hint: 'For a DNS server running on this same computer.' },
          ];
        },
        async onSubmit(v, { keyFor }) {
          const chosen = providers.find((x) => x.id === v.provider);
          const credential = dnsCredential(chosen, v);
          const body = { name: v.name, provider: v.provider, zones: zoneList(v.zones), credential, allowLoopback: !!v.allowLoopback };
          try {
            return await api.call('createDnsProfile', { body, idempotencyKey: keyFor(body) });
          } catch (error) {
            if (/name must be 1 to 64/.test(error.message)) error.field = 'name';
            throw error;
          }
        },
        onSuccess(result, _values, submitter) {
          V.forms.created(result, result?.environment ? `DNS provider added. The server treats it as ${(V.ui.ENVIRONMENTS[result.environment] || result.environment).toLowerCase()}.` : 'DNS provider added.');
          if (onSaved) return onSaved(result, submitter);
          else location.hash = '#settings/dns';
        },
      });
    },
  };

  V.actions.register('review-dns-cleanup', (el) => {
    if (!profileAdmin()) return;
    const p = V.current.data.dnsProfiles.find((profile) => profile.id === el.dataset.id);
    if (!p?.testCleanup) return toast('Refresh DNS providers to check the latest result.');
    const { record, value, marker } = p.testCleanup;
    return V.pieces.confirmAction({
      heading: `Review cleanup for ${p.name}`, confirm: 'Record check', tone: 'primary', hasKey: false,
      body: html`<p>Check this TXT record at the DNS provider (${p.environment}). Zone edits and deletion are paused until cleanup is confirmed.</p>
        <p><strong>Record</strong><br><code class="break">${record}</code></p>
        <p><strong>Test value</strong><br><code class="break">${value}</code></p>
        ${marker ? html`<p><strong>Marker</strong><br><code class="break">${marker}</code></p>
          <p>Wait for pending changes to settle. Have an authorized DNS administrator verify ownership and remove only the two values shown. If either is missing, check the change history first. Keep all other values.</p>`
          : html`<p>If it’s still there, have an authorized DNS administrator remove only this value. Leave other values in place.</p>`}
        <p>Recording your check adds an entry to History. DNS stays unchanged.</p>`,
      acknowledge: marker ? 'I checked the provider after changes settled. Both the test value and marker are absent.'
        : 'I checked the provider and this test value is absent.',
      request: (root) => ['acknowledgeDnsTestCleanup', { params: { id: p.id }, body: {
        record, value, ...(marker ? { marker } : {}), confirmedAbsent: $('#acknowledge', root).checked,
      } }],
      done: 'Cleanup check recorded.', after: () => V.app.reload(),
    });
  });

  V.actions.register('edit-dns-zones', (el) => {
    if (!profileAdmin()) return;
    const p = V.current.data.dnsProfiles.find((profile) => profile.id === el.dataset.id);
    if (!p) return;
    const single = V.current.data.providers?.find((provider) => provider.id === p.provider)?.singleZone;
    settingsDialog({
      id: 'edit-dns-zones', heading: `Edit ${p.challenge ? 'names' : single ? 'zone' : 'zones'} for ${p.name}`,
      intro: p.challenge ? `Only unused profiles can change names. This profile must stay in ${p.environment}.`
        : `Only unused profiles can change zones. This profile must stay in ${p.environment}. Saving keeps the stored credential. No DNS records change.`,
      fields: [p.challenge ? namesField(p.zones) : single ? singleZoneField(p.zones[0]) : { name: 'zones', label: 'Zones', type: 'list', value: p.zones, rows: 4, required: true,
        hint: 'Enter one zone per line, such as example.org. The credential can be used for names in these zones. For a different environment, add a separate profile.' }],
      submit: p.challenge ? 'Save names' : single ? 'Save zone' : 'Save zones', done: 'DNS profile saved. Check the DNS plan before issuing a certificate.',
      request: (v) => api.call('setDnsZones', { params: { id: p.id }, body: { expectedZones: p.zones, zones: zoneList(v.zones) } }),
    });
  });

  V.actions.register('replace-dns', (el) => {
    if (!may('manage')) return;
    const { dnsProfiles, providers } = V.current.data;
    const profile = dnsProfiles.find((p) => p.id === el.dataset.id);
    const provider = providers.find((p) => p.id === profile?.provider);
    if (!profile || !provider?.fields?.length) return toast('Provider settings unavailable. Refresh DNS providers and try again.');
    settingsDialog({
      heading: `Replace credential for ${profile.name}`,
      intro: `${provider.displayName} · ${profile.zones.join(', ')}. Enter all credential settings again. Saving replaces the stored settings for every certificate using this profile.`,
      fields: dnsFields(provider),
      submit: 'Replace credential',
      done: 'Credential replaced. Check the DNS profile before the next renewal.',
      request: (v) => api.call('setDnsCredential', { params: { id: profile.id }, body: { credential: dnsCredential(provider, v) } }),
    });
  });

  // Use the same result in the dialog and in the setup guide. A write
  // can succeed before the name servers have answered.
  V.dnsTestStatus = (result) => {
    const step = (name) => result.steps.find((s) => s.name === name);
    if (step('check credential')?.ok === false) return html`${step('remove record')?.ok === false && chip('error', 'Cleanup incomplete')}${chip('warning', 'Credential changed')}`;
    if (result.cleanupPending) return chip('error', 'Cleanup incomplete');
    if (!result.ok) return chip('error', 'Test failed');
    if (step('reach name')) return chip('success', 'Test passed');
    const lookup = step('look for record');
    const visibility = !lookup || /^not checked:/.test(lookup.detail) ? 'Visibility unchecked'
      : !lookup.ok ? 'Not observed during test' : '';
    const retained = /^not removed:/.test(step('remove record')?.detail);
    return html`${visibility ? chip('info', visibility) : chip('success', 'Test passed')}${retained && chip('neutral', 'Record retained')}`;
  };

  /** Writes one TXT record in the zone and takes it away again, and shows each step. A production profile asks for an approval. */
  V.actions.register('test-dns', (el) => {
    const zones = (el.dataset.zones || '').split(' ').filter(Boolean);
    const context = V.actions.context(el);
    if (el.dataset.challenge) return V.pieces.confirmAction({
      heading: `Test ${el.dataset.name}`,
      body: html`<p>Publishes a test answer on this server and asks for it under the public name, as a CA would. No CA is contacted and no certificate is ordered.</p>
        <label>Host name<input id="test-name" value="${zones[0]}" autocomplete="off" autocapitalize="none" spellcheck="false"></label>
        <p class="hint">This profile covers ${zones.join(', ')} and the names below.</p>`,
      confirm: 'Run the test', tone: 'primary', hasKey: false,
      request: (root) => ['testDnsProfile', { params: { id: el.dataset.id }, body: { zone: $('#test-name', root)?.value || zones[0] } }],
      after: (result) => context?.tested(el.dataset.id, result),
      showResult: (r) => html`<p id="dns-test-summary" role="status">${V.dnsTestStatus(r)} <code class="break">${r.zone}</code></p>
        <p>${r.ok ? 'The test answer was found under this name.' : sentence(r.steps[0].detail)}</p>`,
    });
    return V.approvals.perform({
      heading: `Test ${el.dataset.name}`,
      body: html`<p>Writes <strong>one TXT record</strong> under <code>_acme-challenge</code> in a zone of this provider. Checks whether its name servers serve the record and removes the test value where the provider allows it. No certificate is ordered.</p>
        <label>Zone<select id="test-zone">${zones.map((z) => html`<option>${z}</option>`)}</select></label>`,
      confirm: 'Run the test',
      tone: 'primary',
      question: { action: 'dns_test', dnsProfileId: el.dataset.id },
      subjects: [{ type: 'dns_profile', id: el.dataset.id, name: el.dataset.name }],
      confirmObject: { type: 'dns_profile', id: el.dataset.id },
      request: (root) => ['testDnsProfile', { params: { id: el.dataset.id }, body: { zone: $('#test-zone', root)?.value || zones[0] } }],
      hasKey: false,
      after(result) {
        if (context) return context.tested(el.dataset.id, result);
        if (result.cleanupPending) $('#modal').addEventListener('close', () => V.app.reload(), { once: true });
      },
      showResult: (r) => html`<p id="dns-test-summary" role="status">${V.dnsTestStatus(r)} Zone <code>${r.zone}</code>, record <code class="break">${r.record}</code></p>
        ${r.cleanupPending && html`<p>Choose <strong>Review cleanup</strong> in Settings → DNS providers and check all listed values at the provider.</p>`}
        <ol class="test-steps" id="dns-test-steps">${r.steps.map((st) => {
          const expectation = { connect: 'Set up the provider with its stored credential', 'check CNAME': 'Check that the CNAME points to the provider', 'create record': 'Write a temporary TXT record', 'look for record': 'Check whether the record is served yet', 'remove record': 'Clean up the test value', 'check credential': 'Confirm the credential is current', 'record result': 'Save the result in History' };
          const label = st.name === 'look for record' && !st.ok ? chip('info', 'Not observed')
            : /^not (checked|removed):/.test(st.detail) && st.ok ? chip('neutral', 'Not checked or changed')
            : st.ok ? chip('success', 'Done') : chip('error', 'Failed');
          return html`<li>${label} <strong>${expectation[st.name] || st.name}</strong><small>${V.ui.durationWords(st.detail)}</small></li>`;
        })}</ol>`,
    });
  });

  // ---- target connections ---------------------------------------------------------------------
  const connectionStatus = (p, adapter) => {
    if (p.status !== 'ok') return STATUS_WORDS[p.status] || ['warning', p.status];
    if (p.notContactedSinceRestore) return ['neutral', 'Awaiting check'];
    if (adapter?.capabilities.in_process) return ['success', 'Ready'];
    if (!p.deviceIdentity) return ['neutral', 'Not contacted yet'];
    if (isCertificateCredential(adapter, p.config)) return ['success', 'Identity verified'];
    return STATUS_WORDS.ok;
  };
  const connectionState = (p, adapter) => {
    const status = connectionStatus(p, adapter);
    if (p.status !== 'ok' || status === STATUS_WORDS.ok) return statusChip(p);
    return p.notContactedSinceRestore ? html`<span title="Not contacted since restore">${chip(...status)}</span>` : chip(...status);
  };
  /** What the device said it is at first contact; before that, nothing is known, and the page says so. */
  const deviceCell = (p) =>
    p.deviceIdentity
      ? html`<code class="break device-identity">${p.deviceIdentity}</code><small>Reported at first contact. A different answer stops every write.</small>`
      : html`<span class="muted device-identity">Not recorded</span>`;
  const deviceInTable = (p) => {
    if (p.notContactedSinceRestore || !p.deviceIdentity) return html`<span class="muted" title="Device identity unavailable">—</span>`;
    const identity = p.deviceIdentity.split(':').at(-1);
    return html`<code class="device-identity" title="${p.deviceIdentity}">${identity.slice(0, 12)}${identity.length > 12 ? '…' : ''}</code>`;
  };
  const isCertificateCredential = (adapter, config) => (config?.credential_kind || adapter?.connection?.credential_kind) === 'certificate_assertion';
  const setupHelp = (adapter) => adapter?.setup?.length && html`<h3>Before you connect</h3>
    <ol class="spaced-list">${adapter.setup.map((step) => html`<li>${step}</li>`)}</ol>${adapter.snippets && V.snippets.markup(adapter.snippets)}`;
  const identitySummary = (p) => p?.config?.tenant_id && html`<small class="break">Tenant · <code>${p.config.tenant_id}</code></small>
    <small class="break">Client · <code>${p.config.client_id}</code></small>`;
  const connectionAddress = (p, adapter) => adapter?.capabilities.async_external_actor ? 'Host asks for work'
    : adapter?.capabilities.in_process ? 'This server' : adapter?.connection
      ? [...(adapter.connection.outbound_hosts || []), ...(adapter.connection.outbound_host_templates || [])
        .filter((entry) => p.config?.[entry.config_key]).map((entry) => `${entry.prefix || ''}${p.config[entry.config_key]}${entry.suffix || ''}`)].join(', ') || 'Set by the adapter'
      : V.model.addressOf(p);
  const testDevice = (p) => may('manage') && p.status === 'ok' && !api.isSample() &&
    button('Test connection…', { action: 'test-connection', data: { id: p.id, name: p.name, device: 'yes' } });
  const stoppedDeliveries = (p) => may('manage') && p.stoppedDeliveries?.length > 0 && html`
    <div class="notice" role="status">
      <strong>${p.stoppedDeliveries.length === 1 ? 'One stopped delivery' : `${p.stoppedDeliveries.length} stopped deliveries`}</strong>
      <p>The credential was replaced. Review each delivery before resuming it.</p>
      <ul class="plain">${p.stoppedDeliveries.map(d => html`<li class="break">
        <a href="#consumers/${encodeURIComponent(d.consumerId)}">${d.consumerName}</a> · ${d.certificateName} · Version ${d.versionNumber}
        <div class="actions">${button(html`Retry delivery…<span class="visually-hidden"> ${d.certificateName} to ${d.consumerName}</span>`,
          { action: 'retry-credential-delivery', data: { connection: p.id, consumer: d.consumerId, deployment: d.id, job: d.jobId, version: d.versionId } })}</div>
      </li>`)}</ul>
    </div>`;
  // A target that lists places to choose from has no certificate of its own to report.
  const tokenOnly = (adapter) => adapter.binding_kinds?.some((kind) => kind.listed);
  const connectionActions = (p, adapter, host, { row = false } = {}) => {
    if (!adapter || adapter.capabilities.in_process) return '';
    const manage = row && may('manage') && !api.isSample();
    const menu = (primary, secondary) => manage || secondary ? rowMenu(`connection-actions-${p.id}`, p.name, primary, html`
      ${manage && linkButton('Edit connection…', `${connectionHref(p.id)}/edit`)}
      ${secondary}
      ${manage && !p.inUse && linkButton('Review deletion…', `${connectionHref(p.id)}?review=removal`)}`) : primary;
    if (adapter.capabilities.async_external_actor) {
      const open = linkButton('Open host', host ? `#hosts/${host.id}` : '#hosts');
      const inspect = row && host && V.hostInspection.rowAction(host);
      return menu(open, inspect);
    }
    if (isCertificateCredential(adapter, p.config))
      return menu(linkButton(p.deviceIdentity ? 'Manage access' : 'Finish setup', connectionHref(p.id)));
    const replace = button('Replace credential…', { action: 'replace-connection', data: { id: p.id, name: p.name, format: adapter.connection ? 'json' : 'token' }, allowed: may('manage'), reason: roleReason('manage') });
    const replaceFirst = p.status === 'credential_rejected' && may('manage');
    if (adapter.connection && row && !manage) return '';
    if (adapter.connection) return !row ? replace : replaceFirst ? menu(replace) : menu(linkButton('Open', connectionHref(p.id)), replace);
    const pins = html`<a class="button" href="#consumers/connections/${p.id}/pins" aria-label="Pinned keys of ${p.name}">Pinned keys</a>`;
    if (row && !may('manage')) return pins;
    const test = testDevice(p);
    // The console shows this date only on request: the system reports it, VERNIMP does not store it.
    const read = test && adapter.capabilities.reports_credential_expiry &&
      button(tokenOnly(adapter) ? 'Read token expiry…' : 'Read certificate and token expiry…', { action: 'read-connection-expiry', data: { id: p.id, name: p.name, token: tokenOnly(adapter) && 'only' } });
    if (!row) return html`${test}${read}${pins}${replace}`;
    return menu(replaceFirst ? replace : pins, html`${test}${replaceFirst ? pins : replace}`);
  };
  const pinsCell = (p, adapter) => adapter?.connection ? 'Uses system trust' : adapter?.capabilities.async_external_actor ? 'Managed through host enrollment' : adapter?.capabilities.in_process ? 'Local to this server'
    : p.pins.length ? html`<ul class="plain">${p.pins.map((pin) => html`<li><code class="break">${pin}</code></li>`)}</ul>` : 'Uses a trusted chain';

  function connectionPanel(p, adapter, host, consumer) {
    return panel('Connection', html`<dl class="definition">
      <div><dt>Name</dt><dd>${p.name}${identitySummary(p)}</dd></div>
      <div><dt>Address</dt><dd>${host?.address && html`<code>${host.address}</code> `}${connectionAddress(p, adapter)}</dd></div>
      <div><dt>Device identity</dt><dd>${p.notContactedSinceRestore ? 'Unavailable' : host ? host.hostname : deviceCell(p)}</dd></div>
      <div><dt>Pinned keys</dt><dd>${pinsCell(p, adapter)}</dd></div>
      <div><dt>Environment</dt><dd>${environment(p.environment)}</dd></div>
      <div><dt>State</dt><dd>${connectionState(p, adapter)}</dd></div>
    </dl><div class="actions">${V.replacements?.connectionActions(p, adapter, consumer)}${connectionActions(p, adapter, host)}</div>${stoppedDeliveries(p)}`);
  }

  views.connections = {
    holdRefresh: V.ui.rowMenuOpen,
    section: 'consumers',
    title: 'Connections',
    async load() {
      const [{ connectionProfiles }, { adapters }] = await Promise.all([load('connectionProfiles'), load('adapters')]);
      const needsHosts = connectionProfiles.some(p => adapters.some(a => a.type === p.adapter && a.capabilities.async_external_actor));
      const { hosts } = needsHosts && !api.isSample() ? await load('hosts').catch(() => ({ hosts: [] })) : {};
      return { connectionProfiles, adapters, hosts };
    },
    render({ connectionProfiles, adapters, hosts = [] }) {
      const byType = new Map(adapters.map(a => [a.type, a]));
      const byConnection = new Map(hosts.filter(h => h.state !== 'revoked').map(h => [h.connection_profile_id, h]));
      const typeName = (p) => byType.get(p.adapter)?.display_name || p.adapter;
      const stateWords = (p) => connectionStatus(p, byType.get(p.adapter))[1];
      return html`${V.consumerTabs('connections')}${title('Connections', 'Connections can be shared by several consumers.', addButton('Add connection', '#consumers/connections/new', connectionProfiles.length))}
        ${panel('All connections', connectionProfiles.length
          ? html`<p class="hint">The device identity is recorded at first contact. A different identity stops writes.</p>
            ${V.tables.list('connection', connectionProfiles, {
              caption: 'Connections', noun: 'connections', placeholder: 'Search name, address, type or device', sort: 'name',
              search: (p) => [p.name, p.adapter, typeName(p), connectionAddress(p, byType.get(p.adapter)), byConnection.get(p.id)?.hostname,
                p.notContactedSinceRestore ? '' : p.deviceIdentity, stateWords(p), p.environment, V.ui.ENVIRONMENTS[p.environment]],
              filters: [
                { id: 'state', label: 'Filter by state', all: 'All states', value: stateWords },
                V.tables.environmentFilter,
                { id: 'type', label: 'Filter by type', all: 'All types', value: typeName },
              ],
              columns: [
                { id: 'name', label: 'Connection', locked: true, value: (p) => p.name,
                  cell: (p) => html`<a href="#consumers/connections/${p.id}"><strong>${p.name}</strong></a><small>${typeName(p)}</small>${identitySummary(p)}${stoppedDeliveries(p)}` },
                { id: 'address', label: 'Address', type: 'ip', value: (p) => connectionAddress(p, byType.get(p.adapter)),
                  cell: (p) => {
                    const adapter = byType.get(p.adapter);
                    return html`<span class="connection-list-address break">${connectionAddress(p, adapter)}</span>${!adapter?.connection && !adapter?.capabilities.async_external_actor && !adapter?.capabilities.in_process && html`<small>${p.pins.length ? `${p.pins.length} pinned key${p.pins.length === 1 ? '' : 's'}` : 'Uses a trusted chain'}</small>`}`;
                  } },
                { id: 'device', label: 'Device', value: (p) => p.notContactedSinceRestore ? '' : p.deviceIdentity, cell: deviceInTable },
                V.tables.environmentColumn({ fit: false }),
                { id: 'state', label: 'State', type: 'severity', value: (p) => V.tables.urgency(connectionStatus(p, byType.get(p.adapter))[0]),
                  cell: (p) => connectionState(p, byType.get(p.adapter)) },
                V.tables.plain('type', 'Type', typeName),
                V.tables.plain('host', 'Host', (p) => byConnection.get(p.id)?.hostname),
                V.tables.plain('pins', 'Pinned keys', (p) => p.pins.length, { type: 'number' }),
                V.tables.time('credential', 'Credential expires', (p) => p.credentialCertificateNotAfter, 'Not known', { first: 'asc' }),
                { id: 'actions', label: 'Actions', locked: true, cell: (p) => {
                  const adapter = byType.get(p.adapter);
                  const host = adapter?.capabilities.async_external_actor && byConnection.get(p.id);
                  return html`<div class="row-actions connection-row-actions">${connectionActions(p, adapter, host, { row: true })}</div>`;
                } },
              ],
            })}`
          : empty('No connections yet', 'Add a connection for a firewall or gateway. A Windows or Linux host gets its connection when you enroll it under Hosts.',
            html`${addButton('Add connection', '#consumers/connections/new')}${linkButton('Open Hosts', '#hosts')}`), { count: connectionProfiles.length })}`;
    },
  };

  views['connection-pins'] = {
    section: 'consumers',
    parent: ['consumers/connections', 'Connections'],
    title: (d) => `Pinned keys of ${d.profile?.name || 'the connection'}`,
    form: true,
    async load({ id }) {
      const [pins, { connectionProfiles }] = await Promise.all([load('connectionPins', { id }), load('connectionProfiles')]);
      return { ...pins, profile: connectionProfiles.find((x) => x.id === id) || { id, name: id, environment: '', host: '', port: 0 } };
    },
    render(d) {
      const how = d.pins.length && d.trustedRoots ? 'A pinned key or a trusted chain: either is enough.' : d.pins.length ? 'Only a pinned key. The system is accepted when its public key is one of these.' : d.trustedRoots ? 'Only a trusted chain. No key is pinned.' : 'Neither a pin nor a chain: nothing can be verified.';
      return html`${title(`Pinned keys of ${d.profile.name}`, 'The public keys VERNIMP accepts when it connects to this system. A system that presents any other key is not talked to.')}
        ${panel('How this connection is verified', html`<dl class="definition">
            <div><dt>System</dt><dd><code>${d.profile.host}:${d.profile.port}</code> ${d.profile.environment && environment(d.profile.environment)}</dd></div>
            <div><dt>Device</dt><dd id="pins-device">${deviceCell(d.profile)}</dd></div>
            <div><dt>Verified by</dt><dd id="pins-how">${how}</dd></div>
            <div><dt>Pinned keys</dt><dd>${d.pins.length ? html`<ul class="plain" id="pins-current">${d.pins.map((p) => html`<li><code class="break">${p}</code></li>`)}</ul>` : 'None.'}<small>The SHA-256 of the public key, 64 hex characters.</small></dd></div>
          </dl>
          ${d.approval.required !== 'none' && html`<p class="notice" id="pins-approval">${d.approval.production ? 'This is a production connection (or one a production system uses), so replacing its pins needs a single-use approval. The dialog asks for it.' : 'Replacing these pins needs an approval.'}${d.approval.covered ? ' One covers it now.' : ''}</p>`}`)}
        <div class="actions">${button('Edit pinned keys…', { action: 'edit-connection-pins', allowed: may('manage'), reason: roleReason('manage') })}</div>`;
    },
  };

  V.actions.register('edit-connection-pins', () => {
      const d = V.current.data;
      const root = V.ui.openEditor(`Edit pinned keys of ${d.profile.name}`);
      const host = $('#form-host', root);
      if (host.querySelector('form')) return V.ui.focusEditor(root);
      V.forms.mount(host, {
        id: 'pins-form',
        labelledBy: 'modal-title',
        submit: 'Replace pinned keys…',
        onCancel: () => V.ui.requestModalClose(),
        redrawOn: [],
        fields: [
          { name: 'pins', label: 'Pinned keys', type: 'list', rows: 4, value: d.pins, hint: 'One per line, 64 hex characters. All of the current ones are replaced by exactly the ones listed here, at most 8.',
            validate: (list) => (list.length > 8 ? 'At most 8 pins.' : list.every((p) => /^[0-9a-fA-F]{64}$/.test(p)) ? '' : 'A pin is 64 hexadecimal characters.') },
        ],
        async onSubmit(v) {
          const next = v.pins.map((p) => p.toLowerCase());
          const same = (a, b) => a.length === b.length && a.every((x) => b.includes(x));
          if (same(next, d.pins)) throw new api.ApiError('These are the pins that are already set. Nothing to replace.');
          const list = (pins) => (pins.length ? html`<ul class="plain" aria-label="Keys">${pins.map((p) => html`<li><code class="break">${p}</code></li>`)}</ul>` : html`<p class="muted">None.</p>`);
          return V.approvals.perform({
            heading: `Replace the pinned keys of ${d.profile.name}`,
            body: html`<p>From now on VERNIMP accepts <strong>only</strong> the new keys when it connects to <strong>${d.profile.name}</strong> (<code>${d.profile.host}:${d.profile.port}</code>). A wrong key locks VERNIMP out of this system until it is put right here.</p>
              <h4>Accepted now</h4>${list(d.pins)}
              <h4>Accepted afterwards</h4>${list(next)}
              ${next.length === 0 && html`<p class="notice">No pin is left, so the connection is trusted only if a chain was given. The server refuses this when there is none.</p>`}`,
            confirm: 'Replace the pinned keys',
            tone: 'danger',
            done: 'The pinned keys were replaced.',
            question: { action: 'pin_change', connectionProfileId: d.profile.id },
            subjects: [{ type: 'connection_profile', id: d.profile.id, name: d.profile.name, environment: d.profile.environment }],
            confirmObject: { type: 'connection_profile', id: d.profile.id },
            request: () => ['setConnectionPins', { params: { id: d.profile.id }, body: { pins: next } }],
            after: () => V.app.redraw(),
            hasKey: false,
          });
        },
        onSuccess() {},
      });
      V.ui.focusEditor(root);
  });

  const connectionName = (name = 'name', label = 'Name') => ({
    name, label, type: 'text', required: true,
    hint: '1 to 64 letters, digits, spaces, dots, hyphens or underscores.',
    validate: (v) => /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/.test(v) ? '' : 'Start with a letter or digit and use at most 64 allowed characters.',
  });

  // The server's causes for a refused management host. Each names a rule, and
  // the field that corrects it. Only a separate administrator review returns IPs.
  const ADDRESS_WORDS = {
    device_name_unresolved: () => 'This name does not resolve on the VERNIMP server.',
    device_addresses_not_configured: (env) => `No device addresses are configured for ${env} yet.`,
    device_address_outside_environment: (env) => `This host is outside the device addresses for ${env}.`,
    device_address_partly_outside: (env) => `One of this host’s addresses is outside the device addresses for ${env}.`,
    device_address_not_private: () => 'This host has a public address. Lab devices must use private addresses.',
    device_address_loopback: () => 'This host is this server itself.',
    device_address_blocked: () => 'This host points to an address VERNIMP never contacts.',
  };

  // The last sentence of a next step names the control that repeats the check:
  // the certificate read, the address check of manual trust, or the save.
  const AGAIN = {
    read: 'Then read the certificate again.',
    check: 'Then check the address again.',
    save: 'Then save again.',
  };

  /**
   * A refused management host as { code, field, words, step, cause }, or null
   * for any other error. again names what repeats the check once the cause is
   * corrected: 'read' (default), 'check' or 'save'.
   */
  function addressRefusal(error, again = 'read') {
    const cause = error?.cause;
    const words = cause && Object.hasOwn(ADDRESS_WORDS, cause.code) ? ADDRESS_WORDS[cause.code] : null;
    if (!words) return null;
    const env = V.ui.ENVIRONMENTS[cause.evidence?.environment] || 'this environment';
    const step = (V.causes.CODES[cause.code]?.step?.(cause, {})?.text || '').replace(/\s*Then try again\.$/, '');
    return {
      code: cause.code,
      field: cause.code === 'device_addresses_not_configured' ? 'environment' : 'host',
      words: words(env),
      step: [step, AGAIN[again] || AGAIN.read].filter(Boolean).join(' '),
      cause,
    };
  }

  /**
   * The error of a save that the address policy refused, with the field it
   * concerns: the short words go next to that field, the sentence and the next
   * step above the form. A form without that field gets it at the environment.
   */
  function explainAddressRefusal(error, fields = ['host', 'environment']) {
    const refused = addressRefusal(error, 'save');
    if (!refused) return error;
    error.field = fields.includes(refused.field) ? refused.field : 'environment';
    error.fieldMessage = refused.words;
    error.message = [error.cause.summary, refused.step].filter(Boolean).join(' ');
    return error;
  }

  // The form checks only the BEGIN and END lines. The server names a list it cannot read by its own key.
  function explainRootsRefusal(error) {
    const refused = 'trusted_roots_pem: not a PEM certificate list';
    if (error.status !== 400 || !error.message.includes(refused)) return error;
    error.field = 'trustedRootsPem';
    error.fieldMessage = 'The server could not read these certificates. Paste each complete PEM certificate again.';
    error.message = error.message.replace(refused, 'the trusted CA certificates could not be read');
    return error;
  }

  // A grant belongs to one environment and exact addresses. Keep this editor
  // inside the current page or connection form. Opening another dialog would
  // replace the connection, including its unsaved pins and credential.
  const deviceAdmin = () => may('manage') && !api.isSample();
  const deviceIPs = (values) => values.length ? html`<code class="break">${values.join(', ')}</code>` : 'None';
  function deviceUses(group) {
    return group.uses.length ? html`<details><summary>Connections, checks and agents (${group.uses.length})</summary>
      <p class="hint">These use this environment or await assignment. DNS names can point to different addresses over time.</p>
      <ul class="plain">${group.uses.map(use => html`<li class="break">${use.name} · ${use.kind} · ${use.host}</li>`)}</ul></details>`
      : html`<p class="hint">No saved connections, checks or agents in this environment.</p>`;
  }
  // Keeps the dialog around a pending change open. An editor locks itself on
  // form-busy; a plain dialog has no such state. Returns the unlock.
  function holdOpen(panel) {
    const path = [];
    for (let node = panel; node; node = node.parentElement) path.push(node);
    const busy = (detail) => path.find((node) => node.isConnected)?.dispatchEvent(new CustomEvent('vernimp:form-busy', { bubbles: true, detail }));
    const dialog = panel.closest('dialog:not(.editor-dialog)');
    const guard = (event) => {
      if (panel.isConnected && (event.type === 'cancel' || event.key === 'Escape')) event.preventDefault();
    };
    busy(true);
    if (dialog) {
      $('#close-modal').disabled = true;
      dialog.addEventListener('cancel', guard);
      // Disabling the focused button moves the focus out of the dialog.
      window.addEventListener('keydown', guard, true);
    }
    let held = true;
    return () => {
      if (!held) return;
      held = false;
      busy(false);
      if (!dialog) return;
      dialog.removeEventListener('cancel', guard);
      window.removeEventListener('keydown', guard, true);
      if (panel.isConnected) $('#close-modal').disabled = false;
    };
  }

  // The Device addresses page passes details: its own review of the change, the
  // button and a way back. It then sits in a dialog instead of a form.
  function reviewDeviceChange(box, view, env, action, addresses, done, current = () => true, from = '', onCancel, details) {
    if (!deviceAdmin()) return;
    const change = { revision: view.revision, environment: env, action, addresses };
    const label = V.ui.ENVIRONMENTS[env];
    const allow = action === 'allow';
    const move = action === 'move';
    if (move) change.fromEnvironment = from;
    const source = V.ui.ENVIRONMENTS[from];
    const verb = move ? 'Move' : allow ? 'Allow' : 'Remove';
    const where = move ? `from ${source} to ${label}` : `${allow ? 'in' : 'from'} ${label}`;
    const group = view.environments[env];
    if (!details && (move || allow) && group.allowed.length + addresses.length > view.limit) {
      put(box, html`<p role="status">${label} has room for ${Math.max(0, view.limit - group.allowed.length)} more addresses. Remove unused addresses or choose fewer.</p>`);
      return;
    }
    const footer = html`${details?.back && html`<button type="button" data-back-address>Back</button>`}
        <button type="button" data-cancel-address>Cancel</button>
        <button type="button" class="primary" data-save-address>${details?.verb || `${verb} ${addresses.length === 1 ? 'address' : 'addresses'}`}</button>`;
    put(box, html`<div class="${details ? 'device-review' : 'notice'}" data-device-confirm>
      ${details ? details.body : html`<strong class="break">${verb} ${addresses.join(', ')} ${where}?</strong>
      ${move ? html`<p>Only ${label} will be able to use these addresses. Connections, credentials and approvals stay where they are.</p>
        <p>Check that the devices now belong in ${label}. A saved name could resolve to one of these addresses.</p>
        <strong>${source}</strong>${deviceUses(view.environments[from])}<strong>${label}</strong>`
        : html`<p>${allow ? 'All device connections, delivery checks and agents in this environment can use these IPs. Check that they belong here.'
        : 'This stops access and keeps the IPs reserved here. To use them elsewhere, choose Move. You can also enter a removed IP in the new environment to move it later.'}</p>`}
      ${deviceUses(group)}`}
      ${V.confirm.microsoft() ? V.confirm.note() : html`<label>${V.confirm.passwordName()}<input type="password" data-address-password autocomplete="current-password"></label>`}
      <p role="alert" class="error-text" data-address-error></p>
      <div class="${details ? 'dialog-footer' : 'row-actions'}">${footer}</div>
    </div>`);
    const panel = $('[data-device-confirm]', box);
    const password = $('[data-address-password]', panel);
    const save = $('[data-save-address]', panel);
    const cancel = $('[data-cancel-address]', panel);
    const error = $('[data-address-error]', panel);
    const active = () => panel.isConnected && current() && deviceAdmin();
    cancel.onclick = () => {
      for (const pick of box.parentElement.querySelectorAll('[data-pick-address]')) pick.checked = false;
      box.replaceChildren();
      onCancel?.();
    };
    const back = $('[data-back-address]', panel);
    if (back) back.onclick = details.back;
    if (password) password.onkeydown = event => {
      if (event.key === 'Enter') { event.preventDefault(); save.click(); }
    };
    save.onclick = async () => {
      if (!active() || save.disabled) return;
      if (password && !password.value) {
        error.textContent = 'Enter your sign-in password to confirm this change.';
        password.focus();
        return;
      }
      save.disabled = cancel.disabled = true;
      if (back) back.disabled = true;
      const letGo = holdOpen(panel);
      error.textContent = '';
      let submitted = false;
      let unknown = false;
      try {
        const values = { ownPassword: password?.value };
        if (password) password.value = '';
        const proof = await V.confirm.proof({ values, route: 'reauthDeviceAddresses', body: change, host: panel });
        if (proof === V.forms.CANCELLED || !active()) return;
        // Keep this review attached until the write settles. Do not apply a
        // reply to a different form if navigation closed this one.
        const scope = panel.closest('form, main') || panel.closest('[data-devices]') || box;
        const controls = [...scope.querySelectorAll('button:enabled, input:enabled, textarea:enabled, select:enabled')];
        let result;
        submitted = true;
        try {
          for (const control of controls) control.disabled = true;
          panel.setAttribute('aria-busy', 'true');
          result = await api.call('changeDeviceAddresses', { body: { ...change, ...proof } });
          if (!result?.revision || !result.environments?.[env]) throw new api.ApiError('Incomplete reply.', { status: 200 });
        } finally {
          for (const control of controls) control.disabled = false;
          panel.removeAttribute('aria-busy');
        }
        toast(move ? `Moved to ${label}.` : allow ? 'Device addresses allowed.' : action === 'release' ? 'Device addresses released.' : 'Device addresses removed.');
        if (!active()) {
          // The page can still be open without the dialog. Its list has changed.
          if (details && V.current.name === 'settings-devices') await V.app.reload();
          return;
        }
        letGo();
        box.replaceChildren();
        done(result);
      } catch (e) {
        unknown = submitted && e.outcomeUnknown;
        const message = unknown ? 'The server did not confirm the change. Check Device addresses and History before trying again.' : V.forms.explain(e);
        if (!active()) {
          if (submitted) toast(message);
          return;
        }
        error.textContent = message;
        if (unknown) {
          if (password) password.disabled = true;
          cancel.textContent = 'Close';
          back?.remove();
        } else password?.focus();
      } finally {
        letGo();
        save.disabled = !!unknown;
        cancel.disabled = false;
        if (back) back.disabled = false;
        if (unknown) cancel.focus();
      }
    };
    if (!details) (password || save).focus();
  }

  async function reviewDeviceHost(box, target, recheck, current) {
    if (!deviceAdmin()) return;
    const { environment: env, host, allowLoopback } = target;
    const label = V.ui.ENVIRONMENTS[env];
    const active = () => box.isConnected && current();
    box.textContent = 'Checking the server’s current addresses…';
    try {
      const view = await api.call('checkDeviceAddress', { body: { environment: env, host, allowLoopback } });
      if (!active()) return;
      const group = view.environments[env];
      const available = view.answers.some(a => a.status === 'available');
      // One reviewed change per source environment, including reserved IPs.
      const moves = new Map();
      for (const a of view.answers) {
        if (!a.moveFrom) continue;
        if (!moves.has(a.moveFrom)) moves.set(a.moveFrom, []);
        const ips = moves.get(a.moveFrom);
        if (!ips.includes(a.address)) ips.push(a.address);
      }
      const blocked = view.answers.some(a => a.status === 'blocked' && !a.moveFrom);
      put(box, html`<p><strong class="break">${host} · ${label}</strong></p>
        <p>Every address returned by the server must be allowed.</p>
        ${!blocked && [...moves].map(([from, ips]) => html`<div class="row-actions">
          <span class="break">${V.ui.ENVIRONMENTS[from]} · ${deviceIPs(ips)}</span>
          <button type="button" data-move-ip="${from}">${ips.length === 1 ? 'Move' : 'Move all ' + ips.length + ' addresses'} to ${label}…</button>
        </div>`)}
        ${view.answers.filter(a => blocked || !a.moveFrom).map(a => a.status === 'available' && !blocked
          ? html`<label class="check"><input type="checkbox" data-pick-address value="${a.address}"><span class="break">Allow ${a.address}</span></label>`
          : html`<p class="break">${a.address} · ${a.status === 'allowed' ? 'Allowed' : a.reason || 'Outside this environment'}</p>`)}
        ${blocked && html`<p>Resolve the blocked addresses above, then check again.</p>`}
        ${available && html`<p class="hint">To allow a whole network, use Settings → Device addresses.</p>`}
        <details><summary>Current addresses in ${label}</summary><p>${deviceIPs([...group.installed, ...group.allowed])}</p></details>
        ${(available || moves.size) && !blocked && html`<div data-review-selected></div>`}`);
      const review = $('[data-review-selected]', box);
      for (const button of box.querySelectorAll('[data-move-ip]')) button.onclick = () => {
        for (const p of box.querySelectorAll('[data-pick-address]')) p.checked = false;
        const from = button.dataset.moveIp;
        const addresses = moves.get(from);
        if (addresses?.length) reviewDeviceChange(review, view, env, 'move', addresses, recheck, active, from, () => button.focus());
      };
      for (const pick of box.querySelectorAll('[data-pick-address]')) pick.onchange = () => {
        const addresses = [...box.querySelectorAll('[data-pick-address]:checked')].map(i => i.value);
        if (!addresses.length) { review.replaceChildren(); return; }
        reviewDeviceChange(review, view, env, 'allow', addresses, recheck, active);
      };
      return view;
    } catch (e) {
      if (active()) box.textContent = V.forms.explain(e, { write: false });
    }
  }


  function deviceTrust(wrap, form, show, showFor) {
    const input = $('textarea', wrap);
    const roots = $('[data-field=trustedRootsPem]', form);
    // Placed at the CA certificate itself, for a target that is verified by nothing else.
    const caOnly = wrap === roots;
    const accepted = `The management host was accepted. The ${caOnly ? 'CA certificate' : 'pins and CA certificates'} entered here ${caOnly ? 'is' : 'are'} kept.`;
    const panel = document.createElement('div');
    panel.className = 'device-trust';
    put(panel, html`<div class="row-actions">
        <button type="button" data-inspect-certificate>Read current certificate</button>
        ${deviceAdmin() && html`<button type="button" data-check-device>Check address</button>`}
        <button type="button" data-manual-trust>Enter pins or CA manually</button>
      </div>
      <div role="status" data-certificate-status></div>
      <div data-server-addresses></div>
      <div data-certificate-review></div>`);
    // Keep the text area first for the normal field reader and error label.
    input.after(panel);
    const inspect = $('[data-inspect-certificate]', panel);
    const manualButton = $('[data-manual-trust]', panel);
    const status = $('[data-certificate-status]', panel);
    const review = $('[data-certificate-review]', panel);
    const server = $('[data-server-addresses]', panel);
    const addressButton = $('[data-check-device]', panel);
    manualButton.hidden = caOnly;
    const target = () => ({
      adapter: form.elements.adapter.value, environment: form.elements.environment.value,
      host: form.elements.host.value.trim(), port: Number(form.elements.port.value),
      allowLoopback: !!form.elements.allowLoopback?.checked && form.elements.environment.value === 'lab',
    });
    // refused: the address policy turned this destination away; it holds until
    // the destination changes or a new check answers otherwise. failed: another
    // error of the last read is shown at this field. A correction made outside
    // the form (DNS, the device, the server's address lists) is picked up by
    // checking again: in manual mode too, without touching what was entered.
    let revision = 0, manual = false, candidate, refused = null, failed = false;
    const here = () => JSON.stringify(target());
    const confirmed = () => candidate && candidate.address === here() && $('[data-approve-key]', review)?.checked;
    const refusal = () => (refused && refused.address === here() ? refused : null);
    // Commands and configuration keys read as code, so they can be found and typed exactly.
    const codeWords = (text) => text.split(/(vernimp-installer reconfigure|lab_networks|staging_device_networks)/)
      .map((part, i) => (i % 2 ? html`<code>${part}</code>` : part));
    function showRefusal() {
      const r = refusal();
      if (!r) return;
      const { step } = addressRefusal({ cause: r.cause }, manual ? 'check' : 'read');
      put(status, html`<p class="hint">${manual ? 'The management host was refused.' : 'The certificate was not read.'} Nothing was sent to the device, and the API token stayed in this form.</p>
        ${step && html`<p class="hint" data-address-step>${codeWords(step)}</p>`}
        ${manual && html`<div class="row-actions"><button type="button" data-address-recheck>Check address again</button></div>`}`);
      const again = $('[data-address-recheck]', status);
      if (again) again.onclick = () => check();
      if (deviceAdmin() && ['device_addresses_not_configured', 'device_address_outside_environment', 'device_address_partly_outside'].includes(r.code)) {
        const request = revision;
        reviewDeviceHost(server, target(), () => manual ? checkAddress() : check(), () => request === revision && r === refusal());
      }
    }
    function clearRefusal() {
      if (!refused) return;
      const field = refused.field;
      refused = null;
      server.replaceChildren();
      status.textContent = '';
      showFor(field, '');
    }
    function reset(message = '') {
      revision++;
      server.replaceChildren();
      candidate = null;
      review.replaceChildren();
      inspect.disabled = false;
      status.textContent = message;
      if (failed) show('');
      failed = false;
      showRefusal();
    }
    function mode(useManual) {
      manual = useManual;
      reset();
      for (const el of [input, $('label', wrap), $('.hint', wrap), roots]) if (el) el.hidden = !manual;
      inspect.hidden = manual;
      manualButton.textContent = manual ? 'Use the current certificate instead' : 'Enter pins or CA manually';
      if (!manual) {
        input.value = '';
        $('textarea', roots).value = '';
        $('details', roots).open = false;
      }
    }
    mode(caOnly || !!(input.value.trim() || $('textarea', roots).value.trim()));
    manualButton.onclick = () => {
      mode(!manual);
      (manual ? input : inspect).focus();
    };
    const invalidate = (event) => {
      if (!['adapter', 'host', 'port', 'environment', 'allowLoopback'].includes(event.target.name)) return;
      revision++;
      server.replaceChildren();
      // A result belongs to the destination it was read for, whichever way trust is entered.
      if (refused && !refusal()) clearRefusal();
      if (manual) {
        if (inspect.disabled) reset();
        else if (!refusal()) status.textContent = '';
        return;
      }
      if (candidate || inspect.disabled) reset('The destination changed. Read the certificate again.');
      else if (failed) reset();
    };
    form.addEventListener('input', invalidate);
    form.addEventListener('change', invalidate);
    // One check of the destination, without the API token. In normal mode it
    // reads the certificate for comparison; in manual mode it only asks whether
    // the address is allowed now, and the pins and CA entered stay as they are.
    async function check() {
      const body = target();
      const asManual = manual;
      clearRefusal();
      reset();
      if (!body.host || !Number.isInteger(body.port) || body.port < 1 || body.port > 65535) {
        if (asManual) status.textContent = 'Enter the management host and HTTPS port first.';
        else {
          failed = true;
          show({ input: inspect, message: 'Enter the management host and HTTPS port first.' });
        }
        form.elements[body.host ? 'port' : 'host'].focus();
        return;
      }
      const address = JSON.stringify(body);
      const request = revision;
      const active = () => request === revision && panel.isConnected && address === here() && manual === asManual;
      let note = '';
      inspect.disabled = true;
      status.textContent = asManual ? 'Checking the address without an API token…' : 'Reading the public certificate without an API token…';
      try {
        const r = await api.call('inspectConnectionCertificate', { body });
        if (!active()) return;
        showFor('host', '');
        if (asManual) {
          note = accepted;
          return;
        }
        if (!/^[0-9a-f]{64}$/.test(r.spki) || !/^[0-9a-f]{64}$/.test(r.fingerprint)) {
          failed = true;
          show('The certificate could not be identified. Read it again.');
          return;
        }
        const chain = { expired: 'Certificate expired', not_yet_valid: 'Certificate not yet valid', incomplete: 'Incomplete chain', untrusted: 'Chain not trusted' };
        const host = r.host.includes(':') ? `[${r.host}]` : r.host;
        candidate = { address, pin: r.spki };
        put(review, html`<strong class="break">${host}:${r.port}</strong>
          <div class="break">${r.subject || 'No common name'} · ${r.issuer || 'Issuer name unavailable'}</div>
          <div>Expires ${V.ui.when(r.notAfter)}</div>
          <div>${r.nameMatch ? chip('success', 'Name matches') : chip('warning', 'Name mismatch')}
          ${r.chainResult === 'trusted' ? chip('success', 'Trusted chain') : chip('warning', chain[r.chainResult] || 'Chain not verified')}</div>
          <small>Certificate SHA-256</small><code class="break">${r.fingerprint}</code>
          <p class="hint" data-compare-where>Compare it with the certificate details on the device itself, or with your browser's certificate viewer at https://${host}:${r.port}, from a network you trust. If they match, you can trust the public key. VERNIMP also accepts later certificates with that same key. No API token is sent until you confirm.</p>
          <label class="check"><input type="checkbox" data-approve-key><span>I checked the fingerprint. Trust this public key for ${host}:${r.port}.</span></label>`);
        const approve = $('[data-approve-key]', review);
        approve.onchange = () => show('');
        approve.focus();
      } catch (error) {
        if (!active()) return;
        const r = addressRefusal(error);
        if (r) {
          refused = { ...r, address };
          showFor(r.field, r.words);
          return;
        }
        // Not a refusal of the address: the old refusal no longer stands. Manual
        // trust does not need the certificate, and saving checks the address again.
        if (asManual) {
          note = `The certificate could not be read: ${V.forms.explain(error, { write: false })} Saving checks the address again.`;
          return;
        }
        failed = true;
        show({ input: inspect, message: V.forms.explain(error, { write: false }) });
      } finally {
        if (request === revision) {
          inspect.disabled = false;
          status.textContent = note;
          showRefusal();
          // The check-again button was replaced: keep the keyboard on it, or on the entered pins.
          if (asManual) ($('[data-address-recheck]', status) || input).focus();
        }
      }
    }
    inspect.onclick = () => check();
    // This check is DNS-only. In particular a manual first save can be
    // refused before any token or user-entered trust material leaves the form.
    async function checkAddress(beforeSave = false) {
      if (!deviceAdmin()) return true;
      const body = target();
      if (!body.host) {
        showFor('host', 'Enter a management host first.');
        form.elements.host.focus();
        return false;
      }
      clearRefusal();
      reset();
      const request = revision;
      const address = here();
      const active = () => revision === request && panel.isConnected && address === here();
      const result = await reviewDeviceHost(server, body, () => manual ? checkAddress() : check(), active);
      if (!active() || !result) return false;
      if (!result.answers.length || result.answers.some(a => a.status !== 'allowed')) {
        showFor('host', 'Review the addresses under First connection.');
        if (beforeSave) ($('[data-move-ip], [data-pick-address]', server) || addressButton)?.focus();
        return false;
      }
      showFor('host', '');
      status.textContent = manual ? accepted : 'Address allowed. Read the current certificate to continue.';
      return true;
    }
    if (addressButton) addressButton.onclick = () => checkAddress();
    return {
      beforeSubmit: () => !manual || checkAddress(true),
      onFailure(error, attempted) {
        const r = addressRefusal(error);
        const body = target();
        if (!r || body.host !== attempted.host || body.environment !== attempted.environment || body.port !== attempted.port) return;
        const request = revision;
        const address = here();
        if (r.code !== 'device_name_unresolved') reviewDeviceHost(server, body, () => manual ? checkAddress() : check(), () => request === revision && address === here());
      },
      read: () => caOnly ? input.value.trim() : manual ? input.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) : confirmed() ? [candidate.pin] : [],
      // While the destination stands refused, the field to correct carries the
      // refusal and nothing here offers manual pins as a way around it.
      deferred: () => !!refusal(),
      problem: () => !manual && !confirmed() && {
        input: $('[data-approve-key]', review) || inspect,
        message: candidate ? 'Compare the fingerprint and confirm the public key first.' : 'Read the current certificate or enter pins or a CA manually.',
      },
      problemFor: (name) => {
        const r = refusal();
        return r && r.field === name ? r.words : '';
      },
    };
  }

  function connectionFields(adapter, values) {
    if (!adapter || adapter.capabilities.async_external_actor) return [];
    const fixed = adapter.connection;
    const token = (label, hint) => ({ name: 'token', label, type: 'secret', column: 'right', required: true, hint });
    if (fixed) {
      const fields = (adapter.config_schema || []).map((f) => ({
        name: `config_${f.name}`, label: f.description || f.name, type: 'text', required: f.required,
        ...(f.type === 'uuid' && { requiredText: `Enter the ${f.description}.`,
          validate: (v) => /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(v) ? '' : `Enter the full ${f.description} including hyphens.` }),
      }));
      const kind = fields.find((f) => f.name === 'config_credential_kind');
      if (kind) Object.assign(kind, {
        label: 'Credential type', type: 'select', required: true, value: fixed.credential_kind,
        options: [fixed.credential_kind, ...(fixed.alternative_credential_kinds || [])].map((value) => ({
          value, label: value === 'certificate_assertion' ? 'Certificate generated by VERNIMP' : 'Supply a credential',
        })),
      });
      if (!isCertificateCredential(adapter, { credential_kind: values.config_credential_kind }))
        fields.push(token('Credential', 'Enter the credential value or JSON object required by this service.'));
      fields.push({ name: 'environment', label: 'Environment', type: 'display', flag: false, derivedValue: true, value: environment(fixed.environment) });
      return fields;
    }
    const environmentField = { ...V.settingsFields.environment(values.environment), hint: 'Production changes require a named approval.' };
    if (adapter.capabilities.in_process) return [environmentField];
    const pem = (value) => /-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----/.test(value) ? '' : 'Paste the PEM certificate, including its BEGIN and END lines.';
    const trust = adapter.capabilities.requires_trusted_ca ? [
      { name: 'trustedRootsPem', label: 'CA certificate', type: 'textarea', mono: true, rows: 5, column: 'right', required: true, transient: true, enhance: deviceTrust, validate: pem,
        group: 'First connection', groupHint: 'Paste the CA certificate of the system in PEM format. VERNIMP sends the token only to a server whose certificate comes from this CA.' },
    ] : [
      { name: 'pins', label: 'Public key pins', type: 'list', rows: 2, column: 'right', group: 'First connection', groupHint: 'Check the current certificate before VERNIMP sends the API token. Reading it makes no changes.', flag: false,
        enhance: deviceTrust, transient: true, hint: 'One SHA-256 public key fingerprint (SPKI) per line, up to 8.', live: true, validateWith: 'trustedRootsPem', validateEmpty: true,
        validate(list = [], all) {
          if (!list.length && !all.trustedRootsPem) return 'Enter a pinned key or a trusted chain.';
          if (list.length > 8) return 'Enter at most 8 pins.';
          return list.every((p) => /^[0-9a-fA-F]{64}$/.test(p)) ? '' : 'A pin is 64 hexadecimal characters.';
        } },
      { name: 'trustedRootsPem', label: 'Trusted CA certificates', type: 'textarea', mono: true, rows: 2, column: 'right', group: 'First connection', flag: false, transient: true,
        fold: 'No pin? Enter trusted CA certificates (PEM)', hint: 'PEM certificates for the management server.', live: true, validate: pem },
    ];
    return [
      environmentField,
      { name: 'host', label: 'Management host', type: 'text', required: true, placeholder: 'fw.example.net', half: true },
      { name: 'port', label: 'Port', type: 'number', required: true, min: 1, max: 65535, value: 443, half: true },
      ...trust,
      token('API token', 'Use a token scoped to certificate management. VERNIMP stores it encrypted.'),
      { name: 'allowLoopback', label: 'Allow a loopback address (lab only)', type: 'checkbox', column: 'right', showWhen: (v) => v.environment === 'lab', hint: 'For a local device, the loopback address must also be in lab_networks.' },
    ];
  }

  async function createConnection(adapter, name, v, keyFor) {
    const body = { name, adapter: adapter.type };
    if (adapter.connection) {
      body.config = Object.fromEntries(Object.entries(v).filter(([k, value]) => k.startsWith('config_') && value).map(([k, value]) => [k.slice(7), value]));
      if (v.token) body.token = parseCredential(v.token);
    } else {
      body.environment = v.environment;
      if (!adapter.capabilities.in_process) {
        const pins = v.pins || []; // a target verified by its CA has no field for them
        if (!pins.length && !v.trustedRootsPem) throw new api.ApiError('Enter a pinned key or a trusted chain.', { field: 'pins' });
        Object.assign(body, { host: v.host, port: v.port, pins: pins.map((p) => p.toLowerCase()), trustedRootsPem: v.trustedRootsPem, allowLoopback: !!v.allowLoopback, token: v.token });
      }
    }
    const result = await api.call('createConnectionProfile', { body, idempotencyKey: keyFor(body, 'connection') })
      .catch((error) => { throw explainRootsRefusal(explainAddressRefusal(error)); });
    return { ...result, name, adapter: adapter.type, host: body.host || '', port: body.port || 0,
      environment: adapter.connection?.environment || body.environment, config: body.config, certificateCredential: isCertificateCredential(adapter, body.config) };
  }

  const testOnSave = (adapter) => adapter && !adapter.connection && !adapter.capabilities.in_process && !adapter.capabilities.async_external_actor
    ? [{ name: 'testAfterSave', label: 'Test connection after saving', type: 'checkbox', column: 'right', transient: true,
      hint: 'Read the device identity with the saved token. This records first contact and needs no production approval. The connection stays saved if the test fails.' }] : [];
  async function checkSavedDevice(id) {
    try {
      await api.call('testConnection', { params: { id } });
      return '';
    } catch (error) {
      return error.cause?.code === 'credential_rejected' ? 'Credential rejected. Replace the API token in Connections.'
        : error.cause?.summary || V.forms.explain(error, { write: false });
    }
  }
  V.connections = { panel: connectionPanel, nameField: connectionName, fields: connectionFields, create: createConnection, address: connectionAddress, setupHelp, identitySummary, confirmAddresses: reviewDeviceChange, addressRefusal, explainAddressRefusal, testOnSave, checkSavedDevice, testDevice };

  views['connection-new'] = {
    base: '#consumers/connections',
    title: 'Add connection',
    wide: true,
    load: (_route, { adapters }) => ({ adapters: adapters.filter((a) => !a.capabilities.async_external_actor) }),
    unavailable: ({ adapters }) => !adapters.length && html`<p>Use <a href="#hosts">Hosts</a> to enroll a system.</p>`,
    destination: (result) => result.certificateCredential ? `#consumers/connections/${result.id}` : '#consumers/connections',
    bind(root, { adapters }, _route, { host = $('#form-host', root), labelledBy, onSaved, onCancel } = {}) {
      if (!host) return;
      const defaultKind = adapters.length === 1 ? adapters[0].type : '';
      const adapterFor = (v) => adapters.find((a) => a.type === (v.adapter || defaultKind));
      V.forms.mount(host, {
        id: 'connection-form',
        labelledBy,
        submit: 'Add connection',
        summary: (v) => setupHelp(adapterFor(v)),
        onCancel,
        columns: !!onCancel,
        clearSecrets: true,
        redrawOn: ['adapter', 'config_credential_kind'],
        discardSecretsOn: ['adapter', 'config_credential_kind'],
        fields: (v) => [
          connectionName(),
          { name: 'adapter', label: 'Kind of system', type: 'select', required: true, value: defaultKind,
            hint: V.evidence?.device.get(adapterFor(v)?.type),
            options: adapters.map((a) => ({ value: a.type, label: a.display_name })) },
          ...connectionFields(adapterFor(v), v),
          ...testOnSave(adapterFor(v)),
        ],
        onSubmit: (v, { keyFor }) => createConnection(adapterFor(v), v.name, v, keyFor),
        async onSuccess(result, values, submitter) {
          if (values.testAfterSave && testOnSave(adapterFor(values)).length) {
            put(host, html`<p role="status">Connection saved. Checking the device identity…</p>`);
            const problem = await checkSavedDevice(result.id);
            if (!host.isConnected) return;
            if (problem) {
              put(host, html`<p><strong>${result.name}</strong> was saved. The connection test failed.</p>
                <p class="error-text" role="alert">${problem}</p>
                <div class="actions"><button type="button" class="primary">Done</button></div>`);
              const done = $('button', host);
              done.onclick = () => onSaved(result);
              done.focus();
              return;
            }
            V.forms.created(result, 'Connection added. The device identity check succeeded.');
          } else V.forms.created(result, 'Connection added.');
          return onSaved(result, submitter);
        },
      });
    },
  };

  V.actions.register('replace-connection', async (el) => {
    el.closest('[popover]')?.hidePopover();
    const { id, name, format } = el.dataset;
    const portChange = el.dataset.port ? { host: el.dataset.host, current: Number(el.dataset.port) } : null;
    const heading = portChange ? `Change the management port for ${name}` : `Replace the ${format === 'json' ? 'credential' : 'API token'} of ${name}`;
    const question = { action: 'credential_replace', connectionProfileId: id };
    const root = V.ui.openEditor(heading, { owner: null });
    const host = $('#form-host', root);
    put(host, html`<p role="status">Checking whether this needs an approval…</p>`);
    V.ui.focusEditor(root);
    let need, consumers;
    try {
      [need, { consumers }] = await Promise.all([V.approvals.need(question), load('consumers')]);
    } catch (error) {
      if (root.isConnected) put(host, html`<p class="error-text" role="alert">The approval requirement could not be checked. ${V.forms.explain(error, { write: false })}</p>`);
      return;
    }
    if (!root.isConnected) return;
    const needsApproval = need.required !== 'none';
    const productionIds = (need.productionObjects || []).filter((s) => s.startsWith('consumer ')).map((s) => s.slice('consumer '.length));
    const names = productionIds.map((id) => consumers.find((c) => c.id === id)?.name || id);
    const why = names.length ? `Production uses this connection: ${names.join(', ')}.` : 'This is a production connection.';
    const done = portChange ? 'Device identity confirmed. The port and API token were updated for all consumers using this connection.' : 'Credential replaced. Review any stopped deliveries on this connection.';
    V.forms.mount(host, {
      id: 'secret-form',
      labelledBy: 'modal-title',
      intro: html`${needsApproval && html`<p><strong>This needs a single-use approval.</strong> ${why} Review the approval on the next step.</p>`}
        ${portChange ? html`<p>Current address <strong>${V.model.addressOf({ host: portChange.host, port: portChange.current })}</strong></p>
          <p>Enter the token for the new port. VERNIMP checks the certificate and device identity before saving. All consumers keep their bindings. Saved check addresses stay the same. Checks that use the management address follow the new port on the next delivery.</p>`
          : html`<p>VERNIMP stores the new credential encrypted. Stopped deliveries wait for you to review and retry them.</p>`}`,
      submit: needsApproval ? 'Continue to approval' : portChange ? 'Check and save port' : 'Replace credential',
      onCancel: () => V.ui.requestModalClose(),
      fields: [...(portChange ? [{ name: 'port', label: 'New management port', type: 'number', required: true, min: 1, max: 65535,
        validate: (v) => Number(v) === portChange.current ? 'Enter a different port.' : '' }] : []),
        { name: 'secret', label: format === 'json' ? 'New credential' : portChange ? 'API token for the new port' : 'New API token', type: 'secret', required: true,
        hint: format === 'json' ? 'Enter the credential value or JSON object required by this service.' : 'Use a token scoped to certificate management.' }],
      async onSubmit(v) {
        let token = format === 'json' ? parseCredential(v.secret) : v.secret;
        v.secret = '';
        $('#secret-form-secret', root).value = '';
        const discard = () => { token = ''; };
        const request = () => {
          const body = { token };
          if (portChange) body.portChange = { ...portChange, port: Number(v.port) };
          discard();
          return ['setConnectionCredential', { params: { id }, body }];
        };
        if (needsApproval) {
          await V.approvals.perform({
            heading, question,
            body: html`<p>${why} The console sends the new credential after approval.</p>
              ${portChange && html`<p>Check ${portChange.host} and change its port from ${portChange.current} to ${v.port} for all linked consumers.</p>`}`,
            confirm: portChange ? 'Check and save port' : 'Replace credential', done,
            subjects: [{ type: 'connection_profile', id, name }],
            confirmObject: { type: 'connection_profile', id },
            request, discard, hasKey: false, after: () => V.app.reload(),
          });
          return V.forms.CANCELLED;
        }
        const [endpoint, options] = request();
        try {
          return await api.call(endpoint, options);
        } catch (error) {
          if (error.unreachable) throw new api.ApiError('No answer from the server. The credential may have changed. Check the connection before trying again.');
          throw error;
        } finally {
          options.body.token = '';
        }
      },
      onSuccess() {
        closeModal();
        toast(done);
        V.app.reload();
      },
    });
    V.ui.focusEditor(root);
  });

  // A fixed-host connection (Microsoft Entra Application Proxy) signs in with a certificate. Its key is replaced in
  // steps the server keeps apart: prepare (nothing changes), register the public certificate in the tenant, test,
  // then activate under an approval. Until activation the current key stays in place.
  const sha256 = async (der) => (der ? Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', der)), (n) => n.toString(16).padStart(2, '0')).join('') : '');
  const connectionHref = (id) => `#consumers/connections/${encodeURIComponent(id)}`;
  const connectionManagement = (p, review) => may('manage') && html`
    ${linkButton('Edit connection', `${connectionHref(p.id)}/edit`)}
    ${review && !api.isSample() && html`<p role="status">${p.inUse
      ? 'This connection is now in use. You cannot delete it.'
      : 'Review the connection before deleting it. Deletion also removes the saved credential.'}</p>`}
    ${!p.inUse && button('Delete connection…', { action: 'delete-connection' })}`;
  views.connection = {
    section: 'consumers', parent: ['consumers/connections', 'Connections'], title: (d) => d.profile.name,
    async load({ id, consumer, certificate }) {
      const [{ connectionProfiles }, { adapters }] = await Promise.all([load('connectionProfiles'), load('adapters')]);
      const profile = connectionProfiles.find((p) => p.id === id);
      const adapter = adapters.find((a) => a.type === profile?.adapter);
      if (!profile) throw new api.ApiError('No connection with that ID.', { status: 404 });
      if (adapter?.capabilities.async_external_actor) {
        const { hosts } = await load('hosts');
        return { profile, adapter, host: hosts.find((h) => h.connection_profile_id === id) };
      }
      if (!isCertificateCredential(adapter, profile.config)) return { profile, adapter };
      const [der, prepared, target] = await Promise.all([
        load('connectionCertificate', { id }).catch(() => null),
        profile.credentialCertificatePrepared ? load('preparedConnectionCertificate', { id }).catch(() => null) : Promise.resolve(null),
        consumer && may('manage') && profile.deviceIdentity && profile.status === 'ok' && !profile.notContactedSinceRestore
          ? load('consumer', { id: consumer }).catch(() => null) : null,
      ]);
      const continueBinding = target && target.id === consumer && target.connectionProfileId === id
        ? `#consumers/${encodeURIComponent(consumer)}/bind${certificate ? '?certificate=' + encodeURIComponent(certificate) : ''}` : '';
      return { profile, adapter, continueBinding, fingerprint: await sha256(der).catch(() => ''), preparedFingerprint: await sha256(prepared).catch(() => '') };
    },
    render({ profile: p, adapter, host, fingerprint, preparedFingerprint, continueBinding }, { reviewRemoval } = {}) {
      if (!isCertificateCredential(adapter, p.config)) return html`${title(p.name, adapter?.display_name, connectionManagement(p, reviewRemoval))}${connectionPanel(p, adapter, host)}`;
      const base = `/api/v1/connection-profiles/${encodeURIComponent(p.id)}/credential-certificate`;
      const manage = (label, action, extra = {}) => button(label, { action, data: { id: p.id }, allowed: may('manage'), reason: roleReason('manage'), ...extra });
      return html`${title(p.name, adapter.display_name, connectionManagement(p, reviewRemoval))}
        ${panel('Credential certificate', html`${identitySummary(p)}
          ${!p.deviceIdentity && setupHelp(adapter)}
          <p><strong>This is the certificate VERNIMP signs in with.</strong> Only the public certificate can be downloaded. The private key never leaves VERNIMP.</p>
          <dl class="definition"><div><dt>Connection</dt><dd>${connectionState(p, adapter)}</dd></div>
            <div><dt>Fingerprint (SHA-256)</dt><dd><code class="break" id="credential-fingerprint">${fingerprint || 'Could not read the public certificate'}</code></dd></div>
            <div><dt>Expires</dt><dd id="credential-expires">${V.ui.when(p.credentialCertificateNotAfter)}</dd></div></dl>
          ${p.deviceIdentity && html`<details><summary>Required access</summary>${setupHelp(adapter)}</details>`}
          <p>Testing verifies sign-in and identity. Read inventory separately to check access to each destination. A read cannot prove permission to change it.</p>
          <div class="actions">${!api.isSample() && (V.app?.session?.activeTenantId ? V.fileButton('publicCredential', 'Download certificate', { id: p.id }) : html`<a class="button" href="${base}" download="vernimp-connection.cer">Download certificate</a>`)}
          ${manage('Test connection', 'test-connection')}${continueBinding && linkButton('Continue to binding', continueBinding, 'primary')}</div>`)}
        ${panel('Published applications', html`<p>${p.environment === 'production' ? 'This reads a production system. It does not change a published application.' : 'Reads the published applications and their configured certificates.'} Register the credential first.</p>
          ${button('Read what is published…', { action: 'connection-inventory', allowed: may('manage'), reason: roleReason('manage') })}`)}
        ${panel('Replace the credential', p.credentialCertificatePrepared
          ? html`<div id="credential-prepared"><p><strong>A replacement certificate is prepared. It is not active.</strong> The current key stays in place and keeps working until you activate the replacement.</p>
            <ol class="spaced-list">
              <li><strong>Register it.</strong> Download the public certificate and add it to the application registration in the tenant. Sign-in with the new key only works once it is registered there.</li>
              <li><strong>Activate.</strong> An administrator approves it and VERNIMP signs in with the new key. If that fails, nothing changes: the current key and the prepared key stay, and the approval is not used up.</li>
            </ol>
            <dl class="definition"><div><dt>Fingerprint of the replacement (SHA-256)</dt><dd><code class="break" id="prepared-fingerprint">${preparedFingerprint || 'Could not read the prepared certificate'}</code></dd></div></dl>
            <div class="actions">${!api.isSample() && (V.app?.session?.activeTenantId ? V.fileButton('nextCredential', 'Download the replacement', { id: p.id }) : html`<a class="button" href="${base}/prepared" download="vernimp-connection-new.cer">Download the replacement</a>`)}
              ${manage('Activate the replacement…', 'activate-credential', { tone: 'primary' })}
              ${manage('Discard the replacement…', 'discard-credential', { tone: 'danger' })}</div></div>`
          : html`<div id="credential-not-prepared"><p>Replacing the credential takes four steps, and nothing changes in the first three: prepare a replacement, register its public certificate in the tenant, test, then activate it. The current key stays active until then.</p>
            <div class="actions">${manage('Prepare a replacement…', 'prepare-credential')}</div></div>`)}`;
    },
  };

  const thisConnection = () => V.current.data.profile;
  views['connection-edit'] = {
    base: ({ id }) => connectionHref(id),
    opener: ({ id }) => `${connectionHref(id)}/edit`,
    title: 'Edit connection',
    load: (_route, { profile, adapter }) => ({ profile, adapter }),
    bind(_root, { profile, adapter }, _route, { host, labelledBy, onSaved, onCancel }) {
      const fixed = profile.environmentLocked || adapter?.connection || adapter?.capabilities.async_external_actor;
      const field = fixed
        ? { name: 'environment', type: 'display', flag: false, value: environment(profile.environment), label: 'Environment', hint: 'This connection’s environment is fixed.' }
        : { ...V.settingsFields.environment(profile.environment), hint: 'Changing the environment updates every consumer that uses this connection.',
          options: V.settingsFields.environment().options.filter((o) => !profile.allowLoopback || o.value === 'lab') };
      V.forms.mount(host, {
        id: 'connection-edit', labelledBy, onCancel, submit: 'Save connection',
        fields: [{ ...connectionName(), value: profile.name }, field],
        onSubmit: (body) => api.call('updateConnectionProfile', { params: { id: profile.id }, body })
          .catch((error) => { throw explainAddressRefusal(error, ['environment']); }),
        onSuccess() { toast('Connection saved.'); return onSaved(); },
      });
    },
  };

  V.actions.register('delete-connection', () => {
    const p = thisConnection();
    return V.pieces.confirmAction({
      heading: 'Delete connection', confirm: 'Delete connection', tone: 'danger', hasKey: false,
      body: html`<p>Deleting <strong>${p.name}</strong> removes this connection and its saved credential.</p>
        <div class="field"><label for="delete-connection-name">Type ${p.name} to confirm</label>
          <input id="delete-connection-name" autocomplete="off" spellcheck="false" aria-required="true"></div>`,
      request(root) {
        const field = $('#delete-connection-name', root);
        if (field.value !== p.name) {
          field.focus();
          throw new api.ApiError('Type the connection name exactly as shown.');
        }
        return ['deleteConnectionProfile', { params: { id: p.id }, body: { confirmName: field.value } }];
      },
      done: 'Connection deleted.', after: () => { location.hash = '#consumers/connections'; },
    });
  });
  V.actions.register('prepare-credential', () => {
    const p = thisConnection();
    return V.approvals.perform({
      heading: `Prepare a replacement credential for ${p.name}`, confirm: 'Prepare replacement', hasKey: false,
      body: html`<p>VERNIMP creates a new key pair and keeps the private key. <strong>Nothing changes yet:</strong> the current key stays active, and nothing is sent to the tenant. Afterwards you download the public certificate, register it there, and activate it.</p>`,
      request: () => ['prepareConnectionCertificate', { params: { id: p.id } }],
      done: 'A replacement is prepared. It is not active. Download and register its public certificate.', after: () => V.app.reload(),
    });
  });
  V.actions.register('discard-credential', () => {
    const p = thisConnection();
    return V.approvals.perform({
      heading: `Discard the prepared replacement of ${p.name}`, confirm: 'Discard replacement', tone: 'danger', hasKey: false,
      body: html`<p>The prepared certificate and its private key are deleted. The current key stays active and is not touched.</p>`,
      request: () => ['discardConnectionCertificate', { params: { id: p.id } }],
      done: 'The prepared replacement was discarded.', after: () => V.app.reload(),
    });
  });
  V.actions.register('test-connection', (el) => {
    el.closest?.('[popover]')?.hidePopover();
    const context = V.actions.context(el);
    if (el.dataset.device) {
      const { id, name } = el.dataset;
      return V.approvals.perform({
        heading: `Test the connection to ${name}`, confirm: 'Test connection', hasKey: false,
        body: html`<p>VERNIMP reads the device identity with the saved API token and records it on first contact. This read needs no production approval.</p>
          <p>The test leaves device settings and deliveries unchanged. If the device rejects the token, replace it before testing again.</p>`,
        request: () => ['testConnection', { params: { id } }],
        done: 'The device identity check succeeded. Write access and live certificates were not tested.',
      }).finally(() => context ? context.reload() : V.app.reload());
    }
    const p = context?.data.connectionProfiles.find((profile) => profile.id === el.dataset.id) || thisConnection();
    return V.approvals.perform({
      heading: `Test the connection ${p.name}`, confirm: 'Test connection', hasKey: false,
      body: html`<p>VERNIMP signs in with the <strong>current</strong> key and checks which identity it reaches. A test that works marks the connection as working and closes the alerts that said it was rejected, unregistered or not yet contacted.</p>`,
      request: () => ['testConnection', { params: { id: p.id } }],
      done: 'Sign-in and identity check worked with the current key.', after: () => context ? context.reload() : V.app.reload(),
    });
  });
  V.actions.register('activate-credential', () => {
    const p = thisConnection();
    return V.approvals.perform({
      heading: `Activate the replacement credential of ${p.name}`,
      body: html`<p><strong>Register the public certificate in the tenant first.</strong> Pressing the button makes VERNIMP sign in with the new key. If that works, the new key becomes the credential and the previous key is removed from the live vault; if it fails, nothing changes and the approval is not used up.</p>`,
      question: { action: 'credential_replace', connectionProfileId: p.id },
      subjects: [{ type: 'connection_profile', id: p.id, name: p.name, environment: p.environment }],
      confirmObject: { type: 'connection_profile', id: p.id },
      confirm: 'Activate replacement', hasKey: false,
      request: () => ['activateConnectionCertificate', { params: { id: p.id } }],
      done: 'The replacement is active. The previous key was removed.', after: () => V.app.reload(),
    });
  });

  V.actions.register('connection-inventory', () => {
    const { profile: p, adapter } = V.current.data;
    const kind = adapter.binding_kinds.find((b) => b.kind === 'app_proxy_custom_domain');
    return V.approvals.perform({
      heading: `Read what is published through ${p.name}`,
      body: html`<p>${p.environment === 'production' ? 'This is a read of a production system.' : 'This reads the published application list.'} No application or certificate is changed. Inventory does not create or remove bindings when ownership changes.</p>`,
      confirm: 'Read inventory', hasKey: false, wide: true,
      request: () => ['connectionInventory', { params: { id: p.id } }],
      showResult: (r) => html`<p>These are the certificates reported by the management service, not a live check of what is served.</p>
        ${r.partial && html`<p class="notice">Only some of the inventory could be read.</p>`}${r.cause && V.causes.block(r.cause, { step: false })}
        ${r.inventory.places?.length ? table(['Application', 'External address', 'Configured certificate', ''], r.inventory.places.map((place) => [
          place.name, html`<code class="break">${place.external_url || 'Not reported'}</code>`,
          place.cause ? V.causes.block(place.cause, { step: false }) : html`${place.subject || 'No certificate reported'}${place.thumbprint && html`<small>SHA-1 thumbprint: <code class="break">${place.thumbprint}</code></small>`}${place.not_after && html`<small>Expires ${V.ui.when(place.not_after)}</small>`}`,
          place.managed && kind ? linkButton('Manage this certificate here', `#consumers/new?connection=${encodeURIComponent(p.id)}&kind=${encodeURIComponent(kind.kind)}&place=${encodeURIComponent(place.binding)}`) : '',
        ]), 'Published applications') : empty('No published applications reported', 'Check that the registration owns the applications you expect to manage.')}`,
    });
  });

  V.actions.register('read-connection-expiry', (el) => {
    const { id, name } = el.dataset;
    const only = el.dataset.token === 'only';
    return V.approvals.perform({
      heading: `Read ${only ? '' : 'certificate and '}token expiry of ${name}`, confirm: 'Read now', hasKey: false,
      body: html`<p>VERNIMP signs in with the saved API token and reads ${only ? '' : 'the current certificate and '}the expiry date of the token. Nothing is changed.</p>`,
      request: () => ['connectionInventory', { params: { id } }],
      showResult: ({ inventory, cause }) => html`${cause && V.causes.block(cause, { step: false })}
        <dl class="definition">
          <div><dt>API token expires</dt><dd id="connection-token-expires">${inventory.credential_expires_at
            ? html`${V.ui.when(inventory.credential_expires_at)}<small>VERNIMP does not warn before this date. Replace the token earlier with Replace credential.</small>` : only ? 'The token names no expiry date.' : 'Not reported'}</dd></div>
          ${(only ? [] : inventory.places || []).map((place) => html`<div><dt>${place.name}</dt><dd>${place.cause && V.causes.block(place.cause, { step: false })}
            ${(inventory.objects || []).filter((o) => o.fingerprint === place.thumbprint).map((o) => html`${o.dns_names?.join(', ') || 'No DNS names'}`)}
            <small>Expires ${V.ui.when(place.not_after)}</small><small>SHA-256: <code class="break">${place.thumbprint}</code></small></dd></div>`)}
        </dl>`,
    });
  });

  // ---- renewal policy -------------------------------------------------------------------------
  const RENEWAL_SHARE = { min: 17, max: 66 };
  const shareText = (share) => share ? `When ${share}% of the lifetime is left` : 'Automatic';
  const certificates = (n) => `${n} certificate${n === 1 ? '' : 's'}`;

  function renewalDefaultPanel(policy) {
    const share = policy.renewalSharePercent || 0;
    return panel('Default renewal time', html`
      ${V.ui.facts([['Renewal starts', shareText(share), share
        ? 'If the CA recommends an earlier time, for example before a mass revocation, that time applies.'
        : 'VERNIMP follows the CA’s recommendation or the AD CS template. Without one, renewal starts after two thirds of the lifetime.']])}
      <p>The default applies to every certificate without its own number of days. Certificates renewed by an ACME, SCEP or EST client and manually signed certificates keep their own schedule.</p>
      ${may('manage') && html`<div class="actions">${button('Change default…', { action: 'renewal-default' })}</div>`}`);
  }

  function renewalDefaultReview(change) {
    const { dueNow, due, examples } = change;
    const moved = change.earlier + change.later;
    const others = [change.ownDays && `${certificates(change.ownDays)} with their own number of days`, change.managedElsewhere && `${certificates(change.managedElsewhere)} renewed by a client or signed manually`].filter(Boolean);
    return html`
      ${V.ui.facts([
        ['New default', shareText(change.sharePercent), `Now: ${shareText(change.currentSharePercent).toLowerCase()}`],
        ['Change their date', `${moved} of ${certificates(change.certificates)}`, moved ? `${change.earlier} earlier, ${change.later} later` : ''],
        ['Due at once', certificates(dueNow), dueNow ? html`VERNIMP orders them one after another until ${V.ui.dateTime(change.dueUntil)}. The certificate that expires first comes first.` : ''],
        change.issuerEarlier && ['CA asks earlier', certificates(change.issuerEarlier), 'They keep the earlier date from the CA or the AD CS template.'],
      ].filter(Boolean))}
      ${others.length > 0 && html`<p>Not affected: ${others.join(' and ')}.</p>`}
      ${dueNow > 0 && html`<h3>Certificates due at once</h3>
        ${table(['Certificate', fit('Environment'), fit('Renewal until now'), fit('New renewal'), fit('Expires')], due.map((c) => [
          html`<span class="break">${c.name}</span>`, environment(c.environment), V.ui.dateTime(c.before), V.ui.dateTime(c.renewsAt), V.ui.date(c.notAfter)]), 'Certificates due at once')}
        ${dueNow > due.length && html`<p class="muted">The first ${due.length} of ${dueNow} are shown.</p>`}
        <p>Approvals apply as before. A production certificate without a standing approval waits for one.</p>`}
      <details><summary>Renewal by lifetime</summary>
        ${table(['Lifetime', 'Renewal starts'], examples.map((e) => [`${e.lifetimeDays} days`, `${e.daysLeft} days before expiry`]), 'Renewal by lifetime')}
        <p class="muted">At least a sixth of the lifetime and three days always stay for further attempts.</p>
      </details>
      <p class="form-error" id="renewal-default-error" role="alert"></p>`;
  }

  V.actions.register('renewal-default', () => {
    if (!may('manage') || api.isSample()) return;
    const current = V.current.data.renewalSharePercent || 0;
    const edit = (share) => {
      const root = V.ui.openModal(html`<h2 id="modal-title" tabindex="-1">Change default renewal time</h2>
        <div id="renewal-default-form"></div>`);
      V.forms.mount($('#renewal-default-form', root), {
        id: 'renewal-default', labelledBy: 'modal-title', submit: 'Review change', onCancel: closeModal,
        fields: [
          { name: 'mode', label: 'When to renew', type: 'select', required: true, noPlaceholder: true, value: share ? 'share' : 'auto',
            options: [{ value: 'auto', label: 'Automatic' }, { value: 'share', label: 'Choose a share of the lifetime' }],
            hint: 'Automatic follows the CA’s recommendation or the AD CS template, otherwise two thirds of the lifetime.' },
          { name: 'share', label: 'Lifetime left at renewal (percent)', type: 'number', required: true, ...RENEWAL_SHARE, value: share || 33, showWhen: (v) => v.mode === 'share',
            hint: `${RENEWAL_SHARE.min} to ${RENEWAL_SHARE.max}. With 33 percent, a 90-day certificate renews about 30 days before expiry and a 47-day certificate about 16 days before.` },
        ],
        onSubmit: (v) => api.call('renewalDefault', { query: { sharePercent: v.mode === 'share' ? Number(v.share) : 0 } }),
        onSuccess: (change) => review(change),
      });
      V.ui.focusEditor(root);
    };
    const review = (change) => {
      const same = change.sharePercent === current;
      const root = V.ui.openModal(html`<h2 id="modal-title" tabindex="-1">Review default renewal time</h2>
        ${renewalDefaultReview(change)}
        <div class="dialog-footer">
          <button type="button" id="renewal-default-back">Back</button>
          <button type="button" class="primary" id="renewal-default-save" ${same && html`disabled`}>Save default</button>
        </div>`, { wide: true });
      $('#modal-title', root).focus();
      $('#renewal-default-back', root).onclick = () => edit(change.sharePercent);
      const save = $('#renewal-default-save', root);
      save.onclick = async () => {
        save.disabled = true;
        try {
          await api.call('setRenewalDefault', { body: { sharePercent: change.sharePercent, currentSharePercent: current } });
          closeModal();
          toast('Default renewal time saved.', { tone: 'success' });
          V.app.reload();
        } catch (error) {
          save.disabled = false;
          put($('#renewal-default-error', root), V.forms.explain(error));
        }
      };
    };
    edit(current);
  });

  views['settings-policy'] = {
    section: 'settings',
    title: 'Renewal policy',
    load: () => load('policy'),
    render: (policy) =>
      html`${settingsTitle('policy', 'When certificates renew, and what VERNIMP does when a renewal or delivery fails.')}
        ${renewalDefaultPanel(policy)}
        ${panel('Renewal and rollback', html`<div id="form-host"></div>
          ${!may('manage') && html`<p class="notice">${roleReason('manage')} The values are shown, not editable.</p>`}`)}`,
    bind(root, policy, _route, { host = $('#form-host', root), labelledBy, onSaved } = {}) {
      const editable = may('manage');
      V.forms.mount(host, {
        id: 'policy-form',
        labelledBy,
        submit: editable ? 'Save policy' : '',
        redrawOn: [],
        fields: [
          { name: 'autoRollback', label: 'Roll back by itself when a delivery cannot be verified live', type: 'checkbox', value: policy.autoRollback, hint: 'Recommended. If the new certificate is not served after a delivery, the previous selection is restored and checked again, without waiting for a person.' },
          { name: 'expiryAlertDays', label: 'Warn this many days before a certificate expires', type: 'number', required: true, min: 1, max: 365, value: policy.expiryAlertDays ?? 14, hint: '1 to 365. Short-lived certificates warn later: when a sixth of their lifetime is left, or a third if VERNIMP does not renew them. Discovery uses the same number of days.' },
          { name: 'approvalNoticeDays', label: 'Days of notice for a renewal that needs approval', type: 'number', required: true, min: 1, max: 30, value: policy.approvalNoticeDays, hint: 'VERNIMP warns this many days before an unattended renewal would stop for approval.' },
          !V.ui.inTenant() && { name: 'backupMaxAgeDays', label: 'Warn when a backup is older than this many days', type: 'number', required: true, min: 0, max: 3650, value: policy.backupMaxAgeDays, hint: 'Set to 0 to turn off the backup warning.' },
          { name: 'renewalAttempts', label: 'Attempts per renewal', type: 'number', required: true, min: 1, max: 20, value: policy.renewalAttempts, hint: '1 to 20. After the last failed attempt an alert opens. VERNIMP then tries once a day, and more often near expiry, while the certificate is valid.' },
          { name: 'renewalSpacingHours', label: 'Hours between attempts', type: 'number', required: true, min: 1, max: 720, value: Math.round(policy.renewalSpacingMinutes / 60), hint: '1 to 720 hours (30 days).' },
          { name: 'dnsFixedDelaySeconds', label: 'Wait time when DNS checks are unavailable (seconds)', type: 'number', required: true, min: 10, max: 3600, value: policy.dnsFixedDelaySeconds ?? 60, hint: '10 to 3600 seconds. Before the CA is asked, VERNIMP looks for the challenge record at the zone’s name servers. When none of them can be asked from this server, it waits this long instead.' },
        ].filter(Boolean),
        async onSubmit(v) {
          return api.call('setPolicy', { body: { autoRollback: !!v.autoRollback, renewalAttempts: v.renewalAttempts, renewalSpacingMinutes: v.renewalSpacingHours * 60, dnsFixedDelaySeconds: v.dnsFixedDelaySeconds, approvalNoticeDays: v.approvalNoticeDays, expiryAlertDays: v.expiryAlertDays, backupMaxAgeDays: v.backupMaxAgeDays ?? policy.backupMaxAgeDays } });
        },
        onSuccess(result, _values, submitter) {
          toast('Policy saved.');
          if (onSaved) return onSaved(result, submitter);
          else V.app.reload();
        },
      });
      if (!editable) {
        host.querySelectorAll('input,select,textarea').forEach((el) => (el.disabled = true));
        host.querySelector('.form-actions')?.remove();
      }
    },
  };

  // ---- users ----------------------------------------------------------------------------------
  const ROLE_WORDS = V.ui.roleNames;
  const count = (n, one) => `${n === 0 ? 'no' : n} ${one}${n === 1 ? '' : 's'}`;

  /** What disabling does to the approvals the person gave, said before it is done. */
  async function whatDisablingDoes(id, name, retire = false) {
    const [{ singleUse, standing }, map] = await Promise.all([api.call('userApprovals', { params: { id } }), V.approvals.lookup()]);
    const nameOf = (type, object) => map.get(type + ':' + object)?.name || object;
    const words = (action) => V.approvals.ACTION_WORDS[action] || action;
    return html`<p>${retire
      ? `${name} cannot sign in again. This permanently removes the password, ends all sessions and revokes MCP tokens. The account history stays available. Delete the account afterwards to free the name.`
      : `${name} is signed out at once, loses all MCP tokens and cannot sign in until enabled again.${V.ui.inTenant() && V.app.session.platformAdmin === true ? ' Only a platform administrator can enable the account again.' : ''}`}</p>
      ${id === V.app.session.user.id && html`<p class="notice">This is your own account: you are signed out as soon as you confirm, and another administrator has to enable it again.</p>`}
      <h4>Single-use approvals that are revoked</h4>
      ${singleUse.length
        ? html`<ul class="plain spaced stacked" id="disable-single">${singleUse.map(
            (a) => html`<li><strong>${words(a.action)}</strong><small>${a.objects.map((o) => nameOf(o.type, o.id)).join('; ')} · would have ended ${V.ui.dateTime(a.expiresAt)}</small></li>`,
          )}</ul>`
        : html`<p class="muted" id="disable-single">None: there is no approval of theirs that is still unused.</p>`}
      <h4>Standing approvals that stay in force</h4>
      ${standing.length
        ? html`<ul class="plain spaced stacked" id="disable-standing">${standing.map(
              (a) => html`<li>${a.action ? V.approvals.whatItNames(a, map)
                : html`<strong>Unattended renewal of <a href="#certificates/${encodeURIComponent(a.certificateId)}">${nameOf('certificate', a.certificateId)}</a></strong>`}
                <small>${a.expiresAt ? `Ends ${V.ui.dateTime(a.expiresAt)}` : 'No end date'}</small>
                <small>${a.action ? 'Replace or revoke this grant.' : 'Re-confirm, replace or revoke this renewal approval.'}</small></li>`,
            )}</ul>
            <p>Each standing approval raises an alert for a global administrator to review.</p>`
        : html`<p class="muted" id="disable-standing">None.</p>`}`;
  }

  V.actions.register('disable-user', (el) => {
    const { id, name } = el.dataset;
    return V.confirm.dialog({
      heading: `Disable ${name}`,
      body: whatDisablingDoes(id, name),
      confirm: 'Disable this user',
      danger: true,
      change: { action: 'user.disable', userId: id },
      send: (proof) => api.call('disableUser', { params: { id }, body: proof }),
      done(result) {
        toast(`${name} is disabled: ${count(result.revokedApprovals.length, 'single-use approval')} revoked, ${count(result.standingApprovals.length, 'standing approval')} still in force.`);
        V.app.reload();
      },
    });
  });

  V.actions.register('enable-user', (el) => {
    const { id, name } = el.dataset;
    return V.confirm.dialog({
      heading: `Enable ${name}`,
      body: html`<p>${name} can sign in again. Nothing from before comes back: no session, and no approval that was revoked.</p>`,
      confirm: 'Enable this user',
      change: { action: 'user.enable', userId: id },
      send: (proof) => api.call('enableUser', { params: { id }, body: proof }),
      done() {
        toast(`${name} can sign in again.`);
        V.app.reload();
      },
    });
  });

  function accountEditor(user, mode) {
    const self = mode === 'self';
    const role = mode === 'role';
    const action = self ? 'Change password' : role ? 'Change role' : 'Reset password';
    const title = self ? 'Change your password' : `${action} for ${user.name}`;
    const hint = role
      ? html`<p>Current role · <strong>${ROLE_WORDS[user.role]}</strong>. Team memberships stay the same. Administrator gives full control of this ${V.ui.inTenant() ? 'tenant' : 'installation'}.</p>
          ${user.role === 'admin' && html`<p>Removing administrator access revokes unused single-use approvals. Standing approvals stay active and raise alerts for review.</p>`}`
      : self ? html`<p>Sign in again as <strong>${user.name}</strong> with your new password after the change.</p>`
        : html`<p>Share the new password privately with ${user.name}. Ask them to change it after signing in.${user.disabled === 'true' && ' This account stays disabled.'}</p>`;
    const root = V.ui.openModal(html`<h2 id="modal-title">${title}</h2>${hint}
      <p class="muted">${self ? 'All your sessions end and your MCP tokens are revoked.' : 'All sessions for this account end and its MCP tokens are revoked.'}</p>
      ${V.confirm.note()}<div id="confirm-host"></div>`);
    const host = $('#confirm-host', root);
    const own = V.confirm.passwordFields(self ? 'Current password' : undefined).map(f => ({ ...f, currentPassword: true }));
    const passwordFields = [
      { name: 'password', label: 'New password', type: 'secret', required: true, hint: 'Use at least 12 characters.',
        validate: (v, all) => v.length < 12 ? 'Use at least 12 characters.' : v === all.ownPassword ? 'Choose a password different from your current password.' : '' },
      { name: 'repeat', label: 'Repeat new password', type: 'secret', required: true, validate: (v, all) => v === all.password ? '' : 'The passwords differ. Enter the new password again.' },
    ];
    const roleField = { name: 'role', label: V.ui.inTenant() ? 'New role in this tenant' : 'New global role', type: 'select', required: true,
      options: Object.entries(ROLE_WORDS).filter(([value]) => value !== user.role).map(([value, label]) => ({ value, label })) };
    V.forms.mount(host, {
      id: 'account-form', labelledBy: 'modal-title', submit: action, onCancel: closeModal,
      clearSecrets: true, clearAfterAttempt: ['ownPassword'],
      fields: self ? [...own, ...passwordFields] : [...(role ? [roleField] : passwordFields), ...own],
      async onSubmit(values) {
        if (self) return api.call('changePassword', { body: { ownPassword: values.ownPassword, password: values.password } });
        const change = { action: role ? 'user.change_role' : 'user.reset_password', userId: user.id };
        if (role) change.role = values.role;
        const proof = await V.confirm.proof({ values, body: change, host });
        if (proof === V.forms.CANCELLED) return proof;
        const fields = role ? { role: values.role } : { password: values.password };
        return api.call(role ? 'changeRole' : 'resetPassword', { params: { id: user.id }, body: { ...fields, ...proof } });
      },
      onSuccess() {
        closeModal();
        if (self) return V.app.passwordChanged(user.name);
        toast(role ? `${V.ui.inTenant() ? 'Role' : 'Global role'} changed for ${user.name}.` : `Password reset for ${user.name}.`);
        return V.app.reload();
      },
    });
    $('input, select', host)?.focus();
  }

  V.actions.register('change-password', () => accountEditor(V.app.session.user, 'self'));
  V.actions.register('reset-password', (el) => accountEditor(el.dataset, 'reset'));
  V.actions.register('change-role', (el) => accountEditor(el.dataset, 'role'));

  V.actions.register('retire-user', (el) => {
    const { id, name } = el.dataset;
    return V.confirm.dialog({
      heading: `Retire ${name} permanently?`,
      body: whatDisablingDoes(id, name, true),
      confirm: 'Retire account',
      danger: true,
      change: { action: 'user.retire', userId: id },
      send: (proof) => api.call('retireUser', { params: { id }, body: proof }),
      done() {
        toast(`${name} is retired. Find the account under Retired accounts.`);
        V.app.reload();
      },
    });
  });

  /** Only an account that can no longer sign in is offered for deletion. */
  V.actions.register('delete-user', (el) => {
    const { id, name, source } = el.dataset;
    const local = source === 'local';
    return V.confirm.dialog({
      heading: `Delete ${name} permanently?`,
      body: html`<p>${name} disappears from Users. VERNIMP deletes the sign-in link, MCP tokens and team memberships of this account. This cannot be undone.</p>
        <p>The audit log stays complete and shows the name as <strong>${name} (deleted)</strong>.</p>
        ${local ? html`<p>The user name becomes available for a new account.</p>`
          : html`<p class="notice"><strong>Deleting does not block this person.</strong> If the directory still assigns a VERNIMP role, the next sign-in creates a new account. Remove the assignment in the directory first, or keep the account disabled.</p>`}`,
      confirm: 'Delete permanently',
      danger: true,
      change: { action: 'user.delete', userId: id },
      send: (proof) => api.call('deleteUser', { params: { id }, body: proof }),
      done() {
        toast(`${name} is deleted.`);
        V.app.reload();
      },
    });
  });

  function userActions(user) {
    if (api.isSample()) return '';
    const erase = button('Delete permanently…', { action: 'delete-user', data: { id: user.id, name: user.name, source: user.source } });
    if (user.retired) return html`<div class="row-actions">${erase}</div>`;
    const data = { id: user.id, name: user.name, role: user.role, disabled: String(user.disabled) };
    const local = user.source === 'local';
    const me = user.id === V.app.session.user.id;
    if (user.readOnly) return html`<span class="muted">${user.shared ? 'A platform administrator manages this account.' : 'Managed in the directory.'}</span>`;
    return html`<div class="row-actions">
      ${local && me && button('Change password…', { action: 'change-password' })}
      ${local && !me && button('Change role…', { action: 'change-role', data })}
      ${local && !me && button('Reset password…', { action: 'reset-password', data })}
      ${!(me && V.ui.inTenant()) && !user.enableHeld && (user.disabled ? button('Enable…', { action: 'enable-user', data }) : button('Disable…', { action: 'disable-user', data }))}
      ${local && !me && button('Retire…', { action: 'retire-user', data })}
      ${!local && !me && user.disabled && erase}
    </div>${user.enableHeld && html`<small>A platform administrator disabled this account. Only a platform administrator can enable it again.</small>`}`;
  }

  const accessSettings = {
    requests: ['Certificate requests', 'Allow requests from the portal and enrolled agents. Turning this off blocks new submissions and approvals.'],
    windowsDestinations: ['Windows tray suggestions', 'Let local Windows administrators suggest a destination for new requests. Starts on. When off, a console administrator chooses. Group defaults apply before this setting. Individual host settings take precedence. All requests still need review.'],
    preauthorization: ['Automatic review', 'Use exact server rules for eligible nonproduction requests. Turning this off requires a person to review new requests.'],
    adoption: ['Enrollment without a code', 'Allow hosts to ask to join without a code. An administrator must still approve each host. Turning this off also blocks pending adoptions.'],
    unassigned: ['Hosts outside known networks', 'Allow code-free requests from addresses outside the configured environments. Review the address and choose an environment before adoption.'],
  };

  function accessPanel(policy) {
    if (!policy) return '';
    return panel('Requests and host enrollment', table(['Setting', fit('State'), ''], Object.entries(accessSettings).filter(([feature]) => policy[feature]).map(([feature, [label, hint]]) => {
      const { enabled, locked } = policy[feature];
      const reason = feature === 'unassigned' && !policy.adoption.enabled ? 'Enrollment without a code is off.'
        : feature === 'windowsDestinations' ? 'Certificate requests are off.'
        : feature === 'preauthorization' ? (!policy.requests.enabled ? 'Certificate requests are off.' : 'No rules configured on this server.')
          : 'Disabled by this server.';
      return [html`<strong>${label}</strong><small>${hint}</small>
        ${feature === 'preauthorization' && policy.ruleCount > 0 && html`<small>${count(policy.ruleCount, 'server rule')}</small>`}`,
        chip(enabled ? 'success' : 'neutral', enabled ? 'On' : 'Off'),
        locked ? html`<span class="muted">${reason}</span>` : button(enabled ? 'Turn off…' : 'Turn on…', {
          action: 'access-setting', data: { feature, revision: policy.revision, enabled: String(!enabled) },
        })];
    }), 'Request and host enrollment settings'));
  }

  V.actions.register('access-setting', (el) => {
    const { feature, revision, enabled } = el.dataset;
    const [label, hint] = accessSettings[feature];
    const policy = { feature, revision: Number(revision), enabled: enabled === 'true' };
    const action = policy.enabled ? 'Turn on' : 'Turn off';
    return V.confirm.dialog({
      heading: `${action} ${feature === 'windowsDestinations' ? label : label.toLowerCase()}?`,
      body: html`<p>${hint}</p>
        ${feature === 'windowsDestinations' && html`<p>To change one computer, open <strong>Hosts → This host → Certificate requests</strong>. Browser codes on Windows always leave the choice to the console administrator.</p>`}
        ${!policy.enabled && ['requests', 'preauthorization'].includes(feature) && html`<p>Approved requests that lose permission before work starts can fail. Check their status in Requests.</p>`}
        ${['requests', 'adoption'].includes(feature) && html`<p>Turning this back on restores the previous choice for ${feature === 'requests' ? 'automatic review and Windows tray suggestions' : 'hosts outside known networks'} within this server’s limits.</p>`}`,
      confirm: action,
      change: { action: 'access.configure', policy },
      send: (proof) => api.call('changeAccessPolicy', { body: { ...policy, ...proof } }),
      done() {
        toast(`${label} turned ${policy.enabled ? 'on' : 'off'}.`);
        V.app.reload();
      },
    });
  });

  const groupChoices = { admin: 'Console administrator chooses', host: 'Local Windows administrator can suggest a destination' };
  const effectiveDestination = (h, defaultChoice) => h.choice === 'inherit' ? defaultChoice : h.choice;
  const groupHostIdentity = h => html`<span class="break">${h.environment} · Enrollment ID ${h.id}${!h.eligible && ' · Inactive'}</span>`;
  function windowsGroupPanel(policy) {
    if (!may('manage') || api.isSample() || !policy?.windowsGroups) return '';
    const enabled = policy.requests.enabled;
    const groups = policy.windowsGroups;
    return panel('Windows host groups', html`
      <p>Set a default for new tray requests on several computers. A host setting overrides its group. Hosts outside groups use the system default unless they have an individual setting.</p>
      ${!enabled && html`<p class="notice">Certificate requests are off. Group settings are saved and will apply when requests resume.</p>`}
      ${groups.length ? table(['Group', 'Hosts', 'Group default', 'Actions'], groups.map(g => [
        html`<strong class="break">${g.name}</strong>`,
        html`<details><summary>${count(g.hostIds.length, 'host')}</summary>${policy.windowsHosts.filter(h => g.hostIds.includes(h.id)).map(h =>
          html`<small class="break"><a href="#hosts/${encodeURIComponent(h.id)}">${h.hostname}</a> · ${groupHostIdentity(h)}${h.choice !== 'inherit' && ' · Individual setting'}
            ${enabled && h.eligible && groups.length > 1 && button(html`Move host…<span class="visually-hidden"> ${h.hostname} · Enrollment ID ${h.id} from ${g.name}</span>`,
              { action: 'move-windows-host', data: { id: h.id, from: g.id } })}</small>`)}</details>`,
        groupChoices[g.choice],
        enabled ? html`<div class="row-actions">
          ${button(html`Edit…<span class="visually-hidden"> ${g.name}</span>`, { action: 'windows-group', data: { id: g.id } })}
          ${!g.hostIds.length && button(html`Delete…<span class="visually-hidden"> ${g.name}</span>`, { action: 'delete-windows-group', data: { id: g.id } })}
        </div>` : 'Paused',
      ]), 'Windows host groups') : html`<p class="muted">No groups yet. A host can belong to one group. Groups grant no team access or delivery rights.</p>`}`,
    { count: groups.length, actions: enabled && button('Add group…', { action: 'windows-group' }) });
  }

  V.actions.register('move-windows-host', el => {
    const policy = V.current.data?.policy;
    if (!may('manage') || api.isSample() || !policy?.requests.enabled || !policy.windowsGroups) return;
    const from = policy.windowsGroups.find(g => g.id === el.dataset.from);
    const h = policy.windowsHosts.find(row => row.id === el.dataset.id && row.eligible);
    const targets = policy.windowsGroups.filter(g => g !== from);
    if (!h || !from?.hostIds.includes(h.id) || !targets.length) return;
    const identity = html`<p class="break"><strong>${h.hostname}</strong> · ${groupHostIdentity(h)}</p>`;
    const root = V.ui.openModal(html`<h2 id="modal-title">Move Windows host</h2>
      ${identity}<p class="break">Current group · <strong>${from.name}</strong></p>
      <div id="windows-move-editor"></div>`);
    const editor = root.querySelector('#windows-move-editor');
    V.forms.mount(editor, {
      id: 'windows-move-form', labelledBy: 'modal-title', submit: 'Review move…', onCancel: closeModal,
      fields: [{ name: 'toGroupId', label: 'New group', type: 'select', required: true,
        hint: h.choice === 'inherit' ? 'The new group default will apply immediately on the server.' : 'The individual host setting will still apply.',
        options: targets.map(g => ({ value: g.id, label: g.name })) }],
      onSubmit: values => targets.find(g => g.id === values.toGroupId),
      onSuccess(to) {
        if (!to) return;
        const change = { feature: 'moveWindowsHost', revision: policy.revision,
          move: { hostId: h.id, fromGroupId: from.id, toGroupId: to.id } };
        const before = effectiveDestination(h, from.choice);
        const after = effectiveDestination(h, to.choice);
        return V.confirm.dialog({
          heading: 'Move Windows host?',
          body: html`${identity}
            <p class="break"><strong>Before · ${from.name}</strong><br>${groupChoices[before]}</p>
            <p class="break"><strong>After · ${to.name}</strong><br>${groupChoices[after]}</p>
            ${h.choice !== 'inherit' ? html`<p>The individual host setting stays in effect. It overrides both group defaults.</p>`
              : html`<p>${before === after ? 'Both groups use the same default.' : 'The host will inherit the new group default.'}</p>`}
            <p>Only new tray requests use this setting. Pending requests, review, team access and delivery permissions stay the same.</p>`,
          confirm: 'Move host',
          change: { action: 'access.configure', policy: change },
          send: proof => api.call('changeAccessPolicy', { body: { ...change, ...proof } }),
          done() {
            toast('Host moved. Compatible hosts receive the setting at their next check-in.');
            V.app.reload();
          },
        });
      },
    });
    editor.querySelector('select')?.focus();
  });

  function reviewWindowsGroup(policy, old, updated) {
    const deleting = !updated;
    const change = { feature: deleting ? 'removeWindowsGroup' : 'windowsGroup',
      group: deleting ? { id: old.id } : updated, revision: policy.revision };
    const members = policy.windowsHosts.filter(h => old?.hostIds.includes(h.id) || updated?.hostIds.includes(h.id));
    const system = policy.windowsDestinations.enabled ? 'host' : 'admin';
    const effect = (h, group) => effectiveDestination(h, group?.hostIds.includes(h.id) ? group.choice : system);
    return V.confirm.dialog({
      heading: deleting ? `Delete ${old.name}?` : `Save ${updated.name}?`,
      body: deleting ? html`<p>This group has no members. Deleting it leaves host settings unchanged.</p>` : html`
        ${old && html`<p>Current group · ${old.name} · ${groupChoices[old.choice]}</p>`}
        <p>New default · <strong>${groupChoices[updated.choice]}</strong></p>
        ${members.length ? html`<ul class="plain">${members.map(h => html`<li class="break"><strong>${h.hostname}</strong> · ${groupHostIdentity(h)} ·
          ${!updated.hostIds.includes(h.id) ? 'Leaving' : old?.hostIds.includes(h.id) ? 'Staying' : 'Joining'}
          <small>${h.choice !== 'inherit' ? 'Individual setting retained' : effect(h, old) === effect(h, updated) ? 'Unchanged' : 'New setting'} · ${groupChoices[effect(h, updated)]}</small></li>`)}</ul>`
          : html`<p>No hosts selected.</p>`}
        <p>Only new requests are affected. Pending requests, review, team access, service roles and delivery permissions stay the same.</p>`,
      confirm: deleting ? 'Delete group' : 'Save group', danger: deleting,
      change: { action: 'access.configure', policy: change },
      send: proof => api.call('changeAccessPolicy', { body: { ...change, ...proof } }),
      done() {
        toast(deleting ? 'Group deleted.' : 'Group saved. Compatible hosts receive the setting at their next check-in.');
        V.app.reload();
      },
    });
  }

  V.actions.register('delete-windows-group', el => {
    const policy = V.current.data?.policy;
    const g = policy?.windowsGroups?.find(row => row.id === el.dataset.id);
    if (may('manage') && !api.isSample() && policy?.requests.enabled && g && !g.hostIds.length) return reviewWindowsGroup(policy, g, null);
  });
  V.actions.register('windows-group', el => {
    const policy = V.current.data?.policy;
    if (!may('manage') || api.isSample() || !policy?.requests.enabled || !policy.windowsGroups) return;
    const group = policy.windowsGroups.find(g => g.id === el.dataset.id);
    if (el.dataset.id && !group) return;
    const used = new Set(policy.windowsGroups.filter(g => g !== group).flatMap(g => g.hostIds));
    const root = V.ui.openModal(html`<h2 id="modal-title">${group ? 'Edit Windows host group' : 'Add Windows host group'}</h2>
      <p>Host settings take precedence. Removing a member restores the system default on hosts set to inherit. To delete a group, save it without members first.</p>
      <div id="windows-group-editor"></div>`);
    const host = root.querySelector('#windows-group-editor');
    V.forms.mount(host, {
      id: 'windows-group-form', labelledBy: 'modal-title', submit: 'Review group…', onCancel: closeModal,
      fields: [
        { name: 'name', label: 'Group name', required: true, value: group?.name || '',
          hint: 'Use up to 64 letters, digits, spaces, dots, hyphens or underscores. Start with a letter or digit.',
          validate: value => !/^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$/.test(value.trim()) ? 'Enter a valid group name.'
            : policy.windowsGroups.some(g => g !== group && g.name.toLowerCase() === value.trim().toLowerCase()) ? 'Choose a unique group name.' : '' },
        { name: 'choice', type: 'radio', label: 'Destination for new tray requests', value: group?.choice || 'admin',
          options: Object.entries(groupChoices).map(([value, label]) => ({ value, label })) },
        { name: 'hostIds', type: 'choices', label: 'Windows hosts', value: group?.hostIds || [],
          hint: 'Each host can belong to one group. To move a host, expand its current group’s host list and choose Move host.',
          emptyText: 'No unassigned Windows hosts. Enroll a computer and wait for its first Windows check-in.',
          options: policy.windowsHosts.filter(h => !used.has(h.id) && (h.eligible || group?.hostIds.includes(h.id))).map(h => ({ value: h.id, label: h.hostname,
            hint: html`${groupHostIdentity(h)}${h.choice !== 'inherit' && ' · Individual setting · ' + groupChoices[h.choice]}` })) },
      ],
      onSubmit: values => ({ ...(group && { id: group.id }), name: values.name.trim(), choice: values.choice, hostIds: values.hostIds }),
      onSuccess: updated => reviewWindowsGroup(policy, group, updated),
    });
    host.querySelector('input')?.focus();
  });

  const userState = (u) => u.retired ? 'Retired' : u.disabled ? 'Disabled' : 'Active';
  views['settings-users'] = {
    section: 'settings',
    title: 'Users',
    async load() {
      if (!may('manage')) return null;
      const [users, policy] = await Promise.all([load('users'), api.isSample() ? null : load('accessPolicy')]);
      return { ...users, policy };
    },
    render(data) {
      if (!data) return html`${settingsTitle('users', 'Who can sign in, and what each role may do.')}${panel('Users', html`<p>${roleReason('manage')}</p>`)}`;
      const users = data.users.filter((u) => !u.retired);
      const retired = data.users.filter((u) => u.retired);
      const tenant = V.ui.inTenant();
      const roleLabel = tenant ? 'Role in this tenant' : 'Global role';
      return html`${settingsTitle('users', tenant ? 'Who can sign in to this tenant, and what each role may do.' : 'Who can sign in, and what each role may do.', addButton('Add a user', '#settings/users/new', true))}
        ${panel('Users', html`${V.tables.list('user', users, {
          caption: 'Users', noun: 'users', placeholder: 'Search name or role', sort: 'name',
          search: (u) => [u.name, ROLE_WORDS[u.role] || u.role, V.ui.accessWords(u).source], ids: (u) => [u.id],
          filters: [
            { id: 'role', label: tenant ? 'Filter by role in this tenant' : 'Filter by global role', all: 'All roles', value: (u) => u.role, words: (role) => ROLE_WORDS[role] || role },
            { id: 'source', label: 'Filter by sign-in', all: 'All sign-ins', value: (u) => V.ui.accessWords(u).source },
            { id: 'state', label: 'Filter by state', all: 'All states', value: userState },
          ],
          columns: [
            { id: 'name', label: 'Name', locked: true, value: (u) => u.name, cell: (u) => html`<strong>${u.name}</strong>${u.shared && html`<small>Also has access outside this tenant</small>`}` },
            { id: 'role', label: roleLabel, value: (u) => ROLE_WORDS[u.role] || u.role,
              cell: (u) => html`${ROLE_WORDS[u.role] || u.role}${u.source !== 'local' && html`<small>Assigned at directory sign-in</small>`}` },
            { id: 'source', label: 'Signs in with', fit: true, value: (u) => V.ui.accessWords(u).source, cell: (u) => V.ui.accessWords(u).source },
            { id: 'state', label: 'State', fit: true, value: userState, cell: (u) => chip(userState(u) === 'Active' ? 'success' : 'neutral', userState(u)) },
            { id: 'actions', label: 'Actions', locked: true, cell: userActions },
          ],
        })}${retired.length > 0 && html`<details class="destination" data-detail="retired-users"><summary>Retired accounts (${retired.length})</summary>
            ${table(['Name', roleLabel, 'Actions'], retired.map((u) => [html`<strong>${u.name}</strong>`, ROLE_WORDS[u.role] || u.role, userActions(u)]), 'Retired accounts')}</details>`}`, { count: users.length })}
        <p class="muted">Directory users appear after their first sign-in. Disable an account to block the person. Delete a disabled account that is no longer needed. ${tenant ? 'Change their passwords and group assignments in the directory.' : html`Change their passwords in the directory and their role mappings under <a href="#settings/signin">Sign-in</a>.`} Manage team access under <a href="#settings/teams">Teams</a>.</p>
        ${accessPanel(data.policy)}
        ${windowsGroupPanel(data.policy)}
        ${panel('What the roles may do', html`<ul class="plain spaced">
          <li><strong>Requester</strong> uses the request portal.</li>
          <li><strong>Team access only</strong> works within assigned teams.</li>
          <li><strong>Viewer</strong> reads across the ${tenant ? 'tenant' : 'installation'}.</li>
          <li><strong>Operator</strong> also delivers, redelivers, previews and retries.</li>
          <li><strong>Administrator</strong> also issues, force-renews, rolls back, imports, creates and changes settings and users.</li></ul>`)}`;
    },
  };

  views['settings-users-new'] = {
    base: '#settings/users',
    title: 'New user',
    description: 'Create a local account with a user name and password.',
    load: async () => ({}),
    bind(_root, _data, _route, { host, labelledBy, onCancel, onSaved }) {
      V.forms.mount(host, {
        id: 'user-form',
        labelledBy,
        intro: V.confirm.note(),
        submit: 'Add user',
        onCancel,
        redrawOn: [],
        clearSecrets: true,
        fields: [
          { name: 'username', label: 'User name', type: 'text', required: true, hint: '1 to 64 characters: a-z, 0-9, dot, hyphen, underscore.', validate: (v) => (/^[a-z0-9._-]{1,64}$/.test(v) ? '' : 'Use 1 to 64 of a-z, 0-9, dot, hyphen, underscore.') },
          { name: 'role', label: 'Role', type: 'select', required: true, value: 'viewer', noPlaceholder: true, options: Object.entries(ROLE_WORDS).map(([value, label]) => ({ value, label })) },
          { name: 'password', label: 'Password', type: 'secret', required: true, hint: 'At least 12 characters.', validate: (v) => (v.length >= 12 ? '' : 'Use at least 12 characters.') },
          { name: 'repeat', label: 'Password again', type: 'secret', required: true, validate: (v, all) => (v === all.password ? '' : 'The two passwords differ.') },
          ...V.confirm.passwordFields(),
        ],
        async onSubmit(v) {
          const proof = await V.confirm.proof({ values: v, body: { action: 'user.create', username: v.username, role: v.role }, host });
          if (proof === V.forms.CANCELLED) return proof;
          return api.call('createUser', { body: { username: v.username, password: v.password, role: v.role, ...proof } });
        },
        onSuccess(result) {
          toast('User added.');
          return onSaved(result);
        },
      });
    },
  };

})();
