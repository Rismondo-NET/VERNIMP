// The tenants of an installation: what each one needs, and everything a platform administrator does with one as a
// whole. Being listed here gives nobody access: the session alone says which tenants a person may enter.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, chip, title, empty, may, button, closeModal, toast, clock, date, dateTime, when, span, day, $ } = V.ui;
  const { api } = V;

  // ---- names and words ------------------------------------------------------------------------
  const validId = (id) => typeof id === 'string' && /^[a-z0-9][a-z0-9_-]{0,127}$/.test(id);
  const validName = (name) => /^[\p{L}\p{N}][\p{L}\p{N}\p{M} ._&'()-]{0,127}$/u.test(name);
  const nameHelp = "Up to 128 letters, numbers, spaces and . _ & ' ( ) -";
  const checkName = (v) => validName(v.trim()) ? '' : "Start with a letter or number. Use letters, numbers, spaces and . _ & ' ( ) - only.";
  const plural = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;
  const list = (words) => new Intl.ListFormat('en-GB', { type: 'conjunction' }).format(words);
  const environmentName = (value) => V.ui.ENVIRONMENTS[value] || value;
  const none = html`<span class="muted">—</span>`;
  const noNumber = html`<span class="num muted">—</span>`; // below the numbers of its column
  function size(bytes) {
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let n = Math.abs(bytes), i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return `${n >= 100 || i === 0 ? Math.round(n) : n.toFixed(1).replace(/\.0$/, '')} ${units[i]}`;
  }
  const nameOf = (row) => row.state === 'deleted' ? row.formerName || 'Deleted tenant' : row.name;
  const here = (row) => row.id === V.app.session.activeTenantId;

  // ---- what state a tenant is in ----------------------------------------------------------------
  const STATES = {
    active: ['success', 'Active'], opening: ['info', 'Opening'], closed: ['error', 'Closed'], suspending: ['info', 'Suspending'],
    suspended: ['neutral', 'Suspended'], deleting: ['warning', 'Being deleted'], deleted: ['neutral', 'Deleted'],
  };
  function stateOf(row) {
    if (row.state !== 'active') return row.state;
    if (row.change?.kind === 'suspending') return 'suspending';
    return row.closedReason ? 'closed' : row.open === false ? 'opening' : 'active';
  }
  // The server is still at work: the page asks again every two seconds until it is done.
  const moving = (row) => ['suspending', 'opening'].includes(stateOf(row)) || ['suspended', 'deleting'].includes(row.state) && row.open === true;

  const stored = (row) => (row.databaseBytes || 0) + (row.backupBytes || 0);
  const nobody = (row) => Array.isArray(row.administrators) && !row.administrators.length && !row.administratorGroups?.length;
  const attention = (row) => stateOf(row) === 'closed' || row.state === 'active' && (row.openProblems > 0 || nobody(row)) || row.certificates?.expired > 0 || !!row.networksFault;
  const FILTERS = [['attention', 'Needs attention'], ['active', 'Active'], ['suspended', 'Suspended'], ['deleting', 'Being deleted']];
  const filterMatch = (row, wanted) => wanted === 'attention' ? attention(row) : wanted === 'suspended' ? ['suspending', 'suspended'].includes(stateOf(row)) : row.state === wanted;

  function workText({ requests = 0, runningJobs = 0 } = {}) {
    const running = [requests && plural(requests, 'request'), runningJobs && plural(runningJobs, 'job')].filter(Boolean);
    return running.length ? `${list(running)} still running` : '';
  }
  /** What a person needs to know about the state, under its word. */
  function stateNote(row, { short = false } = {}) {
    const state = stateOf(row), { change } = row;
    if (state === 'suspending') {
      const running = workText(change.work);
      const left = Date.parse(change.endsAt) - clock.now();
      if (!running) return 'Nothing runs any more.';
      return `${running}. ${left > 0 ? `VERNIMP cancels this work in ${span(left)}.` : 'VERNIMP has cancelled this work and waits until it stops.'}`;
    }
    if (state === 'deleting') return !change?.endsAt ? 'It has no date, so it is never erased. Restore it, then delete it again.'
      : Date.parse(change.endsAt) > clock.now() ? html`Will be erased on ${date(change.endsAt)}` : 'Will be erased within the next hour';
    if (state === 'suspended') return html`Since ${date(row.stateSince)}`;
    if (state === 'closed') return short ? row.closedReason?.replace(/\. .*$/s, '.') : row.closedReason;
    return '';
  }

  // ---- networks ---------------------------------------------------------------------------------
  const networkUse = (n) => n.connections ? 'Agents and connections' : 'Agents only';
  // Only the server knows the networks of a row: the first tenant uses the addresses of the installation.
  const validAssignment = (a) => Array.isArray(a?.networks) && Array.isArray(a.dnsServers) &&
    a.networks.every((n) => typeof n?.network === 'string' && typeof n.environment === 'string' && typeof n.connections === 'boolean') &&
    a.dnsServers.every((d) => typeof d === 'string');
  const validNetworks = (row) => row.networks === undefined || (validAssignment(row) && typeof row.assignmentRevision === 'string' &&
    (row.networksFault === undefined || typeof row.networksFault === 'string'));
  const sameAssignment = (...rows) => new Set(rows.map((a) =>
    JSON.stringify([a.networks.map((n) => [n.network, n.environment, n.connections]), a.dnsServers]))).size === 1;
  const editable = (row) => row.state === 'active' || row.state === 'suspended';
  const canAssign = (row) => editable(row) && row.isDefault === false && Array.isArray(row.networks);
  const networkList = (rows, dnsServers = []) => html`<ul class="plain">${rows.map((n) =>
    html`<li><code class="break">${n.network}</code> · ${environmentName(n.environment)} · ${networkUse(n)}</li>`)}
    ${dnsServers.length > 0 && html`<li>DNS for ACME validation · <code class="break">${dnsServers.join(', ')}</code></li>`}</ul>`;
  const networkWords = (row) => row.networksFault ? 'Damaged' : !row.networks ? row.isDefault ? 'Installation settings' : '' : row.networks.map((n) => n.network).join(', ');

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
  const networkHelp = html`<p id="networks-help">Computers with an agent report from these private networks. For connections, this server also reaches devices, watched services and scans there.</p>
    <details><summary>Two tenants with the same network</summary><p>They can share a network for agents. Their computers then need an enrollment code. A network for connections belongs to one tenant.</p></details>`;

  const validReview = (r) => typeof r?.revision === 'string' && r.revision && ['stops', 'narrows', 'othersNarrow'].every((k) => typeof r[k] === 'string') &&
    ['unresolved', 'othersUnresolved', 'installation'].every((k) => Number.isSafeInteger(r[k])) && typeof r.unchecked === 'boolean' && validAssignment(r.removed);
  /** What the server found, most serious first. It counts and never names the objects of a tenant. */
  function networkEffect(r) {
    const names = (n) => plural(n, 'saved name');
    return html`${r.stops && html`<div class="notice"><p><strong>Stops working in this tenant: ${r.stops}</strong></p>
        <p>They stay saved, but VERNIMP refuses them until their network is assigned again. Nothing is delivered to them, and checks and scans of them fail. An alert in the tenant reports it.</p></div>`}
      ${r.narrows && html`<p>Lose some of their allowed addresses in this tenant: ${r.narrows}.</p>`}
      ${r.unchecked && html`<p class="notice">This tenant isn’t open, so its computers and connections could not be checked. Whatever is outside these networks stops working.</p>`}
      ${r.unresolved > 0 && html`<p>${names(r.unresolved)} in this tenant gave no DNS answer. The effect on ${r.unresolved === 1 ? 'it' : 'them'} is unknown.</p>`}
      ${r.othersNarrow && html`<p>Lose these networks from their allowed addresses in other tenants: ${r.othersNarrow}.</p>`}
      ${r.othersUnresolved > 0 && html`<p>${names(r.othersUnresolved)} in other tenants gave no DNS answer. If one leads into these networks, it stops working there.</p>`}
      ${r.installation > 0 && html`<p>${plural(r.installation, 'channel')} for installation alerts may lead into these networks. Check Installation alerts before you save.</p>`}`;
  }

  // ---- the root its agents trust ------------------------------------------------------------------
  // Agents that still trust the server's root: one, several. The page of the host says what to do.
  const AGENTS_LEFT = {
    version: ['needs an agent update', 'need an agent update'],
    ready: ['is about to change', 'are about to change'],
    connection: ['cannot connect with it', 'cannot connect with it'],
    certificate: ['gets another certificate', 'get another certificate'],
    clock: ['has a wrong clock', 'have a wrong clock'],
    refused: ['was refused', 'were refused'],
    unknown: ['is not known yet', 'are not known yet'],
  };
  /** How many agents of a tenant trust its own root, in one line. The list shows it while some do not. */
  function agentRoots({ agents }) {
    const left = Object.keys(AGENTS_LEFT).map((why) => [why, agents?.left?.[why] || 0]).filter(([, n]) => n > 0);
    const all = left.reduce((sum, [, n]) => sum + n, agents?.own || 0);
    if (!all) return {};
    if (!left.length) return { text: all === 1 ? 'Its agent trusts its own root' : `All ${all} agents trust its own root` };
    const some = `${agents.own} of ${all} ${all === 1 ? 'agent trusts' : 'agents trust'} its own root`;
    return { some, text: `${some}: ${left.map(([why, n]) => `${n} ${AGENTS_LEFT[why][n === 1 ? 0 : 1]}`).join(', ')}` };
  }

  // ---- the page and what it sends -----------------------------------------------------------------
  // A read waits for a change under way, and an older answer never replaces a newer one.
  let pending = null;
  let reads = 0;
  let newest = null;
  // The outcome of a change that has a next step. It stays until the person leaves the page or makes another change.
  let result = null;

  const page = () => ({ session: V.app.session, token: V.current.token });
  const same = (at) => V.app.session === at.session && V.current.token === at.token && V.current.name === 'settings-tenants' && V.ui.canManageTenants();
  const rowOf = (id) => V.current.name === 'settings-tenants' && V.ui.canManageTenants() && V.current.data?.tenants.find((row) => row.id === id);
  async function send(name, body) {
    if (pending) throw new api.ApiError('Another change is still being saved. Try again in a moment.', { status: 409 });
    result = null;
    pending = api.call(name, { body });
    try {
      return await pending;
    } finally {
      pending = null;
    }
  }
  /** Shows what is stored now. No change is ever sent a second time by itself. */
  async function reread(at, message, tone = 'success') {
    if (!same(at)) return;
    await V.app.reload();
    if (same(at) && message) toast(message, { tone });
  }
  const lost = 'The server did not answer, so the outcome is unknown. The list shows what is stored now.';
  const reason = (error) => error.outcomeUnknown ? lost : V.forms.explain(error);

  /**
   * One change in a dialog. The dialog stays open with the entries when the server refuses, and closes when the
   * change is stored or when nobody knows whether it is.
   */
  function dialog(row, { heading, body, fields = [], submit, danger = false, clear, wide, send: action, done }) {
    const at = page();
    const root = V.ui.openModal(html`<section class="tenant-dialog"><h2 class="break" id="modal-title">${heading}<span data-installation></span></h2>${body}<div id="tenant-form-host"></div></section>`, { wide });
    const host = $('#tenant-form-host', root);
    V.forms.mount(host, {
      id: 'tenant-form', submit, fields, clearAfterAttempt: clear,
      async onSubmit(values) {
        if (!same(at) || (row && rowOf(row.id) !== row)) throw new api.ApiError('This list changed. Close the dialog and open it again.', { status: 409 });
        try {
          return { answer: await action(values, host) };
        } catch (error) {
          if (!error.outcomeUnknown) throw error;
          return { unknown: true };
        }
      },
      onSuccess({ answer, unknown }, values) {
        if (!same(at)) return;
        closeModal();
        return reread(at, unknown ? lost : done(answer, values), unknown ? 'warning' : 'success');
      },
    });
    const actions = $('#tenant-form .form-actions', host);
    if (danger) $('button', actions).className = 'danger';
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.textContent = 'Cancel';
    cancel.onclick = closeModal;
    const main = $('button', actions);
    actions.prepend(cancel);
    const inputs = [...host.querySelectorAll('input, select')].filter((e) => !e.closest('[hidden]'));
    (inputs.find((e) => !['checkbox', 'radio'].includes(e.type)) || inputs[0] || main).focus();
    return root;
  }
  const expected = (answer, test) => {
    if (!test) throw new api.ApiError('', { status: 200 }); // counts as an unknown outcome
    return answer;
  };

  /** One click, no question: everything here can be taken back. */
  async function change(el, row, previousState, state, working, done) {
    const at = page();
    el.disabled = true;
    el.textContent = working;
    try {
      const answer = await send('setTenantState', { id: row.id, previousState, state });
      expected(answer, answer?.id === row.id && answer.state === state);
      await reread(at, done(answer));
    } catch (error) {
      if (error.code !== 'tenant_changed') await reread(at, reason(error), error.outcomeUnknown ? 'warning' : 'error');
    }
  }

  const act = (name, run) => V.actions.register(name, (el) => {
    const row = rowOf(el.dataset.id);
    if (row && !pending) return run(row, el);
  });

  // ---- enter ------------------------------------------------------------------------------------
  const enterable = (row) => stateOf(row) === 'active' && !here(row) && V.app.session.tenantIds?.includes(row.id);
  act('tenant-open', (row) => V.app.enterTenant(row.id));

  /** The tenant a person works in cannot be closed under them. */
  function busyHere(row, verb) {
    const root = V.ui.openModal(html`<h2 class="break" id="modal-title">You are working in ${row.name}<span data-installation></span></h2>
      <p>Switch to another tenant first. Then ${verb} ${row.name} from this list.</p>
      <div class="dialog-footer"><button type="button" data-action="cancel-editor">Cancel</button>
        ${V.app.session.tenantIds?.length > 1 && html`<button type="button" class="primary" id="switch-first">Switch tenant</button>`}</div>`);
    const go = $('#switch-first', root);
    if (go) go.onclick = () => { closeModal(); V.app.chooseTenant(); };
  }

  /** What a tenant holds, for the dialog `heading`: null if it is not known, undefined if the person has gone elsewhere. */
  async function contents(row, heading) {
    const at = page();
    const root = V.ui.openModal(html`<h2 class="break" id="modal-title">${heading}<span data-installation></span></h2><p class="muted" role="status">Reading what ${row.name} holds…</p>`);
    const opening = root.firstElementChild;
    let holds = null;
    try {
      holds = await api.call('tenantContents', { params: { id: row.id } });
    } catch { /* The dialog says that it is not known. */ }
    return same(at) && root.firstElementChild === opening && $('#modal').open ? holds : undefined;
  }

  // ---- suspend and reactivate -------------------------------------------------------------------
  async function suspend(row, { first = false } = {}) {
    if (here(row)) return busyHere(row, first ? 'delete' : 'suspend');
    const { certificates: c = {} } = row;
    const heading = first ? `Suspend ${row.name} before you delete it` : `Suspend ${row.name}?`;
    const holds = await contents(row, heading);
    if (holds === undefined) return;
    dialog(row, {
      heading,
      body: html`<p>No certificate of ${row.name} is renewed until you reactivate it.${c.nextExpiryAt && Date.parse(c.nextExpiryAt) > clock.now() && ` The next one expires on ${date(c.nextExpiryAt)}.`}</p>
        <p>Its people, agents and enrollment clients are refused at once. Work that is running gets two minutes to finish. Then VERNIMP cancels it, and ${row.name} is suspended as soon as it has stopped.</p>
        ${(!holds || holds.authorities > 0) && html`<p class="notice">${holds ? 'Its' : 'If it has issuing authorities, their'} revocation lists are not published while it is suspended. Systems that check them can refuse certificates that are still valid.</p>`}
        ${first && html`<p>Nothing is deleted yet. When ${row.name} is suspended, choose Delete tenant again.</p>`}`,
      submit: 'Suspend tenant',
      send: async () => {
        const answer = await send('setTenantState', { id: row.id, previousState: 'active', state: 'suspended' });
        return expected(answer, answer?.id === row.id && answer.state === 'suspending');
      },
      done: () => `${row.name} is being suspended.`,
    });
  }
  act('tenant-suspend', (row) => suspend(row));
  act('tenant-undo', (row, el) => change(el, row, 'suspending', 'active', 'Undoing…', () => `${row.name} was not suspended. It works as before.`));

  function dueWords(certificates) {
    if (!certificates) return 'Renewals start again now.';
    const { expired, due } = certificates;
    const parts = [expired && `${plural(expired, 'certificate')} ${expired === 1 ? 'has' : 'have'} expired`, due && `${expired ? due : plural(due, 'certificate')} ${due === 1 ? 'is' : 'are'} due for renewal`].filter(Boolean);
    return parts.length ? `${list(parts)}. Renewals start again now.` : 'No certificate has expired or is due for renewal.';
  }
  act('tenant-reactivate', (row, el) => change(el, row, 'suspended', 'active', 'Reactivating…', () => {
    result = { token: V.current.token, id: row.id, heading: `${row.name} is active again`, text: dueWords(row.certificates), certificates: true,
      warn: row.certificates?.expired > 0 };
    V.app.reload();
    return '';
  }));

  // ---- delete and restore -------------------------------------------------------------------------
  async function erase(row) {
    if (here(row)) return busyHere(row, 'delete');
    if (row.state === 'active') return suspend(row, { first: true });
    const holds = await contents(row, `Delete ${row.name}?`);
    if (holds === undefined) return;
    const { deletionWaitDays: days } = V.current.data;
    const until = date(new Date(clock.now() + days * day).toISOString());
    const c = holds?.certificates || {};
    const what = holds && [c.count && `${plural(c.count, 'certificate')} with ${c.count === 1 ? 'its' : 'their'} private keys`, holds.hosts && plural(holds.hosts, 'host'), holds.targets && plural(holds.targets, 'system'),
      holds.connections && plural(holds.connections, 'connection'), holds.authorities && plural(holds.authorities, 'issuing authority', 'issuing authorities'),
      holds.enrollmentProfiles && plural(holds.enrollmentProfiles, 'enrollment profile')].filter(Boolean);
    const microsoft = V.confirm.microsoft();
    dialog(row, {
      heading: `Delete ${row.name}?`,
      body: html`<p><strong>You can restore ${row.name} until ${until}.</strong> Then VERNIMP erases it, and nobody can bring it back from this server.</p>
        <h3>What is erased on ${until}</h3>
        <ul class="tenant-effects">
          ${!holds ? html`<li>Everything it holds. The server could not count it now.</li>` : what.length > 0 && html`<li>${list(what)}</li>`}
          <li>Its settings, history, sessions, tokens and roles</li>
          ${(!holds || holds.hosts > 0) && html`<li>The access of its agents. <strong>Remove the agents from its ${holds ? plural(holds.hosts, 'host') : 'hosts'} first.</strong> Afterwards this server no longer answers them, and those that still run keep trusting the old root.</li>`}
        </ul>
        <h3>What does not change</h3>
        <ul class="tenant-effects">
          <li>Certificates in use keep working until they expire. None is revoked. To revoke some, reactivate ${row.name} and do it there first.</li>
          <li>Nothing is removed from computers and devices. The devices stay reserved and cannot be used by another tenant.</li>
          <li>${row.backupArchives > 0 ? row.backupRetentionDays > 0
            ? `${plural(row.backupArchives, 'backup archive')} (${size(row.backupBytes)}) with its encrypted keys ${row.backupArchives === 1 ? 'stays' : 'stay'} until ${row.backupArchives === 1 ? 'it is' : 'they are'} ${plural(row.backupRetentionDays, 'day')} old.`
            : `${plural(row.backupArchives, 'backup archive')} (${size(row.backupBytes)}) with its encrypted keys ${row.backupArchives === 1 ? 'stays' : 'stay'} on this server until you set a backup retention. You can also do that after the deletion.`
            : 'This server has no scheduled backup archives of it.'} Archives made for an update go with later updates. Copies you keep elsewhere are yours to delete.</li>
        </ul>
        ${holds?.authorities > 0 && html`<p class="notice">Its revocation lists have not been published since the suspension, and the deletion ends them for good. Systems that check them can refuse certificates that are still valid.</p>`}`,
      fields: [
        { name: 'name', label: `Type ${row.name} to confirm`, type: 'text', required: true, flag: false,
          validate: (v) => v.trim() === row.name ? '' : `Type the name exactly: ${row.name}` },
        ...V.confirm.passwordFields(V.confirm.passwordName()).map((f) => ({ ...f, currentPassword: true, flag: false, hint: '' })),
      ],
      clear: ['ownPassword'],
      submit: microsoft ? 'Sign in and delete tenant' : 'Delete tenant', danger: true,
      async send(values, host) {
        const body = { id: row.id, name: row.name };
        const proof = await V.confirm.proof({ values, body: { action: 'tenant.delete', tenantId: row.id, name: row.name }, host });
        if (proof === V.forms.CANCELLED) throw new api.ApiError('Nothing was deleted. You stopped waiting for the sign-in.', { status: 400 });
        const answer = await send('deleteTenant', { ...body, ...proof });
        return expected(answer, answer?.id === row.id && answer.state === 'deleting');
      },
      done: (answer) => `${row.name} is erased on ${date(answer.dueAt)}. Until then you can restore it.`,
    });
  }
  act('tenant-delete', erase);
  act('tenant-restore', (row, el) => change(el, row, 'deleting', 'suspended', 'Restoring…', () => `${row.name} is restored. It stays suspended until you reactivate it.`));

  // ---- settings of one tenant ---------------------------------------------------------------------
  act('tenant-rename', (row) => dialog(row, {
    heading: `Rename ${row.name}`,
    fields: [{ name: 'name', label: 'New name', type: 'text', required: true, flag: false, value: row.name, hint: nameHelp,
      validate: (v) => v.trim() === row.name ? 'Enter a different name.' : checkName(v) }],
    submit: 'Rename tenant',
    send: async (v) => {
      const answer = await send('renameTenant', { id: row.id, previousName: row.name, name: v.name.trim() });
      return expected(answer, answer?.id === row.id && answer.name === v.name.trim());
    },
    done: ({ name }) => `${row.name} is now called ${name}.`,
  }));

  act('tenant-retention', (row) => dialog(row, {
    heading: `Backup retention of ${nameOf(row)}`,
    body: html`<p>${row.backupArchives > 0 ? `${nameOf(row)} has ${plural(row.backupArchives, 'backup archive')} (${size(row.backupBytes)}).` : `${nameOf(row)} has no backup archives yet.`}
      A shorter time removes older archives at the next cleanup.${row.state === 'deleted' ? ' Its last archive goes too.' : ' The newest one always stays.'}</p>`,
    fields: [{ name: 'days', label: 'Keep backup archives', type: 'period', after: 'Delete after', unit: 'days', value: row.backupRetentionDays || null, min: 1, max: 36500,
      validate: (v) => (v || 0) === row.backupRetentionDays ? 'Choose a different time.' : '' }],
    submit: 'Save retention',
    send: async (v) => {
      const days = v.days || 0;
      const answer = await send('setTenantRetention', { id: row.id, previousDays: row.backupRetentionDays, days });
      return expected(answer, answer?.id === row.id && answer.backupRetentionDays === days);
    },
    done: ({ backupRetentionDays: days }) => days ? `Backup archives of ${nameOf(row)} are deleted after ${plural(days, 'day')}.` : `Backup archives of ${nameOf(row)} are kept without limit.`,
  }));

  V.actions.register('tenant-wait', () => {
    if (V.current.name !== 'settings-tenants' || !V.ui.canManageTenants() || pending) return;
    const { deletionWaitDays: previousDays } = V.current.data;
    dialog(null, {
      heading: 'Time to restore a deleted tenant',
      body: html`<p>After this time VERNIMP erases a deleted tenant. Tenants that are being deleted already keep their date.</p>`,
      fields: [{ name: 'days', label: 'Days', type: 'number', required: true, flag: false, value: previousDays, hint: '1 to 3650 days',
        validate: (v) => !/^\d+$/.test(String(v).trim()) || Number(v) < 1 || Number(v) > 3650 ? 'Enter a whole number from 1 to 3650.' : Number(v) === previousDays ? 'Enter a different number.' : '' }],
      submit: 'Save time',
      send: async (v) => {
        const answer = await send('setTenantDeletionWait', { previousDays, days: Number(v.days) });
        return expected(answer, answer?.deletionWaitDays === Number(v.days));
      },
      done: ({ deletionWaitDays: days }) => `A deleted tenant can be restored for ${plural(days, 'day')}.`,
    });
  });

  // ---- details ------------------------------------------------------------------------------------
  V.actions.register('copy-tenant-id', async (el) => {
    try {
      await navigator.clipboard.writeText(el.dataset.id);
      toast('Tenant ID copied.', { tone: 'success' });
    } catch {
      toast('Could not copy. Select the ID and copy it.', { tone: 'warning' });
    }
  });
  act('tenant-details', async (row) => {
    const at = page();
    const [tone, word] = STATES[stateOf(row)];
    const entry = (label, value) => value && html`<div><dt>${label}</dt><dd>${value}</dd></div>`;
    const root = V.ui.openModal(html`<section class="tenant-dialog"><h2 class="break" id="modal-title">${nameOf(row)}<span data-installation></span></h2>
      <dl class="definition">
        ${entry('Status', html`${chip(tone, word)}${stateNote(row) && html` <small class="break">${stateNote(row)}</small>`}`)}
        ${entry('Tenant ID', html`<code class="break">${row.id}</code> <button type="button" data-action="copy-tenant-id" data-id="${row.id}">Copy</button>`)}
        ${entry('Created', row.createdAt && when(row.createdAt))}
        ${entry('Administrators', row.state === 'active' && (nobody(row) ? 'None. Platform administrators can enter it.' : html`${list([...row.administrators, ...(row.administratorGroups || []).map((g) => `${g} (group)`)])}`))}
        ${entry('Holds', html`<span id="tenant-holds" class="muted" role="status">Counting…</span>`)}
        ${entry('Agents', agentRoots(row).text)}
        ${entry('Private networks', row.isDefault ? 'Uses the addresses of the installation' : row.networksFault || (row.networks && (row.networks.length ? networkList(row.networks, row.dnsServers) : 'None. It reaches public addresses only.')))}
        ${entry('Database', size(row.databaseBytes))}
        ${entry('Backup archives', html`${row.backupArchives > 0 ? `${row.backupArchives} (${size(row.backupBytes)})` : 'None'} <small>${row.backupRetentionDays ? `Deleted after ${plural(row.backupRetentionDays, 'day')}` : 'Kept without limit'}</small>`)}
        ${entry('Last backup', row.lastBackupAt ? when(row.lastBackupAt) : 'None yet')}
      </dl>
      ${row.isDefault && html`<p class="muted">This is the first tenant. It belongs to the installation and cannot be suspended or deleted.</p>`}
      <div class="dialog-footer"><button type="button" data-action="cancel-editor">Close</button></div></section>`);
    const host = $('#tenant-holds', root);
    let text;
    try {
      const holds = await api.call('tenantContents', { params: { id: row.id } });
      const { work: w = {}, certificates: c = {} } = holds;
      const counts = [[c.count, 'certificate'], [holds.hosts, 'host'], [holds.targets, 'consumer'], [holds.connections, 'connection'], [holds.authorities, 'issuing authority', 'issuing authorities'],
        [holds.enrollmentProfiles, 'enrollment profile']].filter(([n]) => n > 0).map(([n, ...words]) => plural(n, ...words));
      const waiting = [w.waitingJobs > 0 && `${plural(w.waitingJobs, 'job')} ${w.waitingJobs === 1 ? 'waits' : 'wait'} for its next step`.replace(/(wait) for its/, '$1 for their'),
        w.unconfirmedJobs > 0 && `${plural(w.unconfirmedJobs, 'job')} with an unknown outcome ${w.unconfirmedJobs === 1 ? 'is' : 'are'} checked before anything is repeated`].filter(Boolean);
      text = html`${counts.length ? list(counts) : 'Nothing yet'}${waiting.map((t) => html`<small>${t}.</small>`)}`;
    } catch {
      text = 'Could not be counted now.';
    }
    if (!same(at) || !host?.isConnected) return;
    host.classList.remove('muted');
    put(host, text);
  });

  // ---- networks of one tenant -----------------------------------------------------------------------
  const activeForm = (at, form) => same(at) && form.isConnected && $('#modal').open;
  /** Asks the server for the effect and keeps the form open if it refuses. Only Cancel works meanwhile. */
  async function checkNetworks(at, form, body, stale) {
    const submit = $('[type=submit]', form);
    const alert = $('[role=alert]', form);
    const label = submit.textContent;
    const controls = [submit, ...form.querySelectorAll('input, select, [data-add-network], [data-remove-network]')];
    alert.textContent = '';
    for (const control of controls) control.disabled = true;
    submit.textContent = 'Checking…';
    try {
      const review = await api.call('reviewTenantNetworks', { body });
      if (!activeForm(at, form)) return null;
      if (!validReview(review)) throw new Error();
      return review;
    } catch (error) {
      if (!activeForm(at, form)) return null;
      if (stale && error.code === 'networks_changed') {
        await stale(V.forms.plain(error.message));
        return null;
      }
      alert.textContent = [400, 409].includes(error.status) ? V.forms.plain(error.message) : 'The networks could not be checked. Nothing was changed. Try again.';
      alert.focus();
      return null;
    } finally {
      for (const control of controls) control.disabled = false;
      submit.textContent = label;
    }
  }
  /** Sends a reviewed form once. The dialog stays until the answer is there. */
  async function once(at, form, working, name, body) {
    const controls = form.querySelectorAll('button');
    const submit = $('[type=submit]', form);
    const label = submit.textContent;
    for (const control of controls) control.disabled = true;
    submit.textContent = working;
    try {
      return { answer: await send(name, body) };
    } catch (error) {
      return { error };
    } finally {
      for (const control of controls) control.disabled = false;
      submit.textContent = label;
    }
  }

  function editNetworks(row, draft = row, message = '') {
    const at = page();
    const root = V.ui.openModal(html`<form class="tenant-dialog" id="tenant-networks" aria-describedby="networks-help">
      <h2 class="break" id="modal-title">Private networks of ${row.name}<span data-installation></span></h2>
      ${networkHelp}
      ${row.networksFault && html`<p class="notice">${row.networksFault}</p>`}
      ${draft !== row && !row.networksFault && !sameAssignment(row, draft) && html`<h3>Assigned now</h3>${row.networks.length ? networkList(row.networks, row.dnsServers) : html`<p>None</p>`}
        <h3>Your entries</h3>`}
      <div class="tenant-networks" id="edit-networks"></div>
      <p class="error-text" role="alert" tabindex="-1"></p>
      <div class="dialog-footer"><button type="button" data-action="cancel-editor">Cancel</button>
        <button class="primary" type="submit">Review networks</button></div></form>`);
    const form = $('#tenant-networks', root);
    const host = $('#edit-networks', form);
    const alert = $('[role=alert]', form);
    const editor = networkEditor(host, draft);
    alert.textContent = message;
    (message ? alert : $('input, [data-add-network]', host))?.focus();
    form.onsubmit = async (event) => {
      event.preventDefault();
      if (!activeForm(at, form) || rowOf(row.id) !== row) return;
      const { problem, ...next } = editor.read();
      if (problem || (!row.networksFault && sameAssignment(next, row))) {
        alert.textContent = problem || 'Nothing changed yet.';
        return;
      }
      const review = await checkNetworks(at, form, { id: row.id, assignmentRevision: row.assignmentRevision, ...next }, (why) => again(at, row.id, next, why));
      if (review) reviewNetworks(row, next, review);
    };
  }
  /** Reads the list again and opens the form with the same entries. Saving needs a new review. */
  async function again(at, id, next, message) {
    closeModal();
    await reread(at);
    const row = same(at) && rowOf(id);
    if (row && canAssign(row) && (row.networksFault || !sameAssignment(row, next))) editNetworks(row, next, message);
    else if (same(at)) toast(message, { tone: 'warning' });
  }
  function reviewNetworks(row, next, review) {
    const at = page();
    const { removed } = review; // Compared with the networks saved at the time of the review.
    const root = V.ui.openModal(html`<form class="tenant-dialog" id="confirm-networks">
      <h2 class="break" id="modal-title">Save the networks of ${row.name}?<span data-installation></span></h2>
      ${networkEffect(review)}
      <h3>Assigned after saving</h3>
      ${next.networks.length ? networkList(next.networks, next.dnsServers) : html`<p>None. The tenant reaches public addresses only.</p>`}
      ${removed.networks.length + removed.dnsServers.length > 0 && html`<h3>Removed or changed</h3>${networkList(removed.networks, removed.dnsServers)}`}
      <p>The change applies at once.${removed.networks.some((n) => n.connections) && ' Devices that the tenant has connected to stay reserved for it.'}</p>
      <div class="dialog-footer"><button type="button" id="back-networks">Back</button>
        <button class="primary" type="submit">Save networks</button></div></form>`);
    const form = $('#confirm-networks', root);
    const back = $('#back-networks', form);
    back.onclick = () => { if (activeForm(at, form)) editNetworks(row, next); };
    back.focus();
    form.onsubmit = async (event) => {
      event.preventDefault();
      if (pending || !activeForm(at, form) || rowOf(row.id) !== row) return;
      const { answer, error } = await once(at, form, 'Saving…', 'setTenantNetworks', { id: row.id, revision: review.revision, ...next });
      if (!same(at) || error?.code === 'tenant_changed') return;
      if (answer?.id === row.id && answer.networks?.length === next.networks.length && typeof answer.restartRequired === 'boolean') {
        closeModal();
        return reread(at, `The networks of ${row.name} are saved.${answer.restartRequired ? ' The running tenant could not take all of them. Restart the service.' : ''}`, answer.restartRequired ? 'warning' : 'success');
      }
      return again(at, row.id, next, !error || error.outcomeUnknown ? `The server did not answer, so it is unknown whether the networks were saved. Compare them with the ones assigned now.` : `The networks were not saved. ${V.forms.plain(error.message)}`);
    };
  }
  act('tenant-networks', (row) => canAssign(row) && editNetworks(row));

  // ---- create ---------------------------------------------------------------------------------------
  function createForm(draft = {}, message = '') {
    if (V.current.name !== 'settings-tenants' || !V.ui.canManageTenants() || pending) return;
    const at = page();
    const { user } = V.app.session;
    const root = V.ui.openModal(html`<form class="tenant-dialog" id="create-tenant">
      <h2 id="modal-title">Create tenant<span data-installation></span></h2>
      <label>Name<input id="create-name" required autocomplete="off" value="${draft.name ?? ''}" aria-describedby="create-name-help" /></label>
      <p class="hint" id="create-name-help">The customer’s name, as you and its people know it. You can change it later.</p>
      <label>First administrator<input id="create-admin" required autocomplete="off" spellcheck="false" autocapitalize="none" value="${draft.adminUsername ?? (user.source === 'local' ? user.name : '')}" aria-describedby="create-admin-help" /></label>
      <p class="hint" id="create-admin-help">The login name of an enabled local administrator account. More people get access inside the tenant.</p>
      <label>Delete backup archives after (days)<input id="create-days" required inputmode="numeric" value="${draft.backupRetentionDays ?? 90}" aria-describedby="create-days-help" /></label>
      <p class="hint" id="create-days-help">0 keeps them without limit.</p>
      <details class="tenant-optional" ${draft.networks?.length && html`open`}><summary>Private networks (optional)</summary>
        <p>Without them, the tenant reaches public addresses only. You can assign them later.</p>
        ${networkHelp}
        <div class="tenant-networks" id="create-networks"></div></details>
      <p class="error-text" role="alert" tabindex="-1"></p>
      <div class="dialog-footer"><button type="button" data-action="cancel-editor">Cancel</button>
        <button class="primary" type="submit">Create tenant</button></div></form>`);
    const form = $('#create-tenant', root);
    const alert = $('[role=alert]', form);
    const editor = networkEditor($('#create-networks', form), draft);
    alert.textContent = message;
    (message ? alert : $('#create-name', form)).focus();
    const invalid = (selector, words) => {
      alert.textContent = words;
      $(selector, form).focus();
    };
    form.onsubmit = async (event) => {
      event.preventDefault();
      if (pending || !activeForm(at, form)) return;
      const name = $('#create-name', form).value.trim();
      const adminUsername = $('#create-admin', form).value.trim();
      const days = $('#create-days', form).value.trim();
      if (checkName(name)) return invalid('#create-name', checkName(name));
      if (!adminUsername) return invalid('#create-admin', 'Enter the login name of an enabled local administrator account.');
      if (!/^\d+$/.test(days) || Number(days) > 36500) return invalid('#create-days', 'Enter a whole number from 0 to 36500.');
      const body = { name, adminUsername, backupRetentionDays: Number(days) };
      const { problem, networks, dnsServers } = editor.read();
      if (problem) {
        alert.textContent = problem;
        return;
      }
      if (!networks.length) return create(at, form, body);
      const review = await checkNetworks(at, form, { networks, dnsServers });
      if (review) reviewCreate({ ...body, networks, dnsServers, networksRevision: review.revision }, review);
    };
  }
  // A tenant without networks changes nothing for the others, so only networks are shown again before they apply.
  function reviewCreate(body, review) {
    const at = page();
    const root = V.ui.openModal(html`<form class="tenant-dialog" id="confirm-tenant">
      <h2 class="break" id="modal-title">Create ${body.name} with these networks?<span data-installation></span></h2>
      ${networkList(body.networks, body.dnsServers)}${networkEffect(review)}
      <p class="error-text" role="alert" tabindex="-1"></p>
      <div class="dialog-footer"><button type="button" id="edit-tenant">Back</button>
        <button class="primary" type="submit">Create tenant</button></div></form>`);
    const form = $('#confirm-tenant', root);
    const back = $('#edit-tenant', form);
    back.onclick = () => { if (activeForm(at, form)) createForm(body); };
    back.focus();
    form.onsubmit = (event) => {
      event.preventDefault();
      if (!pending && activeForm(at, form)) return create(at, form, body);
    };
  }
  async function create(at, form, body) {
    const { answer, error } = await once(at, form, 'Creating…', 'createTenant', body);
    if (!same(at) || error?.code === 'tenant_changed') return;
    if (error && !error.outcomeUnknown) {
      // The server ruled the tenant out: the entries stay for another try.
      const why = error.status === 400 && !error.message ? 'Check the name, the administrator account and the retention.' : V.forms.plain(error.message);
      if (form.id === 'create-tenant' && form.isConnected) {
        const alert = $('[role=alert]', form);
        alert.textContent = `The tenant was not created. ${why}`;
        return alert.focus();
      }
      return createForm(body, `The tenant was not created. ${why}`);
    }
    closeModal();
    if (validId(answer?.id) && answer.name === body.name && answer.state === 'active' && answer.backupRetentionDays === body.backupRetentionDays) {
      result = { token: at.token, id: answer.id, heading: `${body.name} is created`, text: `${body.adminUsername} is its first administrator.` };
      return reread(at);
    }
    return reread(at, `The server did not answer, so it is unknown whether ${body.name} was created. Look for it in the list before you try again.`, 'warning');
  }
  V.actions.register('tenant-create', () => createForm());

  // ---- the list ---------------------------------------------------------------------------------------
  const menuItem = (label, action, row) => html`<button type="button" data-action="${action}" data-id="${row.id}">${label}</button>`;
  function rowActions(row) {
    const state = stateOf(row);
    const main = (label, action, tone = '') => html`<button type="button" class="${tone}" data-action="${action}" data-id="${row.id}" aria-label="${label} ${row.name}">${label}</button>`;
    const first = state === 'suspending' ? main('Undo', 'tenant-undo') : state === 'suspended' ? main('Reactivate', 'tenant-reactivate')
      : state === 'deleting' ? main('Restore', 'tenant-restore') : enterable(row) ? main('Open', 'tenant-open') : '';
    const change = editable(row) && state !== 'suspending';
    return V.ui.rowActions(`tenant-actions-${row.id}`, row.name, first, [
      menuItem('Details', 'tenant-details', row),
      change && menuItem('Rename', 'tenant-rename', row),
      change && canAssign(row) && menuItem('Private networks', 'tenant-networks', row),
      menuItem('Backup retention', 'tenant-retention', row),
      change && row.isDefault === false && row.state === 'active' && menuItem('Suspend tenant', 'tenant-suspend', row),
      change && row.isDefault === false && menuItem('Delete tenant', 'tenant-delete', row),
    ]);
  }
  const names = (row) => [...(row.administrators || []), ...(row.administratorGroups || [])];
  // Whole hours are enough in a list; the title has the exact time.
  const roughly = (ms) => Math.abs(ms) >= 3600e3 ? span(ms).replace(/ h \d+ min$/, ' h') : span(ms);
  const relative = (iso) => { const left = Date.parse(iso) - clock.now(); return left >= 0 ? `in ${roughly(left)}` : `${roughly(left)} ago`; };
  const COLUMNS = [
    { id: 'name', label: 'Tenant', locked: true, value: (r) => r.name,
      cell: (r) => html`<strong class="break tenant-name"><bdi>${r.name}</bdi></strong>${here(r) && html`<small>You are here</small>`}${r.networksFault && html`<small class="tenant-bad">Private networks are damaged</small>`}${agentRoots(r).some && html`<small>${agentRoots(r).some}</small>`}` },
    { id: 'state', label: 'Status', value: (r) => STATES[stateOf(r)][1],
      cell: (r) => { const [tone, word] = STATES[stateOf(r)]; return html`${chip(tone, word)}${stateNote(r) && html`<small class="break">${stateNote(r, { short: true })}</small>`}`; } },
    { id: 'administrators', label: 'Administrators', value: (r) => names(r).join(', '),
      cell: (r) => { const all = names(r); return !all.length ? html`<span class="${r.state === 'active' ? 'tenant-bad' : 'muted'}">None</span>`
        : html`<span class="break">${all.slice(0, 2).join(', ')}</span>${all.length > 2 && html`<small>and ${all.length - 2} more</small>`}`; } },
    { id: 'certificates', label: 'Certificates', type: 'number', fit: true, value: (r) => r.certificates?.count,
      cell: (r) => { const c = r.certificates; return !c ? noNumber : html`<span class="num">${c.count}</span>${(c.expired > 0 || c.due > 0) && html`<small>${c.expired > 0 && html`<span class="tenant-bad">${c.expired} expired</span>`}${c.expired > 0 && c.due > 0 && ', '}${c.due > 0 && `${c.due} due`}</small>`}`; } },
    { id: 'expiry', label: 'Next expiry', type: 'date', fit: true, value: (r) => r.certificates?.nextExpiryAt,
      cell: (r) => { const at = r.certificates?.nextExpiryAt; return at ? html`<span title="${dateTime(at)}">${relative(at)}</span><small>${date(at)}</small>` : none; } },
    { id: 'problems', label: 'Problems', type: 'number', fit: true, value: (r) => r.openProblems,
      cell: (r) => r.openProblems == null ? noNumber : html`<span class="num ${r.openProblems > 0 ? 'tenant-bad' : 'muted'}">${r.openProblems}</span>` },
    { id: 'size', label: 'Size', type: 'number', fit: true, value: stored,
      cell: (r) => html`<span class="num" title="Database ${size(r.databaseBytes)}, backup archives ${size(r.backupBytes)}">${size(stored(r))}</span>` },
    { id: 'backup', label: 'Last backup', type: 'date', fit: true, value: (r) => r.lastBackupAt,
      cell: (r) => r.lastBackupAt ? html`<span title="${dateTime(r.lastBackupAt)}">${relative(r.lastBackupAt)}</span>` : html`<span class="muted">None yet</span>` },
    V.tables.plain('networks', 'Private networks', networkWords),
    { id: 'actions', label: '', locked: true, fit: true, cell: rowActions },
  ];
  const deletedColumns = [
    { id: 'name', label: 'Tenant', locked: true, value: nameOf, cell: (r) => html`<strong class="break"><bdi>${nameOf(r)}</bdi></strong>` },
    { id: 'erased', label: 'Erased', type: 'date', fit: true, value: (r) => r.stateSince, cell: (r) => date(r.stateSince) },
    { id: 'archives', label: 'Backup archives left', value: (r) => r.backupArchives, type: 'number',
      cell: (r) => r.backupArchives > 0 ? html`${r.backupArchives} (${size(r.backupBytes)})<small>${r.backupRetentionDays ? `Deleted after ${plural(r.backupRetentionDays, 'day')}` : 'Kept without limit'}</small>` : 'None' },
    { id: 'actions', label: '', locked: true, fit: true, cell: (r) => r.backupArchives > 0 && html`<div class="row-actions">${menuItem('Backup retention', 'tenant-retention', r)}</div>` },
  ];

  /** The state of all tenants in one sentence. */
  function summary(rows) {
    const count = (test) => rows.filter(test).length;
    const waiting = count(attention);
    const parts = [[count((r) => ['active', 'opening'].includes(stateOf(r))), 'active'], [count((r) => stateOf(r) === 'closed'), 'closed'],
      [count((r) => ['suspending', 'suspended'].includes(stateOf(r))), 'suspended'], [count((r) => r.state === 'deleting'), 'being deleted']].filter(([n]) => n);
    const total = parts.length === 1 && parts[0][1] === 'active' ? plural(rows.length, 'active tenant') : `${plural(rows.length, 'tenant')}: ${list(parts.map(([n, word]) => `${n} ${word}`))}`;
    return html`${total}. ${waiting ? html`<a href="#settings/tenants?status=attention">${waiting} ${waiting === 1 ? 'needs' : 'need'} attention</a>` : 'None needs attention.'}`;
  }
  function outcome(rows) {
    const row = result?.token === V.current.token && rows.find((r) => r.id === result.id);
    if (!row) return '';
    const state = stateOf(row);
    return html`<div class="notice tenant-result${result.warn ? '' : ' good'}" id="tenant-result" role="status"><div><strong class="break">${result.heading}</strong><p>${result.text}</p></div>
      ${enterable(row) ? html`<button type="button" class="primary" data-action="${result.certificates ? 'tenant-certificates' : 'tenant-open'}" data-id="${row.id}">${result.certificates ? 'Show its certificates' : `Open ${row.name}`}</button>`
        : state === 'opening' && html`<span class="muted">Opening…</span>`}</div>`;
  }
  act('tenant-certificates', (row) => V.app.enterTenant(row.id, '#certificates?sort=expires'));

  // Shown while several tenants open the console with a certificate that their computers do not trust.
  const ownCertificate = (name, first) => html`<p class="notice" id="console-own-ca"><strong>Use a publicly trusted certificate for ${name}.</strong> This console still uses a certificate of the server’s own CA. Browsers of your customers warn about it, and no customer should have to trust that CA. ${first && here(first)
    ? html`<a href="#certificates/new">Order the certificate here</a>, then deliver it to this console under <a href="#systems">Systems</a>.`
    : `Switch to ${first?.name || 'the first tenant'}, order the certificate there and deliver it to this console under Systems.`}</p>`;

  const validRow = (row) => row && typeof row.name === 'string' && validId(row.id) && ['active', 'suspended', 'deleting', 'deleted'].includes(row.state) &&
    (row.closedReason === undefined || typeof row.closedReason === 'string') && validNetworks(row) && Number.isSafeInteger(row.backupRetentionDays) && row.backupRetentionDays >= 0;

  const registry = {
    section: 'settings', title: 'Tenants', holdRefresh: () => V.ui.rowMenuOpen(),
    busy: (data) => !!data.tenants?.some(moving),
    async load() {
      const at = page();
      const mine = ++reads;
      if (pending) await pending.catch(() => {});
      const current = () => at.session === V.app.session && at.token === V.current.token && V.ui.canManageTenants();
      if (!current()) throw new Error('Reload the console to check your access.');
      const answer = await api.call('tenants');
      if (!Array.isArray(answer?.tenants) || !answer.tenants.every(validRow) || new Set(answer.tenants.map((row) => row.id)).size !== answer.tenants.length)
        throw new Error('The server returned an incomplete list. Try again.');
      if (!current()) throw new Error('Reload the console to check your access.');
      // A new or renamed tenant also belongs into the switcher.
      const known = new Map((at.session.tenants || []).map((t) => [t.id, t.name]));
      if (at.session.tenants && answer.tenants.some((row) => row.state === 'active' && row.open && known.get(row.id) !== row.name)) await V.app.readTenants();
      if (mine !== reads && newest?.token === at.token) return newest.data;
      const data = { tenants: answer.tenants, deletionWaitDays: answer.deletionWaitDays ?? 30, consoleOwnCA: typeof answer.consoleOwnCA === 'string' ? answer.consoleOwnCA : '' };
      newest = { token: at.token, data };
      return data;
    },
    render({ tenants, deletionWaitDays, consoleOwnCA }) {
      if (!V.ui.canManageTenants()) return '';
      const rows = tenants.filter((row) => row.state !== 'deleted');
      const gone = tenants.filter((row) => row.state === 'deleted');
      const next = outcome(rows);
      // One main action at a time: after a change it is its next step.
      const create = html`<button type="button" class="${next ? '' : 'primary'}" data-action="tenant-create">Create tenant</button>`;
      const words = rows.length ? summary(rows) : 'Each customer gets its own certificates, people, keys and history.';
      const heading = ['scoped', 'requester'].includes(V.ui.role()) ? title('Tenants', words, create) : V.settingsTitle('tenants', words, create);
      return html`<div class="tenant-registry">${heading}
        ${next}
        ${consoleOwnCA && ownCertificate(consoleOwnCA, rows.find((row) => row.isDefault))}
        ${rows.length ? V.tables.list('tenants', rows, {
          caption: 'Tenants', noun: 'tenants', placeholder: 'Search name, administrator or network', sort: 'name', pageSize: 100, quiet: true,
          search: (r) => [r.name, ...names(r), networkWords(r), r.closedReason], ids: (r) => [r.id],
          filters: [{ id: 'status', label: 'Filter tenants', all: 'All tenants', value: stateOf, match: filterMatch, options: FILTERS }],
          columns: COLUMNS,
        }) : empty('No tenants yet', 'Create the first tenant.', create)}
        ${gone.length > 0 && html`<details class="destination" data-detail="deleted-tenants"><summary>Deleted tenants (${gone.length})</summary>
          ${V.tables.list('deleted-tenants', gone, { caption: 'Deleted tenants', noun: 'deleted tenants', placeholder: 'Search name', sort: '-erased', prefix: 'deleted', quiet: true,
            search: (r) => [nameOf(r)], ids: (r) => [r.id], columns: deletedColumns })}</details>`}
        <div class="tenant-notes">
          <p>Platform administrators are administrators in every active tenant. Each time one of them opens a tenant, its history records it.</p>
          <p>A deleted tenant can be restored for ${plural(deletionWaitDays, 'day')}. <button type="button" class="link-button" data-action="tenant-wait">Change</button></p>
        </div>
      </div>`;
    },
  };
  V.tenantRegistry = registry; // views-settings.js shows it under Settings, Tenants
})();
