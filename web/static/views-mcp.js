// Settings for the MCP endpoint and its per-user credentials.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, put, panel, table, fit, chip, empty, may, roleReason, dateTime, button, rowActions, openModal, closeModal, stillOpen, toast, $ } = V.ui;
  const roleName = (role) => V.ui.roleNames[role] || role;

  // What a token can be given. The server checks each call against it.
  const READS = [
    { value: 'certificates:read', label: 'Certificates', hint: 'Names, end dates, renewal and the systems that use them.' },
    { value: 'systems:read', label: 'Systems and computers', hint: 'Where certificates are delivered and which agents are connected. No credentials.' },
    { value: 'work:read', label: 'Jobs and alerts', hint: 'What ran, what waits and what needs attention.' },
  ];
  // No tool shows computers in a tenant.
  const reads = () => READS.map((o) => V.ui.inTenant() && o.value === 'systems:read' ? { ...o, label: 'Systems', hint: 'Where certificates are delivered. No credentials.' } : o);
  // Each hint says what the client can make happen, not what it usually does.
  const ACTIONS = [
    { value: 'certificates:renew', needs: 'admin', label: 'Renew a certificate',
      hint: 'Orders a new certificate at once, even if the current one is not due, and VERNIMP delivers it like every renewal.' },
    { value: 'delivery:deliver', needs: 'operator', label: 'Deliver a certificate',
      hint: 'Installs the latest or a selected older version everywhere this certificate is used on the chosen system.' },
    { value: 'work:retry', needs: 'operator', label: 'Retry a job',
      hint: 'Runs a failed or stopped job again, also one that removes an old certificate from a system.' },
    { value: 'systems:add_computer', needs: 'admin', noTeam: true, label: 'Add a computer',
      hint: 'Gives the client a one-time code with which one computer can ask to join, and an administrator still confirms it.' },
  ];
  const RANK = ['viewer', 'operator', 'admin'];
  /** What keeps a token of this person from an action, or ''. Who manages a team may act on what it owns, whatever the role. */
  const limit = ({ needs, noTeam }, { name, role }) => V.ui.inTenant() ? 'A token in a tenant can only read.'
    : RANK.indexOf(role) >= RANK.indexOf(needs) ? ''
      : noTeam ? `Only an administrator can do this. The role of ${name} is ${roleName(role)}.`
        : `The role of ${name} is ${roleName(role)}: this works only for what belongs to a team they manage.`;
  const blocked = (o, person) => !!limit(o, person) && (V.ui.inTenant() || !!o.noTeam);
  const chosen = (scopes, from) => from.map((o) => o.value).filter((value) => scopes.includes(value));
  const areas = (n) => `${n} ${n === 1 ? 'area' : 'areas'}`;
  const actions = (n) => `${n} ${n === 1 ? 'action' : 'actions'}`;
  const inShort = (t) => {
    const acts = ACTIONS.filter((o) => t.scopes.includes(o.value)), off = acts.filter((o) => blocked(o, ownerOf(t))).length;
    const reads = chosen(t.scopes, READS).length;
    return [reads && `Reads ${areas(reads)}`, acts.length > off && actions(acts.length - off), off && `${actions(off)} not allowed`].filter(Boolean).join(', ');
  };
  const names = (scopes) => [...reads(), ...ACTIONS].filter((o) => scopes.includes(o.value)).map((o) => o.label).join(', ');

  const ownerOf = (t) => ({ name: t.userName, role: t.role });

  /** The boxes of a token of this person: reading is open to view, actions start folded. */
  function permissionFields(scopes, person) {
    const tenant = V.ui.inTenant();
    return [
      { name: 'reads', label: 'May read', type: 'choices', flag: false, value: chosen(scopes, READS), options: reads(),
        hint: tenant && 'A token in a tenant can only read.',
        groupChoices: (boxes) => html`<label class="check"><input type="checkbox" id="mcp-reads-all" value="" data-all /><span>All areas</span></label>
          <div class="choices-under">${boxes}</div>`,
        enhance: (wrap) => {
          const all = $('[data-all]', wrap);
          const boxes = [...wrap.querySelectorAll('input[type=checkbox]:not([data-all])')];
          const show = () => {
            const on = boxes.filter((box) => box.checked).length;
            all.checked = on === boxes.length;
            all.indeterminate = on > 0 && on < boxes.length;
          };
          wrap.addEventListener('change', (event) => {
            if (event.target === all) for (const box of boxes) box.checked = all.checked;
            show();
          });
          show();
          return { read: () => boxes.filter((box) => box.checked).map((box) => box.value) };
        },
        validateEmpty: true,
        validate: (reads, all) => !reads.length && !all.acts?.length ? 'Choose at least one permission.' : '' },
      ...(tenant ? [] : [{ name: 'acts', label: 'May do', type: 'choices', flag: false, fold: 'Allow actions', derivedValue: true, value: chosen(scopes, ACTIONS),
        // What can never work cannot be added, but it can be taken away.
        options: ACTIONS.map((o) => ({ ...o, hint: [o.hint, limit(o, person)].filter(Boolean).join(' '), disabled: blocked(o, person) && !scopes.includes(o.value) })),
        hint: 'Production needs an approval by a person, unless that is turned off under Console approvals.' }]),
    ];
  }

  const readAgain = () => V.app.reload({ behind: true }); // the list, also while a dialog is open
  const demoNote = () => V.app.publicDemo && html`<p class="muted">The public demo creates no tokens.</p>`;
  const newToken = (data) => !V.app.publicDemo && button('New token…', { action: 'new-mcp-token', tone: 'primary', data });
  const footer = (host) => $('.form-actions', host).classList.add('dialog-footer'); // as in every other dialog

  function linkedApproval() {
    const query = new URLSearchParams(location.hash.split('?', 2)[1]);
    const action = query.get('approval');
    let fields;
    switch (action) {
      case 'force_renew':
      case 'renew': fields = ['certificateId']; break;
      case 'deliver': fields = ['certificateId', 'consumerId']; break;
      case 'retry': fields = ['jobId']; break;
      default: return null;
    }
    const question = { action, mcpPreview: true };
    for (const field of fields) {
      const id = query.get(field);
      if (!id) return null;
      question[field] = id;
    }
    const objects = query.getAll('object').sort();
    return objects.length ? { question, objects } : null;
  }

  V.actions.register('review-mcp-approval', () => {
    const approval = V.current.data.approval;
    if (!approval || !may('manage')) return;
    return V.approvals.perform({
      heading: 'MCP request',
      body: html`<p>Grant permission for one use. The client can retry the original tool call after you confirm.</p>`,
      question: approval.question,
      approvalOnly: { objects: approval.objects },
    });
  });

  function clientConfig(endpoint) {
    return JSON.stringify({
      mcpServers: {
        vernimp: { type: 'http', url: endpoint, headers: { Authorization: 'Bearer <MCP token>' } },
      },
    }, null, 2);
  }

  function confirmSetting({ change, heading, body, done }) {
    return V.confirm.dialog({
      heading,
      body,
      confirm: heading,
      change,
      action: 'mcp.change_settings',
      route: 'reauthMCPSettings',
      send: (proof) => V.api.call('setMCPSettings', { body: { ...change, ...proof } }),
      done: () => {
        toast(done);
        V.app.reload();
      },
    });
  }

  function changeSetting(enabled) {
    return confirmSetting({
      change: { enabled },
      heading: enabled ? 'Turn on MCP' : 'Turn off MCP',
      body: enabled
        ? html`<p>Clients with a valid token will be able to connect and do what their token allows.</p>`
        : html`<p>Clients will lose access. Existing tokens can connect again if an administrator turns MCP back on.</p>`,
      done: enabled ? 'MCP is on.' : 'MCP is off.',
    });
  }

  function changeApproval(field, required) {
    const environment = field === 'labApprovalRequired' ? 'lab and staging' : 'production';
    return confirmSetting({
      change: { [field]: required },
      heading: required ? `Require console approval for ${environment}` : `Allow automatic approval for ${environment}`,
      body: required
        ? html`<p>Clients need a single-use approval granted by an administrator in the console.</p>`
        : html`<p>Administrator tokens can automatically grant and spend a single-use approval for ${environment} actions. Operator tokens still need a single-use approval from the console.</p>`,
      done: 'MCP approval setting saved.',
    });
  }

  function approvalSwitch(id, label, checked) {
    return html`<label class="check" for="${id}">
      <input id="${id}" type="checkbox" role="switch" ${checked && html`checked`}
        ${!may('manage') && html`disabled aria-describedby="mcp-admin-required"`} />
      <span>${label}</span>
    </label>`;
  }

  V.actions.register('set-mcp-directory-window', () => {
    const input = $('#mcp-directory-days');
    if (!input.reportValidity()) return;
    const days = input.valueAsNumber;
    return confirmSetting({
      change: { directoryVerificationDays: days },
      heading: 'Save re-verification window',
      body: html`<p>Directory users can use their tokens for ${days} ${days === 1 ? 'day' : 'days'} after their most recent successful directory sign-in.</p>`,
      done: 'Directory re-verification window saved.',
    });
  });

  function showToken(result) {
    const root = openModal(html`<h2 id="modal-title">New MCP token</h2>
      <p>Copy this token into your client’s credential store. It is shown only once.</p>
      <p class="notice"><code id="mcp-token-value" class="break"></code></p>
      <div class="dialog-footer">
        <button type="button" id="mcp-close-token">Done</button>
        <button type="button" class="primary" id="mcp-copy-token">Copy token</button>
      </div>`);
    const token = $('#mcp-token-value', root);
    token.textContent = result.token;
    result.token = '';
    root.closest('dialog').addEventListener('close', () => {
      token.textContent = '';
      if (root.contains(token)) put(root, '');
    }, { once: true });
    $('#mcp-copy-token', root).onclick = async () => {
      try {
        await navigator.clipboard.writeText(token.textContent);
        toast('Token copied.');
      } catch {
        toast('Select and copy the token before closing.');
      }
    };
    $('#mcp-close-token', root).onclick = closeModal;
    $('#mcp-copy-token', root).focus();
  }

  const DAY = 24 * 60 * 60 * 1000;
  /** When a new token ends, or null for no end. */
  const endOf = ({ ends, endsAt }) => ends === 'never' ? null : ends === 'date' ? new Date(endsAt) : new Date(V.ui.clock.now() + Number(ends) * DAY);

  V.actions.register('new-mcp-token', (el) => {
    const users = V.current.data.users?.filter((u) => !u.disabled);
    const self = V.app.session.user;
    const owner = users?.some((u) => u.id === el.dataset.user) ? el.dataset.user : self.id;
    const person = (id) => users?.find((u) => u.id === id) || self;
    const root = openModal(html`<h2 id="modal-title">New MCP token</h2>
      <p>A client with this token can do what you choose here, and never more than ${users ? 'its user' : 'you'} may do.</p>${V.confirm.note()}<div id="mcp-token-form-host"></div>`);
    const host = $('#mcp-token-form-host', root);
    const say = (values) => {
      const reads = values.reads.length, acts = values.acts?.length || 0;
      const may = [reads && `read ${areas(reads)}`, acts ? `run ${actions(acts)}` : reads && 'change nothing'].filter(Boolean).join(' and ');
      const end = endOf(values);
      $('#mcp-token-sum', host).textContent = !may ? 'This token can do nothing yet.'
        : `This token can ${may}. ${!end ? 'It works until somebody revokes it.' : isNaN(end) ? '' : `It ends on ${V.ui.date(end.toISOString())}.`}`;
    };
    const form = V.forms.mount(host, {
      id: 'mcp-token-form',
      labelledBy: 'modal-title',
      submit: 'Create token',
      onCancel: closeModal,
      clearAfterAttempt: ['ownPassword'],
      redrawOn: ['userId'], // another person, other actions
      fields: (now) => [
        { name: 'name', label: 'Name', type: 'text', required: true,
          validate: (v) => [...v].length <= 100 ? '' : 'Use at most 100 characters.' },
        ...(users ? [{ name: 'userId', label: 'User', type: 'select', required: true,
          value: owner,
          options: users.map((u) => ({ value: u.id, label: `${u.name} (${roleName(u.role)})` })),
        }] : []),
        { name: 'ends', label: 'Ends', type: 'select', required: true, flag: false, value: '90', options: [
          { value: '30', label: 'In 30 days' }, { value: '90', label: 'In 90 days' }, { value: '365', label: 'In a year' },
          { value: 'date', label: 'On a date…' }, { value: 'never', label: 'No end date' }] },
        { name: 'endsAt', label: 'End date', type: 'text', inputType: 'datetime-local', required: true, hint: 'In your local time.',
          showWhen: (v) => v.ends === 'date', validate: (v) => Date.parse(v) > V.ui.clock.now() ? '' : 'Choose a time in the future.' },
        ...permissionFields([...READS.map((o) => o.value), ...ACTIONS.filter((o) => now.acts?.includes(o.value) && !blocked(o, person(now.userId))).map((o) => o.value)], person(now.userId || owner)),
        ...V.confirm.passwordFields(),
      ],
      outro: html`<p id="mcp-token-sum" role="status"></p>`,
      onChange(values, field) {
        if (field === 'userId') footer(host);
        say(values);
      },
      async onSubmit(values) {
        const body = { name: values.name, scopes: [...values.reads, ...(values.acts || [])] };
        if (values.userId) body.userId = values.userId;
        const end = endOf(values);
        if (end) body.expiresAt = end.toISOString();
        const proof = await V.confirm.proof({ values, route: 'reauthMCPToken', body, host });
        if (proof === V.forms.CANCELLED) return proof;
        return V.api.call('createMCPToken', { body: { ...body, ...proof } });
      },
      onSuccess(result) {
        if (!stillOpen(host)) {
          result.token = '';
          toast('Token created. Open the token list to revoke it and make a replacement.');
        } else {
          showToken(result);
        }
        readAgain();
      },
    });
    say(form.values());
    footer(host);
    $('#mcp-token-form-name', root).focus();
  });

  // The server refuses to change such a token with the same sentence.
  const OLDER = 'This token was made before permissions and cannot be changed.';
  const REPLACE = `${OLDER} Make a new token, switch the client to it, then revoke this one.`;
  /** Whose token it is and how long it works, and with `all` also what it can do. */
  function about(t, all) {
    const granted = (from) => from.filter((o) => t.beforeScopes ? !o.needs || !V.ui.inTenant() : t.scopes.includes(o.value));
    const list = (from, none) => from.length ? html`<ul class="plain spaced">${from.map((o) => {
      const why = o.needs && limit(o, ownerOf(t));
      return html`<li>${o.label}<small class="muted">${o.hint}</small>${why && html`<small>${why}</small>`}</li>`;
    })}</ul>` : none;
    return html`<dl class="definition">${[
      ['User', `${t.userName} (${roleName(t.role)})`],
      ['Created', `${dateTime(t.createdAt)} by ${t.createdByName}`],
      ['Ends', t.revokedAt ? `Revoked on ${dateTime(t.revokedAt)}` : t.expiresAt ? dateTime(t.expiresAt) : V.app.publicDemo ? 'No end date' : 'No end date. To set one, make a new token.'],
      ...(all ? [['May read', list(granted(reads()), 'Nothing')], ['May do', list(granted(ACTIONS), 'Nothing. It cannot change anything.')]] : []),
    ].map(([label, value]) => html`<div><dt>${label}</dt><dd>${value}</dd></div>`)}</dl>`;
  }

  // Everybody who sees a token can look at its permissions. Administrators change them, except those of an older token.
  V.actions.register('mcp-token-permissions', (el) => {
    const token = V.current.data.tokens.find((t) => t.id === el.dataset.id);
    if (!token) return;
    const heading = html`<h2 id="modal-title" tabindex="-1">Permissions of ${token.name}</h2>`;
    const ended = !!tokenEnd(token);
    if (ended || token.beforeScopes || !may('manage')) {
      const root = openModal(html`${heading}
        <p>${ended ? 'This token no longer works.' : token.beforeScopes ? (V.app.publicDemo ? OLDER : REPLACE) : 'Only an administrator can change them.'}</p>
        ${!ended && token.beforeScopes && demoNote()}
        ${about(token, true)}
        <div class="dialog-footer"><button type="button" data-close>Close</button>
          ${!ended && token.beforeScopes && newToken({ user: token.userId })}</div>`);
      $('[data-close]', root).onclick = closeModal;
      $('#modal-title', root).focus();
      return;
    }
    const root = openModal(html`${heading}
      <p>A change applies from the client’s next call. The token never does more than ${token.userName} may do.</p>
      ${about(token)}${V.confirm.note()}<div id="mcp-permissions-host"></div>`);
    const host = $('#mcp-permissions-host', root);
    const scopesOf = (values) => [...values.reads, ...(values.acts || [])];
    const say = (values) => {
      const next = scopesOf(values);
      const added = names(next.filter((s) => !token.scopes.includes(s))), removed = names(token.scopes.filter((s) => !next.includes(s)));
      $('#mcp-permissions-sum', host).textContent = [added && `Adds: ${added}.`, removed && `Removes: ${removed}.`].filter(Boolean).join(' ') || 'Nothing has changed yet.';
      $('#mcp-permissions-form-submit', host).disabled = !added && !removed;
    };
    const form = V.forms.mount(host, {
      id: 'mcp-permissions-form',
      labelledBy: 'modal-title',
      submit: 'Save permissions',
      onCancel: closeModal,
      clearAfterAttempt: ['ownPassword'],
      fields: [...permissionFields(token.scopes, ownerOf(token)), ...V.confirm.passwordFields()],
      outro: html`<p id="mcp-permissions-sum" role="status"></p>`,
      onChange: say,
      async onSubmit(values) {
        const params = { id: token.id };
        // The server refuses the change when the token no longer has what is shown here.
        const body = { previous: token.scopes, scopes: scopesOf(values) };
        try {
          const proof = await V.confirm.proof({ values, route: 'reauthMCPTokenScopes', params, body, host });
          return proof === V.forms.CANCELLED ? proof : await V.api.call('setMCPTokenScopes', { params, body: { ...body, ...proof } });
        } catch (error) {
          if (error.status === 409) readAgain(); // opening the permissions again shows what is true now
          throw error;
        }
      },
      onSuccess() {
        if (stillOpen(host)) closeModal();
        toast('Permissions saved.');
        readAgain();
      },
    });
    say(form.values());
    footer(host);
    $('#mcp-reads-all', root).focus();
  });

  V.actions.register('revoke-mcp-token', (el) => V.pieces.confirmAction({
    heading: `Revoke ${el.dataset.name}`,
    body: html`<p>Clients using this token will lose access immediately.</p>`,
    confirm: 'Revoke token',
    tone: 'danger',
    request: () => ['revokeMCPToken', { params: { id: el.dataset.id } }],
    done: 'Token revoked.',
    after: () => V.app.reload(),
    hasKey: false,
  }));

  /** Only a token that no longer works is offered for deletion. */
  V.actions.register('delete-mcp-token', (el) => V.pieces.confirmAction({
    heading: `Delete ${el.dataset.name}`,
    body: html`<p>This token no longer works. Deleting it removes it from this list for good. The audit log keeps its record.</p>`,
    confirm: 'Delete token',
    tone: 'danger',
    request: () => ['deleteMCPToken', { params: { id: el.dataset.id } }],
    done: 'Token deleted.',
    after: () => V.app.reload(),
    hasKey: false,
  }));

  const tokenEnd = (t) => t.revokedAt ? 'Revoked' : t.expiresAt && Date.parse(t.expiresAt) <= V.ui.clock.now() ? 'Expired' : '';

  const BEFORE = 'Made before permissions';
  const mayDo = (t) => t.beforeScopes ? BEFORE : inShort(t);

  // The empty token list names the next step: a token, and, while MCP is off, who turns it on.
  const noTokens = (enabled) => empty('No tokens yet', html`${may('manage')
    ? 'Choose New token for each MCP client. You choose what it may do. It never does more than its user may do.'
    : 'Choose New token to connect your MCP client. You choose what it may do. It never does more than you may do.'}
    ${!enabled && (may('manage') ? 'MCP is off. Turn on the MCP server under Connection before a client can use a token.' : 'MCP is off. An administrator has to turn it on before a client can connect.')}`);

  V.views['settings-mcp'] = {
    section: 'settings',
    title: 'MCP',
    async load() {
      const [settings, tokens, users, address] = await Promise.all([
        V.api.call('mcpSettings'),
        V.api.call('mcpTokens'),
        may('manage') ? V.api.call('users') : null,
        may('manage') && !V.api.isSample() && !V.ui.inTenant() ? V.api.call('consoleAddress').catch(error => {
          if (error.status === 401 || error.updateHold) throw error;
          return null; // Optional examples must never block token management.
        }) : null,
      ]);
      const examples = (address?.options || []).map(origin => origin + '/mcp').filter(url => url !== settings.endpoint);
      return { ...settings, examples, tokens: tokens.tokens, users: users?.users, approval: linkedApproval() };
    },
    render({ enabled, endpoint, examples, tokens, approval, labApprovalRequired, productionApprovalRequired, directoryVerificationDays }) {
      return html`${V.settingsTitle('mcp', 'Connect an MCP client. Each token has its own permissions.',
        demoNote() || newToken())}
        ${approval && panel('Approval requested', html`<p>Review the action and the objects it affects before granting permission.</p>
          ${button('Review approval…', { action: 'review-mcp-approval', allowed: may('manage'), reason: roleReason('manage') })}`)}
        ${panel('Connection', html`
          <label class="check" for="mcp-enabled">
            <input id="mcp-enabled" type="checkbox" role="switch" ${enabled && html`checked`}
              ${!may('manage') && html`disabled aria-describedby="mcp-admin-required"`} />
            <span>MCP server</span>
          </label>
          <p id="mcp-state">${chip(enabled ? 'success' : 'neutral', enabled ? 'On' : 'Off')}</p>
          ${!may('manage') && html`<p class="muted" id="mcp-admin-required">${roleReason('manage')}</p>`}
          <p><strong>Endpoint</strong> <code class="break" id="mcp-endpoint">${endpoint}</code></p>
          ${may('manage') && !V.api.isSample() && html`<p class="hint">Connect by DNS name to use its HTTPS certificate. ${V.ui.settingLink('#settings/address', 'Manage console certificates', '')}</p>`}
          ${examples.length > 0 && html`<div class="field"><label for="mcp-example-url">Address for the example</label>
            <select id="mcp-example-url" aria-describedby="mcp-example-hint">
              ${[endpoint, ...examples].map(url => html`<option value="${url}">${url}</option>`)}
            </select>
            <p class="hint" id="mcp-example-hint">Choose an address your client can reach and trust. This only changes the example below.</p></div>`}
          <label for="mcp-client-config">Example client configuration</label>
          <textarea id="mcp-client-config" class="mono" rows="9" readonly>${clientConfig(endpoint)}</textarea>
        `)}
        ${panel('Console approvals', html`
          <p>Standing approvals apply only to scheduled work. MCP actions that need approval use single-use grants in both modes.</p>
          ${approvalSwitch('mcp-lab-approval', 'MCP actions on lab and staging objects need console approval', labApprovalRequired)}
          ${approvalSwitch('mcp-production-approval', 'MCP actions on production objects need console approval', productionApprovalRequired)}
          ${!productionApprovalRequired && html`<p class="notice" id="mcp-production-warning">Administrator tokens can approve and start production actions automatically.</p>`}
        `)}
        ${panel('Directory sign-in', html`
          <div class="field">
            <label for="mcp-directory-days">Re-verification window in days</label>
            <input id="mcp-directory-days" type="number" min="1" max="30" step="1" required
              value="${directoryVerificationDays}" aria-describedby="mcp-directory-hint" ${!may('manage') && html`disabled`} />
            <p class="hint" id="mcp-directory-hint">Directory users sign in again when their window ends. Their tokens work again after a successful sign-in.</p>
          </div>
          ${may('manage') && button('Review change…', { action: 'set-mcp-directory-window' })}
        `)}
        ${panel('Tokens', tokens.length
          ? V.tables.list('mcp-token', tokens, {
            caption: 'MCP tokens', noun: 'tokens', placeholder: 'Search name or user', sort: '-created', quiet: true,
            search: (t) => [t.name, t.userName, t.createdByName, roleName(t.role), mayDo(t)],
            filters: [{ id: 'state', label: 'Filter by state', all: 'All states', value: (t) => tokenEnd(t) || 'Active' }],
            columns: [
              { id: 'name', label: 'Name', locked: true, value: (t) => t.name, cell: (t) => html`<strong>${t.name}</strong>${tokenEnd(t) && html`<div>${chip('neutral', tokenEnd(t))}</div>`}${t.createdBy !== t.userId && html`<div class="muted">Created by ${t.createdByName}</div>`}` },
              { id: 'user', label: 'User', fit: true, value: (t) => t.userName, cell: (t) => html`${t.userName}<div class="muted">${roleName(t.role)}</div>` },
              { id: 'may', label: 'May do', value: mayDo, cell: (t) => t.beforeScopes ? chip('neutral', BEFORE) : inShort(t) },
              { id: 'created', label: 'Created', optional: true, fit: true, type: 'date', value: (t) => t.createdAt, cell: (t) => V.ui.date(t.createdAt) },
              { id: 'used', label: 'Last used', fit: true, type: 'date', value: (t) => t.lastUsedAt, cell: (t) => t.lastUsedAt ? dateTime(t.lastUsedAt) : 'Never' },
              { id: 'expires', label: 'Expires', fit: true, type: 'date', first: 'asc', value: (t) => t.expiresAt, cell: (t) => t.expiresAt ? dateTime(t.expiresAt) : 'No end date' },
              ...(tokens.some((t) => t.directory) ? [{ id: 'verified', label: 'Directory verified until', fit: true, type: 'date', first: 'asc', value: (t) => t.directoryVerifiedUntil,
                cell: (t) => t.directoryVerifiedUntil ? dateTime(t.directoryVerifiedUntil) : t.directory ? 'Sign in again' : '—' }] : []),
              { id: 'actions', label: '', locked: true, cell: (t) => {
                const data = { id: t.id, name: t.name };
                return rowActions(`mcp-token-more-${t.id}`, t.name, '', [
                  button('Permissions…', { action: 'mcp-token-permissions', data }),
                  !V.app.publicDemo && (tokenEnd(t) ? button('Delete…', { action: 'delete-mcp-token', data }) : button('Revoke…', { action: 'revoke-mcp-token', data })),
                ]);
              } },
            ],
          })
          : noTokens(enabled), { count: tokens.length })}
      `;
    },
    bind(root, { enabled, labApprovalRequired, productionApprovalRequired }) {
      $('#mcp-example-url', root)?.addEventListener('change', event => {
        $('#mcp-client-config', root).value = clientConfig(event.target.value);
      });
      $('#mcp-enabled', root).addEventListener('click', (event) => {
        event.preventDefault();
        changeSetting(!enabled);
      });
      $('#mcp-lab-approval', root).addEventListener('click', (event) => {
        event.preventDefault();
        changeApproval('labApprovalRequired', !labApprovalRequired);
      });
      $('#mcp-production-approval', root).addEventListener('click', (event) => {
        event.preventDefault();
        changeApproval('productionApprovalRequired', !productionApprovalRequired);
      });
    },
  };
})();
