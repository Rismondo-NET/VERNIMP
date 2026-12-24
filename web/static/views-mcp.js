// Settings for the MCP endpoint and its per-user credentials.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, put, panel, table, fit, chip, empty, may, roleReason, dateTime, button, openModal, closeModal, toast, $ } = V.ui;
  const roles = { admin: 'Administrator', operator: 'Operator', viewer: 'Viewer' };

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
        ? html`<p>Clients with a valid token will be able to connect and use the owning user’s permissions.</p>`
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
        <button type="button" class="primary" id="mcp-copy-token">Copy token</button>
        <button type="button" id="mcp-close-token">Done</button>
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

  V.actions.register('new-mcp-token', () => {
    const users = V.current.data.users;
    const root = openModal(html`<h2 id="modal-title">New MCP token</h2>
      <p>The client acts with the token owner’s current role.</p>${V.confirm.note()}<div id="mcp-token-form-host"></div>`);
    const host = $('#mcp-token-form-host', root);
    V.forms.mount(host, {
      id: 'mcp-token-form',
      submit: 'Create token',
      clearAfterAttempt: ['ownPassword'],
      fields: [
        { name: 'name', label: 'Name', type: 'text', required: true,
          validate: (v) => [...v].length <= 100 ? '' : 'Use at most 100 characters.' },
        ...(users ? [{ name: 'userId', label: 'User', type: 'select', required: true,
          value: V.app.session.user.id,
          options: users.filter((u) => !u.disabled).map((u) => ({ value: u.id, label: `${u.name} (${roles[u.role]})` })),
        }] : []),
        { name: 'expiresAt', label: 'Expires', type: 'text', inputType: 'datetime-local',
          hint: 'Use your local time. Leave blank for a token that lasts until revoked.' },
        ...V.confirm.passwordFields(),
      ],
      async onSubmit(values) {
        const body = { name: values.name };
        if (values.userId) body.userId = values.userId;
        if (values.expiresAt) body.expiresAt = new Date(values.expiresAt).toISOString();
        const proof = await V.confirm.proof({ values, route: 'reauthMCPToken', body, host });
        if (proof === V.forms.CANCELLED) return proof;
        return V.api.call('createMCPToken', { body: { ...body, ...proof } });
      },
      onSuccess(result) {
        if (!root.closest('dialog').open || !root.contains(host)) {
          result.token = '';
          toast('Token created. Open the token list to revoke it and make a replacement.');
        } else {
          showToken(result);
        }
        V.app.reload();
      },
    });
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.textContent = 'Cancel';
    cancel.onclick = closeModal;
    $('.form-actions', root).append(cancel);
    $('#mcp-token-form-name', root).focus();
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

  // The empty token list names the next step: a token, and, while MCP is off, who turns it on.
  const noTokens = (enabled) => empty('No tokens yet', html`${may('manage')
    ? 'Choose New token for each MCP client. A token acts with the current role of the user it is created for.'
    : 'Choose New token to connect your MCP client. It can do only what you can do in the console.'}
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
      return html`${V.settingsTitle('mcp', 'Connect an MCP client to read certificates and run the actions its user can perform.',
        button('New token', { action: 'new-mcp-token', tone: 'primary' }))}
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
            search: (t) => [t.name, t.userName, t.createdByName, roles[t.role] || t.role],
            filters: [{ id: 'state', label: 'Filter by state', all: 'All states', value: (t) => tokenEnd(t) || 'Active' }],
            columns: [
              { id: 'name', label: 'Name', locked: true, value: (t) => t.name, cell: (t) => html`<strong>${t.name}</strong>${tokenEnd(t) && html`<div>${chip('neutral', tokenEnd(t))}</div>`}<div class="muted">Created by ${t.createdByName}</div>` },
              { id: 'user', label: 'User', value: (t) => t.userName, cell: (t) => t.userName },
              { id: 'role', label: 'Role', value: (t) => roles[t.role] || t.role, cell: (t) => roles[t.role] || t.role },
              { id: 'created', label: 'Created', fit: true, type: 'date', value: (t) => t.createdAt, cell: (t) => dateTime(t.createdAt) },
              { id: 'used', label: 'Last used', fit: true, type: 'date', value: (t) => t.lastUsedAt, cell: (t) => t.lastUsedAt ? dateTime(t.lastUsedAt) : 'Never' },
              { id: 'expires', label: 'Expires', fit: true, type: 'date', first: 'asc', value: (t) => t.expiresAt, cell: (t) => t.expiresAt ? dateTime(t.expiresAt) : 'No expiry' },
              { id: 'verified', label: 'Directory verified until', fit: true, type: 'date', first: 'asc', value: (t) => t.directoryVerifiedUntil,
                cell: (t) => t.directoryVerifiedUntil ? dateTime(t.directoryVerifiedUntil) : t.directory ? 'Sign in again' : '—' },
              { id: 'actions', label: '', locked: true, cell: (t) => button(tokenEnd(t) ? 'Delete…' : 'Revoke…', { action: tokenEnd(t) ? 'delete-mcp-token' : 'revoke-mcp-token', data: { id: t.id, name: t.name } }) },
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
