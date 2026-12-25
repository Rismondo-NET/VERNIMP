// Enrollment profiles, external account binding and keyless CSR signing.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, views } = V;
  const { $, html, title, panel, table, fit, empty, chip, environment, dateTime, linkButton, button, openModal, closeModal, put, toast, may, roleReason } = V.ui;
  const profileHome = '#settings/acme';
  const csrHome = '#certificates/sign-csr';
  const profileHref = (id) => profileHome + '/' + encodeURIComponent(id);
  // Keep the generic file reader's limit separate from the server's PEM limit.
  const csrFileLimit = 96 * 1024;
  const pemLimit = 16 * 1024;
  const csrHref = (id) => csrHome + '/' + encodeURIComponent(id);
  const load = (name, id) => api.call(name, id ? { params: { id } } : {});
  const profileNav = { section: 'settings', parent: ['settings/acme', 'ACME enrollment'] };
  const certNav = { section: 'certificates', parent: ['certificates', 'Certificates'] };
  const adminOnly = (heading, action = 'manage') => html`${title(heading)}${panel('Administrator access required', html`<p>${roleReason(action)}</p>`)}`;
  const choices = (values) => values.map(([value, label]) => ({ value, label }));
  const challengeChoices = choices([['dns-01', 'DNS-01'], ['http-01', 'HTTP-01'], ['tls-alpn-01', 'TLS-ALPN-01']]);
  const keyChoices = choices([['ecdsa-p256', 'ECDSA P-256'], ['ecdsa-p384', 'ECDSA P-384'], ['rsa-3072', 'RSA 3072'], ['rsa-4096', 'RSA 4096']]);
  const issuingChoices = (profiles) => profiles
    .filter((p) => p.source === 'vernimp')
    .map((p) => ({ value: p.id, label: p.name + ' (' + p.environment + ')' }));
  const status = (value) => {
    const labels = { valid: ['success', 'Valid'], pending: ['neutral', 'Pending'], ready: ['neutral', 'Ready'],
      invalid: ['error', 'Invalid'], deactivated: ['warning', 'Deactivated'], revoked: ['warning', 'Revoked'],
      active: ['success', 'Active'], expired: ['warning', 'Expired'], superseded: ['neutral', 'Replaced'],
      unused: ['neutral', 'Unused'], bound: ['success', 'Bound'] };
    return chip(...(labels[value] || ['neutral', value]));
  };
  const keyState = (k) => k.revoked ? 'revoked' : k.grantState && k.grantState !== 'active' ? k.grantState : k.accountId ? 'bound' : 'unused';
  // The server searches and sorts all accounts and orders of a profile.
  const STATUSES = { valid: 'Valid', deactivated: 'Deactivated', pending: 'Pending', ready: 'Ready', invalid: 'Invalid' };
  const statusFilter = (...values) => [{ id: 'status', label: 'Filter by status', all: 'All statuses', options: values.map((v) => [v, STATUSES[v]]) }];
  const accountSpec = ({ accounts = [], accountPage: { total = accounts.length, all = accounts.length } = {} } = {}, actions = null) => ({
    caption: 'Accounts for this profile', noun: 'accounts', placeholder: may('deploy') ? 'Search contact, account ID or thumbprint' : 'Search account ID or thumbprint', sort: '-created', prefix: 'account',
    filters: statusFilter('valid', 'deactivated'), remote: { total, all },
    columns: [
      { id: 'account', label: 'Account', sort: true, locked: true, cell: (a) => html`<strong class="break">${a.id}</strong><small class="break">${a.thumbprint}</small>` },
      { id: 'contact', label: 'Contact', sort: true, cell: (a) => a.contacts?.join(', ') || '–' },
      { id: 'status', label: 'Status', fit: true, sort: true, type: 'severity', cell: (a) => html`${status(a.status)}${grantDetails(a)}` },
      { id: 'created', label: 'Created', fit: true, sort: true, type: 'date', cell: (a) => dateTime(a.createdAt) },
      { id: 'eab', label: 'EAB credential', optional: true, cell: (a) => html`<code class="break">${a.eabId}</code>` },
      ...(actions ? [{ id: 'actions', label: '', locked: true, cell: actions }] : []),
    ],
  });
  const orderSpec = ({ orders = [], orderPage: { total = orders.length, all = orders.length } = {} } = {}) => ({
    caption: 'Orders for this profile', noun: 'orders', placeholder: 'Search identifier, failure or account', sort: '-created', prefix: 'order',
    filters: statusFilter('pending', 'ready', 'valid', 'invalid'), remote: { total, all },
    columns: [
      { id: 'identifiers', label: 'Identifiers', sort: true, locked: true, cell: (o) => html`<strong>${o.identifiers.map((i) => i.value).join(', ')}</strong><small>${o.id}</small>` },
      { id: 'account', label: 'Account', sort: true, cell: (o) => o.accountId },
      { id: 'status', label: 'Status', fit: true, sort: true, type: 'severity', cell: (o) => status(o.status) },
      { id: 'failure', label: 'Failure', sort: true, cell: (o) => o.error?.detail || '–' },
      { id: 'created', label: 'Created', fit: true, sort: true, type: 'date', cell: (o) => dateTime(o.createdAt) },
      { id: 'expires', label: 'Expires', fit: true, sort: true, optional: true, type: 'date', cell: (o) => dateTime(o.expires) },
    ],
  });
  const grantDetails = ({ grantState, grantExpiresAt }) => grantState && html`
    <small>Enrollment grant: ${status(grantState)} · ${dateTime(grantExpiresAt)}</small>`;

  views['settings-acme'] = {
    section: 'settings',
    title: 'ACME enrollment',
    load: () => api.isSample() ? { profiles: [] } : load('acmeProfiles'),
    render({ profiles }) {
      const add = may('manage') && !api.isSample() ? linkButton('New ACME profile', profileHome + '/new', 'primary') : '';
      const help = may('manage') && !api.isSample() && profiles.some((p) => ['lab', 'staging'].includes(p.environment))
        ? ' Open a lab or staging profile to preview cert-manager resources.' : '';
      return html`${V.settingsTitle('acme', 'Set policy for clients that enroll and renew through ACME.' + help, html`${V.issuanceSettingsButton?.()}${add}`)}
        ${panel('Profiles', profiles.length ? V.tables.list('acme-profile', profiles, {
          caption: 'ACME enrollment profiles', noun: 'profiles', placeholder: 'Search name or identifier', sort: 'name', quiet: true,
          search: (p) => [p.name, p.identifiers, p.challenges], filters: [V.tables.environmentFilter],
          columns: [
            { id: 'name', label: 'Profile', locked: true, value: (p) => p.name, cell: (p) => html`<a href="${profileHref(p.id)}"><strong>${p.name}</strong></a>` },
            { id: 'identifiers', label: 'Identifiers', value: (p) => p.identifiers[0], cell: (p) => p.identifiers.join(', ') },
            { id: 'challenges', label: 'Challenges', fit: true, value: (p) => p.challenges.join(', '), cell: (p) => p.challenges.join(', ') },
            V.tables.environmentColumn(),
          ],
        }) : may('manage')
            ? empty('No ACME profiles', 'Create a profile for an active VERNIMP issuing CA. Clients enroll through its directory URL.')
            : empty('No ACME profiles', 'A VERNIMP administrator creates ACME profiles. Ask one for the directory URL your client should use.'), { count: profiles.length })}`;
    },
  };

  views['settings-acme-new'] = {
    base: profileHome,
    title: 'New ACME profile',
    description: 'Set the names, keys, and validation methods clients can use. Production profiles require approval to activate.',
    wide: true,
    load: () => load('caProfiles'),
    destination: (profile) => profileHref(profile.id),
    unavailable: ({ caProfiles }) => !issuingChoices(caProfiles).length && html`<p>Create and activate a VERNIMP issuing CA first.</p>
      <p>${linkButton('Certificate authorities', '#settings/ca')}</p>`,
    bind(_root, { caProfiles }, _route, { host, labelledBy, onSaved, onCancel }) {
      const number = (name, label, value, extra = {}) => ({ name, label, type: 'number', required: true, min: 1, max: 10000, value, ...extra });
      const rate = (name, label, value, section) => number(name, label, value, { column: 'right', half: true, section });
      V.forms.mount(host, {
        id: 'acme-profile',
        labelledBy,
        submit: 'Create ACME profile',
        onCancel,
        columns: true,
        fields: [
          { name: 'name', label: 'Profile name', section: 'Issuance policy', required: true },
          { name: 'caId', label: 'Issuing CA', type: 'select', required: true, options: issuingChoices(caProfiles) },
          { name: 'identifiers', label: 'Allowed identifiers', type: 'list', rows: 2, required: true, hint: 'Enter one exact name, wildcard pattern, or enabled IP address per line. A wildcard covers one label.' },
          { name: 'allowIp', label: 'Allow IP address identifiers', type: 'checkbox' },
          number('validityDays', 'Maximum certificate validity (days)', 30, { max: 10950 }),
          { name: 'keyTypes', label: 'Certificate keys', type: 'choices', options: keyChoices, value: ['ecdsa-p256', 'rsa-3072'], required: true },
          { name: 'challenges', label: 'Validation methods', section: 'Proof of control', column: 'right', type: 'choices', options: challengeChoices, value: ['dns-01'], required: true },
          { name: 'validationNetworks', label: 'Validation networks', column: 'right', type: 'list', rows: 2, hint: 'For HTTP-01 and TLS-ALPN-01, enter the allowed private IP addresses or CIDRs, one per line.' },
          rate('accountOrdersPerHour', 'Orders per account', 20, 'Hourly limits'),
          rate('profileOrdersPerHour', 'Orders per profile', 100),
          rate('accountFailuresPerHour', 'Failed validations per account', 5),
          rate('profileFailuresPerHour', 'Failed validations per profile', 30),
        ],
        onSubmit: (body, { keyFor }) => api.call('createACMEProfile', { body, idempotencyKey: keyFor(body) }),
        onSuccess: onSaved,
      });
    },
  };

  views['settings-acme-profile'] = {
    ...profileNav,
    title: (d) => d.profile.name,
    async load({ id }) {
      const read = (key, spec, name, field) => V.tables.readPages(key, spec, (query) => api.call(name, { params: { id }, query }), field);
      const [{ profiles }, { caProfiles }, accountPage, orderPage, { keys }] = await Promise.all([
        load('acmeProfiles'), load('caProfiles'), read('acme-account', accountSpec(), 'acmeAccounts', 'accounts'), read('acme-order', orderSpec(), 'acmeOrders', 'orders'),
        may('manage') ? load('acmeKeys', id) : { keys: [] },
      ]);
      const profile = profiles.find((p) => p.id === id);
      return { profile, ca: caProfiles.find((p) => p.id === profile?.caId), accounts: accountPage.accounts, orders: orderPage.orders, keys,
        accountPage: { total: accountPage.total, all: accountPage.all }, orderPage: { total: orderPage.total, all: orderPage.all } };
    },
    render(data) {
      const { profile: p, ca, accounts, orders, keys } = data;
      const admin = may('manage');
      // One read brings both lists, so a search in one leaves no older answer in the other.
      const remote = (spec, field) => Object.assign(spec.remote, {
        load: () => views['settings-acme-profile'].load({ id: p.id }), spec: (next) => [next[field], field === 'orders' ? orderTable(next) : accountTable(next)] }) && spec;
      const orderTable = (d) => remote(orderSpec(d), 'orders');
      const accountTable = (d) => remote(accountSpec(d, (a) => admin && a.status === 'valid' && html`
              ${p.environment === 'production' && button('Renew enrollment grant…', { action: 'renew-acme-grant', data: { id: a.id } })}
              ${button('Deactivate…', { action: 'deactivate-acme-account', data: { id: a.id } })}`), 'accounts');
      return html`${title(p.name, null, environment(p.environment))}
        ${panel('Directory', p.directory ? html`<p><code class="break" id="acme-directory">${p.directory}</code></p>
          ${button('Copy directory URL', { action: 'copy-acme-directory' })}` : p.activationPending
          ? html`<p>This profile needs a single-use approval before clients can enroll.</p>
            ${admin && button('Activate profile…', { action: 'activate-acme-profile', tone: 'primary' })}`
          : html`<p>Set the ${may('manage') && !api.isSample() ? V.ui.settingLink('#settings/server/console?setting=public_url', 'server address') : 'server address'} to publish this directory.</p>`)}
        ${panel('Policy', html`<dl class="facts">
          <div><dt>Issuing CA</dt><dd><a href="#settings/ca/vernimp/${p.caId}">${ca?.name || p.caId}</a></dd></div>
          <div><dt>Allowed identifiers</dt><dd>${p.identifiers.join(', ')}</dd></div>
          <div><dt>IP identifiers</dt><dd>${p.allowIp ? 'Enabled' : 'Disabled'}</dd></div>
          <div><dt>Maximum validity</dt><dd>${p.validityDays} days</dd></div>
          <div><dt>Certificate keys</dt><dd>${p.keyTypes.join(', ')}</dd></div>
          <div><dt>Validation methods</dt><dd>${p.challenges.join(', ')}</dd></div>
          <div><dt>Validation networks</dt><dd>${p.validationNetworks?.join(', ') || 'None specified'}</dd></div>
          <div><dt>Hourly orders</dt><dd>${p.accountOrdersPerHour} per account, ${p.profileOrdersPerHour} per profile</dd></div>
          <div><dt>Hourly failed validations</dt><dd>${p.accountFailuresPerHour} per account, ${p.profileFailuresPerHour} per profile</dd></div>
        </dl>`)}
        ${admin && !p.activationPending && panel('External Account Binding', html`
          <p>${button('Create EAB credential', { action: 'new-acme-eab' })}</p>
          ${keys.length ? V.tables.list('acme-credential', keys, {
            caption: 'EAB credentials', noun: 'credentials', placeholder: 'Search label or account', sort: '-created', prefix: 'credential', quiet: true,
            search: (k) => [k.label, keyState(k)], ids: (k) => [k.id, k.accountId],
            columns: [
              { id: 'label', label: 'Credential', locked: true, value: (k) => k.label, cell: (k) => html`<strong>${k.label}</strong><small>${k.id}</small>
                ${k.grantId && html`${grantDetails(k)}<small><a href="#approvals">Standing enrollment grant</a></small>`}` },
              { id: 'status', label: 'Status', fit: true, value: keyState, cell: (k) => status(keyState(k)) },
              { id: 'account', label: 'Account', value: (k) => k.accountId, cell: (k) => k.accountId || '–' },
              { id: 'created', label: 'Created', fit: true, type: 'date', value: (k) => k.createdAt, cell: (k) => dateTime(k.createdAt) },
              { id: 'actions', label: '', locked: true, cell: (k) => !k.revoked && button('Revoke…', { action: 'revoke-acme-eab', data: { id: k.id } }) },
            ],
          }) : empty('No EAB credentials', 'Create an EAB credential to enroll the first client.')}`, { count: keys.length })}
        ${admin && V.certManager?.panel(p, ca, keys, keyChoices)}
        ${panel('Accounts', accountSpec(data).remote.all > 0 ? V.tables.list('acme-account', accounts, accountTable(data))
          : empty('No accounts', 'Accounts appear after clients register with an EAB credential.'), { count: accountSpec(data).remote.all })}
        ${panel('Orders', orderSpec(data).remote.all > 0 ? V.tables.list('acme-order', orders, orderTable(data))
          : empty('No orders', 'Orders appear when a registered client requests a certificate.'), { count: orderSpec(data).remote.all })}`;
    },
  };

  async function copy(value, label) {
    try { await navigator.clipboard.writeText(value); toast(label + ' copied.'); }
    catch { toast('Select and copy the ' + label.toLowerCase() + '.'); }
  }

  V.actions.register('copy-acme-directory', () => copy($('#acme-directory').textContent, 'Directory URL'));
  V.actions.register('preview-cert-manager', () => V.certManager.open(V.current.data, keyChoices));

  function profileApproval(profile, ca, action) {
    const ref = { type: 'acme_profile', id: profile.id };
    return {
      question: { action, acmeProfileId: profile.id },
      subjects: [{ ...ref, name: profile.name, environment: profile.environment },
        { type: 'ca_profile', id: profile.caId, name: ca?.name || profile.caId, environment: profile.environment }],
      confirmObject: ref,
      hasKey: false,
    };
  }

  V.actions.register('activate-acme-profile', () => {
    const { profile, ca } = V.current.data;
    return V.approvals.perform({
      ...profileApproval(profile, ca, 'acme_profile_activate'),
      heading: 'Activate ' + profile.name,
      body: html`<p>Activation publishes the ACME directory for this policy.</p>`,
      confirm: 'Activate profile',
      request: () => ['activateACMEProfile', { params: { id: profile.id } }],
      after: () => V.app.reload(),
    });
  });

  function showEAB(result, refresh) {
    const root = openModal(html`<h2 id="modal-title">EAB credential created</h2>
      <p>Copy these values into the ACME client. The HMAC key is shown once.</p>
      <dl class="facts">
        <div><dt>Key ID</dt><dd><code class="break" id="acme-eab-id">${result.id}</code></dd></div>
        <div><dt>HMAC key</dt><dd><code class="break" id="acme-eab-value"></code></dd></div>
      </dl>
      <div class="dialog-footer">
        <button type="button" id="copy-acme-key-id">Copy key ID</button>
        <button type="button" class="primary" id="copy-acme-hmac">Copy HMAC key</button>
        <button type="button" id="close-acme-eab">Done</button>
      </div>`);
    const value = $('#acme-eab-value', root);
    value.textContent = result.hmacKey;
    result.hmacKey = '';
    const dialog = root.closest('dialog');
    function finish() {
      // The approval dialog can still have a queued close event after reuse.
      if (dialog.open && value.isConnected) return;
      dialog.removeEventListener('close', finish);
      value.textContent = '';
      refresh();
    }
    dialog.addEventListener('close', finish);
    $('#copy-acme-key-id', root).onclick = () => copy($('#acme-eab-id', root).textContent, 'Key ID');
    const copyKey = $('#copy-acme-hmac', root);
    copyKey.onclick = () => copy(value.textContent, 'HMAC key');
    $('#close-acme-eab', root).onclick = closeModal;
    copyKey.focus();
  }

  V.actions.register('new-acme-eab', () => {
    const { profile, ca } = V.current.data;
    const session = V.app.session;
    const current = () => !V.app.expired && V.app.session === session && V.current.data?.profile?.id === profile.id;
    const refresh = () => { if (current()) void V.app.reload(); };
    function handoff(result, connected) {
      if (connected && current()) return showEAB(result, refresh);
      result.hmacKey = '';
      refresh();
    }
    const production = profile.environment === 'production';
    const root = openModal(html`<h2 id="modal-title">Create EAB credential</h2>
      <p>One account can register with this credential and request certificates within ${profile.name}’s policy.</p>
      <div id="acme-eab-form"></div>`);
    const field = $('#acme-eab-form', root);
    V.forms.mount(field, {
      id: 'acme-eab',
      labelledBy: 'modal-title',
      onCancel: closeModal,
      submit: 'Create credential',
      fields: [{ name: 'label', label: 'Client label', required: true, maxLength: 120 },
        ...(production ? [V.ui.grantDuration.field('Once an account has registered, VERNIMP raises an alert before that.')] : [])],
      onSubmit(body) {
        const options = { params: { id: profile.id }, body };
        if (!production) return api.call('createACMEKey', options);
        closeModal();
        const approval = profileApproval(profile, ca, 'acme_eab_create');
        return V.approvals.perform({
          ...approval,
          question: { ...approval.question, grantDays: body.grantDays },
          heading: 'Approve an enrollment grant for ' + profile.name,
          body: html`<p>The credential for ${body.label} allows one account to enroll and renew for ${V.ui.grantDuration.words(body.grantDays)}. You can revoke this grant from Approvals.</p>`,
          confirm: 'Create credential',
          request: () => ['createACMEKey', options],
          after(result) { handoff(result, true); },
        });
      },
      onSuccess(result) {
        if (!production) handoff(result, field.isConnected);
      },
    });
    field.querySelector('input').focus();
  });

  function stopEnrollment(heading, detail, action, send) {
    const root = openModal(html`<h2 id="modal-title">${heading}</h2><p>${detail}</p>
      <p role="alert" class="error-text" id="acme-stop-error"></p>
      <div class="dialog-footer"><button type="button" id="acme-stop-cancel">Cancel</button>
        <button type="button" class="danger" id="acme-stop-confirm">${action}</button></div>`);
    const confirm = $('#acme-stop-confirm', root);
    const cancel = $('#acme-stop-cancel', root);
    cancel.onclick = closeModal;
    cancel.focus();
    confirm.onclick = async () => {
      confirm.disabled = true;
      try {
        await send();
        if (confirm.isConnected) closeModal();
        await V.app.reload();
      } catch (error) {
        if (confirm.isConnected) $('#acme-stop-error', root).textContent = V.forms.explain(error);
      } finally { confirm.disabled = false; }
    };
  }

  V.actions.register('renew-acme-grant', (el) => {
    const { profile, ca, accounts } = V.current.data;
    const account = accounts.find((value) => value.id === el.dataset.id);
    if (!account) return;
    const subject = { type: 'acme_account', id: account.id, name: account.id, environment: profile.environment };
    const root = openModal(html`<h2 id="modal-title">Renew enrollment grant</h2>
      <p>Choose how long account <code class="break">${account.id}</code> can enroll through <strong>${profile.name}</strong>. The account keeps its current key.</p>
      <div id="acme-grant-form"></div>`);
    const field = $('#acme-grant-form', root);
    V.forms.mount(field, {
      id: 'acme-grant-renewal',
      labelledBy: 'modal-title',
      onCancel: closeModal,
      submit: 'Continue to approval',
      fields: [V.ui.grantDuration.field()],
      onSubmit(body) {
        closeModal();
        const approval = profileApproval(profile, ca, 'acme_grant_renew');
        return V.approvals.perform({
          ...approval,
          question: { ...approval.question, acmeAccountId: account.id, grantDays: body.grantDays },
          subjects: [...approval.subjects, subject],
          heading: 'Renew enrollment for ' + profile.name,
          body: html`<p>Authorize <strong class="break">${account.id}</strong> to enroll and renew for ${V.ui.grantDuration.words(body.grantDays)}.</p>`,
          confirm: 'Renew enrollment grant',
          request: () => ['renewACMEGrant', { params: { id: profile.id, account: account.id }, body }],
          after() { toast('Enrollment grant renewed.'); void V.app.reload(); },
        });
      },
    });
    field.querySelector('input').focus();
  });

  V.actions.register('revoke-acme-eab', (el) => {
    const { profile, keys } = V.current.data;
    const key = keys.find((k) => k.id === el.dataset.id);
    stopEnrollment('Revoke ' + key.label, 'The credential cannot enroll clients again. Revocation also deactivates the bound account.', 'Revoke credential',
      () => api.call('revokeACMEKey', { params: { id: profile.id, key: key.id } }));
  });

  V.actions.register('deactivate-acme-account', (el) => {
    const { profile } = V.current.data;
    stopEnrollment('Deactivate ACME account', 'The account can no longer order or renew certificates. Certificates it already issued keep their current status.', 'Deactivate account',
      () => api.call('deactivateACMEAccount', { params: { id: profile.id, account: el.dataset.id }, body: {} }));
  });

  function machineNameProblem(name) {
    if (!name || name.length > 253 || name.endsWith('.') || /^\d+(\.\d+){3}$/.test(name)
        || V.templates.dnsProblem([name], { allowWildcard: false })) {
      return 'Enter one full DNS name, such as node01.example.test. Leave out wildcards, IP addresses and the final dot.';
    }
    return '';
  }

  function pemProblem(value) {
    const pem = value.trim();
    if (pem.length > pemLimit) return 'Choose a PEM request of 16 KiB or less.';
    if (!/^-----BEGIN CERTIFICATE REQUEST-----[ \t]*\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END CERTIFICATE REQUEST-----$/.test(pem)) {
      return 'Use one PEM certificate request. Keep private keys and certificates out of this field.';
    }
    return '';
  }

  // The URL selects a profile, never a permission or an identity. Resolve it
  // against the server's list before requesting the current CA policy.
  async function machineProfile(profiles, id) {
    const profile = profiles.find((p) => p.id === id && p.source === 'vernimp');
    const unavailable = { blocker: 'Choose an existing VERNIMP CA with a client authentication policy.' };
    if (!id || !profile || api.isSample()) return unavailable;
    const issuer = await load('issuingCa', id);
    if (issuer.id !== id || issuer.environment !== profile.environment) return unavailable;
    const blocker = V.issuingCA.machineTLSBlocker(issuer);
    return blocker ? { blocker } : { issuer };
  }

  function machineSummary(ca) {
    return html`<dl class="facts">
      <div><dt>Issuing CA</dt><dd class="break">${ca.name}</dd></div>
      <div><dt>Certificate use</dt><dd>${V.issuingCA.machineUse(ca)}</dd></div>
      <div><dt>Allowed DNS names</dt><dd class="break">${ca.policy.allowedNamePatterns?.join(', ') || 'As permitted by the CA chain'}</dd></div>
    </dl>
    <p>Generate the key on the machine. Its CSR needs one DNS subject alternative name. Omit the subject or use that name as the common name.</p>
    <p>Review saves an unsigned draft for 24 hours. ${ca.environment === 'production' && 'Signing in production requires single-use approval.'}</p>
    <p class="muted">Devices that request certificates themselves use a <a href="#settings/scep">SCEP or EST profile</a>.</p>`;
  }

  const csrTitle = ({ machine }) => machine ? 'Request machine certificate' : 'Sign a CSR';
  views['csr-new'] = {
    ...certNav,
    title: csrTitle,
    form: true,
    async load({ machine } = {}) {
      if (!may('sign_csr')) return { machine: machine !== undefined };
      const { caProfiles } = await load('caProfiles');
      if (machine === undefined) return { caProfiles };
      return { machine: true, ...await machineProfile(caProfiles, machine) };
    },
    render(data) {
      const { caProfiles, issuer, blocker } = data;
      const heading = csrTitle(data);
      if (!may('sign_csr')) return adminOnly(heading, 'sign_csr');
      if (blocker) return html`${title(heading)}${panel('Check the issuing CA', empty('Machine request unavailable', blocker,
        linkButton('Certificate authorities', '#settings/ca')))}`;
      return html`${title(heading, null, issuer && environment(issuer.environment))}
        ${panel('Certificate request', (issuer || issuingChoices(caProfiles).length) ?
          html`${issuer && machineSummary(issuer)}
          <div class="field"><label for="csr-upload">Upload a PEM request</label>
          <input type="file" id="csr-upload" accept=".csr,.pem" aria-describedby="csr-file-error"><p class="error-text" role="alert" id="csr-file-error"></p></div>
          <div id="csr-prepare-form"></div>` :
          empty('No issuing CA', 'Create and activate a VERNIMP issuing CA first.', linkButton('Certificate authorities', '#settings/ca')),
          { id: 'csr-prepare-title', tone: issuer && 'machine-csr' })}`;
    },
    bind(root, { caProfiles, issuer, blocker }) {
      if (blocker || !may('sign_csr')) return;
      const host = $('#csr-prepare-form', root);
      if (!host) return;
      const max = issuer ? issuer.policy.leafValidityDays : 10950;
      V.forms.mount(host, {
        id: 'csr-prepare',
        labelledBy: 'csr-prepare-title',
        submit: 'Review request',
        cancel: { href: issuer ? V.issuingCA.href(issuer.id) : '#certificates' },
        fields: [
          issuer ? { name: 'machineDnsName', label: 'Expected machine DNS name', required: true, validate: machineNameProblem,
            hint: 'Check the name against your machine inventory. VERNIMP compares it with the signed request.' }
            : { name: 'caId', label: 'Issuing CA', type: 'select', required: true, options: issuingChoices(caProfiles) },
          { name: 'validityDays', label: 'Validity (days)', type: 'number', min: 1, max, value: Math.min(30, max), required: true,
            hint: issuer && 'Request up to ' + max + ' days. The chain can shorten this period.' },
          { name: 'pem', label: 'PEM certificate signing request', type: 'textarea', rows: 9, mono: true, required: true, transient: true, validate: pemProblem,
            hint: 'Paste the CSR or upload a file. The private key stays with the requester.' },
        ],
        onSubmit: (body) => api.call('prepareCSR', { body: issuer ? { ...body, caId: issuer.id } : body }),
        onSuccess: (result) => {
          if (host.isConnected) location.hash = csrHref(result.certificateId) + (issuer ? '?machine=' + encodeURIComponent(issuer.id) : '');
        },
      });
      const upload = $('#csr-upload', root);
      let uploadRevision = 0;
      host.oninput = ({ target }) => {
        if (target.name !== 'pem') return;
        uploadRevision++;
        const key = /-----BEGIN [^-\r\n]*PRIVATE KEY-----/.test(target.value);
        if (key) target.value = '';
        $('#csr-file-error', root).textContent = key ? 'Private key removed. Paste only the PEM certificate request.' : '';
      };
      upload.onchange = async () => {
        const [file] = upload.files;
        if (!file) return;
        // A failed replacement must not leave the previous CSR ready to send.
        const field = host.querySelector('textarea[name="pem"]');
        field.value = '';
        const revision = ++uploadRevision;
        const error = $('#csr-file-error', root);
        error.textContent = '';
        upload.value = '';
        if (file.size > (issuer ? pemLimit : csrFileLimit)) {
          error.textContent = issuer ? 'Choose a PEM request of 16 KiB or less.' : 'This file is larger than 96 KiB. Choose a PEM CSR file of 96 KiB or less.';
          return;
        }
        let pem;
        try {
          pem = await file.text();
        } catch {
          if (host.isConnected && revision === uploadRevision) error.textContent = 'This file could not be read. Choose it again, or paste the CSR into the field below.';
          return;
        }
        if (!host.isConnected || revision !== uploadRevision) return;
        error.textContent = pemProblem(pem);
        if (error.textContent) return;
        field.value = pem;
        field.dispatchEvent(new Event('input', { bubbles: true }));
        field.focus();
      };
    },
  };

  views['csr-review'] = {
    ...certNav,
    title: 'Review CSR',
    async load({ id, machine }) {
      const request = await load('csrRequest', id).catch((error) => {
        if (error.status !== 404 || machine === undefined) throw error;
        return null;
      });
      if (!request) return { missing: true };
      const { caProfiles } = await load('caProfiles');
      const ca = caProfiles.find((profile) => profile.id === request.caId);
      const data = { request, requestId: id, ca };
      if (machine === undefined) return data;
      if (machine !== request.caId || request.names.length !== 1 || machineNameProblem(request.names[0])) {
        return { ...data, blocker: 'Check the request address. The CA or DNS identity does not match this machine request.' };
      }
      // Renewal may return an existing inventory ID. Downloads always use
      // the original request ID, even after the issuer expires.
      if (request.versionId) return { ...data, machine: true };
      if (request.certificateId !== id || ca?.environment !== request.environment) {
        return { ...data, blocker: 'The request or CA environment has changed. Check the issuing CA and start again.' };
      }
      const profile = await machineProfile(caProfiles, machine);
      if (profile.issuer && request.validityDays > profile.issuer.policy.leafValidityDays) {
        return { ...data, blocker: 'The requested validity exceeds the CA limit. Prepare a shorter request.' };
      }
      return { ...data, machine: true, ...profile };
    },
    render({ request: r, requestId, ca, issuer, machine, blocker, missing }) {
      if (missing || blocker) return html`${title('Review machine request')}
        ${panel('Request unavailable', empty(missing ? 'Request not found' : 'Check the request',
          blocker || 'Unsigned drafts expire after 24 hours. Check the address and certificate inventory before preparing another request.',
          linkButton('Certificates', '#certificates')))}`;
      const id = encodeURIComponent(r.certificateId);
      // A tenant's file needs the tenant's header, which a link cannot send.
      const file = (format, label, tone) => V.app.session?.activeTenantId
        ? V.fileButton(format === 'pem' ? 'csrPEM' : 'csrDER', label, { id: requestId, primary: !!tone })
        : linkButton(label, '/api/v1/csr-requests/' + encodeURIComponent(requestId) + '/certificate/' + format, tone);
      return html`${title(r.versionId ? 'Certificate signed' : machine ? 'Review machine request' : 'Review CSR', null, environment(r.environment))}
        ${panel('Certificate details', html`<dl class="facts">
          <div><dt>${machine ? 'Machine DNS name' : 'DNS names'}</dt><dd class="break">${r.names.join(', ')}</dd></div>
          <div><dt>Issuing CA</dt><dd class="break">${ca?.name || r.caId}</dd></div>
          ${issuer && html`<div><dt>Certificate use</dt><dd>${V.issuingCA.machineUse(issuer)}</dd></div>`}
          <div><dt>Requested validity</dt><dd>${r.validityDays} days</dd></div>
          <div><dt>Public key type</dt><dd>${r.keyType}</dd></div>
        </dl>
        ${machine && (r.versionId
          ? html`<p>Install the certificate with the original key on the machine. Test mutual TLS with the receiving service and plan a fresh CSR before expiry.</p>`
          : html`<p><strong>Unsigned draft.</strong> Check the DNS name against your inventory and confirm that the machine may use the certificate for the purpose shown.
            ${r.environment === 'production' && 'Production signing requires single-use approval.'}</p>
            <p>Drafts expire 24 hours after preparation. If signing is interrupted, reload this page to check the status before trying again.</p>`)}
        <div class="form-actions">
          ${r.versionId ? html`${file('pem', 'Download PEM chain', 'primary')}
            ${file('der', 'Download DER certificate')}${linkButton('View certificate', '#certificates/' + id)}` :
            button('Sign certificate…', { action: 'sign-reviewed-csr', tone: 'primary', allowed: may('sign_csr'), reason: roleReason('sign_csr') })}
          ${issuer && may('sign_csr') && linkButton('Start over', csrHome + '?machine=' + encodeURIComponent(issuer.id))}
        </div>`, { tone: machine && 'machine-csr' })}`;
    },
  };

  V.actions.register('sign-reviewed-csr', () => {
    const { request: r, ca, issuer, blocker } = V.current.data;
    if (!may('sign_csr') || !r || r.versionId || blocker) return;
    const certificate = { type: 'certificate', id: r.certificateId, name: r.names.join(', '), environment: r.environment };
    return V.approvals.perform({
      heading: 'Sign a certificate for ' + r.names[0],
      body: html`<p class="break">${r.names.join(', ')} · ${r.validityDays} days · ${r.keyType}</p>
        ${issuer && html`<p>${V.issuingCA.machineUse(issuer)}. The private key stays on the machine.</p>`}`,
      question: { action: 'issue', certificateId: r.certificateId },
      subjects: [certificate, { type: 'ca_profile', id: r.caId, name: ca?.name || r.caId, environment: r.environment }],
      confirmObject: { type: 'certificate', id: r.certificateId },
      confirm: 'Sign certificate',
      hasKey: false,
      request: () => ['signCSR', { params: { id: r.certificateId }, body: {} }],
      after: () => V.app.reload(),
    });
  });
})();
