// Settings and target connection forms. A stored credential can only be replaced.
// Secrets are written, never read: a stored credential is shown as "Stored" and can only be replaced.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, chip, title, empty, panel, table, fit, environment, may, roleReason, button, linkButton, closeModal, toast, $ } = V.ui;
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
      ['ca', 'Certificate authorities', 'Issuers, signing templates and CA keys'],
      ['dns', 'DNS providers', 'DNS-01 challenges and zone access'],
      ['policy', 'Renewal policy', 'Renewal timing, retries and rollback'],
      ['acme', 'ACME enrollment', 'Client profiles, accounts and grants'],
    ]],
    ['Access', [
      ['signin', 'Sign-in', 'Microsoft Entra ID, callback URL and directory login'],
      ['users', 'Users', 'Console accounts and roles'],
      ['teams', 'Teams', 'Membership, permissions and resource access'],
      ['trust', 'Trust this server', 'Root certificate and fingerprint'],
    ]],
    ['Operations', [
      ['notifications', 'Notifications', 'Microsoft Teams channels, email, webhooks and alert rules'],
      ['monitoring', 'Monitoring', 'Health checks, heartbeat and metrics'],
      ['backup', 'Backup', 'Backup status, recovery and restore checks'],
    ]],
    ['Platform', [
      ['setup', 'Setup guide', 'Configure this server and verify your first delivery'],
      ['address', 'Console address', 'HTTPS certificate, MCP, Windows agent links and sign-in'],
      ['updates', 'Platform updates', 'Console and agent releases'],
      ['mcp', 'MCP', 'Assistant access and personal tokens'],
    ]],
  ];
  function visibleSetting([key]) {
    if (['setup', 'teams', 'address'].includes(key)) return may('manage') && !api.isSample();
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
            <ul>${items.filter(visibleSetting).map(([key, label, detail]) =>
              html`<li><a href="#settings/${key}"><strong>${label}</strong><span>${detail}</span>
                <svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="m9 6 6 6-6 6" /></svg>
              </a></li>`)}</ul>
          </section>`)}
        </nav>
        <p role="status" id="settings-none" hidden>No matching setting. Try a shorter search.</p>`;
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
          ${items.filter((item) => item[0] === active || visibleSetting(item)).map(([key, label]) => html`<a href="#settings/${key}" ${key === active && html`aria-current="page"`}>${label}</a>`)}
        </nav>
      </div>
      ${title(items.find(([key]) => key === active)[1], description, actions)}`;
  };

  V.settingsTitle = settingsTitle;

  const STATUS_WORDS = {
    ok: ['success', 'Working'],
    credential_rejected: ['error', 'Credential rejected'],
  };
  const statusChip = (p, normal = STATUS_WORDS.ok) => {
    const [tone, text] = p.status === 'ok' ? normal : STATUS_WORDS[p.status] || ['warning', p.status];
    return html`${chip(tone, text)}${p.statusDetail && html`<small>${p.statusDetail}</small>`}`;
  };
  const addButton = (label, href, any) => (may('manage') ? linkButton(label, href, any ? '' : 'primary') : '');
  /**
   * A list row keeps its everyday action visible and puts the rest behind one More button. The popover
   * opens with Enter or Space, closes with Escape and returns focus to More.
   */
  const rowMenu = (id, name, visible, hidden) => html`${visible}
    <button type="button" popovertarget="${id}" aria-label="More actions for ${name}">More</button>
    <div id="${id}" class="connection-more" popover>${hidden}</div>`;

  /** A secret that is typed once and sent once. JSON objects are sent as objects, anything else as text. */
  const parseCredential = (text) => {
    try {
      const value = JSON.parse(text);
      return value && typeof value === 'object' && !Array.isArray(value) ? value : text;
    } catch {
      return text;
    }
  };

  function secretDialog({ heading, intro, fields, submit, done, request }) {
    const root = V.ui.openEditor(heading, { description: intro });
    const host = $('#form-host', root);
    if (host.querySelector('form')) return V.ui.focusEditor(root);
    V.forms.mount(host, {
      id: 'secret-form',
      labelledBy: 'modal-title',
      submit,
      fields,
      onCancel: () => V.ui.requestModalClose(),
      clearSecrets: true,
      async onSubmit(v, { keyFor }) {
        return request(v, keyFor);
      },
      onSuccess() {
        if (!root.isConnected) return;
        closeModal();
        toast(done);
        V.app.reload();
      },
    });
    V.ui.focusEditor(root);
  }

  // ---- certificate authorities ----------------------------------------------------------------
  // The CAs on offer, and what each asks for, come from the server (/ca-catalogue); the console knows
  // no CA by name. External Account Binding (EAB) is the key ID and HMAC key some CAs want before they
  // register an account.
  const caEntry = (entries, id) => entries.find((e) => e.id === id);
  const eabFields = (required, help) => [
    { name: 'eabKid', label: 'EAB key ID', type: 'text', required, hint: help },
    { name: 'eabHmacKey', label: 'EAB HMAC key', type: 'secret', required, hint: 'Stored encrypted, shown to nobody, and cannot be read back.' },
  ];
  const caActions = (p, entry) => {
    // A reset cannot help a refused EAB credential: only another credential can.
    const reset = !p.eabRejected && (p.status !== 'ok' || p.abandonedOrders > 0);
    // Once the CA has an account the credential has done its work.
    // A private directory can require EAB even when its preset normally does not.
    const fixedWithoutEAB = entry?.directoryUrl && entry.eab === 'none';
    const eab = !p.accountRegistered && !fixedWithoutEAB && (p.eabConfigured || entry?.eab === 'required' || p.status === 'credential_rejected');
    if (!reset && !eab) return '';
    return html`<div class="row-actions">
      ${eab && button(p.eabConfigured ? 'Replace EAB credential…' : 'Add EAB credential…', { action: 'set-ca-eab', data: { id: p.id, name: p.name, help: entry?.eabHelp || '' }, allowed: may('manage'), reason: roleReason('manage') })}
      ${reset && button('Reset…', { action: 'reset-ca', data: { id: p.id, name: p.name }, allowed: may('manage'), reason: roleReason('manage') })}
    </div>`;
  };

  views['settings-ca'] = {
    section: 'settings',
    title: 'Certificate authorities',
    load: async () => ({ ...(await load('caProfiles')), ...(await load('caCatalogue')) }),
    render({ caProfiles, entries }) {
      const actions = html`${addButton('Add an ACME CA', '#settings/ca/new', caProfiles.length)}
        ${may('manage') && linkButton('Add Microsoft AD CS', '#settings/ca/adcs/new')}
        ${may('manage') && linkButton('Create VERNIMP CA', '#settings/ca/vernimp/new')}`;
      return html`${settingsTitle('ca', 'The services that sign certificates. A registered ACME account still needs an issuance and renewal test.', actions)}
        ${panel('Certificate authorities', caProfiles.length
          ? table(['Name', 'Type and directory', fit('Environment'), fit('State'), ''],
              caProfiles.map((p) => p.source === 'vernimp' ? [
                html`<a href="${V.issuingCA.href(p.id)}"><strong>${p.name}</strong></a>`,
                'VERNIMP CA',
                environment(p.environment),
                'See CA details',
                V.templates.templateButton(p),
              ] : p.adcs ? [
                html`<strong>${p.name}</strong>`,
                html`Microsoft AD CS<small><code class="break">${p.adcs.caConfig}</code> · ${p.adcs.template}</small>`,
                environment(p.environment),
                'Windows agent',
                html`${V.templates.templateButton(p)}${may('manage') && linkButton('Edit', `#settings/ca/adcs/${p.id}`)}`,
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
                html`${V.templates.templateButton(p)}${caActions(p, caEntry(entries, p.catalogueId))}`,
              ]), 'Certificate authorities')
          : empty('No CA yet', 'A certificate authority signs your certificates. Start with a staging CA.', addButton('Add an ACME CA', '#settings/ca/new')), { count: caProfiles.length })}`;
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
        onSuccess(result, _values, submitter) {
          V.forms.created(result, 'CA added.');
          if (onSaved) return onSaved(result, submitter);
          else location.hash = '#settings/ca';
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
      body: html`<p>Marks the CA as working again and lets VERNIMP use it. Do this <strong>after</strong> you have dealt with the cause: a rejected account, a rate limit, or an order that was abandoned. It orders nothing by itself.</p>`,
      confirm: 'Reset',
      tone: 'danger',
      done: 'The CA can be used again.',
      request: () => ['resetCaProfile', { params: { id: el.dataset.id } }],
      after: () => V.app.reload(),
      hasKey: false,
    }),
  );

  V.actions.register('set-ca-eab', (el) =>
    secretDialog({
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
    if (provider?.journaledOnly) return replace;
    const test = button('Test…', { action: 'test-dns', data: { id: p.id, name: p.name, zones: p.zones.join(' ') } });
    const replaceFirst = p.status === 'credential_rejected';
    return rowMenu(`dns-actions-${p.id}`, p.name, replaceFirst ? replace : test, replaceFirst ? test : replace);
  };

  views['settings-dns'] = {
    section: 'settings',
    title: 'DNS providers',
    load: async () => {
      const [{ dnsProfiles }, { providers }] = await Promise.all([load('dnsProfiles'), load('dnsProviders')]);
      return { dnsProfiles, providers };
    },
    render({ dnsProfiles, providers }) {
      return html`${settingsTitle('dns', 'Where VERNIMP creates the temporary records that prove you own a name.', addButton('Add a DNS provider', '#settings/dns/new', dnsProfiles.length))}
        ${panel('DNS providers', dnsProfiles.length
          ? table(['Name', 'Provider', 'Zones', fit('Environment'), fit('State'), ''],
              dnsProfiles.map((p) => [
                html`<strong>${p.name}</strong>`,
                html`${providerName(providers, p.provider)}${providers.find((x) => x.id === p.provider)?.labOnly && html`<small>Lab only</small>`}${providers.find((x) => x.id === p.provider)?.journaledOnly && html`<small>${dnsTestHelp}</small>`}`,
                p.zones.join(', '), environment(p.environment), statusChip(p, ['neutral', 'Configured']),
                html`<div class="row-actions">${dnsRowActions(p, providers.find((x) => x.id === p.provider))}</div>`,
              ]), 'DNS providers')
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

  views['settings-dns-new'] = {
    base: '#settings/dns',
    title: 'New DNS provider',
    description: 'Give VERNIMP a credential that can manage challenge records in the zones you list.',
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
            { name: 'provider', label: 'Provider', type: 'select', required: true, value: providers.length === 1 ? providers[0].id : '',
              options: providers.map((x) => ({ value: x.id, label: x.labOnly ? `${x.displayName} (lab only)` : x.displayName })),
              hint: chosen?.labOnly ? 'This provider works only against a server in the lab, so what you add here is a lab provider.'
                : chosen?.id === 'rfc2136' ? 'Checks propagation at the zone’s name servers and removes only the TXT value it wrote.'
                : chosen?.id === 'cloudflare' ? 'Checks propagation at the zone’s name servers when available and removes only the TXT record it wrote.'
                : 'What VERNIMP asks for below depends on the provider.' },
            { name: 'zones', label: 'Zones', type: 'list', required: true, rows: 3, hint: chosen?.labOnly
                ? 'One zone per line, for example example.net. Only names inside these zones can be proven with this provider.'
                : 'One zone per line, for example example.net. Only names inside these zones can be proven with this provider. The server decides the environment from the zones: staging when every zone is one the server lists as a staging zone, production otherwise. In production nothing is ordered, delivered or changed until an administrator has named it in an approval.' },
            ...dnsFields(chosen),
            { name: 'allowLoopback', label: 'Allow this provider at a loopback address (lab only)', type: 'checkbox', showWhen: (v) => !!providers.find((x) => x.id === v.provider)?.labOnly, hint: 'For a DNS server running on this same computer.' },
          ];
        },
        async onSubmit(v, { keyFor }) {
          const chosen = providers.find((x) => x.id === v.provider);
          const credential = dnsCredential(chosen, v);
          const body = { name: v.name, provider: v.provider, zones: v.zones, credential, allowLoopback: !!v.allowLoopback };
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

  V.actions.register('replace-dns', (el) => {
    if (!may('manage')) return;
    const { dnsProfiles, providers } = V.current.data;
    const profile = dnsProfiles.find((p) => p.id === el.dataset.id);
    const provider = providers.find((p) => p.id === profile?.provider);
    if (!profile || !provider?.fields?.length) return toast('Provider settings unavailable. Refresh DNS providers and try again.');
    secretDialog({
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
    if (!result.ok) return chip('error', 'Test failed');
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
      after: (result) => context?.tested(el.dataset.id, result),
      showResult: (r) => html`<p id="dns-test-summary" role="status">${V.dnsTestStatus(r)} Zone <code>${r.zone}</code>, record <code class="break">${r.record}</code></p>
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
  const connectionState = (p, adapter) => {
    if (p.status !== 'ok') return statusChip(p);
    if (p.notContactedSinceRestore) return html`<span title="Not contacted since restore">${chip('neutral', 'Awaiting check')}</span>`;
    if (adapter?.capabilities.in_process) return chip('success', 'Ready');
    if (!p.deviceIdentity) return chip('neutral', 'Not contacted yet');
    if (isCertificateCredential(adapter, p.config)) return chip('success', 'Identity verified');
    return statusChip(p);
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
    <ol class="spaced-list">${adapter.setup.map((step) => html`<li>${step}</li>`)}</ol>`;
  const identitySummary = (p) => p?.config?.tenant_id && html`<small class="break">Tenant · <code>${p.config.tenant_id}</code></small>
    <small class="break">Client · <code>${p.config.client_id}</code></small>`;
  const connectionAddress = (p, adapter) => adapter?.capabilities.async_external_actor ? 'Host asks for work'
    : adapter?.capabilities.in_process ? 'This server' : adapter?.connection
      ? [...(adapter.connection.outbound_hosts || []), ...(adapter.connection.outbound_host_templates || [])
        .filter((entry) => p.config?.[entry.config_key]).map((entry) => `${entry.prefix || ''}${p.config[entry.config_key]}${entry.suffix || ''}`)].join(', ') || 'Set by the adapter'
      : V.model.addressOf(p);
  const connectionActions = (p, adapter, host, { row = false } = {}) => {
    if (!adapter) return '';
    if (adapter.capabilities.async_external_actor) return linkButton('Open host', host ? `#hosts/${host.id}` : '#hosts');
    if (adapter.capabilities.in_process) return '';
    if (isCertificateCredential(adapter, p.config)) return linkButton(p.deviceIdentity ? 'Manage access' : 'Finish setup', `#consumers/connections/${p.id}`);
    const replace = button('Replace credential…', { action: 'replace-connection', data: { id: p.id, name: p.name, format: adapter.connection ? 'json' : 'token' }, allowed: may('manage'), reason: roleReason('manage') });
    const replaceFirst = p.status === 'credential_rejected' && may('manage');
    if (adapter.connection && row && !may('manage')) return '';
    if (adapter.connection) return !row || replaceFirst ? replace : rowMenu(`connection-actions-${p.id}`, p.name, '', replace);
    const pins = html`<a class="button" href="#consumers/connections/${p.id}/pins" aria-label="Pinned keys of ${p.name}">Pinned keys</a>`;
    if (row && !may('manage')) return pins;
    if (!row) return html`${pins}${replace}`;
    return rowMenu(`connection-actions-${p.id}`, p.name, replaceFirst ? replace : pins, replaceFirst ? pins : replace);
  };
  const pinsCell = (p, adapter) => adapter?.connection ? 'Uses system trust' : adapter?.capabilities.async_external_actor ? 'Managed through host enrollment' : adapter?.capabilities.in_process ? 'Local to this server'
    : p.pins.length ? html`<ul class="plain">${p.pins.map((pin) => html`<li><code class="break">${pin}</code></li>`)}</ul>` : 'Uses a trusted chain';

  function connectionPanel(p, adapter, host) {
    return panel('Connection', html`<dl class="definition">
      <div><dt>Name</dt><dd>${p.name}${identitySummary(p)}</dd></div>
      <div><dt>Address</dt><dd>${host?.address && html`<code>${host.address}</code> `}${connectionAddress(p, adapter)}</dd></div>
      <div><dt>Device identity</dt><dd>${p.notContactedSinceRestore ? 'Unavailable' : host ? host.hostname : deviceCell(p)}</dd></div>
      <div><dt>Pinned keys</dt><dd>${pinsCell(p, adapter)}</dd></div>
      <div><dt>Environment</dt><dd>${environment(p.environment)}</dd></div>
      <div><dt>State</dt><dd>${connectionState(p, adapter)}</dd></div>
    </dl><div class="actions">${connectionActions(p, adapter, host)}</div>`);
  }

  views.connections = {
    section: 'consumers',
    title: 'Connections',
    load: async () => Object.assign({}, ...(await Promise.all([load('connectionProfiles'), load('adapters')]))),
    render({ connectionProfiles, adapters }) {
      return html`${V.consumerTabs('connections')}${title('Connections', 'Connections can be shared by several consumers.', addButton('Add connection', '#consumers/connections/new', connectionProfiles.length))}
        ${panel('All connections', connectionProfiles.length
          ? html`<p class="hint">The device identity is recorded at first contact. A different identity stops writes.</p>
            ${table(['Connection', 'Address', fit('Device'), fit('Environment'), fit('State'), ''],
              connectionProfiles.map((p) => {
                const adapter = adapters.find((a) => a.type === p.adapter);
                return [html`<a href="#consumers/connections/${p.id}"><strong>${p.name}</strong></a><small>${adapter?.display_name || p.adapter}</small>${identitySummary(p)}`,
                  html`<span class="connection-list-address break">${connectionAddress(p, adapter)}</span>${!adapter?.connection && !adapter?.capabilities.async_external_actor && !adapter?.capabilities.in_process && html`<small>${p.pins.length ? `${p.pins.length} pinned key${p.pins.length === 1 ? '' : 's'}` : 'Uses a trusted chain'}</small>`}`,
                  deviceInTable(p), environment(p.environment), connectionState(p, adapter),
                  html`<div class="row-actions connection-row-actions">${connectionActions(p, adapter, null, { row: true })}</div>`];
              }), 'Connections')}`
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
  // the field that corrects it; the addresses the name resolved to never reach
  // the console.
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

  function deviceTrust(wrap, form, show, showFor) {
    const input = $('textarea', wrap);
    const roots = $('[data-field=trustedRootsPem]', form);
    const panel = document.createElement('div');
    panel.className = 'device-trust';
    put(panel, html`<div class="row-actions">
        <button type="button" data-inspect-certificate>Read current certificate</button>
        <button type="button" data-manual-trust>Enter pins or CA manually</button>
      </div>
      <div role="status" data-certificate-status></div>
      <div data-certificate-review></div>`);
    // Keep the text area first for the normal field reader and error label.
    input.after(panel);
    const inspect = $('[data-inspect-certificate]', panel);
    const manualButton = $('[data-manual-trust]', panel);
    const status = $('[data-certificate-status]', panel);
    const review = $('[data-certificate-review]', panel);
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
    }
    function clearRefusal() {
      if (!refused) return;
      const field = refused.field;
      refused = null;
      status.textContent = '';
      showFor(field, '');
    }
    function reset(message = '') {
      revision++;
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
      for (const el of [input, $('label', wrap), $('.hint', wrap), roots]) el.hidden = !manual;
      inspect.hidden = manual;
      manualButton.textContent = manual ? 'Use the current certificate instead' : 'Enter pins or CA manually';
      if (!manual) {
        input.value = '';
        $('textarea', roots).value = '';
      }
    }
    mode(false);
    manualButton.onclick = () => {
      mode(!manual);
      (manual ? input : inspect).focus();
    };
    const invalidate = (event) => {
      if (!['adapter', 'host', 'port', 'environment', 'allowLoopback'].includes(event.target.name)) return;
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
        if (asManual) {
          note = 'The management host was accepted. The pins and CA certificates entered here are kept.';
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
    return {
      read: () => manual ? input.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) : confirmed() ? [candidate.pin] : [],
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
    return [
      environmentField,
      { name: 'host', label: 'Management host', type: 'text', required: true, placeholder: 'fw.example.net', half: true },
      { name: 'port', label: 'Port', type: 'number', required: true, min: 1, max: 65535, value: 443, half: true },
      { name: 'pins', label: 'Public key pins', type: 'list', rows: 2, column: 'right', group: 'First connection', groupHint: 'Check the current certificate before VERNIMP sends the API token. Reading it makes no changes.', flag: false,
        enhance: deviceTrust, transient: true, hint: 'One SHA-256 public key fingerprint (SPKI) per line, up to 8.', live: true, validateWith: 'trustedRootsPem', validateEmpty: true,
        validate(list = [], all) {
          if (!list.length && !all.trustedRootsPem) return 'Enter a pinned key or a trusted chain.';
          if (list.length > 8) return 'Enter at most 8 pins.';
          return list.every((p) => /^[0-9a-fA-F]{64}$/.test(p)) ? '' : 'A pin is 64 hexadecimal characters.';
        } },
      { name: 'trustedRootsPem', label: 'Trusted CA certificates', type: 'textarea', mono: true, rows: 2, column: 'right', group: 'First connection', flag: false, transient: true,
        hint: 'PEM certificates for the management server.', live: true,
        validate: (pem) => /-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----/.test(pem) ? '' : 'Paste the PEM certificate, including its BEGIN and END lines.' },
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
        if (!v.pins.length && !v.trustedRootsPem) throw new api.ApiError('Enter a pinned key or a trusted chain.', { field: 'pins' });
        Object.assign(body, { host: v.host, port: v.port, pins: v.pins.map((p) => p.toLowerCase()), trustedRootsPem: v.trustedRootsPem, allowLoopback: !!v.allowLoopback, token: v.token });
      }
    }
    const result = await api.call('createConnectionProfile', { body, idempotencyKey: keyFor(body, 'connection') })
      .catch((error) => { throw explainAddressRefusal(error); });
    return { ...result, name, adapter: adapter.type, host: body.host || '', port: body.port || 0,
      environment: adapter.connection?.environment || body.environment, config: body.config, certificateCredential: isCertificateCredential(adapter, body.config) };
  }

  V.connections = { panel: connectionPanel, nameField: connectionName, fields: connectionFields, create: createConnection, address: connectionAddress, setupHelp, identitySummary, addressRefusal, explainAddressRefusal };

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
            options: adapters.map((a) => ({ value: a.type, label: a.display_name })) },
          ...connectionFields(adapterFor(v), v),
        ],
        onSubmit: (v, { keyFor }) => createConnection(adapterFor(v), v.name, v, keyFor),
        onSuccess(result, _values, submitter) {
          V.forms.created(result, 'Connection added.');
          return onSaved(result, submitter);
        },
      });
    },
  };

  V.actions.register('replace-connection', async (el) => {
    el.closest('[popover]')?.hidePopover();
    const { id, name, format } = el.dataset;
    const heading = `Replace the ${format === 'json' ? 'credential' : 'API token'} of ${name}`;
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
    const done = 'The credential was replaced. It is stored encrypted and cannot be read back.';
    V.forms.mount(host, {
      id: 'secret-form',
      labelledBy: 'modal-title',
      intro: html`${needsApproval && html`<p><strong>This needs a single-use approval.</strong> ${why} Review the approval on the next step.</p>`}
        <p>Saving replaces the stored credential. VERNIMP stores the new credential encrypted.</p>`,
      submit: needsApproval ? 'Continue to approval' : 'Replace credential',
      onCancel: () => V.ui.requestModalClose(),
      fields: [{ name: 'secret', label: format === 'json' ? 'New credential' : 'New API token', type: 'secret', required: true,
        hint: format === 'json' ? 'Enter the credential value or JSON object required by this service.' : 'Use a token scoped to certificate management.' }],
      async onSubmit(v) {
        let token = format === 'json' ? parseCredential(v.secret) : v.secret;
        v.secret = '';
        $('#secret-form-secret', root).value = '';
        const discard = () => { token = ''; };
        const request = () => {
          const body = { token };
          discard();
          return ['setConnectionCredential', { params: { id }, body }];
        };
        if (needsApproval) {
          await V.approvals.perform({
            heading, question,
            body: html`<p>${why} The console sends the new credential after approval.</p>`,
            confirm: 'Replace credential', done,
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
  const connectionManagement = (p) => may('manage') && html`
    ${linkButton('Edit connection', `${connectionHref(p.id)}/edit`)}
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
    render({ profile: p, adapter, host, fingerprint, preparedFingerprint, continueBinding }) {
      if (!isCertificateCredential(adapter, p.config)) return html`${title(p.name, adapter?.display_name, connectionManagement(p))}${connectionPanel(p, adapter, host)}`;
      const base = `/api/v1/connection-profiles/${encodeURIComponent(p.id)}/credential-certificate`;
      const manage = (label, action, extra = {}) => button(label, { action, data: { id: p.id }, allowed: may('manage'), reason: roleReason('manage'), ...extra });
      return html`${title(p.name, adapter.display_name, connectionManagement(p))}
        ${panel('Credential certificate', html`${identitySummary(p)}
          ${!p.deviceIdentity && setupHelp(adapter)}
          <p><strong>This is the certificate VERNIMP signs in with.</strong> Only the public certificate can be downloaded. The private key never leaves VERNIMP.</p>
          <dl class="definition"><div><dt>Connection</dt><dd>${connectionState(p, adapter)}</dd></div>
            <div><dt>Fingerprint (SHA-256)</dt><dd><code class="break" id="credential-fingerprint">${fingerprint || 'Could not read the public certificate'}</code></dd></div>
            <div><dt>Expires</dt><dd id="credential-expires">${V.ui.when(p.credentialCertificateNotAfter)}</dd></div></dl>
          ${p.deviceIdentity && html`<details><summary>Required access</summary>${setupHelp(adapter)}</details>`}
          <p>Testing verifies sign-in and identity. Read inventory separately to check access to each destination. A read cannot prove permission to change it.</p>
          <div class="actions">${!api.isSample() && html`<a class="button" href="${base}" download="vernimp-connection.cer">Download certificate</a>`}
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
            <div class="actions">${!api.isSample() && html`<a class="button" href="${base}/prepared" download="vernimp-connection-new.cer">Download the replacement</a>`}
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
    const context = V.actions.context(el);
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

  // ---- renewal policy -------------------------------------------------------------------------
  views['settings-policy'] = {
    section: 'settings',
    title: 'Renewal policy',
    load: () => load('policy'),
    render: (policy) =>
      html`${settingsTitle('policy', 'How VERNIMP behaves when something goes wrong on its own.')}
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
          { name: 'approvalNoticeDays', label: 'Days of notice for a renewal that needs approval', type: 'number', required: true, min: 1, max: 30, value: policy.approvalNoticeDays, hint: 'VERNIMP warns this many days before an unattended renewal would stop for approval.' },
          { name: 'backupMaxAgeDays', label: 'Warn when a backup is older than this many days', type: 'number', required: true, min: 0, max: 3650, value: policy.backupMaxAgeDays, hint: 'Set to 0 to turn off the backup warning.' },
          { name: 'renewalAttempts', label: 'Attempts per renewal', type: 'number', required: true, min: 1, max: 20, value: policy.renewalAttempts, hint: '1 to 20. After the last failed attempt the certificate stops being retried and raises an alert.' },
          { name: 'renewalSpacingHours', label: 'Hours between attempts', type: 'number', required: true, min: 1, max: 720, value: Math.round(policy.renewalSpacingMinutes / 60), hint: '1 to 720 hours (30 days).' },
          { name: 'dnsFixedDelaySeconds', label: 'Wait time when DNS checks are unavailable (seconds)', type: 'number', required: true, min: 10, max: 3600, value: policy.dnsFixedDelaySeconds ?? 60, hint: '10 to 3600 seconds. Before the CA is asked, VERNIMP looks for the challenge record at the zone’s name servers. When none of them can be asked from this server, it waits this long instead.' },
        ],
        async onSubmit(v) {
          return api.call('setPolicy', { body: { autoRollback: !!v.autoRollback, renewalAttempts: v.renewalAttempts, renewalSpacingMinutes: v.renewalSpacingHours * 60, dnsFixedDelaySeconds: v.dnsFixedDelaySeconds, approvalNoticeDays: v.approvalNoticeDays, backupMaxAgeDays: v.backupMaxAgeDays } });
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
  async function whatDisablingDoes(id, name) {
    const [{ singleUse, standing }, map] = await Promise.all([api.call('userApprovals', { params: { id } }), V.approvals.lookup()]);
    const nameOf = (type, object) => map.get(type + ':' + object)?.name || object;
    const words = (action) => V.approvals.ACTION_WORDS[action] || action;
    return html`<p>${name} is signed out at once and cannot sign in until enabled again.</p>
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
              (a) => html`<li><strong>Unattended renewal of <a href="#certificates/${a.certificateId}">${nameOf('certificate', a.certificateId)}</a></strong><small>${a.expiresAt ? `Ends ${V.ui.dateTime(a.expiresAt)}` : 'No end date'}</small></li>`,
            )}</ul>
            <p>Renewals continue under these approvals. An alert asks an active administrator to re-confirm or revoke each approval.</p>`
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

  views['settings-users'] = {
    section: 'settings',
    title: 'Users',
    load: () => (may('manage') ? load('users') : Promise.resolve(null)),
    render(data) {
      if (!data) return html`${settingsTitle('users', 'Who can sign in, and what each role may do.')}${panel('Users', html`<p>${roleReason('manage')}</p>`)}`;
      const users = data.users;
      return html`${settingsTitle('users', 'Who can sign in, and what each role may do.', addButton('Add a user', '#settings/users/new', true))}
        ${panel('Users', table(['Name', 'Role', fit('Signs in with'), fit('State'), ''],
          users.map((u) => [
            html`<strong>${u.name}</strong>`,
            html`${ROLE_WORDS[u.role] || u.role}${u.source !== 'local' && html`<small>Assigned at directory sign-in</small>`}`,
            V.ui.accessWords(u).source,
            u.disabled ? chip('neutral', 'Disabled') : chip('success', 'Active'),
            u.disabled
              ? button('Enable…', { action: 'enable-user', data: { id: u.id, name: u.name } })
              : button('Disable…', { action: 'disable-user', data: { id: u.id, name: u.name } }),
          ]), 'Users'), { count: users.length })}
        <p class="muted">Directory users appear after their first sign-in. Manage their role sources and group mappings under Sign-in.</p>
        ${panel('What the roles may do', html`<ul class="plain spaced">
          <li><strong>Viewer</strong> reads everything and changes nothing.</li>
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
