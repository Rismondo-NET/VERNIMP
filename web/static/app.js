// The shell: start-up (is the server there, is there an administrator, is anyone signed in), the
// router, the navigation, polling and the one place where actions are handled.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, clock, dateTime, title, openModal, closeModal, toast, expiryInner, agoText, $ } = V.ui;
  const { api } = V;
  const views = (V.views = V.views || {});

  const app = (V.app = { session: null, mode: 'live', expired: false, reload: () => refresh({ force: true }), redraw: () => navigate() });
  const current = (V.current = { name: '', params: {}, data: null, json: '', token: 0, loadedAt: 0 });

  const sampleRequested = () => new URLSearchParams(location.search).has('sample');

  // ---- routes ---------------------------------------------------------------------------------
  const TOP = ['overview', 'certificates', 'consumers', 'hosts', 'deployments', 'jobs', 'alerts', 'approvals', 'history', 'requests'];
  const SETTINGS = ['ca', 'acme', 'scep', 'dns', 'policy', 'users', 'teams', 'signin', 'trust', 'backup', 'monitoring', 'notifications', 'reports', 'address', 'devices', 'updates', 'mcp', 'cleanup'];

  const requestId = /^(?:drq|req)_[0-9a-f]{24}$/;
  const requestedDestination = /^[a-z_]{1,32}$/;

  // A prerequisite editor may only return to one of the two certificate forms.
  function resumeCertificate(selected) {
    const target = selected.get('for');
    if (!['console', 'certificate'].includes(target) || !V.ui.may('manage') || (target === 'console' && !V.ui.settingOpen('address'))) return {};
    const consoleTLS = target === 'console';
    const query = new URLSearchParams();
    for (const key of consoleTLS ? ['name', 'consumer'] : ['consumer', 'host', 'kind', 'place']) {
      if (selected.get(key)) query.set(key, selected.get(key));
    }
    if (!consoleTLS && query.has('consumer')) {
      if (requestId.test(selected.get('request') || '')) query.set('request', selected.get('request'));
      if (requestedDestination.test(selected.get('requested') || '')) query.set('requested', selected.get('requested'));
    }
    const base = consoleTLS ? '#settings/address/certificate/new' : '#certificates/new';
    const resume = query.toString() ? base + '?' + query : base;
    query.set('for', target);
    return { resume, continuation: '?' + query };
  }

  function parseRoute(hash) {
    const [path, query] = hash.replace(/^#\/?/, '').split('?', 2);
    if (V.ui.tenantDirectoryReadOnly?.()) {
      const id = /^certificates\/([a-z0-9_-]+)$/i.exec(path)?.[1];
      if (!query && id && !['new', 'incident', 'sign-csr'].includes(id))
        return { name: 'certificate', params: { id } };
      // The query of the list itself only holds its search, filters and order.
      return { name: 'certificates', params: {}, ...(path !== 'certificates' && { redirect: '#certificates' }) };
    }
    const parts = path.split('/').filter(Boolean).map(decodeURIComponent);
    const selected = new URLSearchParams(query);
    // `requested` is the destination a device request asked for; it travels with the pairing so every
    // step can say what was asked. Only a destination word is accepted.
    const requestLink = requestId.test(selected.get('request') || '') ? { request: selected.get('request') } : {};
    const pairing = () => ({ ...requestLink, ...Object.fromEntries(['connection', 'kind', 'place'].map((key) => [key, selected.get(key) || ''])),
      requested: requestedDestination.test(selected.get('requested') || '') ? selected.get('requested') : '' });
    const [a, b, c, d] = parts;
    const role = V.app.session?.user?.role;
    if (a === 'settings' && b === 'tenants' && !c && (V.ui.canManageTenants() || V.ui.canConvertTenants()))
      return { name: 'settings-tenants', params: {} };
    // The alerts of the installation reach a platform administrator whatever the role in this tenant is.
    if (V.ui.canManageTenants?.()) {
      if (a === 'settings' && b === 'installation' && !c) return { name: 'settings-installation', params: {} };
      if (a === 'alerts' && !b) return { name: 'alerts', params: {} };
    }
    if (role === 'requester' && (a !== 'requests' || b)) {
      return { name: 'requests', params: {}, redirect: '#requests' };
    }
    if (role === 'scoped' && (!a || a === 'overview')) {
      return { name: 'certificates', params: {}, redirect: '#certificates' };
    }
    if (role === 'scoped' && a === 'hosts' && !b) {
      return { name: 'team-hosts', params: { host: selected.get('host') || '' } };
    }
    if (a === 'hosts' && !b && selected.get('show') === 'ldaps' && V.ui.may('read'))
      return { name: 'ldaps', params: { group: selected.get('group') || '' } };
    if (role === 'scoped' && a === 'settings') {
      return { name: 'certificates', params: {}, redirect: '#certificates' };
    }
    if (!a) return { name: 'overview', params: {} };
    const editor = (name, dialog, params = {}) => ({ name, dialog, params: {}, editorParams: params });
    if (a === 'settings') {
      if (!b) return { name: 'settings', params: {} };
      if (!V.ui.settingOpen(b)) return { name: 'settings', params: {}, redirect: '#settings' };
      if (['address', 'devices'].includes(b) && (!V.ui.may('manage') || api.isSample())) return { name: 'settings', params: {}, redirect: '#settings' };
      if (b === 'address' && c === 'certificate') {
        const params = { name: selected.get('name') || '', certificate: selected.get('certificate') || '', consumer: selected.get('consumer') || '' };
        if (d === 'new' && parts.length === 4) return { ...editor('console-certificate', 'console-certificate-new', params), params };
        if (!d) return { name: 'console-certificate', params };
      }
      if (b === 'setup' && !c) return { name: 'settings-setup', params: {} };
      if (['dns', 'ca'].includes(b) && !c && selected.has('profile'))
        return { name: `settings-${b}`, params: { profile: selected.get('profile') } };
      if (b === 'ca' && c === 'adcs' && d && parts.length === 4)
        return { ...editor('settings-ca', 'settings-ca-adcs', d === 'new' ? {} : { id: d }), resume: d === 'new' ? resumeCertificate(selected).resume : '' };
      if (b === 'ca' && c === 'vernimp' && d && parts.length === 4) {
        const context = resumeCertificate(selected);
        return d === 'new' ? { ...editor('settings-ca', 'issuing-ca-new', context), resume: context.resume }
          : { name: 'issuing-ca', params: { id: d, ...context } };
      }
      if (b === 'ca' && c === 'vernimp' && d && parts.length === 5 && ['upload', 'renew', 'change-plan'].includes(parts[4]))
        return { name: 'issuing-ca-' + parts[4], params: { id: d, ...resumeCertificate(selected) } };
      if (b === 'ca' && c === 'reissue' && d && parts.length === 4)
        return V.ui.may('manage') && !api.isSample() ? { name: 'settings-ca-reissue', params: { id: d } } : { name: 'settings-ca', params: {}, redirect: '#settings/ca' };
      if (b === 'acme' && c && c !== 'new' && !d) return { name: 'settings-acme-profile', params: { id: c } };
      if (b === 'scep' && c && c !== 'new' && !d) return { name: 'settings-scep-profile', params: { id: c } };
      if (b === 'notifications' && c && !d) return { name: 'settings-notifications', params: { id: c } };
      if (c === 'new' && !d && ['ca', 'acme', 'scep', 'dns', 'users'].includes(b)) {
        const route = editor(`settings-${b}`, `settings-${b}-new`);
        if (b === 'ca' || b === 'dns') route.resume = resumeCertificate(selected).resume;
        return route;
      }
      if (SETTINGS.includes(b) && parts.length <= 3) return { name: `settings-${b}`, params: {} };
      return { name: 'not-found', params: {} };
    }
    if (a === 'certificates' && b === 'new' && !c) return editor('certificates', 'certificate-new', { ...pairing(), consumer: selected.get('consumer') || '', host: selected.get('host') || '' });
    if (a === 'certificates' && b === 'incident' && !c)
      return V.ui.may('manage') && !api.isSample() ? { name: 'incident', params: {} } : { name: 'certificates', params: {}, redirect: '#certificates' };
    if (a === 'certificates' && b === 'sign-csr' && !d) {
      const params = selected.has('machine') ? { machine: selected.get('machine') } : {};
      return c ? { name: 'csr-review', params: { id: c, ...params } } : { name: 'csr-new', params };
    }
    const consoleName = selected.get('for') === 'console' && V.ui.may('manage') && V.ui.settingOpen('address') ? selected.get('name') || '' : '';
    if (a === 'certificates' && b === 'manual' && c === 'new' && !d) return { name: 'manual-certificate-new', params: { endpointId: selected.get('endpoint') || '', ...pairing(), consumer: selected.get('consumer') || '', consoleName } };
    const certificate = selected.get('certificate') || '';
    if (a === 'consumers' && !b && certificate && V.ui.may('manage')) return { name: 'consumers', params: { certificate } };
    if (a === 'consumers' && b === 'new' && !c) {
      return V.ui.may('manage') ? editor('consumers', 'consumer-new', { ...pairing(), certificate }) : editor('consumers', 'team-consumer-new');
    }
    if (a === 'consumers' && b === 'connections') {
      if (role === 'scoped') return { name: 'consumers', params: {}, redirect: '#consumers' };
      if (!c) return { name: 'connections', params: {} };
      if (c === 'new' && !d) return editor('connections', 'connection-new');
      if (d === 'pins' && parts.length === 4) return { name: 'connection-pins', params: { id: c } };
      if (d === 'edit' && parts.length === 4) return { ...editor('connection', 'connection-edit', { id: c }), params: { id: c } };
      if (!d) return { name: 'connection', params: { id: c, ...(V.ui.may('manage') && selected.has('consumer')
        ? { consumer: selected.get('consumer'), certificate } : {}),
        ...(V.ui.may('manage') && !api.isSample() && selected.get('review') === 'removal' ? { reviewRemoval: true } : {}) } };
    }
    if (a === 'consumers' && b === 'retention' && !c)
      return { name: V.ui.may('manage') ? 'retention' : 'not-found', params: { consumer: selected.get('consumer') || '', state: selected.get('state') || '' } };
    if (a === 'consumers' && b && !c && selected.get('review') === 'removal' && V.ui.may('manage'))
      return { name: 'consumer', params: { id: b }, reviewRemoval: true };
    if (a === 'consumers' && b && !c && selected.has('binding'))
      // setup=1 points at the binding's first setup (from a cause or a job); check names its last check. Neither starts anything.
      return { name: 'consumer', params: { id: b, binding: selected.get('binding'),
        ...(selected.get('setup') === '1' ? { setup: '1' } : {}),
        ...(/^[A-Za-z0-9_.-]{1,128}$/.test(selected.get('check') || '') ? { check: selected.get('check') } : {}) } };
    if (a === 'requests' && !b && selected.has('host')) return { name: 'requests', params: { host: selected.get('host').slice(0, 253),
      ...requestLink, device: selected.get('device') || '', destination: selected.get('destination') || '' } };
    if (a === 'hosts' && b && c === 'certificates' && parts.length === 4 &&
        /^[a-f0-9]{64}$/i.test(d) && V.ui.may('read') && !api.isSample())
      return { name: 'host-certificate', params: { id: b, fingerprint: d.toLowerCase(), inspection: selected.get('inspection') || '' } };
    if (a === 'hosts' && !b && selected.get('diagnostics'))
      return { name: 'host', params: { diagnostics: selected.get('diagnostics').slice(0, 253) } };
    if (a === 'hosts' && !b && selected.get('show') === 'downloads' && V.ui.may('manage') && !api.isSample())
      return { name: 'hosts', params: {}, redirect: '#hosts', showDownloads: true };
    if (a === 'consumers' && b && c === 'bind') return { name: 'binding-new', params: { ...pairing(), id: b, certificate, sighting: selected.get('sighting') || '' } };
    if (a === 'discovery') {
      const filter = Object.fromEntries(['match', 'finding', 'expiry', 'offset'].map((key) => [key, selected.get(key) || '']));
      if (!b) return { name: 'discovery', params: filter };
      if (b === 'monitored-endpoints' && !d) return c
        ? { name: 'monitored-endpoint', params: { id: c, before: selected.get('before') || '' } }
        : { name: 'monitored-endpoints', params: {} };
      if (!c && ['managed', 'scan-jobs', 'ct-watches', 'sources'].includes(b)) return { name: `discovery-${b}`, params: {} };
      if (c && !d && b === 'ct-watches') return { name: 'discovery-ct-watch', params: { id: c, class: selected.get('class') || '' } };
      if (c && !d && b === 'sightings') return { name: 'discovery-sighting', params: { ...filter, id: c } };
      if (c && !d && b === 'scan-runs') return { name: 'discovery-scan-run', params: { id: c } };
    }
    if (a === 'reports' && b === 'trust' && !c) return { name: 'service-trust', params: {} };
    if (a === 'reports' && !b) return { name: 'reports', params: { month: selected.get('month') } };
    if (a === 'certificates' && b && !c && selected.get('remove') === '1' && V.ui.may('manage') && !api.isSample())
      return { name: 'certificate', params: { id: b, remove: true } };
    if (a === 'certificates' && b && !c && /^[A-Za-z0-9_.-]{1,128}$/.test(selected.get('version') || ''))
      return { name: 'certificate', params: { id: b, version: selected.get('version') } };
    if (a === 'certificates' && b && !c && (selected.has('consumer') || consoleName) && V.ui.may('manage'))
      return { name: 'certificate', params: { id: b, ...pairing(), consumer: selected.get('consumer'), consoleName } };
    if (TOP.includes(a) && !b) return { name: a, params: {} };
    // A host opened from another page keeps the way back to it. Only an in-console hash is accepted.
    if (a === 'hosts' && b && !c && selected.has('back')) {
      const back = selected.get('back') || '';
      return { name: 'host', params: { id: b, ...(/^#[A-Za-z0-9/_?=&%.~+-]*$/.test(back) && !back.startsWith('#hosts/') && { back, from: (selected.get('from') || '').slice(0, 128) }) } };
    }
    if (b && !c && ['certificates', 'consumers', 'deployments', 'jobs', 'hosts'].includes(a)) return { name: a.replace(/s$/, ''), params: { id: b } };
    return { name: 'not-found', params: {} };
  }

  views['not-found'] = {
    section: '',
    title: 'Not found',
    load: async () => ({}),
    render: () => title('This page does not exist', 'The address does not lead anywhere in the console.', html`<a class="button primary" href="#overview">Go to the overview</a>`),
  };

  // ---- chrome ---------------------------------------------------------------------------------
  const teamSections = new Set(['certificates', 'consumers', 'deployments', 'jobs', 'alerts', 'approvals', 'hosts', 'requests']);
  const sectionVisible = (role, section) => V.ui.tenantDirectoryReadOnly?.() ? section === 'certificates'
    : section === 'alerts' && V.ui.canManageTenants?.() ? true
    : role === 'requester' ? section === 'requests'
    : role !== 'scoped' || teamSections.has(section);

  function chrome(view, name) {
    const role = V.ui.role();
    const section = /^#consumers\/connections(?:[/?]|$)/.test(location.hash) ? 'connections' : view.section;
    const limited = V.ui.tenantDirectoryReadOnly?.() === true;
    const home = limited ? 'certificates' : role === 'requester' ? 'requests' : role === 'scoped' ? 'certificates' : 'overview';
    const brand = $('.shell .brand');
    brand.href = '#' + home;
    brand.setAttribute('aria-label', 'VERNIMP, ' + home);
    $('#find-task').hidden = limited || role === 'requester';
    document.querySelectorAll('#main-navigation a').forEach((link) => {
      link.hidden = !sectionVisible(role, link.dataset.section);
      const active = !link.hidden && link.dataset.section === section;
      link.classList.toggle('active', active);
      if (active) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    });
    document.querySelectorAll('#main-navigation .nav-group').forEach((group) => {
      group.hidden = !group.querySelector('a:not([hidden])');
      $('.nav-heading', group).hidden = limited || role === 'requester';
    });
    const parent = $('#breadcrumb-parent');
    parent.hidden = !view.parent;
    if (view.parent) put(parent, html`<a href="#${view.parent[0]}">${view.parent[1]}</a><span class="divider" aria-hidden="true">/</span>`);
    $('#breadcrumb-page').textContent = name;
    const tenant = app.session?.activeTenantId;
    document.title = tenant ? `${name} · ${tenant} · VERNIMP` : `${name} · VERNIMP`;
  }

  // Page shortcuts and inventory results only navigate. The destination checks access again.
  const sectionHints = {
    overview: 'Work that needs attention and upcoming expiry',
    certificates: 'Versions, renewal dates and bindings',
    consumers: 'Where certificates are installed and served',
    connections: 'FortiGate credentials, Entra tenants and permissions',
    hosts: 'Server agents, inventory and certificate stores',
    discovery: 'Find certificates outside the managed inventory',
    deployments: 'Check deployment, live verification and rollback history',
    jobs: 'Check progress and investigate failures',
    alerts: 'Investigate expiry, mismatches and failed checks',
    approvals: 'Check permissions for production changes',
    requests: 'Certificate requests for your team',
    history: 'Audit events and operator activity',
    reports: 'Customer reports, renewal calendar and exports',
    settings: 'Certificate authorities and service configuration',
  };
  function taskRoutes() {
    const tasks = [];
    if (V.ui.canManageTenants()) tasks.push(['Tenants', 'Review status and rename tenants', '#settings/tenants'],
      ['Installation alerts', 'Channels, messages and backup age for the whole installation', '#settings/installation']);
    if (V.ui.may('manage')) {
      tasks.push(
        ['New certificate', 'Choose names and a certificate authority', '#certificates/new'],
        ['Add connection', 'Set up FortiGate or Microsoft Entra Application Proxy', '#consumers/connections/new'],
        ['Add consumer', 'Choose a system that will use a certificate', '#consumers/new'],
        ['Create manual CSR', 'Prepare a certificate signing request for an external issuer', V.monitor.manualHref()],
      );
      if (!api.isSample()) tasks.push(
        ['Remove a certificate', 'Choose More, then Remove to archive it. An archived certificate can then be deleted permanently.', '#certificates'],
        ['Console address', 'HTTPS certificate, MCP, Windows agent links, sign-in and public_url', '#settings/address'],
        ['Device addresses', 'Allowed addresses and networks for devices, checks and agents', '#settings/devices'],
        ['Network ranges', 'Review allowed addresses for Discovery', '#discovery/sources'],
        ['Setup guide', 'Configure certificate issuance and delivery', '#settings/setup'],
        ['Review old certificates', 'Import retention, cleanup and rollback protection', '#consumers/retention'],
        ['Cleanup', 'How long expired certificates, private keys and old job records stay', '#settings/cleanup'],
        ['Download agent', 'Windows and Linux installers and package verification', '#hosts?show=downloads'],
        V.ui.inTenant() ? ['LDAP sign-in', 'Directory code, LDAP servers and group mappings', '#settings/signin']
          : ['Microsoft Entra sign-in', 'Check the callback URL and console login settings', '#settings/signin'],
        ['Teams', 'Manage team membership and permissions', '#settings/teams'],
      );
    }
    if (V.ui.may('sign_csr')) tasks.push(['Sign a CSR', 'Review a certificate signing request', '#certificates/sign-csr']);
    const role = V.ui.role();
    for (const link of document.querySelectorAll('#main-navigation a')) {
      const section = link.dataset.section;
      if (!link.hidden && sectionVisible(role, section))
        tasks.push([link.querySelector('span').textContent, sectionHints[section], link.hash]);
    }
    if (sectionVisible(role, 'alerts')) tasks.push(['Alerts', sectionHints.alerts, '#alerts']);
    if (sectionVisible(role, 'discovery')) tasks.push(['Monitored endpoints', 'Check TLS without deploying a certificate', '#discovery/monitored-endpoints']);
    if (V.ui.may('manage')) tasks.push(
      ['DNS providers', 'Domain validation for ACME certificates', '#settings/dns'],
      ['Renewal policy', 'Automatic renewal and delivery settings', '#settings/policy'],
      ['Notifications', 'Microsoft Teams channels, email, webhooks and alert rules', '#settings/notifications'],
      ['Customer report sender', 'Company name, contact and logo on customer reports', '#settings/reports'],
      ['Backup', 'Backup status and restore quarantine', '#settings/backup'],
      V.ui.inTenant() ? ['Agent updates', 'Update policy for production hosts', '#settings/updates']
        : ['Platform updates', 'Console releases and agent versions', '#settings/updates'],
    );
    return tasks.filter(([, , href]) => V.ui.hrefOpen(href));
  }

  function findTask() {
    if (!app.session || app.expired || $('#shell').hidden || $('#find-task').hidden || $('#modal').open) return;
    const tasks = taskRoutes();
    const root = openModal(html`<section class="task-finder">
      <h2 id="modal-title">Find a task or object</h2>
      <input id="task-query" type="search" aria-label="Search" autocomplete="off" spellcheck="false" maxlength="256"
        placeholder="Name, address, fingerprint or serial number" aria-controls="task-results" aria-describedby="task-scope" />
      <p class="muted" id="task-scope">Search tasks, pages and ${{ scoped: 'what belongs to your teams', admin: 'everything VERNIMP manages' }[V.ui.role()]
        ?? 'what VERNIMP manages, except settings and archived certificates'}. Enter a complete serial number, or the first 8 or more digits of a serial number or fingerprint. Leading zeros of a serial number are not counted.</p>
      <p class="muted" role="status" aria-atomic="true"></p>
      <button type="button" id="task-retry" hidden>Try again</button>
      <div id="task-results"><div id="task-pages"></div><div id="task-objects"></div></div>
    </section>`);
    const query = $('#task-query', root);
    const results = $('#task-results', root);
    const finder = V.inventory.finder(root, tasks);
    results.addEventListener('click', (event) => {
      const link = event.target.closest('a');
      if (link && link.hash === location.hash) closeModal();
    });
    $('.task-finder', root).addEventListener('keydown', (event) => {
      if (event.isComposing || event.altKey || event.metaKey || event.ctrlKey) return;
      if (event.key === 'Escape') {
        event.preventDefault();
        closeModal();
      } else if (event.key === 'Enter' && event.target === query) {
        event.preventDefault();
        finder.open();
      } else if (['ArrowDown', 'ArrowUp'].includes(event.key)) {
        event.preventDefault();
        const links = finder.stops();
        const next = event.key === 'ArrowDown' ? links.indexOf(event.target) + 1
          : (event.target === query ? links.length : links.indexOf(event.target)) - 1;
        (links[next] || query).focus();
      }
    });
    query.focus();
  }

  function focusSelector(element) {
    if (element.matches('details[data-detail] > summary')) {
      return `details[data-detail="${CSS.escape(element.parentElement.dataset.detail)}"] > summary`;
    }
    const menu = element.closest('.connection-more[popover]');
    if (menu) return `[popovertarget="${CSS.escape(menu.id)}"]`;
    for (const name of ['data-action', 'href', 'id', 'popovertarget'])
      if (element.hasAttribute(name)) {
        const extra = ['data-id', 'data-binding', 'data-consumer', 'data-job'].map((n) => (element.hasAttribute(n) ? `[${n}="${CSS.escape(element.getAttribute(n))}"]` : '')).join('');
        return `[${name}="${CSS.escape(element.getAttribute(name))}"]${extra}`;
      }
    return '';
  }

  /** Redraws the current view and puts keyboard focus and open disclosures back. */
  function draw() {
    const view = views[current.name];
    const main = $('#main');
    const focused = main.contains(document.activeElement) ? document.activeElement : null;
    const focusKey = focused && focusSelector(focused);
    const open = [...main.querySelectorAll('details[data-detail]')].filter((d) => d.open).map((d) => d.dataset.detail);
    put(main, view.render(current.data, current.params));
    for (const key of open) {
      const detail = main.querySelector(`details[data-detail="${CSS.escape(key)}"]`);
      if (detail) detail.open = true;
    }
    if (focusKey) main.querySelector(focusKey)?.focus({ preventScroll: true });
    V.tables.bind(main);
    view.bind?.(main, current.data, current.params);
  }

  async function navigate({ focus = false, restoreFocus = '' } = {}) {
    if (app.tenantClosed) return;
    const original = location.hash;
    const hash = V.model.canonicalHash(original);
    const active = V.ui.activeEditor();
    if (active) {
      if (hash === active.hash) return;
      history.replaceState(null, '', active.hash || location.pathname + location.search);
      V.ui.requestModalClose(hash || '#overview');
      return;
    }
    // A message fragment never chooses a tenant. Resolve it before loading even a
    // preview of the linked object, including hash navigation in an already open tab.
    const hints = app.session?.activeTenantId && new URLSearchParams(hash.split('?')[1]).getAll('linkHint');
    if (hints?.length) {
      const token = ++current.token;
      const linkHint = hints[0];
      let target;
      if (hints.length === 1 && /^[0-9a-f]{64}$/.test(linkHint)) {
        try {
          target = (await api.call('session', { params: { linkHint } })).linkTenantId;
        } catch { /* Unknown and inaccessible links have the same result. */ }
      }
      if (token !== current.token || app.expired || location.hash !== original) return;
      if (!target || !app.session.tenantIds?.includes(target))
        return tenantNotice('Link unavailable', 'The console could not verify which tenant this link belongs to.');
      if (target !== app.session.activeTenantId) {
        history.replaceState(null, '', '#overview');
        await navigate({ focus: true });
        if (token + 1 === current.token && app.session?.tenantIds?.includes(target)) chooseTenant(target);
        return;
      }
    }
    const route = parseRoute(hash);
    if (route.redirect || hash !== location.hash) history.replaceState(null, '', route.redirect || hash);
    const view = views[route.name];
    const editor = views[route.dialog];
    const previous = current.hash;
    const main = $('#main');
    const invoked = editor && main.contains(document.activeElement) && document.activeElement.matches('a[href]');
    const invoker = invoked && focusSelector(document.activeElement);
    const token = ++current.token;
    const update = route.name === 'settings-updates' && !V.ui.inTenant() && ++updateRequest;
    loadingUpdatePage = !!update;
    if (previous !== location.hash) V.ui.routeChanged();
    Object.assign(current, { name: route.name, params: route.params, hash: location.hash, data: null, json: '' });
    if (!app.expired) closeModal();
    if ($('#alerts-panel').open) $('#alerts-panel').close();
    closeMenu();
    chrome(view, typeof view.title === 'function' ? 'Loading' : view.title);
    put(main, html`<p role="status" class="muted">Loading…</p>`);
    try {
      const data = await view.load(route.params);
      if (token !== current.token || (update && update !== updateRequest)) return;
      loadingUpdatePage = false;
      Object.assign(current, { data, json: JSON.stringify(data), loadedAt: clock.now() });
      chrome(view, typeof view.title === 'function' ? view.title(data) : view.title);
      setStale(false);
      if (update) showUpdateStatus(data.status);
      draw();
      // The detail view has just loaded the current dependencies and permissions.
      // Focus the review, never a destructive button or a confirmation.
      if (route.reviewRemoval) {
        const heading = main.querySelector('#remove-consumer-heading');
        if (heading) {
          heading.tabIndex = -1;
          heading.focus();
          heading.scrollIntoView({ block: 'center' });
          return;
        }
      }
      if (route.showDownloads && V.ui.may('manage') && !api.isSample()) {
        const downloads = main.querySelector('[data-action="agent-downloads"]');
        if (downloads) {
          downloads.focus();
          downloads.click(); // Opens the existing package chooser. No download starts automatically.
          return;
        }
      }
      if (editor) {
        const editorAllowed = editor.allowed ? editor.allowed(data) : V.ui.may('manage');
        const base = typeof editor.base === 'function' ? editor.base(route.editorParams) : editor.base;
        const opener = typeof editor.opener === 'function' ? editor.opener(route.editorParams) : editor.opener || `${base}/new`;
        const returnTo = route.resume || (invoked && previous && !previous.includes('/new') ? previous : base);
        const go = (to, selector) => {
          history.replaceState(null, '', to);
          return navigate({ focus: true, restoreFocus: selector });
        };
        const root = V.ui.openEditor(typeof editor.title === 'function' ? editor.title(route.editorParams) : editor.title, {
          description: !route.resume ? editor.description
            : editor.destination ? `${editor.description} Activate this CA before continuing to the certificate.`
            : `${editor.description} After saving, you’ll return to the new certificate.`, wide: editor.wide, hash: current.hash,
          owner: editorAllowed ? app.session.user.id : null,
          onClose: (destination) => go(destination || returnTo, destination ? '' : invoker || `[href="${opener}"]`),
        });
        const host = $('#form-host', root);
        if (host.querySelector('form')) {
          V.ui.focusEditor(root);
          return;
        }
        const showMessage = (content) => {
          put(host, html`${content}<div class="actions"><button type="button" data-action="cancel-editor">Close</button></div>`);
        };
        put(host, html`<p class="muted" role="status">Loading…</p>`);
        try {
          if (!editorAllowed) {
            showMessage(html`<p>${editor.refusal || V.ui.roleReason('manage')}</p>`);
          } else {
            const formData = await editor.load(route.editorParams, data);
            if (!root.isConnected || token !== current.token) return;
            const content = editor.unavailable?.(formData, route.editorParams);
            if (content) showMessage(content);
            else editor.bind(root, formData, route.editorParams, {
              host, labelledBy: 'modal-title', onCancel: () => V.ui.requestModalClose(),
              onSaved: (result) => {
                if (root.isConnected && V.ui.activeEditor()?.root === root) {
                  closeModal();
                  return go(editor.destination?.(result, route.editorParams) || route.resume || base, `[href="${opener}"]`);
                }
              },
            });
          }
        } catch (error) {
          if (!root.isConnected || token !== current.token || error.status === 401) return;
          showMessage(html`<p class="error-text" role="alert">${V.forms.explain(error, { write: false })}</p>`);
        }
        V.ui.focusEditor(root);
        return;
      }
    } catch (error) {
      if (token !== current.token || (update && update !== updateRequest)) return;
      loadingUpdatePage = false;
      if (error.status === 401) return; // the shell shows the sign-in; nothing else to say
      if (update) showUpdateStatus(null);
      if (error.updateHold) {
        // The whole console API is held while the updater works; only the update status still answers.
        chrome(view, 'Update in progress');
        setStale(false);
        put(main, title('A platform update is in progress', error.message, html`<button type="button" data-action="reload-view">Try again</button> ${V.heldWarningsButton()}`));
        window.scrollTo(0, 0);
        if (focus) main.focus({ preventScroll: true });
        if (!update) await updateBanner();
        return;
      }
      chrome(view, error.tenantClosed ? 'Tenant is closed' : error.status === 404 ? 'Not found' : 'Not available');
      put(
        main,
        title(
          error.tenantClosed ? 'Tenant is closed' : error.status === 404 ? 'Not found' : error.unreachable ? 'The server did not answer' : 'This page could not be loaded',
          error.status === 404 ? 'It may have been removed, or the address is wrong.' : error.message,
          html`<button type="button" data-action="reload-view">Try again</button>`,
        ),
      );
    }
    window.scrollTo(0, 0);
    // Search leads to one version of a certificate.
    const match = focus && main.querySelector('[data-match]');
    if (match) {
      const row = match.closest('tr');
      row.tabIndex = -1;
      row.scrollIntoView({ block: 'center' });
      row.focus({ preventScroll: true });
      return;
    }
    if (focus) (restoreFocus && main.querySelector(restoreFocus) || main).focus({ preventScroll: true });
  }

  /** Live data is never replaced by anything else: a lost connection only marks it as old. */
  function setStale(stale) {
    const banner = $('#stale-banner');
    if (!stale) return banner?.remove();
    if (banner) return;
    const node = document.createElement('div');
    node.id = 'stale-banner';
    node.className = 'banner';
    node.setAttribute('role', 'alert');
    put(
      node,
      html`<strong>No answer from the server.</strong> This is what it reported at ${dateTime(new Date(current.loadedAt).toISOString())}. It may have changed since.
        <button type="button" data-action="reload-view">Try again</button>`,
    );
    $('#banners').append(node);
  }

  const typing = () => {
    const el = document.activeElement;
    return !!el && $('#main').contains(el) && /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName);
  };

  /** A page that waits for a sign-in at Microsoft is not drawn again by itself: that would drop the wait. */
  const waitingForSignIn = () => !!$('#main .sign-in-wait');

  async function refresh({ force = false } = {}) {
    const view = views[current.name];
    if (app.mode === 'sample' || !view || app.expired) return;
    // A held page may have no data to redraw. The drawer can still read status.
    if (!current.data) {
      if (heldDrawer()) await updateBanner();
      return;
    }
    if ($('#modal').open) {
      // Check the session on a requested refresh without redrawing an editor and losing the draft.
      if (force && V.ui.activeEditor()) {
        try {
          await api.call('session');
        } catch (error) {
          if (error.status === 401) expire();
        }
      }
      return;
    }
    // Invalidate prior registry reads and callbacks before a manual replacement.
    if (force && current.name === 'settings-tenants') return navigate();
    // A view can suspend automatic redraw while someone reads a moving result set.
    const holding = () => !force && (view.form || typing() || V.tables.menuOpen() || waitingForSignIn() || view.holdRefresh?.(current.params));
    if (holding()) return;
    const token = current.token;
    const asked = V.tables.asked();
    // A slow read can span several ticks. Only a manual refresh or a new
    // navigation can supersede it. Its completion must leave a newer read alone.
    if (!force && current.pendingRead?.token === token) return;
    const read = { token };
    current.pendingRead = read;
    // Manual refreshes and polls share a route token. Order status reads at
    // dispatch, before either success or failure can change any of the three views.
    const update = current.name === 'settings-updates' && !V.ui.inTenant() && ++updateRequest;
    try {
      const data = await view.load(current.params);
      if (token !== current.token || (update && update !== updateRequest)) return;
      current.loadedAt = clock.now();
      setStale(false);
      const json = JSON.stringify(data);
      // The reading pause, editing or a sign-in may have begun during the request, or a new search of a table.
      if ((json !== current.json || force) && !holding() && asked === V.tables.asked()) {
        Object.assign(current, { data, json });
        // A rename changes the page's own name: the breadcrumb and the window title follow at once.
        if (typeof view.title === 'function') chrome(view, view.title(data));
        if (!view.form) draw();
      }
      if (update && showUpdateStatus(data.status)) return;
      await alertCount();
    } catch (error) {
      if (token !== current.token || (update && update !== updateRequest)) return;
      if (error.status === 401) return;
      if (update) {
        showUpdateStatus(null);
        setStale(true);
        return;
      }
      // A held console is not a lost connection: say what is happening instead of "no answer".
      if (error.updateHold) {
        setStale(false);
        await updateBanner();
        return;
      }
      setStale(true);
      if (heldDrawer()) await updateBanner();
    } finally {
      if (current.pendingRead === read) current.pendingRead = null;
    }
  }

  /**
   * While the root updater holds the platform, renewals, deliveries and worker requests are stopped and the
   * console API answers 503 except for health and this read. The banner says since when and what stops, as
   * the server reports it; it is removed as soon as the server says the hold is over.
   */
  let updateRequest = 0;
  let loadingUpdatePage = false;
  async function updateBanner() {
    const session = app.session;
    if (!session || session.activeTenantId || app.expired || !V.ui.may('read')) return;
    // On Platform updates, keep the page, banner and open drawer on the same
    // read. If navigation is still loading, it already owns that read.
    if (loadingUpdatePage) return;
    if (current.name === 'settings-updates' && current.data) {
      await refresh({ force: true });
      return app.updateHold;
    }
    const request = ++updateRequest;
    let view = null;
    try {
      view = await api.call('updates');
    } catch {
      // The counts become unknown even if another page clears the stale notice.
    }
    if (request !== updateRequest || session !== app.session || app.expired) return;
    return showUpdateStatus(view);
  }

  function showUpdateStatus(view) {
    if (!app.session || app.expired || !V.ui.may('read')) return;
    showDrawerStatus(view);
    let node = $('#update-banner');
    if (!view) {
      app.updateHold = null;
      if (node) {
        $('strong', node).textContent = 'The last status showed an update hold.';
        $('span', node).textContent = 'Current warning counts are unavailable.';
      }
      return;
    }
    const hold = view?.hold;
    if (!hold?.active) {
      node?.remove();
      app.updateHold = null;
      return;
    }
    app.updateHold = hold;
    $('#alert-count').hidden = true;
    const since = hold.since && Date.parse(hold.since) > Date.parse('2000-01-01') ? ` since ${dateTime(hold.since)}` : '';
    // Keep the link in place across polls so it doesn't lose keyboard focus.
    if (!node) {
      node = document.createElement('div');
      node.id = 'update-banner';
      node.className = 'banner';
      node.setAttribute('role', 'alert');
      put(node, html`<strong></strong> <span></span> <a href="#settings/updates">View update status</a>`);
      $('#banners').prepend(node);
    }
    const heading = $('strong', node);
    if (heading.textContent !== 'A platform update is in progress.') heading.textContent = 'A platform update is in progress.';
    const detail = $('span', node);
    const stopped = hold.effects?.length ? `Paused work includes ${hold.effects.join(', ')}. ` : '';
    const message = `The hold is in place${since}. ${stopped}${V.localWarnings(hold, true)}`;
    if (detail.textContent !== message) detail.textContent = message;
    return hold;
  }
  app.updateBanner = updateBanner;

  // The stored expiry warnings are the one list that stays readable during a hold. They are read when the
  // drawer opens, on Refresh alerts and every thirty seconds, not with each status poll. An answer counts
  // only if it is the newest request and the status still shows the hold.
  let heldRequest = 0;
  let heldList = null; // null: not read; otherwise { data } or { failed: true }
  let heldView = null;
  function dropHeldList() {
    heldRequest++;
    heldList = null;
  }
  async function readHeldList() {
    const session = app.session;
    if (!session || app.expired || !V.ui.may('read') || !heldDrawer()) return;
    const request = ++heldRequest;
    heldList ??= {};
    let next = { failed: true };
    try {
      const data = await api.call('heldExpiryWarnings');
      if (data?.held === true && Array.isArray(data.warnings)) next = { data };
    } catch {
      // The counts of the update status remain.
    }
    if (request !== heldRequest || session !== app.session || app.expired || !heldDrawer()) return;
    heldList = next;
    showDrawerStatus(heldView);
  }

  // Only replace the paused summary. Leave the drawer controls, focus and
  // any ordinary list the operator is reading alone.
  const heldDrawer = () => $('#alerts-panel[open] [data-alerts-hold]');
  function showDrawerStatus(view) {
    const summary = heldDrawer();
    if (!summary) return;
    heldView = view;
    if (view && !view.hold?.active) {
      dropHeldList();
      $('.alerts-links').hidden = false;
      put($('#alerts-preview'), html`<p role="status">The update hold has ended. Use Refresh alerts to load the list.</p>`);
      return;
    }
    // An unknown status makes the list as unknown as the counts. It is read again once the hold is confirmed.
    if (!view) dropHeldList();
    else if (!heldList) readHeldList();
    const message = heldList?.data ? V.heldWarnings(heldList.data) : html`<div role="status" class="held-warnings-intro">
      <p>${view ? 'Alert details are paused during the platform update.' : 'Update status is unavailable.'}</p>
      ${V.localWarnings(view?.hold)}
      <p>${heldList?.failed ? 'The list of expiry warnings could not be loaded. ' : ''}Use Refresh alerts to check again.</p></div>`;
    // Compare with what was written, not with what the browser made of it, so that a poll leaves a list alone.
    if (summary.drawn === message.text) return;
    summary.drawn = message.text;
    put(summary, message);
  }

  // Panel requests are scoped to one session. Never carry a response across
  // sign-in, or replace a row while someone is reading or following it.
  let alertRequest = 0;
  let alertPending = null;
  // Clear all sends only the tokens of the alerts the drawer shows at that moment.
  let shownClearTokens = [];
  function showClearAll(tokens) {
    shownClearTokens = tokens;
    $('#clear-alerts').hidden = !tokens.length || !V.alertClear.canClear();
  }
  const reportClear = (message) => { $('#clear-alerts-error').textContent = message; };
  function resetAlerts() {
    updateRequest++;
    dropHeldList();
    loadingUpdatePage = false;
    app.updateHold = null;
    $('#update-banner')?.remove();
    alertRequest++;
    alertPending = null;
    showClearAll([]);
    reportClear('');
    const panel = $('#alerts-panel');
    if (panel.open) panel.close();
    $('#open-alerts').hidden = true;
    $('#alert-count').hidden = true;
    put($('#alerts-preview'), '');
  }
  function bindAlerts() {
    const button = $('#open-alerts');
    const panel = $('#alerts-panel');
    const open = (opener) => {
      if (!app.session || app.expired || !sectionVisible(V.ui.role(), 'alerts')) return;
      closeMenu();
      $('#alert-channels').hidden = !V.ui.may('manage');
      opener.focus({ preventScroll: true });
      button.setAttribute('aria-expanded', 'true');
      panel.showModal();
      alertCount(true);
    };
    button.addEventListener('click', () => open(button));
    V.actions.register('show-expiry-warnings', open);
    $('#close-alerts').addEventListener('click', () => panel.close());
    $('#refresh-alerts').addEventListener('click', () => alertCount(true));
    $('#clear-alerts').addEventListener('click', async () => {
      await V.alertClear.run(shownClearTokens, reportClear);
      // The button hides once nothing is left to clear: keep keyboard focus in the drawer.
      if (panel.open && $('#clear-alerts').hidden && (document.activeElement === document.body || document.activeElement === $('#clear-alerts')))
        $('#alerts-heading').focus({ preventScroll: true });
    });
    panel.addEventListener('close', () => {
      if (panel.open) return;
      button.setAttribute('aria-expanded', 'false');
      dropHeldList();
      showClearAll([]);
      reportClear('');
      put($('#alerts-preview'), '');
      // The page may have drawn the button that opened the drawer again, or the hold may have removed it.
      if (document.activeElement === document.body || panel.contains(document.activeElement)) ($('#main [data-action="show-expiry-warnings"]') || button).focus({ preventScroll: true });
    });
    panel.addEventListener('click', (event) => {
      if (event.target.closest('a')) panel.close();
      else if (event.target === panel && event.clientX < panel.getBoundingClientRect().left) panel.close();
    });
  }

  /** Supersede any count requested before a binding or inbox change. */
  app.refreshAlerts = () => {
    alertPending = null;
    return alertCount($('#alerts-panel').open);
  };
  async function alertCount(preview = false) {
    const session = app.session;
    if (!session || app.expired || !sectionVisible(V.ui.role(), 'alerts')) return;
    if (!preview && $('#alerts-panel').open) {
      if (current.name !== 'settings-updates' && heldDrawer()) await updateBanner();
      return;
    }
    if (!preview && alertPending?.session === session) return alertPending.read;
    const request = ++alertRequest;
    const read = readAlerts(session, request, preview);
    alertPending = { session, read };
    try {
      await read;
    } finally {
      if (alertPending?.read === read) alertPending = null;
    }
  }

  async function readAlerts(session, request, preview) {
    const stale = () => request !== alertRequest || session !== app.session || app.expired;
    const badge = $('#alert-count');
    const host = $('#alerts-preview');
    if (preview) {
      showClearAll([]);
      $('.alerts-links').hidden = false;
      put(host, html`<p role="status">Checking for open alerts…</p>`);
    }
    else if (current.name !== 'settings-updates' && await updateBanner()) return;
    if (stale()) return;
    try {
      const { alerts, missing } = await V.readAlerts();
      if (stale()) return;
      // The badge and the drawer count what this account has not cleared; the restore banner reads every alert.
      const open = alerts.filter(V.alertClear.isUnread);
      const cleared = alerts.filter(V.alertClear.isClearedByMe).length;
      if (preview && $('#alerts-panel').open) {
        put(host, V.alertPreview(open, { cleared, missing }));
        showClearAll(V.alertClear.tokens(open));
      }
      const restoreBanner = $('#restore-banner');
      if (!V.backup.restoreIsOpen(alerts)) restoreBanner?.remove();
      else if (!restoreBanner) {
        const node = document.createElement('div');
        node.id = 'restore-banner';
        node.className = 'banner';
        node.setAttribute('role', 'alert');
        put(node, html`<strong>This instance was restored from a backup.</strong> Nothing is issued or delivered until you have reviewed it. ${V.ui.settingLink('#settings/backup', 'Review the restore', '')}`);
        $('#banners').prepend(node);
      }
      badge.hidden = !open.length;
      badge.classList.toggle('has-error', open.some((a) => a.severity === 'error'));
      put(badge, html`${open.length}<span class="visually-hidden"> open</span>`);
    } catch (error) {
      if (stale()) return;
      badge.hidden = true;
      if (preview && error.updateHold && $('#alerts-panel').open) {
        $('.alerts-links').hidden = true;
        if (!V.ui.may('read')) {
          put(host, html`<p role="status">Alert details are paused during the platform update. Use Refresh alerts after the update.</p>`);
          return;
        }
        dropHeldList();
        put(host, html`<div data-alerts-hold><p role="status" class="held-warnings-intro">Checking update status…</p></div>`);
        await updateBanner();
        return;
      }
      if (preview && $('#alerts-panel').open)
        put(host, html`<p role="alert">Couldn’t load alerts. Check the connection and use Refresh alerts to try again.</p>`);
    }
  }

  // Busy pages are read every two seconds, all others every thirty.
  let ticks = 0;
  function poll() {
    ticks++;
    const view = views[current.name];
    const busy = !!(view?.busy && current.data && view.busy(current.data));
    if (busy || ticks % 15 === 0) refresh();
    if (ticks % 15 === 0) {
      if (heldList) readHeldList();
      tick();
    }
  }
  function tick() {
    document.querySelectorAll('[data-expiry]').forEach((el) => put(el, expiryInner(el.dataset.expiry, el.dataset.renew)));
    document.querySelectorAll('[data-ago]').forEach((el) => (el.textContent = agoText(el.dataset.ago)));
  }

  // ---- actions --------------------------------------------------------------------------------
  V.actions.register('reload-view', () => {
    if (app.mode === 'live' && !$('#shell').hidden && current.name) {
      setStale(false);
      navigate({ focus: true });
    } else start();
  });
  V.actions.register('cancel-editor', () => V.ui.requestModalClose());

  V.fileButton = (kind, label, { id, generation, platform, workerName, description = label, primary = false } = {}) => html`
    <button type="button" class="${primary ? 'primary' : ''}" data-action="tenant-file" data-kind="${kind}"
      data-id="${id}" data-generation="${generation}"${platform && html` data-platform="${platform}"`}${workerName && html` data-worker-name="${workerName}"`} aria-label="${description}">${label}</button>`;

  V.exportFile = async (button, params) => {
    const session = app.session;
    const currentSession = () => session === app.session && !app.expired && !app.tenantClosed;
    if (!session?.activeTenantId || !currentSession() || button.disabled || api.isSample()) return;
    button.disabled = true;
    let preview;
    try {
      if (params.kind === 'compliancePrint' || params.kind === 'historyPrint') {
        preview = V.reportPreview(session.activeTenantId);
        if (!preview) return toast('Allow a new tab for Reports, then choose Print / PDF again.', { tone: 'error' });
      }
      const result = await api.call('tenantFile', { params });
      if (!currentSession()) return;
      if (preview) {
        preview.show(result.report, params.kind);
        preview = null;
      } else {
        const link = document.createElement('a');
        link.download = result.filename;
        const url = URL.createObjectURL(result.blob);
        try {
          link.href = url;
          link.click();
        } finally {
          // As with manual CSR downloads, allow the browser to start reading before revocation.
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        }
      }
    } catch {
      if (currentSession()) toast(preview ? 'Could not open a complete report. Check your access and date range.'
        : 'Could not download the file. Check your access or choose a smaller report.', { tone: 'error' });
    } finally {
      preview?.close();
      button.disabled = false;
    }
  };
  V.actions.register('tenant-file', (el) => V.exportFile(el, el.dataset));

  function onClick(event) {
    const el = event.target.closest('[data-action]');
    if (!el || el.disabled || !V.actions.has(el.dataset.action)) return;
    event.preventDefault();
    const menu = el.closest('.connection-more[popover]');
    if (menu?.matches(':popover-open')) {
      menu.hidePopover();
      document.querySelector(`[popovertarget="${CSS.escape(menu.id)}"]`)?.focus({ preventScroll: true });
    }
    V.actions.run(el.dataset.action, el);
  }

  // ---- the gate: unreachable, sign-in, first administrator ------------------------------------
  const gate = () => $('#gate-body');
  let gateShown = 0;
  function showGate(markup, { signIn = false } = {}) {
    resetAlerts();
    gateShown++;
    $('#shell').hidden = true;
    $('#gate').classList.toggle('login-page', signIn);
    $('#gate').hidden = false;
    put(gate(), markup);
    // Every gate carries the mark, copied from the one in the page so that it has a single source.
    const panel = $('#gate :is(.gate-panel, .login-panel)');
    const mark = $('#shell .brand-lockup');
    if (panel && mark && !panel.querySelector('.brand-lockup')) {
      const copy = mark.cloneNode(true);
      copy.setAttribute('role', 'img');
      copy.setAttribute('aria-label', 'VERNIMP');
      panel.prepend(copy);
    }
    document.querySelector('#gate [autofocus]')?.focus();
  }
  const hideGate = () => {
    gateShown++;
    $('#gate').hidden = true;
    put(gate(), '');
  };

  let retryTimer = 0;
  function showUnreachable(error) {
    clearTimeout(retryTimer);
    showGate(html`<div class="gate-panel" role="alert">
      <h1>The VERNIMP server did not answer</h1>
      <p>${error.message} Nothing was changed. The console will try again by itself, or you can try now.</p>
      <div class="actions"><button class="primary" type="button" data-action="reload-view" autofocus>Try again</button></div>
    </div>`);
    retryTimer = setTimeout(() => !$('#gate').hidden && $('#gate [data-action="reload-view"]') && start(), 10000);
  }

  /** Before sign-in nothing but the health check answers while the platform is held, so that is all there is to say. */
  function showHeld(error) {
    clearTimeout(retryTimer);
    showGate(html`<div class="gate-panel" role="alert" id="update-held">
      <h1>A platform update is in progress</h1>
      <p>${error.message}</p>
      <p>Sign-in and the rest of the console answer again when it ends. The console will try again by itself.</p>
      <div class="actions"><button class="primary" type="button" data-action="reload-view" autofocus>Try again</button></div>
    </div>`);
    retryTimer = setTimeout(() => !$('#gate').hidden && $('#gate [data-action="reload-view"]') && start(), 10000);
  }

  // The tray URL names a computer, never a credential. Only the worker
  // channel can prove which computer a guest is asking about.
  function requestHost() {
    if (!location.hash.startsWith('#requests?')) return '';
    const host = new URLSearchParams(location.hash.slice('#requests?'.length)).get('host') || '';
    return /^[a-z0-9][a-z0-9.-]{0,252}$/i.test(host) ? host : '';
  }
  function guestRequest() {
    const host = requestHost();
    if (host) V.deviceRequestPage(host, showGate, () => showSignIn());
    return !!host;
  }

  // With tenants, a person names their LDAP directory by a code. A sign-in link carries it, and this browser keeps
  // the last one that worked. The code is no secret. A link counts for the page it opened: it never replaces the
  // directory that this browser already keeps.
  const DIRECTORY_KEY = 'vernimp-directory';
  function linkedDirectory() {
    const code = new URLSearchParams(location.search).get('directory') || '';
    return /^[a-z0-9-]{1,64}$/i.test(code) ? code : '';
  }
  function lastDirectory() {
    const code = linkedDirectory();
    if (code) return { source: 'ldap', code };
    try {
      const kept = localStorage.getItem(DIRECTORY_KEY);
      if (kept !== null) return { source: 'ldap', code: kept };
    } catch { /* no storage */ }
    return { source: '', code: '' };
  }
  function keepDirectory(body) {
    try {
      if (body.source === 'ldap' && body.directory && body.directory === linkedDirectory() && localStorage.getItem(DIRECTORY_KEY) !== null) return;
      if (body.source === 'ldap') localStorage.setItem(DIRECTORY_KEY, body.directory);
      else localStorage.removeItem(DIRECTORY_KEY);
    } catch { /* no storage */ }
  }

  let countdown = 0;
  let signInWait = 0;
  // `source` is how the person of an ended session signed in.
  async function showSignIn({ message = '', username = '', expired = false, wait = 0, problem = '', source = '' } = {}) {
    // The server says whether it still needs its first administrator. Only a server that does not say
    // (an older one) gets the fallback link, because then the console cannot know.
    const offerBootstrap = app.bootstrapRequired === undefined;
    clearTimeout(retryTimer);
    clearInterval(countdown);
    clearInterval(signInWait);
    // That a session ended is said at once; which ways in there are takes a question to the server.
    const before = lastDirectory();
    const view = { message, username, expired, wait, source: source || before.source, code: before.code, offerBootstrap };
    showGate(V.signInPage({ ...view, loading: true }), { signIn: true });
    const mine = gateShown;
    let options = null;
    try {
      options = await api.call('authOptions', { params: { problem, directory: before.code } });
    } catch {
      /* the name and password form is still offered */
    }
    if (mine !== gateShown) return;
    showGate(V.signInPage({ ...view, options, requestFor: expired ? '' : requestHost() }), { signIn: true });
    if (options?.directory && (expired || requestHost())) $('#sign-in-microsoft').onclick = (event) => {
      event.preventDefault();
      signInInAWindow(options.startUrl);
    };
    if (!expired && requestHost()) {
      const back = document.createElement('button');
      back.type = 'button';
      back.className = 'login-recovery';
      back.textContent = 'Request with an agent code instead';
      back.onclick = () => { clearInterval(signInWait); guestRequest(); };
      $('#sign-in').append(back);
    }
    wirePasswordSignIn(wait);
  }

  V.actions.register('show-local-sign-in', (el) => {
    const form = $('#sign-in-form');
    form.hidden = !form.hidden;
    el.setAttribute('aria-expanded', String(!form.hidden));
    if (!form.hidden) $('#signin-username').focus();
  });

  /**
   * A Microsoft user whose session ended signs in again in a window of its own, so that what was typed on
   * the page stays: this page waits until the server knows the session.
   */
  function signInInAWindow(url) {
    const win = window.open('', '_blank', 'popup,width=520,height=720');
    const sent = V.confirm.sendWindow(win, url);
    const status = $('#sign-in-wait');
    put(status, html`${sent ? 'A window has opened for the sign-in.' : 'Your browser did not open a window.'} This page waits and carries on by itself. <a href="${url}" target="_blank" rel="noopener">Open the sign-in page</a>`);
    clearInterval(signInWait);
    const mine = gateShown;
    let asking = false;
    signInWait = setInterval(async () => {
      if (mine !== gateShown) return clearInterval(signInWait);
      if (asking) return;
      asking = true;
      let session = null;
      try {
        session = await api.call('session');
      } catch {
        /* not signed in yet */
      }
      asking = false;
      if (!session || mine !== gateShown) return;
      clearInterval(signInWait);
      V.confirm.closeWindow(win, { returning: true });
      await enter(session);
    }, 2000);
  }

  function wirePasswordSignIn(wait) {
    const submit = $('#sign-in-submit');
    const error = $('#sign-in-error');
    const form = $('#sign-in-form');
    const holds = new Set(); // why nothing can be sent at the moment
    const block = (why, on) => {
      holds[on ? 'add' : 'delete'](why);
      submit.disabled = holds.size > 0;
    };
    const hold = (seconds) => {
      const until = Date.now() + seconds * 1000;
      block('wait', true);
      const draw = () => {
        const left = Math.ceil((until - Date.now()) / 1000);
        if (left <= 0) {
          clearInterval(countdown);
          block('wait', false);
          submit.textContent = 'Sign in';
          error.textContent = 'You can try again now.';
          return;
        }
        submit.textContent = `Try again in ${left} s`;
        error.textContent = `Too many sign-in attempts from this computer. Wait ${left} seconds.`;
      };
      draw();
      countdown = setInterval(draw, 500);
    };
    if (wait) hold(wait);
    // Each sign-in choice is its own, starts unchecked and is sent only when ticked: none implies another.
    const CHOICES = ['orderInstallConfirm', 'hostAdoptionConfirm', 'renewalConfirm'];
    const clearChoices = () => CHOICES.forEach((name) => { if (form[name]) form[name].checked = false; });
    const syncChoices = () => {
      clearChoices();
      if (!form.source) return;
      const ldap = form.source.value === 'ldap';
      $('#signin-admin-options', form).hidden = ldap;
      $('#signin-ldap-confirm', form).hidden = !ldap;
      if (form.directory) $('#signin-directory-field', form).hidden = !ldap;
    };
    if (form.source) form.source.onchange = () => {
      form.password.value = '';
      syncChoices();
    };
    form.addEventListener('reset', () => setTimeout(syncChoices));
    // The code whose directory the page names. No password is sent to another one.
    let named = form.directory?.value.trim();
    const nameDirectory = async () => {
      const code = form.directory.value.trim();
      const owner = $('#signin-directory-owner', form);
      form.password.value = '';
      named = undefined;
      block('directory', true);
      put(owner, html`<p class="hint">Checking the directory code…</p>`);
      let notice;
      let answered = true;
      try {
        notice = V.signInDirectory(code, code && (await api.call('authOptions', { params: { problem: '', directory: code } })).directoryTenant);
      } catch {
        answered = false;
        notice = html`<p class="notice">The server did not say whose directory this code names. Do not enter your password yet. Choose Sign in to check the code again.</p>`;
      }
      if (form.directory.value.trim() !== code) return; // the check of the newer code follows
      put(owner, notice);
      if (answered) named = code;
      block('directory', false);
    };
    if (form.directory) form.directory.onchange = nameDirectory;
    form.onsubmit = async (event) => {
      event.preventDefault();
      if (submit.disabled) return;
      $('#sign-in-status', form)?.remove();
      const body = { username: form.username.value.trim(), password: form.password.value };
      if (form.source) body.source = form.source.value;
      if (form.directory && body.source === 'ldap') {
        body.directory = form.directory.value.trim();
        if (body.directory !== named) return nameDirectory();
      }
      if (body.source !== 'ldap') {
        for (const name of CHOICES) if (form[name]?.checked === true) body[name] = true;
      }
      if (!body.username || !body.password) {
        error.textContent = 'Enter your user name and your password.';
        return;
      }
      block('sending', true);
      error.textContent = '';
      try {
        const session = await api.call('signIn', { body });
        form.password.value = '';
        if (form.directory) keepDirectory(body);
        await enter(session);
      } catch (failure) {
        form.password.value = '';
        block('sending', false);
        if (failure.status === 429 && failure.retryAfter) return hold(failure.retryAfter);
        // A server from before this choice refuses the unknown field. It is never dropped silently: the
        // person learns the choice is not available, it is cleared, and they decide to sign in without it.
        if (failure.status === 400 && body.hostAdoptionConfirm && form.hostAdoptionConfirm) {
          form.hostAdoptionConfirm.checked = false;
          error.textContent = 'This server does not offer host adoption and confirmation at sign-in yet, so you were not signed in. The option was cleared. Enter your password again to sign in without it.';
          form.password.focus();
          return;
        }
        error.textContent = failure.unreachable
          ? 'No answer from the server. Nothing was changed. Try again in a moment.'
          : failure.status === 401
            ? body.directory ? 'The directory code, the user name or the password is wrong.' : 'The user name or the password is wrong.'
            : failure.message;
        form.password.focus();
      }
    };
  }

  V.actions.register('show-bootstrap', (el) => {
    void el;
    showBootstrap();
  });

  function showBootstrap() {
    clearTimeout(retryTimer);
    showGate(html`<div class="gate-panel">
      <h1>Set up the first administrator</h1>
      <p>The set-up token works once and expires after two hours. It is shown only in the terminal where <code>vernimpd init</code> or the installer ran. It is never logged.</p>
      <details class="destination"><summary>Lost or expired token?</summary>
        <p>Only before the first administrator exists, stop the service on the server. In a private root terminal, run the following command using your installation’s configuration file. This replaces the previous token.</p>
        <p><code class="break">/opt/vernimp/current/vernimpd init -config /etc/vernimp/vernimpd.json -new-token</code></p>
        <p>After initialization succeeds, start the service and reload this page. Enter the new token from the terminal.</p>
      </details>
      ${app.internalCaFingerprint && html`<div class="gate-ca" id="gate-ca">${V.trust.fingerprintLine(app.internalCaFingerprint)}
        <p class="muted">Before your browser trusts this server, compare it with the one <code>vernimpd init</code> printed on the terminal, through another channel than this page. <a href="/api/v1/internal-ca" download="vernimp-internal-ca.pem">Download the CA certificate</a>.</p></div>`}
      <div id="bootstrap-host"></div>
    </div>`);
    V.forms.mount($('#bootstrap-host'), {
      id: 'bootstrap-form',
      submit: 'Create the administrator',
      cancel: undefined,
      redrawOn: [],
      fields: [
        { name: 'token', label: 'Set-up token', type: 'secret', required: true, hint: 'Copy it from the terminal where set-up ran.' },
        { name: 'username', label: 'User name', type: 'text', required: true, hint: 'Start with a lower-case letter or digit. Dots, hyphens and underscores are allowed after it. Maximum 64 characters.', validate: (v) => (/^[a-z0-9][a-z0-9._-]{0,63}$/.test(v) ? '' : 'Start with a–z or 0–9. Use only those characters, dots, hyphens and underscores, up to 64 characters.') },
        { name: 'password', label: 'Password', type: 'secret', required: true, hint: 'At least 12 characters. It cannot be shown or recovered later.', validate: (v) => (v.length >= 12 ? '' : 'Use at least 12 characters.') },
        { name: 'repeat', label: 'Password again', type: 'secret', required: true, validate: (v, all) => (v === all.password ? '' : 'The two passwords differ.') },
      ],
      async onSubmit(v) {
        await api.call('bootstrap', { body: { token: v.token, username: v.username, password: v.password } });
        return v.username;
      },
      onSuccess(username) {
        showSignIn({ username, source: 'local', message: 'The administrator was created. Sign in with it now.' });
      },
    });
    // A server that says it has no administrator has nobody to sign in: no way back to a sign-in form.
    if (app.bootstrapRequired !== true) {
      const back = document.createElement('a');
      back.href = '#';
      back.className = 'button';
      back.textContent = 'Back to sign-in';
      back.onclick = (event) => {
        event.preventDefault();
        start();
      };
      $('#bootstrap-form .form-actions').append(back);
    }
    $('#bootstrap-form input')?.focus();
  }

  V.actions.register('show-admin-recovery', () => showAdminRecovery());

  // The code comes from a root command on the server. It opens no session: the person signs in next.
  function showAdminRecovery() {
    clearTimeout(retryTimer);
    clearInterval(signInWait);
    showGate(html`<div class="gate-panel">
      <h1>Recover administrator access</h1>
      <p>Set a new password for a local administrator. You need root access to the server. In a terminal there, run this command with your installation’s configuration file:</p>
      <p><code class="break">/opt/vernimp/current/vernimpd admin recover -config /etc/vernimp/vernimpd.json</code></p>
      <p>It shows a code that works once within 15 minutes. The service keeps running.</p>
      <div id="admin-recovery-host"></div>
    </div>`);
    V.forms.mount($('#admin-recovery-host'), {
      id: 'admin-recovery-form',
      submit: 'Set the new password',
      cancel: undefined,
      redrawOn: [],
      fields: [
        { name: 'code', label: 'Recovery code', type: 'secret', required: true, hint: 'Copy it from the terminal.' },
        { name: 'username', label: 'User name', type: 'text', required: true, hint: 'An enabled local administrator. All sessions of this account end.' },
        { name: 'password', label: 'New password', type: 'secret', required: true, hint: 'At least 12 characters. It cannot be shown later.', validate: (v) => (v.length >= 12 ? '' : 'Use at least 12 characters.') },
        { name: 'repeat', label: 'New password again', type: 'secret', required: true, validate: (v, all) => (v === all.password ? '' : 'The two passwords differ.') },
      ],
      async onSubmit(v) {
        await api.call('recoverAdmin', { body: { code: v.code, username: v.username, password: v.password } });
        return v.username;
      },
      onSuccess(username) {
        showSignIn({ username, source: 'local', message: 'The new password is set. Sign in with it now.' });
      },
    });
    const back = document.createElement('a');
    back.href = '#';
    back.className = 'button';
    back.textContent = 'Back to sign-in';
    back.onclick = (event) => {
      event.preventDefault();
      start();
    };
    $('#admin-recovery-form .form-actions').append(back);
    $('#admin-recovery-form input')?.focus();
  }

  // ---- start ----------------------------------------------------------------------------------
  function setMenu(open) {
    $('.shell > aside').classList.toggle('nav-open', open);
    $('#nav-toggle').setAttribute('aria-expanded', String(open));
    $('#nav-toggle-label').textContent = open ? 'Close menu' : 'Menu';
  }
  const closeMenu = () => setMenu(false);

  // Below 700px the header is one short bar: the brand, Find a task, Alerts and Menu. The appearance
  // switch and the signed-in account move into the menu. Each element exists once and is moved, so
  // ids, radio groups and listeners stay as they are; DOM order follows the visual order for the keyboard.
  const narrowQuery = window.matchMedia('(max-width: 700px)');
  app.narrow = () => narrowQuery.matches;
  function placeHeaderParts() {
    const narrow = narrowQuery.matches;
    const focused = document.activeElement;
    const actions = $('.header-actions');
    const account = $('#menu-account');
    const parts = [$('#find-task'), $('#open-alerts')];
    const accountParts = [$('#operator-identity'), $('.header-actions .appearance-control, #menu-account .appearance-control')];
    if (narrow) {
      $('#nav-toggle').before(...parts);
      account.append(...accountParts);
    } else {
      actions.prepend(...parts);
      actions.append(...accountParts.reverse());
    }
    account.hidden = !narrow;
    // Keep an active keyboard control visible when it moves between the header and menu.
    if (narrow && account.contains(focused)) setMenu(true);
    if (!narrow) {
      closeMenu();
      if (focused === $('#nav-toggle')) {
        $('.header-actions [data-theme-option]:checked')?.focus({ preventScroll: true });
        return;
      }
    }
    if (focused && focused !== document.activeElement && document.contains(focused)) focused.focus({ preventScroll: true });
  }

  /**
   * Where Microsoft sends the window that a test or a confirmation was done in. The console in the other
   * window waits for the outcome itself; this one says it and closes.
   */
  async function showReturned(id) {
    let flow = null;
    let why = '';
    try {
      app.session = await api.call('session');
      if (app.session.tenantDirectoryReadOnly === true) return enter(app.session);
      flow = await api.call('signInFlow', { params: { id } });
    } catch (error) {
      why = error.status === 401 ? 'Your session in the console has ended. Sign in there again, then repeat the change.' : V.forms.explain(error, { write: false });
    }
    if (app.tenantClosed) return;
    const ok = flow?.status === 'confirmed' || flow?.status === 'used';
    const test = flow?.purpose === 'test';
    showGate(html`<div class="gate-panel" id="flow-returned" role="status">
      <h1>${ok ? (test ? 'The test sign-in worked' : 'Confirmed') : test ? 'The test sign-in failed' : 'Not confirmed'}</h1>
      <p>${ok ? 'Go back to the console: it carries on by itself.' : flow?.problem?.message || why || 'The sign-in at Microsoft was not completed.'}</p>
      <button class="primary" type="button" data-action="close-window" autofocus>Close this window</button>
    </div>`);
    if (ok) setTimeout(() => window.close(), 1200);
  }
  V.actions.register('close-window', () => window.close());

  // The session is the only source of choices. Registry visibility is not permission to enter.
  function tenantContext(session) {
    const node = $('#tenant-context');
    const id = session.activeTenantId;
    node.hidden = !id;
    const label = html`<strong><span>Tenant</span><bdi>${id}</bdi></strong>`;
    const context = !id ? '' : session.tenantIds?.some((other) => other !== id)
      ? html`<button type="button" data-action="choose-tenant" aria-haspopup="dialog" aria-label="Switch tenant. Current tenant: ${id}">${label}<svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="m6 9 6 6 6-6" /></svg></button>`
      : label;
    put(node, V.ui.canManageTenants() && !sectionVisible(session.user.role, 'settings')
      ? html`${context}<a class="button" href="#settings/tenants">Manage tenants</a>` : context);
  }

  // Only a restart of the service opens a closed tenant, so the state at sign-in or reload is the current one.
  function closedTenants({ closedTenants: closed }) {
    if (!V.ui.canManageTenants() || !closed?.length) return '';
    return html`<div class="banner" role="alert"><strong>${closed.length === 1 ? 'Tenant is closed' : `${closed.length} tenants are closed`}</strong>
      <span class="break">${closed.length === 1 && html`<bdi>${closed[0]}</bdi> did not open. `}The other tenants keep working. <a href="#settings/tenants">Show the reason</a></span></div>`;
  }

  V.actions.register('choose-tenant', () => chooseTenant());
  function chooseTenant(linked = '') {
    const session = app.session;
    if (!session?.activeTenantId || app.expired || $('#modal').open) return;
    const choices = session.tenantIds?.filter((id) => id !== session.activeTenantId);
    if (!choices?.length) return;
    const root = openModal(html`<form class="tenant-choice">
      <h2 id="modal-title">Switch tenant</h2>
      ${linked && html`<p class="break">This link belongs to <bdi>${linked}</bdi>. Switch to that tenant, then open the link again.</p>`}
      <label>New tenant<select required autofocus><option value="">Choose a tenant</option>
        ${choices.map((id) => html`<option value="${id}" ${id === linked && 'selected'}>${id}</option>`)}</select></label>
      <p>Switching closes this page, discards unsaved changes and clears your confirmations.</p>
      <div class="dialog-footer"><button type="button" data-action="cancel-editor">Cancel</button>
        <button type="submit" class="primary">Switch tenant</button></div></form>`);
    const form = $('form', root);
    form.onsubmit = (event) => {
      event.preventDefault();
      if (session === app.session && !app.expired && form.isConnected && $('#modal').open)
        return switchTenant($('select', form).value);
    };
  }

  // End the document, not just the route: editors, cached lookups, pending reads and
  // confirmation callbacks must never acquire the next tenant's authority.
  function retireTenant() {
    app.tenantClosed = true;
    app.expired = true;
    app.session = null;
    $('#shell').hidden = true;
    resetAlerts();
    heldView = null;
    api.forgetSession();
    Object.assign(current, { name: '', params: {}, hash: '', data: null, json: '', token: current.token + 1, loadedAt: 0, pendingRead: null });
    closeModal();
    V.ui.clearEditorDraft();
    V.ui.hideToast();
    for (const id of ['main', 'banners', 'tenant-context', 'breadcrumb-page', 'breadcrumb-parent']) put($('#' + id), '');
    document.title = 'VERNIMP';
    history.replaceState(null, '', '#overview');
  }

  function tenantNotice(heading, detail) {
    if (!app.tenantClosed) retireTenant();
    showGate(html`<div class="gate-panel tenant-choice" role="alert"><h1>${heading}</h1><p>${detail}</p>
      <button class="primary" type="button" data-action="load-tenant" autofocus>Load current tenant</button></div>`);
  }
  function loadTenant(session) {
    // The URL may have changed again while the switch was in flight.
    history.replaceState(null, '', session?.tenantDirectoryReadOnly === true ? '#certificates' : '#overview');
    location.reload();
  }
  V.actions.register('load-tenant', loadTenant);
  api.on('tenantChanged', () => tenantNotice('The active tenant changed',
    'Another tab may have switched tenants. Load the current tenant to continue or switch back. Review the action again before submitting it.'));

  async function switchTenant(tenantId) {
    const session = app.session;
    if (!session?.activeTenantId || app.expired || tenantId === session.activeTenantId || !session.tenantIds.includes(tenantId)) return;
    const request = api.call('switchTenant', { body: { tenantId } });
    retireTenant();
    showGate(html`<div class="gate-panel" role="status"><h1>Switching tenant…</h1></div>`);
    try {
      const next = await request;
      if (next?.activeTenantId !== tenantId || !next.csrfToken || next.csrfToken === session.csrfToken)
        return tenantNotice('Switch not confirmed', 'Load the current tenant to check which tenant is active.');
      loadTenant(session);
    } catch (error) {
      if (error.code === 'tenant_changed') return; // already explained by the shared handler
      if (error.status === 401) return tenantNotice('Your session ended', 'Load the console and sign in again.');
      if (error.tenantClosed) return tenantNotice('Tenant is closed', `${error.message} You are still in tenant ${session.activeTenantId}.`);
      if (error.outcomeUnknown) return tenantNotice('Switch not confirmed', 'Load the current tenant to check which tenant is active.');
      tenantNotice('Could not switch tenant', 'Load the current tenant to see which tenants you can still access.');
    }
  }

  /** The shell for a signed-in session. */
  async function enter(session) {
    // Both local and directory sign-in can return with different permissions.
    // Rebuild the entire page before revealing anything from the old session.
    if (app.tenantClosed) return;
    const before = app.session?.user;
    if (app.session && (app.session.activeTenantId !== session.activeTenantId ||
        (app.session.tenantDirectoryReadOnly === true) !== (session.tenantDirectoryReadOnly === true) ||
        app.session.platformAdmin !== session.platformAdmin || (app.expired && current.name === 'settings-tenants'))) {
      retireTenant();
      return location.reload();
    }
    if (app.expired && (!before || before.id !== session.user.id || before.role !== session.user.role)) {
      V.ui.clearEditorDraft();
      return location.reload();
    }
    app.session = session;
    // The version whose console this page runs: fixed at the first sign-in, so that after an update
    // (and a sign-in again) the page still knows it runs the old console and offers a reload.
    if (!app.pageVersion && app.mode === 'live' && session.version) app.pageVersion = session.version;
    const resumed = app.expired;
    app.expired = false;
    if (!session.activeTenantId && !resumed && !requestHost() && await V.setupGuide.shouldOpen()) history.replaceState(null, '', '#settings/setup');
    if (app.tenantClosed) return;
    tenantContext(session);
    clock.sync(session.serverTime);
    hideGate();
    $('#shell').hidden = false;
    $('#open-alerts').hidden = !sectionVisible(session.user.role, 'alerts');
    const access = V.ui.accessWords(session.user);
    $('#operator').textContent = session.user.name;
    $('#operator').title = `Signed in as ${session.user.name}`; // a long name is cut with an ellipsis
    put($('#operator-access'), html`<span class="visually-hidden">Role: </span>${access.roleName}${access.source &&
      html`<span aria-hidden="true"> · </span><span class="visually-hidden">, signed in with </span>${access.source}`}`);
    $('#operator-access').title = access.source ? `${access.roleName}, signed in with ${access.source}` : access.roleName;
    $('#mode-chip').hidden = app.mode !== 'sample';
    $('#sign-out').hidden = app.mode !== 'live';
    $('#change-password').hidden = app.mode !== 'live' || session.user.source !== 'local';
    // The role is said once, next to the name; the footer keeps the version.
    const who = app.mode === 'sample' ? 'Sample data' : `Version ${session.version || 'unknown'}`;
    $('#sidebar-status').textContent = who;
    $('#sidebar-status').title = who; // a long version string is cut with an ellipsis; the whole string is here
    $('.status-dot').classList.toggle('offline', app.mode === 'sample');
    if (app.mode === 'sample')
      put($('#banners'), html`<div class="banner" role="status"><strong>Sample data.</strong> Nothing shown here is real and nothing you press is sent. <a href="${location.pathname}">Leave sample mode</a></div>`);
    else if (!resumed) put($('#banners'), closedTenants(session));
    if (resumed) {
      if ($('#modal-body').childElementCount) $('#modal').showModal();
      if (!views[current.name]?.form) await refresh({ force: true });
      return;
    }
    alertCount();
    await navigate({ focus: false });
  }

  function signedOut(options) {
    if (app.session?.activeTenantId) {
      retireTenant();
      return location.reload();
    }
    api.forgetSession();
    V.ui.clearEditorDraft();
    app.session = null;
    put($('#main'), '');
    current.data = null;
    return showSignIn(options);
  }
  app.passwordChanged = (username) => signedOut({ username, source: 'local', message: 'Password changed. Sign in with your new password.' });

  function expire() {
    if (app.expired || $('#shell').hidden) return;
    app.expired = true;
    api.forgetSession();
    // Keep editors, but rebuild confirmation and approval previews for the new login.
    if ($('.task-finder, #confirm-host, #action-form')) closeModal();
    if ($('#modal').open) $('#modal').close(); // the page and the dialog keep what was typed
    const user = app.session?.user;
    showSignIn({ expired: true, username: user?.source === 'entra' ? '' : user?.name || '', source: user?.source });
  }
  api.on('unauthorized', expire);

  async function loadSample() {
    await new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = 'sample.js';
      script.onload = resolve;
      script.onerror = () => reject(new Error('The sample data could not be loaded.'));
      document.head.append(script);
    });
    const data = V.sample(clock.now());
    api.useSample(data.handler);
    app.mode = 'sample';
    return data.session;
  }

  async function start() {
    if (app.tenantClosed) return;
    clearTimeout(retryTimer);
    clearInterval(countdown);
    if (sampleRequested()) {
      try {
        return await enter(await loadSample());
      } catch (error) {
        return showUnreachable(error);
      }
    }
    app.mode = 'live';
    // Microsoft sends the browser back to the console's address with one of these, once.
    const query = new URLSearchParams(location.search);
    const flow = query.get('flow');
    const problem = query.get('problem') || '';
    if (flow || problem) history.replaceState(null, '', location.pathname + location.hash);
    if (flow) return showReturned(flow);
    let health;
    try {
      health = await api.call('health');
      app.bootstrapRequired = typeof health?.bootstrapRequired === 'boolean' ? health.bootstrapRequired : undefined;
      app.internalCaFingerprint = typeof health?.internalCaFingerprint === 'string' ? health.internalCaFingerprint : '';
      app.build = { commit: typeof health?.commit === 'string' ? health.commit : '', installedBy: typeof health?.installedBy === 'string' ? health.installedBy : '' };
    } catch (error) {
      if (error.unreachable) return showUnreachable(error);
      return showGate(html`<div class="gate-panel" role="alert"><h1>The console could not start</h1><p>${error.message}</p>
        <button class="primary" type="button" data-action="reload-view" autofocus>Try again</button></div>`);
    }
    try {
      await enter(await api.call('session'));
      // A refusal that arrives in a window that is already signed in is said, not lost.
      if (problem && !V.ui.tenantDirectoryReadOnly?.()) {
        const said = (await api.call('authOptions', { params: { problem, directory: '' } }).catch(() => null))?.problem?.message;
        if (said) toast(said);
      }
      return;
    } catch (error) {
      if (app.tenantClosed) return;
      if (error.updateHold) return showHeld(error);
      if (error.status === 401) {
        // A server that says it still needs its first administrator goes straight to that form.
        if (health?.bootstrapRequired === true) return showBootstrap();
        if (!problem && guestRequest()) return;
        return showSignIn({ problem });
      }
      if (error.unreachable) return showUnreachable(error);
      return showGate(html`<div class="gate-panel" role="alert"><h1>The console could not start</h1><p>${error.message}</p>
        <button class="primary" type="button" data-action="reload-view" autofocus>Try again</button></div>`);
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    if (location.protocol !== 'file:') {
      // A manifest cannot be fetched from disk, so it is only linked when served.
      const link = document.createElement('link');
      link.rel = 'manifest';
      link.href = '../brand/site.webmanifest';
      document.head.append(link);
    }
    $('.skip').addEventListener('click', (event) => {
      event.preventDefault(); // "#main" must not be read as a page address
      $('#main').focus();
    });
    document.addEventListener('click', onClick);
    bindAlerts();
    $('#find-task').addEventListener('click', findTask);
    if (/Mac|iPhone|iPad/.test(navigator.platform)) $('#find-task kbd').textContent = '⌘ K';
    document.addEventListener('keydown', (event) => {
      if ($('#shell').hidden || $('#modal').open || $('#alerts-panel').open || event.isComposing || event.defaultPrevented) return;
      if (event.key === 'Escape' && $('.shell > aside').classList.contains('nav-open')) {
        closeMenu();
        $('#nav-toggle').focus();
      } else if ((event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey &&
          event.key.toLowerCase() === 'k' && !$('#find-task').hidden &&
          !event.target.closest('input, textarea, select, [contenteditable]')) {
        event.preventDefault();
        findTask();
      }
    });
    $('#main-navigation').addEventListener('click', (event) => {
      if (event.target.closest('a')?.hash === location.hash) {
        closeMenu();
        $('#main').focus();
      }
    });
    $('#close-modal').addEventListener('click', () => V.ui.requestModalClose());
    $('#nav-toggle').addEventListener('click', () => setMenu(!$('.shell > aside').classList.contains('nav-open')));
    placeHeaderParts();
    narrowQuery.addEventListener('change', () => {
      placeHeaderParts();
      // A view that lays out differently on a narrow screen is drawn again from the data it has.
      const view = views[current.name];
      if (view?.responsive && current.data && !view.form && app.session && !$('#shell').hidden) draw();
    });
    $('#sign-out').addEventListener('click', async () => {
      try {
        await api.call('signOut');
        signedOut();
      } catch (error) {
        toast(`Sign out failed. ${V.forms.explain(error, { write: false })} You are still signed in.`, { tone: 'error' });
      }
    });
    window.addEventListener('hashchange', () => {
      if (app.session && !$('#shell').hidden) navigate({ focus: true });
      else if (!app.session && ($('#device-form') || requestHost()) && !app.bootstrapRequired) start();
    });
    setInterval(poll, 2000);
    start();
  });
})();
