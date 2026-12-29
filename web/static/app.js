// The shell: start-up (is the server there, is there an administrator, is anyone signed in), the
// router, the navigation, polling and the one place where actions are handled.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, clock, dateTime, title, openModal, closeModal, toast, expiryInner, agoText, $ } = V.ui;
  const { api } = V;
  const views = (V.views = V.views || {});

  const app = (V.app = { session: null, mode: 'live', expired: false, reload: ({ behind } = {}) => refresh({ force: true, behind }), redraw: () => navigate() });
  const current = (V.current = { name: '', params: {}, data: null, json: '', token: 0, loadedAt: 0 });

  // Only the static build sets this, in its own copy of index.html. No address and no stored value can.
  const publicDemo = document.documentElement?.dataset?.publicDemo === 'true';
  app.publicDemo = publicDemo;
  if (publicDemo) {
    // The one rule for the whole demo: no field here takes a password, a secret or a file, whichever view draws it and
    // however a visitor got there. The view keeps its elements. The visitor sees a sentence in place of the form.
    const TAKES = 'input[type=password], input[type=file], textarea.secret-text';
    const closeFields = () => document.querySelectorAll(TAKES).forEach((field) => {
      const box = (!field.matches(':disabled') && field.form) || field.closest('.field, label') || field;
      const name = box !== field.form && box.querySelector('label')?.firstChild.textContent.trim();
      const focused = box.contains(document.activeElement);
      field.value = '';
      field.classList.remove('secret-text');
      if (field.matches('input')) field.type = 'hidden';
      field.disabled = true;
      if (box.hidden) return;
      box.hidden = true;
      const note = document.createElement('p');
      note.className = 'notice';
      note.dataset.demoClosed = '';
      note.tabIndex = -1;
      note.textContent = `${name ? `“${name}”` : 'This part'} is closed in the public demo. On a server it asks for a password, a secret or a file. The demo takes none of them.`;
      box.before(note);
      if (focused) note.focus();
    });
    new MutationObserver(closeFields).observe(document.documentElement, { subtree: true, childList: true, attributeFilter: ['type'] });
  }
  const sampleRequested = () => publicDemo || new URLSearchParams(location.search).has('sample');

  // ---- routes ---------------------------------------------------------------------------------
  const TOP = ['overview', 'certificates', 'consumers', 'hosts', 'deployments', 'jobs', 'alerts', 'approvals', 'history', 'requests'];
  const SETTINGS = ['ca', 'acme', 'scep', 'dns', 'policy', 'blackouts', 'secret-stores', 'users', 'teams', 'signin', 'trust', 'backup', 'monitoring', 'notifications', 'reports', 'address', 'server', 'devices', 'updates', 'mcp', 'cleanup'];

  const objectId = /^[A-Za-z0-9_.-]{1,128}$/;
  const requestId = /^(?:drq|req)_[0-9a-f]{24}$/;
  const requestedDestination = /^[a-z_]{1,32}$/;

  // A prerequisite editor may only return to one of the two certificate forms, or to the certificate being taken over.
  function resumeCertificate(selected) {
    const target = selected.get('for');
    if (target === 'takeover' && /^[A-Za-z0-9_.-]{1,128}$/.test(selected.get('sighting') || '') && V.ui.may('manage')) {
      const sighting = selected.get('sighting');
      return { resume: `#discovery/sightings/${sighting}?manage=1`, continuation: '?' + new URLSearchParams({ for: target, sighting }) };
    }
    if (target === 'retire' && /^[A-Za-z0-9_.-]{1,128}$/.test(selected.get('profile') || '') && V.ui.may('manage'))
      return { resume: '#settings/dns?' + new URLSearchParams({ retire: selected.get('profile') }), note: 'After saving, you can move the certificates to it.' };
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

  /** One group of the server settings, and the setting a link points at. */
  function serverSettings(group, more, selected) {
    if (more || group && !V.serverSettings.isGroup(group)) return { name: 'settings-server', params: {}, redirect: '#settings/server' };
    return { name: 'settings-server', params: { group: group || '', setting: /^[a-z_]{1,64}$/.test(selected.get('setting') || '') ? selected.get('setting') : '' } };
  }

  /** The address where a certificate was found, if the link names one. */
  const foundAt = (selected) => /^[A-Za-z0-9._\-[\]:]{1,300}:\d{1,5}$/.test(selected.get('at') || '') ? { at: selected.get('at'),
    ...(/^[A-Za-z0-9._-]{1,253}$/.test(selected.get('sni') || '') ? { sni: selected.get('sni') } : {}) } : {};

  function parseRoute(address) {
    const hash = V.model.listHash(address);
    const [path, query] = hash.replace(/^#\/?/, '').split('?', 2);
    if (V.ui.tenantDirectoryReadOnly?.()) {
      const id = /^certificates\/([a-z0-9_-]+)$/i.exec(path)?.[1];
      if (!query && id && !['new', 'incident', 'replace', 'sign-csr'].includes(id))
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
      if (a === 'settings' && b === 'backup' && !c) return { name: 'settings-backup', params: {} };
      if (a === 'settings' && b === 'server') return serverSettings(c, d, selected);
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
      if (['address', 'devices', 'server'].includes(b) && (!V.ui.may('manage') || api.isSample())) return { name: 'settings', params: {}, redirect: '#settings' };
      if (b === 'server') return serverSettings(c, d, selected);
      if (b === 'address' && c === 'certificate') {
        const params = { name: selected.get('name') || '', certificate: selected.get('certificate') || '', consumer: selected.get('consumer') || '' };
        if (d === 'new' && parts.length === 4) return { ...editor('console-certificate', 'console-certificate-new', params), params };
        if (!d) return { name: 'console-certificate', params };
      }
      if (b === 'setup' && !c) return { name: 'settings-setup', params: {} };
      if (b === 'dns' && !c && selected.has('retire'))
        return { name: 'settings-dns', params: {}, retire: selected.get('retire') };
      if (['dns', 'ca'].includes(b) && !c && selected.has('profile'))
        return { name: `settings-${b}`, params: { profile: selected.get('profile') } };
      if (b === 'ca' && c === 'adcs' && d && parts.length === 4)
        return { ...editor('settings-ca', 'settings-ca-adcs', d === 'new' ? {} : { id: d }), resume: d === 'new' ? resumeCertificate(selected).resume : '' };
      if (b === 'ca' && c === 'vernimp' && d && parts.length === 4) {
        const context = resumeCertificate(selected);
        const like = objectId.test(selected.get('like') || '') ? { like: selected.get('like'), use: selected.get('use') || '' } : {};
        return d === 'new' ? { ...editor('settings-ca', 'issuing-ca-new', { ...context, ...like }), resume: context.resume }
          : { name: 'issuing-ca', params: { id: d, ...context } };
      }
      if (b === 'ca' && c === 'vernimp' && d && parts.length === 5 && ['upload', 'renew', 'change-plan', 'policy'].includes(parts[4]))
        return { name: 'issuing-ca-' + parts[4], params: { id: d, ...resumeCertificate(selected) } };
      if (b === 'ca' && c === 'reissue' && d && parts.length === 4)
        return V.ui.may('manage') && !api.isSample() ? { name: 'settings-ca-reissue', params: { id: d } } : { name: 'settings-ca', params: {}, redirect: '#settings/ca' };
      if (b === 'acme' && c && c !== 'new' && !d) return { name: 'settings-acme-profile', params: { id: c } };
      if (b === 'scep' && c && c !== 'new' && !d) return { name: 'settings-scep-profile', params: { id: c } };
      if (b === 'notifications' && c && !d) return { name: 'settings-notifications', params: { id: c } };
      if (c === 'new' && !d && ['ca', 'acme', 'scep', 'dns', 'users'].includes(b)) {
        if (b === 'scep' && selected.get('purpose') === 'choose') return editor('settings-scep', 'settings-scep-purpose');
        const route = editor(`settings-${b}`, `settings-${b}-new`);
        if (b === 'scep' && ['printer', 'intune', 'device-id', 'est'].includes(selected.get('purpose'))) route.editorParams.purpose = selected.get('purpose');
        if (b === 'ca' || b === 'dns') { const { resume, note } = resumeCertificate(selected); Object.assign(route, { resume, note }); }
        return route;
      }
      if (SETTINGS.includes(b) && parts.length <= 3) return { name: `settings-${b}`, params: {} };
      return { name: 'not-found', params: {} };
    }
    if (a === 'certificates' && b === 'new' && !c) return editor('certificates', 'certificate-new', { ...pairing(), consumer: selected.get('consumer') || '', host: selected.get('host') || '' });
    if (a === 'secure') {
      const place = selected.get('place') || '';
      const params = { place, names: selected.getAll('name').slice(0, 100), ...Object.fromEntries(['certificate', 'team', 'setup', 'consumer'].map((key) => [key, selected.get(key) || ''])) };
      if (!b) return { name: 'secure', params: { certificate: params.certificate, ...foundAt(selected) } };
      if (b === 'new' && !c) return { name: 'secure-new', params: { certificate: params.certificate } };
      if (b === 'system' && c && !d) return { name: 'secure-system', params: { ...params, connection: c } };
      if (b === 'host' && c && !d) return { name: 'secure-system', params: { ...params, host: c } };
      return c ? { name: 'not-found', params: {} } : { name: 'secure-setup', params: { id: b } };
    }
    if (a === 'certificates' && b === 'replace' && !d) {
      if (c) return { name: V.ui.may('read') && !api.isSample() ? 'certificates-replacement' : 'not-found', params: { id: c } };
      return V.ui.may('manage') && !api.isSample() ? { name: 'certificates-replace', params: {} } : { name: 'certificates', params: {}, redirect: '#certificates' };
    }
    if (a === 'certificates' && b === 'incident' && !c)
      return V.ui.may('manage') && !api.isSample() ? { name: 'incident', params: {} } : { name: 'certificates', params: {}, redirect: '#certificates' };
    if (a === 'certificates' && b === 'sign-csr' && !d) {
      const params = selected.has('machine') ? { machine: selected.get('machine') } : {};
      return c ? { name: 'csr-review', params: { id: c, ...params } } : { name: 'csr-new', params };
    }
    const consoleName = selected.get('for') === 'console' && V.ui.may('manage') && V.ui.settingOpen('address') ? selected.get('name') || '' : '';
    if (a === 'certificates' && b === 'manual' && c === 'new' && !d) return { name: 'manual-certificate-new', params: { endpointId: selected.get('endpoint') || '', ...pairing(), consumer: selected.get('consumer') || '', consoleName } };
    const certificate = selected.get('certificate') || '';
    // The address of a service whose certificate was taken over goes along to the binding.
    const found = foundAt(selected);
    // A certificate gets to a system in one way: Add a certificate.
    const guided = (to) => ({ ...parseRoute(to), redirect: to });
    if (a === 'consumers' && !b && certificate) return guided('#secure?' + new URLSearchParams({ certificate, ...found }));
    if (a === 'consumers' && !b) return V.systems.list(selected);
    if (a === 'consumers' && b === 'new' && !c) {
      const { connection, place } = pairing();
      return guided(connection ? V.secure.href(connection, { place, certificate }) : '#secure' + (certificate && '?' + new URLSearchParams({ certificate, ...found })));
    }
    if (a === 'systems' && b && !c) return V.systems.route(b, selected);
    if (a === 'consumers' && b === 'connections') {
      if (role === 'scoped') return V.systems.list(selected);
      if (!c) return V.systems.list(selected);
      if (c === 'new' && !d) return editor('systems', 'connection-new');
      if (d === 'pins' && parts.length === 4) return { name: 'connection-pins', params: { id: c } };
      if (d === 'edit' && parts.length === 4) return { ...editor('system', 'connection-edit', { id: c }), params: { id: c, open: 'access' } };
      if (!d) return { name: 'system', params: { id: c, open: 'access', ...(V.ui.may('manage') && selected.has('consumer')
        ? { consumer: selected.get('consumer'), certificate } : {}),
        ...(V.ui.may('manage') && !api.isSample() && selected.get('review') === 'removal' ? { reviewRemoval: true } : {}) } };
    }
    if (a === 'consumers' && b === 'retention' && !c)
      return { name: V.ui.may('manage') ? 'retention' : 'not-found', params: { consumer: selected.get('consumer') || '', state: selected.get('state') || '' } };
    if (a === 'consumers' && b && !c && selected.get('review') === 'removal' && V.ui.may('manage'))
      return { name: 'system', params: { id: b, open: 'settings' }, reviewRemoval: true };
    if (a === 'consumers' && b && !c && selected.has('binding'))
      // setup=1 points at the binding's first setup (from a cause or a job); check names its last check. Neither starts anything.
      return { name: 'system', params: { id: b, binding: selected.get('binding'),
        ...(selected.get('setup') === '1' ? { setup: '1' } : {}),
        ...(/^[A-Za-z0-9_.-]{1,128}$/.test(selected.get('check') || '') ? { check: selected.get('check') } : {}) } };
    if (a === 'requests' && !b && selected.has('host')) return { name: 'requests', params: { host: selected.get('host').slice(0, 253),
      ...requestLink, device: selected.get('device') || '', destination: selected.get('destination') || '' } };
    // One request opens on its page, for example from what still needs a CA.
    if (a === 'requests' && !b && /^req_/.test(requestLink.request || '')) return { name: 'requests', params: { open: requestLink.request } };
    if (a === 'hosts' && b && c === 'certificates' && parts.length === 4 &&
        /^[a-f0-9]{64}$/i.test(d) && V.ui.may('read') && !api.isSample())
      return { name: 'host-certificate', params: { id: b, fingerprint: d.toLowerCase(), inspection: selected.get('inspection') || '' } };
    if (a === 'hosts' && !b && selected.get('diagnostics'))
      return { name: 'system', params: { diagnostics: selected.get('diagnostics').slice(0, 253), open: 'agent' } };
    if (a === 'hosts' && !b && selected.get('show') === 'downloads' && V.ui.may('manage') && !api.isSample())
      return { name: 'agents', params: {}, redirect: '#systems?show=agents', showDownloads: true };
    if (a === 'hosts' && !b) return V.systems.list(selected, {}, 'agent');
    if (a === 'consumers' && b && c === 'bind') return { name: 'binding-new', params: { ...pairing(), id: b, certificate, name: selected.get('name') || '', sighting: selected.get('sighting') || '', ...found,
      guided: !['request', 'requested', 'sighting', 'name'].some((key) => selected.get(key)) } };
    if (a === 'discovery') {
      const filter = Object.fromEntries(['match', 'finding', 'expiry', 'offset', 'q', 'sort'].map((key) => [key, selected.get(key) || '']));
      if (!b) return { name: 'discovery', params: filter };
      if (b === 'monitored-endpoints' && !d) return c
        ? { name: 'monitored-endpoint', params: { id: c, before: selected.get('before') || '' } }
        : { name: 'monitored-endpoints', params: {} };
      if (!c && ['managed', 'ssh-hosts', 'scan-jobs', 'ct-watches', 'sources'].includes(b)) return { name: `discovery-${b}`, params: {} };
      if (c && !d && b === 'ssh-hosts') return { name: 'discovery-ssh-host', params: { id: c, job: objectId.test(selected.get('job') || '') ? selected.get('job') : '', install: selected.get('install') === '1' } };
      if (c && !d && b === 'ct-watches') return { name: 'discovery-ct-watch', params: { id: c, class: selected.get('class') || '' } };
      if (c && !d && b === 'sightings') return { name: 'discovery-sighting', params: { ...filter, id: c }, takeOver: selected.get('manage') === '1' && V.ui.may('manage') };
      if (c && !d && b === 'scan-runs') return { name: 'discovery-scan-run', params: { id: c } };
    }
    if (a === 'reports' && b === 'trust' && !c) return { name: 'service-trust', params: {} };
    if (a === 'reports' && b === 'inventory' && !c) return { name: 'reports-inventory', params: {} };
    // Team members see their certificates here. The reports of an installation cover more than one team.
    if (a === 'reports' && !V.ui.may('read')) return { name: 'reports-inventory', params: {}, ...(b && { redirect: '#reports' }) };
    if (a === 'reports' && b === 'weekly' && !c) return { name: 'weekly-mail', params: {} };
    if (a === 'reports' && (!b || /^[A-Za-z0-9_]{1,64}$/.test(b)) && (!c || /^\d{4}-(0[1-9]|1[0-2]|Q[1-4])$/.test(c)) && !d) {
      const month = selected.get('month') || '';
      return { name: 'reports', params: { id: b || '', period: c || '', month: /^\d{4}-(0[1-9]|1[0-2])$/.test(month) ? month : '' } };
    }
    if (a === 'certificates' && b && !c && selected.get('remove') === '1' && V.ui.may('manage') && !api.isSample())
      return { name: 'certificate', params: { id: b, remove: true } };
    if (a === 'certificates' && b && !c && /^\d{1,6}$/.test(selected.get('leaked') || '') && V.ui.may('manage'))
      return { name: 'certificate', params: { id: b, leaked: selected.get('leaked') } };
    if (a === 'certificates' && b && !c && /^[A-Za-z0-9_.-]{1,128}$/.test(selected.get('version') || ''))
      return { name: 'certificate', params: { id: b, version: selected.get('version') } };
    if (a === 'certificates' && b && !c && (selected.has('consumer') || consoleName) && V.ui.may('manage'))
      return { name: 'certificate', params: { id: b, ...pairing(), consumer: selected.get('consumer'), consoleName } };
    if (a === 'agents' && !b) return V.ui.role() === 'scoped' ? V.systems.list(selected, {}, 'agent') : { name: 'agents', params: {} };
    if (TOP.includes(a) && !b) return { name: a, params: {} };
    // A host opened from another page keeps the way back to it. Only an in-console hash is accepted.
    if (a === 'hosts' && b && !c && selected.has('back')) {
      const back = selected.get('back') || '';
      return { name: 'system', params: { id: b, open: 'agent', ...(/^#[A-Za-z0-9/_?=&%.~+-]*$/.test(back) && !back.startsWith('#hosts/') && { back, from: (selected.get('from') || '').slice(0, 128) }) } };
    }
    if (b && !c && ['consumers', 'hosts'].includes(a)) return { name: 'system', params: { id: b, ...(a === 'hosts' && { open: 'agent' }) } };
    if (b && !c && ['certificates', 'deployments', 'jobs'].includes(a)) return { name: a.replace(/s$/, ''), params: { id: b } };
    return { name: 'not-found', params: {} };
  }

  views['not-found'] = {
    section: '',
    title: 'Not found',
    load: async () => ({}),
    render: () => title('This page does not exist', 'The address does not lead anywhere in the console.', html`<a class="button primary" href="#overview">Go to the overview</a>`),
  };

  // ---- chrome ---------------------------------------------------------------------------------
  const teamSections = new Set(['certificates', 'systems', 'deployments', 'jobs', 'alerts', 'approvals', 'hosts', 'requests']);
  const sectionVisible = (role, section) => V.ui.tenantDirectoryReadOnly?.() ? section === 'certificates'
    : section === 'alerts' && V.ui.canManageTenants?.() ? true
    : section === 'retention' ? V.ui.may('manage') && !api.isSample()
    : section === 'connections' || (section === 'hosts' && role !== 'scoped') ? false // part of the list of systems
    : role === 'requester' ? section === 'requests'
    : role !== 'scoped' || teamSections.has(section);

  /** The lists of a menu entry that this person may open. An entry without lists stands for itself. */
  const openLists = (role, entry) => (V.model.ENTRIES[entry]?.lists || [{ name: entry }]).filter(({ name }) => sectionVisible(role, name));
  const listAddress = ({ path }) => V.model.canonicalHash('#' + path);

  let pageName = '';
  function chrome(view, name) {
    const role = V.ui.role();
    const limited = V.ui.tenantDirectoryReadOnly?.() === true;
    const home = limited ? 'certificates' : role === 'requester' ? 'requests' : role === 'scoped' ? 'certificates' : 'overview';
    const brand = $('.shell .brand');
    brand.href = '#' + home;
    brand.setAttribute('aria-label', 'VERNIMP, ' + home);
    $('#find-task').hidden = limited || role === 'requester';
    $('#find-label').textContent = V.ui.may('manage') ? 'Search or run an action' : 'Search';
    document.querySelectorAll('#main-navigation a').forEach((link) => {
      const entry = link.dataset.section;
      const lists = openLists(role, entry);
      link.hidden = !lists.length;
      if (lists[0]?.path) {
        // An entry leads to its first list. With one list only, it has the name of that list.
        link.href = listAddress(lists[0]);
        $('span', link).textContent = lists.length > 1 ? V.model.ENTRIES[entry].label : lists[0].label;
      }
      const active = !link.hidden && entry === V.model.entryOf(view.section);
      link.classList.toggle('active', active);
      if (active) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    });
    const back = $('#page-back'), parent = view.parent || (view.section === 'settings' && view !== views.settings && ['settings', 'All settings']);
    back.hidden = !parent;
    put(back, parent ? html`<a href="#${parent[0]}"><svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="m14 6-6 6 6 6" /></svg>${parent[1]}</a>` : '');
    pageName = name;
    windowTitle();
  }
  function windowTitle(name = pageName) {
    document.title = V.ui.inTenant() ? `${name} · ${V.ui.tenantName()} · VERNIMP` : `${name} · VERNIMP`;
  }

  // Page shortcuts and inventory results only navigate. The destination checks access again.
  const sectionHints = {
    overview: 'Work that needs attention and upcoming expiry',
    certificates: 'Versions, renewal dates and places',
    systems: 'Servers and devices with certificates: consumers, connections and hosts',
    hosts: 'Computers of your team',
    agents: 'Install and update agents, enrollment codes, new and removed hosts',
    retention: 'Review old certificates: import retention, cleanup and rollback protection',
    discovery: 'Find certificates outside the managed inventory',
    deployments: 'Check deployment, live verification and rollback history',
    jobs: 'Check progress and investigate failures',
    alerts: 'Investigate expiry, mismatches and failed checks',
    approvals: 'Check permissions for production changes',
    requests: 'Certificate requests for your team',
    history: 'Audit events and operator activity',
    reports: 'Monthly reports, renewal calendar and exports',
    settings: 'Certificate authorities and service configuration',
  };
  function taskRoutes() {
    const role = V.ui.role();
    const manages = V.ui.may('manage');
    const actions = [
      ...(manages ? [
        ['Add a certificate…', 'Choose a server or firewall and let VERNIMP renew its certificate', '#secure'],
        ['New certificate…', 'Choose names and a certificate authority', '#certificates/new'],
        ['Add connection…', 'Set up FortiGate or Microsoft Entra Application Proxy', '#consumers/connections/new'],
        ['Create a manual CSR…', 'Prepare a certificate signing request for an external issuer', V.monitor.manualHref()],
      ] : []),
      ...(V.ui.may('sign_csr') ? [['Sign a CSR…', 'Review a certificate signing request', '#certificates/sign-csr']] : []),
      ...(manages && !api.isSample() ? [
        ['Download agent…', 'Windows and Linux installers and package verification', '#hosts?show=downloads'],
        ['Remove a certificate', 'Choose More, then Remove to archive it. An archived certificate can then be deleted permanently.', '#certificates'],
      ] : []),
    ];
    // Each list keeps the name it had in the menu, so that people find it by the word they know.
    const pages = [...document.querySelectorAll('#main-navigation a')].flatMap((link) => openLists(role, link.dataset.section).map((list) => {
      const entry = V.model.ENTRIES[link.dataset.section];
      return entry ? [list.label, `${entry.label}. ${sectionHints[list.name]}`, '#' + list.path] : [$('span', link).textContent, sectionHints[list.name], link.hash];
    }));
    if (sectionVisible(role, 'discovery')) pages.push(['Watched services', 'Discovery. Check TLS without deploying a certificate', '#discovery/monitored-endpoints']);
    if (sectionVisible(role, 'discovery')) pages.push(['SSH hosts', 'Discovery. Read public certificate files over SFTP', '#discovery/ssh-hosts']);
    if (manages && !api.isSample()) pages.push(['Network ranges', 'Discovery. Review allowed addresses for scans', '#discovery/sources']);
    const settings = sectionVisible(role, 'settings') || V.ui.canManageTenants() ? V.settingPages() : [];
    if (V.serverSettings?.allowed()) settings.push(
      ['Agent and EST listeners', 'Turn on the addresses that agents, HTTP-01 checks and EST devices connect to', '#settings/server/listeners'],
      ['Device networks', 'IP ranges of production, staging and lab', '#settings/server/devices'],
      ['Private CAs and test directories', 'Which CAs count as lab, staging or production', '#settings/server/cas'],
      ['DNS servers and staging zones', 'Which DNS servers VERNIMP asks', '#settings/server/dns']);
    return Object.entries({ Actions: actions, Pages: pages, Settings: settings })
      .flatMap(([group, rows]) => rows.map(([name, hint, href]) => ({ group, name, hint, href })))
      .filter(({ href }) => V.ui.hrefOpen(href));
  }

  function findTask() {
    if (!app.session || app.expired || $('#shell').hidden || $('#find-task').hidden || $('#modal').open) return;
    const tasks = taskRoutes();
    const root = openModal(html`<section class="task-finder">
      <h2 id="modal-title" class="visually-hidden">Search</h2>
      <div class="task-search"><svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><use href="#icon-search"></use></svg>
        <input id="task-query" type="search" aria-label="Search" autocomplete="off" spellcheck="false" maxlength="256"
          placeholder="Name, address, fingerprint or serial number" aria-controls="task-results" aria-describedby="task-scope" /></div>
      <div id="task-results"><div id="task-pages"></div><div id="task-objects"></div></div>
      <div class="task-foot">
        <p role="status" aria-atomic="true"></p>
        <button type="button" id="task-retry" hidden>Try again</button>
        <p id="task-scope">Search tasks, pages and ${{ scoped: 'what belongs to your teams', admin: 'everything VERNIMP manages' }[V.ui.role()]
          ?? 'what VERNIMP manages, except settings and archived certificates'}. Enter a complete serial number, or the first 8 or more digits of a serial number or fingerprint. Leading zeros of a serial number are not counted.</p>
        <p class="task-keys" aria-hidden="true"><kbd>↑</kbd> <kbd>↓</kbd> choose <kbd>Enter</kbd> open <kbd>Esc</kbd> close</p>
      </div>
    </section>`);
    const query = $('#task-query', root);
    const results = $('#task-results', root);
    const finder = V.inventory.finder(root, tasks);
    results.addEventListener('click', (event) => {
      const start = event.target.closest('[data-start]');
      if (start) {
        event.stopPropagation();
        closeModal();
        V.actions.run(start.dataset.start, start);
        return;
      }
      const link = event.target.closest('a');
      if (!link || event.ctrlKey || event.metaKey || event.shiftKey) return; // a new tab or window keeps this one as it is
      pendingAction = link.dataset.then || '';
      if (V.model.canonicalHash(link.hash) !== location.hash) return;
      event.preventDefault();
      closeModal();
      const opener = pendingAction && $(`#main [data-action="${pendingAction}"]:not(:disabled)`);
      pendingAction = '';
      if (opener) { opener.focus(); opener.click(); }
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
        const extra = ['data-id', 'data-incident', 'data-binding', 'data-consumer', 'data-job'].map((n) => (element.hasAttribute(n) ? `[${n}="${CSS.escape(element.getAttribute(n))}"]` : '')).join('');
        return `[${name}="${CSS.escape(element.getAttribute(name))}"]${extra}`;
      }
    return '';
  }

  /** The lists of one menu entry as tabs. One list alone needs none. */
  function entryTabs() {
    const at = current.name === 'team-hosts' ? 'hosts' : current.name;
    const entry = V.model.entryOf(at);
    const lists = V.model.ENTRIES[entry]?.lists.some(({ name }) => name === at) ? openLists(V.ui.role(), entry).filter(({ tab }) => tab !== false) : [];
    return lists.length > 1 && V.ui.tabs(V.model.ENTRIES[entry].label, lists.map((list) => ({ href: listAddress(list), label: list.label, current: list.name === at })));
  }
  V.entryTabs = entryTabs;
  /** The entry whose tab is open. A list that has no tab of its own keeps its own title. */
  V.entryName = () => {
    const at = current.name === 'team-hosts' ? 'hosts' : current.name, entry = V.model.ENTRIES[V.model.entryOf(at)];
    return entry?.lists.some(({ name, tab }) => name === at && tab !== false) && entry.label;
  };

  /** Redraws the current view and puts keyboard focus and open disclosures back. */
  function draw() {
    const view = views[current.name];
    const main = $('#main');
    const focused = main.contains(document.activeElement) ? document.activeElement : null;
    const focusKey = focused && focusSelector(focused);
    const open = [...main.querySelectorAll('details[data-detail]')].filter((d) => d.open).map((d) => d.dataset.detail);
    put(main, V.ui.drawFor(current.data, () => view.render(current.data, current.params)));
    for (const key of open) {
      const detail = main.querySelector(`details[data-detail="${CSS.escape(key)}"]`);
      if (detail) detail.open = true;
    }
    const again = focusKey ? main.querySelector(focusKey) : null;
    // It may have moved into a closed part of the page, which takes no focus.
    for (let part = (again?.matches('summary') ? again.parentElement.parentElement : again)?.closest('details'); part; part = part.parentElement.closest('details')) part.open = true;
    again?.focus({ preventScroll: true });
    // What had the focus is gone, as a repaired cause is. The focus stays in the page, as after opening one.
    if (focused && !main.contains(document.activeElement)) main.focus({ preventScroll: true });
    V.tables.bind(main);
    view.bind?.(main, current.data, current.params);
    current.drawnAt = clock.now();
  }

  // Page actions depend on freshly loaded permission, version and binding data. Only a
  // deliberate click can request one, and it must still be offered on the destination page.
  app.entryAction = (href, button) => {
    history[history.state?.entryFromList ? 'replaceState' : 'pushState'](null, '', href);
    return navigate({ focus: true, requested: button });
  };
  let pendingAction = '';
  async function navigate({ focus = false, restoreFocus = '', requested } = {}) {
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
        if (token + 1 === current.token && app.session?.tenantIds?.includes(target)) chooseTenant(target, hash);
        return;
      }
    }
    const route = parseRoute(hash);
    const address = V.model.canonicalHash(route.redirect || hash);
    if (address !== location.hash) history.replaceState(null, '', address);
    // An action from the search, or a link to the downloads: the button of the page opens its own dialog.
    const then = pendingAction || (route.showDownloads && 'agent-downloads');
    pendingAction = '';
    const view = views[route.name];
    let editor = views[route.dialog];
    const previous = current.hash;
    const main = $('#main');
    const invoked = editor && main.contains(document.activeElement) && document.activeElement.matches('a[href]');
    const invoker = invoked && focusSelector(document.activeElement);
    const token = ++current.token;
    const update = route.name === 'settings-updates' && !V.ui.inTenant() && ++updateRequest;
    loadingUpdatePage = !!update;
    if (previous !== location.hash) V.ui.routeChanged();
    Object.assign(current, { name: route.name, params: route.params, hash: location.hash, data: null, json: '' });
    V.tables.closeDetail?.(false);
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
      if (view.detail) V.tables.syncDetail();
      if (requested && !$('#modal').open && location.hash === address) {
        const control = [...main.querySelectorAll('[data-action]:not(:disabled)')].find((el) => el.isEqualNode(requested));
        if (control) return control.click();
      }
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
      // Back from adding a CA or a DNS provider: the dialog that asked for it opens again, once.
      if (route.takeOver && V.takeover.canManage(data.sighting)) {
        current.hash = location.hash.split('?')[0];
        history.replaceState(null, '', current.hash);
        return V.takeover.open(data.sighting);
      }
      if (route.retire && V.ui.may('manage')) {
        current.hash = location.hash.split('?')[0];
        history.replaceState(null, '', current.hash);
        if (data.dnsProfiles.some((p) => p.id === route.retire)) return V.profileRetire.resume(route.retire);
      }
      // Loading took a moment. A dialog that somebody opened meanwhile stays, with what was typed into it.
      if ((then || editor) && $('#modal').open) {
        if (editor) {
          history.replaceState(null, '', typeof editor.base === 'function' ? editor.base(route.editorParams) : editor.base);
          current.hash = location.hash;
          const open = V.ui.activeEditor();
          if (open) open.hash = location.hash;
        }
        return;
      }
      if (then) {
        const opener = main.querySelector(`[data-action="${then}"]:not(:disabled)`);
        if (opener) {
          opener.focus();
          opener.click(); // What the search starts opens a dialog.
          return;
        }
      }
      if (editor) {
        editor = editor.forPage?.(data, route.editorParams) || editor;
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
            : `${editor.description} ${route.note || 'After saving, you’ll return to the new certificate.'}`, wide: editor.wide, hash: current.hash,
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
                if (V.ui.stillOpen(root)) {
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
    // A search leads to one version of a certificate or to one server setting.
    const match = focus && main.querySelector('[data-match]');
    if (match) {
      const row = match.closest('tr') || match;
      row.tabIndex = -1;
      row.scrollIntoView({ block: 'center' });
      row.focus({ preventScroll: true });
      return;
    }
    if (focus) {
      const target = restoreFocus && main.querySelector(restoreFocus);
      // What was chosen in a menu that is closed again cannot take the focus. The button of the menu can.
      const menu = target && target.closest('[popover]');
      (menu && main.querySelector(`[popovertarget="${menu.id}"]`) || target || main).focus({ preventScroll: true });
    }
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

  /** A day has begun, or a date in the data has passed, since the page was drawn. The same data then says something else. */
  const outdated = (now = clock.now()) => new Date(current.drawnAt).toDateString() !== new Date(now).toDateString() ||
    (current.json.match(/\d{4}-\d\d-\d\dT[\d:.]+Z/g) || []).some((at) => Date.parse(at) > current.drawnAt && Date.parse(at) <= now);

  /** `behind`: also while a dialog is open that does not depend on the page. */
  async function refresh({ force = false, behind = false } = {}) {
    const view = views[current.name];
    if (app.mode === 'sample' || !view || app.expired) return;
    // A held page may have no data to redraw. The drawer can still read status.
    if (!current.data) {
      if (heldDrawer()) await updateBanner();
      return;
    }
    // The inventory drawers stay mounted while the list behind them refreshes.
    const blocksRefresh = () => $('#modal').open && !behind && !$('#modal .inventory-drawer');
    if (blocksRefresh()) {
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
    // A view can suspend automatic redraw while someone reads a moving result set.
    const holding = () => !force && (view.form || typing() || V.tables.menuOpen() || V.ui.rowMenuOpen() || waitingForSignIn() || view.holdRefresh?.(current.params));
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
    // A newer read has begun, and maybe ended. What this one says is older, be it an answer or a failure.
    const late = () => token !== current.token || current.pendingRead !== read || (update && update !== updateRequest);
    try {
      const data = await view.load(current.params);
      if (late()) return;
      current.loadedAt = clock.now();
      setStale(false);
      const json = JSON.stringify(data);
      // The reading pause, editing or a sign-in may have begun during the request, or a new search of a table.
      // A dialog that was opened meanwhile is about the page as it was, so the page is read again after it.
      if (blocksRefresh()) $('#modal').addEventListener('close', () => refresh(), { once: true });
      else if ((json !== current.json || force || outdated()) && !holding() && asked === V.tables.asked()) {
        Object.assign(current, { data, json });
        // A rename changes the page's own name: the window title follows at once.
        if (typeof view.title === 'function') chrome(view, view.title(data));
        if (!view.form) draw();
      }
      if (view.detail && !blocksRefresh() && !holding()) V.tables.syncDetail();
      if (update && showUpdateStatus(data.status)) return;
      await alertCount();
    } catch (error) {
      if (late()) return;
      if (view.detail && error.status === 403) {
        V.tables.closeDetail(false);
        return navigate({ focus: true });
      }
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
      // The view says so itself: what the page shows was deleted, and so is everything that could be done with it.
      // Any other 404 may come from a proxy or from something beside it.
      if (error.gone) {
        setStale(false);
        if ($('#modal').open) $('#modal').addEventListener('close', () => refresh({ force: true }), { once: true });
        else await navigate();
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
  function resetAlerts() {
    updateRequest++;
    dropHeldList();
    loadingUpdatePage = false;
    app.updateHold = null;
    $('#update-banner')?.remove();
    alertRequest++;
    alertPending = null;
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
    panel.addEventListener('close', () => {
      if (panel.open) return;
      button.setAttribute('aria-expanded', 'false');
      dropHeldList();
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

  /**
   * What needs somebody: the rows of the overview, so that both always have the same number. A platform administrator who
   * only requests in this tenant has no overview and gets the alerts of the installation.
   */
  async function readMatters() {
    if (V.ui.role() !== 'requester') return (await api.call('incidents')).incidents;
    return (await api.call('installationAlerts')).alerts.filter((a) => a.state === 'open' && !a.cleared).map((a) => ({ ...a, level: a.severity === 'error' ? 'red' : 'amber', installation: true,
      summary: V.ui.localTimes(a.message || a.cause?.summary), object: { type: a.objectType, name: a.objectName }, certificates: [], systems: [], alerts: [a] }));
  }
  /** The bell only leads there: each row opens the page with the repair. Hiding a row belongs to the overview. */
  function mattersList(open, hidden) {
    const { shape, matter, planned } = V.parts;
    const note = hidden > 0 && html`<p class="muted">${hidden} hidden by you. <a href="#overview">Open the overview</a></p>`;
    if (!open.length) return V.ui.empty('Nothing needs you', note);
    return html`<ul class="alert-items">${open.map((i) => {
      const { title, text, href } = matter(i), of = i.certificates.length + i.systems.length > 2 && i.nextAttemptOf;
      const next = i.nextAttemptAt && html`${of && `${of.certificate.name}: `}${planned({ kind: 'attempt', at: i.nextAttemptAt })}`;
      const end = i.firstEnd && `${i.certificates.length > 1 ? 'The first certificate' : 'The certificate'} ${Date.parse(i.firstEnd) > clock.now() ? 'ends' : 'ended'} on ${V.ui.date(i.firstEnd)}`;
      return html`<li><a class="is-${i.level}" href="${href}" data-matter="${i.id}">${shape(i.level)}
        <span class="alert-summary"><strong>${title}</strong>${i.installation && html`<span>${V.ui.label('Installation')}</span>`}
          ${text && html`<span class="alert-reason">${text}</span>`}${(end || next) && html`<small>${end}${end && next && '. '}${next}</small>`}</span></a></li>`;
    })}</ul>${note}`;
  }

  async function readAlerts(session, request, preview) {
    const stale = () => request !== alertRequest || session !== app.session || app.expired;
    const badge = $('#alert-count');
    const host = $('#alerts-preview');
    if (preview) {
      $('.alerts-links').hidden = false;
      put(host, html`<p role="status">Checking what needs you…</p>`);
    }
    else if (current.name !== 'settings-updates' && await updateBanner()) return;
    if (stale()) return;
    try {
      const matters = await readMatters();
      if (stale()) return;
      const open = matters.filter((i) => !i.hidden), count = open.length;
      if (preview && $('#alerts-panel').open) put(host, mattersList(open, matters.length - count));
      const restoreBanner = $('#restore-banner');
      if (!matters.some((i) => i.alerts.some((a) => a.condition === 'restored'))) restoreBanner?.remove();
      else if (!restoreBanner) {
        const node = document.createElement('div');
        node.id = 'restore-banner';
        node.className = 'banner';
        node.setAttribute('role', 'alert');
        put(node, html`<strong>This instance was restored from a backup.</strong> Nothing is issued or delivered until you have reviewed it. ${V.ui.settingLink('#settings/backup', 'Review the restore', '')}`);
        $('#banners').prepend(node);
      }
      badge.hidden = !count;
      badge.classList.toggle('has-error', open.some((i) => i.level === 'red'));
      put(badge, html`${count}<span class="visually-hidden"> ${count === 1 ? 'needs' : 'need'} you</span>`);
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
        put(host, html`<p role="alert">Couldn’t load what needs you. Check the connection and use Refresh alerts to try again.</p>`);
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
      readTenants();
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

  /** Files from several customers end up in one folder, so the name says whose they are. */
  function tenantFile(filename) {
    const slug = V.ui.tenantName().normalize('NFKD').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-+|-+$/g, '').slice(0, 40);
    return slug ? filename.replace(/^vernimp-(?!agent-)/, `vernimp-${slug}-`) : filename; // setup guides name the agent packages
  }
  V.exportFile = async (button, params) => {
    const session = app.session;
    const currentSession = () => session === app.session && !app.expired && !app.tenantClosed;
    if (!session?.activeTenantId || !currentSession() || button.disabled || api.isSample()) return;
    button.disabled = true;
    let preview;
    try {
      if (params.kind === 'compliancePrint' || params.kind === 'historyPrint') {
        preview = V.reportPreview(V.ui.tenantName());
        if (!preview) return toast('Allow a new tab for Reports, then choose Print / PDF again.', { tone: 'error' });
      }
      const result = await api.call('tenantFile', { params });
      if (!currentSession()) return;
      if (preview) {
        preview.show(result.report, params.kind);
        preview = null;
      } else {
        const link = document.createElement('a');
        link.download = tenantFile(result.filename);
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
    const menu = el.closest('.connection-more[popover], #account-menu');
    if (menu?.matches(':popover-open')) {
      menu.hidePopover();
      const trigger = document.querySelector(`[popovertarget="${CSS.escape(menu.id)}"]`);
      trigger?.focus({ preventScroll: true });
      // The file button itself is hidden while the download runs.
      if (trigger && el.dataset.action === 'tenant-file') {
        trigger.setAttribute('aria-busy', 'true');
        return V.actions.run(el.dataset.action, el).finally(() => trigger.removeAttribute('aria-busy'));
      }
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
    const heading = 'The VERNIMP server did not answer';
    showGate(html`<div class="gate-panel" role="alert">
      <h1>${heading}</h1>
      <p>${error.message !== heading + '.' && error.message} Nothing was changed. The console will try again by itself, or you can try now.</p>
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

  // The window for the sign-in knows by this mark that it is no console. The mark belongs to that window alone, stays
  // while the directory has it, and decides only what is drawn: who is signed in is up to the server. It counts for one
  // return, so that a window that stays open is a console again after a reload.
  const SIGN_IN_WINDOW = 'vernimp-sign-in-window';
  function markSignInWindow(win) {
    try {
      win.sessionStorage.setItem(SIGN_IN_WINDOW, '1');
    } catch { /* no window, or no storage: it opens the console, as the link does */ }
  }
  function isSignInWindow() {
    try {
      const marked = sessionStorage.getItem(SIGN_IN_WINDOW) === '1';
      sessionStorage.removeItem(SIGN_IN_WINDOW);
      return marked;
    } catch {
      return false;
    }
  }
  /** What the window for the sign-in shows when the directory sends it back. The page that waits asks the server itself. */
  async function showSignedIn(problem) {
    const say = (heading, body) => showGate(html`<div class="gate-panel" id="signed-in"><h1>${heading}</h1>${body}</div>`);
    const close = (tone) => html`<button class="${tone}" type="button" data-action="close-window" ${tone && html`autofocus`}>Close</button>`;
    say('Signing in…', '');
    let failure = null;
    if (!problem) {
      try {
        await api.call('session');
      } catch (error) {
        failure = error;
      }
    }
    if (!problem && !failure) {
      say('You are signed in', html`<p>This window closes by itself.</p>`);
      return setTimeout(() => {
        window.close();
        // Still here a moment later: the browser does not let the page close it.
        setTimeout(() => say('You are signed in', html`<p>This window could not close itself. Close it and go on in the console.</p>${close('primary')}`), 500);
      }, 1200);
    }
    const options = await api.call('authOptions', { params: { problem, directory: '' } }).catch(() => null);
    const why = options?.problem?.message || (failure && failure.status !== 401 ? V.forms.explain(failure, { write: false }) : 'The sign-in was not completed.');
    say('Not signed in', html`<p id="sign-in-problem" role="alert">${why}</p><p>The console in the other window still waits.</p>
      <div class="actions">${options?.startUrl && html`<a class="button primary" href="${options.startUrl}" autofocus>Try again</a>`}${close(options?.startUrl ? '' : 'primary')}</div>`);
    const again = $('#signed-in a');
    if (again) again.onclick = () => markSignInWindow(window);
  }

  /**
   * A Microsoft user whose session ended signs in again in a window of its own, so that what was typed on
   * the page stays: this page waits until the server knows the session.
   */
  function signInInAWindow(url) {
    let win;
    const send = () => {
      const opened = window.open('', '_blank', 'popup,width=520,height=720');
      markSignInWindow(opened);
      if (!V.confirm.sendWindow(opened, url)) return false;
      win = opened;
      return true;
    };
    const sent = send();
    const status = $('#sign-in-wait');
    put(status, html`${sent ? 'A window has opened for the sign-in.' : 'Your browser did not open a window.'} This page waits and carries on by itself. <a href="${url}" target="_blank" rel="noopener">Open the sign-in page</a>`);
    // The link opens the same window again. Where the browser allows none, it stays a link.
    status.querySelector('a').onclick = (event) => { if (send()) event.preventDefault(); };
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
    const syncSource = () => {
      if (form.directory) $('#signin-directory-field', form).hidden = form.source?.value !== 'ldap';
    };
    if (form.source) form.source.onchange = () => {
      form.password.value = '';
      syncSource();
    };
    form.addEventListener('reset', () => setTimeout(syncSource));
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

  // The installer prints a link that carries the set-up token behind the "#". A browser sends that part to nobody.
  // It is read once and taken out of the address bar before anything is drawn or requested.
  const setupLink = { opened: false, token: '' };
  function takeSetupLink() {
    if (!location.hash.startsWith('#setup=')) return false;
    const given = new URLSearchParams(location.hash.slice(1));
    history.replaceState(null, '', location.pathname + location.search);
    Object.assign(setupLink, { opened: true, token: (given.get('setup') || '').trim() });
    return true;
  }

  const command = (...args) => V.trust.command(...args);
  const NEW_LINK = 'sudo /opt/vernimp/current/vernimp-installer setup-link';

  function showBootstrap() {
    clearTimeout(retryTimer);
    const linked = !!setupLink.token;
    // The server is prepared for tenants, and nobody may sign in before that is done. Only the server knows it.
    const preparing = app.preparingTenants;
    showGate(html`<div class="gate-panel" id="first-administrator">
      <h1>Create your administrator</h1>
      <p class="gate-lead">${preparing ? 'Choose a name and a password for the first account.' : 'Choose a name and a password. You are signed in right away, and the setup guide opens.'}</p>
      ${!linked && html`<p id="bootstrap-no-link">Open the link that the installation showed at its end, or copy the set-up token from it: the part after <code>#setup=</code>.</p>`}
      <div id="bootstrap-host"></div>
      <details class="gate-help" id="gate-renew"><summary>Link expired or lost?</summary>
        <p>A link works once, for two hours. Make a new one on the server, then open it:</p>
        ${command(NEW_LINK, 'the command for a new link')}
        <p class="hint">Installed by hand, without the installer? Stop the service, run the following as root, and start the service again.</p>
        ${command('/opt/vernimp/current/vernimpd init -config /etc/vernimp/vernimpd.json -new-token', 'the command for an installation by hand')}
      </details>
      <details class="gate-help" id="gate-ca"><summary>Did the browser show a certificate warning?</summary>
        <p>That is expected on a new server. It made its own certificate, and your browser does not know the CA that signed it yet.</p>
        <h2>Check that this is your server</h2>
        <p>Open the certificate from the warning or from the address bar. Compare its SHA-256 fingerprint with the one the installation showed at its end. If they differ, close this page. A page cannot prove this itself, so that value is not repeated here.</p>
        <h2>Make the warning go away</h2>
        <p>Trust the CA of this server on your computer. You can also wait: the setup guide offers a certificate from a CA that browsers already trust.</p>
        ${app.internalCaFingerprint && html`${V.trust.fingerprintLine(app.internalCaFingerprint)}
          <p><a class="button" id="gate-ca-download" href="/api/v1/internal-ca" download="vernimp-internal-ca.pem">Download the CA certificate</a></p>
          <p class="hint">On the server, the same certificate is in <code class="break">/etc/vernimp/internal-ca.pem</code>.</p>`}
        ${V.trust.steps()}
      </details>
    </div>`);
    V.forms.mount($('#bootstrap-host'), {
      id: 'bootstrap-form',
      submit: preparing ? 'Create the administrator' : 'Create and sign in',
      cancel: undefined,
      redrawOn: [],
      fields: [
        { name: 'token', label: 'Set-up token', type: 'secret', required: true, hint: 'It works once, for two hours.' },
        { name: 'username', label: 'User name', type: 'text', required: true, autocomplete: 'username', hint: 'Lower-case letters, digits, dots, hyphens and underscores.', validate: (v) => (/^[a-z0-9][a-z0-9._-]{0,63}$/.test(v) ? '' : 'Start with a–z or 0–9. Use only those characters, dots, hyphens and underscores, up to 64 characters.') },
        { name: 'password', label: 'Password', type: 'secret', required: true, hint: 'At least 12 characters. Keep it in a password manager: it cannot be shown later.', validate: (v) => (v.length >= 12 ? '' : 'Use at least 12 characters.') },
        { name: 'repeat', label: 'Password again', type: 'secret', required: true, validate: (v, all) => (v === all.password ? '' : 'The two passwords differ.') },
      ],
      async onSubmit(v) {
        try {
          await api.call('bootstrap', { body: { token: setupLink.token || v.token, username: v.username, password: v.password } });
          return { created: true };
        } catch (failure) {
          if (failure.unreachable) throw new api.ApiError('No answer from the server, so it is not known whether the administrator was created. Choose the button again: nothing is created twice.');
          if (failure.status !== 403) throw failure;
          // The server does not say why it refuses a token. Whether an administrator exists tells the cases apart.
          const health = await api.call('health').catch(() => null);
          if (health?.bootstrapRequired === false) return { created: false };
          setupLink.token = '';
          hideToken(false);
          $('#gate-renew').open = true;
          throw new api.ApiError('This set-up token is not valid any more. It was used, it expired, or a newer one replaced it. Nothing was created. Make a new link with the command below and open it.');
        }
      },
      async onSuccess({ created }, { username, password }) {
        Object.assign(setupLink, { opened: false, token: '' });
        app.bootstrapRequired = false;
        if (!created) return showSignIn({ username, source: 'local', message: 'This server already has an administrator, so nothing was created. If you just created it here, sign in with that name and password.' });
        if (preparing) return showPrepared();
        let session;
        try {
          session = await api.call('signIn', { body: { username, password } });
        } catch {
          return showSignIn({ username, source: 'local', message: 'The administrator was created. Sign in with it now.' });
        }
        await enter(session);
      },
    });
    // A token that came with the link needs no reading and no typing. Whether it is still valid says the server.
    function hideToken(yes) {
      $('#bootstrap-form [data-field="token"]').hidden = yes;
    }
    if (linked) $('#bootstrap-form-token').value = setupLink.token;
    hideToken(linked);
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
    $(linked ? '#bootstrap-form-username' : '#bootstrap-form input')?.focus();
  }

  function showPrepared() {
    showGate(html`<div class="gate-panel" id="tenant-preparation" role="status">
      <h1>The administrator was created</h1>
      <p>Do not sign in yet. This server is being prepared for several tenants, and that works only before anyone has signed in. Continue on the server with “Interactive Linux conversion” in the runbook.</p>
      <p>Not preparing tenants after all? Then you can <a href="#" data-action="reload-view">go to sign-in</a>.</p>
    </div>`);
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

  // Below 700px the header is one short bar: the brand, Search, Alerts and Menu. The account with the
  // appearance switch moves into the menu. Each element exists once and is moved, so
  // ids, radio groups and listeners stay as they are; DOM order follows the visual order for the keyboard.
  const narrowQuery = window.matchMedia('(max-width: 700px)');
  app.narrow = () => narrowQuery.matches;
  function placeHeaderParts() {
    const narrow = narrowQuery.matches;
    const actions = $('.header-actions');
    const account = $('#menu-account');
    const parts = [$('#find-task'), $('#open-alerts')];
    const menu = $('#account-menu');
    const accountParts = $('#account-parts');
    const open = menu.matches(':popover-open');
    const focused = document.activeElement;
    if (open && narrow) menu.hidePopover();
    if (narrow) {
      $('#nav-toggle').before(...parts);
      account.append(accountParts);
    } else {
      actions.before(parts[0]);
      actions.prepend(parts[1]);
      menu.append(accountParts);
    }
    account.hidden = !narrow;
    // Keep an active keyboard control visible when it moves between the header and menu.
    if (narrow && (open || account.contains(focused))) setMenu(true);
    if (!narrow) {
      closeMenu();
      if (focused === $('#nav-toggle')) {
        $('#account').focus({ preventScroll: true });
        return;
      }
      if (accountParts.contains(focused)) menu.showPopover();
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
    const name = V.ui.tenantName(id);
    const label = html`<strong><span>Tenant</span><bdi title="${name}">${name}</bdi></strong>`;
    const context = !id ? '' : session.tenantIds?.some((other) => other !== id)
      ? html`<button type="button" data-action="choose-tenant" aria-haspopup="dialog" aria-label="Switch tenant. Current tenant: ${name}">${label}<svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="m6 9 6 6 6-6" /></svg></button>`
      : label;
    put(node, V.ui.canManageTenants() && !sectionVisible(session.user.role, 'settings')
      ? html`${context}<a class="button" href="#settings/tenants">Manage tenants</a>` : context);
  }

  function closedTenants({ closedTenants: closed }) {
    if (!V.ui.canManageTenants() || !closed?.length) return '';
    return html`<div class="banner" id="closed-tenants" role="alert"><strong class="break">${closed.length === 1 ? html`${V.ui.tenantName(closed[0])} is closed` : `${closed.length} tenants are closed`}</strong>
      <span class="break">The other tenants keep working. <a href="#settings/tenants?status=closed">Show the reason</a></span></div>`;
  }

  /** Takes over new names, new tenants and closed ones while the page stays open. What the person may do is never changed here. */
  app.readTenants = readTenants;
  async function readTenants() {
    const session = app.session;
    if (!session?.activeTenantId || app.expired || app.mode === 'sample') return;
    let next;
    try {
      next = await api.call('session');
    } catch {
      return; // The page says it when the server does not answer.
    }
    if (session !== app.session || app.expired || next?.activeTenantId !== session.activeTenantId) return;
    const known = ({ tenants, tenantIds, closedTenants: closed }) => ({ tenants, tenantIds, closedTenants: closed });
    if (JSON.stringify(known(next)) === JSON.stringify(known(session))) return;
    Object.assign(session, known(next));
    tenantContext(session);
    windowTitle();
    $('#closed-tenants')?.remove();
    const banner = document.createElement('div');
    put(banner, closedTenants(session));
    if (banner.firstElementChild) $('#banners').prepend(banner.firstElementChild);
  }

  V.actions.register('choose-tenant', () => chooseTenant());
  app.chooseTenant = () => chooseTenant();
  app.enterTenant = (id, destination) => switchTenant(id, destination);
  /** Two clicks lead into another tenant: this list, and the name in it. `link` is an address that belongs to `linked`. */
  function chooseTenant(linked = '', link = '') {
    const session = app.session;
    if (!session?.activeTenantId || app.expired || $('#modal').open) return;
    const active = session.activeTenantId;
    if (!session.tenantIds?.some((id) => id !== active)) return;
    const live = () => session === app.session && !app.expired && $('#modal').open;
    const discards = html`${views[current.name]?.form && html`<p class="muted">What you entered on this page and did not save is lost.</p>`}`;
    if (linked) {
      const name = V.ui.tenantName(linked);
      const root = openModal(html`<form class="tenant-choice"><h2 class="break" id="modal-title">This link belongs to ${name}<span data-installation></span></h2>
        <p class="break">You are in ${V.ui.tenantName()}. Switch to ${name} to open it.</p>
        <div class="dialog-footer"><button type="button" data-action="cancel-editor">Cancel</button><button type="submit" class="primary">Switch and open</button></div></form>`);
      const form = $('form', root);
      form.onsubmit = (event) => {
        event.preventDefault();
        if (live() && form.isConnected) return switchTenant(linked, link);
      };
      $('button[type=submit]', form).focus();
      return;
    }
    const root = openModal(html`<section class="tenant-choice">
      <h2 id="modal-title">Switch tenant<span data-installation></span></h2>
      <input type="search" id="tenant-query" aria-label="Search tenants" aria-controls="tenant-options" placeholder="Search by name" autocomplete="off" spellcheck="false" maxlength="128" />
      <p class="visually-hidden" role="status" id="tenant-count"></p>
      <ul class="tenant-options" id="tenant-options"></ul>
      ${discards}
      ${V.ui.canManageTenants() && html`<p><a href="#settings/tenants">Manage tenants</a></p>`}
    </section>`);
    const query = $('#tenant-query', root);
    const options = $('#tenant-options', root);
    const words = new Intl.Collator('en-GB', { sensitivity: 'base', numeric: true });
    function show() {
      const wanted = query.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
      const found = session.tenantIds.map((id) => ({ id, name: V.ui.tenantName(id) }))
        .filter(({ id, name }) => wanted.every((word) => name.toLowerCase().includes(word) || (word.length > 5 && id.includes(word))))
        .sort((a, b) => words.compare(a.name, b.name));
      $('#tenant-count', root).textContent = `${found.length} of ${session.tenantIds.length} tenants`;
      put(options, found.length ? html`${found.map(({ id, name }) => {
        const note = id === active ? 'You are here' : session.closedTenants?.includes(id) ? 'Closed' : '';
        return html`<li><button type="button" data-tenant="${id}" ${id === active && html`aria-current="true"`} ${note && html`disabled`}><span class="break"><bdi>${name}</bdi></span>${note && html`<small>${note}</small>`}</button></li>`;
      })}` : html`<li class="muted">No tenant has this name.</li>`);
    }
    const stops = () => [...options.querySelectorAll('button:not(:disabled)')];
    query.oninput = show;
    options.onclick = ({ target }) => {
      const id = target.closest('[data-tenant]')?.dataset.tenant;
      if (id && live()) return switchTenant(id);
    };
    $('.tenant-choice', root).onkeydown = (event) => {
      if (event.isComposing || event.altKey || event.metaKey || event.ctrlKey) return;
      const buttons = stops();
      if (event.key === 'Enter' && event.target === query) {
        event.preventDefault();
        if (query.value.trim()) buttons[0]?.click();
      } else if (['ArrowDown', 'ArrowUp'].includes(event.key)) {
        event.preventDefault();
        const at = event.target === query ? -1 : buttons.indexOf(event.target);
        (buttons[event.key === 'ArrowDown' ? at + 1 : at === -1 ? buttons.length - 1 : at - 1] || query).focus();
      }
    };
    show();
    query.focus();
    // A tenant that was created or renamed meanwhile appears without a new sign-in.
    readTenants().then(() => { if (live() && query.isConnected && !options.contains(document.activeElement)) show(); });
  }

  // End the document, not just the route: editors, cached lookups, pending reads and
  // confirmation callbacks must never acquire the next tenant's authority.
  function retireTenant() {
    V.tables.closeDetail(false);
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
    for (const id of ['main', 'banners', 'tenant-context', 'page-back']) put($('#' + id), '');
    document.title = 'VERNIMP';
    history.replaceState(null, '', '#overview');
  }

  function tenantNotice(heading, detail) {
    if (!app.tenantClosed) retireTenant();
    showGate(html`<div class="gate-panel tenant-choice" role="alert"><h1 class="break">${heading}</h1><p>${detail}</p>
      <button class="primary" type="button" data-action="load-tenant" autofocus>Load current tenant</button></div>`);
  }
  // `destination` is an address that belongs to the new tenant. The new page checks it like any other link.
  function loadTenant(session, destination = '') {
    // The URL may have changed again while the switch was in flight.
    history.replaceState(null, '', session?.tenantDirectoryReadOnly === true ? '#certificates' : destination.startsWith('#') ? destination : '#overview');
    location.reload();
  }
  V.actions.register('load-tenant', () => loadTenant());
  api.on('tenantChanged', () => tenantNotice('The active tenant changed',
    'Another tab may have switched tenants. Load the current tenant to continue or switch back. Review the action again before submitting it.'));

  async function switchTenant(tenantId, destination = '') {
    const session = app.session;
    if (!session?.activeTenantId || app.expired || tenantId === session.activeTenantId || !session.tenantIds.includes(tenantId)) return;
    const from = V.ui.tenantName();
    const to = V.ui.tenantName(tenantId);
    const request = api.call('switchTenant', { body: { tenantId } });
    retireTenant();
    showGate(html`<div class="gate-panel" role="status"><h1 class="break">Opening ${to}…</h1></div>`);
    try {
      const next = await request;
      if (next?.activeTenantId !== tenantId || !next.csrfToken || next.csrfToken === session.csrfToken)
        return tenantNotice('Switch not confirmed', 'Load the current tenant to check which tenant is active.');
      loadTenant(session, destination);
    } catch (error) {
      if (error.code === 'tenant_changed') return; // already explained by the shared handler
      if (error.status === 401) return tenantNotice('Your session ended', 'Load the console and sign in again.');
      if (error.tenantClosed) return tenantNotice(`${to} is closed`, `${error.message} You are still in ${from}.`);
      if (error.outcomeUnknown) return tenantNotice('Switch not confirmed', 'Load the current tenant to check which tenant is active.');
      tenantNotice(`Could not open ${to}`, 'Load the current tenant to see which tenants you can still access.');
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
      closeModal();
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
    // The form that had the focus goes away. Without a new place, a keyboard starts at the top of the page.
    const fromGate = !$('#gate').hidden;
    hideGate();
    $('#shell').hidden = false;
    $('#open-alerts').hidden = !sectionVisible(session.user.role, 'alerts');
    const access = V.ui.accessWords(session.user);
    $('#operator').textContent = session.user.name;
    $('#operator').title = `Signed in as ${session.user.name}`; // a long name is cut with an ellipsis
    put($('#operator-access'), html`<span class="visually-hidden">Role: </span>${access.roleName}${access.source &&
      html`<span aria-hidden="true"> · </span><span class="visually-hidden">, signed in with </span>${access.source}`}`);
    $('#account').setAttribute('aria-label', `Account of ${session.user.name}, ${access.roleName}`);
    $('#operator-access').title = access.source ? `${access.roleName}, signed in with ${access.source}` : access.roleName;
    $('#mode-chip').hidden = app.mode !== 'sample';
    $('#sign-out').hidden = app.mode !== 'live';
    $('#change-password').hidden = app.mode !== 'live' || session.user.source !== 'local';
    // The role is said once, next to the name; the footer keeps the version.
    const who = app.mode === 'sample' ? 'Sample data' : `Version ${session.version || 'unknown'}`;
    $('#sidebar-status').textContent = who;
    $('#sidebar-status').title = who; // a long version string is cut with an ellipsis; the whole string is here
    $('.status-dot').classList.toggle('offline', app.mode === 'sample');
    if (publicDemo) {
      const { demoTag, demoCommit } = document.documentElement.dataset;
      put($('#banners'), html`<div class="banner">
        <span><strong>Public demo.</strong> All data is fictional and read-only. Nothing you press is sent.</span>
        <span id="demo-source">${demoTag ? html`Release <strong>${demoTag}</strong> · Commit <code title="${demoCommit}">${demoCommit.slice(0, 12)}</code>` : 'Local working tree build'}</span>
      </div>`);
    } else if (app.mode === 'sample')
      put($('#banners'), html`<div class="banner" role="status"><strong>Sample data.</strong> Nothing shown here is real and nothing you press is sent. <a href="${location.pathname}">Leave sample mode</a></div>`);
    else if (!resumed) put($('#banners'), closedTenants(session));
    if (resumed) {
      if ($('#modal-body').childElementCount) $('#modal').showModal();
      else $('#main').focus({ preventScroll: true });
      if (!views[current.name]?.form) await refresh({ force: true });
      return;
    }
    alertCount();
    await navigate({ focus: fromGate });
  }

  function signedOut(options) {
    V.tables.closeDetail(false);
    if (app.session?.activeTenantId) {
      retireTenant();
      return location.reload();
    }
    api.forgetSession();
    closeModal();
    V.ui.clearEditorDraft();
    app.session = null;
    put($('#main'), '');
    current.data = null;
    return showSignIn(options);
  }
  app.passwordChanged = (username) => signedOut({ username, source: 'local', message: 'Password changed. Sign in with your new password.' });

  function expire() {
    if (app.expired || $('#shell').hidden) return;
    V.tables.closeDetail(false);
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
    if (!V.sample) await new Promise((resolve, reject) => {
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

  function showLoadError() {
    const panel = $('#load-error');
    if (!panel.hidden) return;
    panel.hidden = false;
    panel.querySelector('button').addEventListener('click', () => location.reload());
  }

  async function start() {
    try {
      return await openConsole();
    } catch (error) {
      // The page would stay blank. The address keeps the setup link for the next try.
      if (!app.session) {
        if (setupLink.token) history.replaceState(null, '', location.pathname + location.search + '#setup=' + encodeURIComponent(setupLink.token));
        hideGate();
        showLoadError();
      }
      throw error;
    }
  }

  async function openConsole() {
    if (app.tenantClosed) return;
    clearTimeout(retryTimer);
    clearInterval(countdown);
    if (sampleRequested()) {
      try {
        return await enter(await loadSample());
      } catch (error) {
        if (publicDemo) return showGate(html`<div class="gate-panel" role="alert"><h1>The demo could not open</h1>
          <p>Its sample data did not load. Try again.</p><button class="primary" type="button" data-action="reload-view" autofocus>Try again</button></div>`);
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
    if (isSignInWindow()) return showSignedIn(problem);
    let health;
    try {
      health = await api.call('health');
      app.bootstrapRequired = typeof health?.bootstrapRequired === 'boolean' ? health.bootstrapRequired : undefined;
      app.preparingTenants = health?.preparingTenants === true;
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
        const used = setupLink.opened;
        Object.assign(setupLink, { opened: false, token: '' });
        return showSignIn({ problem, ...(used && { source: 'local', message: 'This server is already set up, so the link is not needed any more. Sign in with your administrator account.' }) });
      }
      if (error.unreachable) return showUnreachable(error);
      return showGate(html`<div class="gate-panel" role="alert"><h1>The console could not start</h1><p>${error.message}</p>
        <button class="primary" type="button" data-action="reload-view" autofocus>Try again</button></div>`);
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    if (!$('#load-error').hidden) return;
    // Without a theme the first script itself was missing, so its error listener never ran.
    if (!document.documentElement.dataset.theme) return showLoadError();
    $('.skip').addEventListener('click', (event) => {
      event.preventDefault(); // "#main" must not be read as a page address
      $('#main').focus();
    });
    $('.skip').hidden = false; // Before this, the link would replace a setup link in the address.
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
      const link = event.target.closest('a');
      if (link && V.model.canonicalHash(link.hash) === location.hash) {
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
      if (!$('#load-error').hidden) return; // Try again loads the page with the address as it is now.
      // The link can also be opened in the tab that already shows this page.
      if (takeSetupLink() && !app.session) return start();
      if (app.session && !$('#shell').hidden && !V.tables.entryHistory()) navigate({ focus: true });
      else if (!app.session && ($('#device-form') || requestHost()) && !app.bootstrapRequired) start();
    });
    setInterval(poll, 2000);
    // Keep the link intact if binding the controls fails. Consume it before the first request.
    takeSetupLink();
    start();
    app.started = true;
    if (location.protocol !== 'file:' && !publicDemo) {
      // A manifest cannot be fetched from disk, so it is only linked when served.
      const link = document.createElement('link');
      link.rel = 'manifest';
      link.href = '../brand/site.webmanifest';
      document.head.append(link);
    }
  });
})();
