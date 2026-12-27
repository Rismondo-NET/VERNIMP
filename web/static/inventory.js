// Search across tasks, pages and the objects of the server.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, put, ENVIRONMENTS, Markup, may } = V.ui;
  const terms = value => value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const matches = (text, words) => words.every(word => text.includes(word));

  const plain = word => (word || '').replaceAll('_', ' ').replace(/^./, c => c.toUpperCase());
  // Kinds of GET /api/v1/search, in its order: heading, name in a sentence, address and the words that tell objects apart.
  const KINDS = {
    certificate: ['Certificates', r => `#certificates/${r.id}${r.version ? '?version=' + r.version.id : ''}`,
      r => [r.archived && 'Archived', V.certificateLists[r.category], r.version && `Version ${r.version.number} has this ${r.version.matched === 'serial' ? 'serial number' : 'fingerprint'}${r.version.unreleased ? ', not released to the device' : ''}`, r.detail]],
    consumer: ['Systems', r => `#consumers/${r.id}`],
    service: ['Services', r => `#consumers/${r.consumerId}?binding=${r.id}`],
    monitored_endpoint: ['Watched services', r => `#discovery/monitored-endpoints/${r.id}`],
    host: ['Computers', r => (V.ui.role() === 'scoped' ? '#hosts?host=' : '#hosts/') + r.id],
    connection: ['Connections', r => `#consumers/connections/${r.id}`],
    request: ['Requests', () => '#requests', r => [plain(r.state), r.detail]],
    job: ['Jobs', r => `#jobs/${r.id}`, r => [V.jobWords(r.type), V.jobWords.state(r.state)]],
    alert: ['Open alerts', r => `#alerts?alert=${r.id}`, r => [plain(r.state), r.detail]],
    approval: ['Approvals', () => '#approvals', r => [V.approvals.ACTION_WORDS[r.type] || plain(r.type) + ' approval', plain(r.state), r.detail]],
    ca_profile: ['CA profiles', r => r.type === 'vernimp' ? `#settings/ca/vernimp/${r.id}` : `#settings/ca?profile=${r.id}`],
    dns_profile: ['DNS providers', r => `#settings/dns?profile=${r.id}`],
    team: ['Teams', () => '#settings/teams'],
    notification_channel: ['Notification channels', r => `#settings/notifications/${r.id}`],
  };
  // What a person can start for one found object. `href` opens a page that holds the form; `action` is the button that
  // opens the dialog, here or, with `href` too, on that page. Nothing runs from the search itself.
  const manages = () => may('manage') && !V.api.isSample();
  // `when` leaves out what the page of the object does not offer either: the server says how a certificate or credential came to be.
  const ACTIONS = {
    certificate: [{ name: r => `Renew ${r.name}…`, words: 'certificate reissue renewal', when: r => !r.archived && V.managesCertificate({ source: r.type }),
      href: r => `#certificates/${encodeURIComponent(r.id)}`, action: 'show-renewal' }],
    connection: [
      { name: r => `Replace the credential of ${r.name}…`, words: 'connection credentials token password secret api key change', when: r => r.type === 'supplied_secret',
        action: 'replace-connection', data: r => ({ id: r.id, name: r.name }) },
      { name: r => `Edit ${r.name}…`, words: 'change connection address', href: r => `#consumers/connections/${encodeURIComponent(r.id)}/edit` }],
    consumer: [{ name: r => `Add a certificate to ${r.name}…`, words: 'bind binding deliver secure', href: r => `#consumers/${encodeURIComponent(r.id)}/bind` }],
  };
  // "replace credential edge" finds no object. Without the words of an action, "edge" does.
  const VERBS = new Set('renew reissue renewal replace the credential credentials token password secret api key of change edit connection address add a binding bind to deliver secure certificate'.split(' '));
  const START = 'M5 12h14m-6-6 6 6-6 6';
  /** The menu's own icon for the page an address leads to. */
  const icon = href => {
    const entry = href && V.model.entryOf(href.slice(1).split(/[/?]/)[0]);
    const svg = entry && document.querySelector(`#main-navigation a[data-section="${CSS.escape(entry)}"] svg`);
    return svg ? new Markup(svg.outerHTML) : html`<svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="${START}" /></svg>`;
  };
  const named = kinds => kinds.map(kind => KINDS[kind]?.[0]).filter(Boolean)
    .map(name => /^(CA|DNS)/.test(name) ? name : name[0].toLowerCase() + name.slice(1));
  const NEXT = 50; // The most the server returns at once.

  // Tasks and pages are filtered here. Objects come from the server, which applies the rights of each list.
  function finder(root, tasks) {
    const session = V.app.session;
    const input = root.querySelector('#task-query');
    const status = root.querySelector('[role=status]');
    const local = root.querySelector('#task-pages');
    const found = root.querySelector('#task-objects');
    const retry = root.querySelector('#task-retry');
    const role = V.ui.role();
    const current = () => input.isConnected && root.closest('dialog')?.open && V.app.session === session &&
      V.ui.role() === role && !V.app.expired;
    let query = '', request = null, timer = 0, openFirst = false;

    const row = (name, hint, href) => html`<li><a href="${href}">${icon(href)}<strong>${name}</strong><span>${hint}</span></a></li>`;
    // The words that name an action choose among the actions. The other words have already found the object.
    const suits = (action, r, verbs) => matches(`${action.name(r)} ${action.words}`.toLowerCase(), verbs);
    const offered = (kind, r, verbs = []) => (manages() && ACTIONS[kind] || []).filter(a => (!a.when || a.when(r)) && suits(a, r, verbs))
      .map(a => start({ name: a.name(r), href: a.href?.(r), action: a.action, data: a.data?.(r) }));
    const start = ({ name, hint, href, action, data = {} }) => {
      const label = html`${icon('')}<strong>${name}</strong><span>${hint}</span>`;
      return href ? html`<li><a href="${href}" ${action && html`data-then="${action}"`}>${label}</a></li>`
        : html`<li><button type="button" data-start="${action}"${Object.entries(data).map(([key, value]) => html` data-${key}="${value}"`)}>${label}</button></li>`;
    };
    const object = (kind, r) => {
      const [, href, hints] = KINDS[kind];
      const safe = { ...r, ...Object.fromEntries(['id', 'consumerId'].filter(k => r[k]).map(k => [k, encodeURIComponent(r[k])])) };
      return row(r.name, [...(hints ? hints(r) : [r.detail]), r.environment && (ENVIRONMENTS[r.environment] || plain(r.environment))]
        .filter(Boolean).join(' · '), href(safe));
    };
    const heading = (id, name, total) => html`<h3 id="${id}">${name} <span>${total}</span></h3>`;
    const remaining = (total, have) => total - have > NEXT ? `Show ${NEXT} more` : `Show all ${total}`;

    function pages() {
      const words = terms(input.value);
      // Every setting has its place in the list only once something was typed. Before that, "Settings" leads to all of them.
      const visible = tasks.filter(({ group, name, hint }) => (words.length || group !== 'Settings') && matches(`${name} ${hint}`.toLowerCase(), words));
      // What was typed may be the name itself: "new certificate" is one, and also inside "renew its certificate".
      const inName = ({ name }) => matches(name.toLowerCase(), words);
      visible.sort((a, b) => inName(b) - inName(a));
      const groups = [...new Set(tasks.map(({ group }) => group))].map(group => [group, visible.filter(task => task.group === group)]).filter(([, found]) => found.length);
      put(local, groups.map(([group, found]) => html`<section aria-labelledby="found-${group}">${heading('found-' + group, group, found.length)}
        <ul>${found.map(task => task.group === 'Actions' ? start(task) : row(task.name, task.hint, task.href))}</ul></section>`));
      return visible.length;
    }

    const results = n => `${n} ${n === 1 ? 'result' : 'results'}`;
    function cancel() {
      clearTimeout(timer);
      request?.abort();
      request = null;
    }

    function change() {
      const next = input.value.trim();
      const pageCount = pages();
      root.querySelector('#task-results').scrollTop = 0;
      openFirst = false;
      if (next === query && next) return;
      query = next;
      cancel();
      retry.hidden = true;
      if ([...next].length < 2) {
        found.inert = false;
        put(found, '');
        status.textContent = next ? results(pageCount) + '. Type one more character to search objects.' : '';
        return;
      }
      // Until the answer is here the previous one stays readable but cannot be opened.
      found.inert = true;
      status.textContent = 'Searching…';
      timer = setTimeout(load, 200);
    }

    async function load() {
      const controller = request = new AbortController();
      const live = () => request === controller && current();
      const ask = q => V.api.call('search', { params: { q }, signal: controller.signal });
      const rest = terms(query).filter(word => !VERBS.has(word)).join(' ');
      let answer, onlyActions = false;
      try {
        answer = await ask(query);
        if (!answer.groups.length && manages() && [...rest].length > 1 && rest !== terms(query).join(' ')) {
          answer = { ...await ask(rest), searched: answer.searched };
          onlyActions = true;
        }
      } catch (error) {
        if (!live() || error.status === 401) return;
        request = null;
        found.inert = false;
        openFirst = false;
        put(found, '');
        retry.hidden = false;
        status.textContent = `${error.updateHold ? error.message : 'Certificates and other objects could not be searched.'} ${results(local.querySelectorAll('li').length)} in tasks and pages.`;
        return;
      }
      if (!live()) return;
      request = null;
      const verbs = onlyActions ? terms(query).filter(word => VERBS.has(word)) : null;
      const asked = verbs ? rest : query;
      const groups = answer.groups.filter(g => KINDS[g.kind]).map(g => ({ ...g, rows: g.results.flatMap(r => verbs ? offered(g.kind, r, verbs) : [object(g.kind, r)]) }))
        .filter(({ kind, total, results: hits, rows }) => !verbs || rows.length || hits.length < total && ACTIONS[kind]?.some(a => suits(a, { name: '' }, verbs)));
      // Without a word that names the action, only the one object found of its kind offers what can be done with it.
      const actions = verbs ? [] : groups.flatMap(({ kind, total, results: hits }) => total === 1 ? hits.flatMap(r => offered(kind, r)) : []);
      put(found, html`${groups.map(({ kind, total, results: hits, rows }) => html`<section aria-labelledby="found-${kind}" data-kind="${kind}" data-total="${total}" data-loaded="${hits.length}">
        ${verbs ? html`<h3 id="found-${kind}">Actions for ${named([kind])[0]}</h3>` : heading('found-' + kind, KINDS[kind][0], total)}<ul>${rows}</ul>
        ${hits.length < total && html`<button type="button" data-more>${verbs ? 'Show more' : remaining(total, hits.length)}</button>`}</section>`)}
        ${actions.length > 0 && html`<section aria-labelledby="found-actions">${heading('found-actions', 'Actions', actions.length)}<ul>${actions}</ul></section>`}`);
      found.inert = false;
      for (const button of found.querySelectorAll('[data-more]')) button.addEventListener('click', () => more(button, asked, verbs));
      const shown = local.querySelectorAll('li').length + groups.reduce((sum, g) => sum + g.total, 0);
      status.textContent = verbs && groups.length ? offeredSoFar() : shown ? `${results(shown)}.`
        : `No results. Searched ${new Intl.ListFormat('en').format(['tasks', 'pages', ...named(answer.searched)])}.`;
      if (openFirst) root.querySelector('#task-results :is(a, [data-start])')?.click();
      openFirst = false;
      // The first objects may all be ones without this action.
      for (const button of verbs ? found.querySelectorAll('ul:empty + [data-more]') : []) more(button, asked, verbs);
    }

    // How many of the objects still to come allow the action is known only when they are here.
    const offeredSoFar = () => {
      const n = root.querySelectorAll('#task-results li').length;
      return `${n ? results(n) : 'No results'}${found.querySelector('[data-more]:not([hidden])') ? ' so far' : ''}.`;
    };

    async function more(button, asked, verbs) {
      const section = button.closest('section');
      const list = section.querySelector('ul');
      const total = Number(section.dataset.total);
      const start = list.children.length, loaded = Number(section.dataset.loaded);
      if (button.ariaBusy === 'true') return;
      button.ariaBusy = 'true';
      let group;
      try {
        const answer = await V.api.call('searchMore', { params: { q: asked, kind: section.dataset.kind, offset: String(loaded) } });
        group = answer.groups[0] || { total, results: [] };
      } catch (error) {
        if (!section.isConnected || !current() || error.status === 401) return;
        button.ariaBusy = 'false';
        status.textContent = `More ${named([section.dataset.kind])[0]} could not be loaded. Try again.`;
        return;
      }
      if (!section.isConnected || !current()) return;
      const focused = document.activeElement === button;
      const batch = document.createElement('ul');
      put(batch, group.results.flatMap(r => verbs ? offered(section.dataset.kind, r, verbs) : [object(section.dataset.kind, r)]));
      list.append(...batch.children);
      const have = section.dataset.loaded = loaded + group.results.length;
      button.ariaBusy = 'false';
      if (!verbs) button.textContent = remaining(group.total, have);
      button.hidden = have >= group.total || !group.results.length;
      if (verbs && list.children.length === start && !button.hidden) return more(button, asked, verbs);
      if (!list.children.length) section.remove();
      status.textContent = verbs ? offeredSoFar() : `${have} of ${group.total} ${named([section.dataset.kind])[0]} shown.`;
      if (focused) (list.children[start]?.querySelector('a, button') || input).focus();
    }

    retry.addEventListener('click', () => {
      input.focus();
      retry.hidden = true;
      status.textContent = 'Searching…';
      load();
    });
    input.addEventListener('input', change);
    root.closest('dialog').addEventListener('close', cancel, { once: true });
    change();

    return {
      // Return opens the first result. While the answer is on its way, it waits for it.
      open() {
        const first = root.querySelector('#task-pages :is(a, button)') || !found.inert && found.querySelector('a, [data-start]');
        if (first) first.click();
        else openFirst = found.inert;
      },
      stops: () => [...root.querySelectorAll('#task-pages :is(a, button), #task-objects:not([inert]) :is(a, button:not([hidden]))')],
    };
  }

  V.inventory = { finder };
})();
