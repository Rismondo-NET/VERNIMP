// Search across tasks, pages and the objects of the server.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, put, ENVIRONMENTS } = V.ui;
  const terms = value => value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const matches = (text, words) => words.every(word => text.includes(word));

  const plain = word => (word || '').replaceAll('_', ' ').replace(/^./, c => c.toUpperCase());
  // Kinds of GET /api/v1/search, in its order: heading, name in a sentence, address and the words that tell objects apart.
  const KINDS = {
    certificate: ['Certificates', r => `#certificates/${r.id}${r.version ? '?version=' + r.version.id : ''}`,
      r => [r.archived && 'Archived', r.version && `Version ${r.version.number} has this ${r.version.matched === 'serial' ? 'serial number' : 'fingerprint'}`, r.detail]],
    consumer: ['Consumers', r => `#consumers/${r.id}`],
    service: ['Services', r => `#consumers/${r.consumerId}?binding=${r.id}`],
    monitored_endpoint: ['Monitored endpoints', r => `#discovery/monitored-endpoints/${r.id}`],
    host: ['Hosts', r => (V.ui.role() === 'scoped' ? '#hosts?host=' : '#hosts/') + r.id],
    connection: ['Connections', r => `#consumers/connections/${r.id}`],
    request: ['Requests', () => '#requests', r => [plain(r.state), r.detail]],
    job: ['Jobs', r => `#jobs/${r.id}`, r => [V.jobWords(r.type), plain(r.state)]],
    alert: ['Open alerts', r => V.alertHref({ ...r, condition: r.type }), r => [plain(r.state), r.detail]],
    approval: ['Approvals', () => '#approvals', r => [V.approvals.ACTION_WORDS[r.type] || plain(r.type) + ' approval', plain(r.state), r.detail]],
    ca_profile: ['CA profiles', r => r.type === 'vernimp' ? `#settings/ca/vernimp/${r.id}` : `#settings/ca?profile=${r.id}`],
    dns_profile: ['DNS providers', r => `#settings/dns?profile=${r.id}`],
    team: ['Teams', () => '#settings/teams'],
    notification_channel: ['Notification channels', r => `#settings/notifications/${r.id}`],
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

    const row = (name, hint, href) => html`<li><a href="${href}"><strong>${name}</strong><span>${hint}</span></a></li>`;
    const object = (kind, r) => {
      const [, href, hints] = KINDS[kind];
      const safe = { ...r, ...Object.fromEntries(['id', 'consumerId'].filter(k => r[k]).map(k => [k, encodeURIComponent(r[k])])) };
      return row(r.name, [...(hints ? hints(r) : [r.detail]), r.environment && (ENVIRONMENTS[r.environment] || plain(r.environment))]
        .filter(Boolean).join(' · '), href(safe));
    };
    const heading = (id, name, total) => html`<h3 id="${id}">${name} <span>${total}</span></h3>`;
    const rest = (total, have) => total - have > NEXT ? `Show ${NEXT} more` : `Show all ${total}`;

    function pages() {
      const words = terms(input.value);
      const visible = tasks.filter(([name, hint]) => matches((name + ' ' + hint).toLowerCase(), words));
      put(local, !visible.length ? '' : html`<section aria-label="Tasks and pages">${words.length > 0 && heading('found-pages', 'Tasks and pages', visible.length)}
        <ul>${visible.map(([name, hint, href]) => row(name, hint, href))}</ul></section>`);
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
      let answer;
      try {
        answer = await V.api.call('search', { params: { q: query }, signal: controller.signal });
      } catch (error) {
        if (!live() || error.status === 401) return;
        request = null;
        found.inert = false;
        openFirst = false;
        put(found, '');
        retry.hidden = false;
        status.textContent = `${error.updateHold ? error.message : 'Certificates and other objects could not be searched.'} ${results(local.querySelectorAll('a').length)} in tasks and pages.`;
        return;
      }
      if (!live()) return;
      request = null;
      const groups = answer.groups.filter(g => KINDS[g.kind]);
      const asked = query;
      put(found, groups.map(({ kind, total, results: hits }) => html`<section aria-labelledby="found-${kind}" data-kind="${kind}" data-total="${total}">
        ${heading('found-' + kind, KINDS[kind][0], total)}<ul>${hits.map(r => object(kind, r))}</ul>
        ${hits.length < total && html`<button type="button" data-more>${rest(total, hits.length)}</button>`}</section>`));
      found.inert = false;
      for (const button of found.querySelectorAll('[data-more]')) button.addEventListener('click', () => more(button, asked));
      const pageCount = local.querySelectorAll('a').length;
      const shown = pageCount + groups.reduce((sum, g) => sum + g.total, 0);
      status.textContent = shown ? `${results(shown)}.`
        : `No results. Searched ${new Intl.ListFormat('en').format(['tasks', 'pages', ...named(answer.searched)])}.`;
      if (openFirst) root.querySelector('#task-results a')?.click();
      openFirst = false;
    }

    async function more(button, asked) {
      const section = button.closest('section');
      const list = section.querySelector('ul');
      const total = Number(section.dataset.total);
      const start = list.children.length;
      if (button.ariaBusy === 'true') return;
      button.ariaBusy = 'true';
      let group;
      try {
        const answer = await V.api.call('searchMore', { params: { q: asked, kind: section.dataset.kind, offset: String(start) } });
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
      put(batch, group.results.map(r => object(section.dataset.kind, r)));
      list.append(...batch.children);
      const have = list.children.length;
      button.ariaBusy = 'false';
      button.textContent = rest(group.total, have);
      button.hidden = have >= group.total || !group.results.length;
      status.textContent = `${have} of ${group.total} ${named([section.dataset.kind])[0]} shown.`;
      if (focused) (list.children[start]?.querySelector('a') || input).focus();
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
        const first = root.querySelector('#task-pages a') || !found.inert && found.querySelector('a');
        if (first) first.click();
        else openFirst = found.inert;
      },
      stops: () => [...root.querySelectorAll('#task-pages a, #task-objects:not([inert]) :is(a, button:not([hidden]))')],
    };
  }

  V.inventory = { finder };
})();
