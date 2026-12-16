// Local inventory controls and the read-only object results in Search.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, put, table, ENVIRONMENTS } = V.ui;
  const pageSize = 50;
  const preferences = new WeakMap(); // One set per sign-in, never browser storage.
  const bindings = new WeakMap(); // Only as long as the view's response is current.
  const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });
  const terms = value => value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const matches = (text, words) => words.every(word => text.includes(word));
  const distinct = values => [...new Set(values.filter(Boolean))].sort(collator.compare);
  const sortDate = value => {
    const time = Date.parse(value);
    return Number.isFinite(time) ? time : Infinity;
  };

  function inventory(key, items, { caption, columns, placeholder, describe, row, sorts = [], initial = 'Name A–Z', groups = [] }) {
    const records = items.map(item => {
      const { name, state, extra = [] } = describe(item);
      const environment = item.unassigned ? 'Unassigned' : item.environment;
      const text = [name, environment, state, ...extra].join(' ').toLowerCase();
      return { item, name, state, environment, text };
    });
    const orders = new Map([
      ['Name A–Z', (a, b) => collator.compare(a.name, b.name)],
      ['Name Z–A', (a, b) => collator.compare(b.name, a.name)],
      ['State', (a, b) => collator.compare(a.state, b.state)],
      ['Environment', (a, b) => collator.compare(a.environment, b.environment)],
      ...sorts.map(([label, compare]) => [label, (a, b) => compare(a.item, b.item)]),
    ]);
    const session = V.app.session;
    if (!preferences.has(session)) preferences.set(session, new Map());
    const recent = preferences.get(session);
    const defaults = { query: '', state: '', environment: '', order: initial, limit: pageSize };
    const filters = recent.get(key) || { ...defaults };
    recent.set(key, filters);
    const states = distinct(records.map(r => r.state));
    const groupFilters = new Map(groups);
    states.unshift(...groupFilters.keys());
    const environments = distinct(records.map(r => r.environment));
    // Keep an applied filter visible even when the last matching object changes state.
    if (filters.state && !states.includes(filters.state)) states.push(filters.state);
    if (filters.environment && !environments.includes(filters.environment)) environments.push(filters.environment);
    const select = (name, label, options) => html`<select id="${key}-${name}" aria-label="${label}" aria-controls="${key}-rows">
      ${options.map(([value, text]) => html`<option value="${value}" ${filters[name] === value && html`selected`}>${text}</option>`)}
    </select>`;

    function result() {
      const words = terms(filters.query);
      const selected = records.filter(record =>
        (!filters.environment || filters.environment === record.environment) &&
        (!filters.state || (groupFilters.get(filters.state)?.(record.item) ?? record.state === filters.state)) &&
        matches(record.text, words));
      const compare = orders.get(filters.order);
      selected.sort((a, b) => compare(a, b) || collator.compare(a.name, b.name));
      const shown = selected.slice(0, filters.limit);
      const count = shown.length === selected.length ? `${shown.length} of ${records.length}`
        : `Showing ${shown.length} of ${selected.length} matches · ${records.length} total`;
      return {
        count,
        body: shown.length ? table(columns, shown.map(r => row(r.item)), caption + ', sorted by ' + filters.order)
          : html`<p class="muted">No matches. Change the filters or choose Reset.</p>`,
        remaining: selected.length - shown.length,
      };
    }

    function bind(main) {
      const get = name => main.querySelector('#' + key + '-' + name);
      const input = get('filter');
      if (!input) return;
      const more = get('more');
      const body = get('rows');
      function update() {
        const { count, body: markup, remaining } = result();
        put(body, markup);
        get('filter-count').textContent = count;
        more.hidden = !remaining;
      }
      function change() {
        Object.assign(filters, { query: input.value, order: get('order').value, environment: get('environment').value,
          state: get('state').value, limit: pageSize });
        update();
      }
      input.addEventListener('input', change);
      for (const name of ['state', 'environment', 'order']) get(name).addEventListener('change', change);
      get('reset').addEventListener('click', () => {
        input.value = '';
        for (const name of ['state', 'environment', 'order']) get(name).value = defaults[name];
        change();
        input.focus();
      });
      more.addEventListener('click', () => {
        const start = filters.limit;
        filters.limit += pageSize;
        update();
        const first = body.querySelectorAll('tbody tr')[start];
        if (!first) return input.focus();
        first.tabIndex = -1;
        (first.querySelector('a') || first).focus();
      });
    }
    if (V.current?.data) bindings.set(V.current.data, bind);
    const { count, body, remaining } = result();
    return html`<div class="inventory-controls" role="group" aria-label="${caption} filters and order">
      <input id="${key}-filter" type="search" aria-label="Filter ${caption.toLowerCase()}" placeholder="${placeholder}"
        aria-controls="${key}-rows" autocomplete="off" spellcheck="false" maxlength="256" value="${filters.query}" />
      ${select('state', 'Filter by state', [['', 'All states'], ...states.map(s => [s, s])])}
      ${select('environment', 'Filter by environment', [['', 'All environments'], ...environments.map(e => [e, ENVIRONMENTS[e] || e])])}
      ${select('order', 'Sort by', [...orders.keys()].map(s => [s, s]))}
      <button type="button" id="${key}-reset">Reset</button>
      <span class="muted" role="status" aria-atomic="true" id="${key}-filter-count">${count}</span>
    </div>
    <div class="inventory-rows" id="${key}-rows">${body}</div>
    <button type="button" id="${key}-more" ${!remaining && html`hidden`}>Show more ${caption.toLowerCase()}</button>`;
  }

  // Read only ordinary list endpoints once per open finder. Never index arbitrary response
  // fields (configuration, history, keys, or diagnostics), or reuse a previous user's results.
  async function search(current, receive) {
    const scoped = V.ui.role() === 'scoped';
    if (!current() || (!scoped && !V.ui.may('read'))) return;
    if (scoped) {
      try {
        const { teams } = await V.teamAccess();
        if (!current() || !teams.length) return;
      } catch {
        if (current()) receive('team access', null);
        return;
      }
    }
    const publicAddress = value => /\.vernimp\.invalid(?::\d+)?$/i.test(value || '') ? 'Host agent' : value;
    const sources = [
      ['certificates', 'Certificate', '#certificates/', c => [c.name, ...c.names, c.caProfile]],
      ['consumers', 'Consumer', '#consumers/', c => [c.name, c.adapter, publicAddress(c.connection)]],
      ['hosts', 'Host', scoped ? '#hosts?host=' : '#hosts/', h => scoped ? [h.hostname] : [h.display_name || h.hostname, h.display_name && h.hostname, h.address]],
    ];
    if (!scoped) sources.push(['connectionProfiles', 'Connection', '#consumers/connections/', p => [p.name, p.adapter, publicAddress(p.host)]]);
    await Promise.all(sources.map(async ([endpoint, kind, path, fields]) => {
      let entries;
      try {
        const response = await V.api.call(endpoint);
        if (!current()) return;
        entries = response[endpoint].filter(item => item.id && !item.archived && !(kind === 'Host' && item.state === 'revoked')).map(item => {
          const [name, ...values] = fields(item);
          const details = [kind, item.unassigned ? 'Unassigned' : ENVIRONMENTS[item.environment], ...values].filter(Boolean);
          return { name, details, href: path + encodeURIComponent(item.id), text: [name, ...details].join(' ').toLowerCase() };
        });
      } catch {
        entries = null;
      }
      if (current()) receive(kind.toLowerCase() + 's', entries);
    }));
  }

  function finder(root, tasks) {
    const session = V.app.session;
    const input = root.querySelector('#task-query');
    const results = root.querySelector('#task-results');
    const status = root.querySelector('[role=status]');
    const role = V.ui.role();
    const current = () => input.isConnected && root.closest('dialog')?.open && V.app.session === session &&
      V.ui.role() === role && !V.app.expired;
    const groups = [];
    const failed = [];
    let started = false, loading = false;
    function filter(append = false) {
      const words = terms(input.value);
      if (words.length && !started) {
        started = loading = true;
        search(current, (kind, entries) => {
          if (entries) groups.push(entries);
          else failed.push(kind);
          filter(true);
        }).then(() => {
          loading = false;
          if (current()) filter(true);
        });
      }
      const visible = tasks.filter(([name, hint]) => matches((name + ' ' + hint).toLowerCase(), words));
      let clipped = false;
      if (words.length) for (const group of groups) {
        const found = group.filter(r => matches(r.text, words));
        found.sort((a, b) => Number(matches(b.name.toLowerCase(), words)) - Number(matches(a.name.toLowerCase(), words))
          || collator.compare(a.name, b.name));
        if (found.length > 10) clipped = true;
        for (const { name, details, href } of found.slice(0, 10)) {
          const matching = details.slice(2).find(value => words.some(word => value.toLowerCase().includes(word)));
          visible.push([name, [...details.slice(0, 2), matching || details[2]].filter(Boolean).join(' · '), href]);
        }
      }
      const summary = visible.length ? `${visible.length} ${visible.length === 1 ? 'result' : 'results'}`
        : loading ? 'No results yet.' : 'No results. Try another name.';
      status.textContent = [summary, clipped && 'Showing up to 10 per inventory. Refine your search.',
        words.length && loading && 'Searching inventories…',
        words.length && failed.length && `Could not load ${failed.join(', ')}. Reopen search to retry.`].filter(Boolean).join(' ');
      // Incoming groups only append. Keep the current link and keyboard focus intact.
      const offset = append ? results.children.length : 0;
      const links = visible.slice(offset).map(([label, hint, href]) => html`<li><a href="${href}"><strong>${label}</strong><span>${hint}</span></a></li>`);
      if (offset && !links.length) return;
      if (offset) {
        const batch = document.createElement('ul');
        put(batch, links);
        results.append(...batch.children);
      } else {
        put(results, links);
        results.scrollTop = 0;
      }
    }
    input.addEventListener('input', () => filter());
    filter();
  }

  V.inventory = { table: inventory, bind: (main, data) => bindings.get(data)?.(main), sortDate, finder };
})();
