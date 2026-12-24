// The one table with controls: search, filters, sortable headers and a choice of columns.
//
// A view describes its columns once and gets the markup. What is searched, filtered and sorted is part
// of the address, so a link and the back button show the same rows. Which columns are shown and the
// last sort are remembered per table and user in this browser. Nothing else is stored there.
//
// A list the server pages gets `remote`: then search, filters and order are the server's work over all
// rows, and this file only sends the question and shows how much of the answer is on the page.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, put, fit } = V.ui;
  const PAGE = 50;
  const FEW = 10; // A quiet table of so few rows is read at a glance. Its headings still sort.
  const DAY = 24 * 3600e3;
  const PERIODS = [['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days'], ['365', 'Last 12 months']];
  const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });
  const terms = (value) => String(value || '').trim().toLowerCase().split(/\s+/).filter(Boolean);

  // ---- typed order ----------------------------------------------------------------------------
  /** An address as one comparable string: IPv4 before IPv6, each in numeric order. Null when it is a name. */
  function addressKey(value) {
    const text = String(value).trim().replace(/^\[([^\]]*)\](?::\d+)?$/, '$1').split('%')[0].split('/')[0];
    const v4 = (part) => {
      const bytes = part.split('.');
      return bytes.length === 4 && bytes.every((b) => /^\d{1,3}$/.test(b) && Number(b) < 256)
        ? bytes.map((b) => Number(b).toString(16).padStart(2, '0')).join('') : null;
    };
    const plain = v4(text.replace(/^([\d.]+):\d+$/, '$1'));
    if (plain) return '4' + plain;
    if (!/^[0-9a-f:.]+$/i.test(text) || !text.includes(':')) return null;
    let source = text.toLowerCase();
    const tail = /^(.*:)([\d.]+)$/.exec(source);
    if (tail && tail[2].includes('.')) {
      const low = v4(tail[2]);
      if (!low) return null;
      source = tail[1] + low.slice(0, 4) + ':' + low.slice(4);
    }
    const halves = source.split('::');
    if (halves.length > 2) return null;
    const [head, rest] = halves.map((half) => (half ? half.split(':') : []));
    const missing = 8 - head.length - (rest?.length || 0);
    if (rest ? missing < 1 : missing !== 0) return null;
    const groups = [...head, ...Array(rest ? missing : 0).fill('0'), ...(rest || [])];
    return groups.every((g) => /^[0-9a-f]{1,4}$/.test(g)) ? '6' + groups.map((g) => g.padStart(4, '0')).join('') : null;
  }
  const missing = (value) => value === null || value === undefined || value === '' || Number.isNaN(value);
  const number = (value) => (missing(value) || !Number.isFinite(Number(value)) ? null : Number(value));
  const order = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  const TYPES = {
    text: { key: (v) => (missing(v) ? null : String(v)), compare: collator.compare, words: ['A to Z', 'Z to A'] },
    number: { key: number, compare: order, words: ['lowest first', 'highest first'] },
    // The value is a rank: the higher, the more it needs attention.
    severity: { key: number, compare: order, words: ['least urgent first', 'most urgent first'], first: 'desc' },
    date: { key: (v) => (missing(v) ? null : number(Date.parse(v))), compare: order, words: ['earliest first', 'latest first'], first: 'desc' },
    ip: { key: (v) => (missing(v) ? null : addressKey(v) || '~' + String(v)), words: ['ascending', 'descending'],
      compare: (a, b) => (a[0] === '~' && b[0] === '~' ? collator.compare(a, b) : order(a, b)) },
  };
  /** Sorts without changing `items`. Equal rows keep their order, and a missing value is last either way. */
  function sorted(items, column, direction) {
    const type = TYPES[column?.type || 'text'];
    if (!column?.value) return [...items];
    const sign = direction === 'desc' ? -1 : 1;
    return items.map((item, at) => ({ item, at, key: type.key(column.value(item)) }))
      .sort((a, b) => (a.key === null || b.key === null ? (a.key === null) - (b.key === null) : sign * type.compare(a.key, b.key)) || a.at - b.at)
      .map(({ item }) => item);
  }

  /** The rank of a chip's tone for a severity column. */
  const URGENCY = ['success', 'neutral', 'info', 'warning', 'error'];
  const urgency = (tone) => URGENCY.indexOf(tone);
  /** Columns and a filter that several lists share. */
  const environmentColumn = (more = {}) => ({ id: 'environment', label: 'Environment', fit: true, cell: (x) => V.ui.environment(x.environment),
    value: (x) => V.ui.ENVIRONMENTS[x.environment] || x.environment, ...more });
  const environmentFilter = { id: 'environment', label: 'Filter by environment', all: 'All environments', value: (x) => x.environment,
    words: (e) => V.ui.ENVIRONMENTS[e] || e };
  const plain = (id, label, value, more = {}) => ({ id, label, optional: true, value,
    cell: (x) => { const v = value(x); return missing(v) ? html`<span class="muted">—</span>` : html`<span class="break">${v}</span>`; }, ...more });
  const time = (id, label, value, none = 'Never', more = {}) => ({ id, label, optional: true, type: 'date', value, cell: (x) => V.ui.when(value(x), { none }), ...more });

  // ---- what the reader chose ------------------------------------------------------------------
  const store = () => {
    const session = V.app?.session;
    return session?.user?.id ? `vernimp-table:${session.activeTenantId || ''}:${session.user.id}:` : '';
  };
  function remembered(key) {
    try {
      const saved = JSON.parse(localStorage.getItem(store() + key));
      return saved && typeof saved === 'object' ? saved : {};
    } catch {
      return {}; // No storage, or not ours: the standard view.
    }
  }
  const unsaved = new Map(); // Holds the choice for this page when the browser keeps nothing.
  const preference = (key) => ({ ...remembered(key), ...unsaved.get(store() + key) });
  function remember(key, change) {
    if (!store()) return;
    const next = { ...preference(key), ...change };
    for (const name of Object.keys(next)) if (next[name] === undefined) delete next[name];
    try {
      if (Object.keys(next).length) localStorage.setItem(store() + key, JSON.stringify(next));
      else localStorage.removeItem(store() + key);
      unsaved.delete(store() + key);
    } catch {
      unsaved.set(store() + key, { columns: undefined, sort: undefined, ...next });
    }
  }

  const address = () => (typeof location === 'undefined' ? '' : location.hash || '');
  const named = (spec, name) => (spec.prefix ? `${spec.prefix}.${name}` : name);
  const sortable = (spec) => spec.columns.filter((c) => c.value || c.sort);
  function parseSort(spec, text) {
    const [, minus, id] = /^(-?)([\w.-]+)$/.exec(text || '') || [];
    return sortable(spec).some((c) => c.id === id) ? { by: id, direction: minus ? 'desc' : 'asc' } : null;
  }
  const sortText = ({ by, direction }) => (direction === 'desc' ? '-' : '') + by;

  // One record per table for as long as the page is open, so a redraw keeps what the address could not hold.
  const live = new Map();
  let visit;
  /** What this table asks for now: { q, sort: { by, direction }, filters: { name: value }, period, limit }. */
  function query(key, spec) {
    if (visit !== V.current?.token) {
      live.clear();
      visit = V.current?.token;
    }
    if (live.has(key)) return live.get(key);
    const text = address().split('?', 2)[1];
    const from = text ? new URLSearchParams(text) : null;
    const read = (name) => (from?.get(named(spec, name)) || '').slice(0, 256);
    // A link that says anything about the list means the standard order when it names none.
    const linked = ['q', 'sort', 'period', ...(spec.filters || []).map((f) => f.id)].some(read);
    const state = {
      q: read('q'),
      sort: parseSort(spec, read('sort')) || (!linked && parseSort(spec, preference(key).sort)) || parseSort(spec, spec.sort) || { by: '', direction: 'asc' },
      filters: Object.fromEntries((spec.filters || []).map((f) => [f.id, read(f.id)])),
      period: spec.period && PERIODS.some(([days]) => days === read('period')) ? read('period') : '',
      limit: spec.pageSize || PAGE,
    };
    live.set(key, state);
    return state;
  }
  const since = (state) => (state.period ? new Date(V.ui.clock.now() - Number(state.period) * DAY).toISOString() : '');

  /** Writes the state into the address without a step in the history: Back leaves the list, then returns to this view of it. */
  function writeAddress(state, spec) {
    if (typeof location === 'undefined' || typeof history === 'undefined') return;
    const [path, old] = address().split('?', 2);
    const next = new URLSearchParams(old || '');
    const set = (name, value) => (value ? next.set(named(spec, name), value) : next.delete(named(spec, name)));
    set('q', state.q.trim());
    for (const f of spec.filters || []) set(f.id, state.filters[f.id]);
    if (spec.period) set('period', state.period);
    set('sort', state.sort.by && sortText(state.sort) !== spec.sort ? sortText(state.sort) : '');
    const hash = path + (next.size ? '?' + next : '');
    if (hash === address() || !path) return;
    try {
      history.replaceState(null, '', hash);
      if (V.current) V.current.hash = address();
    } catch { /* A browser that limits address changes keeps the view for this visit. */ }
  }

  // ---- drawing --------------------------------------------------------------------------------
  const optionsOf = (filter, items) => {
    const given = typeof filter.options === 'function' ? filter.options(items) : filter.options;
    if (given) return given.map((o) => (Array.isArray(o) ? o : [o, o]));
    return [...new Set(items.map(filter.value).filter(Boolean))].sort(collator.compare).map((v) => [v, filter.words?.(v) || v]);
  };
  const shownColumns = (key, spec) => {
    const saved = preference(key).columns || {};
    return spec.columns.filter((c) => c.locked || (typeof saved[c.id] === 'boolean' ? saved[c.id] : !c.optional));
  };
  const choosable = (spec) => spec.columns.filter((c) => !c.locked);
  const directionWords = (column, direction) => (column.words || TYPES[column.type || 'text'].words)[direction === 'desc' ? 1 : 0];

  // IDs are random. Only a longer word is looked for in them, as on the server: "web 4" is not about an ID with a 4.
  const ID_PIECE = 6;
  const searchText = (values) => values.flat().filter((v) => !missing(v)).join('\n').toLowerCase();

  /** Whether there is anything to reset. */
  const changed = (state, spec) => !!(state.q || state.period || Object.values(state.filters).some(Boolean) || sortText(state.sort) !== (spec.sort || ''));

  /** How many filters are set, for the button that stands for them in a narrow window. */
  const narrowed = (state) => [state.period, ...Object.values(state.filters)].filter(Boolean).length;
  const scopeOf = (spec) => (spec.filters || []).find((f) => f.scope);
  /** How many rows one choice of the scope has within the search and the other filters. */
  const inScope = (items, spec, state, value) => select(items, spec, { ...state, sort: {}, filters: { ...state.filters, [scopeOf(spec).id]: value } }).length;

  function select(items, spec, state) {
    if (spec.remote) return items; // The server already did it, over all rows.
    const words = terms(state.q);
    const from = state.period ? V.ui.clock.now() - Number(state.period) * DAY : 0;
    const kept = items.filter((item) => {
      for (const f of spec.filters || []) {
        const wanted = state.filters[f.id];
        if (wanted && !(f.match ? f.match(item, wanted) : f.value(item) === wanted)) return false;
      }
      if (from && !(Date.parse(spec.period.value(item)) >= from)) return false;
      if (!words.length) return true;
      const text = searchText(spec.search(item));
      const ids = spec.ids ? searchText(spec.ids(item)) : '';
      return words.every((word) => text.includes(word) || (word.length >= ID_PIECE && ids.includes(word)));
    });
    return sorted(kept, spec.columns.find((c) => c.id === state.sort.by), state.sort.direction);
  }

  function result(key, items, spec) {
    const state = query(key, spec);
    const found = select(items, spec, state);
    const shown = spec.remote ? found : found.slice(0, state.limit);
    const matching = spec.remote ? spec.remote.total : found.length;
    const all = spec.remote ? spec.remote.all : items.length;
    const columns = shownColumns(key, spec);
    const by = spec.columns.find((c) => c.id === state.sort.by);
    const filtered = !!(state.q.trim() || state.period || Object.values(state.filters).some(Boolean));
    const some = shown.length < matching;
    const count = filtered
      ? `${some ? `${shown.length} of ` : ''}${matching} matching${all === undefined ? '' : `, ${all} in total`}`
      : some ? `${shown.length} of ${matching}` : `${matching} in total`;
    const caption = spec.caption + (by ? `, sorted by ${by.label.toLowerCase()}, ${directionWords(by, state.sort.direction)}` : '');
    const heads = columns.map((c) => {
      const can = c.value || c.sort;
      if (!can) return c.fit || !c.label ? fit(c.label) : c.label;
      const on = c.id === state.sort.by;
      return { label: c.label, fit: c.fit, sort: on ? (state.sort.direction === 'desc' ? 'descending' : 'ascending') : 'none',
        head: html`<button type="button" class="table-sort" id="${key}-sort-${c.id}" data-table-sort="${c.id}"
          >${c.label}<span class="table-sort-mark" aria-hidden="true">${on ? (state.sort.direction === 'desc' ? '↓' : '↑') : '↕'}</span></button>` };
    });
    return {
      count, filtered, remaining: matching - shown.length,
      body: shown.length && spec.layout ? spec.layout(shown, filtered) : shown.length ? V.ui.table(heads, shown.map((item) => columns.map((c) => c.cell(item))), caption)
        : html`<div class="empty table-empty"><strong>Nothing matches</strong>None of the ${all === undefined ? '' : all + ' '}${spec.noun || 'entries'} match the search and filters.</div>`,
    };
  }

  const isDefault = (key) => !Object.keys(preference(key).columns || {}).length;
  const columnsMenu = (key, spec) => {
    const shown = new Set(shownColumns(key, spec).map((c) => c.id));
    return choosable(spec).length > 0 && html`<button type="button" id="${key}-columns" popovertarget="${key}-columns-menu" aria-haspopup="dialog">Columns</button>
      <div id="${key}-columns-menu" class="connection-more table-columns" popover role="dialog" aria-label="Columns of ${spec.caption}">
        <fieldset><legend>Show columns</legend>${choosable(spec).map((c) => html`<label class="check"><input type="checkbox" id="${key}-column-${c.id}" data-table-column="${c.id}"
          ${shown.has(c.id) && html`checked`} /> <span>${c.label}</span></label>`)}</fieldset>
        <button type="button" data-table-columns-reset aria-disabled="${String(isDefault(key))}">Reset columns</button>
      </div>`;
  };

  /**
   * A table with controls.
   * @param {string} key  Names the table: its element ids and what the browser remembers.
   * @param {object[]} items  All rows, or with `remote` the rows the server returned.
   * @param {object} spec
   *   caption, noun (plural, for the empty state), placeholder,
   *   columns: [{ id, label, cell(item), value(item)?, sort?, type?, words?, optional?, locked?, fit? }]
   *     value makes a column sortable, sort does so for a remote table; optional columns start hidden; locked ones cannot be hidden,
   *   sort: 'column' or '-column', the standard order,
   *   search(item): the values the search reads, ids(item): identifiers it finds by six or more characters,
   *   filters: [{ id, label, all, value(item), options?, words?, match?, scope? }]. The one with `scope` is drawn as a
   *     bar above the list, each choice with its number of rows (not with `remote`: the page has only a part of them). The others say "All …"; with one value there is no choice,
   *   period: { label, value(item) },
   *   prefix: for a second table on one page, so both fit into the address,
   *   quiet: a list that is usually short gets search and filters only from `FEW` rows on,
   *   layout(items, filtered): draws the rows as something other than a table,
   *   remote: { total, all, load(): Promise<data>, spec(data): [items, spec] }.
   */
  function list(key, items, spec) {
    const state = query(key, spec);
    const choice = (id, label, options, value) => html`<select id="${key}-${id}" aria-label="${label}" aria-controls="${key}-rows">
      ${options.map(([v, text]) => html`<option value="${v}" ${v === value && html`selected`}>${text}</option>`)}</select>`;
    const orders = sortable(spec).flatMap((c) => (TYPES[c.type || 'text'].first === 'desc' ? ['desc', 'asc'] : ['asc', 'desc'])
      .map((direction) => [sortText({ by: c.id, direction }), `${c.label}, ${directionWords(c, direction)}`]));
    if (!parseSort(spec, spec.sort)) orders.unshift(['', 'Standard order']);
    // The controls are bound when the shell has put this markup into the page.
    pending.set(key, { items, spec });
    const { count, body, remaining, filtered } = result(key, items, spec);
    const active = narrowed(state);
    const choices = (f) => {
      const options = optionsOf(f, items), value = state.filters[f.id];
      // An applied filter stays visible even when nothing has that value any more.
      return value && !options.some(([v]) => v === value) ? [...options, [value, f.words?.(value) || value]] : options;
    };
    const scope = scopeOf(spec);
    return html`<div class="inventory-controls" ${spec.quiet && items.length <= FEW && !filtered && html`hidden`} role="group" aria-label="${spec.caption}: search, filters and columns" data-table="${key}">
      ${scope && html`<div class="table-scope"><div class="segmented" id="${key}-scope" role="group" aria-label="${scope.label}">${[['', scope.all], ...choices(scope)].map(([value, words]) => {
        const chosen = value === state.filters[scope.id];
        return html`<button type="button" id="${key}-scope-${value || 'all'}" data-table-scope="${value}" aria-pressed="${String(chosen)}" aria-controls="${key}-rows"
          ${!spec.remote && !chosen && value && !inScope(items, spec, { filters: {} }, value) && html`hidden`}>${words}${!spec.remote && html` <span>${inScope(items, spec, state, value)}</span>`}</button>`;
      })}</div></div>`}
      <input id="${key}-filter" type="search" aria-label="Search ${spec.caption.toLowerCase()}" placeholder="${spec.placeholder}"
        aria-controls="${key}-rows" autocomplete="off" spellcheck="false" maxlength="256" value="${state.q}" />
      <button type="button" class="table-narrow" id="${key}-narrow" aria-expanded="false" aria-controls="${key}-choices">Filter<span ${!active && html`hidden`}>${active}</span></button>
      <div class="table-choices" id="${key}-choices">
        ${(spec.filters || []).filter((f) => f !== scope).map((f) => {
          const options = choices(f), value = state.filters[f.id];
          return (value || options.length > 1) && choice(f.id, f.label, [['', f.all], ...options], value);
        })}
        ${spec.period && choice('period', spec.period.label, [['', 'All dates'], ...PERIODS], state.period)}
        <span class="table-order${spec.layout ? ' is-shown' : ''}">${choice('order', 'Sort by', orders, sortText(state.sort))}</span>
        ${columnsMenu(key, spec)}
        <button type="button" id="${key}-reset" ${!changed(state, spec) && html`hidden`}>Reset</button>
      </div>
      <span class="muted" role="status" aria-atomic="true" id="${key}-filter-count">${count}</span>
    </div>
    <p class="error-text table-error" role="alert" id="${key}-error" hidden></p>
    <div class="inventory-rows" id="${key}-rows">${body}</div>
    <button type="button" id="${key}-more" ${remaining <= 0 && html`hidden`}>Show more</button>`;
  }

  // ---- behaviour ------------------------------------------------------------------------------
  const pending = new Map();
  let questions = 0; // Changes when a server list is asked something new. A page read begun before is out of date.
  /** Called by the shell after each drawing of a page. */
  function bind(main) {
    for (const [key, given] of pending) {
      const root = main.querySelector(`[data-table="${key}"]`);
      if (root) attach(main, root, key, given);
    }
    pending.clear();
  }

  function attach(main, root, key, given) {
    let { items, spec } = given;
    const get = (name) => main.querySelector(`#${key}-${name}`);
    const input = get('filter');
    const rows = get('rows');
    const more = get('more');
    const error = get('error');
    const state = query(key, spec);
    // A link to a view of a list that is folded away opens it.
    const fold = root.closest('details');
    if (fold && (state.q || state.period || Object.values(state.filters).some(Boolean))) fold.open = true;
    writeAddress(state, spec); // A remembered order belongs in a link too.

    function update() {
      const { count, body, remaining } = result(key, items, spec);
      const focused = rows.contains(document.activeElement) ? document.activeElement.id : '';
      put(rows, body);
      if (focused) main.querySelector('#' + CSS.escape(focused))?.focus({ preventScroll: true });
      if (get('filter-count').textContent !== count) get('filter-count').textContent = count;
      more.hidden = remaining <= 0;
      get('order').value = sortText(state.sort);
      get('reset').hidden = !changed(state, spec);
      const badge = get('narrow').firstElementChild;
      badge.textContent = narrowed(state);
      badge.hidden = !narrowed(state);
      for (const part of scopes()) {
        part.setAttribute('aria-pressed', String(part.dataset.tableScope === state.filters[scopeOf(spec).id]));
        if (!spec.remote) part.lastElementChild.textContent = inScope(items, spec, state, part.dataset.tableScope);
      }
    }
    const scopes = () => root.querySelectorAll('[data-table-scope]');

    // Only the newest question may answer. An older answer, or one for a page that is gone, is dropped.
    let asked = 0;
    let timer = 0;
    async function ask(after) {
      clearTimeout(timer);
      const mine = ++asked;
      const token = V.current.token;
      const current = () => mine === asked && token === V.current.token && root.isConnected;
      rows.setAttribute('aria-busy', 'true');
      get('filter-count').textContent = 'Searching…';
      try {
        const data = await spec.remote.load();
        if (!current()) return;
        [items, spec] = spec.remote.spec(data);
        // The next automatic refresh compares with what the page shows now.
        Object.assign(V.current, { data, json: JSON.stringify(data) });
        error.hidden = true;
        update();
        after?.();
      } catch (failure) {
        if (!current() || failure.status === 401) return;
        // The rows on the page answer an older question. They must not pass for this one's result.
        put(rows, '');
        more.hidden = true;
        get('filter-count').textContent = '';
        put(error, html`The list could not be loaded. ${V.forms?.explain ? V.forms.explain(failure, { write: false }) : failure.message} <button type="button">Try again</button>`);
        error.hidden = false;
        error.querySelector('button').onclick = () => { input.focus(); ask(); };
      } finally {
        if (current()) rows.removeAttribute('aria-busy');
      }
    }
    function change({ typing = false } = {}) {
      state.limit = spec.pageSize || PAGE;
      writeAddress(state, spec);
      if (!spec.remote) return update();
      clearTimeout(timer);
      asked++; // What is on its way answers an older question.
      questions++;
      if (typing) timer = setTimeout(ask, 250);
      else ask();
    }
    function sortBy(sort) {
      state.sort = sort;
      remember(key, { sort: sortText(sort) === (spec.sort || '') ? undefined : sortText(sort) });
      change();
    }

    input.addEventListener('input', () => {
      if (state.q === input.value) return;
      state.q = input.value;
      change({ typing: true });
    });
    for (const f of spec.filters || []) get(f.id)?.addEventListener('change', (event) => {
      state.filters[f.id] = event.target.value;
      change();
    });
    for (const part of scopes()) part.addEventListener('click', () => {
      state.filters[scopeOf(spec).id] = part.dataset.tableScope;
      change();
    });
    get('narrow').addEventListener('click', () => get('narrow').setAttribute('aria-expanded', String(root.classList.toggle('is-open'))));
    get('period')?.addEventListener('change', (event) => {
      state.period = event.target.value;
      change();
    });
    get('order').addEventListener('change', (event) => sortBy(parseSort(spec, event.target.value) || { by: '', direction: 'asc' }));
    rows.addEventListener('click', (event) => {
      const id = event.target.closest('[data-table-sort]')?.dataset.tableSort;
      const column = id && spec.columns.find((c) => c.id === id);
      if (!column) return;
      const first = column.first || TYPES[column.type || 'text'].first || 'asc';
      sortBy({ by: id, direction: state.sort.by !== id ? first : state.sort.direction === 'asc' ? 'desc' : 'asc' });
    });
    get('reset').addEventListener('click', () => {
      input.value = state.q = '';
      state.period = '';
      if (get('period')) get('period').value = '';
      for (const f of spec.filters || []) { state.filters[f.id] = ''; if (get(f.id)) get(f.id).value = ''; }
      input.focus();
      sortBy(parseSort(spec, spec.sort) || { by: '', direction: 'asc' });
    });
    more.addEventListener('click', () => {
      const start = rows.querySelectorAll('tbody tr').length;
      const focus = () => {
        const next = rows.querySelectorAll('tbody tr')[start];
        if (!next) return input.focus();
        next.tabIndex = -1;
        (next.querySelector('a') || next).focus();
      };
      state.limit += spec.pageSize || PAGE;
      if (spec.remote) {
        questions++;
        return ask(focus);
      }
      update();
      focus();
    });

    const menu = get('columns-menu');
    menu?.addEventListener('change', (event) => {
      const id = event.target.dataset.tableColumn;
      const column = spec.columns.find((c) => c.id === id);
      if (!column) return;
      const columns = { ...preference(key).columns };
      if (event.target.checked === !column.optional) delete columns[id];
      else columns[id] = event.target.checked;
      remember(key, { columns: Object.keys(columns).length ? columns : undefined });
      menu.querySelector('[data-table-columns-reset]').setAttribute('aria-disabled', String(isDefault(key)));
      update();
    });
    menu?.querySelector('[data-table-columns-reset]').addEventListener('click', (event) => {
      remember(key, { columns: undefined });
      for (const box of menu.querySelectorAll('[data-table-column]')) box.checked = !spec.columns.find((c) => c.id === box.dataset.tableColumn).optional;
      event.currentTarget.setAttribute('aria-disabled', 'true');
      update();
    });
  }

  /** While the column menu is open, an automatic redraw would close it. */
  const menuOpen = () => !!window.CSS?.supports?.('selector(:popover-open)') && !!document.querySelector('#main .table-columns:popover-open');

  /**
   * The state as parameters of a server list (GET ...?q=&sort=&since=&limit=), without the empty ones.
   * `names` maps a filter of the table to the parameter of the route when they differ.
   */
  function params(key, spec, names = {}) {
    const state = query(key, spec);
    const out = { q: state.q.trim(), sort: sortText(state.sort), since: since(state) };
    for (const [id, value] of Object.entries(state.filters)) out[names[id] || id] = value;
    return Object.fromEntries(Object.entries(out).filter(([, value]) => value));
  }
  const MOST = 200; // rows of one server page
  /** Reads as many rows as the page shows, following the server's cursor. Returns { rows, total, ...first page }. */
  async function readPages(key, spec, read, field, names) {
    const wanted = query(key, spec).limit;
    const base = params(key, spec, names);
    let first = null;
    const rows = [];
    for (let after = ''; ;) {
      const page = await read({ ...base, limit: String(Math.min(MOST, wanted - rows.length)), ...(after && { after }) });
      first ??= page;
      rows.push(...page[field]);
      after = page.next;
      if (!after || rows.length >= wanted || !page[field].length) return { ...first, [field]: rows };
    }
  }

  V.tables = { list, bind, query, params, readPages, menuOpen, asked: () => questions, sorted, addressKey, urgency, environmentColumn, environmentFilter, plain, time, PERIODS };
})();
