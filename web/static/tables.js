// The one table with controls: search, filters, sortable headers and a choice of columns.
//
// A view describes its columns once and gets the markup. What is searched, filtered and sorted is part
// of the address, so a link and the back button show the same rows. Which columns are shown, how wide they
// are and the last sort are remembered per table and user in this browser. Nothing else is stored there.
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
    const then = column.then || (() => '');
    return items.map((item, at) => ({ item, at, key: type.key(column.value(item)) }))
      .sort((a, b) => (a.key === null || b.key === null ? (a.key === null) - (b.key === null) : sign * (type.compare(a.key, b.key) || collator.compare(then(a.item) || '', then(b.item) || ''))) || a.at - b.at)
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
  /** The issuer of each row. `read(item)` is its full text, which orders issuers with the same short name. */
  const issuerColumn = (items, read, more = {}) => {
    const issuer = V.ui.issuers(items.map(read));
    return { id: 'issuer', label: 'Issuer', value: (x) => V.ui.issuerName(read(x)), then: read, cell: (x) => issuer(read(x)), ...more };
  };
  const time = (id, label, value, none = 'Never', more = {}) => ({ id, label, optional: true, type: 'date', value, cell: (x) => V.ui.when(value(x), { none }), ...more });

  // ---- what the reader chose ------------------------------------------------------------------
  const store = () => {
    const session = V.app?.session;
    return session?.user?.id ? `vernimp-table:${session.activeTenantId || ''}:${session.user.id}:` : '';
  };
  // A newer client owns its record. As with unavailable storage, keep our edits in this window only.
  const unsaved = new Map();
  function preference(key, change) {
    const id = store() + key;
    let saved = {}, writable = false;
    try {
      const text = localStorage.getItem(id);
      writable = true;
      const record = JSON.parse(text);
      if (record && typeof record === 'object' && !Array.isArray(record)) {
        if (record.version > 1) writable = false;
        else saved = record;
      }
    } catch { /* Missing or malformed preferences use defaults. */ }
    const current = unsaved.get(id) || saved;
    if (!change) return current;
    const next = { ...current, ...change };
    for (const name of Object.keys(next)) if (next[name] === undefined) delete next[name];
    if (writable) {
      try {
        if (Object.keys(next).length) localStorage.setItem(id, JSON.stringify(next));
        else localStorage.removeItem(id);
        unsaved.delete(id);
        return;
      } catch { /* No storage. */ }
    }
    unsaved.set(id, next);
  }
  const remember = (key, change) => { if (store()) preference(key, change); };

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

  // ---- column widths --------------------------------------------------------------------------
  // The browser divides the width by itself until somebody moves the edge of a heading. From then on each column has
  // a share of the box. Shares fit every window, and a hidden or an added column only makes the others give way.
  const STEP = 16;
  const WIDEST = 4; // The widest table, in boxes.
  const sum = (list) => list.reduce((a, b) => a + b, 0);
  /** `wanted` in proportion, together `total` wide, but none below its `least`. */
  function spread(wanted, least, total) {
    const held = new Set();
    for (;;) {
      const scale = (total - sum(least.filter((_, i) => held.has(i)))) / sum(wanted.filter((_, i) => !held.has(i)));
      const short = wanted.flatMap((w, i) => (!held.has(i) && w * scale < least[i] ? [i] : []));
      if (!short.length) return wanted.map((w, i) => (held.has(i) ? least[i] : w * scale));
      for (const i of short) held.add(i);
    }
  }
  /**
   * The widths after the right edge of column `at` moved by `by`. What the column gains comes from the ones after it, the
   * nearest first. The table gets wider than its box only when they have no more to give. What it loses goes to the next one.
   */
  function moveEdge(from, least, at, by, box) {
    const widths = [...from];
    const room = sum(from.map((w, i) => (i > at ? Math.max(0, w - least[i]) : 0))) + Math.max(0, WIDEST * box - sum(from));
    widths[at] = Math.min(Math.max(from[at] + by, least[at]), Math.max(box, from[at]), from[at] + room);
    let gain = widths[at] - from[at];
    if (gain < 0) widths[at + 1] += Math.max(0, -gain - Math.max(0, sum(from) - box));
    for (let i = at + 1; gain > 0 && i < widths.length; i++) {
      const given = Math.min(gain, Math.max(0, widths[i] - least[i]));
      widths[i] -= given;
      gain -= given;
    }
    return widths;
  }
  /**
   * What the browser remembers: { widths: { column: share of the box }, over }, where `over` is how much wider than necessary
   * the person made the table, in boxes. This is the only place that reads it. Anything unsound counts as not stored.
   */
  function keptWidths(key) {
    const { widths, over = 0 } = preference(key);
    const sound = (n, least, most) => typeof n === 'number' && n >= least && n <= most;
    return widths && typeof widths === 'object' && !Array.isArray(widths) && Object.values(widths).every((w) => sound(w, 0.001, WIDEST)) && sound(over, 0, WIDEST - 1)
      ? { widths, over } : { widths: {}, over: 0 };
  }
  const rootFont = () => parseFloat(getComputedStyle(document.documentElement).fontSize);
  /** The table in `rows` with the least and the natural width of each column, or null where it is not drawn as a table. */
  function gauge(rows) {
    const wrap = rows.querySelector('.table-wrap'), table = wrap?.firstElementChild;
    if (!table || !wrap.clientWidth || getComputedStyle(table).display !== 'table') return null;
    const heads = [...table.tHead.rows[0].cells];
    const widths = () => heads.map((head) => head.getBoundingClientRect().width);
    const now = widths(), sized = table.classList.contains('is-sized'), before = heads.map((head) => head.style.width), left = wrap.scrollLeft;
    const measured = (wraps, width) => {
      table.classList.toggle('is-sized', wraps);
      Object.assign(table.style, { tableLayout: 'auto', width });
      return widths();
    };
    // The box keeps its height meanwhile, so the page does not scroll.
    wrap.style.height = wrap.offsetHeight + 'px';
    for (const head of heads) head.style.width = '';
    const line = measured(false, '1px'), least = measured(true, '1px'), natural = measured(true, 'max-content').map(Math.ceil);
    Object.assign(table.style, { tableLayout: '', width: '' });
    table.classList.toggle('is-sized', sized);
    heads.forEach((head, i) => { head.style.width = before[i]; });
    wrap.style.height = '';
    wrap.scrollLeft = left;
    // A date or a state stays on one line. Only a long one may be wrapped by a narrow column.
    const font = rootFont(), most = 10 * font;
    const named = heads.flatMap((head, i) => (head.textContent ? [i] : [])), pick = (list) => named.map((i) => list[i]);
    const end = sum(natural.filter((_, i) => !named.includes(i)));
    return { table, heads, named, natural, end, font, box: Math.floor(wrap.getBoundingClientRect().width) - end, now: pick(now),
      least: pick(least.map((w, i) => Math.max(w, Math.min(line[i], most)))), wide: pick(natural) };
  }
  function tell(edge, least, now, most) {
    if (!edge) return;
    edge.setAttribute('aria-valuemin', least);
    edge.setAttribute('aria-valuemax', most);
    edge.setAttribute('aria-valuenow', now);
    edge.setAttribute('aria-valuetext', `${now} pixels`);
  }
  /** Tells a screen reader the width at each edge and how far the edge can move. */
  function say({ heads, named, least, box, inventory }, widths) {
    const lowest = widths.map((w, i) => Math.min(w, least[i]));
    widths.forEach((width, i) => {
      const end = (by) => Math.round(moveEdge(widths, lowest, i, by, box)[i]);
      const max = inventory ? Math.round(box - sum(widths.slice(0, i)) - sum(least.slice(i + 1))) : end(Infinity);
      tell(heads[named[i]].querySelector('[data-table-width]'), end(-Infinity), Math.round(width), max);
    });
  }
  function setWidths(g, widths) {
    const { table, heads, named, natural, end } = g;
    const total = sum(widths) + end;
    heads.forEach((head, i) => {
      const width = named.includes(i) ? widths[named.indexOf(i)] : natural[i];
      // The box can shrink before ResizeObserver delivers its next measurement.
      head.style.width = g.inventory ? (100 * width / total) + '%' : width + 'px';
    });
    table.style.setProperty('--table-width', total + 'px');
    table.classList.add('is-sized');
    say(g, widths);
  }
  const labelled = (key, spec) => shownColumns(key, spec).filter((c) => c.label);
  const measuredIds = (key, spec, g) => (g.ids || labelled(key, spec).map((c) => c.id)).slice(0, g.named.length);
  /** The remembered widths in the box of `g`. The columns that are shown share it out; it gets wider only for `over` or their least widths. */
  function arranged(key, spec, g) {
    const kept = keptWidths(key), columns = measuredIds(key, spec, g);
    const shares = columns.map((id) => kept.widths[id] || 0);
    const over = g.inventory ? 0 : Math.min(kept.over, Math.max(0, sum(shares) - 1)); // Less when a column of the wide table is hidden.
    const wanted = shares.map((s, i) => s * g.box || Math.min(g.wide[i], g.inventory ? g.box * (i ? 0.3 : 0.5) : g.box / columns.length));
    return { over, widths: spread(wanted, g.least, Math.max(g.box, sum(g.least)) + over * g.box) };
  }
  // Move the original controls, including their listeners, between the cell and the name.
  function foldFields(row, keep, total) {
    const name = row.cells[0];
    for (let i = total - 1; i >= 1; i--) {
      const cell = row.cells[i];
      if (cell.hidden === (i >= keep)) continue;
      cell.hidden = i >= keep;
      if (cell.hidden) {
        const field = document.createElement('div');
        field.className = 'inventory-field';
        field.dataset.column = i;
        const label = document.createElement('span');
        label.textContent = cell.dataset.label;
        const value = document.createElement('div');
        value.append(...cell.childNodes);
        field.append(label, value);
        name.insertBefore(field, name.querySelector('.inventory-field'));
      } else {
        const field = name.querySelector(`[data-column="${i}"]`);
        cell.append(...field.lastChild.childNodes);
        field.remove();
      }
    }
  }

  // Explicit Fit includes later batches. Only copy the requested column, preserving its edge padding.
  function fitWidth(g) {
    const probe = document.createElement('div'), copy = g.table.cloneNode(false);
    probe.className = 'inventory-probe';
    copy.classList.remove('is-sized');
    copy.style.width = 'max-content';
    const body = copy.createTBody();
    for (const row of g.table.tBodies[0].rows) {
      const cell = row.cells[g.at].cloneNode(true), line = body.insertRow();
      if (g.at) line.insertCell();
      else for (const field of cell.querySelectorAll('.inventory-field')) field.remove();
      line.append(cell);
      line.insertCell();
    }
    probe.append(copy);
    g.table.parentElement.after(probe);
    const width = body.rows[0].cells[g.at ? 1 : 0].getBoundingClientRect().width;
    probe.remove();
    return Math.max(g.wide[g.at], Math.ceil(width));
  }

  // Measure only the first few rows, once per drawing and font size. The real table stays in place.
  const samples = new WeakMap();
  function inventoryWidths(key, spec, rows, table) {
    const wrap = table.parentElement;
    if (!wrap.clientWidth) return null;
    const heads = [...table.tHead.rows[0].cells], ids = heads.map((head) => head.dataset.inventoryColumn).filter(Boolean);
    const total = ids.length;
    let sample = samples.get(table);
    if (sample?.font !== rootFont()) {
      const probe = document.createElement('div'), copy = table.cloneNode(false);
      probe.className = 'inventory-probe';
      probe.append(wrap.cloneNode(false));
      probe.firstChild.append(copy);
      copy.append(table.tHead.cloneNode(true));
      for (const head of copy.tHead.rows[0].cells) head.hidden = false;
      const body = copy.createTBody(), source = table.tBodies[0].rows;
      for (let i = 0; i < Math.min(12, source.length); i++) {
        const row = source[i].cloneNode(true);
        foldFields(row, total, total);
        body.append(row);
      }
      rows.append(probe);
      const { named, natural, end, font, least, wide } = gauge(probe);
      probe.remove();
      sample = { named, natural, end, font, wide, least: least.map((w, i) => Math.max(w, font * (i ? 7 : 13))) };
      samples.set(table, sample);
    }
    const box = Math.max(1, wrap.clientWidth - sample.end);
    let keep = total;
    while (keep > 1 && sum(sample.least.slice(0, keep)) > box) keep--;
    if (sample.keep !== keep) {
      heads.forEach((head, i) => {
        head.hidden = i >= keep && i < total;
        const edge = head.querySelector('.table-edge');
        if (edge) edge.hidden = i >= keep - 1;
      });
      const focused = document.activeElement;
      for (const row of table.tBodies[0].rows) foldFields(row, keep, total);
      if (table.contains(focused) && document.activeElement !== focused) focused.focus({ preventScroll: true });
      sample.keep = keep;
    }
    const state = query(key, spec);
    state.showOrder = keep < total || (!!state.sort.by && !ids.includes(state.sort.by));
    rows.parentElement.querySelector('.inventory-active select').hidden = !state.showOrder;
    const g = { inventory: true, table, heads, box, total, ids, font: sample.font, natural: sample.natural, end: sample.end,
      named: sample.named.slice(0, keep), least: sample.least.slice(0, keep), wide: sample.wide.slice(0, keep) };
    g.least[0] = Math.min(box, g.least[0]);
    setWidths(g, g.now = arranged(key, spec, g).widths);
    return g;
  }

  /**
   * Gives the table on the page the remembered widths and returns what was measured for them. Without any, the browser divides
   * the width and nothing is measured: that takes a second at thousands of rows, and only an edge that is used needs it.
   */
  function drawWidths(key, spec, rows) {
    const table = rows.querySelector('table');
    if (!table) {
      if (spec.inventory) rows.parentElement.querySelector('.inventory-active select').hidden = !query(key, spec).sort.by;
      return null;
    }
    if (spec.inventory) {
      rows.style.setProperty('--inventory-row', rowHeight(key) + 'px');
      return inventoryWidths(key, spec, rows, table);
    }
    const { widths } = keptWidths(key), sized = labelled(key, spec).some((c) => widths[c.id]);
    if (!sized) {
      table.classList.remove('is-sized');
      const heads = [...table.tHead.rows[0].cells];
      for (const head of heads) head.style.width = '';
      const now = heads.map((head) => Math.round(head.getBoundingClientRect().width));
      heads.forEach((head, i) => tell(head.querySelector('[data-table-width]'), 0, now[i], sum(now)));
      return null;
    }
    const g = gauge(rows);
    if (g) setWidths(g, g.now = arranged(key, spec, g).widths);
    return g;
  }

  // The edge of a heading that is being moved: { edge, rows, store, stop, x, g?, widths?, resized? }.
  let drag = null;
  function endDrag() {
    drag?.stop.abort();
    drag?.edge.classList.remove('is-moving');
    drag = null;
  }
  /** The drag, as long as its heading is on the page and the same person works in the same tenant. */
  function dragging() {
    if (drag && !(drag.edge.isConnected && drag.store === store())) endDrag();
    return drag;
  }

  // ---- drawing --------------------------------------------------------------------------------
  const optionsOf = (filter, items) => {
    const given = typeof filter.options === 'function' ? filter.options(items) : filter.options;
    if (given) return given.map((o) => (Array.isArray(o) ? o : [o, o]));
    return [...new Set(items.map(filter.value).filter(Boolean))].sort(collator.compare).map((v) => [v, filter.words?.(v) || v]);
  };
  const shownColumns = (key, spec) => {
    const { columns: saved, order } = preference(key);
    const shown = spec.columns.filter((c) => c.locked || (typeof saved?.[c.id] === 'boolean' ? saved[c.id] : !c.optional));
    if (!spec.inventory || !Array.isArray(order)) return shown;
    const rank = (c) => c.locked ? (c.label ? -1 : Infinity) : order.includes(c.id) ? order.indexOf(c.id) : order.length;
    return shown.sort((a, b) => rank(a) - rank(b));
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

  function result(key, items, spec, start = 0) {
    const state = query(key, spec);
    const found = select(items, spec, state);
    const shown = spec.remote ? found : found.slice(0, state.limit);
    const matching = spec.remote ? spec.remote.total : found.length;
    const all = spec.remote ? spec.remote.all : items.length;
    const columns = shownColumns(key, spec);
    const by = spec.columns.find((c) => c.id === state.sort.by);
    const filtered = !!(state.q.trim() || state.period || Object.values(state.filters).some(Boolean));
    const some = shown.length < matching;
    const count = spec.remote?.unstable ? `${shown.length} shown. Results changed.` : filtered
      ? `${some ? `${shown.length} of ` : ''}${matching} matching${all === undefined ? '' : `, ${all} in total`}`
      : some ? `${shown.length} of ${matching}` : `${matching} in total`;
    const caption = spec.caption + (by ? `, sorted by ${by.label.toLowerCase()}, ${directionWords(by, state.sort.direction)}` : '');
    // The last heading has no edge to move: that column takes what the others leave.
    const last = columns.findLast((c) => c.label);
    const heads = columns.map((c) => {
      if (!c.label) return fit('');
      const edge = c !== last && html`<span class="table-edge" id="${key}-width-${c.id}" data-table-width="${c.id}" role="separator" tabindex="0" aria-orientation="vertical"
        aria-label="Width of ${c.label}" title="Drag or use the arrow keys. Double-click or Enter fits the content."></span>`;
      if (!c.value && !c.sort) return { id: c.id, label: c.label, fit: c.fit, head: c.label, edge };
      const on = c.id === state.sort.by;
      return { id: c.id, label: c.label, fit: c.fit, edge, sort: on ? (state.sort.direction === 'desc' ? 'descending' : 'ascending') : 'none',
        head: html`<button type="button" class="table-sort" id="${key}-sort-${c.id}" data-table-sort="${c.id}"
          >${c.label}<span class="table-sort-mark" aria-hidden="true">${on ? (state.sort.direction === 'desc' ? '↓' : '↑') : '↕'}</span></button>` };
    });
    const cells = !spec.layout && (start ? shown.slice(start) : shown).map((item) => columns.map((c) => c.cell(item)));
    return {
      count, filtered, remaining: matching - shown.length,
      body: start ? V.ui.tableRows(heads, cells) : shown.length && spec.layout ? spec.layout(shown, filtered) : shown.length ? V.ui.table(heads, cells, caption, spec.inventory)
        : spec.remote?.unstable ? html`<div class="empty table-empty">Refresh to see the latest results.</div>`
        : html`<div class="empty table-empty"><strong>Nothing matches</strong>None of the ${all === undefined ? '' : all + ' '}${spec.noun || 'entries'} match the search and filters.</div>`,
      elsewhere: spec.elsewhere && state.q.trim() ? spec.elsewhere(state.q.trim()) : '',
    };
  }

  function fields(spec, items) {
    const filters = (spec.filters || []).filter((f) => !f.scope).map((f) => ({ ...f, options: optionsOf(f, items) }));
    if (spec.period) filters.push({ id: 'period', label: spec.period.label, options: PERIODS });
    return filters;
  }
  const fieldLabel = (f) => f.label.replace(/^Filter by /, '').replace(/^./, (c) => c.toUpperCase());
  function activeFilters(key, spec, items, state) {
    const filters = fields(spec, items);
    const scope = scopeOf(spec);
    if (scope && state.filters[scope.id] && !optionsOf(scope, items).some(([id]) => id === state.filters[scope.id]))
      filters.unshift({ ...scope, label: 'Category', options: [] });
    const active = filters.flatMap((f) => {
      const value = f.id === 'period' ? state.period : state.filters[f.id];
      if (!value) return [];
      const words = f.options.find(([id]) => id === value)?.[1] || f.words?.(value) || value;
      return [html`<button type="button" id="${key}-remove-${f.id}" data-remove-filter="${f.id}" aria-label="Remove ${fieldLabel(f)}: ${words}">${fieldLabel(f)}: ${words} <span aria-hidden="true">×</span></button>`];
    });
    return html`${active}${active.length > 1 && html`<button type="button" id="${key}-clear" data-remove-filter="">Clear all</button>`}`;
  }

  // Entry links keep the list address intact. Only a deliberate opening adds a history entry.
  let detail;
  function entryAddress(hash, id) {
    const [path, query] = hash.split('?'), params = new URLSearchParams(query);
    if (id) params.set('entry', id);
    else params.delete('entry');
    return path + (params.size ? '?' + params : '');
  }
  const entryId = (hash) => new URLSearchParams(hash.split('?')[1]).get('entry');
  function setEntry(id, push = false) {
    const hash = entryAddress(location.hash, id);
    history[push ? 'pushState' : 'replaceState'](push ? { entryFromList: true } : id ? history.state : null, '', hash);
    V.current.hash = location.hash;
  }
  const entryLink = (id) => document.querySelector(`#main .inventory [data-entry="${CSS.escape(id)}"]`);
  function closeDetail(restore = true) {
    const d = detail;
    if (!d) return;
    detail = null;
    d.detach();
    if (d.root.isConnected) V.ui.closeModal();
    if (V.current.token !== d.token) return;
    let back = false;
    if (entryId(location.hash)) {
      back = restore && !!history.state?.entryFromList;
      if (back) history.back();
      else setEntry('');
    }
    if (!restore || V.app.expired || d.owner !== store()) return;
    const position = Math.min(d.lastIndex, d.matches.length - 1);
    if (position >= 0 && !entryLink(d.id)) inventories.get(document.getElementById(d.key + '-columns'))?.reveal(position);
    const list = document.getElementById(d.key + '-rows');
    const target = entryLink(d.id) || list?.querySelectorAll('[data-entry]')[position]
      || document.querySelector('#main .inventory input[type=search]') || document.getElementById('main');
    const fold = target.closest('details');
    if (fold) fold.open = true;
    const show = () => {
      const rect = target.getBoundingClientRect();
      if (rect.bottom < 48 || rect.top >= innerHeight) target.scrollIntoView({ block: 'center' });
    };
    target.focus({ preventScroll: true });
    show();
    // Going back restores the scroll position the list had when the first entry was opened.
    if (back) window.addEventListener('hashchange', () => requestAnimationFrame(() => {
      if (document.activeElement === target) show();
    }), { once: true });
  }
  function entryClick(event) {
    if (event.defaultPrevented || event.button || event.ctrlKey || event.shiftKey || event.metaKey || event.altKey || !window.getSelection().isCollapsed) return;
    const link = event.target.closest('tbody tr')?.querySelector('[data-entry]');
    const control = event.target.closest('a,button,input,select,textarea,label,summary,[popover],[data-action],[contenteditable]');
    if (!link || (control && link !== control)) return;
    event.preventDefault();
    link.focus({ preventScroll: true });
    setEntry(link.dataset.entry, true);
    syncDetail();
  }
  function entryHistory() {
    if (!V.current.data || !V.views[V.current.name]?.detail || entryAddress(location.hash) !== entryAddress(V.current.hash) ||
        entryId(location.hash) === entryId(V.current.hash)) return false;
    V.current.hash = location.hash;
    if (entryId(location.hash)) syncDetail();
    else closeDetail();
    return true;
  }
  // A related record can disappear while the entry itself is still available.
  async function readEntry(name, options) {
    try { return await V.api.call(name, options); }
    catch (error) {
      // Any other 404 may come from a proxy or from something beside the server.
      if (error.missing || (error.sample && error.status === 404)) error.entryGone = true;
      throw error;
    }
  }
  function syncDetail() {
    const view = V.views[V.current.name]?.detail, id = entryId(location.hash);
    if (!view || !id || !/^[a-zA-Z0-9_-]{1,200}$/.test(id) || V.app.expired) return closeDetail(false);
    // Agents and removed computers have separate filters and orders on the same page.
    const keys = [...document.querySelectorAll('#main .inventory [data-table]')].map(node => node.dataset.table);
    const key = keys.find(k => drawn.get(k).items.some(row => row.id === id)) || keys[0];
    const table = drawn.get(key);
    const matches = key ? matching(key) : [];
    const index = matches.findIndex(row => row.id === id);
    const item = table?.items.find(row => row.id === id);
    const total = table?.spec.remote?.unstable ? matches.length : table?.spec.remote?.total ?? matches.length;
    if (detail && (detail.owner !== store() || detail.role !== V.ui.role())) return closeDetail(false);
    if (detail?.id === id && detail.root.isConnected) {
      Object.assign(detail, { key, matches, item, total });
      detail.index = index;
      if (index >= 0) detail.lastIndex = index;
      return detail.read();
    }
    const modal = document.getElementById('modal');
    if (!detail && modal.open) {
      // Forward can land here while a column draft still owns the dialog.
      modal.addEventListener('close', syncDetail, { once: true });
      return;
    }
    detail?.detach();
    const href = view.href?.(id, item);
    const gutter = document.documentElement.clientWidth < innerWidth;
    const body = V.ui.openModal(html`<section class="inventory-drawer entry-drawer" ${gutter && html`data-gutter`}>
      <h2 id="modal-title"><span></span></h2>
      <div class="column-scroll"><div class="entry-content"></div>
        <div class="entry-nav"><span aria-live="polite"></span>
          <button type="button" aria-label="Previous entry">${V.ui.shape('previous')}</button>
          <button type="button" aria-label="Next entry">${V.ui.shape('next')}</button>
        </div>
      </div>
      <div class="column-actions"><button type="button">Close</button>${href && V.ui.linkButton('Open full page', href, 'primary')}</div>
    </section>`);
    const root = body.firstElementChild, content = root.querySelector('.entry-content'), scroll = content.parentElement;
    const heading = root.querySelector('h2 span'), nav = root.querySelector('.entry-nav'), [prev, next] = nav.querySelectorAll('button');
    const d = detail = { id, key, root, matches, item, total, index, lastIndex: index, token: V.current.token, role: V.ui.role(), owner: store(), read, closed: () => { if (!modal.open) closeDetail(); } };
    d.detach = () => {
      modal.removeEventListener('close', d.closed);
      modal.removeEventListener('keydown', onArrow);
    };
    modal.addEventListener('close', d.closed);
    root.querySelector('.column-actions button').onclick = () => closeDetail();
    async function step(by) {
      if (d.index < 0 || d.loading) return;
      let at = d.index + by;
      if (at === d.matches.length && at < d.total) {
        d.loading = true;
        next.setAttribute('aria-busy', 'true');
        await inventories.get(document.getElementById(d.key + '-columns'))?.loadNext();
        if (detail !== d) return;
        d.loading = false;
        next.removeAttribute('aria-busy');
        // Reading can reorder the list or take the open entry out of it.
        if (d.index < 0) return;
        at = d.index + by;
        if (!d.matches[at] && at < d.total) {
          nav.firstElementChild.textContent = 'Could not load the next entry. Try again.';
          return;
        }
      }
      const row = d.matches[at];
      if (!row) return;
      setEntry(row.id);
      syncDetail();
      const button = detail.root.querySelectorAll('.entry-nav button')[by < 0 ? 0 : 1];
      if (!button.disabled) button.focus();
    }
    modal.addEventListener('keydown', onArrow);
    function onArrow(event) {
      if (!['ArrowUp', 'ArrowDown'].includes(event.key) || event.ctrlKey || event.shiftKey || event.altKey || event.metaKey ||
          content.querySelector(':popover-open') || event.target.closest('input,textarea,select')) return;
      event.preventDefault();
      step(event.key === 'ArrowUp' ? -1 : 1);
    }
    prev.onclick = () => step(-1);
    next.onclick = () => step(1);
    root.addEventListener('click', (event) => {
      const button = event.target.closest('[data-action]');
      if (!button || button.disabled || button.dataset.action === 'copy-value') return;
      event.stopPropagation();
      event.preventDefault();
      if (view.pageActions) return V.app.entryAction(href, button);
      closeDetail();
      V.actions.run(button.dataset.action, button);
    });
    function paint(record, loaded, note) {
      const info = record && V.ui.drawFor(record, () => view.describe(record, loaded));
      const top = scroll.scrollTop;
      const focused = document.activeElement;
      const restore = content.contains(focused) || heading.contains(focused);
      const menu = content.querySelector(':popover-open')?.id;
      put(heading, info ? html`${info.name} ${V.parts.copyButton(info.name, 'name')}` : view.title);
      put(content, html`${info && html`<div class="entry-summary"><img src="${document.querySelector('link[rel=icon]').href}" alt="" width="38" height="38">
        <div><strong>VERNIMP</strong><small>${info.sub}</small></div></div>
        <div class="entry-state">${info.state}${info.end}</div>${info.next}
        <h3>${view.title}</h3>${V.ui.facts(info.facts.filter(([, value]) => value !== undefined && value !== null && value !== ''))}
        <div class="actions">${info.actions}</div>`}${note}`);
      const full = root.querySelector('.column-actions a');
      if (full) {
        full.hidden = (!record && !view.load) || !view.href(id, d.item);
        full.classList.toggle('primary', !content.querySelector('.primary'));
      }
      if (info?.context) V.actions.scope(content, info.context);
      const position = d.index;
      nav.hidden = position < 0;
      nav.firstElementChild.textContent = `${position + 1} of ${d.total}`;
      prev.disabled = position <= 0;
      next.disabled = position >= d.total - 1;
      if (menu) content.querySelector(`[popovertarget="${CSS.escape(menu)}"]`)?.click();
      if (restore) {
        const same = [...root.querySelectorAll('button,a')].find((el) => el.isEqualNode(focused));
        (same || document.getElementById('close-modal')).focus({ preventScroll: true });
      }
      scroll.scrollTop = top;
    }
    let request = 0, ready = false;
    async function read() {
      const serial = ++request;
      // Most inventories already have the complete record. Remote entries outside
      // the loaded page can be read by ID without changing the table's query.
      if (!view.load || (d.item && view.local?.(d.item))) {
        paint(d.item, true, !d.item && html`<p role="alert">This entry is no longer available.</p>`);
        return;
      }
      const live = () => detail === d && serial === request && root.isConnected && d.token === V.current.token && !V.app.expired && entryId(location.hash) === id;
      try {
        const record = await view.load(id, readEntry);
        if (!live()) return;
        if (d.owner !== store() || d.role !== V.ui.role()) return closeDetail(false);
        paint(record, true);
        ready = true;
      } catch (error) {
        if (!live()) return;
        if (error.status === 403 && ready) return closeDetail();
        const gone = error.entryGone;
        const message = gone ? 'This entry no longer exists.' : error.status === 403 ? 'You do not have permission to see this entry.' : 'Could not load details.';
        paint(null, false, html`<p role="alert">${message}</p>${!gone && error.status !== 403 && html`<button type="button" data-retry>Try again</button>`}`);
        const retry = content.querySelector('[data-retry]');
        if (retry) retry.onclick = () => { retry.disabled = true; read(); };
      }
    }
    if (view.load && (!item || !view.local?.(item))) paint(item, false, html`<p role="status">Loading details…</p>`);
    document.getElementById('close-modal').focus();
    read();
  }

  // The dialog outlives the table on a live redraw. Always apply to the current button's table.
  const inventories = new WeakMap();
  window.addEventListener?.('storage', (event) => {
    for (const root of document.querySelectorAll('.inventory [data-table]')) {
      const key = root.dataset.table;
      if (event.key === null || event.key === store() + key) inventories.get(document.getElementById(key + '-columns'))?.update();
    }
  });
  const heights = [48, 56, 64];
  const rowHeight = (key) => {
    const { height } = preference(key);
    return heights.includes(height) ? height : 56;
  };

  function editColumns(key, spec, gauge) {
    const owner = store(), all = spec.columns.filter((c) => c.label);
    const current = () => owner === store() ? document.getElementById(key + '-columns') : null;
    const table = () => inventories.get(current());
    let draft = labelled(key, spec), reset = false, dragging;
    const sizes = new Map(), original = new Map(draft.map((c, i) => [c.id, Math.round(gauge?.now[i]) || '']));
    const gutter = document.documentElement.clientWidth < window.innerWidth;
    const body = V.ui.openModal(html`<form class="inventory-drawer column-editor" ${gutter && html`data-gutter`}>
      <h2 id="modal-title">Edit columns</h2>
      <div class="column-scroll">
        <p>Drag to reorder or use the arrows. Widths are in pixels.</p>
        <div class="column-fields"></div>
        <select aria-label="Add column"></select>
        <p>Extra fields appear under the name when space is short.</p>
        <label>Row height<select name="height">${heights.map((h) => html`<option value="${h}">${h} px</option>`)}</select></label>
        <span class="visually-hidden" role="status"></span>
      </div>
      <div class="column-actions"><button type="button" data-table-columns-reset>Reset</button>
        <button type="button" data-cancel>Cancel</button><button class="primary" type="submit">Apply</button></div>
    </form>`);
    const form = body.querySelector('form'), fields = form.querySelector('.column-fields');
    const add = form.querySelector('select'), height = form.elements.height, status = form.querySelector('[role=status]');
    height.value = rowHeight(key);
    const action = (name, icon, label, disabled = false) => html`<button type="button" data-edit="${icon}" aria-label="${name} ${label}" title="${name}" ${disabled && html`disabled`}>${V.ui.shape(icon)}</button>`;
    function paint() {
      // A partial number (for example a lone minus) has an empty .value. Keep the actual input.
      const inputs = new Map([...fields.children].map((row) => [row.dataset.field, row.querySelector('input')]));
      const available = all.filter((c) => !draft.includes(c));
      put(add, html`<option value="">${available.length ? '＋ Add column' : 'All columns shown'}</option>${available.map((c) => html`<option value="${c.id}">${c.label}</option>`)}`);
      add.disabled = !available.length;
      put(fields, draft.map((c, i) => html`<div class="column-field" data-field="${c.id}" draggable="${!!i}" tabindex="-1">
        ${i > 0 && V.ui.shape('grip')}<span>${c.label}</span>
        <input type="number" min="1" max="9999" aria-label="Width of ${c.label} in pixels" placeholder="Auto"
          value="${reset ? '' : original.get(c.id) ?? ''}">
        <button type="button" data-edit="fit" aria-label="Fit ${c.label}" ${!table()?.hasRows() && html`disabled`}>Fit</button>
        ${i ? html`${action('Move up', 'up', c.label, i === 1)}${action('Move down', 'down', c.label, i === draft.length - 1)}${action('Remove', 'trash', c.label)}`
          : html`<small>Pinned</small>`}
      </div>`));
      for (const row of fields.children) {
        const input = inputs.get(row.dataset.field);
        if (input) row.querySelector('input').replaceWith(input);
      }
    }
    function move(from, to, direction) {
      if (from < 1 || to < 1 || to >= draft.length || from === to) return;
      const [column] = draft.splice(from, 1);
      draft.splice(to, 0, column);
      paint();
      const row = fields.children[to];
      (row.querySelector(`[data-edit="${direction}"]:enabled`) || row).focus();
      status.textContent = `${column.label}, position ${to + 1} of ${draft.length}.`;
    }
    const index = (e) => Array.prototype.indexOf.call(fields.children, e.target.closest('.column-field'));
    fields.addEventListener('input', (e) => {
      const input = e.target;
      sizes.set(draft[index(e)].id, input.validity.badInput ? NaN : input.value);
    });
    fields.addEventListener('click', (e) => {
      const op = e.target.closest('button')?.dataset.edit, i = index(e);
      if (op === 'fit') {
        const width = table()?.fit(draft[i].id);
        if (width) {
          sizes.set(draft[i].id, width);
          fields.children[i].querySelector('input').value = width;
          status.textContent = `${draft[i].label}, ${width} pixels.`;
        }
      } else if (op === 'trash') {
        sizes.delete(draft[i].id);
        status.textContent = `${draft.splice(i, 1)[0].label} removed.`;
        paint();
        add.focus();
      } else if (op === 'up' || op === 'down') move(i, i + (op === 'up' ? -1 : 1), op);
    });
    fields.addEventListener('dragstart', (e) => {
      if (e.target.matches('input')) return e.preventDefault();
      dragging = index(e);
      e.dataTransfer.setData('text/plain', draft[dragging].label);
    });
    const clear = () => fields.querySelector('.drop')?.classList.remove('drop');
    fields.addEventListener('dragover', (e) => {
      clear();
      const i = index(e);
      if (dragging > 0 && i > 0 && i !== dragging) {
        e.preventDefault();
        fields.children[i].classList.add('drop');
      }
    });
    fields.addEventListener('dragend', () => { dragging = null; clear(); });
    fields.addEventListener('drop', (e) => {
      e.preventDefault();
      if (dragging > 0) move(dragging, index(e));
      dragging = null;
      clear();
    });
    add.addEventListener('change', () => {
      const column = all.find((c) => c.id === add.value);
      if (!column) return;
      draft.push(column);
      paint();
      fields.lastElementChild.focus();
      status.textContent = `${column.label} added.`;
    });
    form.querySelector('[data-table-columns-reset]').addEventListener('click', () => {
      draft = all.filter((c) => c.locked || !c.optional);
      sizes.clear();
      fields.replaceChildren();
      height.value = 56;
      reset = true;
      paint();
      status.textContent = 'Default columns, widths and row height. Choose Apply to keep them.';
    });
    form.querySelector('[data-cancel]').addEventListener('click', () => V.ui.closeModal());
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const ids = draft.map((c) => c.id);
      if (!heights.includes(+height.value)) return;
      for (const width of sizes.values()) {
        if (width !== '' && (!Number.isInteger(+width) || +width < 1 || +width > 9999)) return;
      }
      table()?.apply(ids, +height.value, reset, sizes);
      V.ui.closeModal();
    });
    paint();
    document.getElementById('close-modal').focus();
    const modal = body.closest('dialog');
    function closed() {
      // Expiry temporarily closes the dialog. The same form resumes after sign-in.
      if (form.isConnected && (V.app.expired || modal.open) && owner === store()) {
        modal.addEventListener('close', closed, { once: true });
        return;
      }
      if (modal.open) return;
      if (form.isConnected) V.ui.closeModal();
      current()?.focus({ preventScroll: true });
    }
    modal.addEventListener('close', closed, { once: true });
  }

  const isDefault = (key) => { return !Object.keys({ ...preference(key).columns, ...keptWidths(key).widths }).length; };
  const columnCount = (key, spec) => `${labelled(key, spec).length}/${spec.columns.filter((c) => c.label).length}`;
  const columnsMenu = (key, spec) => {
    if (spec.inventory) return html`<button type="button" id="${key}-columns" aria-haspopup="dialog">${V.ui.shape('columns')}Columns <span class="muted">${columnCount(key, spec)}</span></button>`;
    const shown = new Set(shownColumns(key, spec).map((c) => c.id));
    // A list whose columns are all fixed has only widths to reset, so the button appears with the first of them.
    const some = choosable(spec).length > 0;
    return !spec.layout && html`<button type="button" id="${key}-columns" ${!some && isDefault(key) && html`hidden`} popovertarget="${key}-columns-menu" aria-haspopup="dialog">Columns</button>
      <div id="${key}-columns-menu" class="connection-more table-columns" popover role="dialog" aria-label="Columns of ${spec.caption}">
        ${some && html`<fieldset><legend>Show columns</legend>${choosable(spec).map((c) => html`<label class="check"><input type="checkbox" id="${key}-column-${c.id}" data-table-column="${c.id}"
          ${shown.has(c.id) && html`checked`} /> <span>${c.label}</span></label>`)}</fieldset>`}
        <button type="button" data-table-columns-reset aria-disabled="${String(isDefault(key))}">Reset columns</button>
      </div>`;
  };

  /**
   * A table with controls.
   * @param {string} key  Names the table: its element ids and what the browser remembers.
   * @param {object[]} items  All rows, or with `remote` the rows the server returned.
   * @param {object} spec
   *   inventory: counted toolbar, sticky table with overflow fields and automatic loading,
   *   caption, noun (plural, for the empty state), placeholder,
   *   columns: [{ id, label, cell(item), value(item)?, sort?, type?, words?, optional?, locked?, fit? }]
   *     value makes a column sortable, then(item) is a text that orders rows with an equal value, sort does so for a remote table; optional columns start hidden; locked ones cannot be hidden,
   *   sort: 'column' or '-column', the standard order,
   *   search(item): the values the search reads, ids(item): identifiers it finds by six or more characters,
   *   filters: [{ id, label, all, value(item), options?, words?, match?, scope? }]. The one with `scope` is drawn as a
   *     bar above the list, each choice with its number of rows (not with `remote`: the page has only a part of them). The others say "All …"; with one value there is no choice,
   *   period: { label, value(item) },
   *   prefix: for a second table on one page, so both fit into the address,
   *   elsewhere(q): a line below the rows of a search, for what this list leaves out,
   *   quiet: a list that is usually short gets search and filters only from `FEW` rows on,
   *   layout(items, filtered): draws the rows as something other than a table,
   *   remote: { total, all, load(): Promise<data>, more?(): Promise<data>, spec(data): [items, spec] }.
   */
  function list(key, items, spec) {
    const state = query(key, spec);
    const choice = (id, label, options, value) => html`<select id="${key}-${id}" aria-label="${label}" aria-controls="${key}-rows"${spec.inventory && !state.showOrder && html` hidden`}>
      ${options.map(([v, text]) => html`<option value="${v}" ${v === value && html`selected`}>${text}</option>`)}</select>`;
    const orders = sortable(spec).flatMap((c) => (TYPES[c.type || 'text'].first === 'desc' ? ['desc', 'asc'] : ['asc', 'desc'])
      .map((direction) => [sortText({ by: c.id, direction }), `${c.label}, ${directionWords(c, direction)}`]));
    if (!parseSort(spec, spec.sort)) orders.unshift(['', 'Standard order']);
    // The controls are bound when the shell has put this markup into the page.
    const { count, body, remaining, filtered, elsewhere } = result(key, items, spec);
    const given = { items, spec, remaining };
    pending.set(key, given);
    drawn.set(key, given);
    const active = narrowed(state);
    const choices = (f) => {
      const options = optionsOf(f, items), value = state.filters[f.id];
      // An applied filter stays visible even when nothing has that value any more.
      return value && !options.some(([v]) => v === value) ? [...options, [value, f.words?.(value) || value]] : options;
    };
    const scope = scopeOf(spec);
    const search = html`<input id="${key}-filter" type="search" aria-label="Search ${spec.caption.toLowerCase()}" placeholder="${spec.inventory ? 'Search' : spec.placeholder}"${spec.inventory && html` title="${spec.placeholder}"`}
        aria-controls="${key}-rows" autocomplete="off" spellcheck="false" maxlength="256" value="${state.q}" />`;
    const reset = html`<button type="button" id="${key}-reset" ${!changed(state, spec) && html`hidden`}>Reset</button>`;
    const status = html`<span class="muted" role="status" aria-atomic="true"${spec.inventory && html` tabindex="-1"`} id="${key}-filter-count">${count}</span>`;
    const more = html`<button type="button" id="${key}-more" ${(spec.inventory || remaining <= 0) && html`hidden`}>Show more</button>`;
    return html`<div class="table-list${spec.inventory ? ' inventory' : ''}"><div class="inventory-controls" ${spec.quiet && items.length <= FEW && !filtered && isDefault(key) && html`hidden`} role="group" aria-label="${spec.caption}: search, filters and columns" data-table="${key}">
      ${scope && html`<div class="table-scope"><div class="segmented" id="${key}-scope" role="group" aria-label="${scope.label}">${[['', scope.all], ...choices(scope)].map(([value, words]) => {
        const chosen = value === state.filters[scope.id];
        return html`<button type="button" id="${key}-scope-${value || 'all'}" data-table-scope="${value}" aria-pressed="${String(chosen)}" aria-controls="${key}-rows"
          ${!spec.remote && !chosen && value && !inScope(items, spec, { filters: {} }, value) && html`hidden`}>${words}${!spec.remote && html` <span>${inScope(items, spec, state, value)}</span>`}</button>`;
      })}</div></div>`}
      ${spec.inventory ? html`<div class="inventory-tools">
        <div class="inventory-search"><svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><use href="#icon-search"></use></svg>${search}</div>
        <div class="inventory-buttons">
          <button type="button" id="${key}-add" popovertarget="${key}-filters" aria-haspopup="dialog">${V.ui.shape('filter')}Add filter</button>
          <div class="connection-more inventory-filter" id="${key}-filters" popover role="dialog" aria-label="Add filter">
            <label>Field<select id="${key}-field" autofocus></select></label>
            <label>Value<select id="${key}-value"></select></label>
            <button type="button" id="${key}-apply" class="primary">Apply</button>
          </div>
          ${columnsMenu(key, spec)}
        </div>
      </div>
      <div class="inventory-active"><span id="${key}-active">${activeFilters(key, spec, items, state)}</span>
        ${choice('order', 'Sort by', orders, sortText(state.sort))}${reset}
      </div>` : html`${search}
      <button type="button" class="table-narrow" id="${key}-narrow" aria-expanded="false" aria-controls="${key}-choices">Filter<span ${!active && html`hidden`}>${active}</span></button>
      <div class="table-choices" id="${key}-choices">
        ${(spec.filters || []).filter((f) => f !== scope).map((f) => {
          const options = choices(f), value = state.filters[f.id];
          return (value || options.length > 1) && choice(f.id, f.label, [['', f.all], ...options], value);
        })}
        ${spec.period && choice('period', spec.period.label, [['', 'All dates'], ...PERIODS], state.period)}
        <span class="table-order${spec.layout ? ' is-shown' : ''}">${choice('order', 'Sort by', orders, sortText(state.sort))}</span>
        ${columnsMenu(key, spec)}
        ${reset}
      </div>
      ${status}`}
    </div>
    <p class="error-text table-error" role="alert" id="${key}-error" hidden></p>
    ${spec.inventory && html`<button class="inventory-skip" type="button" id="${key}-skip" ${remaining <= 0 && html`hidden`}>Skip past rows</button>`}
    <div class="inventory-rows" id="${key}-rows">${body}</div>
    ${spec.inventory ? html`<div class="inventory-end">${status}${more}</div>` : more}
    ${spec.elsewhere && html`<p class="table-elsewhere" id="${key}-elsewhere">${elsewhere}</p>`}</div>`;
  }

  // ---- behaviour ------------------------------------------------------------------------------
  let toastObserver;
  const observers = new Map();
  const pending = new Map();
  const drawn = new Map();
  /** All rows of a list on the page that match its search and filters, not only the ones shown so far. */
  const matching = (key) => { const { items, spec } = drawn.get(key); return select(items, spec, query(key, spec)); };
  /** Whether a search or a filter narrows a list, also when every row matches it. */
  const searched = (key) => { const { spec } = drawn.get(key), state = query(key, spec); return terms(state.q).length > 0 || narrowed(state) > 0; };
  let questions = 0; // Changes when a server list is asked something new. A page read begun before is out of date.
  /** Called by the shell after each drawing of a page. */
  function bind(main) {
    for (const [root, observer] of observers) if (!root.isConnected) {
      observer.disconnect();
      observers.delete(root);
    }
    dragging(); // A drag on the page before ends here.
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
    if (spec.inventory) rows.addEventListener('click', entryClick);
    const more = get('more');
    const error = get('error');
    const state = query(key, spec);
    // A list always lies on a surface. Where its page gives it none, it is a panel of its own.
    if (!root.closest('.panel, dialog')) root.parentElement.classList.add('panel');
    // A link to a view of a list that is folded away opens it.
    const fold = root.closest('details');
    if (fold && (state.q || state.period || Object.values(state.filters).some(Boolean))) fold.open = true;
    writeAddress(state, spec); // A remembered order belongs in a link too.

    /** The rows are about to be replaced. What was measured or is being moved in them ends. */
    function leaveRows() {
      gauged = null;
      if (dragging()?.rows === rows) endDrag();
    }
    // A resize or batch can arrive before the other window's storage event.
    function staleLayout() {
      if (!spec.inventory || !gauged) return false;
      const columns = labelled(key, spec);
      return columns.length !== gauged.ids.length || columns.some((c, i) => c.id !== gauged.ids[i]);
    }
    function update(append = false) {
      const start = append && !staleLayout() ? rows.querySelector('tbody')?.rows.length : 0;
      const { count, body, remaining, elsewhere } = result(key, items, spec, start);
      if (start) {
        const batch = document.createElement('tbody');
        put(batch, body);
        if (gauged) for (const row of batch.rows) foldFields(row, gauged.named.length, gauged.total);
        rows.querySelector('tbody').append(...batch.children);
      } else {
        leaveRows();
        const focused = rows.contains(document.activeElement) && document.activeElement;
        const id = focused && focused.closest('tr')?.querySelector('[data-entry]')?.dataset.entry;
        put(rows, body);
        gauged = drawWidths(key, spec, rows);
        if (focused) {
          const link = id && entryLink(id);
          const target = focused.id ? document.getElementById(focused.id) : focused.dataset.action === 'copy-value'
            ? link?.closest('tr').querySelector('[data-action=copy-value]') : link;
          target?.focus({ preventScroll: true });
        }
      }
      if (get('filter-count').textContent !== count) get('filter-count').textContent = count;
      if (spec.inventory) watchEnd(remaining);
      else more.hidden = remaining <= 0;
      if (start) return;
      if (spec.elsewhere) put(get('elsewhere'), elsewhere);
      get('order').value = sortText(state.sort);
      get('reset').hidden = !changed(state, spec);
      if (spec.inventory) {
        if (spec.remote) get('add').disabled = !fields(spec, items).some((f) => f.options.length);
        put(get('active'), activeFilters(key, spec, items, state));
        get('columns').querySelector('span').textContent = columnCount(key, spec);
      } else {
        const badge = get('narrow').firstElementChild;
        badge.textContent = narrowed(state);
        badge.hidden = !narrowed(state);
      }
      for (const part of scopes()) {
        part.setAttribute('aria-pressed', String(part.dataset.tableScope === state.filters[scopeOf(spec).id]));
        if (!spec.remote) part.lastElementChild.textContent = inScope(items, spec, state, part.dataset.tableScope);
      }
    }
    const scopes = () => root.querySelectorAll('[data-table-scope]');

    // Only the newest question may answer. An older answer, or one for a page that is gone, is dropped.
    let asked = 0;
    let timer = 0;
    async function ask(after, append = false) {
      clearTimeout(timer);
      const mine = ++asked;
      const token = V.current.token;
      const current = () => mine === asked && token === V.current.token && root.isConnected;
      rows.setAttribute('aria-busy', 'true');
      if (!append) get('filter-count').textContent = 'Searching…';
      try {
        const data = await (append && spec.remote.more ? spec.remote.more() : spec.remote.load());
        if (!current()) return;
        const [nextItems, nextSpec] = spec.remote.spec(data);
        if (append && !nextSpec.remote.unstable && nextItems.length <= items.length && nextItems.length < nextSpec.remote.total)
          throw new Error('No more rows arrived.');
        // A server refresh can change the prefix between requests. Never append it to stale rows.
        if (append && items.some((item, i) => JSON.stringify(item) !== JSON.stringify(nextItems[i]))) append = false;
        items = nextItems;
        spec = nextSpec;
        if (spec.inventory) Object.assign(given, { items, spec });
        // The next automatic refresh compares with what the page shows now.
        Object.assign(V.current, { data, json: JSON.stringify(data) });
        error.hidden = true;
        state.pageFailed = false;
        update(append);
        if (detail && spec.inventory) syncDetail();
        after?.();
      } catch (failure) {
        if (!current() || failure.status === 401) return;
        if (append) {
          if (!spec.remote.unstable) state.limit -= spec.pageSize || PAGE;
          state.pageFailed = true;
          watchEnd(spec.remote.total - items.length);
          return;
        }
        // The rows on the page answer an older question. They must not pass for this one's result.
        leaveRows();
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
      if (spec.inventory) {
        state.skipped = false;
        state.pageFailed = false;
        watching = false;
        endObserver?.disconnect();
        more.hidden = true;
      }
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

    if (spec.inventory) {
      const add = get('add'), dialog = get('filters'), field = get('field'), value = get('value');
      let available;
      add.disabled = !fields(spec, items).some((f) => f.options.length);
      add.hidden = !spec.filters?.some(f => !f.scope) && !spec.period;
      const values = () => {
        const f = available.find((f) => f.id === field.value);
        put(value, f.options.map(([id, label]) => html`<option value="${id}">${label}</option>`));
        const selected = f.id === 'period' ? state.period : state.filters[f.id];
        if (f.options.some(([id]) => id === selected)) value.value = selected;
      };
      dialog.addEventListener('beforetoggle', (event) => {
        if (event.newState !== 'open') return;
        available = fields(spec, items).filter((f) => f.options.length);
        if (!available.length) return event.preventDefault();
        put(field, available.map((f) => html`<option value="${f.id}">${fieldLabel(f)}</option>`));
        values();
      });
      dialog.addEventListener('toggle', (event) => {
        if (event.newState === 'closed' && document.activeElement === document.body) add.focus({ preventScroll: true });
      });
      field.onchange = values;
      const set = (id, value) => {
        if (id === 'period') state.period = value;
        else state.filters[id] = value;
      };
      get('apply').onclick = () => {
        set(field.value, value.value);
        dialog.hidePopover();
        add.focus();
        change();
      };
      get('active').onclick = (event) => {
        const button = event.target.closest('[data-remove-filter]');
        if (!button) return;
        const id = button.dataset.removeFilter;
        if (id) set(id, '');
        else for (const chip of get('active').querySelectorAll('[data-remove-filter]:not([data-remove-filter=""])')) set(chip.dataset.removeFilter, '');
        (add.disabled ? input : add).focus();
        change();
      };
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
    get('narrow')?.addEventListener('click', () => get('narrow').setAttribute('aria-expanded', String(root.classList.toggle('is-open'))));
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
    // ---- the edges of the headings
    const edgeOf = (event) => event.target.closest?.('[data-table-width]');
    let gauged = null; // What was measured. New rows and another box drop it, and `begin` sees another font size, which can leave the box as it is.
    /** What a drag or a key needs to move this edge. */
    const begin = (edge) => {
      const g = gauged?.font === rootFont() ? gauged : gauged = drawWidths(key, spec, rows) || gauge(rows);
      return g && Object.assign(g, { at: g.named.indexOf(g.heads.indexOf(edge.parentElement)), over: arranged(key, spec, g).over });
    };
    // Whoever comes to an edge learns how far it can move.
    rows.addEventListener('focusin', (event) => { if (edgeOf(event) && begin(edgeOf(event))) say(gauged, gauged.now); });
    // What the browser made narrower than the least width stays as it is.
    const move = (g, by) => {
      const least = g.least.map((w, i) => Math.min(w, g.now[i]));
      if (g.inventory) by = Math.min(by, sum(g.now.slice(g.at + 1)) - sum(least.slice(g.at + 1)));
      return moveEdge(g.now, least, g.at, by, g.box);
    };
    const keepWidths = (g, widths) => {
      const round = (n) => Math.round(n * 1e5) / 1e5;
      const over = Math.min(Math.max(round(g.over + (sum(widths) - sum(g.now)) / g.box), 0), WIDEST - 1);
      const shares = measuredIds(key, spec, g).map((id, i) => [id, Math.min(round(widths[i] / g.box), WIDEST)]);
      remember(key, { widths: { ...keptWidths(key).widths, ...Object.fromEntries(shares) }, over: over || undefined });
      // The same widths as after the next redraw. The next step of a held key goes on from them.
      const next = arranged(key, spec, g);
      setWidths(g, next.widths);
      Object.assign(g, { now: next.widths, over: next.over });
      // Now there is something to reset, so the way to it is shown.
      root.hidden = false;
      get('columns').hidden = false;
      menu?.querySelector('[data-table-columns-reset]').setAttribute('aria-disabled', 'false');
    };
    const fitColumn = (edge) => {
      const g = begin(edge);
      if (!g) return;
      const width = g.inventory ? fitWidth(g) : g.wide[g.at];
      keepWidths(g, move(g, width - g.now[g.at]));
    };
    const drop = (keep) => {
      const { g, widths, resized } = drag;
      endDrag();
      if (keep && widths) keepWidths(g, widths);
      if (resized || (!keep && widths)) gauged = drawWidths(key, spec, rows);
    };
    rows.addEventListener('pointerdown', (event) => {
      const edge = edgeOf(event);
      if (!edge || event.button || !event.isPrimary || dragging()) return;
      edge.setPointerCapture(event.pointerId);
      const mine = drag = { edge, rows, store: store(), stop: new AbortController(), x: event.clientX };
      // On the document, because the pointer can be let go anywhere once the heading is gone.
      const on = (type, act) => document.addEventListener(type, (e) => { if (e.pointerId === event.pointerId && dragging() === mine) act(e); }, { signal: mine.stop.signal });
      on('pointermove', (e) => {
        const by = e.clientX - mine.x;
        if (!mine.widths && !by) return;
        mine.g ??= begin(edge);
        if (!mine.g) return;
        edge.classList.add('is-moving');
        setWidths(mine.g, mine.widths = move(mine.g, by));
      });
      on('pointerup', () => drop(true));
      // A touch that the system takes over, or a lost pointer, puts the widths back. So does Escape.
      on('pointercancel', () => drop(false));
      on('lostpointercapture', () => drop(false));
    });
    rows.addEventListener('dblclick', (event) => edgeOf(event) && fitColumn(edgeOf(event)));
    rows.addEventListener('keydown', (event) => {
      const edge = edgeOf(event), by = { ArrowLeft: -STEP, ArrowRight: STEP }[event.key];
      if (!edge || event.ctrlKey || event.altKey || event.metaKey) return;
      if (event.key === 'Escape' && dragging()?.rows === rows) drop(false);
      else if (event.key === 'Enter') fitColumn(edge);
      else if (by) {
        const g = begin(edge);
        if (g) keepWidths(g, move(g, by));
      } else return;
      event.preventDefault();
    });
    // The window, the menu at the side or a fold gave the table another box.
    let width;
    if (spec.inventory) {
      gauged = drawWidths(key, spec, rows);
      const toast = document.getElementById('toast');
      if (toast && !toastObserver) {
        toastObserver = new ResizeObserver(() => {
          document.documentElement.style.setProperty('--inventory-top', toast.offsetHeight + 'px');
        });
        toastObserver.observe(toast);
      }
    }
    new ResizeObserver(([{ contentRect }]) => {
      if (contentRect.width === width) return;
      width = contentRect.width;
      if (staleLayout()) return update();
      if (dragging()?.rows === rows) drag.resized = true;
      else gauged = drawWidths(key, spec, rows);
    }).observe(rows);
    // An automatic redraw keeps a table that was scrolled sideways where it is.
    const wrap = () => rows.querySelector('.table-wrap');
    if (state.left && wrap()) wrap().scrollLeft = state.left;
    rows.addEventListener('scroll', (event) => { if (event.target === wrap()) state.left = event.target.scrollLeft; }, true);

    get('reset').addEventListener('click', () => {
      input.value = state.q = '';
      state.period = '';
      if (get('period')) get('period').value = '';
      for (const f of spec.filters || []) { state.filters[f.id] = ''; if (get(f.id)) get(f.id).value = ''; }
      input.focus();
      sortBy(parseSort(spec, spec.sort) || { by: '', direction: 'asc' });
    });
    const end = get('filter-count');
    let watching = false;
    const endObserver = spec.inventory && window.IntersectionObserver ? new IntersectionObserver((entries) => {
      if (!watching || !root.isConnected) return;
      // Skipping must not insert another batch above the keyboard destination. Rearm on leaving the end.
      if (!entries.at(-1).isIntersecting) state.skipped = false;
      else if (!state.skipped && !rows.hasAttribute('aria-busy')) loadNext();
    }, { rootMargin: '0px 0px 400px' }) : null;
    function watchEnd(remaining) {
      endObserver?.disconnect();
      const message = '. More rows could not be loaded.';
      if (state.pageFailed && !end.textContent.endsWith(message)) end.textContent += message;
      watching = remaining > 0 && !state.pageFailed && !spec.remote?.unstable;
      get('skip').hidden = remaining <= 0 || !!spec.remote?.unstable;
      more.hidden = !state.pageFailed && !spec.remote?.unstable && (remaining <= 0 || !!endObserver);
      more.textContent = state.pageFailed ? 'Try again' : spec.remote?.unstable ? 'Refresh' : 'Show more';
      if (watching) endObserver?.observe(end);
    }
    function loadNext() {
      if (rows.hasAttribute('aria-busy')) return;
      watching = false;
      endObserver?.disconnect();
      if (!spec.remote?.unstable) state.limit += spec.pageSize || PAGE;
      if (spec.remote) {
        questions++;
        return ask(null, true);
      }
      update(true);
    }
    if (spec.inventory) {
      get('skip').onclick = () => {
        state.skipped = true;
        end.focus();
      };
      if (state.skipped && document.activeElement === end) end.scrollIntoView({ block: 'nearest' });
      watchEnd(given.remaining);
      if (endObserver) observers.set(root, endObserver);
    }
    more.addEventListener('click', () => {
      if (spec.inventory) return loadNext();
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
    if (spec.inventory) {
      const button = get('columns');
      button.addEventListener('click', () => {
        if (staleLayout()) update();
        editColumns(key, spec, gauged);
      });
      inventories.set(button, {
        update, loadNext, hasRows: () => !!gauged,
        reveal(index) {
          if (spec.remote || index < state.limit) return;
          const size = spec.pageSize || PAGE;
          state.limit = (Math.floor(index / size) + 1) * size;
          update(true);
        },
        fit(id) {
          const column = spec.columns.find((c) => c.id === id);
          if (!column || !gauged) return;
          const at = gauged.ids.indexOf(id);
          if (at >= 0 && at < gauged.now.length) return fitWidth({ ...gauged, at });
          // A newly added or folded field has no visible cells to measure.
          const probe = document.createElement('div');
          probe.className = 'inventory-probe';
          const visible = select(items, spec, state).slice(0, gauged.table.tBodies[0].rows.length);
          put(probe, V.ui.table(['', column, ''], visible.map((item) => ['', column.cell(item), '']), '', true));
          rows.append(probe);
          const width = gauge(probe).wide[0];
          probe.remove();
          return width;
        },
        apply(ids, height, reset, sizes) {
          const all = spec.columns.filter((c) => c.label);
          const columns = Object.fromEntries(all.filter((c) => !c.locked && ids.includes(c.id) === !!c.optional).map((c) => [c.id, !!c.optional]));
          const order = ids.filter((id) => all.some((c) => c.id === id));
          const natural = all.filter((c) => order.includes(c.id));
          const widths = reset ? {} : { ...keptWidths(key).widths };
          const box = gauged?.box || rows.clientWidth || 1;
          for (const [id, width] of sizes) {
            if (!order.includes(id)) continue;
            if (+width) widths[id] = Math.min(WIDEST, Math.max(0.001, width / box));
            else delete widths[id];
          }
          remember(key, { columns: Object.keys(columns).length ? columns : undefined,
            order: natural.some((c, i) => c.id !== order[i]) ? order : undefined, height: height === 56 ? undefined : height,
            widths: Object.keys(widths).length ? widths : undefined, over: undefined });
          update();
          if (!gauged || !sizes.size) return;
          // Honour numeric requests first. Other columns share the remainder down to their minimums.
          const g = gauged;
          const wanted = measuredIds(key, spec, g).map((id) => +sizes.get(id) || 0);
          if (!wanted.some(Boolean)) return;
          const least = g.least.map((w, i) => Math.max(w, wanted[i]));
          const fits = sum(least) <= g.box && wanted.includes(0);
          const weights = g.now.map((w, i) => fits ? (wanted[i] ? 0 : w) : wanted[i] || g.least[i]);
          g.over = 0;
          keepWidths(g, spread(weights, fits ? least : g.least, g.box));
        },
      });
      return;
    }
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
      remember(key, { columns: undefined, widths: undefined, over: undefined });
      for (const box of menu.querySelectorAll('[data-table-column]')) box.checked = !spec.columns.find((c) => c.id === box.dataset.tableColumn).optional;
      event.currentTarget.setAttribute('aria-disabled', 'true');
      update();
    });
  }

  /** While the column menu is open or an edge is being moved, an automatic redraw would end it. */
  const menuOpen = () => !!dragging() || !!window.CSS?.supports?.('selector(:popover-open)') && !!document.querySelector('#main :is(.table-columns, .inventory-filter):popover-open');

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
  async function readPages(key, spec, read, field, names, previous) {
    const wanted = query(key, spec).limit;
    const base = params(key, spec, names);
    let first = null;
    const rows = previous?.next ? [...previous[field]] : [];
    for (let after = previous?.next || ''; ;) {
      const page = await read({ ...base, limit: String(Math.min(MOST, wanted - rows.length)), ...(after && { after }) });
      first ??= page;
      rows.push(...page[field]);
      after = page.next;
      if (!after || rows.length >= wanted || !page[field].length)
        return { ...(spec.inventory ? page : first), next: after, [field]: rows };
    }
  }

  V.tables = { syncDetail, closeDetail, entryHistory, list, matching, searched, bind, query, params, readPages, menuOpen, asked: () => questions, sorted, spread, moveEdge, addressKey, urgency, environmentColumn, environmentFilter, plain, issuerColumn, time, PERIODS };
})();
