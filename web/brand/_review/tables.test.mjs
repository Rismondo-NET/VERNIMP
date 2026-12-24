// The shared table: typed order, search, filters, columns, address and keyboard. Synthetic rows only.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import vm from 'node:vm';
import { launch } from './browser.mjs';

const NOW = Date.parse('2026-03-01T12:00:00Z');
const read = (name) => readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8');

/** The table code without a page: `hash` is the address and `storage` what the browser keeps, or null when it refuses. */
function fixture({ hash = '#things', storage = {}, user = 'usr_1', tenant = '' } = {}) {
  const V = { views: {}, app: { session: { activeTenantId: tenant, user: { id: user, role: 'admin' } } }, current: { token: 1 } };
  const refuse = () => { throw new Error('storage is off'); };
  const context = vm.createContext({ window: { Vernimp: V }, Intl, URLSearchParams, location: { hash },
    localStorage: storage
      ? { getItem: (k) => storage[k] ?? null, setItem: (k, v) => { storage[k] = v; }, removeItem: (k) => { delete storage[k]; } }
      : { getItem: refuse, setItem: refuse, removeItem: refuse } });
  for (const script of ['ui', 'tables']) vm.runInContext(read(script), context);
  V.ui.clock.now = () => NOW;
  return V;
}
const spec = {
  caption: 'Things', noun: 'things', placeholder: 'Search things', sort: 'name', search: (x) => [x.name, x.note],
  filters: [{ id: 'state', label: 'Filter by state', all: 'All states', value: (x) => x.state }],
  period: { label: 'Seen', value: (x) => x.at },
  columns: [
    { id: 'name', label: 'Name', locked: true, value: (x) => x.name, cell: (x) => x.name },
    { id: 'at', label: 'Seen', type: 'date', value: (x) => x.at, cell: (x) => x.at },
    { id: 'note', label: 'Note', optional: true, value: (x) => x.note, cell: (x) => x.note },
  ],
};
const things = [{ name: 'b', state: 'on', at: '2026-02-28T12:00:00Z', note: 'red <b>' }, { name: 'a', state: 'off', at: '2026-01-01T12:00:00Z', note: 'blue' }, { name: 'c', state: 'on', at: null }];
const names = (markup) => [...markup.text.matchAll(/data-label="Name">([^<]*)</g)].map((m) => m[1]).join('');

test('each type of column has its own order, equal rows keep theirs and missing values stay last', () => {
  const { sorted, addressKey } = fixture().tables;
  const by = (type, values, direction) => sorted(values.map((v, i) => ({ v, i })), { value: (x) => x.v, type }, direction).map((x) => x.v);
  assert.deepEqual([...by('text', ['web10', 'web2', '', 'Web1'], 'asc')], ['Web1', 'web2', 'web10', '']);
  assert.deepEqual([...by('text', ['web10', 'web2', '', 'Web1'], 'desc')], ['web10', 'web2', 'Web1', '']);
  assert.deepEqual([...by('number', [10, 9, null, 0], 'asc')], [0, 9, 10, null]);
  assert.deepEqual([...by('date', ['2026-02-01T00:00:00Z', null, '2026-01-01T01:00:00+02:00'], 'desc')], ['2026-02-01T00:00:00Z', '2026-01-01T01:00:00+02:00', null]);
  assert.deepEqual([...by('ip', ['gateway', '192.0.2.100', '2001:db8::2', '192.0.2.9:443', '[2001:db8::1]:443', ''], 'asc')],
    ['192.0.2.9:443', '192.0.2.100', '[2001:db8::1]:443', '2001:db8::2', 'gateway', '']);
  const rows = [{ n: 1, v: 1 }, { n: 2, v: 1 }, { n: 3, v: 0 }];
  assert.deepEqual([...sorted(rows, { value: (x) => x.v, type: 'severity' }, 'desc')].map((x) => x.n), [1, 2, 3]);
  assert.deepEqual([...sorted(rows, { value: (x) => x.v, type: 'severity' }, 'asc')].map((x) => x.n), [3, 1, 2]);
  assert.deepEqual(rows.map((x) => x.n), [1, 2, 3], 'the input keeps its order');
  assert.equal(addressKey('::ffff:192.0.2.1'), addressKey('0:0:0:0:0:ffff:c000:201'));
  for (const wrong of ['999.0.2.1', '1:2:3', '1::2::3', 'a.example.test', '12345::']) assert.equal(addressKey(wrong), null, wrong);
});

test('the address restores search, filter, period and order, and wrong values fall back to the standard view', () => {
  const shown = (hash) => fixture({ hash }).tables.list('thing', things, spec);
  assert.equal(names(shown('#things')), 'abc');
  assert.equal(names(shown('#things?sort=-name')), 'cba');
  assert.equal(names(shown('#things?q=RED&state=on')), 'b');
  assert.equal(names(shown('#things?period=7')), 'b');
  assert.equal(names(shown('#things?sort=-at')), 'bac', 'a row without a date is last');
  for (const wrong of ['sort=password', 'sort=name;drop', 'period=9999', 'sort=note%00']) assert.equal(names(shown('#things?' + wrong)), 'abc', wrong);
  assert.match(shown('#things?state=gone').text, /Nothing matches[\s\S]*None of the 3 things/);
  assert.match(shown('#things?state=gone').text, /<option value="gone" selected>gone<\/option>/, 'an applied filter without rows stays visible');
  assert.match(shown('#things?q=%22%3E%3Cimg%3E').text, /value="&quot;&gt;&lt;img&gt;"/);
  assert.equal(names(fixture({ hash: '#things?other.q=red' }).tables.list('thing', things, { ...spec, prefix: 'other' })), 'b');
});

test('columns and order are kept per tenant, user and table, and a browser without storage still works', () => {
  const storage = { 'vernimp-table:t1:usr_1:thing': JSON.stringify({ columns: { note: true, at: false, name: false, unknown: true }, sort: '-name' }) };
  const mine = fixture({ storage, tenant: 't1' }).tables.list('thing', things, spec);
  assert.match(mine.text, /data-label="Note">red &lt;b&gt;/);
  assert.doesNotMatch(mine.text, /data-label="Seen"/);
  assert.equal(names(mine), 'cba', 'the locked column stays and the last order returns');
  assert.equal(names(fixture({ storage, tenant: 't1', hash: '#things?state=on' }).tables.list('thing', things, spec)), 'bc', 'a link without an order means the standard one');
  for (const other of [{ tenant: 't2' }, { tenant: 't1', user: 'usr_2' }]) assert.equal(names(fixture({ storage, ...other }).tables.list('thing', things, spec)), 'abc');
  assert.equal(names(fixture({ storage: null }).tables.list('thing', things, spec)), 'abc');
  for (const broken of ['{', 'null', '7', '{"columns":4,"sort":{}}'])
    assert.equal(names(fixture({ storage: { 'vernimp-table::usr_1:thing': broken } }).tables.list('thing', things, spec)), 'abc', broken);
});

test('the heading says how rows are ordered and the count never calls a part the whole', () => {
  const V = fixture({ hash: '#things?sort=-at' });
  const text = V.tables.list('thing', things, spec).text;
  assert.match(text, /aria-sort="descending"><button type="button" class="table-sort" id="thing-sort-at"/);
  assert.match(text, /aria-sort="none"><button type="button" class="table-sort" id="thing-sort-name"/);
  assert.match(text, /Things, sorted by seen, latest first/);
  assert.match(text, /id="thing-filter-count">3 in total</);
  const many = Array.from({ length: 60 }, (_, i) => ({ name: 'n' + i, state: i % 2 ? 'on' : 'off' }));
  assert.match(fixture().tables.list('thing', many, spec).text, /id="thing-filter-count">50 of 60</);
  assert.match(fixture({ hash: '#things?state=on' }).tables.list('thing', many, spec).text, /id="thing-filter-count">30 matching, 60 in total</);
  const remote = { total: 700, all: 9000, load: async () => {}, spec: () => {} };
  assert.match(fixture({ hash: '#things?q=n' }).tables.list('thing', many.slice(0, 50), { ...spec, remote }).text, /50 of 700 matching, 9000 in total/);
});

test('a server list gets the question as parameters and follows the cursor to the end', async () => {
  const V = fixture({ hash: '#things?q=red&state=on&period=7&sort=-at' });
  const asked = [];
  const read = async (params) => {
    asked.push({ ...params });
    const start = Number(params.after || 0);
    return { things: Array.from({ length: Math.min(Number(params.limit), 230 - start) }, (_, i) => start + i), total: 230, next: start + Number(params.limit) < 230 ? String(start + Number(params.limit)) : '' };
  };
  const first = await V.tables.readPages('thing', spec, read, 'things', { state: 'result' });
  assert.deepEqual(asked, [{ q: 'red', sort: '-at', since: '2026-02-22T12:00:00.000Z', result: 'on', limit: '50' }]);
  assert.equal(first.things.length, 50);
  V.tables.query('thing', spec).limit = 250;
  asked.length = 0;
  const all = await V.tables.readPages('thing', spec, read, 'things');
  assert.deepEqual(asked.map((p) => [p.limit, p.after]), [['200', undefined], ['50', '200']]);
  assert.deepEqual([...all.things], Array.from({ length: 230 }, (_, i) => i));
});

test('headings, columns, address and keyboard in the browser', async (t) => {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.goto(new URL('../../static/index.html?sample#certificates', import.meta.url).href);
  await page.wait("document.querySelector('#certificate-filter')", 'certificates', 5000);
  await page.eval(`(async () => {
    const V = window.Vernimp, demo = V.api.call, base = (await demo('certificates')).certificates[0];
    const day = (n) => new Date(Date.UTC(2026, 5, n)).toISOString();
    window.rows = [['web10', 3, 'Beta CA', '0a01'], ['web2', 1, 'Alpha CA', '0a02'], ['web1', 2, 'Beta CA', '0a03']].map(([name, n, ca, serial]) =>
      ({ ...base, id: name, name, names: [name + '.example.test'], notAfter: day(n), servedNotAfter: day(n), caProfile: ca, serial, ownerTeamName: 'Team ' + n, totalBindings: n }));
    V.api.call = async (method, options) => method === 'certificates' ? { certificates: window.rows } : demo(method, options);
    await V.app.redraw();
  })()`);
  const order = () => page.eval("[...document.querySelectorAll('#certificate-rows tbody tr td:first-child strong')].map(e => e.textContent).join()");
  const labels = () => page.eval("[...document.querySelectorAll('#certificate-rows thead th')].map(e => e.firstElementChild?.firstChild.textContent || e.textContent).join()");
  assert.equal(await order(), 'web2,web1,web10', 'all in the same state: soonest end first');

  // A heading is a button: Enter sorts, Enter again reverses, and focus stays on it.
  await page.eval("document.querySelector('#certificate-sort-name').focus()");
  await page.key('Enter', 13, '\r');
  assert.equal(await order(), 'web1,web2,web10');
  assert.equal(await page.eval("document.activeElement.id + ' ' + document.activeElement.closest('th').ariaSort"), 'certificate-sort-name ascending');
  await page.key('Enter', 13, '\r');
  assert.equal(await order(), 'web10,web2,web1');
  assert.equal(await page.eval('location.hash'), '#certificates?sort=-name');
  await page.key(' ', 32, ' ');
  assert.equal(await page.eval('location.hash'), '#certificates?sort=name');

  // Another page and back: the same view.
  await page.fill('#certificate-filter', 'web alpha');
  await page.fill('#certificate-ca', 'Alpha CA');
  const hash = await page.eval('location.hash');
  assert.equal(hash, '#certificates?sort=name&q=web+alpha&ca=Alpha+CA');
  assert.equal(await order(), 'web2');
  await page.eval("location.hash = '#consumers'");
  await page.wait("document.querySelector('#system-filter')", 'systems', 5000);
  await page.eval('history.back()');
  await page.wait("document.querySelector('#certificate-filter')", 'certificates again', 5000);
  assert.equal(await page.eval('location.hash'), hash);
  assert.equal(await order(), 'web2');
  assert.equal(await page.eval("document.querySelector('#certificate-filter').value"), 'web alpha');
  await page.fill('#certificate-filter', 'nowhere');
  assert.match(await page.text('#certificate-rows'), /Nothing matches/);
  await page.click('#certificate-reset');
  assert.equal(await page.eval('location.hash'), '#certificates');
  assert.equal(await order(), 'web2,web1,web10');

  // Columns: shown at once, kept for the next visit, and one step back to the standard set.
  const standard = await labels();
  await page.eval("document.querySelector('#certificate-columns').focus()");
  await page.key('Enter', 13, '\r');
  assert.ok(await page.visible('#certificate-columns-menu:popover-open'));
  await page.click('#certificate-column-serial');
  await page.click('#certificate-column-renewal');
  assert.match(await page.text('#certificate-rows'), /0a02/);
  assert.equal((await labels()).includes('Renewal'), false);
  assert.equal(await page.eval('Vernimp.tables.menuOpen()'), true, 'an automatic refresh waits for the menu');
  await page.key('Escape', 27);
  assert.equal(await page.eval('document.activeElement.id'), 'certificate-columns');
  await page.eval('Vernimp.app.redraw()');
  assert.match(await labels(), /Serial number/);
  const kept = await page.eval("JSON.stringify(Object.entries(localStorage).filter(([k]) => k.startsWith('vernimp-table:')))");
  assert.match(kept, /serial/);
  assert.doesNotMatch(kept, /web|alpha|nowhere/i, 'no search text or data is stored');
  await page.click('#certificate-columns');
  await page.click('#certificate-columns-menu [data-table-columns-reset]');
  assert.equal(await labels(), standard);
  assert.equal(await page.eval("Object.keys(localStorage).some((k) => k.startsWith('vernimp-table:'))"), false);
  await page.key('Escape', 27);

  // Narrow: the headings are gone, a list of orders takes over and nothing hidden takes focus.
  for (const width of [1000, 360]) {
    await page.size(width, 800);
    // In a narrow window one button opens the choices.
    if (width === 360) {
      assert.equal(await page.visible('#certificate-order'), false);
      await page.click('#certificate-narrow');
      assert.equal(await page.eval("document.querySelector('#certificate-narrow').getAttribute('aria-expanded')"), 'true');
    }
    assert.ok(await page.visible('#certificate-order'), 'order list at ' + width);
    assert.equal(await page.eval("getComputedStyle(document.querySelector('#certificate-sort-name')).visibility"), 'hidden');
    await page.fill('#certificate-order', '-expires');
    assert.equal(await order(), 'web10,web1,web2');
    assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), 'fits at ' + width);
  }
  await page.size(1280, 900);
  assert.equal(await page.visible('#certificate-order'), false);
  assert.deepEqual(page.problems, []);
});

test('a slow or failed server list shows neither old rows nor an old answer', async (t) => {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.goto(new URL('../../static/index.html?sample#certificates', import.meta.url).href);
  await page.wait("document.querySelector('#certificate-filter')", 'certificates', 5000);
  await page.eval(`(() => {
    const V = window.Vernimp;
    window.waiting = [];
    const spec = { caption: 'Things', noun: 'things', placeholder: 'Search', sort: 'name', columns: [{ id: 'name', label: 'Name', sort: true, cell: (x) => x.name }] };
    const read = (params) => new Promise((done, fail) => window.waiting.push({ params, done: (...names) => done({ things: names.map((name) => ({ name })), total: names.length, all: 9, next: '' }), fail }));
    const load = () => V.tables.readPages('thing', spec, read, 'things');
    const given = (d) => [d.things, { ...spec, remote: { total: d.total, all: d.all, load, spec: given } }];
    V.views.certificates = { section: 'certificates', title: 'Things', load, render: (d) => V.tables.list('thing', ...given(d)) };
  })()`);
  await page.eval("location.hash = '#certificates?q=start'");
  await page.wait('window.waiting.length === 1', 'the first question', 5000);
  assert.deepEqual(await page.eval('window.waiting[0].params'), { q: 'start', sort: 'name', limit: '50' });
  await page.eval("window.waiting.shift().done('first')");
  await page.wait("document.querySelector('#thing-rows td')", 'rows', 5000);
  const count = (n) => page.wait(`window.waiting.length === ${n}`, n + ' questions', 5000);
  await page.fill('#thing-filter', 'one');
  await count(1);
  await page.fill('#thing-filter', 'two');
  await count(2);
  assert.deepEqual(await page.eval('window.waiting.map((w) => w.params.q)'), ['one', 'two']);
  await page.eval("window.waiting[1].done('newest'); window.waiting[0].done('stale')");
  await page.wait("document.querySelector('#thing-rows td')?.textContent === 'newest'", 'the newest answer', 5000);
  await page.eval('new Promise((done) => setTimeout(done, 50))');
  assert.equal(await page.text('#thing-rows td'), 'newest');
  assert.equal(await page.text('#thing-filter-count'), '1 matching, 9 in total');
  await page.eval('window.waiting = []');
  await page.click('#thing-sort-name');
  await count(1);
  assert.equal(await page.eval('window.waiting[0].params.sort'), '-name');
  await page.eval("window.waiting.shift().fail(Object.assign(new Error('The request failed.'), { status: 500 }))");
  await page.wait("!document.querySelector('#thing-error').hidden", 'the failure', 5000);
  assert.equal(await page.text('#thing-rows'), '');
  assert.equal(await page.text('#thing-filter-count'), '');
  assert.match(await page.text('#thing-error'), /could not be loaded/);
  await page.click('#thing-error button');
  await count(1);
  await page.eval("window.waiting.shift().done('again')");
  await page.wait("document.querySelector('#thing-rows td')?.textContent === 'again'", 'the second try', 5000);
  assert.ok(await page.eval("document.querySelector('#thing-error').hidden"));
  assert.deepEqual(page.problems, []);
});
