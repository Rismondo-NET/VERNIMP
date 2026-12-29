// The shared table: typed order, search, filters, columns, address and keyboard. Synthetic rows only.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import vm from 'node:vm';
import { launch } from './browser.mjs';
import { serveConsole } from './static-console.mjs';

const origin = await serveConsole();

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

test('a list knows that it was searched or filtered, also when every row matches', () => {
  const ask = (hash) => { const { tables } = fixture({ hash }); tables.list('thing', [things[0]], spec); return [tables.searched('thing'), tables.matching('thing').length]; };
  assert.deepEqual(ask('#things?sort=-name'), [false, 1], 'an order leaves nothing out');
  for (const hash of ['#things?q=red', '#things?state=on', '#things?period=7']) assert.deepEqual(ask(hash), [true, 1], hash);
  assert.deepEqual(ask('#things?q=nothing'), [true, 0]);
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
  await page.goto(origin + '/?sample#certificates');
  await page.wait("document.querySelector('#certificate-filter')", 'certificates', 5000);
  await page.eval(`(async () => {
    const V = window.Vernimp, demo = V.api.call, base = (await demo('certificates')).certificates[0];
    const day = (n) => new Date(Date.UTC(2026, 5, n)).toISOString();
    window.rows = [['web10', 3, 'Beta CA', '0a01'], ['web2', 1, 'Alpha CA', '0a02'], ['web1', 2, 'Beta CA', '0a03']].map(([name, n, ca, serial]) =>
      ({ ...base, id: name, name, names: [name + '.example.test'], notAfter: day(n), servedNotAfter: day(n), caProfile: ca, serial, ownerTeamName: 'Team ' + n, totalBindings: n }));
    V.api.call = async (method, options) => /^certificates/.test(method) ? { certificates: window.rows } : demo(method, options);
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
  await page.eval("document.querySelector('#certificate-add').focus()");
  await page.key('Enter', 13, '\r');
  assert.equal(await page.eval('document.activeElement.id'), 'certificate-field');
  await page.key('Escape', 27);
  assert.equal(await page.eval('document.activeElement.id'), 'certificate-add');
  await page.click('#certificate-add');
  await page.fill('#certificate-field', 'ca');
  await page.fill('#certificate-value', 'Alpha CA');
  await page.click('#certificate-apply');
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

  // Columns: shown on Apply, kept for the next visit, and one step back to the standard set.
  const standard = await labels();
  await page.eval("document.querySelector('#certificate-columns').focus()");
  await page.key('Enter', 13, '\r');
  assert.ok(await page.visible('#modal[open] .column-editor'));
  await page.fill('[aria-label="Add column"]', 'serial');
  await page.click('[data-field=renewal] [data-edit=trash]');
  assert.equal(await labels(), standard);
  await page.click('.column-editor .primary');
  assert.match(await page.text('#certificate-rows'), /0a02/);
  assert.equal((await labels()).includes('Renewal'), false);

  assert.equal(await page.eval('document.activeElement.id'), 'certificate-columns');
  await page.eval('Vernimp.app.redraw()');
  assert.match(await labels(), /Serial number/);
  const kept = await page.eval("JSON.stringify(Object.entries(localStorage).filter(([k]) => k.startsWith('vernimp-table:')))");
  assert.match(kept, /serial/);
  assert.doesNotMatch(kept, /web|alpha|nowhere/i, 'no search text or data is stored');
  await page.click('#certificate-columns');
  await page.click('[data-table-columns-reset]');
  await page.click('.column-editor .primary');
  assert.equal(await labels(), standard);
  assert.equal(await page.eval("Object.keys(localStorage).some((k) => k.startsWith('vernimp-table:'))"), false);

  // The headings still work. A folded column also has an entry in Sort by.
  for (const width of [900, 360]) {
    await page.size(width, 800);
    assert.ok(await page.visible('#certificate-sort-name'));
    assert.ok(await page.visible('#certificate-add'));
    assert.ok(await page.visible('#certificate-columns'));
    if (width === 360) {
      assert.ok(await page.visible('#certificate-order'));
      await page.fill('#certificate-order', '-expires');
      assert.equal(await order(), 'web10,web1,web2');
    }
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
  await page.goto(origin + '/?sample#certificates');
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
  await page.idle();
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

test('widths fill the box, an edge takes from the next columns first, and nothing gets narrower than it may', () => {
  const { spread, moveEdge } = fixture().tables, whole = (list) => [...list].map(Math.round), total = (list) => list.reduce((a, b) => a + b, 0);
  assert.deepEqual(whole(spread([100, 200, 100], [50, 50, 50], 800)), [200, 400, 200]);
  assert.deepEqual(whole(spread([100, 200, 100], [90, 50, 50], 200)), [90, 60, 50], 'the others give way to a column at its least');
  assert.deepEqual(whole(spread([100, 200], [90, 80], 100)), [90, 80], 'a small box is scrolled');
  const from = [200, 200, 200], least = [80, 80, 80];
  const move = (at, by, box = 600, start = from) => whole(moveEdge(start, least, at, by, box));
  assert.deepEqual(move(0, 50), [250, 150, 200]);
  assert.deepEqual(move(0, 200), [400, 80, 120], 'the nearest gives first');
  assert.deepEqual(move(0, 300), [500, 80, 80], 'then the table gets wider than its box');
  assert.deepEqual(move(0, 5000), [600, 80, 80], 'and a column at most as wide as the box');
  assert.deepEqual(move(1, -50), [200, 150, 250]);
  assert.deepEqual(move(1, -500), [200, 80, 320]);
  assert.deepEqual(move(0, -100, 600, [400, 200, 200]), [300, 200, 200], 'a table that is too wide shrinks first');
  assert.deepEqual(move(0, -300, 600, [400, 200, 200]), [100, 300, 200]);
  for (const by of [-300, -7, 0, 90, 230]) assert.equal(total(move(0, by)), 600, 'the edge follows and the table keeps its width: ' + by);
  assert.deepEqual(from, [200, 200, 200]);
});

test('a heading has an edge to move, except the last one, and a list without a choice of columns can still be reset', () => {
  const edges = (markup) => [...markup.text.matchAll(/data-table-width="([^"]*)" role="separator" tabindex="0"[^>]*aria-label="([^"]*)"/g)].map((m) => m[1] + ': ' + m[2]);
  const shown = fixture().tables.list('thing', things, { ...spec, columns: [...spec.columns, { id: 'actions', label: '', locked: true, cell: () => 'x' }] });
  assert.deepEqual(edges(shown), ['name: Width of Name'], 'the last named column takes the rest');
  assert.match(shown.text, /aria-label="Name" aria-sort="ascending"/, 'the edge is not a part of the name of the heading');
  const fixed = { ...spec, quiet: true, columns: spec.columns.slice(0, 2).map((c) => ({ ...c, locked: true, optional: false })) };
  const button = /id="thing-columns" (hidden)?/, bar = /class="inventory-controls" (hidden)?/;
  const before = fixture().tables.list('thing', things, fixed).text;
  assert.equal(button.exec(before)[1], 'hidden');
  assert.equal(bar.exec(before)[1], 'hidden');
  const after = fixture({ storage: { 'vernimp-table::usr_1:thing': '{"widths":{"name":0.5}}' } }).tables.list('thing', things, fixed).text;
  assert.equal(button.exec(after)[1], undefined);
  assert.equal(bar.exec(after)[1], undefined);
  assert.match(after, /data-table-columns-reset aria-disabled="false"/);
  assert.doesNotMatch(after, /<fieldset>/);
});

test('the issuer reads as a name and any other text stays', () => {
  const { issuerName, issuer } = fixture().ui;
  for (const [text, name] of [["CN=YR1,O=Let's Encrypt,C=US", "Let's Encrypt YR1"], ['CN=Example Issuing CA 2,O=Example GmbH,C=AT', 'Example Issuing CA 2'],
    ['O=Example\\, Inc.,C=US', 'Example, Inc.'], ['C=US, O=Other, CN=R3', 'Other R3'], ['OU=x,C=US', 'OU=x,C=US'], ['Test CA', 'Test CA'], ['', ''], [undefined, '']])
    assert.equal(issuerName(text), name);
  assert.match(issuer('CN=<b>,O=Other').text, /title="CN=&lt;b&gt;,O=Other">Other &lt;b&gt;</);
  assert.match(issuer('').text, />Unknown</);
});

test('an issuer is read only when its text is clear, and one list tells different issuers apart', () => {
  const V = fixture(), { issuerName, issuers } = V.ui;
  for (const text of ['OU=Ops\\,CN=Example Root,O=Vendor,CN=A,CN=B', 'CN=A,CN=B,O=C', 'O=One,O=Two', 'CN=a\\2Cb,O=C', 'CN=A,O=Example, Inc.', 'CN="open,O=C', 'CN=,O=C', '/CN=A/O=B', 'L=x,CN'])
    assert.equal(issuerName(text), text, 'the full text');
  assert.equal(issuerName('OU=Ops\\,CN=Example Root,O=Vendor'), 'Vendor');
  assert.equal(issuerName('CN=Issuing 1, O="Example, ""Inc"""'), 'Example, "Inc" Issuing 1');
  const shown = (...texts) => { const cell = issuers(texts); return texts.map((text) => />([^<]*)</.exec(cell(text).text)[1]); };
  assert.deepEqual(shown('CN=Example CA,O=Example East', 'CN=Example CA,O=Example West', 'CN=R3,O=Other'), ['Example CA (Example East)', 'Example CA (Example West)', 'Other R3']);
  assert.deepEqual(shown('OU=East,O=Example', 'OU=West,O=Example'), ['Example (East)', 'Example (West)']);
  assert.deepEqual(shown('CN=Example CA,O=Example,C=AT', 'CN=Example CA,O=Example,C=DE'), ['CN=Example CA,O=Example,C=AT', 'CN=Example CA,O=Example,C=DE']);
  assert.deepEqual(shown('CN=Example CA,O=Example', 'O=Example, CN=Example CA'), ['Example CA', 'Example CA'], 'one issuer in two spellings');
  assert.deepEqual(shown('CN=Ex (Ex B),O=Ex', 'CN=Ex,O=Ex B', 'CN=Ex,O=Ex C'), ['CN=Ex (Ex B),O=Ex', 'CN=Ex,O=Ex B', 'Ex (Ex C)'], 'a name that looks like another one');
  // What "+" joins is one step of the name, and the order of the steps counts. The other way round it is the same name.
  const joined = ['CN=Root+OU=East,O=Example', 'CN=Root,OU=East,O=Example'];
  assert.deepEqual(shown(...joined), joined);
  assert.deepEqual(shown('CN=Root,OU=East,OU=West', 'CN=Root,OU=West,OU=East'), ['Root (East, West)', 'Root (West, East)']);
  assert.deepEqual(shown('CN=Root+OU=East,O=Example,C=AT', 'C=AT, O=Example, OU=East+CN=Root'), ['Example Root', 'Example Root']);
  const chain = ['CN=Ex (Ex B),O=Ex', 'CN=Ex,O=Ex B', 'CN=Ex,O=Ex C', 'CN=CN=Ex (Ex B)\\,O=Ex'];
  assert.deepEqual(shown(...chain), [chain[0], chain[1], 'Ex (Ex C)', chain[3]], 'a name that looks like the full text of another one');
  // By the short name, then by the full text. Without an issuer comes last.
  const rows = ['CN=Example CA,O=Example West', 'CN=Zeta CA', '', 'CN=Example CA,O=Example East', 'CN=Alpha CA'].map((issuer) => ({ issuer }));
  const order = (direction) => V.tables.sorted(rows, V.tables.issuerColumn(rows, (x) => x.issuer), direction).map((x) => rows.indexOf(x)).join('');
  assert.equal(order('asc'), '43012');
  assert.equal(order('desc'), '10342');
});

test('the edge of a heading: mouse, keys, double-click, reload and reset', async (t) => {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage({ width: 1600 });
  const open = async () => {
    await page.goto(origin + '/?sample#certificates');
    await page.wait("document.querySelector('#certificate-width-name[aria-valuenow]')", 'certificates', 8000);
  };
  await open();
  const widths = () => page.eval("[...document.querySelectorAll('#certificate-rows thead th')].map((h) => h.getBoundingClientRect().width)");
  const near = (a, b, what, by = 1.5) => assert.ok(a.length === b.length && a.every((w, i) => Math.abs(w - b[i]) <= by), `${what}: ${a.map(Math.round)} / ${b.map(Math.round)}`);
  const height = () => page.eval("document.querySelector('#certificate-rows table').offsetHeight");
  const over = () => page.eval("(() => { const w = document.querySelector('#certificate-rows .table-wrap'); return w.scrollWidth - w.clientWidth; })()");
  const place = () => page.eval("(() => { const r = document.querySelector('#certificate-width-name').getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2, width: r.width, height: r.height }; })()");
  const mouse = (type, at, more = {}) => page.cdp('Input.dispatchMouseEvent', { type, x: at.x, y: at.y, button: 'left', buttons: type === 'mouseReleased' ? 0 : 1, clickCount: 1, ...more });
  const hash = await page.eval('location.hash');
  const start = await widths(), tall = await height(), at = await place();
  assert.ok(at.width >= 24 && at.height >= 24, 'the target is large enough');
  assert.equal(await page.eval(`document.elementFromPoint(${at.x}, ${at.y}).id`), 'certificate-width-name');

  // Taking hold of the edge changes nothing. It follows the pointer, and a refresh waits meanwhile.
  await mouse('mousePressed', at);
  near(await widths(), start, 'no jump at the start');
  await mouse('mouseMoved', { x: at.x + 1, y: at.y });
  near(await widths(), start, 'no jump with the first step');
  assert.equal(await height(), tall);
  assert.equal(await page.eval('Vernimp.tables.menuOpen()'), true, 'an automatic refresh waits');
  await mouse('mouseMoved', { x: at.x - 60, y: at.y });
  near(await widths(), start.map((w, i) => (i === 0 ? w - 60 : i === 1 ? w + 60 : w)), 'the edge is below the pointer');
  // Escape puts the widths back.
  await page.key('Escape', 27);
  near(await widths(), start, 'as before the drag');
  await mouse('mouseReleased', { x: at.x - 60, y: at.y });
  assert.equal(await page.eval("Object.keys(localStorage).some((k) => k.startsWith('vernimp-table:'))"), false);

  await mouse('mousePressed', at);
  await mouse('mouseMoved', { x: at.x - 80, y: at.y });
  await mouse('mouseReleased', { x: at.x - 80, y: at.y });
  const dragged = await widths();
  near(dragged, start.map((w, i) => (i === 0 ? w - 80 : i === 1 ? w + 80 : w)), 'dragged');
  assert.equal(await page.eval('Vernimp.tables.menuOpen()'), false);
  assert.equal(await page.eval('location.hash'), hash, 'letting go of the edge does not sort');
  assert.equal(await over(), 0);

  // The arrow keys, and what a screen reader says.
  const said = () => page.eval("(() => { const e = document.querySelector('#certificate-width-name'); return [e.role, e.ariaLabel, e.ariaOrientation, Number(e.ariaValueNow), e.ariaValueText]; })()");
  await page.eval("document.querySelector('#certificate-width-name').focus()");
  await page.key('ArrowRight', 39);
  near(await widths(), dragged.map((w, i) => (i === 0 ? w + 16 : i === 1 ? w - 16 : w)), 'one step');
  const now = Math.round((await widths())[0]);
  assert.deepEqual(await said(), ['separator', 'Width of Certificate', 'vertical', now, now + ' pixels']);

  // They are kept for the next visit and through a redraw, which also keeps the focus.
  const kept = await widths();
  await page.eval('Vernimp.app.redraw()');
  await page.wait("document.querySelector('#certificate-rows table.is-sized')", 'the redrawn list', 5000);
  near(await widths(), kept, 'redrawn');
  await open();
  near(await widths(), kept, 'after a reload');

  // Another window: the same shares. Only the last visible column loses its edge.
  await page.size(1300, 900);
  await page.wait("document.querySelector('#certificate-rows table').getBoundingClientRect().width < 1100", 'the narrow table', 5000);
  assert.equal(await over(), 0);
  for (const width of [1000, 390]) {
    await page.size(width, 900);
    assert.equal(await page.visible('#certificate-width-name'), await page.visible('#certificate-sort-system'));
    assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), 'fits at ' + width);
  }
  await page.size(1600, 900);
  await page.wait("document.querySelector('#certificate-rows table').getBoundingClientRect().width > 1200", 'the wide table', 5000);
  near(await widths(), kept, 'back in the first window');

  // A column more: the others give way, and the table still fills its box.
  await page.click('#certificate-columns');
  await page.fill('[aria-label="Add column"]', 'serial');
  await page.click('.column-editor .primary');
  assert.equal((await widths()).length, kept.length + 1);
  assert.equal(await over(), 0);
  await page.click('#certificate-columns');
  await page.click('[data-field=serial] [data-edit=trash]');
  await page.click('.column-editor .primary');
  near(await widths(), kept, 'without it as before');

  // To the least width: nothing lies over the next column. A double-click then fits the content on one line.
  await page.eval("document.querySelector('#certificate-width-name').focus()");
  for (let i = 0; i < 60; i++) await page.eval("document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true, cancelable: true }))");
  const cut = "[...document.querySelectorAll('#certificate-rows :is(th, td)')].filter((c) => { const r = document.createRange(); r.selectNodeContents(c); const box = c.getBoundingClientRect(); return [...c.querySelectorAll('a, button, .state, .tag')].some((e) => e.getClientRects().length && e.getBoundingClientRect().right > box.right + 1); }).length";
  assert.equal(await page.eval(cut), 0, 'nothing is wider than its column');
  assert.ok((await widths())[0] < kept[0]);
  const edge = await place();
  for (const clickCount of [1, 2]) for (const type of ['mousePressed', 'mouseReleased']) await mouse(type, edge, { clickCount });
  const fitted = (await widths())[0];
  assert.ok(await page.eval("[...document.querySelectorAll('#certificate-rows tbody td:first-child')].every((td) => [...td.querySelectorAll('a, .tag')].every((e) => e.getBoundingClientRect().height < 30 && Math.abs(e.getBoundingClientRect().top - td.querySelector('a').getBoundingClientRect().top) < 12))"), 'name and environment are on one line');
  await page.eval("document.querySelector('#certificate-width-name').focus()");
  await page.key('ArrowRight', 39);
  await page.key('Enter', 13, '\r');
  assert.ok(Math.abs((await widths())[0] - fitted) <= 1.5, 'Enter does the same');

  // One button brings back the standard, columns and widths.
  await page.click('#certificate-columns');
  await page.click('[data-table-columns-reset]');
  await page.click('.column-editor .primary');
  near(await widths(), start, 'the standard widths');
  assert.equal(await page.eval("Object.keys(localStorage).some((k) => k.startsWith('vernimp-table:'))"), false);
  assert.deepEqual(page.problems, []);
});

/** The sample certificates in a browser, with helpers for the first edge. `kept` is what the browser remembered. */
async function edges(t) {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage({ width: 1600 });
  const address = origin + '/?sample#certificates';
  const key = "('vernimp-table:' + (Vernimp.app.session.activeTenantId || '') + ':' + Vernimp.app.session.user.id + ':certificate')";
  const at = async () => JSON.parse(await page.eval("(() => { const r = document.querySelector('#certificate-width-name').getBoundingClientRect(); return JSON.stringify({ x: r.x + r.width / 2, y: r.y + r.height / 2 }); })()"));
  const f = {
    page,
    async open(kept) {
      await page.goto(address);
      await page.wait("document.querySelector('#certificate-width-name[aria-valuenow]')", 'certificates', 8000);
      if (kept === undefined) return;
      await page.eval(`localStorage.setItem(${key}, ${JSON.stringify(kept)})`);
      await f.redraw();
    },
    async redraw() {
      await page.eval("document.querySelector('#certificate-rows').dataset.old = '1'; Vernimp.app.redraw()");
      await page.wait("document.querySelector('#certificate-rows:not([data-old]) #certificate-width-name[aria-valuenow]')", 'the redrawn list', 8000);
    },
    kept: () => page.eval(`JSON.parse(localStorage.getItem(${key}))`),
    anyWidths: () => page.eval("Object.entries(localStorage).some(([k, v]) => k.startsWith('vernimp-table:') && v.includes('widths'))"),
    widths: () => page.eval("[...document.querySelectorAll('#certificate-rows thead th')].map((h) => Math.round(h.getBoundingClientRect().width))"),
    over: () => page.eval("(() => { const w = document.querySelector('#certificate-rows .table-wrap'); return w.scrollWidth - w.clientWidth; })()"),
    limits: () => page.eval("(() => { const e = document.querySelector('#certificate-width-name'); return [e.ariaValueMin, e.ariaValueNow, e.ariaValueMax].map(Number); })()"),
    press: (key, times = 1, held = false) => page.eval(`for (let i = 0; i < ${times}; i++) document.getElementById('certificate-width-name').dispatchEvent(new KeyboardEvent('keydown', { key: '${key}', repeat: ${held} && i > 0, bubbles: true, cancelable: true }))`),
    async column(id) {
      await page.click('#certificate-columns');
      const remove = `[data-field="${id}"] [data-edit=trash]`;
      if (await page.exists(remove)) await page.click(remove);
      else await page.fill('[aria-label="Add column"]', id);
      await page.click('.column-editor .primary');
    },
    mouse: (type, p) => page.cdp('Input.dispatchMouseEvent', { type, x: p.x, y: p.y, button: 'left', buttons: type === 'mouseReleased' ? 0 : 1, clickCount: 1 }),
    async drag(by) {
      const p = await at(), to = { x: p.x + by, y: p.y };
      await f.mouse('mousePressed', p);
      await f.mouse('mouseMoved', to);
      return to;
    },
  };
  await f.open();
  return f;
}

test('a drag ends without saving when its table, its pointer or its session is gone', async (t) => {
  const f = await edges(t), { page } = f;
  const moving = () => page.eval('Vernimp.tables.menuOpen()');
  const start = await f.widths();

  // The rows are replaced below the pointer, as by the answer of a server list.
  let to = await f.drag(-60);
  assert.equal(await moving(), true);
  await page.eval("document.querySelector('#certificate-filter').value = 'e'; document.querySelector('#certificate-filter').dispatchEvent(new Event('input'))");
  assert.equal(await moving(), false, 'replaced');
  await f.mouse('mouseMoved', { x: to.x - 40, y: to.y });
  await f.mouse('mouseReleased', to);
  assert.equal(await f.anyWidths(), false, 'nothing is saved');
  await page.click('#certificate-reset');
  assert.deepEqual(await f.widths(), start);

  // The browser takes the pointer away.
  to = await f.drag(-60);
  await page.eval(`window.lost = new Promise((done) => document.addEventListener('lostpointercapture', () => setTimeout(done), { once: true }));
    { const edge = document.querySelector('#certificate-width-name'); for (let id = 0; id < 50; id++) if (edge.hasPointerCapture(id)) edge.releasePointerCapture(id); }`);
  await f.mouse('mouseMoved', { x: to.x - 5, y: to.y });
  await page.eval('window.lost');
  assert.equal(await moving(), false, 'lost');
  assert.deepEqual(await f.widths(), start);
  await f.mouse('mouseReleased', to);
  assert.equal(await f.anyWidths(), false);

  // Another pointer does not end it. Another session does.
  to = await f.drag(-60);
  await page.eval("document.querySelector('#certificate-rows td').dispatchEvent(new PointerEvent('pointerup', { pointerId: 4711, bubbles: true }))");
  assert.equal(await moving(), true, 'another pointer');
  await page.eval("window.before = Vernimp.app.session.activeTenantId; Vernimp.app.session.activeTenantId = 'other'");
  await f.mouse('mouseReleased', to);
  assert.equal(await f.anyWidths(), false, 'another session');
  await page.eval('Vernimp.app.session.activeTenantId = window.before');

  // The next page measures its lists, and letting go there saves nothing.
  await f.open();
  to = await f.drag(-60);
  await page.eval("location.hash = '#systems'");
  await page.wait("document.querySelector('#system-width-name[aria-valuenow]')", 'the edges of the next page', 8000);
  assert.equal(await moving(), false, 'left');
  await f.mouse('mouseReleased', to);
  assert.equal(await f.anyWidths(), false);
  assert.deepEqual(page.problems, []);
});

test('a column that comes back shares the box even at maximum width', async (t) => {
  const f = await edges(t);
  await f.press('ArrowLeft', 2);
  await f.column('system');
  await f.press('ArrowRight', 3);
  assert.equal(await f.over(), 0);
  await f.column('system');
  assert.equal(await f.over(), 0, 'the hidden column is back');
  await f.column('state');
  await f.press('ArrowRight');
  await f.column('state');
  assert.equal(await f.over(), 0, 'and once more');

  await f.press('ArrowRight', 60);
  assert.equal(await f.over(), 0);
  await f.redraw();
  assert.equal(await f.over(), 0);
  await f.column('system');
  assert.equal(await f.over(), 0);
  await f.column('system');
  assert.equal(await f.over(), 0);
  await f.open('{"widths":{"name":1,"system":0.8},"over":0.8}');
  assert.equal(await f.over(), 0, 'old wider layouts fit too');
});

test('stored widths that make no sense count as not stored', async (t) => {
  const f = await edges(t), start = await f.widths();
  const damaged = ['{"widths":{"name":"1","system":"2"}}', '{"widths":{"name":"0.5","system":"0.x"}}', '{"widths":{"name":99}}', '{"widths":{"name":1e999}}', '{"widths":{"name":-1,"system":0.5}}',
    '{"widths":{"name":{"toString":1},"system":0.5}}', '{"widths":[0.5,0.5]}', '{"widths":"0.5"}', '{"widths":{"name":0.5,"system":null}}', '{"widths":{"name":0.5},"over":50}', '{"widths":{"name":0.5},"over":"1"}'];
  for (const kept of damaged) {
    await f.open(kept);
    assert.deepEqual(await f.widths(), start, kept);
    await f.page.click('#certificate-columns');
    assert.equal(await f.page.eval("document.querySelector('[data-field=name] input').valueAsNumber"), start[0], kept);
    await f.page.key('Escape', 27);
  }
  await f.open('{"widths":{"name":0.2,"system":0.6}}');
  assert.ok((await f.widths())[0] < start[0] - 50, 'sound ones are used');
  // The next change writes sound numbers again.
  await f.open(damaged[0]);
  await f.press('ArrowLeft');
  const { widths } = await f.kept();
  assert.ok(Object.values(widths).every((w) => typeof w === 'number' && w > 0 && w <= 1), JSON.stringify(widths));
  assert.deepEqual(f.page.problems, []);
});

test('an edge says how far it can move, and one sample is measured per drawing', async (t) => {
  const f = await edges(t);
  // Each measurement asks for the style of the table.
  await f.page.eval("window.asked = 0; { const style = window.getComputedStyle; window.getComputedStyle = (...a) => { if (a[0].matches('table')) window.asked++; return style(...a); }; }");
  const asked = () => f.page.eval('[window.asked, window.asked = 0][0]');
  await f.redraw();
  const drawn = await f.limits();
  assert.ok(drawn[0] <= drawn[1] && drawn[1] > 0 && drawn[1] <= drawn[2], drawn.join());
  assert.equal(await asked(), 1, 'one sample for the new rows');
  await f.page.eval("document.querySelector('#certificate-width-name').focus()");
  const [least, now, most] = await f.limits();
  assert.equal(await asked(), 0, 'the first edge reuses the sample');
  assert.ok(least > 0 && least < now && now < most, [least, now, most].join());
  await f.press('ArrowLeft', 80);
  assert.deepEqual((await f.limits()).slice(0, 2), [least, least], 'the least width');
  assert.ok(Math.abs((await f.widths())[0] - least) <= 1);
  await f.press('ArrowRight', 120);
  const [, reached, end] = await f.limits();
  assert.equal(reached, end, 'the greatest width');
  assert.ok(Math.abs(end - most) <= 1);
  await f.press('ArrowLeft', 30, true);
  await f.press('ArrowRight', 3);
  assert.equal(await asked(), 0, 'the rows and their box are the same');
  // Another font size changes the least widths, but not the box. The next key moves the edge by one step from what is there.
  await f.press('ArrowLeft', 200);
  await f.page.eval("document.documentElement.style.fontSize = '22px'");
  await f.press('ArrowRight');
  const [larger, moved] = await f.limits();
  assert.ok(larger > least * 1.2, 'the least width of the larger text');
  assert.ok(Math.abs(moved - larger - 16) <= 1, `one step from there: ${larger}, ${moved}`);
  assert.ok(await asked() >= 1);
  await f.press('ArrowRight', 3);
  assert.equal(await asked(), 0, 'measured once for this font size');
  await f.page.eval("document.documentElement.style.fontSize = ''");
  await f.redraw();
  const redrawn = await asked();
  assert.ok(redrawn >= 1, 'widths of a person need the least widths of the new rows');
});

test('a menu is as wide as its longest entry, a check box has a line to press, and a table inside a fold stays in its box', async (t) => {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage({ width: 1280, height: 900 });
  const sample = origin + '/?sample';
  await page.goto(sample + '#settings/ca');
  await page.wait(`document.querySelector('[popovertarget="ca-more"]')`, 'the certificate authorities', 5000);
  await page.eval(`document.querySelector('[popovertarget="ca-more"]').click()`);
  const [menu, entry] = await page.eval(`(() => {
    const menu = document.querySelector('#ca-more'), text = document.createRange();
    return [menu.getBoundingClientRect().width, Math.max(...[...menu.querySelectorAll('button, .button')].map((e) => (text.selectNodeContents(e), text.getBoundingClientRect().width)))];
  })()`);
  assert.ok(entry > 0 && menu >= entry && menu <= entry + 60, `the menu has ${menu} px, its longest entry ${entry} px`);

  await page.eval(`location.hash = '#settings/policy'`);
  await page.wait(`document.querySelector('#policy-form label.check')`, 'the policy', 5000);
  for (const [width, least] of [[1280, 28], [390, 44]]) {
    await page.size(width, 900);
    const lines = await page.eval(`[...document.querySelectorAll('#policy-form .field-check > label.check')].filter((l) => l.getClientRects().length).map((l) => l.getBoundingClientRect().height)`);
    assert.ok(lines.length && lines.every((h) => h >= least), `${width} px: ${lines.join()}`);
  }

  await page.size(1280, 900);
  const out = await page.eval(`(() => {
    const { html, put } = Vernimp.ui, main = document.querySelector('#main');
    put(main, html\`<div class="folds">\${Vernimp.parts.fold('outer', 'Outer', '', html\`<section class="panel"><div class="table-wrap"><table><tr><td>Cell</td></tr></table></div></section>\`, true)}</div>\`);
    const box = main.querySelector('.panel').getBoundingClientRect(), wrap = main.querySelector('.table-wrap').getBoundingClientRect();
    return [box.left - wrap.left, wrap.right - box.right];
  })()`);
  assert.ok(out.every((px) => px <= 0.5), `the table stands out by ${out.join(' and ')} px`);
});

test('inventory geometry, active filters, copy and folded columns in both themes', async (t) => {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage({ width: 1440, height: 900 });
  await page.goto(origin + '/?sample#certificates');
  await page.wait("document.querySelector('#certificate-rows td')", 'certificates', 5000);
  await page.click('#certificate-add');
  await page.click('#certificate-apply');
  await page.click('#certificate-add');
  await page.fill('#certificate-field', 'environment');
  await page.click('#certificate-apply');
  assert.ok(await page.visible('[data-remove-filter=""]'));
  await page.click('[data-remove-filter=""]');
  assert.equal(await page.exists('[data-remove-filter]'), false);
  await page.click('#certificate-columns');
  await page.fill('[aria-label="Add column"]', 'serial');
  await page.click('.column-editor .primary');
  assert.match(await page.text('#certificate-columns'), /6\/13/);
  await page.eval("Object.defineProperty(navigator, 'clipboard', {value: {writeText: async text => window.copied = text}})");
  await page.click('#certificate-rows [data-action=copy-value]');
  assert.equal(await page.eval('window.copied'), await page.text('#certificate-rows td a'));
  assert.match(await page.text('#toast'), /Copied/);
  for (const scheme of ['light', 'dark']) {
    await page.scheme(scheme);
    for (const width of [1440, 900, 390]) {
      await page.size(width, 900);
      const measured = await page.eval(`(() => {
        const table = document.querySelector('#certificate-rows table'), wrap = table.parentNode;
        const head = table.querySelector('th'), cell = table.querySelector('td');
        const type = node => [getComputedStyle(node).fontSize, getComputedStyle(node).fontWeight];
        return [type(head), type(cell), head.offsetHeight, getComputedStyle(table.tHead).position,
          getComputedStyle(document.querySelector('.inventory-end')).fontSize,
          getComputedStyle(document.querySelector('#certificate-add')).borderRadius,
          getComputedStyle(wrap).overflowX, wrap.scrollWidth <= wrap.clientWidth + 1,
          document.documentElement.scrollWidth <= innerWidth,
          [...table.tBodies[0].rows].every(row => row.offsetHeight >= 56)];
      })()`);
      assert.deepEqual(measured, [['14px', '400'], ['14px', '400'], 48, 'sticky', '13px', '6px', 'visible', true, true, true], scheme + width);
      if (width === 390) {
        assert.match(await page.text('#certificate-rows td:first-child .inventory-field:last-child'), /Serial number/);
        assert.ok(await page.visible('#certificate-rows td:first-child .inventory-field:last-child'));
      }
    }
  }
  assert.deepEqual(page.problems, []);
});

test('agent headings, values and copy buttons stay aligned after resizing', async (t) => {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage({ width: 900, height: 900 });
  await page.goto(origin + '/?sample#certificates');
  await page.wait("document.querySelector('#certificate-filter')", 'console', 5000);
  await page.eval(`(() => {
    const { api } = Vernimp, demo = api.call;
    const hosts = ['Node', 'A longer name'].map((hostname, i) => ({
      id: 'h' + i, hostname, agent_version: '2.0', state: 'active', environment: 'lab', mode: 'deliver',
    }));
    api.call = (method, opts) => method === 'hosts' ? {hosts} : demo(method, opts);
    location.hash = '#systems?show=agents';
  })()`);
  await page.wait("document.querySelector('#agent-sort-version')", 'agents', 5000);
  await page.click('#agent-add');
  await page.fill('#agent-field', 'environment');
  await page.click('#agent-apply');
  for (const width of [900, 1440, 390, 900]) {
    await page.size(width, 900);
    if (width === 1440) {
      await page.click('#agent-columns');
      await page.fill('.column-editor [name=height]', '48');
      await page.click('.column-editor .primary');
      assert.deepEqual(await page.eval("[...document.querySelectorAll('#agent-rows tbody tr')].map(row => row.offsetHeight)"), [48, 48]);
      await page.eval("document.querySelector('#agent-width-name').focus()");
      await page.key('ArrowRight', 39);
    }
    const result = await page.eval(`(() => {
      const table = document.querySelector('#agent-rows table');
      const left = node => {
        const range = document.createRange();
        range.selectNodeContents(node);
        return range.getBoundingClientRect().left;
      };
      const offsets = [...table.tHead.rows[0].cells].flatMap((head, i) => {
        if (head.hidden || !head.textContent) return [];
        const label = (head.querySelector('button') || head).firstChild;
        const cell = table.tBodies[0].rows[0].cells[i];
        const start = cell.querySelector('a, .state') || cell.firstChild;
        return [[cell.dataset.label, left(label) - left(start)]];
      });
      return { offsets, copies: [...table.querySelectorAll('[data-action=copy-value]')].map(b => b.getBoundingClientRect().left) };
    })()`);
    if (width === 900) assert.ok(result.offsets.some(([label]) => label === 'Agent version'));
    for (const [label, delta] of result.offsets) assert.ok(Math.abs(delta) <= 1, label + ' at ' + width + ' offset ' + delta);
    assert.equal(result.copies.length, 2);
    assert.equal(result.copies[0], result.copies[1]);
    if (width === 390) assert.ok(await page.eval(`(() => {
      const box = selector => document.querySelector(selector).getBoundingClientRect();
      return box('#agent-reset').top === box('#agent-remove-environment').top &&
        box('#agent-order').top >= box('#agent-reset').bottom && box('#agent-order').width === box('.inventory-active').width;
    })()`));
  }
  assert.deepEqual(page.problems, []);
});

test('inventory keeps its rows on a failed remote batch and has a manual fallback', async (t) => {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.goto(origin + '/?sample#certificates');
  await page.wait("document.querySelector('#certificate-filter')", 'console', 5000);
  await page.eval(`(() => {
    const V = Vernimp, main = document.querySelector('#main');
    const all = Array.from({length: 160}, (_, i) => ({name: 'Item ' + i}));
    const spec = { inventory: true, caption: 'Items', placeholder: 'Search', columns: [
      {id: 'name', label: 'Name', locked: true, cell: row => row.name},
    ] };
    let failed = false;
    const load = async () => {
      if (!failed) { failed = true; throw new Error('Try later'); }
      return all.slice(0, V.tables.query('remote', spec).limit);
    };
    const given = rows => [rows, {...spec, remote: {total: all.length, load, spec: given}}];
    window.drawList = () => {
      V.ui.put(main, V.tables.list('remote', ...given(all.slice(0, V.tables.query('remote', spec).limit))));
      V.tables.bind(main);
    };
    drawList();
  })()`);
  const count = 'document.querySelectorAll("#remote-rows tbody tr").length';
  await page.eval("document.querySelector('#remote-filter-count').scrollIntoView()");
  await page.wait("!document.querySelector('#remote-more').hidden", 'retry', 3000);
  assert.equal(await page.eval(count), 50);
  assert.match(await page.text('#remote-filter-count'), /More rows could not be loaded/);
  await page.click('#remote-more');
  await page.wait(count + ' === 100', 'second batch', 3000);
  await page.eval('window.IntersectionObserver = undefined; drawList()');
  assert.ok(await page.visible('#remote-more'));
  await page.click('#remote-more');
  await page.wait(count + ' === 150', 'manual batch', 3000);
  await page.click('#remote-more');
  await page.wait(count + ' === 160', 'final batch', 3000);
  assert.equal(await page.visible('#remote-more'), false);
  assert.deepEqual(await page.eval("[...document.querySelectorAll('#remote-rows td')].map(e => e.textContent)"), Array.from({length: 160}, (_, i) => 'Item ' + i));
  assert.deepEqual(page.problems, []);
});

test('inventory draft, keyboard and drag order, numeric widths, heights and older preferences', async (t) => {
  const f = await edges(t), { page } = f;
  const open = () => page.click('#certificate-columns');
  const apply = () => page.click('.column-editor .primary');
  const order = () => page.eval("[...document.querySelectorAll('.column-field')].map(e => e.dataset.field)");
  const height = () => page.eval("getComputedStyle(document.querySelector('#certificate-rows td')).getPropertyValue('--inventory-row')");
  const start = await f.widths();
  for (const close of ['Escape', '#close-modal', '[data-cancel]']) {
    await open();
    assert.equal(await page.eval('document.activeElement.id'), 'close-modal');
    await page.key('Tab', 9);
    assert.ok(await page.eval("document.activeElement.matches('[data-field=name] input')"));
    assert.equal(await page.exists('[data-field=name] button[data-edit=trash]'), false);
    await page.fill('[name=height]', '48');
    await page.fill('[data-field=name] input', '350');
    await page.click('[data-field=system] [data-edit=trash]');
    assert.deepEqual(await f.widths(), start);
    if (close === 'Escape') await page.key('Escape', 27);
    else await page.click(close);
    assert.equal(await page.eval('document.activeElement.id'), 'certificate-columns');
    assert.equal(await f.kept(), null);
  }
  await open();
  const original = await order();
  await page.eval("document.querySelector('[data-field=system] [data-edit=down]').focus()");
  await page.key('Enter', 13, '\r');
  assert.match(await page.text('.column-editor [role=status]'), /System, position 3 of 5/);
  const point = (id) => page.eval(`(() => { const r = document.querySelector('[data-field=${id}] span').getBoundingClientRect(); return {x:r.x+6,y:r.y+10} })()`);
  const from = await point('system'), to = await point(original[3]);
  await f.mouse('mouseMoved', from);
  await f.mouse('mousePressed', from);
  await f.mouse('mouseMoved', { ...from, y: from.y + 12 });
  await f.mouse('mouseMoved', to);
  await f.mouse('mouseMoved', to);
  await f.mouse('mouseReleased', to);
  assert.equal((await order())[3], 'system');
  await page.fill('[data-field=name] input', '350');
  await page.fill('[name=height]', '64');
  await apply();
  assert.equal((await f.widths())[0], 350);
  assert.equal(await height(), '64px');
  await f.redraw();
  assert.equal((await f.widths())[0], 350);
  assert.equal(await height(), '64px');
  assert.equal(await page.eval("document.querySelector('#certificate-rows td:nth-child(4)').dataset.label"), 'System');
  await open();
  await page.click('[data-table-columns-reset]');
  assert.deepEqual(await order(), original);
  assert.equal(await height(), '64px');
  await page.click('[data-cancel]');
  assert.equal((await f.widths())[0], 350);
  await open();
  await page.click('[data-table-columns-reset]');
  await apply();
  assert.equal(await height(), '56px');
  assert.equal(await f.kept(), null);
  await f.open('{"columns":{"name":false,"serial":true},"order":["gone","serial","serial","name"],"height":97}');
  await open();
  assert.deepEqual(await order(), ['name', 'serial', ...original.slice(1)]);
  await page.click('[data-cancel]');
  await f.open('{"version":42,"order":{},"height":48,"columns":{"serial":true}}');
  await open();
  assert.deepEqual(await order(), original);
  assert.equal(await height(), '56px');
  assert.deepEqual(page.problems, []);
});

test('inventory drawer fits small viewports and keeps every chosen field reachable', async (t) => {
  const f = await edges(t), { page } = f;
  await page.cdp('Emulation.setEmulatedMedia', { features: [{ name: 'forced-colors', value: 'active' }, { name: 'prefers-reduced-motion', value: 'reduce' }] });
  await page.click('#certificate-columns');
  const add = '[aria-label="Add column"]';
  const choices = await page.eval(`[...document.querySelector('${add}').options].slice(1).map(o=>o.value)`);
  assert.deepEqual(choices, ['ca', 'bindings', 'team', 'key', 'serial', 'sans', 'template', 'dns']);
  for (const id of choices) await page.fill(add, id);
  await page.click('[data-field=serial] [data-edit=fit]');
  assert.ok(await page.eval("document.querySelector('[data-field=serial] input').valueAsNumber > 0"));
  for (const width of [1440, 900, 390, 320]) {
    await page.size(width, 550);
    assert.ok(await page.eval(`(() => {
      const area = document.querySelector('.column-scroll'), footer = document.querySelector('.column-actions');
      return area.scrollWidth <= area.clientWidth && footer.getBoundingClientRect().bottom <= innerHeight &&
        document.documentElement.scrollWidth <= innerWidth && document.querySelector('#modal').offsetWidth === Math.min(innerWidth,444);
    })()`), String(width));
  }
  await page.fill('[name=height]', '48');
  await page.click('.column-editor .primary');
  assert.match(await page.text('#certificate-columns'), /13\/13/);
  for (const width of [320, 390, 900, 1440]) {
    await page.size(width, 800);
    assert.equal(await page.eval(`(() => {
      const row = document.querySelector('#certificate-rows tbody tr');
      const labels = [...row.querySelectorAll('td:not([hidden]), .inventory-field > span:first-child')].filter(e => e.offsetWidth).map(e => e.dataset.label ?? e.textContent);
      return new Set(labels.filter(Boolean)).size;
    })()`), 13);
    assert.equal(await f.over(), 0);
  }
  assert.equal((await f.kept()).height, 48);
  assert.deepEqual(page.problems, []);
});

test('another window can change the columns while this drawer holds a draft', async (t) => {
  const f = await edges(t), { page } = f;
  await page.click('#certificate-columns');
  await page.fill('.column-editor [name=height]', '64');
  // Change storage before resize, without delivering a storage event yet.
  await page.eval(`window.tableKey = 'vernimp-table:' + (Vernimp.app.session.activeTenantId || '') + ':' + Vernimp.app.session.user.id + ':certificate';
    localStorage.setItem(tableKey, JSON.stringify({columns:{serial:true},order:['serial','system']}))`);
  await page.size(390, 844);
  assert.match(await page.text('#certificate-columns'), /6\/13/);
  assert.ok(await page.visible('#certificate-rows td[data-label="Serial number"], #certificate-rows td .inventory-field'));
  assert.equal(await page.eval("document.querySelector('#certificate-rows td:nth-child(2)').dataset.label"), 'Serial number');
  await page.click('[data-field=system] [data-edit=fit]');
  assert.ok(await page.eval("document.querySelector('[data-field=system] input').valueAsNumber > 0"));
  await page.eval("localStorage.removeItem(tableKey); dispatchEvent(new StorageEvent('storage', {key:tableKey}))");
  assert.match(await page.text('#certificate-columns'), /5\/13/);
  assert.equal(await page.eval("document.querySelector('.column-editor [name=height]').value"), '64');
  await page.click('.column-editor .primary');
  assert.equal((await f.kept()).height, 64);
  assert.deepEqual(page.problems, []);
});

test('a newer table record survives Apply, Reset, sort and resize while this window keeps edits', async (t) => {
  const f = await edges(t), { page } = f;
  const future = { version: 42, future: 'preserve' };
  await f.open(JSON.stringify(future));
  await page.click('#certificate-columns');
  await page.fill('.column-editor [name=height]', '64');
  await page.click('.column-editor .primary');
  assert.deepEqual(await f.kept(), future);
  await f.redraw();
  assert.equal(await page.eval("document.querySelector('#certificate-rows tbody tr').offsetHeight"), 64);
  await page.click('#certificate-columns');
  await page.click('[data-table-columns-reset]');
  await page.click('.column-editor .primary');
  assert.deepEqual(await f.kept(), future);
  await page.click('#certificate-sort-system');
  assert.deepEqual(await f.kept(), future);
  const widths = await f.widths();
  await f.press('ArrowLeft');
  assert.notDeepEqual(await f.widths(), widths);
  assert.deepEqual(await f.kept(), future);
});

test('the column draft survives reauthentication and is discarded on sign-out', async (t) => {
  const { page } = await edges(t);
  await page.click('#certificate-columns');
  await page.fill('.column-editor [name=height]', '64');
  await page.eval("Vernimp.app.expired = true; document.querySelector('#modal').close()");
  await page.idle();
  assert.equal(await page.eval("document.querySelector('.column-editor [name=height]')?.value"), '64');
  await page.eval("Vernimp.app.expired = false; document.querySelector('#modal').showModal()");
  await page.key('Escape', 27);
  assert.equal(await page.eval('document.activeElement.id'), 'certificate-columns');
  await page.click('#certificate-columns');
  await page.eval("Vernimp.app.passwordChanged('sample')");
  assert.equal(await page.exists('.column-editor'), false);
});

test('phone drawer controls have 44 pixel targets', async (t) => {
  const { page } = await edges(t);
  await page.cdp('Emulation.setTouchEmulationEnabled', { enabled: true });
  await page.click('#certificate-columns');
  for (const width of [390, 320]) {
    await page.size(width, 700);
    assert.deepEqual(await page.eval(`[...document.querySelectorAll('#modal :is(button,input,select)')]
      .filter(e=>e.offsetWidth<44 || e.offsetHeight<44).map(e=>e.outerHTML)`), []);
    assert.ok(await page.eval("document.querySelector('.column-scroll').scrollWidth <= document.querySelector('.column-scroll').clientWidth"));
  }
});

test('reordering preserves partial widths and removing a field drops its invalid size', async (t) => {
  const f = await edges(t), { page } = f;
  await page.click('#certificate-columns');
  await page.fill('[data-field=system] input', '-200');
  await page.click('[data-field=system] [data-edit=trash]');
  await page.click('.column-editor .primary');
  assert.equal((await f.kept()).widths, undefined);
  await page.click('#certificate-columns');
  await page.fill('[data-field=name] input', '');
  await page.cdp('Input.insertText', { text: '-' });
  assert.ok(await page.exists('[data-field=name] input:invalid'));
  await page.click('[data-field=state] [data-edit=down]');
  assert.ok(await page.exists('[data-field=name] input:invalid'));
  await page.click('.column-editor .primary');
  assert.ok(await page.visible('#modal[open]'));
  await page.fill('[data-field=name] input', '350');
  await page.click('.column-editor .primary');
  assert.equal((await f.widths())[0], 350);
});

test('Sort by remains available after hiding the sorted heading', async (t) => {
  const f = await edges(t), { page } = f;
  await page.click('#certificate-sort-system');
  await f.column('system');
  assert.ok(await page.visible('#certificate-order'));
  assert.equal(await page.eval("document.querySelector('#certificate-order').value"), 'system');
  await f.column('system');
  assert.equal(await page.visible('#certificate-order'), false);
});
