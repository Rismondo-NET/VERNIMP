// The frame of the console: eight entries, every address of an earlier version, the tabs of an entry, and the search
// with its actions. Works on the files on disk and synthetic answers; no server and no account.
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { launch } from './browser.mjs';
import { readsFile, serveConsole } from './static-console.mjs';

const origin = await serveConsole();

const root = fileURLToPath(new URL('../../../', import.meta.url));
const script = (name) => readFileSync(join(root, 'web/static', name + '.js'), 'utf8');

/** Every list address before the entries came, with a filter as a bookmark or a mail carries it, and where it is now. */
const MOVED = [
  ['#consumers', '#systems'],
  ['#consumers?q=gr%C3%BCn&state=Paused&sort=-name', '#systems?q=gr%C3%BCn&state=Paused&sort=-name'],
  ['#consumers?certificate=crt_vpn', '#systems?certificate=crt_vpn'],
  ['#consumers/connections', '#systems?show=connections'],
  ['#consumers/connections?q=edge&state=ok', '#systems?show=connections&q=edge&state=ok'],
  ['#settings/connections', '#systems?show=connections'],
  ['#hosts', '#systems?show=hosts'],
  ['#hosts?q=web&state=active', '#systems?show=hosts&q=web&state=active'],
  ['#hosts?host=h1', '#systems?show=hosts&host=h1'],
  ['#hosts?diagnostics=DC01.example.test', '#systems?show=hosts&diagnostics=DC01.example.test'],
  ['#hosts?show=ldaps', '#systems?show=ldaps'],
  ['#hosts?show=ldaps&group=due', '#systems?show=ldaps&group=due'],
  ['#hosts?show=downloads', '#systems?show=downloads'],
  ['#consumers/retention?consumer=c1&state=rollback', '#systems?show=retention&consumer=c1&state=rollback'],
  ['#deployments', '#activity'],
  ['#deployments?q=vpn&state=failed', '#activity?q=vpn&state=failed'],
  ['#jobs', '#activity?show=jobs'],
  ['#jobs?state=needs_attention&period=7', '#activity?show=jobs&state=needs_attention&period=7'],
  ['#history', '#activity?show=history'],
  ['#history?q=admin', '#activity?show=history&q=admin'],
  ['#alerts', '#activity?show=alerts'],
  ['#alerts?alert=a1', '#activity?show=alerts&alert=a1'],
  ['#alerts?ca=ca1', '#activity?show=alerts&ca=ca1'],
  ['#alerts?group=cleared', '#activity?show=alerts&group=cleared'],
  ['#alerts?linkHint=' + 'ab'.repeat(32), '#activity?show=alerts&linkHint=' + 'ab'.repeat(32)],
];
/** Addresses that stay: the objects, and what is read before anyone is signed in. */
const KEPT = ['', '#', '#overview', '#certificates?q=x', '#consumers/c1?binding=b1&setup=1', '#consumers/connections/p1', '#consumers/new', '#hosts/h1?back=%23jobs&from=Jobs',
  '#jobs/j1', '#deployments/d1', '#approvals', '#requests', '#requests?host=web01.example.test&device=d', '#discovery/ct-watches/w1', '#reports/trust', '#settings/ca?profile=ca1'];

function consoleModel(session = { user: { id: 'u', role: 'admin', name: 'A', source: 'local' } }) {
  const V = { actions: { register() {} }, tables: { bind() {} }, serverSettings: { isGroup: () => true, allowed: () => true }, secure: { href: (id) => '#secure/system/' + id } };
  const node = { addEventListener() {}, classList: { toggle() {} } };
  const context = vm.createContext({ window: { Vernimp: V, addEventListener() {}, matchMedia: () => ({}) }, document: { ...node, querySelector: () => null, querySelectorAll: () => [] },
    location: { hash: '', search: '', protocol: 'https:' }, URL, URLSearchParams, Intl, AbortSignal, crypto: webcrypto, fetch: () => {} });
  context.window.Vernimp.views = {};
  for (const name of ['api', 'ui', 'model', 'parts', 'views-systems', 'app'])
    vm.runInContext(script(name).replace('async function enter(session)', 'V.parseRoute = parseRoute; async function enter(session)'), context);
  V.app.session = session;
  return V;
}

test('an address of an earlier version leads to its list, and its filter travels with it', () => {
  const { model } = consoleModel();
  for (const [old, now] of MOVED) {
    assert.equal(model.canonicalHash(old), now);
    assert.equal(model.canonicalHash(now), now, now + ' stays as it is');
    // The router opens the page of today, with the same question.
    const read = (hash) => { const [path, query] = hash.split('?'); return [path, Object.fromEntries(new URLSearchParams(query))]; };
    assert.deepEqual(read(model.listHash(now)), read(old.replace('settings/connections', 'consumers/connections')));
  }
  assert.equal(model.canonicalHash('#/jobs/'), '#activity?show=jobs');
  for (const same of KEPT) assert.equal(model.canonicalHash(same), same);
  assert.equal(model.listHash('#systems?show=unknown'), '#consumers', 'an unknown word opens the first list');
  assert.equal(model.listHash('#activity?show=ldaps'), '#deployments', 'a word of another entry too');
});

test('every address written in the console, the server, the agent and the documentation opens a page', () => {
  const V = consoleModel();
  const files = [];
  const walk = (folder, wanted) => {
    for (const item of readdirSync(join(root, folder), { withFileTypes: true })) {
      if (item.isDirectory() && !['testdata', 'node_modules', 'brand', 'fonts'].includes(item.name)) walk(folder + '/' + item.name, wanted);
      else if (wanted.test(item.name) && !/_test\.go$|\.test\.|\.Tests\./.test(item.name)) files.push(folder + '/' + item.name);
    }
  };
  walk('web/static', /\.js$/);
  walk('internal', /\.go$/);
  walk('cmd', /\.go$/);
  walk('worker', /\.(go|ps1|psm1)$/);
  walk('docs', /\.md$/);
  // Where an ID, a name or a word is filled in, any word stands for it.
  const filled = 'a'.repeat(64);
  const place = /(\w?)\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}/g; // after a word it is a query, otherwise a part of the path
  const words = [...V.model.ENTRIES.systems.lists, ...V.model.ENTRIES.activity.lists, ...V.model.ENTRIES.approvals.lists].map((l) => l.path.split('/')[0]);
  const starts = [...new Set(['overview', 'certificates', 'systems', 'activity', 'discovery', 'reports', 'settings', ...words])].join('|');
  const address = new RegExp(`#(?:${starts})(?![\\w-])(?:/[\\w%.*-]+)*/?(?:\\?[\\w=&%.*-]*)?`, 'g');
  const seen = new Map();
  for (const file of files) {
    const text = readFileSync(join(root, file), 'utf8').replace(place, (_, before) => before || filled);
    // A link to a heading of a document starts the same way: `RUNBOOK.md#backup`, `](#jobs)`.
    for (const { 0: hash, index } of text.matchAll(address)) if (!/[\w.)(]$/.test(text.slice(0, index)) && !seen.has(hash)) seen.set(hash, file);
  }
  assert.ok(seen.size > 100, `only ${seen.size} addresses were found`);
  for (const old of ['#consumers', '#consumers/connections', '#hosts', '#jobs', '#alerts', '#deployments', '#history', '#requests'])
    assert.ok([...seen.keys()].some((hash) => hash.startsWith(old)), old + ' is one of them');
  // Some stand for the start of an address, some end with a month, and some pages are for the administrator of all tenants.
  const platform = consoleModel({ activeTenantId: 'n', tenantIds: ['n'], tenants: [], platformAdmin: true, user: { id: 'u', role: 'admin', name: 'A', source: 'local' } });
  const opens = (hash) => [V, platform].some((console) => console.parseRoute(console.model.canonicalHash(hash)).name !== 'not-found');
  const lost = [...seen].filter(([hash]) => !hash.startsWith('#settings/' + filled) && !opens(hash) && !opens(hash.replace(/\/?$/, '/' + filled)) && !opens(hash.replace(/[^/]*$/, '2026-12')));
  assert.deepEqual(lost, []);
});

test('the entries, their lists and the old addresses in the browser, for every role', async (t) => {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.goto(origin + '/?sample#overview');
  await page.wait("document.querySelector('#main h1')", 'the overview', 8000);
  const entries = () => page.eval("[...document.querySelectorAll('#main-navigation a:not([hidden])')].map((a) => [a.textContent.trim(), a.hash])");
  const tabs = () => page.eval("[...document.querySelectorAll('#main > .page-title + .section-tabs a')].map((a) => a.textContent)");
  const place = () => page.eval(`({ hash: location.hash, h1: document.querySelector('#main h1')?.textContent, entry: document.querySelector('#main-navigation [aria-current=page]')?.textContent.trim(),
    tab: document.querySelector('#main > .page-title + .section-tabs [aria-current=page]')?.textContent ?? '', back: document.querySelector('#page-back:not([hidden])')?.textContent ?? '' })`);
  const go = async (hash) => {
    const before = await page.eval('Vernimp.current.token');
    await page.eval(`location.hash = ${JSON.stringify(hash)}`);
    await page.wait(`Vernimp.current.token > ${before} && Vernimp.current.data && document.querySelector('#main h1, #main h2')`, hash, 2500);
    return place();
  };
  const as = async (user, more = {}) => {
    await page.eval(`Vernimp.app.session = ${JSON.stringify({ user: { id: user.role, name: user.role, source: 'local', ...user }, ...more })}`);
    await page.eval("location.hash = '#certificates'");
    await page.eval('Vernimp.app.redraw()');
  };
  // Sample data answers most reads. What it has no answer for is empty here, and nothing is ever sent.
  await page.eval(`(() => {
    const V = Vernimp, sample = V.api.call;
    const empty = { retention: { items: [], generatedAt: '2026-12-11T09:00:00Z' }, teamAccess: { teams: [{ id: 't', name: 'Team' }] }, portalOptions: { teams: [] }, portalRequests: { requests: [] }, systemSetups: { systemSetups: [] }, deviceRequests: { items: [] },
      discoveryScanJobs: { items: [], total: 0, all: 0, next: '' },
      discoverySummary: { total: 0, byFinding: {} }, discoverySightings: { items: [], total: 0, all: 0, next: '' }, hosts: { hosts: [{ id: 'h', hostname: 'h.example.test', state: 'active' }] } };
    V.api.call = async (name, options) => empty[name] || sample(/^certificate(Inventory|InventoryOf|sOf)$/.test(name) ? 'certificates' : name, options).catch((error) => { console.warn('no sample answer for ' + name); throw error; });
    V.api.isSample = () => false;
  })()`);

  const eight = ['Overview', 'Certificates', 'Systems', 'Discovery', 'Activity', 'Approvals', 'Reports', 'Settings'];
  await t.test('an administrator has eight entries, and each opens a page', async () => {
    await as({ role: 'admin' });
    assert.deepEqual((await entries()).map(([name]) => name), eight);
    for (const [name, hash] of await entries()) {
      const at = await go(hash);
      assert.equal(at.entry, name);
      assert.ok(at.h1 && !/does not exist|could not be loaded|Not found/.test(at.h1), `${name} opens ${at.h1}`);
    }
    await go('#systems');
    assert.deepEqual(await tabs(), ['Systems', 'Agents'], 'consumers, connections and hosts are one list');
    await go('#activity');
    assert.deepEqual(await tabs(), ['Deliveries', 'Jobs', 'History', 'Alerts']);
    await go('#approvals');
    assert.deepEqual(await tabs(), ['Approvals', 'Requests']);
  });

  await t.test('each old address opens the list it named, in its entry', async () => {
    const lists = { connections: 'Systems', hosts: 'Systems', jobs: 'Jobs', history: 'History', alerts: 'Alerts' };
    for (const [old, now] of MOVED) {
      if (/linkHint|diagnostics|downloads|consumers\?certificate/.test(old)) continue; // these lead on: to a tenant, one host, a dialog, "Add a certificate"
      const at = await go(old);
      const show = /show=(\w+)/.exec(now)?.[1];
      const entry = now.startsWith('#systems') ? 'Systems' : 'Activity';
      assert.equal(at.entry, entry, old);
      if (show === 'ldaps') assert.equal(at.back, 'Agents', old);
      else if (show === 'retention') assert.equal(at.h1, 'Certificate retention', old);
      else assert.equal(at.tab, lists[show] || (entry === 'Systems' ? 'Systems' : 'Deliveries'), old);
      // A page may drop a value it has no option for. The place and the search word stay.
      const place = ['connections', 'hosts'].includes(show) ? '#systems' : now.split('&')[0].replace(/\?(?!show).*/, ''), word = /[?&](q=[^&]*)/.exec(now)?.[1];
      assert.ok(at.hash.startsWith(place) && (!word || decodeURIComponent(at.hash).includes(decodeURIComponent(word))), `${old}: ${at.hash}`);
    }
    await go('#hosts?q=h.example');
    assert.equal(await page.eval("document.querySelector('#system-filter').value"), 'h.example');
    assert.ok(await page.exists('#system-remove-type') && await page.eval("location.hash.includes('type=agent')"), 'the list of hosts is the systems with an agent');
    await go('#jobs?q=vpn');
    assert.equal(await page.eval("document.querySelector('#main input[type=search]').value"), 'vpn');
    assert.equal(await page.eval('location.hash'), '#activity?show=jobs&q=vpn');
    const host = await go('#jobs/job_dep_vpn2');
    assert.deepEqual([host.hash, host.entry, host.tab, host.back], ['#jobs/job_dep_vpn2', 'Activity', '', 'Jobs']);
    assert.equal(await page.visible('#page-back'), true);
    await go('#hosts?show=ldaps');
    assert.equal(await page.visible('#page-back'), true, 'tabs inside a page are no way back');
    await go('#discovery/scan-jobs');
    assert.equal(await page.visible('#page-back'), false, 'the tabs of the entry are the way back already');
  });

  await t.test('nobody sees an entry or a list that the role had not before', async () => {
    const seen = async (user, more) => { await as(user, more); return Object.fromEntries(await entries()); };
    assert.deepEqual(Object.keys(await seen({ role: 'viewer' })), eight);
    await go('#systems');
    assert.deepEqual(await tabs(), ['Systems', 'Agents']);

    assert.deepEqual(await seen({ role: 'scoped' }), { Certificates: '#certificates', Systems: '#systems', Activity: '#activity', Approvals: '#approvals' });
    await go('#systems?show=connections');
    assert.equal(await page.eval('location.hash'), '#systems');
    assert.deepEqual(await tabs(), ['Systems', 'Computers']);
    await go('#activity');
    assert.deepEqual(await tabs(), ['Deliveries', 'Jobs', 'Alerts']);

    assert.deepEqual(await seen({ role: 'requester' }), { Requests: '#requests' }, 'one list alone gives the entry its name');
    for (const hash of ['#systems', '#activity?show=alerts', '#approvals', '#hosts']) assert.equal((await go(hash)).hash, '#requests', hash);
    assert.deepEqual(await tabs(), []);

    const tenants = { activeTenantId: 'north', tenantIds: ['north'], tenants: [{ id: 'north', name: 'North' }] };
    assert.deepEqual(await seen({ role: 'requester' }, { ...tenants, platformAdmin: true }), { Alerts: '#activity?show=alerts', Requests: '#requests' });
    assert.deepEqual(await seen({ role: 'viewer' }, { ...tenants, tenantDirectoryReadOnly: true }), { Certificates: '#certificates' });
    assert.equal((await go('#systems?show=hosts')).hash, '#certificates');
  });

  await t.test('the search finds the old words, every setting, and an action by its words', async () => {
    await as({ role: 'admin' });
    await go('#overview');
    await page.eval(`(() => {
      const V = Vernimp, call = V.api.call;
      window.asked = [];
      window.started = [];
      V.actions.register('replace-connection', (el) => window.started.push({ ...el.dataset }));
      V.api.call = async (name, options) => {
        if (name !== 'search') return call(name, options);
        const { q } = options.params;
        window.asked.push(q);
        const all = [['certificate', { id: 'crt_vpn', name: 'vpn.example.test' }], ['connection', { id: 'con_1', name: 'Edge <b>Süd', type: 'supplied_secret' }], ['consumer', { id: 'cns_fw', name: 'Edge firewall' }]];
        const words = q.toLowerCase().split(' ');
        return { searched: ['certificate', 'connection'], groups: all.filter(([, r]) => words.every((w) => r.name.toLowerCase().includes(w))).map(([kind, r]) => ({ kind, total: 1, results: [r] })) };
      };
    })()`);
    const find = async (text) => {
      if (!await page.exists('#task-query')) await page.click('#find-task');
      await page.fill('#task-query', text);
      await page.wait(`!document.querySelector('#task-objects').inert && !/Searching/.test(document.querySelector('.task-finder [role=status]').textContent)`, text, 4000);
      return page.eval("[...document.querySelectorAll('#task-results li > *')].map((e) => [e.querySelector('strong').textContent, e.hash || e.dataset.start])");
    };
    for (const [word, hash] of [['consumers', '#consumers'], ['connections', '#consumers'], ['hosts', '#consumers'], ['agents', '#agents'], ['deliveries', '#deployments'], ['jobs', '#jobs'],
      ['history', '#history'], ['alerts', '#alerts'], ['requests', '#requests'], ['retention', '#consumers/retention'], ['users', '#settings/users'], ['acme', '#settings/acme'], ['mcp', '#settings/mcp']])
      assert.ok((await find(word)).some(([, to]) => to === hash), `${word} finds ${hash}`);

    assert.deepEqual(await find('replace credential edge'), [['Replace the credential of Edge <b>Süd…', 'replace-connection']]);
    assert.deepEqual((await page.eval('window.asked')).slice(-2), ['replace credential edge', 'edge']);
    assert.deepEqual(await find('renew vpn'), [['Renew vpn.example.test…', '#certificates/crt_vpn']]);
    assert.ok((await find('süd')).some(([name]) => name.startsWith('Replace the credential of Edge')), 'the one connection found offers it as well');
    assert.equal(await page.exists('#task-results b'), false, 'a name is text');

    // Enter opens the dialog of the action. Nothing was started by the search itself.
    await find('replace credential edge');
    assert.deepEqual(await page.eval('window.started'), []);
    await page.key('Enter', 13, '\r');
    await page.wait('window.started.length === 1', 'the action', 2000);
    assert.deepEqual(await page.eval('window.started'), [{ start: 'replace-connection', id: 'con_1', name: 'Edge <b>Süd' }]);
    assert.equal(await page.eval("document.querySelector('#modal').open"), false);

    // An action of a certificate opens the dialog on its page.
    await find('renew vpn');
    await page.key('Enter', 13, '\r');
    await page.wait("location.hash === '#certificates/crt_vpn' && document.querySelector('#modal[open] #modal-title')?.textContent === 'Edit automatic renewal'", 'the renewal options', 5000);
    await page.key('Escape', 27);

    await as({ role: 'viewer' });
    assert.equal(await page.text('#find-label'), 'Search');
    assert.deepEqual(await find('replace credential edge'), []);
    assert.ok(!(await find('')).some(([name]) => name.endsWith('…')), 'a viewer is offered no action');
    assert.ok(!(await find('süd')).some(([name]) => name.endsWith('…')));
    await page.key('Escape', 27);
  });
  assert.deepEqual(page.problems, []);
  assert.deepEqual(page.requests.filter((r) => !readsFile(r, origin)).map((r) => `${r.method} ${r.url}`), [], 'nothing is sent');
});

test('an action from the search touches only its own dialog, and is offered where the page of the object offers it', async (t) => {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.goto(origin + '/?sample#overview');
  await page.wait("document.querySelector('#main h1')", 'the overview', 8000);
  // The real handlers and pages. Only the answers are invented, and one of them can be held back by its name.
  await page.eval(`(async () => {
    const V = Vernimp, sample = V.api.call;
    const { connectionProfiles } = await sample('connectionProfiles'), device = connectionProfiles.find((p) => p.adapter === 'fortios' && p.status === 'ok');
    const adapters = (await sample('adapters')).adapters;
    const lab = window.lab = { hold: '', held: [], asked: [], sent: [], groups: () => [],
      connections: ['Alpha', 'Beta'].map((name) => ({ ...device, id: 'con_' + name.toLowerCase(), name })) };
    lab.device = device;
    lab.all = connectionProfiles;
    lab.adapters = adapters;
    const answer = {
      connectionProfiles: () => ({ connectionProfiles: structuredClone(lab.connections) }),
      deployments: () => ({ deployments: [] }),
      approvalPreview: () => ({ required: 'none' }),
      host: () => lab.host,
      search: ({ q }) => ({ searched: ['certificate', 'connection'], groups: lab.groups(q.toLowerCase()) }),
      searchMore: ({ q, kind, offset }) => ({ searched: [kind], groups: lab.groups(q.toLowerCase(), Number(offset)).filter((g) => g.kind === kind) }),
      setRenewalTiming: () => ({}),
    };
    V.api.call = async (name, options) => {
      const params = options?.params || {};
      if (/^search/.test(name)) lab.asked.push({ ...params });
      if (options?.body && name !== 'approvalPreview') lab.sent.push(name);
      if (name === lab.hold) await new Promise((go) => lab.held.push(go));
      return answer[name] ? answer[name](params) : sample(/^certificate(Inventory|InventoryOf|sOf)$/.test(name) ? 'certificates' : name, options);
    };
    V.api.isSample = () => false;
  })()`);
  const type = async (text) => {
    if (!await page.exists('#task-query')) await page.click('#find-task');
    await page.fill('#task-query', text);
    await page.wait(`!document.querySelector('#task-objects').inert && !/Searching/.test(document.querySelector('.task-finder [role=status]').textContent)`, text, 4000);
  };
  const start = async (text) => { await type(text); await page.key('Enter', 13, '\r'); };
  const names = () => page.eval("[...document.querySelectorAll('#task-objects li strong')].map((e) => e.textContent)");
  const said = () => page.text('.task-finder [role=status]');
  const title = () => page.eval("document.querySelector('#modal[open] #modal-title')?.textContent ?? ''");
  const secret = '#secret-form-secret';
  const editor = (name) => page.wait(`document.querySelector('${secret}') && document.querySelector('#modal-title').textContent === ${JSON.stringify('Replace the credential of ' + name)}`, 'the editor of ' + name, 4000);
  const mine = () => page.eval(`({ hash: location.hash, value: document.querySelector('${secret}')?.value, focus: document.activeElement?.id, title: document.querySelector('#modal[open] #modal-title')?.textContent })`);
  const held = (n) => page.wait(`window.lab.held.length === ${n}`, n + ' answers held back', 4000);
  const release = async (n) => { await page.eval(`window.lab.held[${n}]()`); await page.idle(); };
  const hold = (name) => page.eval(`window.lab.held = []; window.lab.hold = '${name}'`);
  const connectionsFound = `(q) => window.lab.connections.concat({ id: 'con_alpha', name: 'Alpha' }).filter((p, i, all) => p.name.toLowerCase().includes(q) && all.findIndex((o) => o.id === p.id) === i)
    .map((p) => ({ id: p.id, name: p.name, type: 'supplied_secret' }))`;
  await page.eval(`window.lab.groups = (q) => { const results = (${connectionsFound})(q); return results.length ? [{ kind: 'connection', total: results.length, results }] : []; }`);

  await t.test('a late answer for one connection leaves the open editor of another alone', async () => {
    const all = await page.eval('window.lab.connections');
    const cases = {
      'is gone': [all[1]],
      'signs in with a certificate now': [{ ...all[0], adapter: 'entra-appproxy' }, all[1]],
      'is as it was': all,
    };
    for (const [what, connections] of Object.entries(cases)) {
      await page.eval(`window.lab.connections = ${JSON.stringify(all)}`);
      await hold('connectionProfiles');
      await start('replace credential alpha');
      await held(1);
      await page.key('Escape', 27);
      await start('replace credential beta');
      await held(2);
      await page.eval("window.lab.hold = ''");
      await release(1);
      await editor('Beta');
      await page.fill(secret, 'typed for Beta');
      await page.eval(`document.querySelector('${secret}').focus()`);
      const before = await mine();
      assert.deepEqual([before.value, before.focus], ['typed for Beta', 'secret-form-secret']);
      await page.eval(`window.lab.connections = ${JSON.stringify(connections)}`);
      await release(0);
      assert.deepEqual(await mine(), before, 'Alpha ' + what);
      await page.eval('Vernimp.ui.closeModal()');
    }
    await page.eval(`window.lab.connections = ${JSON.stringify(all)}`);
  });

  await t.test('without another dialog the same answers still lead to the connection', async () => {
    const all = await page.eval('window.lab.connections');
    await type('replace credential alpha');
    await page.eval(`window.lab.connections = [{ ...window.lab.connections[0], adapter: 'entra-appproxy' }, window.lab.connections[1]]`);
    await page.key('Enter', 13, '\r');
    await page.wait("location.hash === '#consumers/connections/con_alpha' && !document.querySelector('#modal').open", 'the page of the connection', 4000);
    await page.eval(`window.lab.connections = ${JSON.stringify(all)}; location.hash = '#overview'`);
    await page.wait("Vernimp.current.name === 'overview' && Vernimp.current.data", 'the overview', 4000);
  });

  await t.test('a page that finishes loading opens nothing over a dialog opened meanwhile', async () => {
    for (const [query, name, base] of [['renew vpn', 'certificateWithDestinations', '#certificates/crt_vpn'], ['new certificate', 'certificateInventoryOf', '#certificates']]) {
      await page.eval(`location.hash = '#overview'`);
      await page.wait("Vernimp.current.name === 'overview' && Vernimp.current.data", 'the overview', 4000);
      await page.eval(`window.lab.found ||= window.lab.groups; window.lab.groups = (q) => q === 'vpn' ? [{ kind: 'certificate', total: 1, results: [{ id: 'crt_vpn', name: 'vpn.example.test' }] }] : window.lab.found(q)`);
      await hold(name);
      await start(query);
      await held(1);
      await page.eval("window.lab.hold = ''");
      await start('replace credential beta');
      await editor('Beta');
      await page.fill(secret, 'typed for Beta');
      await page.eval(`document.querySelector('${secret}').focus()`);
      await release(0);
      await page.wait('Vernimp.current.data', 'the page behind', 4000);
      assert.deepEqual(await mine(), { hash: base, value: 'typed for Beta', focus: 'secret-form-secret', title: 'Replace the credential of Beta' }, query);
      await page.eval('Vernimp.ui.closeModal()');
    }
    await start('new certificate');
    await page.wait("location.hash === '#certificates/new' && document.querySelector('#modal[open] #form-host form')", 'the editor of its own', 5000);
    await page.eval('Vernimp.ui.requestModalClose()');
  });

  await t.test('a renewal timing saved late closes only its own dialog', async () => {
    await start('renew vpn');
    await page.wait("document.querySelector('#modal[open] [data-action=renewal-timing]')", 'the renewal options', 5000);
    await page.click('#modal [data-action=renewal-timing]');
    await page.wait("document.querySelector('#renewal-timing-submit')", 'the timing', 4000);
    await hold('setRenewalTiming');
    await page.click('#renewal-timing-submit');
    await held(1);
    await page.key('Escape', 27);
    await page.eval("window.lab.hold = ''");
    await start('replace credential beta');
    await editor('Beta');
    await page.fill(secret, 'typed for Beta');
    await release(0);
    assert.equal((await mine()).value, 'typed for Beta');
    assert.deepEqual(await page.eval('window.lab.sent.splice(0)'), ['setRenewalTiming']);
    await page.eval('Vernimp.ui.closeModal()');
  });

  await t.test('the editor shows the name the server sends now', async () => {
    await type('replace credential beta');
    await page.eval("window.lab.connections[1].name = 'Beta north'");
    await page.key('Enter', 13, '\r');
    await editor('Beta north');
    assert.match(await page.text('#modal .editor-fields'), /one sign-in to Beta north\./);
    assert.deepEqual(await page.eval('window.lab.sent'), []);
    await page.eval("Vernimp.ui.closeModal(); window.lab.connections[1].name = 'Beta'");
  });

  await t.test('the search offers Renew and Replace credential where the page does, and nowhere else', async () => {
    // What the server says of each kind is held in internal/httpapi/search_type_test.go.
    const offered = await page.eval(`(async () => {
      const { device, adapters } = window.lab, V = Vernimp, before = V.current.data, own = window.lab.connections;
      window.lab.connections = window.lab.all;
      const host = window.lab.host = { id: 'h1', hostname: 'web01.example.test', address: '192.0.2.44', environment: 'staging', state: 'active', mode: 'deliver', agent_version: '1.1.0', last_seen: new Date(V.ui.clock.now()).toISOString(), observations: { bindings: [] } };
      // The page of a system of the sample data, with another type of connection where one is named.
      const page = async (id, adapter, more) => {
        const data = await V.views.system.load({ id });
        if (adapter) for (const at of [data, data.parts.connection]) Object.assign(at, { adapter, profile: { ...at.profile, ...more.profile } });
        Object.assign(data.system, more?.system);
        if (data.system.hostId) Object.assign(data, { host, hosts: [host] }).parts.agent = await V.views.host.load({ id: host.id });
        V.current.data = data;
        return /data-action="replace-connection"[^>]*data-format/.test(V.views.system.render(data, {}).text);
      };
      const type = (name) => adapters.find((a) => a.type === name), vault = type('azure-key-vault');
      const offered = { device: await page(device.id), assertion: await page(device.id, vault, { profile: { config: { credential_kind: 'certificate_assertion' } } }),
        supplied: await page(device.id, vault, { profile: { config: { credential_kind: 'supplied_secret' } } }),
        agent: await page(device.id, type('hostagent'), { system: { via: 'agent', hostId: host.id, agent: { state: 'active', version: '1.1.0' } } }), console: await page(device.id, type('fortios'), { system: { via: 'this_server' } }) };
      V.current.data = before;
      window.lab.connections = own;
      return offered;
    })()`);
    assert.deepEqual(offered, { device: true, assertion: false, supplied: true, agent: false, console: false });
    const kinds = { device: 'supplied_secret', assertion: 'certificate_assertion', supplied: 'supplied_secret', agent: undefined, console: undefined };
    for (const [name, type_] of Object.entries(kinds)) {
      await page.eval(`window.lab.groups = (q) => 'kind ${name}'.includes(q) ? [{ kind: 'connection', total: 1, results: [{ id: 'c', name: 'Kind ${name}', type: ${JSON.stringify(type_)} }] }] : []`);
      await type('replace credential ' + name);
      assert.equal((await names()).length === 1, offered[name], name);
      await type('edit ' + name);
      assert.deepEqual(await names(), [`Edit Kind ${name}…`]);
    }
    for (const source of [undefined, 'csr', 'acme_server', 'scep', 'est']) {
      await page.eval(`window.lab.groups = (q) => q === 'leaf ${source}' ? [{ kind: 'certificate', total: 1, results: [{ id: 'c', name: 'Leaf', type: ${JSON.stringify(source)} }] }] : []`);
      await type('renew leaf ' + source); // another query each time: the same one is not asked again
      assert.deepEqual(await names(), source ? [] : ['Renew Leaf…'], source);
      assert.match(await said(), source ? /^No results\. Searched/ : /^1 result\.$/);
    }
  });

  await t.test('with an action word every match stays within reach', async () => {
    // 120 certificates. Of the first page none can be renewed here, later every second one.
    await page.eval(`window.lab.groups = (q, from = 0) => {
      if (q !== 'shop') return [];
      const every = Array.from({ length: 120 }, (_, i) => ({ id: 'c' + i, name: 'shop ' + String(i).padStart(3, '0'), type: i < 5 || i % 2 ? 'scep' : undefined }));
      return [{ kind: 'certificate', total: 120, results: every.slice(from, from + (from ? 50 : 5)) }, { kind: 'connection', total: 9, results: [{ id: 'x', name: 'shop gate', type: 'supplied_secret' }] }];
    }; window.lab.asked = []`);
    await type('renew shop');
    await page.wait("document.querySelectorAll('#task-objects li').length === 25", 'the first that can be renewed', 4000);
    assert.equal((await names())[0], 'Renew shop 006…');
    assert.equal(await said(), '25 results so far.');
    assert.equal(await page.eval("document.querySelectorAll('#task-objects section').length"), 1, 'a kind without this action is left out');
    assert.equal(await page.text('#task-objects h3'), 'Actions for certificates');
    await page.eval("document.querySelector('#task-objects [data-more]').focus()");
    await page.key('Enter', 13, '\r');
    await page.wait("document.querySelectorAll('#task-objects li').length === 50", 'the next ones', 4000);
    assert.equal(await page.eval("document.activeElement.querySelector('strong').textContent"), 'Renew shop 056…');
    await page.click('#task-objects [data-more]');
    await page.wait("document.querySelector('#task-objects [data-more]').hidden", 'the end', 4000);
    assert.deepEqual([(await names()).length, (await names()).at(-1), await said()], [57, 'Renew shop 118…', '57 results.']);
    assert.deepEqual((await page.eval('window.lab.asked')).slice(1), [{ q: 'shop' }, ...['5', '55', '105'].map((offset) => ({ q: 'shop', kind: 'certificate', offset }))]);

    // The word that finds an object need not be in its name: an address, or the word for its kind.
    await page.eval(`window.lab.groups = (q) => ({ '192.0.2.10': [{ kind: 'connection', total: 1, results: [{ id: 'e', name: 'Edge', type: 'supplied_secret' }] }],
      edge: [{ kind: 'certificate', total: 1, results: [{ id: 'l', name: 'Edge leaf' }] }] })[q] || []`);
    await type('replace credential 192.0.2.10');
    assert.deepEqual(await names(), ['Replace the credential of Edge…']);
    await type('renew certificate edge');
    assert.deepEqual(await names(), ['Renew Edge leaf…']);

    // None at all: read to the end, then said.
    await page.eval(`window.lab.groups = (q, from = 0) => q !== 'till' ? [] : [{ kind: 'certificate', total: 8, results: Array.from({ length: from ? 3 : 5 }, (_, i) => ({ id: 't' + from + i, name: 'till', type: 'est' })) }]`);
    await type('renew till');
    await page.wait("!document.querySelector('#task-objects section')", 'nothing to renew', 4000);
    assert.equal(await said(), 'No results.');
    await page.key('Escape', 27);
  });
  assert.deepEqual(await page.eval('window.lab.sent'), [], 'nothing is sent');
  assert.deepEqual(page.problems, []);
});

test('the shared parts say a state with a shape and a word, and escape every name', () => {
  const V = consoleModel();
  const context = vm.createContext({ window: { Vernimp: V } });
  vm.runInContext(script('parts'), context);
  const { state, copy, answer, workRow, places, steps } = V.parts;
  for (const level of ['green', 'red', 'amber', 'running', 'grey']) assert.match(state(level, 'Word').text, new RegExp(`is-${level}"><svg[\\s\\S]*<span>Word</span>`));
  assert.match(copy('ab"<', 'the "name"').text, /data-action="copy-value" data-value="ab&quot;&lt;" aria-label="Copy the &quot;name&quot;"/);
  const said = answer({ level: 'red', says: '<b>Portal', proof: 'It answered', next: V.ui.html`<button>Go</button>` }).text;
  assert.match(said, /answer-says">&lt;b&gt;Portal/);
  assert.doesNotMatch(answer({ level: 'green', says: 'x' }).text, /answer-next|undefined|false/);
  assert.match(workRow({ level: 'amber', title: 'Müller & Söhne', href: '#systems' }).text, /<a href="#systems">Müller &amp; Söhne<\/a>/);

  const day = new Date(Date.now() + 30 * 86400000).toISOString();
  const served = (seen, more) => places([{ label: 'Portal', endpoint: 'a:443', seen, servedNotAfter: day, checkedAt: day, installedAt: day, ...more }], { caption: 'Places' }).text;
  assert.match(served('right'), /Right certificate[\s\S]*Until /);
  assert.match(served('old'), /is-amber[\s\S]*Older version served[\s\S]*Until /);
  // Only what a live check saw may be called served.
  for (const seen of ['stale', 'never', 'cannot', 'something new']) assert.doesNotMatch(served(seen), /Right certificate|Until |is-green/, seen);
  assert.match(served('cannot'), /Cannot be seen live[\s\S]*Installed /);
  assert.doesNotMatch(served('never', { installedAt: null }), /Installed|Never/);

  const list = steps([{ text: 'Store', state: 'done', at: day }, { text: 'Deliver', state: 'now' }, { text: 'Check' }, { text: 'Stop', state: 'failed' }]).text;
  assert.match(list, /Done: <\/span>Store[\s\S]*aria-current="step"[\s\S]*In progress: <\/span>Deliver[\s\S]*Not started: <\/span>Check[\s\S]*Failed: <\/span>Stop/);
});
