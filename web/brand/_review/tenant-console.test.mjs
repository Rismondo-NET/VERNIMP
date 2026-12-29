// Exercise the real transport, shell, dialog and markup with only a synthetic DOM and fetch.
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const nameOf = (id) => `${id[0].toUpperCase()}${id.slice(1)} & Co`;
const session = (id = 'north', ids = ['north', 'south']) => ({
  user: { id: 'reader', role: 'viewer', name: 'Example', source: 'local' }, csrfToken: `fixture-${id}`,
  ...(id && { activeTenantId: id, tenantIds: ids, tenants: ids.map((id) => ({ id, name: nameOf(id) })) }),
});
const answer = (data, status = 200) => ({ ok: status < 400, status, headers: { get: () => null }, text: async () => JSON.stringify(data) });

async function consoleFor(initial, hash = '#overview', resolveHint, certificate) {
  const calls = [], nodes = new Map(), actions = new Map(), loaded = [];
  const node = (selector) => {
    if (!nodes.has(selector)) nodes.set(selector, {
      id: selector.slice(1), isConnected: true, open: false, innerHTML: '', textContent: '', value: '',
      classList: { toggle() {}, remove() {} }, parentElement: { classList: { add() {} } }, addEventListener() {}, setAttribute() {}, focus() {}, remove() {},
      showModal() { this.open = true; }, close() { this.open = false; }, contains: () => false, closest: () => null,
      append(text) { this.textContent += text; }, querySelectorAll: () => [], querySelector: lookup,
    });
    return nodes.get(selector);
  };
  function lookup(selector) {
    if (selector.startsWith('#gate ') || selector.includes('[open]') || ['#update-banner', '#restore-banner', '[data-match]'].includes(selector)) return null;
    return node(selector);
  }
  const document = node('document');
  document.createElement = () => ({ isConnected: false });
  const location = { protocol: 'https:', hash, search: '', reloads: 0, reload() { this.reloads++; } };
  const history = { replaceState(_state, _title, value) { location.hash = value; } };
  const view = (name) => ({ title: name, section: name, load: async () => { loaded.push(name); return { name }; }, render: () => 'Example page' });
  const V = { actions: { register: (name, f) => actions.set(name, f) }, views: { overview: view('overview'), certificate: view('certificate'), requests: view('requests') },
    tables: { bind() {}, closeDetail() {}, asked: () => 0, menuOpen: () => false }, setupGuide: { shouldOpen: async () => false },
    backup: { restoreIsOpen: () => false } };
  const window = { Vernimp: V, matchMedia: () => ({}), scrollTo() {} };
  const transport = { reply: () => answer({}) };
  const fetch = async (url, options) => {
    calls.push({ url, ...options });
    if (url.endsWith('/alerts')) return answer({ alerts: [] });
    if (url.endsWith('/updates')) return answer({});
    if (url.includes('?linkHint=')) return resolveHint();
    if (calls.length === 1) return answer(initial);
    return transport.reply();
  };
  const files = [], revoked = [];
  const urls = { createObjectURL(blob) { files.push(blob); return 'blob:example'; }, revokeObjectURL(url) { revoked.push(url); } };
  const ctx = vm.createContext({ window, ResizeObserver: class { observe() {} }, document, location, history, fetch, crypto: webcrypto, AbortSignal, Intl, URLSearchParams, clearTimeout, clearInterval, Blob, URL: urls });
  const scripts = ['api', 'ui', 'model', 'app'];
  if (certificate) {
    scripts.push('tables', 'parts', 'pieces', 'causes', 'views-monitor', 'views-templates', 'views-certs', 'views-certificates');
    transport.reply = () => answer({ certificates: [certificate] });
  }
  for (const name of scripts) {
    const js = readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8');
    vm.runInContext(js.replace('async function enter(session)', 'V.enter = enter; async function enter(session)'), ctx);
  }
  if (certificate) V.tables.bind = () => {}; // These nodes hold text only, without the rows and buttons it looks for.
  await V.enter(await V.api.call('session'));
  await new Promise(setImmediate); // Let the shell finish its initial alert and update reads.
  const submit = (value) => node('#tenant-options').onclick({ target: { closest: () => ({ dataset: { tenant: value } }) } });
  return { V, node, actions, calls, location, loaded, transport, submit, window, document, files, revoked, ctx };
}

const assertion = 'X-VERNIMP-Tenant';

const directorySession = (admin, tenant = 'north') => ({
  ...session(tenant, admin ? ['north', 'south'] : ['north']),
  user: { id: 'guest', role: admin ? 'admin' : 'viewer', name: 'Example', source: 'entra' },
  platformAdmin: admin, tenantDirectoryReadOnly: true,
});
const guestCertificate = {
  id: 'crt_example', name: 'Example certificate', names: ['site.example.test'], caProfile: 'Example authority',
  environment: 'staging', totalBindings: 0, state: 'issued', source: 'csr', currentVersion: 1,
  versions: [{ number: 1, fingerprint: '12'.repeat(32), issuedAt: '2026-03-01T00:00:00Z', notAfter: '2026-06-01T00:00:00Z' }],
};

for (const admin of [false, true]) test(`directory ${admin ? 'administrator' : 'viewer'} reads only certificates and versions`, async () => {
  const f = await consoleFor(directorySession(admin), '#overview', undefined, guestCertificate);
  const main = () => f.node('#main').innerHTML;
  assert.equal(f.location.hash, '#certificates');
  assert.equal(f.node('#find-task').hidden, true);
  assert.equal(f.node('#open-alerts').hidden, true);
  assert.equal(f.node('#sign-out').hidden, false);
  assert.equal(f.V.ui.canManageTenants(), false);
  assert.match(main(), /Read only/);
  assert.match(main(), /href="#certificates\/crt_example"/);
  assert.doesNotMatch(main(), /New certificate|Create a manual CSR|Sign a CSR|#settings|#certificates\/sign-csr|Actions/);
  assert.deepEqual(f.calls.map(c => c.url), ['/api/v1/session', '/api/v1/certificates?category=services']);
  f.transport.reply = () => answer(guestCertificate);
  f.location.hash = '#certificates/crt_example';
  await f.V.app.redraw();
  assert.match(main(), /Technical details/);
  assert.match(main(), /SHA-256 fingerprint/);
  assert.match(main(), /Example authority/);
  assert.doesNotMatch(main(), /data-action="(?!copy-value)|href=/);
  assert.equal(f.calls[2].url, '/api/v1/certificates/crt_example');
  assert.equal(f.calls[2].headers[assertion], 'north');
  await f.V.app.reload();
  assert.equal(f.calls[3].url, '/api/v1/certificates/crt_example');
  f.transport.reply = () => answer({ certificates: [] });
  for (const hash of ['#settings/tenants', '#certificates/new', '#certificates/crt_example?remove=1', '#certificates/../../jobs']) {
    f.location.hash = hash;
    await f.V.app.redraw();
    assert.equal(f.location.hash, '#certificates');
    assert.match(main(), /No certificates yet/);
    assert.doesNotMatch(main(), /New certificate/);
  }
  for (const name of ['archiveCertificate', 'renameTenant', 'alerts', 'updates', 'certificateWithDestinations', ...(admin ? [] : ['tenants'])])
    await assert.rejects(f.V.api.call(name), { status: 403 });
  assert.deepEqual(f.calls.slice(4).map(c => c.url), Array(4).fill('/api/v1/certificates?category=services'));
  if (admin) {
    f.transport.reply = () => answer({ tenants: [] });
    await f.V.api.call('tenants');
    assert.equal(f.calls.at(-1).method, 'GET');
    f.actions.get('choose-tenant')();
    f.transport.reply = () => answer(directorySession(true, 'south'));
    await f.submit('south');
    assert.equal(f.calls.at(-1).url, '/api/v1/session/switch');
    assert.equal(f.location.hash, '#certificates');
    assert.equal(f.location.reloads, 1);
  } else {
    f.transport.reply = () => answer({});
    await f.V.api.call('signOut');
    assert.equal(f.calls.at(-1).method, 'DELETE');
  }
});

test('a session can neither acquire nor lose directory restrictions inside an existing shell', async () => {
  for (const limited of [false, true]) {
    const initial = { ...directorySession(true), tenantDirectoryReadOnly: limited };
    const f = await consoleFor(initial, '#overview', undefined, guestCertificate);
    const replacement = { ...initial, tenantDirectoryReadOnly: !limited };
    f.transport.reply = () => answer(replacement);
    await assert.rejects(f.V.api.call('session'), { status: 409 });
    assert.equal(f.V.ui.canManageTenants(), !limited);
    assert.equal(f.V.ui.may('manage'), !limited);
    await f.V.enter(replacement);
    assert.equal(f.location.reloads, 1);
    assert.equal(f.V.app.session, null);
  }
});

test('every local session offers its password change and a tenant offers no way to disable the own account', async () => {
  for (const initial of [session('north', ['north']), { ...session(), platformAdmin: true }, session('')]) {
    const f = await consoleFor(initial);
    vm.runInContext(readFileSync(new URL('../../static/tables.js', import.meta.url), 'utf8'), f.ctx);
    vm.runInContext(readFileSync(new URL('../../static/views-settings.js', import.meta.url), 'utf8'), f.ctx);
    const split = !!initial.activeTenantId;
    assert.equal(f.node('#change-password').hidden, false);
    const list = f.V.views['settings-users'].render({ users: [initial.user] }).text;
    assert.ok(list.includes('data-action="change-password"'));
    assert.equal(list.includes('data-action="disable-user"'), !split);
  }
});

// The page itself is driven in a real browser by tenant-registry.test.mjs. This is who may reach it at all.
test('only split platform grants reveal the settings link or dispatch registry requests', async () => {
  const pageFor = async (initial) => {
    const f = await consoleFor(initial);
    for (const name of ['tables', 'forms', 'views-settings', 'views-tenants'])
      vm.runInContext(readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8'), f.ctx);
    f.transport.reply = () => answer({ tenants: [{ id: 'north', name: 'North & Co', state: 'active', open: true, isDefault: true, backupRetentionDays: 1 }] });
    f.location.hash = '#settings/tenants';
    await f.V.app.redraw();
    return { ...f, registry: () => f.calls.filter(({ url }) => url.startsWith('/api/v1/tenants')) };
  };
  for (const initial of [{ ...session(), user: { role: 'admin' } }, { ...session(''), platformAdmin: true }, { ...session(), platformAdmin: 'true' }]) {
    const f = await pageFor(initial);
    assert.doesNotMatch(f.V.views.settings.render().text, /#settings\/tenants/);
    for (const name of ['renameTenant', 'createTenant', 'setTenantState', 'setTenantRetention', 'deleteTenant', 'setTenantDeletionWait'])
      await assert.rejects(f.V.api.call(name, { body: {} }), { status: 403 }, name);
    assert.doesNotMatch(f.node('#main').innerHTML, /Create tenant/);
    assert.equal(f.registry().length, 0);
  }
  const f = await pageFor({ ...session(), platformAdmin: true });
  assert.match(f.V.views.settings.render().text, /#settings\/tenants/);
  assert.equal(f.registry()[0].headers[assertion], 'north');
  assert.match(f.node('#main').innerHTML, /North &amp; Co[^]*You are here/);
  // A change of state that the console never offers is not sent either.
  for (const [previousState, state] of [['deleting', 'active'], ['deleted', 'suspended'], ['active', 'deleting'], ['active', 'active']])
    await assert.rejects(f.V.api.call('setTenantState', { body: { id: 'south', previousState, state } }), { status: 400 });
  assert.equal(f.registry().length, 1);
  const restricted = await pageFor({ ...session(), platformAdmin: true, user: { role: 'requester' } });
  assert.match(restricted.node('#tenant-context').innerHTML, /Manage tenants/);
  assert.match(restricted.node('#main').innerHTML, /1 active tenant/);
});

test('a tenant shows in one line how many of its agents trust its own root, and the details say why not all', async () => {
  const open = async (tenant) => {
    const f = await consoleFor({ ...session(tenant), platformAdmin: true });
    for (const name of ['tables', 'forms', 'views-settings', 'views-tenants'])
      vm.runInContext(readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8'), f.ctx);
    return f;
  };
  let f = await open('north');
  const row = { id: 'south', name: 'South & Co', state: 'active', open: true, isDefault: false, backupRetentionDays: 1, administrators: ['ida'], networks: [], dnsServers: [], assignmentRevision: 'r1', databaseBytes: 0 };
  const show = async (values, more = {}) => {
    f.transport.reply = () => answer({ tenants: [{ ...row, ...values }], ...more });
    f.location.hash = '#settings/tenants';
    await f.V.app.redraw();
    const page = f.node('#main').innerHTML;
    f.transport.reply = () => answer({});
    await f.actions.get('tenant-details')({ dataset: { id: 'south' } });
    assert.match(page, /tenant-registry/);
    return { page, line: /<small>(\d+ of \d+ agents? trusts? its own root)</.exec(page)?.[1], details: /<dt>Agents<\/dt><dd>([^<]*)</.exec(f.node('#modal-body').innerHTML)?.[1] };
  };
  for (const [agents, line, details] of [
    [undefined, undefined, undefined],
    [{ own: 0, left: {} }, undefined, undefined],
    [{ own: 1, left: {} }, undefined, 'Its agent trusts its own root'],
    [{ own: 12, left: {} }, undefined, 'All 12 agents trust its own root'],
    [{ own: 0, left: { version: 1 } }, '0 of 1 agent trusts its own root', '0 of 1 agent trusts its own root: 1 needs an agent update'],
    [{ own: 9, left: { version: 2, connection: 1 } }, '9 of 12 agents trust its own root', '9 of 12 agents trust its own root: 2 need an agent update, 1 cannot connect with it'],
    [{ own: 9, left: { clock: 1, unknown: 2 } }, '9 of 12 agents trust its own root', '9 of 12 agents trust its own root: 1 has a wrong clock, 2 are not known yet'],
  ]) {
    const shown = await show({ agents });
    assert.deepEqual([shown.line, shown.details], [line, details], JSON.stringify(agents));
    assert.doesNotMatch(shown.page, /console-own-ca/);
  }
  const consoleOwnCA = 'console.example.test';
  assert.match((await show({ isDefault: true }, { consoleOwnCA })).page, /Use a publicly trusted certificate for console\.example\.test\.[^]*Switch to South &amp; Co, order/);
  f = await open('south');
  assert.match((await show({ isDefault: true }, { consoleOwnCA })).page, /href="#certificates\/new">Order the certificate here/);
});

function withReports({ V, ctx }) {
  V.certificateSummary = {};
  const js = readFileSync(new URL('../../static/views-reports.js', import.meta.url), 'utf8');
  vm.runInContext(js.replace('function downloads(sample)', 'V.downloads = downloads; function downloads(sample)'), ctx);
}

const fileAnswer = (type, data = 'example') => new Response(data, { headers: {
  'Content-Type': type, 'Content-Disposition': 'attachment; filename="unexpected.html"',
} });

test('split exports use only typed GETs, no native report routes, fixed filenames and no authority in URLs', async () => {
  const fixture = await consoleFor(session());
  const { V, calls, actions, transport, document, files, revoked } = fixture;
  withReports(fixture);
  assert.doesNotMatch(V.downloads(false).text, /\/api\/|target="_blank" aria-label="Print \/ PDF for certificate/);
  assert.match(V.downloads(false).text, /data-kind="compliancePrint"/);
  assert.doesNotMatch(V.downloads(true).text, /data-kind=/);
  const saved = [];
  fixture.ctx.setTimeout = (fn) => fn();
  document.createElement = () => ({ click() { saved.push(this.download); } });
  for (const [kind, suffix, type, filename] of [
    ['inventoryCSV', 'reports/certificates?format=csv', 'text/csv', 'vernimp-certificates.csv'],
    ['inventoryJSON', 'reports/certificates?format=json', 'application/json', 'vernimp-certificates.json'],
    ['complianceCSV', 'reports/certificates?view=compliance&format=csv', 'text/csv', 'vernimp-compliance.csv'],
    ['expiryICS', 'reports/expiry.ics', 'text/calendar', 'vernimp-expiry.ics'],
    ['auditJSONL', 'reports/audit?format=jsonl&from=2026-01-01', 'application/x-ndjson', 'vernimp-audit.jsonl'],
    ['auditCSV', 'reports/audit?format=csv&from=2026-01-01', 'text/csv', 'vernimp-audit.csv'],
    ['historyCSV', 'reports/certificates?view=history&format=csv&from=2026-01-01', 'text/csv', 'vernimp-live-checks.csv'],
    ['requestChain', 'requests/example/certificate-chain', 'application/x-pem-file', 'certificate-chain.pem'],
    ['caCSR', 'issuing-cas/example/csr', 'application/x-pem-file', 'vernimp-ca.csr.pem'],
    ['caCRT', 'issuing-cas/example/publications/2.crt', 'application/pkix-cert', 'vernimp-ca.crt'],
    ['caCRL', 'issuing-cas/example/publications/2.crl', 'application/pkix-crl', 'vernimp-ca.crl'],
    ['publicCredential', 'connection-profiles/example/credential-certificate', 'application/pkix-cert', 'vernimp-connection.cer'],
    ['nextCredential', 'connection-profiles/example/credential-certificate/prepared', 'application/pkix-cert', 'vernimp-connection-prepared.cer'],
    ['agentZip', 'agent-packages/linux-arm64', 'application/zip', 'vernimp-agent-linux-arm64.zip'],
    ['agentInstaller', 'agent-packages/linux-arm64?format=exe', 'application/octet-stream', 'vernimp-agent-linux-arm64.exe'],
    ['agentSetup', 'agent-packages/linux-arm64?format=setup&workerName=worker.example.test', 'application/octet-stream', 'VERNIMP-Setup-Manual.exe'],
    ['agentConfigured', 'agent-packages/linux-arm64?format=configured&workerName=worker.example.test', 'application/zip', 'vernimp-agent-linux-arm64-setup.zip'],
  ]) {
    transport.reply = () => fileAnswer(type + '; charset=utf-8');
    const count = calls.length;
    await actions.get('tenant-file')({ dataset: { kind, id: 'example', generation: '2', from: '2026-01-01', platform: 'linux-arm64', workerName: 'worker.example.test' } });
    assert.equal(calls.length, count + 1);
    const call = calls.at(-1);
    assert.equal(call.url, '/api/v1/' + suffix);
    assert.equal(call.method, 'GET');
    assert.equal(call.headers[assertion], 'north');
    assert.equal(call.headers['X-CSRF-Token'], 'fixture-north');
    assert.equal(call.redirect, 'error');
    assert.equal(call.cache, 'no-store');
    // A provider saves files of many tenants. The name of an agent package stays, because the setup guides name it.
    assert.equal(saved.at(-1), filename.replace(/^vernimp-(?!agent-)/, 'vernimp-north-co-'));
    assert.equal(await files.at(-1).text(), 'example');
    assert.equal(revoked.length, saved.length);
  }
  // The name of the setup selects its server, so it comes from the server, and only in its own form.
  const setup = `VERNIMP-Setup_worker.example.test_9443_${'e'.repeat(16)}.exe`;
  for (const [sent, kept] of [[setup, setup], ['VERNIMP-Setup-Manual.exe', 'VERNIMP-Setup-Manual.exe'], [`../${setup}`, 'VERNIMP-Setup-Manual.exe'], ['VERNIMP-Setup_x.exe.html', 'VERNIMP-Setup-Manual.exe']]) {
    transport.reply = () => new Response('example', { headers: {
      'Content-Type': 'application/octet-stream', 'Content-Disposition': `attachment; filename="${sent}"`,
    } });
    await actions.get('tenant-file')({ dataset: { kind: 'agentSetup', platform: 'windows-amd64', workerName: 'worker.example.test' } });
    assert.equal(saved.at(-1), kept);
  }
  const combined = await consoleFor(session(''));
  withReports(combined);
  assert.match(combined.V.downloads(false).text, /action="\/api\/v1\/reports\/audit" method="get"/);
  assert.match(combined.V.downloads(false).text, /view=compliance&amp;format=html/);
  await assert.rejects(combined.V.api.call('tenantFile', { params: { kind: 'inventoryCSV' } }));
});

test('invalid exports never dispatch writes; incomplete, oversized, wrong-type and late responses never save', async () => {
  const { V, transport, calls, files } = await consoleFor(session());
  const count = calls.length;
  for (const params of [{ kind: 'switchTenant' }, { kind: 'caCSR', id: '..' }, { kind: 'caCRT', id: 'x', generation: '2/3' },
    { kind: 'auditCSV', to: '2026-01-01&other=1' }, { kind: 'agentZip', platform: '../hosts' },
    { kind: 'agentConfigured', platform: 'linux-amd64', workerName: 'a&format=exe' }]) await assert.rejects(V.api.call('tenantFile', { params }));
  assert.equal(calls.length, count);
  const params = { kind: 'inventoryCSV' };
  for (const reply of [() => fileAnswer('text/html'), () => fileAnswer('text/csv', ''), () => answer({}, 403),
    () => new Response('missing disposition', { headers: { 'Content-Type': 'text/csv' } }),
    () => fileAnswer('text/csv', new ReadableStream({ start(c) { c.error(new Error('interrupted')); } })),
    () => fileAnswer('text/csv', new ReadableStream({ start(c) { c.enqueue({ byteLength: 33 * 1024 * 1024 }); } }))]) {
    transport.reply = reply;
    await assert.rejects(V.api.call('tenantFile', { params }));
  }
  let finish;
  transport.reply = () => new Promise((resolve) => { finish = resolve; });
  const button = {};
  const pending = V.exportFile(button, params);
  await V.exportFile(button, params);
  transport.reply = () => answer({ code: 'tenant_changed' }, 409);
  await V.exportFile({}, params);
  assert.equal(V.app.tenantClosed, true);
  finish(fileAnswer('text/csv'));
  await pending;
  assert.equal(files.length, 0);
  assert.equal(calls.length, count + 8);
});
test('split range submissions preserve validation, select only explicit formats and pass dates', async () => {
  const fixture = await consoleFor(session());
  const { V, node } = fixture;
  withReports(fixture);
  const page = node('.reports-page');
  const handlers = {};
  const from = node('from'), to = node('to');
  const form = { elements: { from, to }, classList: { contains: () => true }, querySelector: () => node('error'),
    addEventListener(name, fn) { handlers[name] = fn; } };
  page.querySelectorAll = (selector) => selector === '.report-range' ? [form] : [];
  V.views['reports-inventory'].bind(node('main'), {}, {});
  let chosen, prevented = 0;
  V.exportFile = (_, params) => { chosen = params; };
  const send = (value) => handlers.submit({ preventDefault() { prevented++; }, submitter: { value } });
  from.value = '2026-01-02';
  to.value = '2026-01-01';
  send('csv');
  assert.equal(chosen, undefined);
  assert.match(node('error').textContent, /start date/);
  from.value = '2025-12-01';
  send('html');
  assert.deepEqual({ ...chosen }, { kind: 'historyPrint', from: from.value, to: to.value });
  send('csv');
  assert.equal(chosen.kind, 'historyCSV');
  assert.equal(prevented, 3);
});

test('print tabs rebuild inert content, require the footer, and print the original response only', async () => {
  const fixture = await consoleFor(session());
  const { V, window, document, transport, calls, files } = fixture;
  fixture.node('#toast').dataset = {};
  fixture.ctx.setTimeout = () => 1;
  withReports(fixture);
  const tag = (localName, ...childNodes) => ({ localName, childNodes, hasAttribute: () => false, getAttribute: () => null,
    append(child) { this.childNodes.push(child); }, addEventListener(name, fn) { this[name] = fn; },
    querySelector(selector) { return this.childNodes.find((child) => child.localName === selector.split('#')[0]); },
    querySelectorAll: () => [] });
  let title, complete = true, activeTag = false, prints = 0;
  document.createElement = (name) => {
    assert.equal(name, 'template');
    const main = tag('main', tag('h1'), { ...tag('button'), id: 'report-print', onclick: 'ignored' },
      { nodeType: 3, textContent: '<img>' }, tag(activeTag ? 'script' : 'footer'));
    main.lastElementChild = { matches: () => complete };
    main.querySelector = () => ({ textContent: title });
    return { content: { querySelector: () => main } };
  };
  let tab, rendered;
  document.documentElement = { dataset: { theme: 'light' } };
  window.open = () => (tab = { document: { documentElement: { dataset: {} }, head: tag('head'), createElement: tag,
    createTextNode: (text) => ({ text }), body: { replaceChildren(report) { rendered = report; } } },
    close() { this.closed = true; }, print() { prints++; } });
  transport.reply = () => fileAnswer('text/html', 'synthetic');
  for (const kind of ['historyPrint', 'compliancePrint']) {
    title = kind === 'historyPrint' ? 'Live check history' : 'Certificate compliance';
    const count = calls.length;
    await V.exportFile({}, { kind });
    assert.equal(tab.opener, null);
    assert.match(tab.document.title, /Tenant: North & Co/);
    assert.equal(rendered.childNodes[2].text, '<img>');
    const button = rendered.querySelector('button');
    assert.equal(button.onclick, undefined);
    assert.equal(button.disabled, false);
    button.click();
    assert.equal(calls.length, count + 1);
    assert.equal(calls.at(-1).headers[assertion], 'north');
    assert.match(calls.at(-1).url, /format=html$/);
  }
  assert.equal(prints, 2);
  rendered = null;
  for ([complete, activeTag] of [[false, false], [true, true]]) {
    await V.exportFile({}, { kind: 'compliancePrint' });
    assert.equal(tab.closed, true);
    assert.equal(rendered, null);
  }
  let finish;
  transport.reply = () => new Promise((resolve) => { finish = resolve; });
  const pending = V.exportFile({}, { kind: 'compliancePrint' });
  V.app.session = session('south');
  finish(fileAnswer('text/html'));
  await pending;
  assert.equal(tab.closed, true);
  assert.equal(rendered, null);
  assert.equal(files.length, 0);
});

test('combined mode has neither a selector nor an assertion; one assignment is a label only', async () => {
  const combined = await consoleFor(session(''));
  assert.equal(combined.node('#tenant-context').hidden, true);
  assert.equal(combined.node('#tenant-context').innerHTML, '');
  await combined.V.api.call('signOut');
  assert.ok(combined.calls.every((c) => !(assertion in c.headers)));
  const one = await consoleFor(session('north', ['north']));
  assert.equal(one.node('#tenant-context').hidden, false);
  assert.match(one.node('#tenant-context').innerHTML, /North &amp; Co/);
  assert.doesNotMatch(one.node('#tenant-context').innerHTML, /button/);
  await one.V.api.call('signOut');
  assert.equal(one.calls[0].headers[assertion], undefined);
  assert.ok(one.calls.slice(1).every((c) => c.headers[assertion] === 'north'));
});

test('cancelling the switch keeps the current page and does not write', async () => {
  const { actions, node, V, location, calls } = await consoleFor(session(), '#certificates/demo');
  actions.get('choose-tenant')();
  actions.get('cancel-editor')();
  assert.equal(node('#modal').open, false);
  assert.equal(V.app.session.activeTenantId, 'north');
  assert.equal(location.hash, '#certificates/demo');
  assert.ok(calls.every((c) => c.method === 'GET'));
});

test('only an explicit choice posts once, using the displayed tenant and original CSRF; new document starts at overview', async () => {
  const { V, node, actions, calls, location, transport, submit } = await consoleFor(session('north', ['north', 'south', '<example>']), '#certificates/demo');
  assert.match(node('#tenant-context').innerHTML, /choose-tenant/);
  assert.match(node('document').title, /North & Co/);
  transport.reply = () => answer(session('north', ['north', 'south', '<example>'])); // the list is read again when it opens
  actions.get('choose-tenant')();
  assert.match(node('#modal-title').textContent, /Tenant: North & Co/);
  const options = node('#tenant-options').innerHTML;
  assert.match(options, /&lt;example&gt;|&lt;/);
  assert.match(options, /data-tenant="north" aria-current="true" disabled/);
  const posts = () => calls.filter((c) => c.method === 'POST');
  for (const invalid of ['', 'north', 'elsewhere']) await submit(invalid);
  assert.equal(posts().length, 0);
  let finish;
  transport.reply = () => new Promise((resolve) => { finish = resolve; });
  const changing = submit('south');
  await submit('south');
  await new Promise(setImmediate);
  assert.equal(posts().length, 1);
  const [post] = posts();
  assert.equal(post.url, '/api/v1/session/switch');
  assert.deepEqual(JSON.parse(post.body), { tenantId: 'south' });
  assert.equal(post.headers[assertion], 'north');
  assert.equal(post.headers['X-CSRF-Token'], session().csrfToken);
  assert.equal(V.app.session, null);
  assert.equal(V.current.data, null);
  assert.equal(V.current.json, '');
  assert.equal(node('#modal').open, false);
  assert.equal(node('#modal-body').innerHTML, '');
  assert.equal(node('#main').innerHTML, '');
  assert.equal(location.hash, '#overview');
  assert.equal(location.reloads, 0);
  location.hash = '#certificates/another';
  finish(answer(session('south')));
  await changing;
  assert.equal(location.hash, '#overview');
  assert.equal(location.reloads, 1);
  await assert.rejects(V.api.call('signOut'));
  assert.equal(calls.at(-1), post);
});

test('a dialog names the tenant unless it concerns the installation, and a name cannot fake that', async () => {
  const { V, node } = await consoleFor(session());
  const { put, html } = V.ui, title = (heading) => {
    node('#modal-title').textContent = '';
    put(node('#modal-body'), html`<h2 id="modal-title">${heading}</h2>`);
    return node('#modal-title').textContent;
  };
  assert.equal(title('Edit'), ' · Tenant: North & Co');
  assert.equal(title(html`Edit <span data-installation>· Installation</span>`), '');
  assert.equal(title('Edit <span data-installation>'), ' · Tenant: North & Co');
});

test('unknown, denied, malformed and stale switch outcomes require a read, never another submission', async () => {
  for (const [reply, message] of [
    [() => { throw new Error(); }, /not confirmed/], [() => answer({}, 403), /Could not open South &amp; Co/],
    [() => answer(session()), /not confirmed/], [() => answer({}, 401), /session ended/],
    [() => answer({ code: 'tenant_changed' }, 409), /active tenant changed/],
  ]) {
    const { node, actions, calls, location, transport, submit } = await consoleFor(session());
    actions.get('choose-tenant')();
    transport.reply = reply;
    await submit('south');
    assert.match(node('#gate-body').innerHTML, message);
    assert.equal(node('#shell').hidden, true);
    assert.equal(location.reloads, 0);
    actions.get('load-tenant')();
    assert.equal(location.reloads, 1);
    assert.equal(calls.filter((c) => c.method !== 'GET').length, 1);
  }
});

test('a closed tenant is named with its reason on its pages, on a switch, in the banner and in the list', async () => {
  const reason = 'The tenant is closed: example <reason>.';
  const closed = () => answer({ code: 'tenant_closed', error: reason }, 503);
  const f = await consoleFor({ ...session(), platformAdmin: true, closedTenants: ['south'] });
  assert.match(f.node('#banners').innerHTML, /role="alert"><strong[^>]*>South &amp; Co is closed<\/strong>[^]*#settings\/tenants/);
  f.V.views.overview.load = () => f.V.api.call('health');
  f.transport.reply = closed;
  await f.V.app.redraw();
  assert.match(f.node('#main').innerHTML, /<h1[^>]*>Tenant is closed<\/h1>[^]*example &lt;reason&gt;/);
  assert.doesNotMatch(f.node('#main').innerHTML, /could not be loaded/);
  await assert.rejects(f.V.api.call('renameTenant', { body: {} }), { tenantClosed: true, outcomeUnknown: false });
  f.actions.get('choose-tenant')();
  await f.submit('south');
  assert.match(f.node('#gate-body').innerHTML, /<h1[^>]*>South &amp; Co is closed<\/h1><p[^>]*>The tenant is closed: example &lt;reason&gt;\. You are still in North &amp; Co\./);
  // Other 503 answers stay unknown outcomes.
  const busy = await consoleFor(session());
  assert.doesNotMatch(busy.node('#banners').innerHTML, /closed/);
  busy.transport.reply = () => answer({ error: 'This tenant is not available.' }, 503);
  busy.actions.get('choose-tenant')();
  await busy.submit('south');
  assert.match(busy.node('#gate-body').innerHTML, /not confirmed/);
  const member = await consoleFor({ ...session(), closedTenants: ['south'] });
  assert.doesNotMatch(member.node('#banners').innerHTML, /closed/, 'only platform administrators can open the list');
});

test('tenant_changed on an ordinary write invalidates late reads and dialogs; other conflicts stay local', async () => {
  const { V, node, calls, transport } = await consoleFor(session());
  transport.reply = () => answer({ current: { version: 2 } }, 409);
  await assert.rejects(V.api.call('saveSetupGuide'), (e) => e.setupGuideCurrent.version === 2);
  assert.ok(V.app.session);
  V.ui.openModal(V.ui.html`<h2 id="modal-title">Example</h2>`);
  let finish;
  transport.reply = () => new Promise((resolve) => { finish = resolve; });
  const pending = V.api.call('users');
  let restoreFocus;
  V.tables.closeDetail = restore => { restoreFocus = restore; };
  transport.reply = () => answer({ code: 'tenant_changed' }, 409);
  await assert.rejects(V.api.call('saveSetupGuide'), { status: 409, code: 'tenant_changed' });
  assert.equal(restoreFocus, false, 'retiring the tenant must not focus the old inventory');
  finish(answer({ users: [] }));
  await assert.rejects(pending);
  const late = V.ui.openModal(V.ui.html`<h2 id="modal-title">Late result</h2>`);
  V.ui.toast('Late result');
  assert.equal(late.isConnected, false);
  assert.equal(node('#modal-body').innerHTML, '');
  assert.equal(node('#toast').hidden, true);
  assert.equal(node('#modal').open, false);
  assert.equal(node('#shell').hidden, true);
  assert.equal(V.app.session, null);
  assert.equal(calls.filter((c) => c.method === 'PUT').length, 2);
  assert.match(node('#gate-body').innerHTML, /Another tab/);
});

test('same user and role cannot resume a different tenant or adopt it from a session read', async () => {
  const { V, node, location, transport, calls } = await consoleFor(session(), '#certificates/demo');
  transport.reply = () => answer(session('south'));
  await assert.rejects(V.api.call('session'), { status: 409 });
  assert.equal(calls.at(-1).headers[assertion], 'north');
  assert.match(node('#gate-body').innerHTML, /active tenant changed/);
  assert.equal(location.hash, '#overview');
  const other = await consoleFor(session(), '#certificates/demo');
  other.V.app.expired = true;
  await other.V.enter(session('south'));
  assert.equal(other.location.reloads, 1);
  assert.equal(other.location.hash, '#overview');
  assert.equal(other.V.current.data, null);
});

test('a previous tenant’s scan filter is not restored for the same operator and run', async () => {
  const scan = { user: 'reader', id: 'run', tenant: 'north', query: 'example.test' };
  const V = { api: { call: async () => ({}), keyed() {} }, actions: { register() {} }, app: { session: session('south') }, pieces: { CHAIN: {} } };
  const ctx = vm.createContext({ window: { Vernimp: V, history: { state: { scan } } }, URLSearchParams });
  for (const name of ['ui', 'model', 'views-discovery'])
    vm.runInContext(readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8'), ctx);
  const route = { id: 'run' };
  await V.views['discovery-scan-run'].load(route);
  assert.equal(route.query, undefined);
  V.app.session = session('north');
  await V.views['discovery-scan-run'].load(route);
  assert.equal(route.query, scan.query);
});

test('a message hint must resolve before any detail read; another tenant needs explicit confirmation', async () => {
  const hint = 'a'.repeat(64);
  const link = '#certificates/demo?linkHint=' + hint;
  const resolved = (id) => () => answer({ ...session(), linkTenantId: id });
  const other = await consoleFor(session(), link, resolved('south'));
  assert.deepEqual(other.loaded, ['overview']);
  assert.equal(other.calls.find((c) => c.url.endsWith(hint)).headers[assertion], 'north');
  assert.ok(other.calls.every((c) => c.method === 'GET'));
  assert.match(other.node('#modal-body').innerHTML, /This link belongs to South &amp; Co[^]*You are in North &amp; Co[^]*Switch and open/);
  const same = await consoleFor(session(), link, resolved('north'));
  assert.deepEqual(same.loaded, ['certificate']);
  for (const reply of [() => answer({}, 404), resolved('other')]) {
    const unknown = await consoleFor(session(), link, reply);
    assert.deepEqual(unknown.loaded, []);
    assert.match(unknown.node('#gate-body').innerHTML, /Link unavailable/);
  }
});
