// Exercise the real transport, shell, dialog and markup with only a synthetic DOM and fetch.
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const session = (id = 'north', ids = ['north', 'south']) => ({
  user: { id: 'reader', role: 'viewer', name: 'Example', source: 'local' }, csrfToken: `fixture-${id}`,
  ...(id && { activeTenantId: id, tenantIds: ids }),
});
const answer = (data, status = 200) => ({ ok: status < 400, status, headers: { get: () => null }, text: async () => JSON.stringify(data) });

async function consoleFor(initial, hash = '#overview', resolveHint, certificate) {
  const calls = [], nodes = new Map(), actions = new Map(), loaded = [];
  const node = (selector) => {
    if (!nodes.has(selector)) nodes.set(selector, {
      id: selector.slice(1), isConnected: true, open: false, innerHTML: '', textContent: '',
      classList: { toggle() {}, remove() {} }, addEventListener() {}, setAttribute() {}, focus() {}, remove() {},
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
    tables: { bind() {}, asked: () => 0, menuOpen: () => false }, setupGuide: { shouldOpen: async () => false }, alertClear: { isUnread: () => false, isClearedByMe: () => false },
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
  const ctx = vm.createContext({ window, document, location, history, fetch, crypto: webcrypto, AbortSignal, Intl, URLSearchParams, clearTimeout, clearInterval, Blob, URL: urls });
  const scripts = ['api', 'ui', 'model', 'app'];
  if (certificate) {
    scripts.push('tables', 'views-certs');
    transport.reply = () => answer({ certificates: [certificate] });
  }
  for (const name of scripts) {
    const js = readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8');
    vm.runInContext(js.replace('async function enter(session)', 'V.enter = enter; async function enter(session)'), ctx);
  }
  await V.enter(await V.api.call('session'));
  await new Promise(setImmediate); // Let the shell finish its initial alert and update reads.
  const submit = (value) => {
    node('select').value = value;
    return node('form').onsubmit({ preventDefault() {} });
  };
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
  environment: 'staging', totalBindings: 0, state: 'issued', source: 'csr',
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
  assert.doesNotMatch(main(), /New certificate|Create manual CSR|Sign a CSR|#settings|#certificates\/sign-csr|Actions/);
  assert.deepEqual(f.calls.map(c => c.url), ['/api/v1/session', '/api/v1/certificates']);
  f.transport.reply = () => answer(guestCertificate);
  f.location.hash = '#certificates/crt_example';
  await f.V.app.redraw();
  assert.match(main(), /Certificate details/);
  assert.match(main(), /SHA-256 fingerprint/);
  assert.match(main(), /Example authority/);
  assert.doesNotMatch(main(), /data-action|href=|<button/);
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
  assert.deepEqual(f.calls.slice(4).map(c => c.url), Array(4).fill('/api/v1/certificates'));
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
const supervisorReload = /supervisor must .*reload the runtime in the same process/i;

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

const registry = Array.from({ length: 100 }, (_, index) => ({
  id: `example-${index}`, name: index === 3 ? '' : `Example & ${index}`,
  isDefault: index === 6 ? undefined : index === 5,
  state: ['active', 'suspended', 'deleting', 'deleted'][index] || 'active', backupRetentionDays: index,
}));
async function registryFixture(initial = { ...session(), platformAdmin: true }) {
  const f = await consoleFor(initial);
  for (const name of ['forms', 'views-settings'])
    vm.runInContext(readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8'), f.ctx);
  f.transport.reply = () => answer({ tenants: registry });
  f.location.hash = '#settings/tenants';
  await f.V.app.redraw();
  return f;
}
const registryCalls = (f) => f.calls.filter(({ url }) => url.startsWith('/api/v1/tenants'));
function renameForm(f, id = 'example-1') {
  f.node('#registry-results').onclick({ target: { closest: () => ({ dataset: { renameTenant: id } }) } });
  const submit = f.node('#rename-tenant').onsubmit;
  return (name) => {
    f.node('input').value = name;
    return submit({ preventDefault() {} });
  };
}

test('only split platform grants reveal the settings link or dispatch registry requests', async () => {
  for (const initial of [{ ...session(), user: { role: 'admin' } }, { ...session(''), platformAdmin: true }, { ...session(), platformAdmin: 'true' }]) {
    const f = await registryFixture(initial);
    assert.doesNotMatch(f.V.views.settings.render().text, /#settings\/tenants/);
    await assert.rejects(f.V.api.call('renameTenant', { body: {} }), { status: 403 });
    await assert.rejects(f.V.api.call('createTenant', { body: {} }), { status: 403 });
    await assert.rejects(f.V.api.call('setTenantState', { body: {} }), { status: 403 });
    await assert.rejects(f.V.api.call('setTenantRetention', { body: {} }), { status: 403 });
    assert.doesNotMatch(f.node('#main').innerHTML, /Create tenant/);
    assert.equal(registryCalls(f).length, 0);
  }
  const f = await registryFixture();
  assert.match(f.V.views.settings.render().text, /#settings\/tenants/);
  assert.equal(registryCalls(f)[0].headers[assertion], 'north');
  const html = f.node('#main').innerHTML;
  assert.match(html, supervisorReload);
  assert.doesNotMatch(html, /service restart|restart the .*service/i);
  assert.match(html, /Example &amp; 99/);
  assert.match(html, /No automatic cleanup/);
  assert.match(html, /1 day</);
  assert.match(html, /Suspended/);
  assert.match(html, /Deleting/);
  assert.match(html, /Deleted tenant/);
  assert.equal(html.match(/data-rename-tenant=/g).length, 98);
  assert.doesNotMatch(html, /data-rename-tenant="example-[23]"/);
  for (const [query, count] of [['SUSPENDED example', 1], ['example-99', 1], ['missing', 0], ['', 100]]) {
    f.node('#registry-search').value = query;
    f.node('#registry-search').oninput();
    assert.equal(f.node('#registry-count').textContent, `${count} of 100 registered`);
  }
  assert.equal(registryCalls(f).length, 1);
  const restricted = await registryFixture({ ...session(), platformAdmin: true, user: { role: 'requester' } });
  assert.match(restricted.node('#tenant-context').innerHTML, /Manage tenants/);
  assert.match(restricted.node('#main').innerHTML, /100 registered/);
});

function retentionForm(f, id) {
  f.node('#registry-results').onclick({ target: { closest: () => ({ dataset: { retentionTenant: id } }) } });
  const submit = f.node('#tenant-retention').onsubmit;
  return submit && (() => submit({ preventDefault() {} }));
}

test('retention requires a changed integer and fresh confirmation for zero, including on suspended tenants', async () => {
  const f = await registryFixture();
  assert.doesNotMatch(f.node('#main').innerHTML, /data-retention-tenant="example-[23]"/);
  for (const index of [2, 3]) assert.equal(retentionForm(f, registry[index].id), undefined);
  const { id } = registry[1];
  const submit = retentionForm(f, id);
  assert.match(f.node('#modal-body').innerHTML, /Example &amp; 1.*example-1.*Current retention: 1 day/s);
  const input = f.node('#retention-days');
  for (const value of ['', '1', '-1', '1.5', '1e3', '9007199254740992', '0', '00']) {
    input.value = value;
    input.oninput();
    await submit();
    assert.equal(registryCalls(f).length, 1);
    f.node('#confirm-zero').checked = true;
  }
  assert.equal(f.node('#retention-zero').hidden, false);
  f.transport.reply = () => registryCalls(f).length === 2 ? answer({ id, backupRetentionDays: 0 }) : answer({ tenants: [{ ...registry[1], backupRetentionDays: 0 }] });
  await Promise.all([submit(), submit()]);
  const calls = registryCalls(f);
  assert.deepEqual(calls.map((c) => c.method), ['GET', 'POST', 'GET']);
  assert.equal(calls[1].url, '/api/v1/tenants/retention');
  assert.deepEqual(JSON.parse(calls[1].body), { id, previousDays: 1, days: 0 });
  assert.equal(calls[1].headers[assertion], 'north');
  assert.equal(calls[1].headers['X-CSRF-Token'], f.V.app.session.csrfToken);
  assert.match(f.node('#registry-message').textContent, /Saved.*No automatic cleanup/);
});

test('retention pins previous zero and reloads without replay after success, conflict or unknown outcome', async () => {
  const id = registry[0].id;
  const result = { id, backupRetentionDays: 30 };
  for (const [reply, expected] of [[() => answer(result), /Saved.*30 days/], [() => answer({}, 409), /registry changed/],
    [() => answer({}, 400), /not accepted/], [() => { throw new Error(); }, /not confirmed/],
    [() => answer(result, 202), /not confirmed/], [() => answer({ ...result, id: 'other' }), /not confirmed/],
    [() => answer({ ...result, backupRetentionDays: 31 }), /not confirmed/]]) {
    const f = await registryFixture();
    const submit = retentionForm(f, id);
    f.node('#retention-days').value = '30';
    f.transport.reply = () => registryCalls(f).length === 2 ? reply() : answer({ tenants: [{ ...registry[0], backupRetentionDays: 42 }] });
    await submit();
    const calls = registryCalls(f);
    assert.deepEqual(calls.map((c) => c.method), ['GET', 'POST', 'GET']);
    assert.deepEqual(JSON.parse(calls[1].body), { id, previousDays: 0, days: 30 });
    assert.match(f.node('#registry-message').textContent, expected);
    assert.match(f.node('#main').innerHTML, /42 days/);
  }
});

test('stale retention dialogs cannot write and tenant_changed stops readback', async () => {
  for (const change of [{ platformAdmin: false }, { activeTenantId: 'south' }, {}]) {
    const f = await registryFixture();
    const submit = retentionForm(f, registry[0].id);
    f.node('#retention-days').value = '7';
    Object.assign(f.V.app.session, change);
    f.transport.reply = () => answer({ code: 'tenant_changed' }, 409);
    await submit();
    assert.equal(registryCalls(f).length, Object.keys(change).length ? 1 : 2);
  }
});

function stateForm(f, id) {
  f.node('#registry-results').onclick({ target: { closest: () => ({ dataset: { stateTenant: id } }) } });
  const submit = f.node('#tenant-state').onsubmit;
  return submit && (() => submit({ preventDefault() {} }));
}

test('state actions exclude the current tenant and deletion rows, including filtered and stale events', async () => {
  const f = await registryFixture({ ...session('example-0', ['example-0']), platformAdmin: true });
  assert.doesNotMatch(f.node('#main').innerHTML, /data-state-tenant="example-[02356]"/);
  for (const index of [5, 6]) assert.equal(stateForm(f, registry[index].id), undefined);
  assert.match(f.node('#main').innerHTML, /data-state-tenant="example-1"[^>]*>Reactivate</);
  assert.match(f.node('#main').innerHTML, /data-state-tenant="example-4"[^>]*>Suspend</);
  f.node('#registry-search').value = 'example-0';
  f.node('#registry-search').oninput();
  assert.doesNotMatch(f.node('#registry-results').innerHTML, /data-state-tenant/);
  for (const index of [0, 2, 3]) {
    const { id, state: previousState } = registry[index];
    assert.equal(stateForm(f, id), undefined);
    await assert.rejects(f.V.api.call('setTenantState', { body: { id, previousState, state: 'suspended' } }), { status: 400 });
  }
  assert.equal(registryCalls(f).length, 1);
  f.transport.reply = () => answer({ tenants: [registry[1], registry[1]] });
  await f.V.app.redraw();
  assert.match(f.node('#main').innerHTML, /incomplete information/);
});

test('state changes confirm the named row and explain the supervisor reload for reactivation only', async () => {
  for (const [index, action, state, restartRequired] of [[0, 'Suspend', 'suspended', false], [1, 'Reactivate', 'active', true]]) {
    const f = await registryFixture();
    const { id, state: previousState } = registry[index];
    const submit = stateForm(f, id);
    const dialog = f.node('#modal-body').innerHTML;
    assert.ok(dialog.includes(`${action} <bdi>Example &amp; ${index}</bdi>`));
    assert.match(dialog, /cancel-editor" autofocus>Cancel/);
    assert.match(dialog, index ? supervisorReload : /stops automatic certificate renewals/);
    assert.doesNotMatch(dialog, /service restart|restart the .*service/i);
    assert.equal(registryCalls(f).length, 1);
    f.transport.reply = () => registryCalls(f).length === 2 ? answer({ id, state, restartRequired }) : answer({ tenants: [{ ...registry[index], state }] });
    await Promise.all([submit(), submit()]);
    const calls = registryCalls(f);
    assert.deepEqual(calls.map((c) => c.method), ['GET', 'POST', 'GET']);
    assert.equal(calls[1].url, '/api/v1/tenants/state');
    assert.deepEqual(JSON.parse(calls[1].body), { id, previousState, state });
    assert.equal(calls[1].headers[assertion], 'north');
    assert.equal(calls[1].headers['X-CSRF-Token'], f.V.app.session.csrfToken);
    const notice = f.node('#registry-message').textContent;
    assert.ok(notice.includes(`recorded ${id} as ${state}`));
    assert.equal(supervisorReload.test(notice), restartRequired);
    assert.doesNotMatch(notice, /service restart|restart the .*service/i);
    assert.equal(f.V.app.session.activeTenantId, 'north');
    assert.ok(!f.calls.some((c) => c.url.endsWith('/session/switch')));
  }
});

test('lost, conflicting or malformed state replies read back once without inferring success or reload', async () => {
  const result = { id: 'example-1', state: 'active', restartRequired: true };
  for (const reply of [() => { throw new Error(); }, () => answer({}, 409), () => answer(result, 202),
    () => answer({ ...result, id: 'other' }), () => answer({ ...result, state: 'suspended' }), () => answer({ ...result, restartRequired: false }),
    () => answer({ ...result, restartRequired: 1 })]) {
    const f = await registryFixture();
    f.transport.reply = () => registryCalls(f).length === 2 ? reply() : answer({ tenants: [{ ...registry[1], state: 'active' }] });
    await stateForm(f, result.id)();
    assert.deepEqual(registryCalls(f).map((c) => c.method), ['GET', 'POST', 'GET']);
    assert.match(f.node('#main').innerHTML, /data-state-tenant="example-1"[^>]*>Suspend</);
    assert.match(f.node('#registry-message').textContent, /not confirmed/);
    assert.match(f.node('#registry-message').textContent, /Do not repeat/);
    assert.doesNotMatch(f.node('#registry-message').textContent, /recorded|supervisor|restart/i);
  }
});

test('a suspension reply requiring a reload contradicts the expected transition', async () => {
  const f = await registryFixture();
  const id = registry[0].id;
  f.transport.reply = () => registryCalls(f).length === 2
    ? answer({ id, state: 'suspended', restartRequired: true })
    : answer({ tenants: [{ ...registry[0], state: 'suspended' }] });
  await stateForm(f, id)();
  assert.deepEqual(registryCalls(f).map((c) => c.method), ['GET', 'POST', 'GET']);
  const notice = f.node('#registry-message').textContent;
  assert.match(notice, /not confirmed.*Do not repeat/);
  assert.doesNotMatch(notice, /recorded|supervisor|restart/i);
});

test('state confirmation rechecks the displayed tenant and grant; late answers leave other pages alone', async () => {
  for (const change of [{ platformAdmin: false }, { activeTenantId: 'south' }]) {
    const f = await registryFixture();
    const submit = stateForm(f, 'example-0');
    Object.assign(f.V.app.session, change);
    await submit();
    assert.equal(registryCalls(f).length, 1);
  }
  const f = await registryFixture();
  let finish;
  f.transport.reply = () => new Promise((resolve) => { finish = resolve; });
  const pending = stateForm(f, 'example-1')();
  f.location.hash = '#overview';
  await f.V.app.redraw();
  finish(answer({ id: 'example-1', state: 'active', restartRequired: true }));
  await pending;
  assert.equal(f.node('#main').innerHTML, 'Example page');
  assert.equal(registryCalls(f).length, 2);
});

test('closed or superseded state confirmations cannot write and tenant_changed stops readback', async () => {
  const f = await registryFixture();
  const closed = stateForm(f, 'example-0');
  f.node('#modal').close();
  await closed();
  const stale = stateForm(f, 'example-0');
  await f.V.app.redraw();
  const current = stateForm(f, 'example-1');
  await stale();
  assert.equal(registryCalls(f).length, 2);
  f.transport.reply = () => answer({ code: 'tenant_changed' }, 409);
  await current();
  assert.equal(f.V.app.tenantClosed, true);
  assert.equal(registryCalls(f).length, 3);
});

const created = { id: 'new-1', name: 'New & Co', state: 'active', backupRetentionDays: 0, restartRequired: true };
function createDialog(f) {
  assert.match(f.node('#main').innerHTML, /id="new-tenant"/);
  f.node('#new-tenant').onclick();
  return (name = ' New & Co ', login = ' example-user ', days = '0') => {
    f.node('#create-name').value = name;
    f.node('#create-admin').value = login;
    f.node('#create-days').value = days;
    f.node('#create-tenant').onsubmit({ preventDefault() {} });
    const confirm = f.node('#confirm-tenant').onsubmit;
    return confirm && (() => confirm({ preventDefault() {} }));
  };
}

test('create validates all three fields before review and keeps the exact reviewed assignment on Back', async () => {
  const f = await registryFixture();
  const review = createDialog(f);
  assert.match(f.node('#modal-body').innerHTML, /Private networks.*You can assign networks later/s);
  assert.doesNotMatch(f.node('#modal-body').innerHTML, /only in the first tenant/);
  for (const args of [['-bad'], ['x'.repeat(129)], ['New', '  '], ...['', '-1', '1.5', '1e2', '36501'].map((n) => ['New', 'account', n])]) {
    assert.equal(review(...args), undefined);
    assert.ok(f.node('[role=alert]').textContent);
  }
  review('New & Co', '<example>', '36500');
  assert.match(f.node('#modal-body').innerHTML, /administrator access.*New tenant:.*New &amp; Co.*Administrator login:.*&lt;example&gt;/s);
  assert.match(f.node('#modal-body').innerHTML, /36500 days/);
  assert.match(f.node('#modal-body').innerHTML, supervisorReload);
  assert.doesNotMatch(f.node('#modal-body').innerHTML, /service restart|restart the .*service/i);
  f.node('#edit-tenant').onclick();
  assert.match(f.node('#modal-body').innerHTML, /value="New &amp; Co".*value="&lt;example&gt;".*value="36500"/s);
  assert.equal(registryCalls(f).length, 1);
});

const assigned = [{ network: '10.20.0.0/24', environment: 'production', connections: true }, { network: '10.21.0.0/24', environment: 'lab', connections: false }];
const effect = { revision: 'r1', stops: '', narrows: '', unresolved: 0, unchecked: false, othersNarrow: '', othersUnresolved: 0, installation: 0, removed: { networks: [], dnsServers: [] } };
const enter = (f, id) => ({
  add: () => f.node(id).onclick({ target: { dataset: { addNetwork: '' } } }),
  remove: (index) => f.node(id).onclick({ target: { dataset: { removeNetwork: String(index) } } }),
  set: (index, networkField, value) => f.node(id).oninput({ target: { dataset: { networkField, index: String(index) }, value } }),
  dns: (value) => f.node(id).oninput({ target: { dataset: { networkDns: '' }, value } }),
});
async function networksDialog(row = {}) {
  const f = await registryFixture();
  const south = { ...registry[0], isDefault: false, name: 'South <1>', networks: assigned, dnsServers: ['10.20.0.53'], assignmentRevision: 'a1', ...row };
  const rows = [{ ...registry[5], name: 'North' }, south, { ...registry[7], networks: [], dnsServers: [], assignmentRevision: 'a7' }];
  f.transport.reply = () => answer({ tenants: rows });
  await f.V.app.redraw();
  const open = (id = south.id) => f.node('#registry-results').onclick({ target: { closest: () => ({ dataset: { networksTenant: id } }) } });
  const submit = (id) => f.node(id).onsubmit({ preventDefault() {} });
  return { f, south, rows, open, edit: enter(f, '#edit-networks'), review: () => submit('#tenant-networks'), save: () => submit('#confirm-networks') };
}

test('the registry lists the networks of added tenants and edits only those', async () => {
  const { f, open } = await networksDialog();
  const html = f.node('#main').innerHTML;
  assert.match(html, /10\.20\.0\.0\/24<\/code>\s*<small>Production<\/small>.*10\.21\.0\.0\/24<\/code>\s*<small>Lab · Agents only<\/small>/s);
  assert.match(html, /Installation settings/);
  assert.match(html, />None</);
  assert.deepEqual([...html.matchAll(/data-networks-tenant="([^"]+)"/g)].map((m) => m[1]), ['example-0', 'example-7']);
  open('example-5'); // The first tenant uses the addresses of the installation.
  assert.equal(f.node('#tenant-networks').onsubmit, undefined);
  for (const row of [{ networks: [{ network: 1 }], dnsServers: [], assignmentRevision: 'a1' }, { networks: [], dnsServers: [] }]) {
    f.transport.reply = () => answer({ tenants: [{ ...registry[0], ...row }] });
    await f.V.app.redraw();
    assert.match(f.node('#main').innerHTML, /incomplete information/);
  }
});

test('networks are reviewed with their effect, saved once with that revision and kept on Back', async () => {
  const { f, south, rows, open, edit, review, save } = await networksDialog();
  open();
  assert.match(f.node('#modal-body').innerHTML, /Private networks of <bdi>South &lt;1&gt;<\/bdi>/);
  assert.match(f.node('#edit-networks').innerHTML, /value="10\.20\.0\.0\/24".*value="production" selected.*value="10\.20\.0\.53"/s);
  await review();
  assert.match(f.node('[role=alert]').textContent, /Nothing changed/);
  edit.add();
  await review();
  assert.match(f.node('[role=alert]').textContent, /Enter an address/);
  edit.set(2, 'network', ' 10.22.0.0/16 ');
  await review();
  assert.match(f.node('[role=alert]').textContent, /Choose an environment/);
  assert.equal(registryCalls(f).length, 2);
  edit.set(2, 'environment', 'staging');
  edit.set(2, 'connections', 'no');
  edit.remove(0);
  edit.dns(' 10.22.0.53;10.22.0.54 ');
  f.transport.reply = () => answer({ ...effect, stops: '2 hosts, 1 target connection', unresolved: 1, othersNarrow: '1 network scan', removed: { networks: [assigned[0]], dnsServers: ['10.20.0.53'] } });
  await review();
  const next = { networks: [assigned[1], { network: '10.22.0.0/16', environment: 'staging', connections: false }], dnsServers: ['10.22.0.53', '10.22.0.54'] };
  assert.equal(registryCalls(f)[2].url, '/api/v1/tenants/networks/review');
  assert.deepEqual(JSON.parse(registryCalls(f)[2].body), { id: south.id, assignmentRevision: 'a1', ...next });
  const shown = f.node('#modal-body').innerHTML;
  assert.match(shown, /Stops working in this tenant: 2 hosts, 1 target connection.*1 saved name in this tenant gave no DNS answer.*in other tenants: 1 network scan/s);
  assert.match(shown, /Assigned after saving.*10\.22\.0\.0\/16.*Removed or changed.*10\.20\.0\.0\/24.*10\.20\.0\.53.*stay reserved for it/s);
  f.node('#back-networks').onclick();
  assert.match(f.node('#edit-networks').innerHTML, /value="10\.22\.0\.0\/16".*value="10\.22\.0\.53, 10\.22\.0\.54"/s);
  await review();
  f.transport.reply = () => registryCalls(f).at(-1).url.endsWith('/networks') ? answer({ id: south.id, ...next, restartRequired: false }) : answer({ tenants: rows });
  await Promise.all([save(), save()]);
  const sent = registryCalls(f).filter((c) => c.url === '/api/v1/tenants/networks');
  assert.equal(sent.length, 1);
  assert.equal(sent[0].headers[assertion], 'north');
  assert.equal(sent[0].headers['X-CSRF-Token'], f.V.app.session.csrfToken);
  assert.deepEqual(JSON.parse(sent[0].body), { id: south.id, revision: 'r1', ...next });
  assert.equal(f.node('#registry-message').textContent, 'Saved the networks of South <1>.');
});

test('a refused review keeps the form, a refused or lost save never claims success', async () => {
  const words = 'Another tenant already connects to addresses in 10.30.0.0/16.';
  for (const [reply, expected] of [[() => answer({ error: words }, 409), words], [() => answer({ error: 'conflict: example refusal' }, 409), /^Example refusal\.$/], [() => answer({ error: 'Example refusal.' }, 400), 'Example refusal.'],
    [() => answer({}, 500), /could not be checked/], [() => answer({ ...effect, revision: '' }), /could not be checked/], [() => answer({ ...effect, removed: undefined }), /could not be checked/], [() => { throw new Error(); }, /could not be checked/]]) {
    const { f, open, edit, review } = await networksDialog();
    open();
    edit.set(0, 'network', '10.30.0.0/16');
    f.transport.reply = reply;
    f.node('#confirm-networks').onsubmit = null;
    await review();
    const alert = f.node('[role=alert]').textContent;
    assert.ok(typeof expected === 'string' ? alert.includes(expected) : expected.test(alert), alert);
    assert.equal(f.node('#confirm-networks').onsubmit, null);
    assert.equal(f.node('[type=submit]').disabled, false);
  }
  for (const [reply, expected] of [[() => answer({ error: 'The effect changed.' }, 409), /not saved\. The effect changed/], [() => { throw new Error(); }, /not confirmed/],
    [() => answer({ id: 'other', networks: [], restartRequired: false }), /not confirmed/], [() => answer({ id: 'example-0', networks: [], restartRequired: false }, 202), /not confirmed/],
    [() => answer({ id: 'example-0', networks: [], dnsServers: [], restartRequired: true }), /Saved.*Restart the service/]]) {
    const { f, rows, open, edit, review, save } = await networksDialog();
    open();
    edit.remove(0);
    edit.remove(0);
    f.transport.reply = () => answer(effect);
    await review();
    assert.match(f.node('#modal-body').innerHTML, /None\. The tenant reaches public addresses only/);
    f.transport.reply = () => registryCalls(f).at(-1).url.endsWith('/networks') ? reply() : answer({ tenants: rows });
    await save();
    assert.match(f.node('#registry-message').textContent, expected);
  }
});

test('create sends the reviewed networks with their revision', async () => {
  const f = await registryFixture();
  const review = createDialog(f);
  const edit = enter(f, '#create-networks');
  edit.add();
  edit.set(0, 'network', '10.20.0.0/24');
  edit.set(0, 'environment', 'production');
  f.transport.reply = () => answer({ ...effect, othersUnresolved: 2 });
  review();
  await new Promise(setImmediate);
  await new Promise(setImmediate);
  const networks = { networks: [assigned[0]], dnsServers: [] };
  assert.deepEqual(JSON.parse(registryCalls(f)[1].body), networks);
  assert.match(f.node('#modal-body').innerHTML, /10\.20\.0\.0\/24.*Production.*Agents and connections.*2 saved names in other tenants/s);
  f.transport.reply = () => registryCalls(f).at(-1).method === 'POST' ? answer({ error: 'The effect changed.' }, 409) : answer({ tenants: [] });
  await f.node('#confirm-tenant').onsubmit({ preventDefault() {} });
  assert.deepEqual(JSON.parse(registryCalls(f)[2].body), { name: 'New & Co', adminUsername: 'example-user', backupRetentionDays: 0, ...networks, networksRevision: 'r1' });
  assert.match(f.node('#registry-message').textContent, /not created\. The effect changed\./);
  // The form is open again with everything typed. Creating needs a new review and nothing was sent again.
  assert.equal(f.node('#modal').open, true);
  assert.match(f.node('#modal-body').innerHTML, /id="create-tenant".*value="New &amp; Co".*value="example-user".*value="0"/s);
  assert.match(f.node('#create-networks').innerHTML, /value="10\.20\.0\.0\/24".*value="production" selected/s);
  assert.match(f.node('[role=alert]').textContent, /not created\. The effect changed\./);
  assert.deepEqual(registryCalls(f).slice(1).map((c) => `${c.method} ${c.url}`),
    ['POST /api/v1/tenants/networks/review', 'POST /api/v1/tenants/create', 'GET /api/v1/tenants']);
  await f.V.app.redraw(); // Kept once: a later list does not open it again.
  f.node('#modal').close();
  await f.V.app.redraw();
  assert.equal(f.node('#modal').open, false);
});

test('a second administrator’s older view is refused at the review and reopens next to the networks assigned now', async () => {
  const { f, south, rows, open, edit, review, save } = await networksDialog();
  open();
  edit.add();
  edit.set(2, 'network', '10.23.0.0/16');
  edit.set(2, 'environment', 'lab');
  // Another administrator saved 10.22.0.0/16 meanwhile.
  const added = { network: '10.22.0.0/16', environment: 'staging', connections: false };
  const latest = [rows[0], { ...south, networks: [...assigned, added], assignmentRevision: 'a2' }, rows[2]];
  const words = 'The networks of this tenant changed after you opened them.';
  f.node('#confirm-networks').onsubmit = null;
  f.transport.reply = () => registryCalls(f).at(-1).method === 'POST' ? answer({ error: words, code: 'networks_changed' }, 409) : answer({ tenants: latest });
  await review();
  assert.equal(JSON.parse(registryCalls(f)[2].body).assignmentRevision, 'a1');
  assert.equal(f.node('#confirm-networks').onsubmit, null);
  assert.equal(f.node('#modal').open, true);
  assert.match(f.node('#modal-body').innerHTML, /Assigned now.*10\.20\.0\.0\/24.*10\.21\.0\.0\/24.*10\.22\.0\.0\/16.*10\.20\.0\.53.*Your entries/s);
  assert.match(f.node('#edit-networks').innerHTML, /value="10\.20\.0\.0\/24".*value="10\.21\.0\.0\/24".*value="10\.23\.0\.0\/16"/s);
  assert.doesNotMatch(f.node('#edit-networks').innerHTML, /10\.22\.0\.0/);
  assert.equal(f.node('[role=alert]').textContent, words);
  assert.equal(registryCalls(f).length, 4); // Review and list. Nothing was reviewed or saved by itself.
  // The new review starts from the networks assigned now and names what the entries would remove.
  f.transport.reply = () => answer({ ...effect, removed: { networks: [added], dnsServers: [] } });
  await review();
  assert.equal(JSON.parse(registryCalls(f)[4].body).assignmentRevision, 'a2');
  assert.match(f.node('#modal-body').innerHTML, /Assigned after saving.*10\.23\.0\.0\/16.*Removed or changed.*10\.22\.0\.0\/16/s);
  f.transport.reply = () => registryCalls(f).at(-1).method === 'POST' ? answer({ id: south.id, networks: [...assigned, assigned[0]], restartRequired: false }) : answer({ tenants: latest });
  await save();
  assert.match(f.node('#registry-message').textContent, /^Saved the networks/);
  assert.equal(f.node('#modal').open, false);
});

test('a save that is refused or not confirmed keeps the entries and never repeats itself', async () => {
  for (const [reply, words] of [[() => answer({ error: 'The effect changed.' }, 409), /not saved\. The effect changed/], [() => { throw new Error(); }, /not confirmed/]]) {
    const { f, south, rows, open, edit, review, save } = await networksDialog();
    open();
    edit.set(0, 'network', '10.24.0.0/16');
    f.transport.reply = () => answer(effect);
    await review();
    let list = () => { throw new Error(); };
    f.transport.reply = () => registryCalls(f).at(-1).method === 'POST' ? reply() : list();
    await save();
    assert.equal(f.node('#modal').open, false); // The list failed too. The entries wait for the next one.
    const latest = { ...south, networks: [assigned[1]], assignmentRevision: 'a2' };
    list = () => answer({ tenants: [rows[0], latest, rows[2]] });
    await f.V.app.redraw();
    assert.equal(f.node('#modal').open, true);
    assert.match(f.node('#edit-networks').innerHTML, /value="10\.24\.0\.0\/16"/);
    assert.match(f.node('[role=alert]').textContent, words);
    assert.equal(registryCalls(f).filter((c) => c.url === '/api/v1/tenants/networks').length, 1);
    assert.equal(registryCalls(f).filter((c) => c.url.endsWith('/review')).length, 1);
    f.transport.reply = () => answer(effect);
    await review();
    assert.equal(JSON.parse(registryCalls(f).at(-1).body).assignmentRevision, 'a2');
  }
  // A lost answer after a completed save leaves nothing to enter again.
  const { f, south, rows, open, edit, review, save } = await networksDialog();
  open();
  edit.remove(0);
  edit.dns('');
  f.transport.reply = () => answer(effect);
  await review();
  f.transport.reply = () => {
    if (registryCalls(f).at(-1).method === 'POST') throw new Error();
    return answer({ tenants: [rows[0], { ...south, networks: [assigned[1]], dnsServers: [], assignmentRevision: 'a2' }] });
  };
  await save();
  assert.equal(f.node('#modal').open, false);
  assert.match(f.node('#registry-message').textContent, /not confirmed/);
});

test('damaged networks are shown with their fault and can be replaced, also with none', async () => {
  const fault = 'The saved networks of this tenant are damaged.';
  const { f, south, open, edit, review } = await networksDialog({ networks: [], dnsServers: [], networksFault: fault });
  assert.match(f.node('#main').innerHTML, /Damaged<\/strong><p class="break">The saved networks of this tenant are damaged\./);
  open();
  assert.match(f.node('#modal-body').innerHTML, /class="notice">The saved networks of this tenant are damaged\./);
  f.transport.reply = () => answer({ ...effect, installation: 2 });
  await review();
  assert.deepEqual(JSON.parse(registryCalls(f).at(-1).body), { id: south.id, assignmentRevision: 'a1', networks: [], dnsServers: [] });
  assert.match(f.node('#modal-body').innerHTML, /2 channels for installation alerts may lead into these networks/);
  f.node('#back-networks').onclick();
  edit.add();
  assert.match(f.node('#edit-networks').innerHTML, /data-index="0"/);
});

test('fields are locked while the networks are checked', async () => {
  const { f, open, edit, review } = await networksDialog();
  open();
  edit.remove(0);
  const fields = [{ disabled: false }, { disabled: false }];
  let asked;
  f.node('#tenant-networks').querySelectorAll = (selector) => { asked = selector; return fields; };
  let finish;
  f.transport.reply = () => new Promise((resolve) => { finish = resolve; });
  const running = review();
  await new Promise(setImmediate);
  assert.equal(asked, 'input, select, [data-add-network], [data-remove-network]');
  assert.deepEqual([...fields, f.node('[type=submit]')].map((c) => c.disabled), [true, true, true]);
  finish(answer({ error: 'Example refusal.' }, 409));
  await running;
  assert.deepEqual([...fields, f.node('[type=submit]')].map((c) => c.disabled), [false, false, false]);
  assert.equal(f.node('[role=alert]').textContent, 'Example refusal.');
});

test('create accepts only the 201 contract, never retries or assumes a matching registry name proves access', async () => {
  for (const [reply, words, confirmed = false] of [
    [() => answer(created, 201), /Created New & Co/, true],
    [() => answer(created), /not confirmed/],
    [() => answer({ ...created, restartRequired: undefined }, 201), /not confirmed/],
    [() => answer({ ...created, restartRequired: false }, 201), /not confirmed/],
    [() => answer({ ...created, backupRetentionDays: 1 }, 201), /not confirmed/],
    [() => answer({}, 400), /rejected/], [() => answer({}, 409), /conflicting name/],
    [() => { throw new Error(); }, /does not confirm administrator access/],
  ]) {
    const f = await registryFixture();
    const confirm = createDialog(f)();
    assert.match(f.node('#modal-body').innerHTML, /No automatic cleanup/);
    f.transport.reply = () => registryCalls(f).length === 2 ? reply() : answer({ tenants: [created] });
    await Promise.all([confirm(), confirm()]);
    const calls = registryCalls(f);
    assert.deepEqual(calls.map((c) => c.method), ['GET', 'POST', 'GET']);
    assert.equal(calls[1].url, '/api/v1/tenants/create');
    assert.equal(calls[1].headers[assertion], 'north');
    assert.equal(calls[1].headers['X-CSRF-Token'], f.V.app.session.csrfToken);
    assert.deepEqual(JSON.parse(calls[1].body), { name: created.name, adminUsername: 'example-user', backupRetentionDays: 0 });
    const notice = f.node('#registry-message').textContent;
    assert.match(notice, words);
    assert.equal(supervisorReload.test(notice), confirmed);
    assert.doesNotMatch(notice, /service restart|restart the .*service/i);
    if (!confirmed) assert.doesNotMatch(notice, /Created New & Co|supervisor/i);
    if (notice.includes('not confirmed')) assert.match(notice, /Do not repeat/);
    assert.equal(f.V.app.session.activeTenantId, 'north');
    assert.ok(!f.calls.some(({ url }) => url.includes('/switch')));
  }
});

test('create from an empty list guards stale review and stops on tenant change', async () => {
  const f = await registryFixture();
  const stale = createDialog(f)();
  f.transport.reply = () => answer({ tenants: [] });
  await f.V.app.redraw();
  await stale();
  assert.equal(registryCalls(f).length, 2);
  f.transport.reply = () => answer({ code: 'tenant_changed' }, 409);
  await createDialog(f)()();
  assert.equal(f.V.app.tenantClosed, true);
  assert.equal(registryCalls(f).length, 3);
});

test('rename pins previous spelling and page tenant, reads back success, conflict and uncertain outcomes once', async () => {
  for (const [reply, words] of [
    [() => answer({ id: 'example-1', name: 'New' }), /Renamed/],
    [() => answer({}, 409), /registry changed/],
    [() => { throw new Error('offline'); }, /not confirmed/],
    [() => answer({ id: 'other', name: 'New' }), /not confirmed/],
  ]) {
    const f = await registryFixture();
    const submit = renameForm(f);
    for (const value of ['', 'Example & 1', '<name>', 'A'.repeat(129)]) await submit(value);
    assert.equal(registryCalls(f).length, 1);
    f.transport.reply = () => registryCalls(f).length === 2 ? reply() : answer({ tenants: registry });
    await Promise.all([submit(' New '), submit('New')]);
    const calls = registryCalls(f);
    assert.deepEqual(calls.map((c) => c.method), ['GET', 'POST', 'GET']);
    assert.equal(calls[1].url, '/api/v1/tenants/rename');
    assert.equal(calls[1].headers[assertion], 'north');
    assert.equal(calls[1].headers['X-CSRF-Token'], f.V.app.session.csrfToken);
    assert.deepEqual(JSON.parse(calls[1].body), { id: 'example-1', previousName: 'Example & 1', name: 'New' });
    assert.match(f.node('#registry-message').textContent, words);
  }
});

test('retired dialogs cannot submit, late rename cannot replace another page, grant loss retires the document', async () => {
  const f = await registryFixture();
  const stale = renameForm(f);
  await f.V.app.redraw();
  await stale('Ignored');
  assert.equal(registryCalls(f).length, 2);
  let finish;
  f.transport.reply = () => new Promise((resolve) => { finish = resolve; });
  const pending = renameForm(f)('New');
  f.location.hash = '#overview';
  await f.V.app.redraw();
  finish(answer({ id: 'example-1', name: 'New' }));
  await pending;
  assert.equal(f.node('#main').innerHTML, 'Example page');
  assert.equal(registryCalls(f).length, 3);
  await f.V.enter(session());
  assert.equal(f.V.app.tenantClosed, true);
});

test('registry reload ignores a superseded read, handles empty data and removes stale rows on denial', async () => {
  const f = await registryFixture();
  let finish;
  f.transport.reply = () => new Promise((resolve) => { finish = resolve; });
  const pending = f.V.app.redraw();
  f.transport.reply = () => answer({ tenants: [] });
  await f.V.app.redraw();
  finish(answer({ tenants: registry }));
  await pending;
  assert.match(f.node('#main').innerHTML, /No registered tenants/);
  f.transport.reply = () => answer({ tenants: [{ ...registry[0], backupRetentionDays: -1 }] });
  await f.V.app.redraw();
  assert.match(f.node('#main').innerHTML, /incomplete information/);
  f.transport.reply = () => answer({}, 403);
  await f.V.app.redraw();
  assert.doesNotMatch(f.node('#main').innerHTML, /example-0|data-rename-tenant/);
  assert.match(f.node('#main').innerHTML, /Try again/);
});

test('reopening during rename waits for the POST and reads once; tenant change stops readback', async () => {
  const f = await registryFixture();
  let finish;
  f.transport.reply = () => new Promise((resolve) => { finish = resolve; });
  const pending = renameForm(f)('New');
  f.transport.reply = () => answer({ tenants: [] });
  const reopened = f.V.app.redraw();
  assert.equal(registryCalls(f).length, 2);
  finish(answer({ id: 'example-1', name: 'New' }));
  await Promise.all([pending, reopened]);
  assert.deepEqual(registryCalls(f).map((call) => call.method), ['GET', 'POST', 'GET']);
  assert.match(f.node('#main').innerHTML, /No registered tenants/);
  const other = await registryFixture();
  other.transport.reply = () => answer({ code: 'tenant_changed' }, 409);
  await renameForm(other)('New');
  assert.equal(other.V.app.tenantClosed, true);
  assert.equal(registryCalls(other).length, 2);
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
    assert.equal(saved.at(-1), filename);
    assert.equal(await files.at(-1).text(), 'example');
    assert.equal(revoked.length, saved.length);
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
  V.views.reports.bind(node('main'), {}, {});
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
    assert.match(tab.document.title, /Tenant: north/);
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
  assert.match(one.node('#tenant-context').innerHTML, /north/);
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
  assert.match(node('document').title, /north/);
  actions.get('choose-tenant')();
  assert.match(node('#modal-title').textContent, /Tenant: north/);
  assert.match(node('#modal-body').innerHTML, /&lt;example&gt;/);
  assert.doesNotMatch(node('#modal-body').innerHTML, /value="north"/);
  const posts = () => calls.filter((c) => c.method === 'POST');
  for (const invalid of ['', 'north', 'elsewhere']) await submit(invalid);
  assert.equal(posts().length, 0);
  let finish;
  transport.reply = () => new Promise((resolve) => { finish = resolve; });
  const changing = submit('south');
  await submit('south');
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
  assert.equal(title('Edit'), ' · Tenant: north');
  assert.equal(title(html`Edit <span data-installation>· Installation</span>`), '');
  assert.equal(title('Edit <span data-installation>'), ' · Tenant: north');
});

test('unknown, denied, malformed and stale switch outcomes require a read, never another submission', async () => {
  for (const [reply, message] of [
    [() => { throw new Error(); }, /not confirmed/], [() => answer({}, 403), /Could not switch/],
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
  assert.match(f.node('#banners').innerHTML, /role="alert"><strong>Tenant is closed<\/strong>[^]*<bdi>south<\/bdi>[^]*#settings\/tenants/);
  f.V.views.overview.load = () => f.V.api.call('health');
  f.transport.reply = closed;
  await f.V.app.redraw();
  assert.match(f.node('#main').innerHTML, /<h1[^>]*>Tenant is closed<\/h1>[^]*example &lt;reason&gt;/);
  assert.doesNotMatch(f.node('#main').innerHTML, /could not be loaded/);
  await assert.rejects(f.V.api.call('renameTenant', { body: {} }), { tenantClosed: true, outcomeUnknown: false });
  f.actions.get('choose-tenant')();
  await f.submit('south');
  assert.match(f.node('#gate-body').innerHTML, /<h1>Tenant is closed<\/h1><p>The tenant is closed: example &lt;reason&gt;\. You are still in tenant north\./);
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

test('the tenant list shows closed tenants with their reason and finds them by status', async () => {
  const f = await registryFixture();
  const rows = [{ id: 'north', name: 'North', state: 'active', backupRetentionDays: 1, isDefault: true },
    { id: 'south', name: 'South', state: 'suspended', backupRetentionDays: 1, isDefault: false, closedReason: 'Example <reason>.' }];
  f.transport.reply = () => answer({ tenants: rows });
  await f.V.app.redraw();
  const html = f.node('#main').innerHTML;
  assert.equal(html.match(/<strong>Closed<\/strong>/g).length, 1);
  assert.match(html, /south[^]*Example &lt;reason&gt;\.[^]*<strong>Closed<\/strong><small>Suspended<\/small>/);
  f.node('#registry-search').value = 'closed';
  f.node('#registry-search').oninput();
  assert.equal(f.node('#registry-count').textContent, '1 of 2 registered');
  rows[1].closedReason = 5;
  await f.V.app.redraw();
  assert.match(f.node('#main').innerHTML, /incomplete information/);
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
  transport.reply = () => answer({ code: 'tenant_changed' }, 409);
  await assert.rejects(V.api.call('saveSetupGuide'), { status: 409, code: 'tenant_changed' });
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
  assert.match(other.node('#modal-body').innerHTML, /value="south" selected/);
  const same = await consoleFor(session(), link, resolved('north'));
  assert.deepEqual(same.loaded, ['certificate']);
  for (const reply of [() => answer({}, 404), resolved('other')]) {
    const unknown = await consoleFor(session(), link, reply);
    assert.deepEqual(unknown.loaded, []);
    assert.match(unknown.node('#gate-body').innerHTML, /Link unavailable/);
  }
});
