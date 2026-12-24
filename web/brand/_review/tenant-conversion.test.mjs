// The combined-installation conversion page: who sees it, what it asks, and how it words each outcome.
// Synthetic DOM and fetch only; every value here is invented.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import vm from 'node:vm';

const answer = (data, status = 200) => ({ ok: status < 400, status, headers: { get: () => null }, text: async () => JSON.stringify(data) });
const obstacle = (code, over = {}) => ({ code, title: `Title of ${code}.`, action: `Action for ${code}.`, ...over });
const combined = (over = {}) => ({ user: { id: 'owner', role: 'admin', name: 'Example', source: 'local' }, csrfToken: 'fixture', ...over });

function harness(session) {
  const calls = [];
  const transport = { reply: () => answer({ ready: false, reason: 'busy', blockers: [obstacle('busy')] }) };
  const node = () => ({ innerHTML: '', textContent: '', isConnected: true, open: false, focus() {}, querySelector: () => null, querySelectorAll: () => [] });
  const document = { ...node(), getElementById: () => null, querySelector: () => null, querySelectorAll: () => [], createElement: node };
  const V = { actions: { register() {} } };
  const window = { Vernimp: V, matchMedia: () => ({}) };
  const fetch = async (url, options) => { calls.push({ url, ...options }); return transport.reply(); };
  const ctx = vm.createContext({ window, document, location: { protocol: 'https:', hash: '' }, fetch, crypto: webcrypto, AbortSignal, Intl, URLSearchParams, clearTimeout, setTimeout });
  for (const name of ['api', 'ui', 'tables', 'views-settings'])
    vm.runInContext(readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8'), ctx);
  V.app = { session, expired: false, mode: 'live' };
  V.current = { token: 1, data: null, hash: '' };
  const markup = (value) => { const target = node(); V.ui.put(target, value); return target.innerHTML; };
  return { V, calls, transport, markup };
}

test('combined local and Microsoft Entra administrators can convert', () => {
  const yes = (session) => harness(session).V.ui.canConvertTenants();
  assert.equal(yes(combined()), true);
  assert.equal(yes(combined({ user: { id: 'a', role: 'viewer', source: 'local' } })), false);
  assert.equal(yes(combined({ user: { id: 'a', role: 'scoped', source: 'local' } })), false);
  assert.equal(yes(combined({ user: { id: 'a', role: 'admin', source: 'entra' } })), true);
  assert.equal(yes(combined({ user: { id: 'a', role: 'viewer', source: 'entra' } })), false);
  assert.equal(yes(combined({ user: { id: 'a', role: 'admin', source: 'ldap' } })), false);
  assert.equal(yes(combined({ activeTenantId: 'north', tenantIds: ['north'], platformAdmin: true })), false);
  assert.equal(yes(combined({ tenantDirectoryReadOnly: true })), false);
  const sample = harness(combined());
  sample.V.api.useSample(() => ({}));
  assert.equal(sample.V.ui.canConvertTenants(), false);
});

const blocked = {
  ready: false, reason: 'other_sessions', blockers: [obstacle('other_sessions')], revision: 'a'.repeat(64),
  otherSessions: [
    { name: '<Example>', source: 'entra', createdAt: '2026-01-02T09:00:00Z', lastSeenAt: '2026-01-02T09:02:00Z', expiresAt: '2026-01-02T21:00:00Z', idle: false },
    { name: 'Owner', source: 'local', createdAt: '2026-01-02T06:00:00Z', lastSeenAt: '2026-01-02T07:02:00Z', expiresAt: '2026-01-02T18:00:00Z', idle: true },
  ],
};

test('a reason that blocks conversion states the cause and the next step', async () => {
  const f = harness(combined());
  const view = f.V.views['settings-tenants'];
  f.transport.reply = () => answer(blocked);
  const data = await view.load();
  assert.equal(f.calls[0].url, '/api/v1/tenant-conversion');
  assert.equal(f.calls[0].method, 'GET');
  const page = f.markup(view.render(data));
  assert.match(page, /Other signed-in sessions \(2\)/);
  assert.match(page, /&lt;Example&gt;.*Microsoft Entra.*Recent.*Owner.*Local account.*Idle/s);
  for (const row of blocked.otherSessions)
    for (const t of [row.createdAt, row.lastSeenAt, row.expiresAt]) assert.ok(page.includes(`datetime="${t}"`));
  assert.ok(!page.includes(blocked.revision));
  assert.match(page, /Sign out all other sessions/);
  assert.match(page, /Check again/);
  assert.doesNotMatch(page, /convert-tenants/);
  f.transport.reply = () => answer({ ...blocked, otherSessions: [] });
  await assert.rejects(view.load(), /incomplete/);
  f.transport.reply = () => answer({ ...blocked, blockers: [obstacle('other_sessions'), obstacle('sign_in_again')] });
  assert.match(f.markup(view.render(await view.load())), /Sign out all other sessions.*Title of sign_in_again/s);
  for (const blockers of [undefined, [], [obstacle('other')], [obstacle('busy', { title: '' })], [obstacle('busy', { link: 'https://example.test' })],
    [obstacle('busy', { objects: [{ label: 'x', link: 'javascript:alert(1)' }] })]]) {
    f.transport.reply = () => answer({ ready: false, reason: 'busy', blockers });
    await assert.rejects(view.load(), /incomplete answer/);
  }
  f.transport.reply = () => answer({ ready: true, reason: 'busy' });
  await assert.rejects(view.load(), /incomplete answer/);
});

test('everything in the way is listed at once, with its records and the page that clears it', async () => {
  const f = harness(combined());
  const view = f.V.views['settings-tenants'];
  f.transport.reply = () => answer({ ready: false, reason: 'work_pending', blockers: [
    obstacle('work_pending', { link: '#jobs', objects: [{ label: 'Running job: <deploy>', link: '#jobs/job_1' }, { label: 'Notification' }], more: true }),
    obstacle('update_pending', { link: '#settings/updates' }), obstacle('some_later_code'), obstacle('other_sessions')] });
  const page = f.markup(view.render(await view.load()));
  assert.match(page, /4 things have to be cleared/);
  assert.match(page, /Title of work_pending\..*Action for work_pending\..*href="#jobs\/job_1">Running job: &lt;deploy&gt;<.*Notification.*More of these.*href="#jobs">Open Jobs.*update_pending.*href="#settings\/updates">Open Platform updates.*some_later_code.*other_sessions/s);
  assert.doesNotMatch(page, /convert-tenants|sign-out-others/);
  f.transport.reply = () => answer({ ready: false, reason: 'busy', blockers: [obstacle('busy')] });
  assert.match(f.markup(view.render(await view.load())), /One thing has to be cleared/);
});

test('a waiting job shows its next attempt and the words of the console for its kind', async () => {
  const f = harness(combined());
  f.V.jobWords = (kind) => ({ issue: 'Order' })[kind] || kind;
  const view = f.V.views['settings-tenants'];
  const waiting = (over) => ({ ready: false, reason: 'work_pending', blockers: [obstacle('work_pending', { link: '#jobs',
    objects: [{ label: 'Job still checking an earlier result: issue', link: '#jobs/job_1', jobKind: 'issue', nextAttempt: '2026-01-02T09:00:00Z', ...over }] })] });
  f.transport.reply = () => answer(waiting());
  const page = f.markup(view.render(await view.load()));
  assert.match(page, /href="#jobs\/job_1">Job still checking an earlier result: Order<\/a><small>Next attempt .*datetime="2026-01-02T09:00:00Z"/s);
  for (const over of [{ nextAttempt: 'soon' }, { jobKind: 7 }]) {
    f.transport.reply = () => answer(waiting(over));
    await assert.rejects(view.load(), /incomplete answer/);
  }
});

test('sign-out confirms only the reviewed sessions and refuses a stale page', async () => {
  const f = harness(combined({ user: { id: 'a', role: 'admin', source: 'entra' } }));
  const view = f.V.views['settings-tenants'];
  f.transport.reply = () => answer(blocked);
  const data = f.V.current.data = await view.load();
  const button = {};
  let dialog;
  f.V.confirm = { dialog(spec) { dialog = spec; } };
  view.bind({ querySelector: () => button }, data);
  button.onclick();
  assert.equal(f.calls.length, 1);
  assert.deepEqual({ ...dialog.change }, { action: 'sign_out_others', revision: blocked.revision });
  const proof = { reauthId: 'confirmation' };
  f.transport.reply = () => answer({}, 409);
  await assert.rejects(dialog.send(proof), /Check again/);
  f.transport.reply = () => answer({}, 200);
  await assert.rejects(dialog.send(proof), { status: 200 });
  f.transport.reply = () => answer(undefined, 204);
  await dialog.send(proof);
  assert.equal(f.calls[3].method, 'POST');
  assert.equal(f.calls[3].url, '/api/v1/tenant-conversion/sign-out-others');
  assert.deepEqual(JSON.parse(f.calls[3].body), { revision: blocked.revision, ...proof });
  f.V.forms = { CANCELLED: Symbol() };
  f.V.current.token++;
  assert.equal(await dialog.send(proof), f.V.forms.CANCELLED);
  assert.equal(f.calls.length, 4);
});

test('a ready answer offers one confirmed change and starts nothing by itself', async () => {
  const f = harness(combined());
  const view = f.V.views['settings-tenants'];
  f.transport.reply = () => answer({ ready: true, reason: 'ready' });
  const page = f.markup(view.render(await view.load()));
  assert.match(page, /id="convert-tenants"/);
  assert.match(page, /silently bring back old data and deleted keys/);
  assert.match(page, /offline/);
  assert.equal(f.calls.length, 1);
});

test('the start request needs the acknowledgement and only 202 counts as accepted', async () => {
  const f = harness(combined());
  const body = { name: 'Example', password: 'invented-value', acknowledged: true };
  await assert.rejects(f.V.api.call('startTenantConversion', { body: { ...body, acknowledged: false } }), { status: 400 });
  assert.equal(f.calls.length, 0);
  f.transport.reply = () => answer({ state: 'accepted' }, 202);
  assert.deepEqual({ ...(await f.V.api.call('startTenantConversion', { body })) }, { state: 'accepted' });
  assert.equal(f.calls[0].method, 'POST');
  assert.equal(f.calls[0].url, '/api/v1/tenant-conversion');
  f.transport.reply = () => answer({ state: 'accepted' }, 200);
  await assert.rejects(f.V.api.call('startTenantConversion', { body }), { status: 200 });
  const blockers = [obstacle('busy')];
  f.transport.reply = () => answer({ error: 'busy', reason: 'busy', blockers }, 409);
  await assert.rejects(f.V.api.call('startTenantConversion', { body }), (error) => error.status === 409 && error.conversionBlockers[0].code === 'busy');
  const guest = harness(combined({ activeTenantId: 'north', tenantIds: ['north'], platformAdmin: true }));
  for (const name of ['tenantConversion', 'startTenantConversion', 'signOutOthers']) await assert.rejects(guest.V.api.call(name, { body }), { status: 403 });
  assert.equal(guest.calls.length, 0);
});

test('Tenants appears in the settings index for the combined administrator only', () => {
  const index = (session) => { const f = harness(session); return f.markup(f.V.views.settings.render()); };
  assert.match(index(combined({ user: { id: 'a', role: 'admin', source: 'entra' } })), /#settings\/tenants/);
  assert.match(index(combined()), /#settings\/tenants/);
  assert.doesNotMatch(index(combined({ user: { id: 'a', role: 'viewer', source: 'local' } })), /#settings\/tenants/);
});

test('Microsoft conversion requires its own confirmation and sends no password', async () => {
  const f = harness(combined({ user: { id: 'a', role: 'admin', source: 'entra' } }));
  const body = { name: 'Example', acknowledged: true, reauthId: 'confirmation' };
  await assert.rejects(f.V.api.call('startTenantConversion', { body: { ...body, password: 'wrong' } }), { status: 400 });
  assert.equal(f.calls.length, 0);
  f.transport.reply = () => answer({ state: 'accepted' }, 202);
  await f.V.api.call('startTenantConversion', { body });
  assert.deepEqual(JSON.parse(f.calls[0].body), body);
});
