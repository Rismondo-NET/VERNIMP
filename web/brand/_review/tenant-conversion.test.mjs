// The combined-installation conversion page: who sees it, what it asks, and how it words each outcome.
// Synthetic DOM and fetch only; every value here is invented.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import vm from 'node:vm';

const answer = (data, status = 200) => ({ ok: status < 400, status, headers: { get: () => null }, text: async () => JSON.stringify(data) });
const combined = (over = {}) => ({ user: { id: 'owner', role: 'admin', name: 'Example', source: 'local' }, csrfToken: 'fixture', ...over });

function harness(session) {
  const calls = [];
  const transport = { reply: () => answer({ ready: false, reason: 'busy' }) };
  const node = () => ({ innerHTML: '', textContent: '', isConnected: true, open: false, focus() {}, querySelector: () => null, querySelectorAll: () => [] });
  const document = { ...node(), getElementById: () => null, querySelector: () => null, querySelectorAll: () => [], createElement: node };
  const V = { actions: { register() {} } };
  const window = { Vernimp: V, matchMedia: () => ({}) };
  const fetch = async (url, options) => { calls.push({ url, ...options }); return transport.reply(); };
  const ctx = vm.createContext({ window, document, location: { protocol: 'https:', hash: '' }, fetch, crypto: webcrypto, AbortSignal, Intl, URLSearchParams, clearTimeout, setTimeout });
  for (const name of ['api', 'ui', 'views-settings'])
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

test('a reason that blocks conversion states the cause and the next step', async () => {
  const f = harness(combined());
  const view = f.V.views['settings-tenants'];
  f.transport.reply = () => answer({ ready: false, reason: 'other_sessions' });
  const data = await view.load();
  assert.equal(f.calls[0].url, '/api/v1/tenant-conversion');
  assert.equal(f.calls[0].method, 'GET');
  const page = f.markup(view.render(data));
  assert.match(page, /Other sessions are signed in/);
  assert.match(page, /Sign out the other sessions/);
  assert.match(page, /Check again/);
  assert.doesNotMatch(page, /convert-tenants/);
  f.transport.reply = () => answer({ ready: false, reason: 'unheard_of' });
  await assert.rejects(view.load(), /incomplete answer/);
  f.transport.reply = () => answer({ ready: true, reason: 'busy' });
  await assert.rejects(view.load(), /incomplete answer/);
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
  f.transport.reply = () => answer({ error: 'busy' }, 409);
  await assert.rejects(f.V.api.call('startTenantConversion', { body }), { status: 409 });
  const guest = harness(combined({ activeTenantId: 'north', tenantIds: ['north'], platformAdmin: true }));
  for (const name of ['tenantConversion', 'startTenantConversion']) await assert.rejects(guest.V.api.call(name, { body }), { status: 403 });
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
