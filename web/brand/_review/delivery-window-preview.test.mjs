import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const checkedAt = '2026-01-01T12:00:00Z';
const now = { checkedAt, earliestAt: checkedAt, paused: false, certificateCount: 0, review: [] };
const later = { ...now, earliestAt: '2026-01-02T23:30:00Z', closesAt: '2026-01-03T01:00:00Z' };

// Keep the actual API URL builder, HTML escaping and action handler. Dispatch
// field events and complete the synthetic requests in any order, without sleeps.
function editor(role = 'admin', extra = {}) {
  const handlers = {}, calls = [], values = { days: 'off' };
  const preview = { isConnected: true };
  const listen = (event, fn) => { handlers[event] = fn; };
  const host = { addEventListener: listen, querySelector: id => id === '#window-impact' ? preview : { addEventListener: listen } };
  const consumer = { id: 'one/consumer', name: 'Lab', ...extra };
  let timer, summary;
  const V = {
    app: { session: { user: { role } } }, views: {}, current: { data: consumer },
    forms: { mount(_, spec) { summary = spec.summary.text; return { values: () => values }; } },
  };
  const ctx = vm.createContext({
    window: { Vernimp: V }, location: { protocol: 'https:' }, URLSearchParams, Intl, AbortSignal, crypto: webcrypto,
    setTimeout: fn => { timer = fn; }, clearTimeout: () => { timer = null; },
    fetch: (url, options) => new Promise(resolve => {
      calls.push({ url, options, reply: (data, status = 200) => resolve({
        ok: status === 200, status, headers: { get: () => null }, text: async () => JSON.stringify(data),
      }) });
    }),
  });
  for (const script of ['api', 'ui', 'model', 'pieces', 'views-certs']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
    if (script === 'ui') V.ui.openModal = () => ({ querySelector: () => host });
  }
  V.actions.run('delivery-window', { dataset: { id: consumer.id } });
  return { calls, handlers, preview, summary, values, flush() { const next = timer; timer = null; return next?.(); } };
}

test('maintenance window preview uses only GET and ignores a late reply to an earlier selection', async () => {
  const e = editor();
  assert.match(e.summary, /role="status" aria-atomic="true"/);
  assert.match(e.summary, /type="button".*Refresh preview/);
  const old = e.flush();
  assert.equal(e.calls[0].url, '/api/v1/consumers/one%2Fconsumer/delivery-window?days=off&startUtc=&endUtc=&timeZone=');
  Object.assign(e.values, { days: 'Friday', startUtc: '23:30', endUtc: '01:00', timeZone: 'Europe/Vienna' });
  e.handlers.input();
  e.handlers.change();
  const active = e.flush();
  assert.equal(e.calls[1].url, '/api/v1/consumers/one%2Fconsumer/delivery-window?days=Friday&startUtc=23%3A30&endUtc=01%3A00&timeZone=Europe%2FVienna');
  e.calls[1].reply({ ...later, paused: true, certificateCount: 5, review: [
    { name: '<site>', reason: 'expired', notAfter: checkedAt },
    { name: 'Edge', reason: 'expires_by_start', notAfter: later.earliestAt },
    { name: 'Empty', reason: 'no_version' }, { name: 'Unknown', reason: 'unknown_expiry' },
  ] });
  await active;
  e.calls[0].reply(now);
  await old;
  const text = e.preview.innerHTML;
  for (const phrase of ['2026-01-02 23:30 UTC', 'Closes 2026-01-03 01:00 UTC', 'Scheduling is paused', 'Review 4 of 5',
    '&lt;site&gt;', 'Expired 2026-01-01 12:00:00 UTC', 'Expires 2026-01-02 23:30:00 UTC', 'No current version',
    'Expiry unknown', 'The certificate served may differ']) assert.ok(text.includes(phrase), phrase);
  assert.doesNotMatch(text, /<site>|No certificates/);
  assert.equal(e.calls.length, 2);
  for (const { options } of e.calls) {
    assert.equal(options.method, 'GET');
    assert.equal(options.body, undefined);
  }
});

test('maintenance window preview clears stale dates on incomplete input, failure and dialog close', async () => {
  const e = editor();
  const first = e.flush();
  Object.assign(e.values, { days: 'daily', startUtc: '18:00', endUtc: '18:00', timeZone: 'UTC' });
  e.handlers.input();
  e.calls[0].reply(later);
  await first;
  assert.match(e.preview.innerHTML, /two different times/);
  Object.assign(e.values, { endUtc: '20:00', timeZone: '' });
  e.handlers.change();
  assert.match(e.preview.innerHTML, /a time zone to see the preview/);
  e.values.endUtc = '';
  e.handlers.change();
  assert.equal(e.flush(), undefined);
  e.values.days = 'off';
  e.handlers.change();
  const failed = e.flush();
  assert.match(e.calls[1].url, /days=off&startUtc=&endUtc=&timeZone=$/);
  e.calls[1].reply({ error: 'internal detail' }, 503);
  await failed;
  assert.match(e.preview.innerHTML, /Preview unavailable/);
  assert.doesNotMatch(e.preview.innerHTML, /internal detail|2026/);
  e.handlers.click();
  const retry = e.flush();
  e.calls[2].reply(now);
  await retry;
  assert.match(e.preview.innerHTML, /Now · No time restriction/);
  assert.match(e.preview.innerHTML, /No certificates are bound/);
  e.handlers.click();
  const open = e.flush();
  e.calls[3].reply({ ...now, closesAt: later.closesAt, certificateCount: 1 });
  await open;
  assert.match(e.preview.innerHTML, /Now · Window open/);
  assert.match(e.preview.innerHTML, /current certificate expires after/);
  e.handlers.click();
  const pending = e.flush();
  e.preview.isConnected = false;
  e.calls[4].reply(later);
  await pending;
  assert.doesNotMatch(e.preview.innerHTML, /2026/);
});

test('maintenance window preview says why the server refuses a window', async () => {
  const e = editor();
  Object.assign(e.values, { days: 'daily', startUtc: '18:00', endUtc: '20:00', timeZone: 'Vienna' });
  e.handlers.input();
  const refused = e.flush();
  e.calls.at(-1).reply({ error: 'choose a time zone such as UTC or <Europe/Vienna>' }, 400);
  await refused;
  assert.match(e.preview.innerHTML, /choose a time zone such as UTC or &lt;Europe\/Vienna&gt;/);
  assert.doesNotMatch(e.preview.innerHTML, /Preview unavailable/);
});

test('the preview of a window that can never open says so', async () => {
  const e = editor();
  const refused = e.flush();
  e.calls.at(-1).reply({ error: 'the maintenance window of the system never opens' }, 409);
  await refused;
  assert.match(e.preview.innerHTML, /the maintenance window of the system never opens/);
});

test('maintenance window preview keeps every name available in a long list', async () => {
  const e = editor();
  const pending = e.flush();
  const review = Array.from({ length: 6 }, (_, index) => ({ name: `Lab ${index}`, reason: 'no_version' }));
  e.calls[0].reply({ ...now, certificateCount: 9, review });
  await pending;
  assert.match(e.preview.innerHTML, /Review 6 of 9/);
  assert.match(e.preview.innerHTML, /<details><summary>Show certificates to review<\/summary>/);
  for (const { name } of review) assert.ok(e.preview.innerHTML.includes(name));
});

test('maintenance window preview stays within the existing editor scope', () => {
  for (const e of [editor('viewer'), editor('operator'), editor('scoped'), editor('admin', { systemManaged: true })]) {
    assert.equal(e.summary, undefined);
    assert.equal(e.flush(), undefined);
    assert.equal(e.calls.length, 0);
  }
});
