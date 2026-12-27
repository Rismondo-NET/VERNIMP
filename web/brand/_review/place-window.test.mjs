import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const night = { days: 'daily', startUtc: '22:00', endUtc: '04:00', timeZone: 'Europe/Vienna', revision: 'daily 22:00-04:00 Europe/Vienna', state: 'outside_window', opensAt: '2026-01-01T21:00:00Z' };
const consumer = {
  id: 'gate', name: 'Mail gateway', deliveryWindow: night,
  bindings: [
    { id: 'smtp', kind: 'smtp', label: 'SMTP service', certificateId: 'mail', certificateName: 'mail.example.test' },
    { id: 'imap', kind: 'imap', label: 'IMAP service', certificateId: 'mail', certificateName: 'mail.example.test' },
    { id: 'site', kind: 'web', label: 'Intranet site', certificateId: 'intra', certificateName: 'intra.example.test',
      deliveryWindow: { days: 'off', revision: 'off', state: 'open' } },
  ],
};

// The real dialog, API paths and model, with the form and the network replaced.
function dialog(dataset) {
  const calls = [], values = {};
  const listen = () => {};
  const preview = { isConnected: true };
  const host = { addEventListener: listen, querySelector: (id) => id === '#window-impact' ? preview : { addEventListener: listen } };
  let spec, heading = '', timer;
  const V = {
    app: { session: { user: { role: 'admin' } }, reload: async () => {} }, views: {}, current: { data: consumer },
    forms: { mount(_, s) { spec = s; for (const f of s.fields) values[f.name] = f.value; return { values: () => values }; } },
  };
  const ctx = vm.createContext({
    window: { Vernimp: V }, location: { protocol: 'https:' }, URLSearchParams, Intl, AbortSignal, crypto: webcrypto,
    setTimeout: (fn) => { timer = fn; }, clearTimeout: () => { timer = null; },
    fetch: (url, options) => { calls.push({ url, options }); return Promise.resolve({ ok: true, status: 200, headers: { get: () => null }, text: async () => '{}' }); },
  });
  for (const script of ['api', 'ui', 'model', 'pieces', 'parts', 'views-certs']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
    if (script === 'ui') V.ui.openModal = (h) => { heading = h.text ?? String(h); return { querySelector: () => host }; };
  }
  V.actions.run('delivery-window', { dataset });
  return { V, calls, values, heading, get spec() { return spec; }, flush() { const next = timer; timer = null; return next?.(); } };
}

test('a place gets its own window, together with the places of the same certificate', async () => {
  const d = dialog({ id: 'gate', place: 'smtp' });
  assert.match(d.heading, /Maintenance window for/);
  assert.match(d.heading, /Its own window replaces the one of the system/);
  assert.match(d.heading, /Also for .*IMAP/);
  const days = d.spec.fields.find((f) => f.name === 'days');
  assert.equal(days.value, 'system');
  assert.equal(days.options[0].value, 'system');
  assert.ok(days.options.some((o) => o.value === 'off' && o.label === 'Any time'));
  assert.match(days.hint, /Same as the system: Every day, 22:00 to 04:00 Europe\/Vienna/);
  await d.flush();
  assert.match(d.calls[0].url, /delivery-window\?days=system&startUtc=&endUtc=&timeZone=&place=smtp$/);
  Object.assign(d.values, { days: 'off' });
  await d.spec.onSubmit(d.values);
  const put = d.calls.at(-1);
  assert.equal(put.options.method, 'PUT');
  assert.deepEqual(JSON.parse(put.options.body), { current: 'system', days: 'off', place: 'smtp', startUtc: '', endUtc: '', timeZone: '' });
});

test('a place with its own window shows it, and the system dialog stays the system’s', async () => {
  const d = dialog({ id: 'gate', place: 'site' });
  assert.equal(d.spec.fields.find((f) => f.name === 'days').value, 'off');
  assert.doesNotMatch(d.heading, /Also for/);
  await d.spec.onSubmit({ ...d.values, days: 'system' });
  assert.equal(JSON.parse(d.calls.at(-1).options.body).current, 'off');
  const s = dialog({ id: 'gate' });
  assert.match(s.heading, /for the places without their own window/);
  assert.ok(!s.spec.fields.find((f) => f.name === 'days').options.some((o) => o.value === 'system'));
  await s.flush();
  assert.doesNotMatch(s.calls[0].url, /place=/);
});

test('what holds a place is its own rule', () => {
  const { V } = dialog({ id: 'gate', place: 'site' });
  const held = { ...consumer, deliveriesHeld: { until: '2026-01-01T21:00:00Z' } };
  assert.equal(V.model.ruleOf(held, consumer.bindings[2]).deliveriesHeld, undefined);
  assert.equal(V.model.ruleOf(held, consumer.bindings[2]).deliveryWindow, undefined);
  assert.equal(V.model.ruleOf(held, consumer.bindings[0]), held);
});
