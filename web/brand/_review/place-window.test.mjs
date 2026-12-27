import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const night = { days: 'daily', startUtc: '22:00', endUtc: '04:00', timeZone: 'Europe/Vienna', revision: 'daily 22:00-04:00 Europe/Vienna', state: 'outside_window', opensAt: '2026-01-01T21:00:00Z' };
const consumer = {
  id: 'gate', name: 'Mail gateway', deliveryWindow: night,
  bindings: [
    { id: 'smtp', kind: 'smtp', label: 'SMTP service', certificateId: 'mail', certificateName: 'mail.example.test', deliveryWindowReview: 'seen-mail' },
    { id: 'imap', kind: 'imap', label: 'IMAP service', certificateId: 'mail', certificateName: 'mail.example.test', deliveryWindowReview: 'seen-mail' },
    { id: 'site', kind: 'web', label: 'Intranet site', certificateId: 'intra', certificateName: 'intra.example.test',
      deliveryWindow: { days: 'off', startUtc: '', endUtc: '', revision: 'off', state: 'open' }, deliveryWindowReview: 'seen-intra' },
  ],
};

// The real dialog, API paths and model, with the form and the network replaced.
function dialog(dataset, { answer = () => ({}), changed } = {}) {
  const calls = [], values = {}, headings = [];
  const listen = () => {};
  const preview = { isConnected: true };
  const host = { isConnected: true, addEventListener: listen, querySelector: (id) => id === '#window-impact' ? preview : { addEventListener: listen } };
  let spec, heading = '', timer;
  const V = {
    app: { session: { user: { role: 'admin' } }, reload: async () => { if (changed) V.current.data = changed; } }, views: {}, current: { data: consumer },
    forms: { CANCELLED: 'cancelled', mount(_, s) { spec = s; for (const f of s.fields) values[f.name] = f.value; return { values: () => values }; } },
  };
  const ctx = vm.createContext({
    window: { Vernimp: V }, location: { protocol: 'https:' }, URLSearchParams, Intl, AbortSignal, crypto: webcrypto,
    setTimeout: (fn) => { timer = fn; }, clearTimeout: () => { timer = null; },
    fetch: (url, options) => { calls.push({ url, options }); const { status = 200, ...body } = answer(options?.method || 'GET'); return Promise.resolve({ ok: status < 300, status, headers: { get: () => null }, text: async () => JSON.stringify(body) }); },
  });
  for (const script of ['api', 'ui', 'model', 'pieces', 'parts', 'views-certs']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
    if (script === 'ui') V.ui.closeModal = () => {}, V.ui.openModal = (h) => { heading = h.text ?? String(h); headings.push(heading); return { querySelector: () => host }; };
  }
  V.actions.run('delivery-window', { dataset });
  return { V, calls, values, heading, headings, get spec() { return spec; }, flush() { const next = timer; timer = null; return next?.(); } };
}

test('a place gets its own window, together with the places of the same certificate', async () => {
  const d = dialog({ id: 'gate', place: 'smtp' });
  assert.match(d.heading, /Maintenance window for/);
  assert.match(d.heading, /Its own window replaces the one of the system/);
  assert.match(d.heading, /Also for .*IMAP/);
  // An AD FS farm that is planned already still waits at its own change, so the dialog does not promise more.
  assert.match(d.heading, /A change that has started is finished\. A service that is delivered apart from the others, such as an AD FS farm, still waits before its own change\./);
  assert.doesNotMatch(d.heading + d.spec.fields.map((f) => f.hint || '').join(' '), /goes on to its end|change that has started is finished\.'/);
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
  assert.deepEqual(JSON.parse(put.options.body), { current: 'seen-mail', days: 'off', place: 'smtp', startUtc: '', endUtc: '', timeZone: '' });
});

test('a place with its own window shows it, and the system dialog stays the system’s', async () => {
  const d = dialog({ id: 'gate', place: 'site' });
  assert.equal(d.spec.fields.find((f) => f.name === 'days').value, 'off');
  assert.doesNotMatch(d.heading, /Also for/);
  await d.spec.onSubmit({ ...d.values, days: 'system' });
  assert.equal(JSON.parse(d.calls.at(-1).options.body).current, 'seen-intra');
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

test('a place that changed meanwhile is shown again and nothing is saved over it', async () => {
  const changed = { ...consumer, bindings: [{ ...consumer.bindings[0], certificateId: 'intra', certificateName: 'intra.example.test', deliveryWindow: consumer.bindings[2].deliveryWindow, deliveryWindowReview: 'seen-later' }, ...consumer.bindings.slice(1)] };
  const answer = (method) => method === 'PUT' ? { status: 409, error: { message: 'the place changed' } } : {};
  const d = dialog({ id: 'gate', place: 'smtp' }, { answer, changed });
  assert.equal(await d.spec.onSubmit({ ...d.values, days: 'off' }), 'cancelled');
  assert.equal(d.headings.length, 2);
  assert.match(d.headings[1], /This changed in the meantime\. The form shows what applies now\. Your entries were not saved\./);
  assert.match(d.headings[1], /intra\.example\.test[^]*Also for .*Intranet site/, 'the certificate and the places are the present ones');
  assert.equal(d.spec.fields.find((f) => f.name === 'days').value, 'off');
  // Refused for another reason: the dialog stays, with the words of the server.
  const same = dialog({ id: 'gate', place: 'smtp' }, { answer });
  await assert.rejects(same.spec.onSubmit({ ...same.values, days: 'off' }), { status: 409 });
  assert.equal(same.headings.length, 1);
});

test('the pairing sends the window that its review showed, and reads it again for every attempt', async () => {
  const d = dialog({ id: 'gate', place: 'site' }), specs = [];
  let present = consumer;
  d.V.api.call = async (name) => name === 'approvals' ? { approvals: [] } : name === 'consumer' ? present : {};
  d.V.approvals = { standingOf: () => [], perform: async (spec) => { specs.push(spec); } };
  // The page still has the window from when it was opened.
  const pair = (id) => d.V.certificateActions.pairBinding({ id, name: id }, consumer, 'Place', { endpoints: [] });
  await pair('intra');
  await pair('mail');
  present = { ...consumer, bindings: consumer.bindings.map((b) => b.id === 'site' ? { ...b, deliveryWindow: night } : b) };
  await pair('intra');
  assert.deepEqual(specs.map((s) => s.request()[1].body.deliveryWindow), ['off', `system:${consumer.deliveryWindow.revision}`, night.revision]);
  assert.match(String(specs[0].body.text), /any time/);
  assert.match(String(specs[1].body.text), /Maintenance window: the same as the system, <strong>Every day, 22:00 to 04:00/);
  assert.match(String(specs[2].body.text), /22:00 to 04:00/);
});

test('"open until" is said only when nothing holds the deliveries', () => {
  const { V } = dialog({ id: 'gate', place: 'site' }), { windowState } = V.systemParts;
  const deliveryWindow = { ...night, state: 'open', closesAt: '2026-01-02T03:00:00Z' }, until = '2026-01-02T21:00:00Z';
  V.ui.dateTime ??= String;
  assert.match(windowState({ deliveryWindow }), /^Window open until/);
  assert.match(windowState({ deliveryWindow, deliveriesHeld: { until } }), /^Too little time is left in this window\. Next opening/);
  const blackout = windowState({ deliveryWindow, deliveriesHeld: { until, blackout: { name: 'Stocktaking' } } });
  assert.match(blackout, /Blackout period “Stocktaking”\. Nothing new is delivered until/);
  assert.doesNotMatch(blackout, /open until/);
});

// The answers are the server's, see TestAWindowOfOneMinuteIsAHoldWithoutAnEnd.
for (const when of ['inside', 'outside']) test(`a one-minute window promises no opening ${when} its time`, () => {
  const answers = JSON.parse(readFileSync(new URL('./one-minute-window.json', import.meta.url), 'utf8'));
  const { V } = dialog({ id: 'gate', place: 'site' });
  const { system, place } = answers[when];
  for (const rule of [system, V.model.ruleOf({ id: 'gate' }, place), { ...system, deliveriesHeld: { until: null, blackout: { name: 'Stocktaking' } } }]) {
    assert.equal(V.systemParts.windowState(rule), 'Automatic delivery blocked. An administrator needs to correct the maintenance window.', when);
  }
  assert.equal(V.model.heldText(system), 'The maintenance window has to be corrected first.');
  assert.match(V.model.heldText({ deliveriesHeld: { until: null, blackout: { name: 'Stocktaking' } } }), /“Stocktaking”\. Nothing new is delivered until the maintenance window is corrected\./);
});
