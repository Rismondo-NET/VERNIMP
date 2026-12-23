// "Close this order…": where it is offered and what its dialog says. Invented data, no browser.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function setup(answers = {}) {
  const actions = {}, calls = [], toasts = [], dialogs = [];
  const V = { app: { session: { user: { role: 'admin' } }, reload: () => calls.push('reload') }, actions: { register: (name, run) => { actions[name] = run; } },
    api: { isSample: () => false, keyed() {}, call: async (name) => { calls.push(name); if (answers[name] instanceof Error) throw answers[name]; return answers[name]; } } };
  const context = vm.createContext({ window: { Vernimp: V }, URLSearchParams });
  for (const script of ['ui', 'parts', 'tables', 'model', 'pieces', 'causes', 'order-close', 'views-ops']) {
    vm.runInContext(readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8'), context);
    V.actions = { register: (name, run) => { actions[name] = run; } };
    if (script === 'ui') Object.assign(V.ui, { toast: (...args) => toasts.push(args), openModal: (markup) => { dialogs.push(markup.text); return {}; }, $: () => ({}) });
  }
  V.forms = { explain: (error) => error.message };
  V.approvals = { perform: async (spec) => { dialogs.push(spec); return spec; } };
  return { V, actions, calls, toasts, dialogs };
}
const job = (over) => ({ id: 'job_1', kind: 'issue', state: 'needs_attention', canClose: true, subjectType: 'certificate', subjectId: 'cert_1', names: new Map(), steps: [], createdAt: '2026-01-02T00:00:00Z', ...over });
const element = (text = 'Close this order…') => ({ dataset: { job: 'job_1' }, textContent: text, disabled: false });

test('the job page offers it only where something is left', () => {
  const { V } = setup();
  assert.match(V.views.job.render(job()).text, /data-action="close-order"[^>]*>Close this order…</);
  assert.match(V.views.job.render(job({ state: 'cancelled' })).text, /Remove DNS records…/);
  const closed = V.views.job.render(job({ state: 'cancelled', canClose: undefined, error: 'An administrator closed this order.' })).text;
  assert.match(closed, /class="notice" role="status">An administrator closed this order\./);
  assert.doesNotMatch(closed, /Cause\.|Next step/);
  assert.doesNotMatch(V.views.job.render(job({ canClose: undefined })).text, /close-order/);
  V.app.session.user.role = 'viewer';
  assert.match(V.views.job.render(job()).text, /<button[^>]*disabled[^>]*data-action="close-order"|data-action="close-order"[^>]*disabled/);
});

test('an unknown outcome is named, acknowledged and sent as reviewed', async () => {
  const found = { certificateName: 'Shop <1>', outcome: 'unknown', closable: true, detail: 'no answer', message: 'The CA did not confirm it.', renewal: true, dnsRecords: [] };
  const { actions, dialogs, calls } = setup({ reviewOrderClosure: found });
  await actions['close-order'](element());
  const [spec] = dialogs;
  assert.match(spec.body.text, /did not confirm it[\s\S]*no answer[\s\S]*pause automatic renewal/);
  assert.equal(spec.heading, 'Close the order for Shop <1>');
  assert.match(spec.acknowledge, /may have issued/);
  // The CA says something else by now: the way on is to read the order again, not the same button once more.
  assert.equal(spec.recover({ status: 403, message: 'no' }), false);
  const again = spec.recover({ status: 409, message: 'It changed.' });
  assert.deepEqual([again.message, again.action.label], ['It changed.', 'Review again']);
  await again.action.run();
  assert.equal(calls.filter((name) => name === 'reviewOrderClosure').length, 2);
  assert.equal(spec.question, undefined);
  assert.deepEqual(JSON.parse(JSON.stringify(spec.request({}))), ['closeOrder', { params: { id: 'job_1' }, body: { outcome: 'unknown', pauseRenewal: false } }]);
});

test('leftover records are listed, need the approval of the job and stay visible when they remain', async () => {
  const found = { outcome: 'none', closable: true, message: 'Nothing was issued.', renewal: false, dnsRecords: [{ name: '_acme-challenge.shop.example.test', provider: 'DNS one' }] };
  const { actions, dialogs, toasts } = setup({ reviewOrderClosure: found });
  await actions['close-order'](element());
  const [spec] = dialogs;
  assert.match(spec.body.text, /_acme-challenge\.shop\.example\.test[\s\S]*DNS one/);
  assert.doesNotMatch(spec.body.text, /pause automatic/);
  assert.equal(spec.acknowledge, undefined);
  assert.equal(spec.question.action, 'retry');
  spec.after(found);
  assert.match(toasts[0][0], /could not be removed yet/);
  assert.equal(toasts[0][1].tone, 'error');
});

test('an order the CA still works on, and a failed review, close nothing', async () => {
  const busy = setup({ reviewOrderClosure: { outcome: 'processing', closable: false, message: 'Still working.', dnsRecords: [] } });
  await busy.actions['close-order'](element());
  assert.match(busy.dialogs[0], /cannot be closed yet[\s\S]*Still working/);
  const failed = setup({ reviewOrderClosure: new Error('no') });
  const el = element();
  await failed.actions['close-order'](el);
  assert.deepEqual([failed.dialogs.length, failed.toasts[0][0], el.disabled, el.textContent], [0, 'no', false, 'Close this order…']);
});

test('a stored certificate is not denied, and nothing about a new order is said', async () => {
  const records = [{ name: '_acme-challenge.shop.example.test', provider: 'DNS one' }];
  for (const outcome of ['collected', 'ended']) {
    const { actions, dialogs, toasts } = setup({ reviewOrderClosure: { certificateName: 'Shop', outcome, closable: true, message: 'It is in the inventory.', renewal: false, dnsRecords: records } });
    await actions['close-order'](element());
    const [spec] = dialogs;
    assert.deepEqual([spec.heading, spec.confirm], ['Remove the DNS records of the order for Shop', 'Remove records']);
    assert.doesNotMatch(spec.body.text, /cannot be retried|pause automatic/);
    spec.after({ dnsRecords: [] });
    assert.equal(toasts[0][0], 'DNS records removed.');
  }
});
