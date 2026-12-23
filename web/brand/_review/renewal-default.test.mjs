// The default renewal time under Settings > Renewal policy: what the page says, what the review shows before saving,
// what is sent, and which rule the certificate page names.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function consoleFor(role = 'admin') {
  const handlers = new Map(), nodes = new Map(), shown = [], calls = [];
  const node = (selector) => {
    if (!nodes.has(selector)) nodes.set(selector, { focus() {}, disabled: false });
    return nodes.get(selector);
  };
  const V = {
    views: {}, current: { data: { renewalSharePercent: 0 } }, actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { role } }, reload: () => shown.push('reload') }, settingsTitle: (_, text) => text, consumerTabs: () => '',
    confirm: { note: () => '' }, consoleTLS: { panel: () => '' },
    api: { isSample: () => false, keyed: () => ({}), call: async (...args) => { calls.push(args); return V.answer(...args); } },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams, Intl, location: { origin: 'https://console.example.test' } });
  const run = (script) => vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  run('ui');
  Object.assign(V.ui, { $: node, focusEditor() {}, closeModal: () => shown.push('closed'), openModal: (markup) => { shown.push(markup.text); return {}; },
    put: (el, content) => { el.text = String(content?.text ?? content); } });
  ['tables', 'model', 'views-settings'].forEach(run);
  return { V, handlers, nodes, node, shown, calls };
}

const change = { sharePercent: 40, currentSharePercent: 0, certificates: 120, ownDays: 3, managedElsewhere: 1, earlier: 110, later: 0, issuerEarlier: 2,
  dueNow: 2, dueUntil: '2026-12-23T09:02:00Z', examples: [{ lifetimeDays: 398, daysLeft: 159.2 }, { lifetimeDays: 10, daysLeft: 4 }],
  due: [{ certificateId: 'a', name: 'shop <1>', environment: 'production', before: '2026-12-30T09:00:00Z', renewsAt: '2026-12-23T09:00:00Z', notAfter: '2027-01-20T09:00:00Z' }] };

test('the policy page names the default in use, and only an administrator can change it', () => {
  const render = (role, share) => {
    const { V } = consoleFor(role);
    return V.views['settings-policy'].render({ renewalSharePercent: share }).text;
  };
  assert.match(render('admin', 0), /Default renewal time[^]*Automatic[^]*two thirds of the lifetime[^]*data-action="renewal-default"/);
  assert.match(render('admin', 30), /When 30% of the lifetime is left[^]*CA recommends an earlier time/);
  assert.doesNotMatch(render('viewer', 30), /data-action="renewal-default"/);
});

test('the review shows what changes before anything is saved, and a refusal keeps the dialog', async () => {
  const { V, handlers, node, shown, calls } = consoleFor();
  let form;
  V.forms = { mount: (_, spec) => { form = spec; }, explain: (error) => error.message };
  V.answer = (name) => { if (name === 'setRenewalDefault') throw Object.assign(new Error('Another administrator changed the default'), { status: 409 }); return change; };
  handlers.get('renewal-default')();
  const [mode, share] = form.fields;
  assert.equal(mode.value, 'auto');
  assert.deepEqual([share.min, share.max, share.showWhen({ mode: 'auto' }), share.showWhen({ mode: 'share' })], [17, 66, false, true]);
  form.onSuccess(await form.onSubmit({ mode: 'share', share: '40' }));
  assert.equal(JSON.stringify(calls), '[["renewalDefault",{"query":{"sharePercent":40}}]]', 'the review saves nothing');
  const review = shown.at(-1);
  assert.match(review, /When 40% of the lifetime is left[^]*110 of 120 certificates[^]*110 earlier, 0 later[^]*Due at once[^]*2 certificates[^]*one after another until/);
  assert.match(review, /shop &lt;1&gt;[^]*The first 1 of 2 are shown\.[^]*Approvals apply as before/);
  assert.match(review, /Not affected: 3 certificates with their own number of days and 1 certificate renewed by a client/);
  assert.match(review, /398 days[^]*159\.2 days before expiry/);
  await node('#renewal-default-save').onclick();
  assert.equal(JSON.stringify(calls.at(-1)), '["setRenewalDefault",{"body":{"sharePercent":40,"currentSharePercent":0}}]');
  assert.equal(node('#renewal-default-error').text, 'Another administrator changed the default');
  assert.equal(node('#renewal-default-save').disabled, false);
  assert.ok(!shown.includes('reload'));
});
