// Systems › More › Old certificates: what a removal cannot see is said where it is turned on and where it is approved. No browser, no network.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const LIMIT = 'On this kind of router, scripts are not checked.';
const item = (n, more) => ({ consumerId: 'c' + n, consumerName: 'System ' + n, adapter: 'kind-' + n, certificateId: 'shop', certificateName: 'Shop front', versionId: 'v' + n, versionNumber: n,
  fingerprint: String(n).repeat(64), objectName: 'object-' + n, ownership: 'created', state: 'review', reason: 'Due.', receiptId: 'r' + n, cleanupSupported: true, dueForRecheck: true, ...more });

async function retention(items, params = {}) {
  const handlers = new Map(), asked = [];
  let form;
  const V = { api: { call: async () => ({ graceDays: 7, automatic: true, generatedAt: '2027-01-10T08:00:00Z', items }) }, views: {}, current: {}, ui: {}, parts: {}, forms: { mount: (host, spec) => { form = spec; } },
    actions: { register: (key, fn) => handlers.set(key, fn) }, approvals: { perform: async (spec) => { asked.push(spec); } }, app: { reload() {} } };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { hash: '' }, URL, URLSearchParams, Intl, document: { createElement: () => ({}), addEventListener() {} } });
  for (const file of ['ui', 'model', 'tables', 'views-certs']) vm.runInContext(readFileSync(new URL(`../../static/${file}.js`, import.meta.url), 'utf8'), ctx);
  const data = await V.views.retention.load(params);
  V.views.retention.bind({ querySelector: () => ({ addEventListener() {} }) }, data);
  V.current.data = data;
  return { hint: form.fields.find((f) => f.name === 'automatic').hint, async review(id) { await handlers.get('review-cleanup')({ dataset: { id } }); return asked.at(-1).body.text; } };
}

test('a limit is said once beside the switch, also while a filter hides the system', async () => {
  const items = [item(1), item(2, { cleanupNotChecked: LIMIT }), item(3, { cleanupNotChecked: LIMIT })];
  for (const params of [{}, { consumer: 'c1' }]) assert.equal((await retention(items, params)).hint.split(LIMIT).length, 2);
  assert.doesNotMatch((await retention([item(1)])).hint, /not checked/);
});

test('the approval of a removal says the limit of its own system only', async () => {
  const page = await retention([item(1), item(2, { cleanupNotChecked: LIMIT })]);
  assert.ok((await page.review('r2')).includes(LIMIT));
  assert.ok(!(await page.review('r1')).includes(LIMIT));
});
