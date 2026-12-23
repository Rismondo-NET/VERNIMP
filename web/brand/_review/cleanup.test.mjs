// Settings › Cleanup: the periods, the review for Production, the list with its states and the erasure by hand. No browser, no network.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const NOW = Date.parse('2027-01-10T08:00:00Z');

function cleanupConsole(report, { role = 'admin', review } = {}) {
  const handlers = new Map(), calls = [], forms = new Map(), performed = [], dialogs = [];
  const V = {
    views: {}, current: { data: report }, handlers, calls, mounted: forms, performed, dialogs,
    api: { isSample: () => false, call: async (name, options) => { calls.push([name, options]); return name === 'reviewCleanup' ? review : report; } },
    actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { role } }, reload() {} }, settingsTitle: (key, text) => key + text,
    approvals: { perform: async (spec) => { performed.push(spec); } },
    confirm: { dialog: async (spec) => { dialogs.push(spec); } },
    forms: { CANCELLED: 'cancelled', mount: (host, spec) => forms.set(host.selector, spec) },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { hash: '' }, URL, Intl, document: { createElement: () => ({}) } });
  for (const file of ['ui', 'views-cleanup']) vm.runInContext(readFileSync(new URL(`../../static/${file}.js`, import.meta.url), 'utf8'), ctx);
  V.ui.clock.now = () => NOW;
  V.page = () => V.views['settings-cleanup'].render(V.current.data).text.replace(/\s+/g, ' ');
  V.views['settings-cleanup'].bind({ querySelector: (selector) => ({ selector, classList: { add() {} } }) }, report);
  return V;
}

const plain = (value) => JSON.parse(JSON.stringify(value));
const item = (n, state, fields = {}) => ({ certificateId: 'shop', certificateName: 'Shop front', environment: 'staging', decidedBy: 'staging', versionId: 'v' + n, versionNumber: n,
  fingerprint: String(n).repeat(64), goes: 'key', erasable: false, expiredAt: '2026-10-01T08:00:00Z', ...(state !== 'unlimited' && { goesAfter: '2026-12-30T08:00:00Z' }), state, ...fields });
const DAYS = (keyDays, recordDays = null) => ({ keyDays, recordDays });
const NONE = DAYS(null);
const DEFAULTS = { lab: DAYS(90), staging: DAYS(90), production: NONE };
const nothing = () => ({ lab: { keys: 0, certificates: 0 }, staging: { keys: 0, certificates: 0 }, production: { keys: 0, certificates: 0 } });
const expired = (items, fields = {}) => {
  const counts = { scheduled: 0, due: 0, held: 0, unlimited: 0 };
  for (const i of items) counts[i.state]++;
  return { policy: DEFAULTS, generatedAt: '2027-01-10T08:00:00Z', counts, keptWithoutLimit: nothing(), items, ...fields };
};
const history = { days: 90, stored: 12 };

test('before the first cleanup the page says that nothing is deleted and until when', () => {
  let page = cleanupConsole({ certificates: expired([]), history }).page();
  assert.match(page, /Nothing is deleted yet\..*waits 14 days after an installation or update/);
  assert.match(page, /There is no expired certificate that could be deleted/);
  assert.match(page, /12 finished discovery and monitoring runs are stored/);
  page = cleanupConsole({ certificates: expired([], { nextRunAt: '2027-01-20T08:00:00Z' }), history }).page();
  assert.match(page, /Nothing is deleted before .*2027.*waits 14 days/);
});

test('without any period the page says that everything stays, and what has piled up', () => {
  const kept = nothing();
  kept.production = { keys: 3, certificates: 1 };
  const V = cleanupConsole({ certificates: expired([item(1, 'unlimited')], { policy: { lab: NONE, staging: NONE, production: NONE }, keptWithoutLimit: kept }), history: { days: null, stored: 1 } });
  assert.match(V.page(), /Everything stays without limit\..*Nothing is deleted on schedule/);
  assert.match(V.page(), /No limit.*Kept without limit\./);
  assert.match(V.page(), /1 finished discovery or monitoring run is stored/);
  const hints = V.mounted.get('#retention-policy').fields.filter((f) => f.groupHint).map((f) => f.groupHint);
  assert.match(hints[0], /^Kept without limit\. No expired certificate has piled up yet\.$/);
  assert.match(hints[2], /^Kept without limit now: 3 private keys and 1 expired certificate\. A period for Production is a standing approval/);
});

test('versions with one outcome share a row, and what is kept says why', () => {
  const page = cleanupConsole({ history, certificates: expired([item(2, 'due'), item(1, 'due'), item(3, 'held', { reason: 'It is the rollback copy of a binding.' }),
    item(4, 'scheduled'), item(5, 'held', { goes: 'record', reason: 'An open alert is about a delivery of it.' }), item(6, 'due', { goes: 'record', decidedBy: 'production' }),
    item(7, 'due', { goes: 'certificate' })], { nextRunAt: '2027-01-11T08:00:00Z',
    lastRun: { at: '2027-01-10T07:00:00Z', keys: 1, certificates: 2, records: 0, failed: 2 } }) }).page();
  assert.match(page, /Private keys of versions 1, 2.*Due.*Goes with the next cleanup/);
  assert.match(page, /Kept.*It is the rollback copy of a binding\./);
  assert.match(page, /Private key of version 4.*Scheduled.*From/);
  assert.match(page, /Version 5 with its deliveries.*Kept.*An open alert is about a delivery of it\./);
  assert.match(page, /Version 6 with its deliveries.*The period for Production applies because of its CA or a target\./);
  assert.match(page, /Archived certificate/);
  assert.match(page, /Next cleanup .*1 private key erased, 2 expired certificates deleted/);
  assert.match(page, /2 deletions failed/);
  assert.doesNotMatch(page, /erase-expired-keys/, 'nothing to erase by hand');
});

test('keys that stay without limit are erased by hand, naming exactly the listed versions', async () => {
  const production = { environment: 'production', decidedBy: 'production', erasable: true };
  const V = cleanupConsole({ history, certificates: expired([item(1, 'unlimited', production), item(2, 'unlimited', production),
    item(3, 'unlimited', { ...production, erasable: false, reason: 'A binding uses it.' })]) });
  assert.match(V.page(), /data-action="erase-expired-keys" data-id="shop" aria-label="Erase expired private keys of Shop front"/);
  assert.match(V.page(), /Private key of version 3.*A binding uses it\./);
  await V.handlers.get('erase-expired-keys')({ dataset: { id: 'shop' } });
  const [spec] = V.performed;
  assert.deepEqual({ ...spec.question }, { action: 'expired_key_erase', certificateId: 'shop' });
  assert.match(spec.body.text, /2 private keys\. You cannot undo this/);
  const [name, { params, body }] = spec.request();
  assert.equal(name, 'eraseExpiredKeys');
  assert.deepEqual(plain([params, body]), [{ id: 'shop' }, { versionIds: ['v1', 'v2'] }]);
});

test('an operator cannot start an erasure', async () => {
  const V = cleanupConsole({ history, certificates: expired([item(1, 'unlimited', { erasable: true })]) }, { role: 'operator' });
  await V.handlers.get('erase-expired-keys')({ dataset: { id: 'shop' } });
  assert.equal(V.performed.length, 0);
});

const values = (policy) => Object.fromEntries(Object.entries(policy).flatMap(([env, p]) => [[env + 'Key', p.keyDays], [env + 'Record', p.recordDays]]));

test('there is one control per value, and a certificate never goes before its key', () => {
  const V = cleanupConsole({ certificates: expired([]), history: { days: null, stored: 0 } });
  const { fields } = V.mounted.get('#retention-policy');
  assert.deepEqual(plain(fields.map((f) => [f.name, f.type, f.value, f.min, f.max])), [
    ['labKey', 'period', 90, 1, 36500], ['labRecord', 'period', null, 1, 36500], ['stagingKey', 'period', 90, 1, 36500], ['stagingRecord', 'period', null, 1, 36500],
    ['productionKey', 'period', null, 1, 36500], ['productionRecord', 'period', null, 1, 36500]]);
  const record = fields[1];
  assert.match(record.validate(30, { labKey: null }), /Set a period for private keys as well/);
  assert.match(record.validate(30, { labKey: 31 }), /Enter at least 31 days/);
  assert.equal(record.validate(31, { labKey: 31 }), '');
  assert.deepEqual(plain(V.mounted.get('#history-policy').fields.map((f) => [f.name, f.type, f.value, f.min, f.max])), [['days', 'period', null, 7, 36500]]);
});

test('a shorter period elsewhere is confirmed while production has one', async () => {
  const policy = { lab: DAYS(90), staging: DAYS(90), production: DAYS(30, 60) };
  for (const next of [{ ...policy, lab: DAYS(80) }, { ...policy, staging: DAYS(90, 900) }]) {
    const V = cleanupConsole({ certificates: expired([], { policy }), history }, { review: { now: nothing(), names: [], moreNames: 0, firstRunAt: '2027-01-20T08:00:00Z', review: 'digest' } });
    assert.equal(await V.mounted.get('#retention-policy').onSubmit(values(next)), 'cancelled');
    assert.equal(V.dialogs.length, 1);
  }
});

test('a longer period elsewhere and a withdrawal are saved without a question', async () => {
  const policy = { lab: DAYS(90), staging: DAYS(90), production: DAYS(30, 60) };
  const V = cleanupConsole({ certificates: expired([], { policy }), history });
  const form = V.mounted.get('#retention-policy');
  const lab = { ...policy, lab: DAYS(100) }, none = { ...policy, lab: DAYS(10, 20), production: NONE };
  await form.onSubmit(values(lab));
  await form.onSubmit(values(none));
  await V.mounted.get('#history-policy').onSubmit({ days: null });
  assert.deepEqual(plain(V.calls), [['setCleanup', { body: { certificates: { policy: lab } } }], ['setCleanup', { body: { certificates: { policy: none } } }],
    ['setCleanup', { body: { historyDays: null } }]]);
  assert.equal(V.dialogs.length, 0);
});

test('a period for production shows what it affects and is confirmed for exactly that', async () => {
  const now = nothing();
  now.production = { keys: 3, certificates: 1 };
  const V = cleanupConsole({ certificates: expired([]), history }, { review: { now, names: ['<b>Shop', 'Mail'], moreNames: 4, firstRunAt: '2027-01-20T08:00:00Z', review: 'digest' } });
  const next = { ...DEFAULTS, production: DAYS(30, 365) };
  assert.equal(await V.mounted.get('#retention-policy').onSubmit(values(next)), 'cancelled', 'the form waits for the dialog');
  const [spec] = V.dialogs;
  const text = (await spec.body).text.replace(/\s+/g, ' ');
  assert.match(text, /standing approval for Production.*does not ask again/);
  assert.match(text, /Erased 30 days after expiry.*Deleted 365 days after expiry.*Not before .*2027.*Production, due now.*3 private keys and 1 expired certificate/);
  assert.match(text, /These 6 production certificates.*&lt;b&gt;Shop.*Mail.*The list shows the first 2\./);
  assert.equal(spec.route, 'reauthCleanup');
  assert.deepEqual(plain(spec.change), { policy: next, review: 'digest' });
  await spec.send({ ownPassword: 'typed' });
  assert.deepEqual(plain(V.calls.at(-1)), ['setCleanup', { body: { certificates: { policy: next, review: 'digest' }, ownPassword: 'typed' } }]);
});
