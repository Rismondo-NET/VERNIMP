import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

// History, approval filters and the standing-approval load error, with the console's real scripts.
// No browser, server or network: the DOM pieces are minimal stand-ins.
function consoleFor(scripts, afterUi = () => {}, hash = '') {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {} }, api: { isSample: () => false, keyed: () => ({}) },
    actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { role: 'admin' } } }, settingsTitle: () => '', confirm: { note: () => '' }, handlers,
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test', hash }, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'parts', 'tables', ...scripts]) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
    if (script === 'ui') afterUi(V);
  }
  return V;
}

const entry = (seq, fields) => ({ seq, at: '2026-12-13T09:00:00Z', actor: 'system', objectType: 'notification_channel', objectName: 'Ops mail', objectId: 'ch-1', ...fields });
const send = (state, outcome, extra = {}) => ({ event: 'renewal_failed', event_id: 'ev-1', message_id: 'msg-1', attempt: 1, state, ...extra });
const entries = [
  entry(1, { action: 'notification.send.intended', outcome: 'ok', detail: send('intended') }),
  entry(2, { action: 'notification.send.outcome', outcome: 'failed', detail: send('parked', 'failed', { cause_code: 'smtp_rejected' }) }),
  entry(3, { action: 'notification.send.intended', outcome: 'ok', detail: send('intended') }),
  entry(4, { action: 'notification.send.outcome', outcome: 'unknown', detail: send('unknown') }),
  entry(5, { action: 'acme.order.intended', outcome: 'ok', objectType: 'certificate', objectName: 'Site', objectId: 'cert-1' }),
  entry(6, { action: 'notification.send.outcome', outcome: 'ok', detail: send('sent') }),
  entry(7, { action: 'user.login', outcome: 'denied', actor: 'mallory' }),
  entry(8, { action: 'delivery.outcome', outcome: 'delivery_outcome_unknown', objectType: 'deployment', objectName: 'D' }),
  entry(9, { action: 'probe.result', outcome: 'observed', objectType: 'binding', objectName: 'B' }),
];

// Rows of the History table as [what happened, the recorded action, the result].
const rows = (markup) => [...markup.matchAll(/<tr role="row">.*?<strong>([^<]+)<\/strong>.*?<code>([^<]+)<\/code>.*?<span class="state is-[a-z]+">.*?<span>([^<]+)<\/span>.*?<\/tr>/gs)].map((m) => [m[1], m[2], m[3]]);

test('a recorded intent shows Started, never Succeeded; failed and unknown sends stay visible', () => {
  const V = consoleFor(['model', 'pieces', 'causes', 'views-ops']);
  const markup = V.views.history.render({ entries, chainHead: 'abc' }).text;
  assert.deepEqual(rows(markup), [
    ['Notification', 'notification.send.intended', 'Started'],
    ['Notification', 'notification.send.outcome', 'Failed'],
    ['Notification', 'notification.send.intended', 'Started'],
    ['Notification', 'notification.send.outcome', 'Outcome unknown'],
    ['Order at the CA', 'acme.order.intended', 'Started'],
    ['Notification', 'notification.send.outcome', 'Done'],
    ['Sign-in', 'user.login', 'Refused'],
    ['Delivery', 'delivery.outcome', 'Outcome unknown'],
    ['Live check result', 'probe.result', 'Observed'],
  ]);
  assert.equal((markup.match(/A later entry has the result/g) || []).length, 3);
  // The audit value itself stays one disclosure away, unchanged.
  assert.match(markup, /<details class="history-detail"><summary>Details<\/summary>/);
  assert.match(markup, /<dt>Recorded result<\/dt><dd><code>ok<\/code>/);
  assert.match(markup, /<dt>cause_code<\/dt><dd><code class="break">smtp_rejected<\/code>/);
  assert.doesNotMatch(markup, /<small>event: /, 'details are disclosed progressively, not inline');
});

test('the results to choose from have the words of the rows, in a fixed order and without numbers the server does not give', () => {
  const V = consoleFor(['model', 'pieces', 'causes', 'views-ops']);
  const markup = V.views.history.render({ entries, chainHead: null }).text;
  const options = [...markup.matchAll(/data-table-scope="([^"]*)"[^>]*>([^<]+)<\/button>/g)].map((m) => [m[1], m[2]]);
  assert.deepEqual(options, [['', 'All'], ['started', 'Started'], ['succeeded', 'Done'], ['failed', 'Failed'],
    ['denied', 'Refused'], ['unknown', 'Outcome unknown'], ['raw:observed', 'Observed']]);
});

test('the server answers the search, result and period of the address over the whole log', async () => {
  const V = consoleFor(['model', 'pieces', 'causes', 'views-ops'], () => {}, '#history?q=smtp_rejected&result=failed&period=7&sort=actor');
  V.ui.clock.now = () => Date.parse('2026-12-20T00:00:00Z');
  const calls = [];
  V.api.call = async (name, { query }) => {
    calls.push([name, { ...query }]);
    return { entries: [entries[1]], chainHead: 'abc', total: 1, all: 4000, next: '' };
  };
  const data = await V.views.history.load();
  assert.deepEqual(calls, [['audit', { q: 'smtp_rejected', result: 'failed', since: '2026-12-13T00:00:00.000Z', sort: 'actor', limit: '50' }]]);
  const markup = V.views.history.render(data).text;
  assert.match(markup, /id="audit-filter-count">1 matching, 4000 in total</);
  assert.match(markup, /data-table-scope="failed" aria-pressed="true"/);
  data.entries = [];
  data.total = 0;
  assert.match(V.views.history.render(data).text, /None of the 4000 entries match/);
});

test('a load error in the standing-approval dialog is announced and focuses Close', async () => {
  const focus = [];
  const close = { onclick: null, focus: () => focus.push('close') };
  const dialog = { open: true };
  const body = {
    innerHTML: '', firstElementChild: { },
    closest: () => dialog,
    querySelector: (s) => (s === '#action-cancel' ? close : null),
  };
  const V = consoleFor(['model', 'pieces', 'causes', 'approvals'], (V) => {
    V.ui.openModal = (markup) => { body.innerHTML = markup.text; return body; };
  });
  V.forms = { explain: () => 'The certificate could not be read.' };
  V.api.call = async () => { throw new Error('offline'); };
  await V.approvals.standingDialog('cert-1');
  assert.match(body.innerHTML, /<p class="error-text" role="alert">The certificate could not be read\.<\/p>/);
  assert.match(body.innerHTML, /Nothing was approved or changed\./);
  assert.deepEqual(focus, ['close']);
  assert.equal(typeof close.onclick, 'function');
});

test('what did not happen is never worded as done, and an unknown action keeps its own words', () => {
  const V = consoleFor(['model', 'pieces', 'causes', 'views-ops']);
  const words = (action, outcome) => rows(V.views.history.render({ entries: [entry(1, { action, outcome })], chainHead: null }).text)[0][0];
  assert.equal(words('certificate.delete', 'ok'), 'Certificate deleted');
  for (const outcome of ['denied', 'failed', 'unknown']) assert.equal(words('certificate.delete', outcome), 'Delete certificate');
  assert.equal(words('dns_profile.update', 'failed'), 'Update DNS provider');
  assert.equal(words('something.new_here', 'ok'), 'Something new here');
});
