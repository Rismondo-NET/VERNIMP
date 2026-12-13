import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

// History, approval filters and the standing-approval load error, with the console's real scripts.
// No browser, server or network: the DOM pieces are minimal stand-ins.
function consoleFor(scripts, afterUi = () => {}) {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {} }, api: { isSample: () => false, keyed: () => ({}) },
    actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { role: 'admin' } } }, settingsTitle: () => '', confirm: { note: () => '' }, handlers,
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test' }, URL, URLSearchParams, Intl });
  for (const script of ['ui', ...scripts]) {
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

// Rows of the History table as [action code, result chip text].
const rows = (markup) => [...markup.matchAll(/<tr role="row">.*?<code>([^<]+)<\/code>.*?<span class="status-chip [a-z]+">([^<]+)<\/span>.*?<\/tr>/gs)].map((m) => [m[1], m[2]]);

test('a recorded intent shows Started, never Succeeded; failed and unknown sends stay visible', () => {
  const V = consoleFor(['model', 'pieces', 'causes', 'views-ops']);
  const markup = V.views.history.render({ entries, chainHead: 'abc' }).text;
  assert.deepEqual(rows(markup), [
    ['notification.send.intended', 'Started'],
    ['notification.send.outcome', 'Failed'],
    ['notification.send.intended', 'Started'],
    ['notification.send.outcome', 'Outcome unknown'],
    ['acme.order.intended', 'Started'],
    ['notification.send.outcome', 'Succeeded'],
    ['user.login', 'Denied'],
    ['delivery.outcome', 'Outcome unknown'],
    ['probe.result', 'observed'],
  ]);
  assert.equal((markup.match(/Check later entries for the outcome\./g) || []).length, 3);
  // The audit value itself stays one disclosure away, unchanged.
  assert.match(markup, /<details class="history-detail"><summary>Details<\/summary>/);
  assert.match(markup, /<dt>Recorded result<\/dt><dd><code>ok<\/code>/);
  assert.match(markup, /<dt>cause_code<\/dt><dd><code class="break">smtp_rejected<\/code>/);
  assert.doesNotMatch(markup, /<small>event: /, 'details are disclosed progressively, not inline');
});

test('the result filter offers the same words as the chips, in a fixed order, and filters by them', () => {
  const V = consoleFor(['model', 'pieces', 'causes', 'views-ops']);
  const markup = V.views.history.render({ entries, chainHead: null }).text;
  const options = [...markup.match(/<select id="audit-outcome">(.*?)<\/select>/s)[1].matchAll(/<option value="([^"]*)">([^<]+)</g)].map((m) => [m[1], m[2]]);
  assert.deepEqual(options, [['', 'Any result'], ['started', 'Started'], ['succeeded', 'Succeeded'], ['failed', 'Failed'],
    ['denied', 'Denied'], ['unknown', 'Outcome unknown'], ['raw:observed', 'observed']]);

  const els = { '#audit-filter': { value: '' }, '#audit-outcome': { value: '' }, '#audit-rows': {}, '#entries-count': {} };
  V.views.history.bind({ querySelector: (s) => els[s] }, { entries });
  const shown = () => rows(els['#audit-rows'].innerHTML).map(([a, r]) => `${a} ${r}`);
  els['#audit-outcome'].value = 'succeeded';
  els['#audit-outcome'].onchange();
  assert.deepEqual(shown(), ['notification.send.outcome Succeeded']);
  assert.equal(els['#entries-count'].textContent, 1);
  els['#audit-outcome'].value = 'started';
  els['#audit-outcome'].onchange();
  assert.equal(shown().length, 3);
  assert.ok(shown().every((r) => r.endsWith('Started')));
});

test('the search reaches raw values in details and combines terms', () => {
  const V = consoleFor(['model', 'pieces', 'causes', 'views-ops']);
  const els = { '#audit-filter': { value: '' }, '#audit-outcome': { value: '' }, '#audit-rows': {}, '#entries-count': {} };
  V.views.history.bind({ querySelector: (s) => els[s] }, { entries });
  const search = (value, result = '') => {
    els['#audit-filter'].value = value;
    els['#audit-outcome'].value = result;
    els['#audit-filter'].oninput();
    return rows(els['#audit-rows'].innerHTML).map(([a, r]) => `${a} ${r}`);
  };
  assert.deepEqual(search('smtp_rejected'), ['notification.send.outcome Failed']);
  assert.deepEqual(search('cert-1'), ['acme.order.intended Started']);
  assert.equal(search('state intended').length, 2);
  assert.deepEqual(search('msg-1', 'unknown'), ['notification.send.outcome Outcome unknown']);
  assert.deepEqual(search('delivery_outcome_unknown'), ['delivery.outcome Outcome unknown']);
  assert.equal(search('no such value').length, 0);
  assert.match(els['#audit-rows'].innerHTML, /Clear the search or choose Any result/);
});

test('history and approval filters keep each label with its control', () => {
  const V = consoleFor(['model', 'pieces', 'causes', 'views-ops']);
  const history = V.views.history.render({ entries, chainHead: null }).text;
  for (const id of ['audit-filter', 'audit-outcome'])
    assert.match(history, new RegExp(`<span class="filter-field">\\s*<label for="${id}">[^<]+</label>\\s*<(input|select) id="${id}"`));
  const source = readFileSync(new URL('../../static/approvals.js', import.meta.url), 'utf8');
  for (const id of ['approval-filter', 'approval-kind-filter'])
    assert.match(source, new RegExp(`<span class="filter-field">\\s*<label for="${id}">[^<]+</label>\\s*<select id="${id}"`));
  const css = readFileSync(new URL('../../static/app.css', import.meta.url), 'utf8');
  assert.match(css, /\.filter-row \.filter-field \{[^}]*display: inline-flex/);
  assert.match(css, /@media \(max-width: 700px\) \{\s*\.filter-row \.filter-field \{[^}]*flex: 1 1 100%/);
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
