import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

// Hiding a warning on Overview quiets it for the signed-in account only. These tests
// hold the console to that: the Alerts page always lists every open alert, and nothing that
// reads an alert as a fact (inventory status, approvals) stops counting them.
function clearConsole({ role = 'admin', sample = false, scripts = [], document } = {}) {
  const calls = [];
  const reloads = [];
  const V = {
    current: { name: 'alerts', token: 1, data: null },
    app: { session: { user: { role } }, expired: false, reload: async () => reloads.push('view'), refreshAlerts: async () => reloads.push('alerts') },
    settingsTitle: () => '', confirm: { note: () => '' },
    api: { isSample: () => sample, keyed: () => ({}), call: async (name, options) => { calls.push([name, options]); return V.answer?.(name, options); } },
  };
  const context = vm.createContext({ window: { Vernimp: V }, URLSearchParams, document });
  for (const script of ['ui', 'tables', 'model', 'pieces', 'parts', 'causes', ...scripts, 'views-overview'])
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), context);
  V.ui.clock.now = () => Date.parse('2026-12-13T10:00:00Z');
  return { V, calls, reloads };
}

const alert = (id, fields = {}) => ({ id, state: 'open', severity: 'warning', condition: 'expiring', title: 'Expiring soon',
  objectType: 'certificate', objectId: 'c-' + id, objectName: 'Site ' + id, openedAt: '2026-12-12T10:00:00Z', clearToken: 'tok-' + id, ...fields });
const alerts = () => [
  alert('new', { severity: 'error' }),
  alert('fresh'),
  alert('quiet', { cleared: true, clearToken: 'tok-quiet' }),
  { ...alert('done'), state: 'closed', closedAt: '2026-12-12T11:00:00Z', clearToken: undefined },
];

test('the Alerts page lists every open alert and has nothing to clear', () => {
  const { V } = clearConsole();
  const markup = V.views.alerts.render({ alerts: alerts(), certificates: [] }).text;
  const [open, closed] = markup.split('data-detail="closed-alerts"');
  assert.match(open, /Open[^]{0,40}>3</);
  for (const id of ['new', 'fresh', 'quiet']) assert.match(open, new RegExp(`data-alert-id="${id}"`));
  assert.match(closed, /data-alert-id="done"/);
  assert.doesNotMatch(markup, /clear-alerts|Cleared by you|Clear all/);
});

test('an approval alert that the reader cleared keeps its approval action', () => {
  const { V } = clearConsole();
  const certificates = [{ id: 'crt_abc', environment: 'production', renewalStartsAt: '2027-01-03T08:30:00Z', approvalNeededBy: '2027-01-03T08:30:00Z' }];
  const due = alert('due', { objectType: 'consumer', objectId: 'web', condition: 'approval_due', message: 'Review crt_abc', cleared: true });
  assert.match(V.views.alerts.render({ alerts: [due], certificates }).text, /data-action="standing-approval" data-id="crt_abc"/);
  certificates.push({ ...certificates[0], id: 'racrt_abc' });
  due.message = 'Review racrt_abc';
  assert.match(V.views.alerts.render({ alerts: [due], certificates }).text, /data-action="standing-approval" data-id="racrt_abc"/);
});

// The overview draws the rows of the server (GET /incidents). Clearing is personal and takes nothing off that list, except
// a warning of the CT watch, which its reader may hide. The server says which rows those are, with their token.
const ctWarning = (id, fields = {}) => alert(id, {
  objectType: 'discovery_ct_watch', objectId: 'watch-' + id, objectName: id + '.example.test',
  condition: 'discovery_ct_external_certificate', title: 'Unknown certificate issuances',
  message: 'One unknown issuance.', ...fields,
});
const incidentOf = (a) => ({ ...(a.condition === 'discovery_ct_external_certificate' && a.severity === 'warning' && { clearToken: a.clearToken, hidden: a.cleared === true }), id: 'alert:' + a.id, level: a.severity === 'error' ? 'red' : 'amber', failed: false, title: a.title, summary: a.message || '', nextStep: 'Read what was issued.',
  cause: a.cause || { code: a.condition, summary: a.message || '', severity: a.severity, evidence: {} }, page: `discovery/ct-watches/${a.objectId}?class=unknown`, pageName: 'issuances', object: { type: a.objectType, id: a.objectId, name: a.objectName },
  certificates: [], systems: [], firstEnd: null, since: a.openedAt, nextAttemptAt: null, alerts: [{ id: a.id, condition: a.condition, title: a.title, objectType: a.objectType, objectId: a.objectId }], jobs: [] });
const managed = { id: 'ready', name: 'ready.example.test', currentVersion: 1, notAfter: '2027-03-01T00:00:00Z', systems: [], status: { level: 'green', code: 'ok' }, renewal: 'renew', next: { kind: 'renew', at: '2027-01-30T00:00:00Z' } };
const overviewOf = (alerts) => {
  const incidents = alerts.filter((a) => a.state === 'open').map(incidentOf).sort((a, b) => !!a.hidden - !!b.hidden);
  return { certificates: [managed], incidents, count: incidents.filter((i) => !i.hidden).length, jobs: [], silent: [] };
};
const renderOverview = (...alerts) => clearConsole().V.views.overview.render(overviewOf(alerts)).text;
const headingOf = (page) => page.match(/<h2 id="panel-needs-attention"[^>]*>(?:<span class="state.*?<\/svg><span>)?([^<]*)</)[1];
const foldOf = (page) => page.match(/<details class="needs-more"[^>]*><summary>([^<]*)<\/summary>([^]*?)<\/section>/)?.slice(1) || ['', ''];

test('only the current reader’s unchanged CT warning leaves the list, folded and still reachable', () => {
  const first = ctWarning('first');
  const before = renderOverview(first);
  assert.equal(headingOf(before), '1 thing needs you');
  assert.match(before, /href="#discovery\/ct-watches\/watch-first\?class=unknown">Open issuances/);
  assert.match(before, /Hide for me[^]*stays open.*returns if it changes/i);
  const quiet = { ...first, cleared: true };
  const after = renderOverview(quiet);
  assert.equal(headingOf(after), 'Nothing needs you');
  assert.equal(foldOf(after)[0], '1 hidden by you');
  assert.match(foldOf(after)[1], /first\.example\.test/);
  const history = clearConsole().V.views.alerts.render({ certificates: [], alerts: [quiet, ctWarning('old', { state: 'closed' })] }).text;
  assert.match(history, /data-alert-id="first"[^]*data-detail="closed-alerts"[^]*data-alert-id="old"/);
  // A new token means that the server changed the alert since: it is back in the list.
  for (const clearToken of ['changed', 'reopened', 'other-reader']) assert.equal(headingOf(renderOverview({ ...first, clearToken })), '1 thing needs you');
});

test('clearing never takes a poll failure, an error or another warning off the list', () => {
  const page = renderOverview(ctWarning('hidden', { cleared: true }), ctWarning('other', { cleared: true }),
    ctWarning('poll', { cleared: true, condition: 'discovery_ct_poll_failed' }), ctWarning('critical', { cleared: true, severity: 'error' }),
    alert('urgent', { objectName: 'urgent.example.test', cleared: true, severity: 'error', title: 'Renewal failed', condition: 'issuance_failed' }));
  assert.equal(headingOf(page), '3 things need you');
  const [label, folded] = foldOf(page);
  assert.equal(label, '2 hidden by you');
  for (const id of ['hidden', 'other']) assert.ok(folded.includes(id + '.example.test'));
  for (const id of ['poll', 'critical', 'urgent']) assert.ok(page.includes(id + '.example.test') && !folded.includes(id + '.example.test'), id);
});

function ctConsole(options = {}) {
  const f = clearConsole(options);
  const { V } = f;
  Object.assign(V.current, { name: 'overview', data: overviewOf([ctWarning('one'), ctWarning('two')]) });
  const show = (...alerts) => { V.current.data = overviewOf(alerts); };
  const hide = (revision = 'tok-one') => V.actions.run('hide-ct-warning', { dataset: { revision } });
  return { ...f, show, hide, render: () => V.views.overview.render(V.current.data).text };
}

test('after the last warning is hidden, keyboard focus returns to the list', async () => {
  const body = {};
  const heading = { focus() { document.activeElement = this; } };
  const button = { dataset: { revision: 'tok-one' }, setAttribute(name, value) { this[name] = value; } };
  const document = { body, activeElement: button, querySelectorAll: () => [button], getElementById: (id) => id === 'panel-needs-attention' ? heading : null };
  const { V, hide, render, show } = ctConsole({ document });
  show(ctWarning('one'));
  V.app.reload = async () => {
    assert.equal(button.textContent, 'Hiding…');
    show(ctWarning('one', { cleared: true }));
    document.activeElement = body;
  };
  await hide();
  assert.equal(document.activeElement, heading);
  assert.equal(heading.tabIndex, -1);
  assert.equal(button.textContent, 'Hide for me');
  assert.equal(button['aria-disabled'], 'false');
  assert.match(render(), /id="panel-needs-attention"[^]*1 hidden by you/);
  assert.doesNotMatch(render(), /hide-ct-warning/);
});

test('Hide for me sends just the displayed CT revision once, waits for read-back and preserves a concurrent change', async () => {
  const { V, calls, reloads, render, hide, show } = ctConsole();
  assert.match(render(), /data-action="hide-ct-warning" data-revision="tok-one"/);
  let release;
  V.answer = () => new Promise(resolve => { release = resolve; });
  const pending = hide();
  await hide('tok-two');
  assert.match(render(), /data-revision="tok-one"[^>]*aria-disabled="true"[^>]*aria-busy="true">Hiding…/);
  assert.match(render(), /data-revision="tok-two"[^>]*aria-disabled="true"[^>]*aria-busy="false">Hide for me/);
  assert.match(render(), /one\.example.test/);
  assert.deepEqual(JSON.parse(JSON.stringify(calls)), [['clearAlerts', { body: { tokens: ['tok-one'] } }]]);
  show(ctWarning('one', { clearToken: 'changed' }), ctWarning('two'));
  release();
  await pending;
  assert.deepEqual(reloads.sort(), ['alerts', 'view']);
  assert.match(render(), /data-revision="changed"/);
  await hide();
  assert.equal(calls.length, 1);
});

test('a failed single clear stays with its warning and can be retried without hiding it locally', async () => {
  const { V, calls, reloads, render, hide, show } = ctConsole();
  V.answer = () => { throw Object.assign(new Error('offline'), { unreachable: true }); };
  await hide();
  assert.deepEqual(reloads, []);
  assert.match(render(), /role="alert">[^<]*No answer from the server/);
  show(ctWarning('one', { clearToken: 'changed' }), ctWarning('two'));
  assert.doesNotMatch(render(), /No answer from the server/);
  V.answer = () => undefined;
  await hide('changed');
  assert.equal(calls.length, 2);
  assert.match(render(), /one\.example.test/);
});

test('the single action rejects stale, missing and unrelated revisions and respects the session', async () => {
  for (const change of [{ cleared: true }, { state: 'closed' }, { severity: 'error' }, { clearToken: '' }, { condition: 'discovery_ct_poll_failed' }]) {
    const { calls, render, hide, show } = ctConsole();
    show(ctWarning('one', change));
    assert.doesNotMatch(render(), /hide-ct-warning/);
    await hide(change.clearToken ?? 'tok-one');
    assert.equal(calls.length, 0);
  }
  for (const mode of ['sample', 'expired', 'signed-out', 'elsewhere']) {
    const { V, calls, render, hide } = ctConsole({ sample: mode === 'sample' });
    if (mode === 'expired') V.app.expired = true;
    if (mode === 'signed-out') V.app.session = null;
    if (mode === 'elsewhere') V.current.name = 'alerts';
    else assert.doesNotMatch(render(), /hide-ct-warning/);
    await hide();
    assert.equal(calls.length, 0, mode);
  }
});
