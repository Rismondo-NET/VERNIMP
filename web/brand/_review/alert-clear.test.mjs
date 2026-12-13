import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

// Clear all quiets open alerts for the signed-in account only. These tests hold the console to that:
// the badge and drawer leave cleared alerts out, the Alerts page keeps them reachable, and nothing that
// reads an alert as a fact (the overview work list, approvals) stops counting them.
function clearConsole({ role = 'admin', sample = false, scripts = [] } = {}) {
  const calls = [];
  const reloads = [];
  const V = {
    current: { name: 'alerts', token: 1, data: null },
    app: { session: { user: { role } }, expired: false, reload: async () => reloads.push('view'), refreshAlerts: async () => reloads.push('alerts') },
    settingsTitle: () => '', confirm: { note: () => '' },
    api: { isSample: () => sample, keyed: () => ({}), call: async (name, options) => { calls.push([name, options]); return V.answer?.(name, options); } },
  };
  const context = vm.createContext({ window: { Vernimp: V }, URLSearchParams });
  for (const script of ['ui', 'model', 'pieces', 'causes', ...scripts, 'views-overview'])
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

test('clearing a large drawer preserves a draft and respects the API batch limit', async () => {
  const { V, calls, reloads } = clearConsole();
  V.current.name = 'new-certificate';
  const tokens = Array.from({ length: 10001 }, (_, i) => String(i).padStart(64, '0'));
  assert.equal(await V.alertClear.run(tokens), true);
  assert.deepEqual(calls.map(([, options]) => options.body.tokens.length), [10000, 1]);
  assert.deepEqual(calls.flatMap(([, options]) => options.body.tokens), tokens);
  assert.deepEqual(reloads, ['alerts']);
});

test('the Alerts page counts only uncleared alerts as open and keeps cleared ones reachable', () => {
  const { V } = clearConsole();
  const markup = V.views.alerts.render({ alerts: alerts(), certificates: [] }).text;
  const [open, rest] = markup.split('id="panel-cleared-by-you"');
  assert.match(open, /id="panel-open"[^]*?<span class="panel-count">2<\/span>/);
  assert.match(open, /data-alert-id="new"/);
  assert.match(open, /data-alert-id="fresh"/);
  assert.doesNotMatch(open, /data-alert-id="quiet"/);
  assert.match(open, /data-action="clear-alerts"/);
  assert.match(open, /from your count only/);
  const [cleared, closed] = rest.split('id="panel-closed"');
  assert.match(cleared, /Cleared by you[^]*?<span class="panel-count">1<\/span>/);
  assert.match(cleared, /still open/);
  // A cleared alert keeps its row, so deep links (#alerts?alert=quiet) still find it.
  assert.match(cleared, /data-alert-id="quiet"/);
  assert.match(closed, /data-alert-id="done"/);
});

test('when every open alert is cleared the page says no new alerts, not that nothing is open', () => {
  const { V } = clearConsole();
  const all = alerts().map((a) => (a.state === 'open' ? { ...a, cleared: true } : a));
  const markup = V.views.alerts.render({ alerts: all, certificates: [] }).text;
  assert.match(markup, /No new alerts/);
  assert.doesNotMatch(markup, /No open alerts|Nothing needs attention/);
  assert.doesNotMatch(markup, /data-action="clear-alerts"/);
  assert.match(markup, /Cleared by you/);
});

test('a cleared approval alert keeps its approval action', () => {
  const { V } = clearConsole();
  const certificates = [{ id: 'crt_abc', environment: 'production', renewalStartsAt: '2027-01-03T08:30:00Z', approvalNeededBy: '2027-01-03T08:30:00Z' }];
  const due = alert('due', { objectType: 'consumer', objectId: 'web', condition: 'approval_due', message: 'Review crt_abc', cleared: true });
  const markup = V.views.alerts.render({ alerts: [due], certificates }).text;
  assert.match(markup.split('id="panel-cleared-by-you"')[1], /data-action="standing-approval" data-id="crt_abc"/);
});

test('Clear all is not offered in sample mode, after the session ended, or without clear tokens', () => {
  assert.doesNotMatch(clearConsole({ sample: true }).V.views.alerts.render({ alerts: alerts(), certificates: [] }).text, /clear-alerts/);
  const { V } = clearConsole();
  V.app.expired = true;
  assert.doesNotMatch(V.views.alerts.render({ alerts: alerts(), certificates: [] }).text, /clear-alerts/);
  V.app.expired = false;
  const tokenless = alerts().map(({ clearToken, ...a }) => a);
  assert.doesNotMatch(V.views.alerts.render({ alerts: tokenless, certificates: [] }).text, /clear-alerts/);
  // Every signed-in reader may clear for themselves.
  assert.match(clearConsole({ role: 'viewer' }).V.views.alerts.render({ alerts: alerts(), certificates: [] }).text, /data-action="clear-alerts"/);
});

test('the drawer lists uncleared alerts and points to the cleared ones instead of giving the all-clear', () => {
  const { V } = clearConsole();
  const open = alerts().filter(V.alertClear.isUnread);
  const withCleared = V.alertPreview(open, { cleared: 1 }).text;
  assert.match(withCleared, /data-alert-id="new"/);
  assert.doesNotMatch(withCleared, /data-alert-id="quiet"/);
  assert.match(withCleared, /1 alert you cleared is still open/);
  assert.match(withCleared, /href="#alerts\?group=cleared"/);
  const onlyCleared = V.alertPreview([], { cleared: 2 }).text;
  assert.match(onlyCleared, /No new alerts/);
  assert.match(onlyCleared, /2 alerts you cleared are still open/);
  assert.doesNotMatch(onlyCleared, /No open alerts/);
  assert.match(V.alertPreview([]).text, /No open alerts/);
  assert.deepEqual(V.alertClear.tokens(alerts()), ['tok-new', 'tok-fresh']);
});

const overviewData = (fields) => ({ caProfiles: [], dnsProfiles: [], connectionProfiles: [], consumers: [], deployments: [], alerts: [], certificates: [], ...fields });
const overviewCert = (id, fields = {}) => ({ id, name: 'Site ' + id, names: [id + '.example.test'], state: 'valid', currentVersion: 1,
  notAfter: '2027-03-01T00:00:00Z', renewalSource: 'fraction', caProfileId: 'ca', dnsProfiles: [], destinations: [], ...fields });
const renderOverview = (fields) => {
  const { V } = clearConsole({ scripts: ['causes/generic', 'approvals'] });
  V.current.name = 'overview';
  return V.views.overview.render(overviewData(fields)).text;
};
const figureOf = (markup, label) => markup.match(new RegExp(`<span class="console-figure-label">${label}</span>[^]*?</a>`))?.[0] || '';

test('the overview figure counts every open alert, names the ones cleared by you, and its work list keeps them', () => {
  const quiet = alert('quiet', { severity: 'error', cleared: true, condition: 'issuance_failed', title: 'Renewal failed', message: 'The CA refused.' });
  const markup = renderOverview({ alerts: [quiet, alert('fresh'), { ...alert('done'), state: 'closed' }], certificates: [overviewCert('c-quiet', { name: 'Site quiet' })] });
  // Clearing is personal: the figure still counts every open alert and says how many of them you cleared.
  const figure = figureOf(markup, 'Open alerts');
  assert.match(figure, /<strong class="console-figure-value">2<\/strong>/);
  assert.match(figure, /1 cleared by you, still open/);
  assert.match(markup, /Needs attention/);
  assert.match(markup, /Renewal failed|The CA refused/);
  assert.doesNotMatch(markup, /No open work items/);
});

test('the drawer stays personal while the overview figure counts all open alerts', () => {
  const { V } = clearConsole();
  const open = alerts().filter((a) => a.state === 'open');
  assert.equal(open.length, 3);
  const drawer = V.alertPreview(open.filter(V.alertClear.isUnread), { cleared: 1 }).text;
  assert.doesNotMatch(drawer, /data-alert-id="quiet"/);
  assert.match(drawer, /1 alert you cleared is still open/);
});

const consumerX = { id: 'cns_x', name: 'Gateway X' };
const stopped = { id: 'dep_a', consumerId: 'cns_x', consumerName: 'Gateway X', certificateId: 'crt_a', certificateName: 'Site A',
  state: 'needs_attention', error: 'The device refused the upload.', updatedAt: '2026-12-13T09:00:00Z' };
const consumerAlert = (id, condition, fields = {}) => alert(id, { objectType: 'consumer', objectId: 'cns_x', objectName: 'Gateway X', condition, ...fields });

const scheduled = (id, fields = {}) => overviewCert(id, { renewalStartsAt: '2027-01-03T08:30:00Z',
  totalBindings: 1, verifiedBindings: 1, bindingIds: ['binding-' + id], ...fields });
// The summary, the work list and the status column are read from one list of work items.
const overviewParts = (fields) => {
  const markup = renderOverview(fields);
  const part = (pattern, what) => {
    const found = markup.match(pattern);
    assert.ok(found, what + ' missing');
    return found[0];
  };
  return {
    markup,
    summary: part(/<section class="overview-readiness[^]*?<\/section>/, 'readiness summary'),
    list: part(/<div class="overview-certificate-list">[^]*?<\/table>/, 'certificate list'),
    queue: markup.match(/<section [^>]*aria-labelledby="panel-needs-attention"[^]*?<\/section>/)?.[0] || '',
  };
};
const rowOf = (list, name) => list.slice(list.indexOf(`<strong>${name}</strong>`)).split('</tr>')[0];
const statusOf = (list, name) => rowOf(list, name).match(/data-label="Status">([^]*?)<\/td>/)[1];
const queueCount = (queue) => Number(queue.match(/<span class="panel-count">(\d+)<\/span>/)?.[1] || 0);

test('readiness, the work list and the inventory status agree about approval gaps and paused destinations', () => {
  const approvalNeededBy = '2027-01-03T08:30:00Z';
  for (const approvalGap of ['renew', 'deliver', 'both']) {
    const { summary, list, queue } = overviewParts({ certificates: [scheduled('ready'), scheduled('blocked', {
      approvalNeededBy, approvalGap, pausedBindings: 1, environment: 'production',
    })] });
    const what = approvalGap === 'deliver' ? 'delivery' : 'renewal';
    assert.equal(queueCount(queue), 1, approvalGap);
    assert.match(summary, /1 item needs attention/);
    assert.match(summary, /1 of 2 certificates ready for unattended renewal · 1 needs action\./);
    // An approval that is missing is named as missing, never as a scheduled renewal.
    assert.match(queue, new RegExp(`Site blocked: ${what} approval needed`));
    assert.doesNotMatch(queue, /renewal starts|Scheduled/);
    assert.match(queue, /Deadline <time datetime="2027-01-03T08:30:00Z"[^>]*>in 20 days<\/time><small>3 Jan 2027/);
    assert.ok(list.indexOf('Site blocked') < list.indexOf('Site ready'));
    assert.match(statusOf(list, 'Site blocked'), new RegExp(`${what[0].toUpperCase() + what.slice(1)} approval needed`));
    assert.match(statusOf(list, 'Site ready'), /Valid/);
    assert.doesNotMatch(statusOf(list, 'Site ready'), /approval/i);
    assert.match(rowOf(list, 'Site blocked'), /1 of 1 binding verified live[^]*1 paused binding/);
  }
});

test('readiness counts only unattended renewals and names every other kind of certificate', () => {
  const restored = alert('restore', { condition: 'restored', objectType: 'system', objectId: 'system', objectName: '', title: 'Restored from backup' });
  for (const [label, fields, extra, shown, said, items] of [
    ['manual', { renewalSource: 'manual' }, {}, /Manual signing/, /0 of 1 certificate ready for unattended renewal · 1 with manual signing\./, 0],
    ['paused', { paused: true }, {}, /data-label="Renewal">Paused/, /0 of 1 certificate ready[^.]*· 1 paused\./, 0],
    ['held', { renewalSource: 'held' }, {}, /data-label="Renewal">On hold/, /· 1 on hold\./, 0],
    ['clock', { renewalProblem: 'clock_offset' }, {}, /Check CA clock/, /0 of 1 certificate ready[^.]*· 1 needs action/, 1],
    ['preauthorized', { acmePreauthorizedOnly: true }, {}, /Relies on existing CA validation/, /1 of 1 certificate ready for unattended renewal\./, 0],
    ['expired', { notAfter: '2026-10-04T00:00:00Z' }, {}, /overview-date is-overdue">Expired <time[^>]*>70 days ago/, /· 1 needs action/, 1],
    ['unscheduled', { renewalStartsAt: null }, {}, /No renewal scheduled/, /· 1 needs action/, 1],
    ['unknown orders', {}, { jobsUnavailable: true }, /Order status unavailable/, /Order status is unavailable/, 0],
    ['client', { source: 'acme' }, {}, /By its client/, /· 1 renewed by their client\./, 0],
    ['restore', {}, { alerts: [restored] }, /Restored from backup/, /0 of 1 certificate ready[^.]*· 1 needs action/, 1],
  ]) {
    const { summary, list, queue } = overviewParts({ certificates: [scheduled('a', fields)], ...extra });
    assert.match(list, shown, label);
    assert.match(summary, said, label);
    assert.equal(queueCount(queue), items, label);
    if (items) assert.match(summary, items === 1 ? /1 item needs attention/ : /items need attention/, label);
    else assert.doesNotMatch(summary, /need attention|needs attention/, label);
  }
});

test('a cleared warning still flags the right certificate and a removed binding leaves no stopped work', () => {
  const certificates = [scheduled('crt_a'), scheduled('crt_b')];
  const deployments = [{ ...stopped, bindings: [{ bindingId: 'removed' }] }];
  const fields = { certificates, deployments, consumers: [consumerX] };
  assert.doesNotMatch(renderOverview(fields), /Delivery stopped:|Check service/);
  const { list, queue } = overviewParts({ ...fields, alerts: [consumerAlert('live', 'live_expiring:binding-crt_b', { cleared: true })] });
  assert.equal(queueCount(queue), 1);
  assert.match(queue, /Expiring soon: Site crt_b on Gateway X/);
  assert.ok(list.indexOf('Site crt_b') < list.indexOf('Site crt_a'));
  assert.match(statusOf(list, 'Site crt_b'), /class="overview-status is-warning"[^>]*>.*Expiring soon/);
  assert.match(statusOf(list, 'Site crt_a'), /Valid/);
  assert.match(renderOverview({ ...fields, certificates: [scheduled('crt_a', { bindingIds: [] })] }), /Delivery stopped:/);
});

test('a stopped delivery stays on the overview when the consumer has an unrelated alert', () => {
  const certificates = [overviewCert('crt_a', { name: 'Site A' }), overviewCert('crt_b', { name: 'Site B' })];
  for (const other of [
    consumerAlert('live', 'live_expiring:b2', { title: 'Live certificate expiring' }),
    consumerAlert('otherfail', 'deploy_failed:crt_b', { severity: 'error', title: 'Delivery failed', message: 'Site B upload refused.' }),
  ]) {
    const markup = renderOverview({ consumers: [consumerX], deployments: [stopped], alerts: [other], certificates });
    assert.match(markup, /Delivery stopped: Site A on Gateway X/, `hidden by ${other.condition}`);
  }
});

test('a matching delivery alert stands for the stopped delivery without a duplicate row', () => {
  const certificates = [overviewCert('crt_a', { name: 'Site A' })];
  const own = consumerAlert('ownfail', 'deploy_failed:crt_a', { severity: 'error', title: 'Delivery failed', message: 'The device refused the upload.' });
  const markup = renderOverview({ consumers: [consumerX], deployments: [stopped], alerts: [own], certificates });
  assert.doesNotMatch(markup, /Delivery stopped: Site A/);
  // The alert names the certificate and the consumer, like the stopped delivery it stands for.
  assert.equal(markup.match(/<div class="worklist-title">Delivery failed: Site A on Gateway X<\/div>/g)?.length, 1);
  const parts = overviewParts({ consumers: [consumerX], deployments: [stopped], alerts: [own],
    certificates: [{ ...certificates[0], renewalStartsAt: '2027-01-03T08:30:00Z' }] });
  assert.match(parts.summary, /1 item needs attention/);
  assert.match(statusOf(parts.list, 'Site A'), /class="overview-status is-error" href="#consumers\/cns_x"[^]*Delivery failed/);
  const live = consumerAlert('live', 'not_serving:crt_a', { message: 'Port 443 still serves the old certificate.' });
  const fields = { consumers: [consumerX], alerts: [live], certificates };
  assert.doesNotMatch(renderOverview({ ...fields, deployments: [{ ...stopped, error: live.message }] }), /Delivery stopped: Site A/);
  assert.match(renderOverview({ ...fields, deployments: [stopped] }), /Delivery stopped: Site A/);
});

test('with only expired certificates the next-expiry figure names the expired one instead of none scheduled', () => {
  const gone = overviewCert('crt_gone', { name: 'Old portal', state: 'expired', notAfter: '2026-12-01T00:00:00Z' });
  const markup = renderOverview({ certificates: [gone] });
  const figure = figureOf(markup, 'Next expiry');
  assert.ok(figure, 'next-expiry figure missing');
  assert.doesNotMatch(markup, /None scheduled/);
  assert.match(figure, /Old portal/);
});

test('Clear all sends the shown tokens once, ignores a second click while busy, then reads everything again', async () => {
  const { V, calls, reloads } = clearConsole();
  V.current.data = { alerts: alerts(), certificates: [] };
  let release;
  V.answer = () => new Promise((resolve) => { release = resolve; });
  V.actions.run('clear-alerts');
  assert.equal(V.alertClear.busy(), true);
  assert.match(V.views.alerts.render(V.current.data).text, /aria-busy="true"[^>]*>Clearing…/);
  V.actions.run('clear-alerts');
  assert.equal(await V.alertClear.run(['tok-new']), false);
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], 'clearAlerts');
  assert.deepEqual(JSON.parse(JSON.stringify(calls[0][1].body)), { tokens: ['tok-new', 'tok-fresh'] });
  release(undefined);
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.deepEqual(reloads.sort(), ['alerts', 'view']);
  assert.equal(V.alertClear.busy(), false);
});

test('a failed clear says so on the page and can be tried again', async () => {
  const { V, calls, reloads } = clearConsole();
  V.current.data = { alerts: alerts(), certificates: [] };
  V.answer = () => { throw Object.assign(new Error('nope'), { unreachable: true }); };
  const messages = [];
  assert.equal(await V.alertClear.run(['tok-new'], (m) => messages.push(m)), false);
  assert.equal(messages.at(-1), 'Couldn’t clear alerts. No answer from the server. Refresh alerts to see whether they were cleared.');
  assert.deepEqual(reloads, []);
  V.actions.run('clear-alerts');
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.match(V.views.alerts.render(V.current.data).text, /id="alerts-clear-error" role="alert">Couldn’t clear alerts/);
  V.current.token = 2;
  assert.doesNotMatch(V.views.alerts.render(V.current.data).text, /id="alerts-clear-error" role="alert">Couldn/);
  V.answer = () => undefined;
  assert.equal(await V.alertClear.run(['tok-new'], (m) => messages.push(m)), true);
  assert.equal(calls.length, 3);
});

test('sample mode never sends a clear', async () => {
  const { V, calls } = clearConsole({ sample: true });
  assert.equal(await V.alertClear.run(['tok-new']), false);
  assert.equal(calls.length, 0);
});
