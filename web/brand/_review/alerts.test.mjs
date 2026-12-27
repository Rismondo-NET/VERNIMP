import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function alertsConsole(role = 'admin', api) {
  const V = { api, current: {}, app: { session: { user: { role } } } };
  const context = vm.createContext({ window: { Vernimp: V } });
  for (const script of ['ui', 'parts', 'tables', 'model', 'pieces', 'causes', 'views-overview']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), context);
  }
  return V;
}

test('split alerts need no backup read and survive an unavailable host route without claiming all is well', async () => {
  for (const role of ['admin', 'scoped']) {
    const calls = [];
    const alert = { id: 'one', state: 'open', condition: 'host_silent', title: 'Agent unavailable',
      message: 'No contact', objectType: 'worker_host', objectId: 'example' };
    const data = { alerts: [alert], certificates: [], deployments: [], connectionProfiles: [], jobs: [] };
    let hostError = 404;
    const V = alertsConsole(role, { call: async (name) => {
      calls.push(name);
      if (name === 'hosts' && hostError) throw Object.assign(new Error(), { status: hostError });
      if (!data[name]) throw new Error('Unavailable');
      return { [name]: data[name] };
    } });
    V.app.session.activeTenantId = 'north';
    const view = V.views.alerts;
    const open = view.render(await view.load()).text;
    assert.match(open, /Agent unavailable/);
    assert.doesNotMatch(open, /Last verified backup|Nothing needs attention/);
    for (const status of [401, 409]) {
      hostError = status;
      await assert.rejects(view.load(), { status });
    }
    hostError = 0;
    data.hosts = [{ id: 'example', hostname: 'example.invalid' }];
    assert.match(view.render(await view.load()).text, /example\.invalid/);
    data.alerts = [];
    const empty = view.render(await view.load()).text;
    assert.match(empty, /No open alerts.*Backups cover the whole installation/s);
    assert.doesNotMatch(empty, /Nothing needs attention/);
    assert.equal(calls.includes('connectionProfiles'), role !== 'scoped');
    assert.ok(!calls.includes('backupStatus'));
    delete data.alerts;
    await assert.rejects(view.load(), /Unavailable/);
  }
});

test('combined alerts still read backup status and require the host response', async () => {
  const backup = { lastBackup: null };
  const data = { alerts: [], certificates: [], deployments: [], connectionProfiles: [], jobs: [], hosts: [] };
  const V = alertsConsole('admin', { call: async (name) => {
    if (name === 'backupStatus') return backup;
    if (!data[name]) throw Object.assign(new Error('Unavailable'), { status: 404 });
    return { [name]: data[name] };
  } });
  const view = V.views.alerts;
  const loaded = await view.load();
  assert.equal(loaded.backup, backup);
  assert.match(view.render(loaded).text, /Nothing needs attention/);
  delete data.hosts;
  await assert.rejects(view.load(), /Unavailable/);
});

test('the alerts view builds one name lookup per list and refreshes it with the inventory', () => {
  const V = alertsConsole();
  let reads = 0;
  const certificates = Array.from({ length: 100 }, (_, i) => ({ id: 'c' + i, get name() { reads++; return 'Site ' + i; } }));
  const alerts = certificates.map(({ id }) => ({ id, state: 'open', condition: 'expired', objectType: 'certificate', objectId: id }));
  V.causes.block = (_, ctx) => ctx.nameOf(ctx.key);
  const render = () => V.views.alerts.render({ certificates, alerts }).text;
  assert.match(render(), /Site 99/);
  assert.equal(reads, certificates.length);
  certificates[99] = { id: 'c99', name: 'Renamed' };
  assert.match(render(), /Renamed/);
});

test('only an explicit refusal calls for an order handoff, automatic delivery needs none', () => {
  const alert = { id: 'a', title: 'Order failed', condition: 'issuance_failed', state: 'open', objectType: 'certificate', objectId: 'c',
    page: 'certificates/c', pageName: 'certificate', cause: { code: 'issuance_failed', summary: 'Order refused.', evidence: {} } };
  const V = alertsConsole('scoped');
  for (const allowed of [undefined, true, false]) {
    const certificates = [{ id: 'c', actions: allowed === undefined ? undefined : { retryOrder: { allowed } } }];
    const row = V.alertList([alert], certificates).text;
    assert.match(row, /href="#certificates\/c"/);
    assert.equal(row.includes('Ask an administrator'), allowed === false);
  }
  const delivery = { ...alert, condition: 'deploy_failed:c', objectType: 'consumer', page: 'consumers/w',
    cause: { code: 'device_refused', summary: 'Delivery failed.', evidence: { redelivery: { state: 'scheduled', nextAttemptAt: '2029-01-01T00:00:00Z', attempts: 1, limit: 3 } } } };
  const out = alertsConsole('viewer').alertList([delivery]).text;
  assert.match(out, /Next automatic attempt/);
  assert.doesNotMatch(out, /Ask an operator/);
});

test('the original failure and details stay beside queued, overdue, held and running orders', () => {
  const V = alertsConsole();
  V.ui.clock.now = () => Date.parse('2027-01-01T00:00:00Z');
  const alert = { id: 'a', title: 'Order failed', condition: 'issuance_failed', state: 'open', objectType: 'certificate', objectId: 'c',
    message: 'Original step error', page: 'certificates/c', cause: { code: 'issuance_failed', summary: 'Validation failed.', nextStep: 'Retry the order.', evidence: {} } };
  const jobs = [{ id: 'later', kind: 'issue', subjectType: 'certificate', subjectId: 'c', state: 'needs_attention', issueRecovery: 'collect' }];
  for (const orderJob of ['first', undefined])
    assert.doesNotMatch(V.alertList([{ ...alert, orderJob }], [], { jobs }).text, /#jobs\/later/);
  assert.match(V.alertList([{ ...alert, orderJob: 'later' }], [], { jobs }).text, /#jobs\/later/);
  for (const [attempt, want] of [[{}, /Next attempt/], [{ nextRunAt: '2026-01-01T00:00:00Z' }, /overdue/],
    [{ held: true }, /paused/], [{ state: 'running' }, /in progress/]]) {
    const orderAttempt = { id: 'retry', state: 'queued', nextRunAt: '2027-02-01T00:00:00Z', ...attempt };
    const out = V.alertList([{ ...alert, orderAttempt }]).text;
    assert.match(out, want);
    assert.match(out, /Validation failed\./);
    assert.match(out, /Details[\s\S]*Original step error/);
    assert.match(out, /href="#jobs\/retry"/);
    assert.doesNotMatch(out, /Retry the order|href="#certificates/);
    if (attempt.held || attempt.nextRunAt) assert.doesNotMatch(out, /Next attempt|in progress/);
  }
});

test('each alert prepares its explanation and fallback approval target once', () => {
  const V = alertsConsole();
  let explanations = 0;
  let checks = 0;
  V.causes.identityExplainer = () => { explanations++; return 'Identity details'; };
  const certificates = [{ id: 'crt_abc', get environment() { checks++; return 'production'; },
    renewalStartsAt: '2027-01-03T08:30:00Z', approvalNeededBy: '2027-01-03T08:30:00Z' }];
  const alerts = [
    { id: 'identity', state: 'open', objectType: 'connection_profile', objectId: 'target', condition: 'device_identity', message: 'Changed' },
    { id: 'due', state: 'open', objectType: 'consumer', objectId: 'web', condition: 'approval_due', message: 'Review crt_abc' },
  ];
  const markup = V.views.alerts.render({ alerts, certificates }).text;
  assert.match(markup, /Identity details/);
  assert.match(markup, /data-action="standing-approval" data-id="crt_abc"/);
  assert.equal(explanations, 1);
  assert.equal(checks, 1);
  certificates[0].approvalNeededBy = null;
  assert.doesNotMatch(V.views.alerts.render({ alerts, certificates }).text, /standing-approval/);
});

test('only an administrator can resume the open device alert after reviewing it', () => {
  const alert = { id: 'one', condition: 'scep_acme_withheld', state: 'open', objectType: 'certificate',
    objectId: 'cert', objectName: 'vpn.example.test', clearToken: 'revision', title: 'Device certificate withheld' };
  const V = alertsConsole();
  const button = /data-action="resume-device-enrollment"/;
  assert.match(V.alertList([alert]).text, button);
  for (const role of ['viewer', 'operator', 'scoped']) assert.doesNotMatch(alertsConsole(role).alertList([alert]).text, button);
  for (const change of [{ state: 'closed' }, { clearToken: '' }, { condition: 'expiring' }, { installation: true }])
    assert.doesNotMatch(V.alertList([{ ...alert, ...change }]).text, button);
  V.current.data = { alerts: [alert] };
  let confirm;
  V.pieces.confirmAction = (spec) => { confirm = spec; };
  const act = (revision) => V.actions.run('resume-device-enrollment', { dataset: { id: alert.id, revision } });
  act('previous');
  assert.equal(confirm, undefined);
  act('revision');
  assert.match(confirm.body.text, /vpn\.example\.test/);
  assert.match(confirm.body.text, /revoke/);
  assert.match(confirm.body.text, /new key/);
  const [name, options] = confirm.request();
  assert.equal(name, 'resumeDeviceEnrollment');
  assert.equal(options.params.id, alert.id);
  assert.equal(options.body.clearToken, 'revision');
});

test('a system alert cannot retry any previous version, only an exact delivery or job alert can', () => {
  const V = alertsConsole();
  const alert = { id: 'missing', state: 'open', condition: 'approval_missing', objectType: 'consumer', objectId: 'web', certificateId: 'cert' };
  const deployments = ['old', 'import', 'rollback'].map((id) => ({ id, versionNumber: 1, consumerId: 'web',
    certificateId: 'cert', mode: id === 'import' ? 'import' : 'deploy' }));
  const job = (subjectId) => ({ id: 'job-' + subjectId, subjectId, subjectType: subjectId === 'web' ? 'consumer' : 'deployment',
    state: 'needs_attention', kind: subjectId === 'rollback' ? 'rollback' : 'deploy', approvalQuestion: { action: 'retry', jobId: 'job-' + subjectId } });
  const data = { alerts: [alert], deployments, jobs: ['old', 'import', 'rollback', 'web'].map(job),
    certificates: [{ id: 'cert', currentVersion: 2, renewalStartsAt: '2027-01-03T08:30:00Z', approvalNeededBy: '2027-01-03T08:30:00Z' }] };
  const retry = /data-action="approve-alert-job" data-id="missing"/;
  const consumer = V.views.alerts.render(data).text;
  assert.doesNotMatch(consumer, retry);
  assert.match(consumer, /data-action="standing-approval" data-id="cert"/);
  assert.doesNotMatch(alertsConsole('viewer').views.alerts.render(data).text, /approve-alert-job|standing-approval/);
  assert.doesNotMatch(V.views.alerts.render({ ...data, alerts: [{ ...alert, state: 'closed' }] }).text, /approve-alert-job|standing-approval/);
  const chosen = [];
  V.actions.register('retry-job', ({ dataset }) => chosen.push(dataset.job));
  V.current.data = data;
  V.actions.run('approve-alert-job', { dataset: { id: alert.id } });
  assert.deepEqual(chosen, []);
  for (const [objectType, objectId] of [['deployment', 'import'], ['job', 'job-rollback']]) {
    V.current.data = { ...data, alerts: [{ ...alert, objectType, objectId }] };
    assert.match(V.views.alerts.render(V.current.data).text, retry);
    assert.doesNotMatch(alertsConsole('viewer').views.alerts.render(V.current.data).text, retry);
    V.actions.run('approve-alert-job', { dataset: { id: alert.id } });
  }
  assert.deepEqual(chosen, ['job-import', 'job-rollback']);
});
