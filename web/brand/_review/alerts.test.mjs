import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function alertsConsole(role = 'admin') {
  const V = { current: {}, app: { session: { user: { role } } } };
  const context = vm.createContext({ window: { Vernimp: V } });
  for (const script of ['ui', 'model', 'pieces', 'causes', 'views-overview']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), context);
  }
  return V;
}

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

test('a consumer alert cannot retry any previous version, only an exact delivery or job alert can', () => {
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
