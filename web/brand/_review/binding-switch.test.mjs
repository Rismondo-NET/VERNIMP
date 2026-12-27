import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function fixture(role = 'admin') {
  const V = {
    views: {}, current: {}, app: { session: { user: { role } } },
    api: { isSample: () => false }, settingsTitle: () => '',
    connections: { identitySummary: () => '' },
    forms: { mount: (_, form) => { V.form = form; } },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: {}, URL, URLSearchParams, Intl });
  for (const name of ['ui', 'model', 'pieces', 'views-certs']) {
    vm.runInContext(readFileSync(new URL('../../static/' + name + '.js', import.meta.url), 'utf8'), ctx);
    if (name === 'ui') V.ui.openModal = () => ({ querySelector: () => ({ isConnected: true }) });
  }
  V.pieces.confirmAction = spec => { V.confirmation = spec; };
  V.current.data = { id: 'target', name: 'Site', environment: 'lab', bindings: [
    { id: 'old', label: 'Site', certificateId: 'original', certificateName: 'Existing', kind: 'service',
      reviewToken: 'original-review', params: { password_secret_id: 'never-display' },
      versions: [{ id: 'v1', number: 1 }], endpoints: [{ host: 'site.example.test', port: 443 }] },
  ] };
  V.run = name => V.actions.run(name, { dataset: { consumer: 'target', binding: 'old' } });
  return V;
}

test('switch reviews one issued candidate and saves only the reviewed pairing', async () => {
  const V = fixture();
  const candidate = { environment: 'lab', currentVersion: 1, id: 'new', name: 'New', names: ['site.example.test'] };
  const calls = [];
  V.api.call = async (name, options) => {
    calls.push(name);
    if (name === 'certificates') return { certificates: [candidate, { ...candidate, id: 'original' },
      { ...candidate, currentVersion: 0 }, { ...candidate, paused: true }, { ...candidate, environment: 'staging' }] };
    assert.equal(name, 'previewBindingSwitch');
    assert.equal(options.body.certificateId, 'new');
    return { bindingReview: 'original-review', fromCertificateId: 'original', certificateId: 'new', versionId: 'v2',
      fingerprint: 'ab'.repeat(32), reviewToken: 'exact-switch', window: { system: false, days: 'daily', startUtc: '22:00', endUtc: '04:00', timeZone: 'Europe/Vienna' }, previous: { bindingIds: ['old', 'elsewhere'] }, destination: {} };
  };
  await V.run('switch-binding');
  assert.equal(V.form.fields[0].options.length, 1);
  const review = await V.form.onSubmit({ certificateId: 'new' });
  V.form.onSuccess(review);
  const spec = V.confirmation;
  assert.match(spec.body.text, /installed certificate stays in place/);
  assert.match(spec.body.text, /Maintenance window of this place afterwards[^]*Its own window: Every day, 22:00 to 04:00 Europe\/Vienna, ends the next day/);
  assert.match(spec.body.text, /1 other place/);
  assert.match(spec.body.text, /excludes this new place/);
  assert.doesNotMatch(spec.body.text, /never-display/);
  assert.equal(spec.question.bindingId, 'old');
  assert.equal(spec.question.versionId, 'v2');
  assert.equal(spec.question.action, 'pair');
  const [name, options] = spec.request();
  assert.equal(name, 'switchBinding');
  assert.equal(options.body.reviewToken, 'exact-switch');
  assert.deepEqual(calls, ['certificates', 'previewBindingSwitch']);
  const scoped = fixture('scoped');
  scoped.current.data.teamManaged = true;
  await scoped.run('switch-binding');
  assert.equal(scoped.form, undefined);
});

test('removal previews standing renewal impact and offers a separate review', async () => {
  const V = fixture();
  V.approvals = { need: async q => {
    assert.equal(q.action, 'standing');
    assert.equal(q.certificateId, 'original');
    return { previous: { bindingIds: ['elsewhere'] } };
  } };
  await V.run('remove-binding');
  assert.match(V.confirmation.body.text, /no longer cover this certificate/);
  assert.match(V.confirmation.body.text, /1 other place/);
  assert.equal(typeof V.confirmation.followUp, 'function');
  assert.equal(V.confirmation.request()[0], 'removeBinding');
});

test('explicit delivery after a switch includes every reviewed destination', async () => {
  const V = fixture();
  const [b] = V.current.data.bindings;
  b.switchPending = true;
  V.current.data.bindings.push({ ...b, id: 'also', reviewToken: 'other-review', switchPending: false });
  await V.run('deliver');
  const [name, options] = V.confirmation.request();
  assert.equal(name, 'redeploy');
  assert.equal(options.body.review.bindingSwitch, true);
  assert.equal(options.body.review.versionId, 'v1');
  assert.deepEqual([...options.body.review.bindings], ['original-review', 'other-review']);
});
