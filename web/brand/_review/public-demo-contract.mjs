// Explicit smoke check for a release build. The console's ordinary test discovery is unchanged.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const script = (name) => readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8');

function fixture() {
  const context = vm.createContext({
    window: {}, crypto,
    document: { documentElement: { dataset: { publicDemo: 'true' } } },
    fetch: () => assert.fail('The public demo tried to use the network.'),
  });
  vm.runInContext(script('api'), context, { filename: 'api.js' });
  vm.runInContext(script('sample'), context, { filename: 'sample.js' });
  const { api, sample } = context.window.Vernimp;
  return { api, handler: sample(Date.UTC(2026, 11, 25)).handler };
}

test('public demo transport fails closed before fixture setup and refuses every write after it', async () => {
  const { api, handler } = fixture();
  await assert.rejects(api.call('health'), { sample: true });
  await assert.rejects(api.call('signIn', { body: {} }), { sample: true });
  api.useSample(handler);
  assert.equal((await api.call('certificates')).certificates.length, 4);
  for (const [name, [method]] of Object.entries(api.ENDPOINTS)) {
    if (method !== 'GET') await assert.rejects(api.call(name), { sample: true }, name);
  }
  await assert.rejects(api.call('deployment', { params: { id: 'missing' } }), { status: 404 });
});

test('the fixture offers the read-only viewer no change on any certificate or system', async () => {
  const { api, handler } = fixture();
  api.useSample(handler);
  const get = (name, id) => api.call(name, { params: { id } });
  const allowed = (actions) => Object.entries(actions).filter(([, action]) => action?.allowed).map(([name]) => name);
  const { certificates } = await api.call('certificates');
  for (const { id } of certificates) assert.deepEqual(allowed((await get('certificate', id)).actions), [], id);
  for (const id of ['cns_fw', 'cns_vpn']) {
    const { actions, bindings } = await get('consumer', id);
    assert.deepEqual(allowed(actions), [], id);
    for (const { forceRenew, rollback } of bindings) assert.deepEqual(allowed({ forceRenew, rollback }), [], id);
  }
  const { actions } = await get('deployment', 'dep_vpn2');
  assert.deepEqual(allowed(actions), []);
});

test('the VPN investigation and shop approval agree across the shared sample records', async () => {
  const { api, handler } = fixture();
  api.useSample(handler);
  const get = (name, id) => api.call(name, { params: { id } });
  const delivery = await get('deployment', 'dep_vpn2');
  const [{ systems: [system], versions }, { bindings: [binding] }, job, consumer] = await Promise.all([
    get('certificate', delivery.certificateId), get('consumer', delivery.consumerId),
    get('job', delivery.jobId), get('system', delivery.consumerId),
  ]);
  const [endpoint] = delivery.endpoints;
  const { evidence } = delivery.failure;
  assert.equal(delivery.state, 'needs_attention');
  assert.equal(endpoint.fingerprintMatch, false);
  assert.equal(evidence.endpoint, `${endpoint.host}:${endpoint.port}`);
  assert.equal(evidence.expectedFingerprint, endpoint.configuredFingerprint);
  assert.equal(evidence.expectedFingerprint, versions[0].fingerprint);
  assert.equal(evidence.servedFingerprint, endpoint.servedFingerprint);
  assert.equal(evidence.servedFingerprint, versions[1].fingerprint);
  assert.equal(binding.deployment.id, delivery.id);
  assert.equal(job.subjectId, delivery.id);
  assert.equal(job.cause.evidence.servedFingerprint, endpoint.servedFingerprint);
  assert.equal(system.id, consumer.id);
  assert.equal(consumer.places[0].servedVersion, versions[1].number);
  const search = await api.call('search', { params: { q: endpoint.servedFingerprint.slice(0, 12) } });
  assert.equal(search.groups[0].results[0].version.id, versions[1].id);

  const shop = await get('certificate', 'crt_prod');
  const { approvals } = await get('approvals');
  const { caProfiles } = await get('caProfiles');
  const standing = approvals.find((approval) => approval.kind === 'standing');
  const consumed = approvals.find((approval) => approval.state === 'used');
  assert.equal(shop.caProfileId, standing.caProfileId);
  assert.equal(shop.renewal, 'renew');
  assert.ok(Date.parse(standing.expiresAt) > Date.parse(shop.renewalStartsAt));
  assert.equal(caProfiles.find((ca) => ca.id === shop.caProfileId).environment, shop.environment);
  assert.equal((await get('job', consumed.usedBy)).subjectId, shop.id);
});
