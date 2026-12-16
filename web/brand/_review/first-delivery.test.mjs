import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const cert = {
  id: 'cert', name: 'Test certificate', environment: 'lab', state: 'valid',
  currentVersion: 2, totalBindings: 1, verifiedBindings: 1,
};
const endpoint = {
  bindingId: 'site', host: 'service.example.test', port: 443, sni: 'service.example.test',
  configuredFingerprint: 'a'.repeat(64), configuredReadAt: '2026-01-01T10:00:00Z',
  servedFingerprint: 'a'.repeat(64), checkedAt: '2026-01-01T10:01:00Z',
  fingerprintMatch: true, nameMatch: true, chainResult: 'trusted',
};
const delivery = {
  id: 'delivery', certificateId: cert.id, consumerId: 'web', versionNumber: 2, versionId: 'v2',
  versionFingerprint: endpoint.servedFingerprint, mode: 'deploy', state: 'succeeded', stage: 'verified',
  verifiedAt: endpoint.checkedAt, endpoints: [endpoint], bindings: [{ bindingId: 'site', state: 'verified', verifiable: true }],
};
const binding = {
  id: 'site', certificateId: cert.id, label: 'Site', deployment: delivery, verification: 'probe',
  versions: [{ id: 'v2', number: 2, fingerprint: endpoint.servedFingerprint }], endpoints: [endpoint],
};
const consumer = { id: 'web', name: 'Web server', environment: 'lab', bindings: [binding] };

function consoleViews(overrides = {}) {
  const calls = [];
  const answers = {
    setupGuide: { step: 'review', steps: {} }, certificates: { certificates: [cert] },
    consumers: { consumers: [consumer] }, consumer, ...overrides,
  };
  const V = {
    views: {}, actions: { register() {} }, app: { session: { user: { role: 'admin' } } }, settingsTitle() {},
    api: {
      ENDPOINTS: {}, isSample: () => false, keyed() {},
      async call(name, options) {
        calls.push({ name, options });
        return answers[name] || null;
      },
    },
  };
  const context = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test' }, URL });
  for (const script of ['ui', 'model', 'views-discovery', 'views-setup']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), context);
  }
  V.ui.clock.now = () => Date.parse('2026-01-02T10:00:00Z');
  const guide = V.views['settings-setup'];
  return { model: V.model, calls, review: async () => guide.render(await guide.load()).text };
}

test('setup directs the administrator to reconcile an unconfirmed manual backup before creating another', async () => {
  const backupStatus = {
    manualBackup: { state: 'ready', lastResult: { outcome: 'unconfirmed' } },
    lastBackup: { authenticated: true, createdAt: '2026-01-02T09:00:00Z' },
  };
  for (const step of ['platform', 'review']) {
    const view = consoleViews({ setupGuide: { step, steps: {} }, backupStatus });
    const result = await view.review();
    assert.match(result, /Last manual backup unconfirmed/);
    assert.match(result, /href="#settings\/backup"/);
    assert.doesNotMatch(result, /Verified backup|Backup recorded|Back up now/);
  }
});

test('Targets describes installed services and their proof before a connection is created', async () => {
  const setupGuide = { step: 'targets', steps: {} };
  const adapters = { adapters: [
    { type: 'sample', display_name: 'Sample appliance', capabilities: {}, binding_kinds: [
      { kind: 'service', description: 'Admin <TLS>', affects_control_channel: true, endpoint_from_target: true },
      { kind: 'back-end', description: 'Storage', read_back_only: true },
      { kind: 'site', description: 'Web listener', public_endpoint: true },
    ] },
    { type: 'pull', display_name: 'Enrolled server', capabilities: { async_external_actor: true }, binding_kinds: [
      { kind: 'files', description: 'File copy', endpoint_optional: true },
    ] },
  ] };
  const view = consoleViews({ setupGuide, adapters });
  const result = await view.review();
  assert.match(result, /Find a supported service/);
  assert.match(result, /Admin &lt;TLS&gt;/);
  assert.match(result, /management connection/);
  assert.match(result, /Target supplies the endpoint/);
  assert.match(result, /Configuration only/);
  assert.match(result, /public endpoint/);
  assert.match(result, /Without an endpoint/);
  assert.match(result, /Enroll the host/);
  assert.equal(view.calls.some(({ options }) => options?.body), false);
  assert.match(await consoleViews({ setupGuide }).review(), /Could not load supported services/);
  assert.match(await consoleViews({ setupGuide, adapters: { adapters: [] } }).review(), /No delivery adapters/);
});

test('Targets checks scan approval before offering a run and keeps saved jobs editable', async () => {
  const setupGuide = { step: 'targets', steps: {} };
  const discoveryScanJobs = { items: [{ id: 'saved', name: 'Saved job' }] };
  for (const discoverySources of [null, { scanAllowlist: [] }, { scanAllowlist: ['127.0.0.1/32'] }]) {
    const view = consoleViews({ setupGuide, discoveryScanJobs, discoverySources });
    const result = await view.review();
    assert.ok(view.calls.some(({ name }) => name === 'discoverySources'));
    assert.ok(view.calls.every(({ options }) => !options?.body));
    assert.match(result, /data-setup-list="scans"[^>]*>.*data-action="discovery-edit-scan" data-id=""/s);
    assert.match(result, /data-action="discovery-edit-scan" data-id="saved"/);
    if (discoverySources?.scanAllowlist.length) {
      assert.match(result, /data-action="discovery-run-scan"/);
      assert.match(result, /New Discovery scan/);
    } else {
      assert.match(result, discoverySources ? /Scans are blocked/ : /Could not check the approved network ranges/);
      assert.match(result, /Prepare scan job/);
      assert.doesNotMatch(result, /discovery-run-scan|Run a scan|New Discovery scan|scan_allow_cidrs/);
    }
  }
});

test('Overview and setup explain how to finish manual signing without starting an order', async () => {
  const request = { ...cert, currentVersion: 0, state: 'pending', renewalSource: 'manual' };
  const inventory = { certificates: [request] };
  const { model, review } = consoleViews({ certificates: inventory });
  const result = await review();
  assert.match(result, /upload the signed certificate and issuer chain/);
  assert.doesNotMatch(result, /before issuing|An order can start/);
  const step = model.setupSteps({ ...inventory, caProfiles: [{ source: 'manual' }], dnsProfiles: [],
    connectionProfiles: [], consumers: [consumer], deployments: [] }).steps.find((s) => s.key === 'issue');
  assert.equal(step.label, 'Upload the signed certificate');
  assert.equal(step.done, false);
  assert.equal(model.setupDelivery({ ...cert, renewalSource: 'manual' }, delivery).ready, true);
});

test('Overview follows the selected certificate source and requires a delivery to a current binding', () => {
  const { model } = consoleViews();
  const setup = (fields, extra = []) => model.setupSteps({
    caProfiles: [{ id: 'public', source: 'acme' }, { id: 'internal', source: 'adcs' }],
    dnsProfiles: [], connectionProfiles: [{}], consumers: [consumer], deployments: [delivery],
    certificates: [{ ...cert, caProfileId: 'public', bindingIds: ['site'], ...fields }, ...extra],
  });
  assert.equal(setup({}).next.key, 'dns');
  assert.equal(setup({ acmePreauthorizedOnly: true }).done, true);
  assert.equal(setup({ caProfileId: 'internal' }).done, true);
  assert.equal(setup({ acmePreauthorizedOnly: true }, [{ ...cert, id: 'public2', caProfileId: 'public' }]).next.key, 'dns');
  assert.equal(setup({ caProfileId: 'internal', bindingIds: ['other'] }).next.key, 'deliver');
});

test('manual signing without a CA profile does not create fictitious setup prerequisites', () => {
  const { model } = consoleViews();
  const setup = model.setupSteps({ certificates: [{ ...cert, currentVersion: 0, verifiedBindings: 0, renewalSource: 'manual' }],
    caProfiles: [], dnsProfiles: [], connectionProfiles: [{}], consumers: [consumer], deployments: [] });
  assert.equal(setup.next.key, 'issue');
  assert.equal(setup.established, false);
  assert.ok(!setup.steps.some(s => s.key === 'ca' || s.key === 'dns'));
});

test('Overview requires live proof for the current version and ignores superseded work', () => {
  const { model } = consoleViews();
  const step = (...deployments) => model.setupSteps({
    caProfiles: [], dnsProfiles: [], connectionProfiles: [], certificates: [cert], consumers: [consumer], deployments,
  }).steps.find((s) => s.key === 'deliver');
  assert.equal(step(delivery).done, true);
  assert.equal(step({ ...delivery, consumerId: 'target/other' }).href, '#consumers/target%2Fother');
  for (const change of [
    { mode: 'import' }, { state: 'failed' }, { state: 'rolled_back' }, { stage: 'bound' },
    { verifiedAt: null }, { versionNumber: 1 }, { supersededBy: 'other' }, { endpoints: [] },
    { bindings: [{ ...delivery.bindings[0], verifiable: false }] },
    { bindings: [{ ...delivery.bindings[0], supersededBy: 'other' }] },
    { rollbackEndpoints: [endpoint] },
  ]) {
    const result = step({ ...delivery, ...change }, delivery);
    assert.equal(result.done, false, JSON.stringify(change));
    assert.equal(result.href, '#consumers/web');
  }
  for (const change of [{ state: 'revoked' }, { state: 'expired' }, { verifiedBindings: 0 }]) {
    assert.equal(model.setupDelivery({ ...cert, ...change }, delivery).ready, false);
  }
});

test('every configured listener needs a current fingerprint, independently of name and trust', () => {
  const { model } = consoleViews();
  const result = (change) => model.setupDelivery(cert, delivery, { ...binding, endpoints: [endpoint, { ...endpoint, port: 8443, ...change }] });
  for (const change of [
    { sni: '' }, { checkedAt: null }, { checkedAt: '2025-12-30T00:00:00Z' }, { error: 'unreachable' },
    { fingerprintMatch: false }, { servedFingerprint: 'b'.repeat(64) }, { configuredFingerprint: 'b'.repeat(64) },
  ]) assert.equal(result(change).ready, false, JSON.stringify(change));
  for (const change of [{ nameMatch: false }, { chainResult: 'untrusted' }, { chainResult: null }]) {
    assert.equal(result(change).matched, true);
    assert.equal(result(change).ready, false);
  }
  assert.equal(result({}).ready, true);
  assert.match(result({ checkedAt: '2026-01-01T10:00:00Z' }).note, /last 24 hours/);
  assert.match(result({ checkedAt: '2026-01-02T10:01:00Z' }).note, /last 24 hours/);
  assert.equal(model.setupDelivery(cert, delivery, { ...binding, versions: [] }).ready, false);
});

test('guide links a lab pair to binding review and displays endpoint evidence without starting work', async () => {
  const initial = consoleViews({ consumer: { ...consumer, bindings: [] } });
  assert.match(await initial.review(), /href="#consumers\/web\/bind\?certificate=cert"/);
  const live = consoleViews();
  const markup = await live.review();
  assert.match(markup, /Verified live/);
  assert.match(markup, /data-setup-list="delivery" aria-live="polite"/);
  assert.match(markup, /service\.example\.test:443/);
  assert.match(markup, /Intended leaf.*Configured leaf.*Served leaf.*trusted/s);
  assert.match(markup, /href="#deployments\/delivery"/);
  for (const { name, options } of [...initial.calls, ...live.calls]) {
    assert.equal(options?.body, undefined);
    assert.doesNotMatch(name, /probe|issue$|deploy|pair|save/i);
  }
});

test('guide does not infer a production selection, a missing consumer or a live match from saved settings', async () => {
  const production = consoleViews({
    certificates: { certificates: [{ ...cert, environment: 'production' }] },
    consumers: { consumers: [{ ...consumer, environment: 'production' }] },
  });
  assert.match(await production.review(), /define a test certificate/i);
  assert.equal(production.calls.some((c) => c.name === 'consumer'), false);
  for (const missing of [null, { ...consumer, environment: 'production' }, { ...consumer, id: 'another' }]) {
    const markup = await consoleViews({ consumer: missing }).review();
    assert.match(markup, /could not be confirmed/);
    assert.doesNotMatch(markup, /Verified live|Review a new binding/);
  }
  const stopped = await consoleViews({ consumer: { ...consumer, paused: true } }).review();
  assert.match(stopped, /consumer is paused/);
  assert.doesNotMatch(stopped, /Verified live/);
  const missingEvidence = await consoleViews({ consumer: { ...consumer, bindings: [{ ...binding, endpoints: null, versions: null }] } }).review();
  assert.match(missingEvidence, /Verification pending/);
  assert.doesNotMatch(missingEvidence, /Verified live/);
  const added = await consoleViews({ consumer: { ...consumer, bindings: [{ ...binding, id: 'added', endpoints: [] }] } }).review();
  assert.match(added, /Verification pending/);
  assert.doesNotMatch(added, /Verified live|Last recorded stage was verified|href="#deployments\/delivery"/);
});
