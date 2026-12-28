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
    setupGuide: { step: 'targets', steps: {} }, certificates: { certificates: [cert] },
    consumers: { consumers: [consumer] }, consumer, ...overrides,
  };
  const V = {
    views: {}, actions: { register() {} }, app: { session: { user: { role: 'admin' } } }, settingsTitle() {},
    current: { name: '', data: null },
    api: {
      ENDPOINTS: {}, isSample: () => false, keyed() {},
      async call(name, options) {
        calls.push({ name, options });
        return answers[name] || null;
      },
    },
  };
  const context = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test' }, URL, URLSearchParams });
  for (const script of ['ui', 'parts', 'model', 'views-discovery', 'secure-model', 'views-secure', 'views-setup']) {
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
  const result = await consoleViews({ setupGuide: { step: 'platform', steps: {} }, backupStatus }).review();
  assert.match(result, /Last manual backup unconfirmed/);
  assert.match(result, /href="#settings\/backup"/);
  assert.doesNotMatch(result, /Verified backup|Backup recorded|Back up now/);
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
  assert.match(result, /Enroll the computer/);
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
      assert.match(result, /Prepare a scan/);
      assert.doesNotMatch(result, /discovery-run-scan|Run a scan|New Discovery scan|scan_allow_cidrs/);
    }
  }
});

test('Overview explains how to finish manual signing', () => {
  const request = { ...cert, currentVersion: 0, state: 'pending', renewalSource: 'manual' };
  const inventory = { certificates: [request] };
  const { model } = consoleViews();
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

test('First delivery is the start of "Add a certificate" and is done when VERNIMP has seen a certificate in use', async () => {
  const system = { id: 'p/1', name: 'Edge <one>', adapter: 'sample', host: 'edge.example.test', port: 443, environment: 'lab' };
  const answers = {
    adapters: { adapters: [{ type: 'sample', display_name: 'Sample appliance', capabilities: {}, binding_kinds: [] }] },
    connectionProfiles: { connectionProfiles: [system] }, hosts: { hosts: [] }, systemSetups: { systemSetups: [] },
  };
  const goal = async (change) => {
    const view = consoleViews({ ...answers, ...change });
    const text = await view.review();
    assert.deepEqual(view.calls.filter(({ options }) => options?.body), [], 'looking starts nothing');
    return { text, goal: text.match(/setup-goal">([^]*?)<\/p>/)[1].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim() };
  };
  const seen = await goal();
  assert.match(seen.text, /href="#secure\/system\/p%2F1"[^]*Edge &lt;one&gt;[^]*edge\.example\.test/);
  assert.match(seen.text, /href="#secure\/new"[^>]*>Add a system/);
  assert.equal(seen.text.match(/<h1|Which system needs/g)?.length ?? 0, 0, 'the step has the title');
  assert.match(seen.goal, /^Done VERNIMP has seen a certificate in use\./);
  for (const change of [{ verifiedBindings: 0 }, { verifiedBindings: 0, currentVersion: 0, totalBindings: 0 }])
    assert.match((await goal({ certificates: { certificates: [{ ...cert, ...change }] } })).goal, /^Open Done when a system uses a certificate/, JSON.stringify(change));
  assert.match((await goal({ certificates: { certificates: [{ ...cert, verifiedBindings: 0, unprobedBindings: 1 }] } })).goal, /^Done A certificate is installed\./);
  assert.match((await goal({ systemSetups: null })).text, /Could not load your systems/);
});

test('a place asks for the approval of its first delivery only where that approval is enough', () => {
  const { model } = consoleViews();
  const place = (action) => ({ ...binding, deployment: null, firstDelivery: 'automatic', approvalNeeded: true,
    waiting: { key: 'place', state: 'person', action, problem: { code: 'first_delivery_approval', message: 'The server says why.' } } });
  assert.equal(model.bindingLabel(place('approve'))[1], 'Needs you: approve the first delivery');
  assert.equal(model.bindingLabel(place('deliver'))[1], 'First delivery needs you');
  const next = model.nextStep(place('deliver'), consumer);
  assert.deepEqual([next.kind, next.label, next.version, next.note], ['deliver', 'Deliver now', 2, 'The server says why.']);
});

test('a place that a replaced device does not have says so and keeps its action', () => {
  const { model } = consoleViews();
  const held = { ...binding, firstDelivery: 'hold', deployment: null };
  assert.equal(model.bindingLabel(held)[1], 'First delivery on hold');
  const missing = { ...held, notOnNewDevice: true };
  assert.deepEqual([...model.bindingLabel(missing)], ['warning', 'Not on the new device']);
  const next = model.nextStep(missing, { consumer });
  assert.equal(next.label, 'Deliver');
  assert.match(next.note, /did not have this place/);
});

test('after returning, only deliverable test certificates are offered, newest first, with older choices available', async () => {
  const ready = { ...cert, totalBindings: 0, verifiedBindings: 0, notAfter: '2026-03-01T00:00:00Z' };
  const rows = Array.from({ length: 5 }, (_, i) => ({ ...ready, id: 'ready' + i, name: 'Ready ' + i, createdAt: '2025-12-2' + i + 'T00:00:00Z' }));
  const excluded = [
    // Imports are identified on the binding. The inventory flags a restricted
    // imported key and counts the original place, never an 'imported' field.
    { name: 'Restricted import', keyDeliveryRestricted: true, totalBindings: 1 },
    { environment: 'production' }, { deleted: true }, { source: 'scep' }, { source: 'est' }, { source: 'csr' },
    { state: 'expired' }, { state: 'revoked' }, { notAfter: '2025-12-01T00:00:00Z' }, { leakedKeyValid: true },
    { archived: true }, { keyDeliveryRestricted: true }, { keyComputer: { id: 'host' } }, { registrationOnly: true },
    { registrationFor: [{ id: 'p' }] }, { totalBindings: 1 },
  ];
  const certificates = [...rows, ...excluded.map((change, i) => ({ ...ready, ...change, id: 'excluded' + i })),
    ...rows.map((row, i) => ({ ...row, currentVersion: 0, id: 'pending' + i, name: 'Order ' + i }))];
  const text = await consoleViews({ certificates: { certificates } }).review();
  assert.deepEqual([...text.matchAll(/href="#secure\?certificate=([^"]+)"/g)].map((m) => m[1]), rows.map((r) => r.id).reverse());
  assert.match(text, /Use Ready 2[^]*Show 2 more[^]*Use Ready 1/);
  assert.match(text, /Check Order 4[^]*Check Order 2[^]*Show 2 more[^]*Check Order 0/);
  assert.match(text, /Refresh certificates/);
  assert.match(await consoleViews({ certificates: null }).review(), /Could not load <a href="#certificates">Certificates/);
});

test('delivery evidence never overrules expiry, a refusal, another served version or an unresolved incident', async () => {
  for (const [fields, message] of [
    [{ state: 'expired' }, /expired/], [{ state: 'revoked' }, /revoked/],
    [{ trouble: { kind: 'renewal' }, status: { code: 'failed' } }, /review the problem/],
    [{ trouble: { kind: 'not_accepted', code: 'name' } }, /does not cover/],
    [{ environment: 'staging', trouble: { kind: 'not_accepted', code: 'untrusted' } }, /fingerprint matches.*common in staging.*Skip this step/],
    [{ trouble: { kind: 'wrong_served' } }, /another certificate/], [{ trouble: { kind: 'old_served' } }, /another certificate/],
    [{ trouble: { kind: 'renewal' }, seen: 'other' }, /another certificate/],
    [{ status: { code: 'undelivered' }, verifiedBindings: 0 }, /has not been delivered/],
    [{ servedNotAfter: '2025-11-02T10:00:00Z' }, /last seen has expired/],
    [{ verifiedBindings: 0 }, /Delivery is not confirmed/],
  ]) {
    const text = await consoleViews({ certificates: { certificates: [{ ...cert, ...fields }] } }).review();
    assert.match(text, message);
    assert.doesNotMatch(text, /Seen live|VERNIMP has seen a certificate in use/);
  }
});
