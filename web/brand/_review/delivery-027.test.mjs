// The delivery findings of the 0.1.27 operator run, in the page scripts: Allow delivery says that waiting
// versions can start at once, a certificate store is never described as selected or checked live, a
// store binding is described as it is before, during and after a delivery, and the pair approval names
// the host by the name the page already has, never by a guess or an id.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function consoleFor(role, scripts, { hash = '' } = {}) {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {} }, api: { isSample: () => false, keyed: () => ({}), ApiError: class ApiError extends Error {} },
    actions: { register: (key, fn) => handlers.set(key, fn), run: (key, el) => handlers.get(key)?.(el) },
    app: { session: { user: { role } }, reload() {} }, settingsTitle: () => '', confirm: { note: () => '' }, toasts: [],
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test', hash }, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'tables', ...scripts]) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
    if (script === 'ui') V.ui.toast = (text) => V.toasts.push(text);
  }
  return V;
}

const fp = (c) => c.repeat(64);
const worker = (mode, extra = {}) => ({ id: 'h1', hostname: 'app01.unassigned.test', state: 'active', mode, environment: 'lab', connection_profile_id: 'p', ...extra });

// ---- Allow delivery… -----------------------------------------------------------------------------
function allowDeliveryText(data) {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-hosts']);
  let spec;
  V.approvals = { perform: (s) => { spec = s; return Promise.resolve(); } };
  V.current.data = data;
  V.actions.run('host-mode', { dataset: { id: 'h1', mode: 'deliver' } });
  assert.ok(spec, 'the dialog opened');
  return { spec, body: spec.body.text.replace(/\s+/g, ' ') };
}

test('Allow delivery says that a waiting version can start at once, from every page that offers it', () => {
  const contexts = {
    'host page': { host: worker('inspect') },
    'host list': { hosts: [worker('inspect')] },
    'consumer page': { worker: worker('inspect') },
    'certificate page': { rows: [{ consumer: { worker: worker('inspect') } }] },
    'request page': { admin: { machine: worker('inspect') } },
  };
  for (const [where, data] of Object.entries(contexts)) {
    const { spec, body } = allowDeliveryText(data);
    assert.equal(spec.heading, 'Allow delivery to app01.unassigned.test', where);
    assert.match(body, /can start delivering right away<\/strong>, without another Deliver step\./, where);
    assert.match(body, /Today app01\.unassigned\.test only reads\./, where);
    // No promise that it will be delivered, and no suggestion that this approves a production delivery.
    assert.doesNotMatch(body, /will be delivered|is delivered now|guarantee/i, where);
    assert.match(body, /This does not approve any delivery\. A production delivery still needs its own matching approval\./, where);
    assert.deepEqual(JSON.parse(JSON.stringify(spec.question)), { action: 'enable_worker_delivery', workerHostId: 'h1' }, where);
    assert.match(spec.done, /may already be on its way/, where);
    assert.doesNotMatch(spec.done, /has been delivered|was delivered/, where);
  }
});

test('the certificate page says that allowing delivery can start the ready version, without promising it', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-certs'], { hash: '#certificates/cert' });
  V.connections = { identitySummary: () => '' };
  V.monitor = { versionTrust: () => '' };
  V.approvals = { certificatePanel: () => '', awaitingRenewal: () => false, pendingRenewal: () => false };
  V.templates = { certificateTemplateDetail: () => '' };
  const versions = [{ id: 'v1', number: 1, notAfter: '2030-01-01T00:00:00Z', fingerprint: fp('a') }];
  const binding = { id: 'site', kind: 'iis', label: 'Site', certificateId: 'cert', versions, deployment: null, endpoints: [{ bindingId: 'site', host: 'app01.unassigned.test', port: 443 }] };
  const consumer = { id: 'web', name: 'app01', adapterType: 'hostagent', capabilities: [], worker: worker('inspect'), bindings: [binding] };
  const data = { id: 'cert', name: 'App', names: ['app01.unassigned.test'], dnsProfiles: [], actions: { issue: { allowed: true } }, currentVersion: 1, versions,
    state: 'valid', environment: 'lab', rows: [{ binding, consumer, next: V.model.nextStep(binding) }] };
  V.current.data = data;
  const page = V.views.certificate.render(data).text.replace(/\s+/g, ' ');
  assert.match(page, /Version 1 is ready, but app01\.unassigned\.test is in inspect-only mode\. Once delivery is allowed on the host, this version can start delivering right away\./);
  assert.doesNotMatch(page, /Allow delivery on the host before delivering/);
});

test('a delivery stays readable without job details and restores actions only after a successful reload', async () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-teams', 'views-ops']);
  const available = { allowed: true };
  const answers = {
    deployment: { id: 'd', certificateId: 'cert', certificateName: 'Portal', consumerId: 'web', consumerName: 'App',
      jobId: 'j', mode: 'deploy', state: 'needs_attention', stage: 'issued', versionNumber: 1,
      bindings: [{ bindingId: 'site', binding: 'Portal login', state: 'binding', kind: 'app' }], endpoints: [],
      observations: [{ host: 'login.example.test', port: 443, fingerprintMatch: false, chainResult: 'trusted' }],
      actions: { stop: available, checkUpload: available } },
    certificate: { versions: [] }, consumer: { id: 'web', adapterType: 'cloud' },
    adapters: { adapters: [{ type: 'cloud', capabilities: { verification_propagation_delay_ns: 1 } }] },
    job: { id: 'j', state: 'needs_attention' },
  };
  let status = 500;
  V.api.call = async (name) => {
    assert.ok(Object.hasOwn(answers, name), name);
    if (name === 'job' && status) throw Object.assign(new V.api.ApiError('raw error'), { status });
    return answers[name];
  };
  const view = V.views.deployment;
  const page = async () => view.render(await view.load({ id: 'd' })).text;
  const history = await page();
  assert.match(history, /Job details are unavailable/);
  assert.match(history, /Portal login/);
  assert.match(history, /login\.example\.test:443/);
  assert.match(history, /data-action="reload-view"/);
  assert.doesNotMatch(history, /#jobs\/j|raw error|retry-delivery|retire-delivery|rollback-delivery|stop-delivery|check-parked-upload/);
  for (status of [401, 403, 404, 409, 503]) await assert.rejects(page, (err) => err.status === status);
  status = 0;
  const restored = await page();
  assert.match(restored, /#jobs\/j/);
  assert.match(restored, /data-action="stop-delivery"/);
  assert.doesNotMatch(restored, /Job details are unavailable/);
});

// ---- a delivery to a certificate store ------------------------------------------------------------
function deploymentPage(places, { state = 'succeeded', stage = 'bound', observations = [] } = {}) {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-ops'], { hash: '#deployments/d' });
  const d = { id: 'd', certificateId: 'cert', certificateName: 'App', consumerId: 'web', consumerName: 'app01', versionNumber: 1, versionFingerprint: fp('a'),
    mode: 'deploy', state, stage, objectName: 'vernimp-app-1', jobId: 'j', issuedAt: '2026-12-14T00:00:00Z', stagedAt: '2026-12-14T00:00:01Z',
    importedAt: stage === 'staged' ? null : '2026-12-14T00:00:02Z', boundAt: stage === 'bound' ? '2026-12-14T00:00:03Z' : null, verifiedAt: null,
    updatedAt: '2026-12-14T00:00:03Z', endpoints: [], rollbackEndpoints: [], observations, bindings: places, actions: {}, versions: [] };
  V.current.data = d;
  return { V, page: V.views.deployment.render(d).text.replace(/\s+/g, ' '), list: V.views.deployments.render({ deployments: [d] }).text.replace(/\s+/g, ' ') };
}
const storePlace = { bindingId: 'store', binding: 'windows_store', kind: 'windows_store', params: {}, state: 'bound', verifiable: false, readBackOnly: true,
  configuredFingerprint: fp('a'), previous: [], replaces: '' };
const sitePlace = { bindingId: 'site', binding: 'Default Web Site:443', kind: 'iis', params: {}, state: 'bound', verifiable: true, previous: [], replaces: 'old' };

test('a verified listener keeps its own completed check beside a read-back-only selection', () => {
  const signing = { ...storePlace, kind: 'signing', bindingId: 'sp', binding: 'SP signing' };
  const portal = { ...sitePlace, kind: 'portal', binding: 'Portal', state: 'verified' };
  const { V } = deploymentPage([signing, portal]);
  const d = V.current.data;
  d.endpoints = [{ bindingId: portal.bindingId, host: 'portal.example.test', port: 443, checkedAt: '2026-12-14T00:00:04Z',
    servedFingerprint: fp('a'), fingerprintMatch: true, nameMatch: true, chainResult: 'trusted' }];
  const page = V.views.deployment.render(d).text;
  assert.equal(V.model.deliveryLabel(d, portal)[1], 'Verified');
  assert.equal(V.model.stages(d, portal).at(-1).state, 'done');
  assert.equal(V.model.stages(d, portal).at(-1).at, null);
  assert.equal(V.model.stages(d, signing).at(-1).state, 'noendpoint');
  assert.equal(V.model.stages(d).at(-1).state, 'pending');
  assert.equal(page.match(/Verification recorded/g)?.length, 1);
  assert.match(page, /API read-back only/);
  assert.match(page, /1 of 1 endpoint checked live/);
  assert.equal(V.model.stages(d, { ...portal, state: 'bound' }).at(-1).state, 'pending');
});

test('a listener check can precede the final management binding, but not its own read-back', () => {
  const portal = { ...sitePlace, kind: 'portal', binding: 'Portal', state: 'verified' };
  const control = { ...portal, bindingId: 'admin', binding: 'Admin', controlChannel: true };
  const { V } = deploymentPage([portal, control]);
  const d = V.current.data;
  const endpoint = { bindingId: portal.bindingId, host: 'portal.example.test', port: 443,
    checkedAt: '2026-12-14T00:00:02.500Z', configuredReadAt: '2026-12-14T00:00:02.100Z',
    configuredFingerprint: fp('a'), servedFingerprint: fp('a'), fingerprintMatch: true, nameMatch: true, chainResult: 'trusted' };
  const result = () => V.pieces.endpointBlock(endpoint, d).text;
  assert.match(result(), /Serves version 1/);
  assert.doesNotMatch(result(), /Prior check only/);
  endpoint.configuredReadAt = '2026-12-14T00:00:02.800Z';
  assert.match(result(), /Prior check only/);
  assert.doesNotMatch(result(), /Serves version 1/);
});

test('a delivery to a certificate store promises no selection, no target API and no live check', () => {
  const { page, list } = deploymentPage([storePlace]);
  assert.match(page, /Version 1, Install in the certificate store/);
  assert.match(list, /Install in the certificate store/);
  assert.match(page, /Windows Certificate Store \(Local Computer → Personal\)/, 'the place is named, not its kind');
  assert.match(page, /Installed and read back/);
  assert.match(page, /Installed with its private key and read back on the host\. No service was changed\./);
  assert.match(page, /No live check for a certificate store/);
  assert.match(page, /A certificate store has no live check\. The agent reads the store back on the host instead\./);
  assert.match(page, /Installed \(read-back only\)/);
  for (const promise of [/Deliver and select/, /Selected in/, /windows_store/, /confirms the selection through the target API/, /checked live after the certificate is selected/,
    /Replaced nothing/, /API read-back only/, />Verified</])
    assert.doesNotMatch(page, promise, String(promise));
});

test('a delivery to a store and a service keeps both descriptions apart', () => {
  const { page, list } = deploymentPage([storePlace, sitePlace]);
  assert.match(page, /Deliver and select \(certificate store: install only\)/);
  assert.match(list, /Deliver and select \(certificate store: install only\)/);
  // The service is selected and checked live; the store is installed and read back.
  assert.match(page, /Selected in <code>Default Web Site:443<\/code>/);
  assert.match(page, /Installed with its private key and read back on the host/);
  assert.match(page, /Endpoints are checked live after the certificate is selected\. A certificate store has no live check\./);
  const { page: services } = deploymentPage([sitePlace]);
  assert.match(services, /Version 1, Deliver and select/);
  assert.doesNotMatch(services, /certificate store/i);
});

test('a store delivery in progress is in progress, not installed', () => {
  const { page } = deploymentPage([{ ...storePlace, state: 'importing', configuredFingerprint: undefined }], { state: 'running', stage: 'staged' });
  assert.match(page, /In progress/);
  assert.doesNotMatch(page, /Installed \(read-back only\)|Installed with its private key/);
});

// ---- the store binding on the certificate page, before, during and after ------------------------------
function storeSummary(deployments, currentVersion = 2) {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-certs'], { hash: '#certificates/cert' });
  V.connections = { identitySummary: () => '' };
  V.monitor = { versionTrust: () => '' };
  V.approvals = { certificatePanel: () => '', awaitingRenewal: () => false, pendingRenewal: () => false };
  V.templates = { certificateTemplateDetail: () => '' };
  const versions = [{ id: 'v2', number: 2, notAfter: '2030-01-01T00:00:00Z', fingerprint: fp('b') }, { id: 'v1', number: 1, notAfter: '2029-01-01T00:00:00Z', fingerprint: fp('a') }];
  const bindings = deployments.map((deployment, i) => ({ id: `store${i}`, kind: 'windows_store', label: 'Store', certificateId: 'cert', versions, endpoints: [], params: {},
    deployment: deployment && { id: `d${i}`, mode: 'deploy', stage: 'bound', bindings: [{ bindingId: `store${i}`, state: 'bound' }], endpoints: [], ...deployment } }));
  const consumers = bindings.map((b, i) => ({ id: `web${i}`, name: `app0${i}`, adapterType: 'hostagent', capabilities: [], worker: worker('deliver', { id: `h${i}` }), bindings: [b] }));
  const data = { id: 'cert', name: 'App', names: ['app01.unassigned.test'], dnsProfiles: [], actions: { issue: { allowed: true } }, currentVersion, versions, state: 'valid',
    environment: 'lab', rows: bindings.map((binding, i) => ({ binding, consumer: consumers[i], next: V.model.nextStep(binding) })) };
  V.current.data = data;
  return { V, page: V.views.certificate.render(data).text.replace(/\s+/g, ' '), bindings };
}

test('a store binding reads as never delivered, delivering, on an older version or installed, and a mix keeps each', () => {
  assert.match(storeSummary([null]).page, /1 store binding · 1 not delivered yet/);
  const running = storeSummary([{ state: 'running', stage: 'staged', versionNumber: 2 }]);
  assert.match(running.page, /1 store binding · 1 delivering/);
  assert.match(storeSummary([{ state: 'succeeded', versionNumber: 1 }]).page, /1 store binding · 1 on an older version/);
  assert.match(storeSummary([{ state: 'succeeded', versionNumber: 2 }]).page, /1 store binding · installed \(read-back only, no live check\)/);
  const mixed = storeSummary([{ state: 'succeeded', versionNumber: 2 }, { state: 'running', stage: 'staged', versionNumber: 2 }, null]).page;
  for (const consumer of ['app00', 'app01', 'app02']) assert.match(mixed, new RegExp(consumer));
  assert.match(mixed, /1 store binding · installed \(read-back only, no live check\)/);
  assert.match(mixed, /1 store binding · 1 delivering/);
  assert.match(mixed, /1 store binding · 1 not delivered yet/);
});

test('the store binding detail says installing while a delivery runs, and no installed key before', () => {
  const identity = (deployment) => storeSummary([deployment]).page;
  assert.match(identity(null), /Not installed yet · changes no service/);
  assert.match(identity({ state: 'running', stage: 'staged', versionNumber: 2 }), /Installing · changes no service/);
  assert.match(identity({ state: 'succeeded', versionNumber: 2 }), /Private key installed · no service changed/);
});

// ---- the pair approval names the host ------------------------------------------------------------
test('the pair approval names the host by the name the page has, only for exactly that host', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'approvals', 'views-certs']);
  let spec;
  V.approvals.perform = (s) => { spec = s; return Promise.resolve(); };
  V.api.call = async (name) => (name === 'approvals' ? { approvals: [] } : {});
  V.approvals.standingOf = () => [];
  const certificate = { id: 'cert', name: 'app01.unassigned.test', environment: 'lab' };
  const consumer = { id: 'web', name: 'app01.unassigned.test', environment: 'lab' };
  return V.certificateActions.pairBinding(certificate, consumer, 'Windows Certificate Store (Local Computer → Personal)',
    { certificateId: 'cert', kind: 'windows_store', params: {}, endpoints: [] }, { host: { id: 'h1', hostname: 'app01.unassigned.test' } }).then(() => {
    const need = { named: [{ type: 'certificate', id: 'cert' }, { type: 'consumer', id: 'web' }, { type: 'worker_host', id: 'h1' }], productionObjects: [] };
    const named = V.approvals.objectsOf(need, spec.subjects, new Map());
    const host = named.find((o) => o.type === 'worker_host');
    assert.equal(host.name, 'app01.unassigned.test');
    assert.equal(host.unnamed, false);
    // Another host than the one the page knows is not given that name, and its id is not shown as a name.
    const other = V.approvals.objectsOf({ named: [{ type: 'worker_host', id: 'h9' }] }, spec.subjects, new Map()).find((o) => o.type === 'worker_host');
    assert.notEqual(other.name, 'app01.unassigned.test');
    assert.doesNotMatch(other.name, /h9/);
    assert.equal(other.unnamed, true);
    // With the server's host list the name comes from there.
    const listed = V.approvals.objectsOf({ named: [{ type: 'worker_host', id: 'h9' }] }, [], new Map([['worker_host:h9', { name: 'db01.example.test' }]]))[0];
    assert.equal(listed.name, 'db01.example.test');
    assert.equal(listed.unnamed, false);
  });
});

test('a pairing without a known host adds no host subject', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'approvals', 'views-certs']);
  let spec;
  V.approvals.perform = (s) => { spec = s; return Promise.resolve(); };
  V.api.call = async () => ({ approvals: [] });
  V.approvals.standingOf = () => [];
  return V.certificateActions.pairBinding({ id: 'c', name: 'C' }, { id: 'k', name: 'K' }, 'Place', { endpoints: [] }).then(() => {
    assert.ok(!spec.subjects.some((s) => s.type === 'worker_host'));
  });
});
test('read-back-only selections keep historical listener checks separate from current proof', () => {
  const signing = { ...sitePlace, kind: 'signing', binding: 'SP signing', readBackOnly: true, verifiable: false, configuredFingerprint: fp('a') };
  const observations = [{ bindingId: 'site', host: 'portal.example.test', port: 443, fingerprintMatch: true, servedFingerprint: fp('a'), chainResult: 'trusted' }];
  const { V, page } = deploymentPage([signing], { observations });
  assert.match(page, /Bound, API read-back only/);
  assert.match(page, /Historical check only/);
  assert.doesNotMatch(page, /Verification recorded|Installed \(read-back only\)|>Verified</);
  assert.match(deploymentPage([signing]).page, /A TLS check cannot confirm this selection/);
  const versions = [{ id: 'v', number: 1, fingerprint: fp('a') }];
  const deployment = { mode: 'deploy', stage: 'bound', state: 'succeeded', bindings: [signing], certificateId: 'cert', versionId: 'v', versionNumber: 1, versionFingerprint: fp('a') };
  const binding = { id: 'site', kind: signing.kind, verification: 'none', endpoints: [], certificateId: 'cert', versions, deployment };
  assert.equal(V.model.bindingLabel(binding)[1], 'Bound, API read-back only');
  assert.match(V.model.nextStep(binding).note, /read the selection back/);
  const result = V.model.setupDelivery({ id: 'cert', currentVersion: 1 }, deployment, binding);
  assert.equal(result.ready, false);
  assert.equal(result.readBackOnly, true);
});

test('the consumer shows inactive addresses separately without an edit or probe action', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-certs']);
  const kind = { kind: 'signing', description: 'Signing certificate', read_back_only: true, params: ['entry'] };
  const manifest = { binding_kinds: [kind], capabilities: {} };
  const binding = { id: 'b', label: kind.description, kind: kind.kind, params: { entry: 'sp' }, certificateId: 'cert', certificateName: 'Example',
    endpoints: [], inactiveEndpoints: [{ host: 'portal.example.test', port: 443, sni: 'vpn.example.test' }], verification: 'none', versions: [] };
  const page = V.views.consumer.render({ id: 'consumer', adapter: 'Test device', environment: 'lab', name: 'Lab', manifest, capabilities: [], bindings: [binding] }).text;
  assert.match(page, /Inactive TLS endpoints \(1\)/);
  assert.match(page, /portal.example.test:443/);
  assert.match(page, /SNI vpn.example.test/);
  assert.doesNotMatch(page, /probe-binding|edit-endpoints|Store bindings|Windows Certificate Store/);
});
