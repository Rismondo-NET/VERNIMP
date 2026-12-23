// Operator workflows end to end in the page scripts: inspect only stops delivery and offers the way
// out, the Windows store is read back and never "verified", a request keeps what was asked for,
// approvals name hosts by name and fail closed, and deterministic host answers offer no Retry.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const plain = (value) => JSON.parse(JSON.stringify(value));

function consoleFor(role, scripts, { hash = '' } = {}) {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {} }, api: { isSample: () => false, keyed: () => ({}), ApiError: class ApiError extends Error {} },
    actions: { register: (key, fn) => handlers.set(key, fn), run: (key, el) => handlers.get(key)?.(el) },
    app: { session: { user: { role } }, reload() {} }, settingsTitle: () => '',
    confirm: { note: () => '' }, handlers, toasts: [],
  };
  const location = { origin: 'https://console.example.test', hash };
  const ctx = vm.createContext({ window: { Vernimp: V }, location, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'tables', ...scripts]) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
    if (script !== 'ui') continue;
    V.ui.openModal = (markup) => { V.modal = markup.text; };
    V.ui.closeModal = () => { V.modal = null; };
    V.ui.$ = (selector) => V.nodes?.[selector] || null;
    V.ui.toast = (text, options) => V.toasts.push([text, options?.tone || 'info']);
  }
  return { V, location };
}

const host = (mode, extra = {}) => ({ id: 'h1', hostname: 'web01.example.test', state: 'active', mode, connection_profile_id: 'p', ...extra });
const versions = [{ number: 1, notAfter: '2030-01-01T00:00:00Z', fingerprint: 'ab'.repeat(32) }];

test('server errors read as sentences without transport prefixes, and an unknown outcome stays distinct', () => {
  const { V } = consoleFor('admin', ['forms']);
  assert.equal(V.forms.plain('conflict: consumer "Web" is still in use'), 'Consumer "Web" is still in use.');
  assert.equal(V.forms.plain('invalid request: bad request: port must be a number.'), 'Port must be a number.');
  assert.equal(V.forms.plain(''), '');
  const conflict = V.forms.explain(Object.assign(new Error('conflict: the name is taken'), { status: 409 }));
  const text = typeof conflict === 'string' ? conflict : conflict.text;
  assert.doesNotMatch(text, /conflict:/);
  assert.match(text, /The name is taken\./);
  const silent = V.forms.explain(Object.assign(new Error(''), { status: 500 }));
  assert.match(typeof silent === 'string' ? silent : silent.text, /gave no reason|without a reason/);
  const limited = V.forms.explain(Object.assign(new Error('too many requests: retry after 30s'), { status: 429 }));
  assert.doesNotMatch(typeof limited === 'string' ? limited : limited.text, /too many requests:/);
});

test('inspect only holds delivery and names the host; delivery mode and no host do not', () => {
  const { V } = consoleFor('admin', ['model']);
  assert.equal(V.model.deliveryHold({}), null);
  assert.equal(V.model.deliveryHold({ worker: host('deliver') }), null);
  assert.deepEqual(plain(V.model.deliveryHold({ worker: host('inspect') })), { host: host('inspect'), mode: 'inspect' });
  assert.equal(V.model.deliveryHold({ worker: host(undefined) }).mode, 'unknown', 'a missing mode is never taken as delivery');
});

test('a delivered store binding is installed and read back, never verified or awaiting a live check', () => {
  const { V } = consoleFor('admin', ['model']);
  const deployment = { id: 'd', mode: 'deploy', state: 'succeeded', stage: 'bound', versionNumber: 1, bindings: [{ bindingId: 's', state: 'bound' }], endpoints: [] };
  const store = { id: 's', kind: 'windows_store', label: 'Store', versions, deployment, endpoints: [] };
  assert.equal(V.model.noLiveCheck(store), true);
  assert.equal(V.model.storeInstalled(store), true);
  assert.deepEqual(plain(V.model.bindingLabel(store)), ['neutral', 'Installed (read-back only)']);
  const next = V.model.nextStep(store);
  assert.equal(next.kind, 'none');
  assert.match(next.note, /read the store back; there is no live TLS check/);
});

function certificateConsole(role) {
  const made = consoleFor(role, ['model', 'pieces', 'causes', 'views-certs'], { hash: '#certificates/cert' });
  const { V } = made;
  V.ui.clock.now = () => Date.parse('2026-12-12T00:00:00Z');
  V.connections = { identitySummary: () => '' };
  V.monitor = { versionTrust: () => '' };
  V.approvals = { certificatePanel: () => '', awaitingRenewal: () => false, pendingRenewal: () => false };
  V.templates = { certificateTemplateDetail: () => '' };
  return made;
}
function heldCertificate(V, mode, bindings) {
  const consumer = { id: 'web', name: 'Web server', adapterType: 'hostagent', capabilities: [], worker: host(mode), bindings };
  return { id: 'cert', name: 'Intranet', names: ['intranet.example.test'], dnsProfiles: [], actions: { issue: { allowed: true } }, currentVersion: 1, versions,
    state: 'valid', environment: 'staging', rows: bindings.map((binding) => ({ binding, consumer, next: V.model.nextStep(binding) })) };
}
const undelivered = (id, kind = 'iis') => ({ id, kind, label: id.toUpperCase(), certificateId: 'cert', versions, deployment: null,
  endpoints: kind === 'windows_store' ? [] : [{ bindingId: id, host: 'web01.example.test', port: 443 }] });

test('a certificate waiting on an inspect-only host offers Allow delivery to an administrator and the host to everyone else', () => {
  for (const [role, expect] of [
    ['admin', /<button type="button" class="primary" data-action="host-mode" data-id="h1" data-mode="deliver">Allow delivery…<\/button>/],
    ['operator', /href="#hosts\/h1\?back=%23certificates%2Fcert&amp;from=Intranet">Open web01\.example\.test<\/a>/],
  ]) {
    const { V } = certificateConsole(role);
    const data = heldCertificate(V, 'inspect', [undelivered('site')]);
    V.current.data = data;
    const page = V.views.certificate.render(data).text;
    assert.match(page, expect, role);
    assert.match(page, /web01\.example\.test is in inspect-only mode/);
    assert.doesNotMatch(page, /data-action="redeploy"/, 'nothing to redeploy while held');
    // Nothing on the page delivers while the host only reads; the host link keeps the way back.
    assert.doesNotMatch(page, /<button type="button" class="[^"]*" data-action="deliver"/);
    assert.match(page, /Host <a href="#hosts\/h1\?back=%23certificates%2Fcert&amp;from=Intranet">web01\.example\.test<\/a>/);
  }
});

test('a host that did not report its mode is not treated as delivery or as inspect only', () => {
  const { V } = certificateConsole('admin');
  const data = heldCertificate(V, undefined, [undelivered('site')]);
  V.current.data = data;
  const page = V.views.certificate.render(data).text;
  assert.match(page, /did not report whether web01\.example\.test accepts deliveries/);
  assert.match(page, /href="#hosts\/h1\?back=[^"]*">Open web01\.example\.test<\/a>/);
  assert.doesNotMatch(page, /data-action="host-mode"/, 'no mode change is offered from a guess');
});

test('Issue says plainly what happens to held, mixed and absent bindings', () => {
  const issueText = (data) => {
    const { V } = certificateConsole('admin');
    let spec;
    V.approvals.perform = (s) => { spec = s; return Promise.resolve(); };
    V.current.data = data(V);
    V.current.name = 'certificate';
    V.actions.run('issue', { dataset: { id: 'cert' } });
    return (spec?.body?.text || V.modal || '');
  };
  assert.match(issueText((V) => heldCertificate(V, 'inspect', [undelivered('site')])),
    /Version 2 will be stored in VERNIMP\. Delivery waits until web01\.example\.test is switched from inspect only to delivery mode\./);
  assert.match(issueText((V) => {
    const held = heldCertificate(V, 'inspect', [undelivered('site')]);
    const open = heldCertificate(V, 'deliver', [undelivered('mail')]);
    open.rows[0].consumer = { ...open.rows[0].consumer, id: 'mail', worker: host('deliver', { id: 'h2', hostname: 'mail.example.test' }) };
    return { ...held, rows: [...held.rows, ...open.rows] };
  }), /Bindings on inspect-only hosts \(web01\.example\.test\) wait until delivery is allowed\./);
  assert.match(issueText((V) => heldCertificate(V, 'deliver', [])), /Add a binding to deliver it\./);
});

test('the destinations panel counts live checks only for live bindings and says the store is read back', () => {
  const { V } = certificateConsole('admin');
  const deployment = { id: 'd', mode: 'deploy', state: 'succeeded', stage: 'bound', versionNumber: 1, bindings: [{ bindingId: 'store', state: 'bound' }], endpoints: [] };
  const data = heldCertificate(V, 'deliver', [{ ...undelivered('store', 'windows_store'), deployment }]);
  V.current.data = data;
  const page = V.views.certificate.render(data).text;
  assert.match(page, /1 store binding · installed \(read-back only, no live check\)/);
  assert.match(page, /Windows Certificate Store \(LocalMachine\\My\)/);
  assert.doesNotMatch(page, /0 of 1 verified|>Verified</);
});

test('deterministic host answers offer no Retry; transient ones keep it; NTDS empty is told apart', () => {
  const { V } = consoleFor('admin', ['causes', 'causes/windows_targets']);
  assert.equal(V.causes.placeWords('iis?hostname=&ip=*&port=443&site=Site'), 'IIS, site Site, *:443');
  assert.equal(V.causes.placeWords('http_sys_app?address=0.0.0.0&app_id=7f3c1a52-0b6e-4d18-9c47-2a5d8e6b9f10&port=8443'),
    'HTTP.sys application, 0.0.0.0:8443, app id 7f3c1a52-0b6e-4d18-9c47-2a5d8e6b9f10');
  for (const code of ['worker_role_consent_required', 'binding_ldaps_dc_unavailable', 'binding_ldaps_certificate_name', 'binding_ldaps_store_ambiguous',
    'binding_ldaps_store_empty', 'binding_ldaps_selection_uncertain', 'binding_sstp_selection_uncertain', 'binding_winrm_shared_port',
    'binding_rds_role_missing', 'binding_iis_payload_required', 'binding_http_sys_app_payload_required', 'binding_service_payload_required', 'binding_service_restored', 'binding_service_down', 'binding_service_blocked', 'binding_service_changed', 'binding_service_not_restored', 'binding_service_restart_left', 'binding_service_unreadable', 'binding_service_stop_uncertain', 'binding_service_settings_changed', 'binding_sql_topology_unknown', 'binding_sql_clustered', 'binding_http_sys_app_missing', 'binding_http_sys_app_reserved', 'binding_http_sys_app_unsettled', 'binding_http_sys_extended_changed']) {
    assert.equal(V.causes.retryRestriction({ code }), 'recover', code);
    assert.equal(V.causes.wants({ code }, { retry: true }), '', code + ' never asks for Retry');
  }
  for (const code of ['binding_ldaps_store_write_failed', 'binding_winrm_set_failed', 'binding_sstp_set_failed'])
    assert.equal(V.causes.retryRestriction({ code }), '', code + ' may be retried');
  for (const code of ['binding_service_changed', 'binding_service_unreadable']) {
    const text = (evidence) => V.causes.CODES[code].step({ code, evidence }).text;
    assert.match(text({ hostDetail: 'ExampleReport+MSSQL$PROD01' }), /did not run when the agent checked: ExampleReport, MSSQL\$PROD01\. Start them in this order before you release the change\./, code);
    assert.doesNotMatch(text({}), /did not run/, code + ' names nothing without a name');
  }
  const step = (evidence) => V.causes.CODES.binding_ldaps_store_empty.step({ code: 'binding_ldaps_store_empty', evidence }).text;
  assert.match(step({ servedFingerprint: 'ab'.repeat(32) }), /Port 636 serves a certificate, but NTDS Personal is empty/);
  assert.match(step({}), /port 636 presented no certificate VERNIMP could read/);
});

test('approvals name a host by its host name, label the adoption environment, and fail closed when unassigned', async () => {
  const { V } = consoleFor('admin', ['model', 'causes', 'approvals', 'views-hosts']);
  const lists = { certificates: { certificates: [] }, consumers: { consumers: [] }, caProfiles: { caProfiles: [] }, dnsProfiles: { dnsProfiles: [] },
    connectionProfiles: { connectionProfiles: [] }, acmeProfiles: { profiles: [] }, users: { users: [] },
    hosts: { hosts: [{ id: 'wrk_0123456789abcdef', hostname: 'web01.example.test', environment: 'lab' }] } };
  V.api.call = async (name) => lists[name];
  const map = await V.approvals.lookup();
  const named = [{ type: 'worker_host', id: 'wrk_0123456789abcdef' }, { type: 'adoption_environment', id: 'lab' }];
  const objects = V.approvals.objectsOf({ named }, [], map);
  assert.equal(objects[0].name, 'web01.example.test');
  assert.doesNotMatch(objects.map((o) => o.name).join(' '), /wrk_/);
  assert.match(V.approvals.objectList(objects).text, /Environment on adoption/);
  const unknown = V.approvals.objectsOf({ named: [{ type: 'worker_host', id: 'wrk_ffffffffffffffff' }] }, [], map);
  assert.equal(unknown[0].name, 'Host (name not available)');
  // The console's own statement when the preview does not know the action: never less than the server enforces.
  lists.approvals = { approvals: [] };
  const need = (h) => V.hostApprovalNeed(h, 'confirm_worker')();
  assert.equal((await need({ id: 'h', environment: 'lab', unassigned: true })).required, 'single_use');
  assert.equal((await need({ id: 'h', environment: '' })).required, 'single_use');
  assert.equal((await need({ id: 'h', environment: 'lab' })).required, 'none');
  const production = await need({ id: 'h', environment: 'production' });
  assert.equal(production.required, 'single_use');
  assert.equal(production.production, true);
});

// ---- requests --------------------------------------------------------------------------------
const windowsKinds = [
  { kind: 'iis', description: 'IIS HTTPS site binding', agent_platform: 'windows', params: ['site'] },
  { kind: 'ldaps', description: 'Active Directory LDAPS', agent_platform: 'windows', params: ['dc_fqdn'] },
  { kind: 'sstp', description: 'RRAS SSTP VPN', agent_platform: 'windows' },
  { kind: 'windows_store', description: 'Windows certificate store', agent_platform: 'windows', certificate_store: true, read_back_only: true },
  { kind: 'pkcs12_unit', description: 'PKCS#12 for a service unit', agent_platform: 'linux' },
];
const inspectedHost = (extra = {}) => ({ ...host('deliver'), agent_version: '1.4.0', ...extra,
  observations: { inventory: { observed_at: '2026-12-12T08:00:00Z', result: { certificates: [], discovery: {
    coverage: { personal_store: 'read', iis: 'read', ldaps: 'absent', sstp: 'unavailable' }, uses: [{ provider: 'iis', place: 'IIS Default Web Site', fingerprint: 'cd'.repeat(32) }] } } }, bindings: [] } });

async function requestPage(destination, details = inspectedHost(), role = 'admin') {
  const { V } = consoleFor(role, ['model', 'pieces', 'views-requests']);
  V.forms = { explain: (e) => e.message, plain: (m) => m };
  const answers = {
    hosts: { hosts: [details] }, consumers: { consumers: [] }, connectionProfiles: { connectionProfiles: [{ id: 'p', adapter: 'hostagent' }] },
    adapters: { adapters: [{ type: 'hostagent', capabilities: { async_external_actor: true }, binding_kinds: windowsKinds }] }, host: details,
  };
  V.api.call = async (name) => answers[name];
  const data = await V.views.requests.load({ host: details.hostname, destination });
  return { V, data, page: V.views.requests.render(data).text };
}
const selected = (page) => page.match(/<option value="([a-z0-9_]+)" selected>/)?.[1] || '';

test('a requested destination is kept, preselected only when confirmed, and never replaced by the store', async () => {
  const available = await requestPage('iis');
  assert.match(available.page, /Requested: [^.]+\.<\/strong> It is preselected below\./);
  assert.equal(selected(available.page), 'iis');

  const unconfirmed = await requestPage('sstp');
  assert.match(unconfirmed.page, /isn’t confirmed\. Inspect the host to confirm it/);
  assert.match(unconfirmed.page, /<option value="sstp" >[^<]*· not confirmed<\/option>/);
  assert.equal(selected(unconfirmed.page), '', 'an unconfirmed service is listed but not chosen for the person');

  const absent = await requestPage('ldaps');
  assert.match(absent.page, /It wasn’t found on web01\.example\.test during the last inspection/);
  assert.match(absent.page, /data-action="inspect-host" data-id="h1">Inspect host</);
  assert.equal(selected(absent.page), '', 'the store is not silently put in place of LDAPS');

  const auto = await requestPage('auto');
  assert.match(auto.page, /Choose the destination below, or inspect the host first/);
  assert.equal(selected(auto.page), '', '"auto" is a choice the administrator makes, not the store');

  const linuxOnly = await requestPage('pkcs12_unit');
  assert.match(linuxOnly.page, /can’t serve it\. Confirm with the requester/);
});

test('a request does not put SQL Server into a consumer with other bindings', async () => {
  const { V } = await requestPage('auto');
  const consumer = { id: 'web', name: 'Web', bindings: [{ id: 'b', kind: 'iis' }] };
  V.current.data = { admin: { machine: host('deliver'), profile: { id: 'p' }, services: [consumer], places: [{ kind: 'sql_server' }, { kind: 'rdgw' }] } };
  const error = { hidden: true, focus() {} };
  V.nodes = { '#request-place': { value: 'sql_server' }, '#destination-error': error };
  await V.actions.run('choose-device-certificate', { dataset: { use: 'existing' }, isConnected: true });
  assert.equal(error.hidden, false);
  assert.match(error.textContent, /SQL Server needs a consumer of its own/);
  error.hidden = true;
  V.nodes['#request-place'].value = 'rdgw';
  await V.actions.run('choose-device-certificate', { dataset: { use: 'existing' }, isConnected: true });
  assert.equal(error.hidden, true);
});

test('an unknown platform asks for an inspection; Linux units need the host’s allowance', async () => {
  const unknown = await requestPage('iis', { ...host('deliver'), observations: {} });
  assert.match(unknown.page, /hasn’t reported its platform yet/);
  assert.match(unknown.page, /data-action="inspect-host" data-id="h1"/);
  assert.doesNotMatch(unknown.page, /request-place/, 'no destination list from a guessed platform');

  const linux = { ...host('deliver'), linux: { units: ['web.service'], pkcs12_units: [] } };
  const refused = await requestPage('pkcs12_unit', linux);
  assert.match(refused.page, /It isn’t allowed on web01\.example\.test\. A root administrator allows Linux services/);
  assert.doesNotMatch(refused.page, /<option value="pkcs12_unit"/);
  const allowed = await requestPage('pkcs12_unit', { ...linux, linux: { units: ['web.service'], pkcs12_units: ['web.service'] } });
  assert.equal(selected(allowed.page), 'pkcs12_unit');
});

test('an inspect-only host in a request offers Allow delivery and keeps the way back to Requests', async () => {
  const { page } = await requestPage('iis', inspectedHost({ mode: 'inspect' }));
  assert.match(page, /Inspect-only mode\.<\/strong> You can prepare the certificate now/);
  assert.match(page, /data-action="host-mode" data-id="h1" data-mode="deliver">Allow delivery…/);
  assert.match(page, /<a href="#requests">Back to Requests<\/a>/);
  assert.match(page, /Open web01\.example\.test<\/a>/);
});

test('the Requests list is titled for the role and never shows a disabled New request to an administrator', async () => {
  const { V } = consoleFor('admin', ['model', 'pieces', 'views-requests']);
  V.forms = { explain: (e) => e.message, plain: (m) => m };
  const answers = { portalRequests: { requests: [] }, portalOptions: { teams: [] }, deviceRequests: { items: [] } };
  V.api.call = async (name) => answers[name];
  const data = await V.views.requests.load({});
  const page = V.views.requests.render(data).text;
  assert.match(page, /<h1[^>]*>Requests<\/h1>/);
  assert.doesNotMatch(page, /<button[^>]*disabled[^>]*>New request/);
  assert.doesNotMatch(page, /My requests/);
});

test('a finished delivery job shows a live-check problem in the Deliveries’ words, and an empty next attempt is a dash', () => {
  const { V } = consoleFor('admin', ['model', 'pieces', 'causes', 'views-ops']);
  const deployment = { id: 'dep', state: 'succeeded', mode: 'deploy', stage: 'verified', versionFingerprint: 'ab'.repeat(32), bindings: [],
    endpoints: [{ host: 'old.example.test', port: 443, checkedAt: '2026-12-12T08:00:00Z', servedFingerprint: 'ab'.repeat(32), fingerprintMatch: true, nameMatch: false, chainResult: 'trusted' }] };
  const names = new Map([['deploymentdep', { name: 'Old cert on Old firewall', href: '#deployments/dep', deployment }]]);
  const jobs = [{ id: 'j1', kind: 'deploy', subjectType: 'deployment', subjectId: 'dep', state: 'succeeded', createdAt: '2026-12-12T07:59:00Z' }];
  const page = V.views.jobs.render({ jobs, names }).text;
  assert.match(page, /Succeeded/);
  assert.match(page, /<a href="#deployments\/dep">Delivered · Live check: Name mismatch<\/a>/);
  assert.match(page, /aria-label="None scheduled">—</);
  deployment.endpoints[0].nameMatch = true;
  assert.doesNotMatch(V.views.jobs.render({ jobs, names }).text, /Live check:/, 'a clean live check adds nothing');
});

test('a host names its installed certificates, marks the expired one, and says where each is used', () => {
  const { V } = consoleFor('operator', ['model', 'pieces', 'causes', 'views-hosts']);
  V.ui.clock.now = () => Date.parse('2026-12-14T00:00:00Z');
  const fp = (c) => c.repeat(64);
  const inventory = { observed_at: '2026-12-13T08:00:00Z', result: {
    certificates: [{ fingerprint: fp('a'), not_after: '2026-12-11T00:00:00Z' }, { fingerprint: fp('b'), not_after: '2027-06-01T00:00:00Z' }],
    discovery: { coverage: { iis: 'read' }, uses: [{ provider: 'iis', place: 'IIS Default Web Site *:443:', fingerprint: fp('B') }] } } };
  const data = { host: { ...host('inspect'), agent_version: '1.4.0', observations: { inventory, bindings: [] } }, alerts: [], connectionProfiles: [], consumers: [],
    known: [[fp('b'), { id: 'cert', name: 'Intranet', number: 2 }]] };
  const page = V.views.host.render(data, { back: '#certificates/cert', from: 'Intranet' }).text;
  assert.match(page, /<a href="#certificates\/cert">← Back to Intranet<\/a>/);
  assert.match(page, /<th[^>]*>Certificate<\/th><th[^>]*>Used by<\/th>/);
  assert.match(page, /VERNIMP certificate: <a href="#certificates\/cert">Intranet<\/a>, version 2<\/small>/);
  assert.match(page, /No matching version in this host’s bindings/);
  assert.match(page, /status-chip error">Expired</);
  assert.match(page, /IIS[^<]* · IIS Default Web Site \*:443<\/span>/);
  assert.doesNotMatch(page, /\*:443:</, 'no stray colon after the port');
  assert.match(page, /Not seen in a service binding/);
});
