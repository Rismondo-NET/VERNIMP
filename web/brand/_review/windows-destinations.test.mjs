// Windows destinations for a new binding: the services offered come from the active host's own
// inspection, the certificate store is a place of its own, and an administrator can remove a consumer.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { systemPage, SYSTEM_SCRIPTS } from './system-fixture.mjs';

// Values made inside the page's context compare by content, not by realm.
const plain = (value) => JSON.parse(JSON.stringify(value));

/** A tiny stand-in for the dialog's elements: enough to type, click and submit. */
function element(id) {
  const listeners = {};
  return {
    id, value: '', disabled: false, textContent: '', innerHTML: '', focused: false,
    addEventListener: (type, fn) => { (listeners[type] ||= []).push(fn); },
    fire: async (type, event = {}) => { for (const fn of listeners[type] || []) await fn({ preventDefault() {}, ...event }); },
    focus() { this.focused = true; },
  };
}

function consoleFor(role, { dom = false } = {}) {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {} }, api: { isSample: () => false, keyed: () => ({}), ApiError: class ApiError extends Error {} },
    actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { role } }, reload() {} }, settingsTitle: () => '',
    confirm: { note: () => '' }, handlers, toasts: [], elements: new Map(),
  };
  const location = { origin: 'https://console.example.test', hash: '' };
  V.secure ??= { href: (id, { place, certificate, consumer } = {}) => `#secure/system/${id}?${new URLSearchParams({ ...(place && { place }), ...(certificate && { certificate }), ...(consumer && { consumer }) })}`.replace(/\?$/, '') };
  const ctx = vm.createContext({ window: { Vernimp: V }, location, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'forms', 'model', 'pieces', 'views-certs', ...SYSTEM_SCRIPTS]) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
    if (script !== 'ui') continue;
    V.ui.openModal = (markup) => { V.modal = markup.text; V.elements.clear(); };
    V.ui.closeModal = () => { V.modal = null; };
    V.ui.toast = (text) => V.toasts.push(text);
    if (dom) V.ui.$ = (selector) => {
      if (!V.elements.has(selector)) V.elements.set(selector, element(selector));
      return V.elements.get(selector);
    };
  }
  return { V, location };
}

const certificate = { id: 'cert', name: 'Intranet', environment: 'staging', currentVersion: 1 };
const windowsKinds = [
  { kind: 'iis', description: 'IIS HTTPS site binding (Windows Server 2019, build 17763, or later)', agent_platform: 'windows', params: ['site', 'ip', 'port', 'hostname'] },
  { kind: 'rdgw', description: 'RD Gateway listener (Windows Server 2019, build 17763, or later)', agent_platform: 'windows' },
  { kind: 'ldaps', description: 'Active Directory LDAPS on TCP 636 (Windows Server 2019, build 17763, or later)', agent_platform: 'windows', params: ['dc_fqdn'], endpoint_from_target: true },
  { kind: 'sstp', description: 'RRAS SSTP VPN on TCP 443 (Windows Server 2019, build 17763, or later)', agent_platform: 'windows' },
  { kind: 'pem_files', description: 'Linux PEM certificate and key files', agent_platform: 'linux' },
];
const store = { kind: 'windows_store', description: 'Windows certificate store', agent_platform: 'windows', certificate_store: true, read_back_only: true };
const manifest = (kinds = [...windowsKinds, store]) => ({ type: 'hostagent', capabilities: { async_external_actor: true }, binding_kinds: kinds });
const activeHost = { id: 'h1', hostname: 'web01.example.test', state: 'active', connection_profile_id: 'p', agent_version: '1.4.0' };
const inspected = (discovery) => ({ ...activeHost, observations: { inventory: { observed_at: '2026-12-12T08:00:00Z', result: { certificates: [], discovery } }, bindings: [] } });
const reported = inspected({
  coverage: { personal_store: 'read', iis: 'read', http_sys: 'read', rdgw: 'absent', rdp_listener: 'read', winrm_https: 'read', ldaps: 'absent', sstp: 'unavailable', rds_role: 'unsupported' },
  uses: [{ provider: 'iis', place: 'IIS Default Web Site *:443:', fingerprint: 'ab'.repeat(32) }],
});

function answers({ consumer = {}, detail = reported, kinds, hosts } = {}) {
  return {
    consumer: { id: 'web', name: 'Web server', adapterType: 'hostagent', agentPlatform: 'windows', connectionProfileId: 'p', bindings: [], ...consumer },
    certificates: { certificates: [certificate, { id: 'other', name: 'Mail', environment: 'staging', currentVersion: 1 }] },
    adapters: { adapters: [manifest(kinds)] },
    hosts: { hosts: hosts || [{ ...activeHost, id: 'old', state: 'revoked' }, activeHost, { ...activeHost, id: 'elsewhere', connection_profile_id: 'q' }] },
    host: detail,
  };
}

/** Loads, renders and binds the page, then returns what the form would draw for the given values. */
async function bindingPage(V, replies, route = {}) {
  const calls = [];
  V.api.call = async (name, { params } = {}) => {
    calls.push([name, params]);
    const reply = replies[name];
    if (reply instanceof Error) throw reply;
    return reply;
  };
  const view = V.views['binding-new'];
  const data = await view.load({ id: 'web', ...route });
  const page = view.render(data, route).text;
  let spec;
  V.forms = { ...V.forms, mount: (_, form) => { spec = form; }, CANCELLED: Symbol.for('cancelled') };
  view.bind({ querySelector: () => ({}) }, data, route);
  const fields = (values = {}) => Object.fromEntries(spec.fields(values).map((f) => [f.name, f]));
  return { calls, data, page, spec, fields };
}

test('the inspection decides the Windows places; a missing service is never offered', () => {
  const { V } = consoleFor('admin');
  const { model } = V;
  assert.equal(model.windowsInspection({}).state, 'none');
  assert.equal(model.windowsInspection({ observations: { inventory: { observed_at: 'x', result: { certificates: [] } } } }).state, 'legacy');
  const inspection = model.windowsInspection(reported);
  assert.equal(inspection.state, 'reported');
  assert.equal(model.placePresence('iis', inspection), 'found');
  assert.equal(model.placePresence('rdp_listener', inspection), 'idle');
  assert.equal(model.placePresence('ldaps', inspection), 'absent');
  assert.equal(model.placePresence('sstp', inspection), 'unknown', 'unavailable is not proof that a role is missing');
  assert.equal(model.placePresence('rds_role', inspection), 'unknown');
  assert.equal(model.placePresence('iis', model.windowsInspection({})), 'unknown');
  const { places, hidden } = model.bindingPlaces([...windowsKinds, store], inspection);
  assert.deepEqual(plain(places.map((p) => p.kind)), ['windows_store', 'iis', 'sstp', 'pem_files']);
  assert.deepEqual(plain(hidden.map((k) => k.kind)), ['rdgw', 'ldaps']);
  assert.ok(model.isStore({ kind: 'another_store', certificate_store: true }), 'the manifest flag marks a store');
  assert.ok(model.isStore({ kind: 'windows_store' }), 'and the kind name covers a server without the flag');
  assert.equal(model.placeLabel(store), 'Windows Certificate Store (Local Computer → Personal)');
  assert.equal(model.placeLabel({ kind: 'device', description: 'Device administrative HTTPS' }), 'Device administrative HTTPS');
});

test('a new binding offers the active host’s inspected services, the store first, and says where they come from', async () => {
  const { V } = consoleFor('admin');
  const { calls, page, fields } = await bindingPage(V, answers());
  assert.deepEqual(plain(calls.find(([name]) => name === 'host')), ['host', { id: 'h1' }], 'the detail of the active host of this system');
  const kind = fields().kind;
  assert.deepEqual(plain(kind.options.map((o) => o.value)), ['windows_store', 'iis', 'sstp']);
  assert.equal(kind.options[0].label, 'Windows Certificate Store (Local Computer → Personal)');
  assert.equal(kind.options[1].label, 'IIS website (HTTPS binding) · found on this computer');
  assert.equal(kind.options[2].label, 'SSTP VPN (Routing and Remote Access) · not confirmed');
  assert.ok(!kind.options.some((o) => /LDAPS|Gateway/.test(o.label)), 'absent services are left out');
  assert.match(page, /href="#hosts\/h1">web01\.example\.test<\/a>/);
  assert.match(page, /found them missing: Remote Desktop Gateway, Active Directory LDAPS/);
  assert.match(page, /not a live check/);
  assert.match(page, /Use Windows Certificate Store/);
  assert.match(page, /#consumers\/web\/bind\?kind=windows_store&amp;place=windows_store/);
  assert.match(fields({ kind: 'sstp' }).kind.hint.text, /could not confirm that this service is installed/);
});

test('a website that only the computer itself reaches asks for no address to check and says why', async () => {
  const kinds = [{ ...windowsKinds[0], address_param: 'ip' }];
  const shown = (fields, values) => ['ownAddress', 'endpoints'].filter((name) => fields[name].showWhen(values));
  const { fields } = await bindingPage(consoleFor('admin').V, answers({ kinds }));
  const typed = fields({ kind: 'iis', certificateId: 'cert' });
  assert.deepEqual([{}, { 'param.ip': '*' }, { 'param.ip': '192.0.2.7' }, { 'param.ip': '127.0.0.1' }, { 'param.ip': '::1' }].map((v) => shown(typed, v)),
    [['endpoints'], ['endpoints'], ['endpoints'], ['ownAddress'], ['ownAddress']]);
  assert.match(typed.ownAddress.value, /no live check/);
});

test('without a usable inspection every supported service stays available and the page says so', async () => {
  for (const [detail, words] of [
    [activeHost, /has not been inspected yet/],
    [{ ...activeHost, observations: { inventory: { observed_at: '2026-12-12T08:00:00Z', result: { certificates: [] } }, bindings: [] } }, /reported no service list/],
    [Object.assign(new Error('Server error'), { status: 500 }), /could not be read/],
  ]) {
    const { V } = consoleFor('admin');
    const { page, fields } = await bindingPage(V, answers({ detail }));
    assert.match(page, words);
    // Inspecting only reads: it is offered in place, so the form and its choices stay.
    assert.match(page, /data-action="inspect-host" data-id="h1">Inspect now<\/button>/);
    assert.doesNotMatch(page, /then come back here/);
    const options = fields().kind.options;
    assert.deepEqual(plain(options.map((o) => o.value)), ['windows_store', 'iis', 'rdgw', 'ldaps', 'sstp']);
    assert.ok(options.slice(1).every((o) => o.label.endsWith(' · not confirmed')), 'nothing is shown as installed');
  }
  const { V } = consoleFor('admin');
  const missing = await bindingPage(V, answers({ hosts: [{ ...activeHost, state: 'suspended' }] }));
  assert.match(missing.page, /No active computer is linked to this system/);
  assert.ok(!missing.calls.some(([name]) => name === 'host'));
});

test('SQL Server is offered only in a system of its own', async () => {
  const sql = { kind: 'sql_server', description: 'SQL Server instance (Windows Server 2019, build 17763, or later)', agent_platform: 'windows', params: ['instance'], own_consumer: true };
  const replies = (bindings) => answers({ kinds: [...windowsKinds, sql], detail: activeHost, consumer: { bindings } });
  const { V } = consoleFor('admin');
  const empty = await bindingPage(V, replies([]));
  assert.ok(empty.fields().kind.options.some((o) => o.value === 'sql_server'));
  assert.match(empty.fields({ certificateId: 'cert', kind: 'sql_server' }).kind.hint.text, /This system then takes no other place/);
  assert.doesNotMatch(empty.page, /consumer of its own/);

  const shared = await bindingPage(V, replies([{ id: 'b', kind: 'iis' }]));
  assert.ok(!shared.fields().kind.options.some((o) => o.value === 'sql_server'));
  assert.ok(shared.fields().kind.options.some((o) => o.value === 'rdgw'), 'the other services are still offered');
  const add = /href="#consumers\/new\?connection=p&amp;kind=sql_server&amp;place=sql_server[^"]*">Add another system</;
  assert.match(shared.page, /SQL Server is not listed, because it needs a system of its own/);
  assert.match(shared.page, add);

  const view = V.views['binding-new'];
  const wanted = view.render(shared.data, { kind: 'sql_server', place: 'sql_server', certificate: 'cert' }).text;
  assert.match(wanted, /SQL Server needs a system of its own/);
  assert.match(wanted, add);
  assert.match(wanted, /certificate=cert/);
  assert.doesNotMatch(wanted, /form-host/);

  V.api.call = async (name) => replies([{ id: 'b', kind: 'sql_server' }])[name];
  const reserved = view.render(await view.load({ id: 'web' }), {}).text;
  assert.match(reserved, /Web server is reserved for SQL Server/);
  assert.match(reserved, /href="#consumers\/new\?connection=p">Add another system</);
  assert.doesNotMatch(reserved, /form-host/);
});

test('every service that the agent can hold gets a system of its own', async () => {
  const own = ['reporting_services', 'wmsvc', 'adfs', 'wap', 'nps', 'exchange'].map((kind) => ({ kind, agent_platform: 'windows', params: [], own_consumer: true }));
  const names = 'Report server, IIS Management Service, AD FS, Web Application Proxy, Network Policy Server, Exchange';
  const { V } = consoleFor('admin');
  const replies = (bindings) => answers({ kinds: [...windowsKinds, ...own], detail: activeHost, consumer: { bindings } });
  const shared = await bindingPage(V, replies([{ id: 'b', kind: 'iis' }]));
  assert.ok(shared.page.includes(`Not listed, because each needs a system of its own: ${names}.`), shared.page);
  assert.ok(!shared.fields().kind.options.some((o) => own.some((k) => k.kind === o.value)));
  // A binding itself carries no flag. Its kind reserves the consumer.
  for (const { kind } of own) {
    assert.equal(V.model.consumerConflict({ bindings: [{ kind }] }, { kind: 'iis' }), 'reserved', kind);
    assert.equal(V.model.consumerConflict({ bindings: [{ kind: 'iis' }] }, { kind }), 'shared', kind);
  }
  assert.deepEqual(plain(V.model.sharedOwnConsumers({ bindings: [{ kind: 'iis' }, { kind: 'wmsvc' }, { kind: 'wap' }] })), ['IIS Management Service', 'Web Application Proxy']);
  assert.deepEqual(plain(V.model.sharedOwnConsumers({ bindings: [{ kind: 'wmsvc' }] })), []);
});

test('an AD FS binding names every server of the farm in one way', async () => {
  const farm = { kind: 'adfs', agent_platform: 'windows', params: ['nodes'], own_consumer: true };
  const { V } = consoleFor('admin');
  let saved;
  V.approvals = { standingOf: () => [], perform: async (o) => { saved = o.request()[1].body; return { id: 'b' }; } };
  const f = await bindingPage(V, { ...answers({ kinds: [...windowsKinds, farm], detail: activeHost }), approvals: { approvals: [] } });
  const field = f.fields({ certificateId: 'cert', kind: 'adfs' })['param.nodes'];
  assert.equal(field.value, 'web01.example.test', 'the enrolled host is one of them');
  assert.equal(field.label, 'Servers of the farm');
  assert.match(field.hint, /Get-AdfsFarmInformation/);
  assert.equal(field.validate('WEB01.example.test. fs2.example.test'), '');
  assert.match(field.validate('fs2.example.test'), /Add web01\.example\.test/);
  assert.match(field.validate('web01.example.test, fs2'), /complete DNS name of fs2/);
  // The server stores the list joined, in 2,048 characters. 32 long names are more than that.
  const long = (n, length) => Array.from({ length: n }, (_, i) => `fs${String(i).padStart(2, '0')}-`.padEnd(length - 13, 'a') + '.example.test');
  assert.match(field.validate(['web01.example.test', ...long(31, 65)].join(' ')), /have 2,064 characters together.*up to 2,048/);
  assert.equal(field.validate(['web01.example.test', ...long(30, 65)].join('; ')), '', 'separators and repeats do not count');
  assert.equal(field.validate(['web01.example.test', 'WEB01.example.test.', ...long(30, 65)].join(',  ')), '');
  await f.spec.onSubmit({ certificateId: 'cert', kind: 'adfs', 'param.nodes': 'WEB01.example.test., fs2.example.test;fs1.example.test fs2.example.test',
    endpoints: [{ host: 'web01.example.test', port: 443, sni: 'sts.example.test' }] });
  assert.deepEqual(plain(saved.params), { nodes: 'fs1.example.test,fs2.example.test,web01.example.test' });
});

test('LDAPS starts with the enrolled name even if a link suggests another host', async () => {
  const { V } = consoleFor('admin');
  const detail = inspected({ coverage: { ldaps: 'read' }, uses: [] });
  const { fields } = await bindingPage(V, answers({ detail }), { kind: 'ldaps', place: 'ldaps?dc_fqdn=other.example.test' });
  const ldaps = fields({ certificateId: 'cert', kind: 'ldaps' });
  assert.equal(ldaps['param.dc_fqdn'].value, activeHost.hostname);
  assert.equal(ldaps.endpoints, undefined);
});

test('an older server without the store keeps its existing Windows services', async () => {
  const { V } = consoleFor('admin');
  const { page, fields } = await bindingPage(V, answers({ kinds: windowsKinds, detail: activeHost }));
  assert.doesNotMatch(page, /Use Windows Certificate Store/);
  assert.doesNotMatch(fields().kind.hint, /Certificate Store/);
  assert.deepEqual(plain(fields().kind.options.map((o) => o.value)), ['iis', 'rdgw', 'ldaps', 'sstp']);
  const iis = fields({ certificateId: 'cert', kind: 'iis' });
  assert.ok(iis['param.site'] && iis.endpoints, 'the IIS workflow is unchanged');
});

test('service fields appear only after the place is chosen, without errors before an attempt', async () => {
  const { V } = consoleFor('admin');
  const { fields } = await bindingPage(V, answers());
  assert.deepEqual(Object.keys(fields()), ['certificateId', 'kind']);
  assert.deepEqual(Object.keys(fields({ certificateId: 'cert' })), ['certificateId', 'kind']);
  assert.ok(Object.keys(fields({ kind: 'iis' })).includes('endpoints'));
  // An empty field that is left is not judged; once a submit was tried, it is.
  const listeners = {};
  const host = { addEventListener: (type, fn, capture) => { assert.equal(capture, true); listeners[type] = fn; } };
  const view = V.views['binding-new'];
  const data = await view.load({ id: 'web' });
  V.forms.mount = () => {};
  view.bind({ querySelector: (selector) => (selector === '#form-host' ? host : {}) }, data, {});
  const leave = (value) => {
    let stopped = false;
    const control = { value };
    listeners.focusout({ target: { closest: () => ({ querySelector: () => control, classList: { contains: () => false } }) }, stopPropagation: () => { stopped = true; } });
    return stopped;
  };
  assert.equal(leave(''), true);
  assert.equal(leave('Default Web Site'), false, 'a value is still checked when it is left');
  listeners.submit();
  assert.equal(leave(''), false);
});

test('New certificate… is always offered and keeps the chosen place for the way back', async () => {
  const { V, location } = consoleFor('admin');
  const { spec, fields } = await bindingPage(V, answers());
  const options = fields().certificateId.options;
  assert.equal(options.length, 3);
  assert.deepEqual(plain(options.at(-1)), { value: '+new', label: 'New certificate…' });
  const values = { certificateId: '+new', kind: 'iis', 'param.site': 'Default Web Site', 'param.port': '443' };
  const creating = fields(values);
  assert.deepEqual(Object.keys(creating), ['certificateId', 'kind']);
  assert.equal(creating.kind.required, false);
  assert.equal(spec.submit, 'Continue to New certificate');
  assert.match(creating.certificateId.hint.text, /#certificates\/manual\/new\?consumer=web&amp;kind=iis/);
  assert.equal(await spec.onSubmit(values), V.forms.CANCELLED);
  assert.ok(location.hash.startsWith('#certificates/new?'));
  const route = Object.fromEntries(new URLSearchParams(location.hash.split('?')[1]));
  assert.deepEqual(route, { consumer: 'web', kind: 'iis', place: 'iis?site=Default+Web+Site&port=443' });
  const back = V.views['certificate-new'].destination({ id: 'fresh' }, route);
  assert.equal(back, '#consumers/web/bind?certificate=fresh&kind=iis&place=iis%3Fsite%3DDefault%2BWeb%2BSite%26port%3D443');
  fields({ certificateId: 'cert' });
  assert.equal(spec.submit, 'Create place');
});

test('switching from binding to a new certificate keeps the requested destination until a service is chosen', async () => {
  const { V, location } = consoleFor('admin');
  const request = 'drq_' + 'a'.repeat(24);
  const route = { request, requested: 'iis' };
  const { data, spec } = await bindingPage(V, answers(), route);
  const empty = V.views['binding-new'].render({ ...data, certificates: [] }, route).text;
  assert.ok(empty.includes('#certificates/new?consumer=web&amp;request=' + request + '&amp;requested=iis'));
  await spec.onSubmit({ certificateId: '+new' });
  assert.equal(location.hash, '#certificates/new?consumer=web&request=' + request + '&requested=iis');
  await spec.onSubmit({ certificateId: '+new', kind: 'windows_store' });
  assert.equal(location.hash, '#certificates/new?consumer=web&request=' + request + '&kind=windows_store&place=windows_store');
});

test('request continuation keeps the selected request, certificate and version through the binding approval', async () => {
  const { V } = consoleFor('admin');
  const request = 'drq_' + 'a'.repeat(24);
  const target = V.views['certificate-new'].destination({ id: 'cert' }, { consumer: 'web', request, kind: 'windows_store', place: 'windows_store' });
  const route = Object.fromEntries(new URLSearchParams(target.split('?')[1]));
  assert.equal(route.request, request);
  const first = await bindingPage(V, answers(), { request });
  assert.ok(first.fields().certificateId.options.some(o => o.value === 'other'));
  const { spec, page, fields } = await bindingPage(V, answers(), route);
  const choice = fields().certificateId;
  assert.deepEqual(plain(choice.options.map(o => o.value)), ['cert']);
  assert.match(choice.hint, /linked to this request/);
  await assert.rejects(spec.onSubmit({ certificateId: 'other', kind: 'windows_store' }), /linked to this request/);
  assert.match(page, /track delivery for request/);
  let asked;
  V.approvals = { standingOf: () => [], perform: (action) => { asked = action; } };
  V.api.call = async () => ({ approvals: [] });
  await spec.onSubmit({ certificateId: 'cert', kind: 'windows_store' });
  const { body } = asked.request()[1];
  assert.equal(body.requestId, request);
  assert.equal(body.requestVersion, 1);
  assert.equal(body.certificateId, 'cert');
});

test('the tray route opens the Windows store ready to pair, with no service or endpoint fields', async () => {
  const { V } = consoleFor('admin');
  const route = { certificate: 'cert', kind: 'windows_store', place: 'windows_store' };
  const { page, spec, fields } = await bindingPage(V, answers(), route);
  assert.doesNotMatch(page, /Use Windows Certificate Store/, 'already chosen');
  const drawn = fields();
  assert.deepEqual(Object.keys(drawn), ['certificateId', 'kind', 'firstDelivery']);
  assert.equal(drawn.certificateId.value, 'cert');
  assert.equal(drawn.kind.value, 'windows_store');
  assert.match(drawn.kind.hint.text, /Local Computer → Personal/);
  assert.match(drawn.kind.hint.text, /changes no service settings/);
  assert.match(drawn.kind.hint.text, /never shown as verified/);
  let request;
  V.approvals = { standingOf: () => [], perform: (asked) => { request = asked; return 'sent'; } };
  V.api.call = async () => ({ approvals: [] });
  assert.equal(await spec.onSubmit({ certificateId: 'cert', kind: 'windows_store' }), 'sent');
  assert.deepEqual(JSON.parse(JSON.stringify(request.request()[1])), { params: { id: 'web' }, body: { certificateId: 'cert', kind: 'windows_store', deliveryWindow: 'system:off', params: {}, endpoints: [] } });
  assert.match(request.body.text, /Windows Certificate Store \(Local Computer → Personal\)/);
});

test('several certificates can share the store, but one certificate is paired with it once', async () => {
  const { V } = consoleFor('admin');
  const consumer = { bindings: [{ id: 'b1', kind: 'windows_store', certificateId: 'other', certificateName: 'Mail' }] };
  const { spec, fields } = await bindingPage(V, answers({ consumer }));
  assert.match(fields({ certificateId: 'cert', kind: 'windows_store' }).kind.hint.text, /Already in this store: Mail\. Each certificate is its own place/);
  const again = fields({ certificateId: 'other', kind: 'windows_store' }).kind.hint.text;
  assert.match(again, /already in this store/);
  assert.match(again, /href="#consumers\/web\?binding=b1"/);
  await assert.rejects(spec.onSubmit({ certificateId: 'other', kind: 'windows_store' }), /already in the Windows Certificate Store/);
});

const consumerDetail = (extra = {}) => ({
  id: 'web', name: 'Web server', adapter: 'Host agent', adapterType: 'hostagent', environment: 'staging', paused: false,
  capabilities: [], verificationNote: '', connection: 'agent', bindings: [], manifest: manifest(), jobs: [], ...extra,
});

test('first delivery choice reaches pairing review and the new binding tracks the real job', async () => {
  const { V } = consoleFor('admin');
  const route = { certificate: 'cert', kind: 'windows_store', place: 'windows_store' };
  const { spec, fields } = await bindingPage(V, answers(), route);
  const choice = fields().firstDelivery;
  assert.equal(choice.type, 'radio');
  assert.equal(choice.value, 'automatic');
  assert.deepEqual(plain(choice.options.map(o => o.label)), ['Save only', 'Save and deliver']);
  V.approvals = { standingOf: () => [], perform: s => s };
  V.api.call = async () => ({ approvals: [] });
  const b = { id: 'b', label: 'Store', certificateId: 'cert', certificateName: 'Intranet', kind: 'windows_store',
    params: {}, verification: 'none', endpoints: [], versions: [{ id: 'v', number: 1 }] };
  for (const { value, label } of choice.options) {
    const values = { certificateId: 'cert', kind: b.kind, firstDelivery: value };
    fields(values);
    assert.equal(spec.submit, label);
    // Delivery is decided in the one review. Only a binding that waits for a later decision is saved here.
    let asked;
    V.secure.review = async (...args) => { asked = args; };
    const review = await spec.onSubmit(values);
    if (value === 'hold') {
      assert.equal(review.confirm, label);
      assert.equal(review.request()[1].body.firstDelivery, value);
      assert.match(review.body.text, /stays on hold/);
      assert.equal(asked, undefined);
    } else {
      assert.equal(review, V.forms.CANCELLED);
      assert.equal(asked[0], 'p');
      assert.deepEqual(plain(asked[2]), { places: [{ kind: 'windows_store', params: {}, endpoints: [], consumerId: 'web' }], certificateId: 'cert', unattended: true });
    }
    const c = consumerDetail({ bindings: [{ ...b, firstDelivery: value, ...(value === 'automatic' && { waiting: { key: 'place', state: 'waiting' } }) }] });
    const text = systemPage(V, c);
    assert.doesNotMatch(text, /Never delivered|View job/);
    if (value === 'hold') { assert.match(text, /is ready and not delivered here yet/); assert.match(text, /data-action="deliver"/); }
    else assert.match(text, /starts by itself/);
    assert.equal(V.views.consumer.busy(c), value === 'automatic');
  }
  const deployment = { id: 'dep', state: 'pending', mode: 'deploy', stage: 'issued', versionNumber: 1,
    jobId: 'actual', bindings: [], endpoints: [] };
  const text = systemPage(V, consumerDetail({ bindings: [{ ...b, deployment }] }), { system: { status: { level: 'running', code: 'running' } } });
  assert.match(text, /href="#deployments\/dep">Open the delivery/);
  assert.match(text, /Delivery in progress: version 1/);
  assert.doesNotMatch(text, /Never delivered/);
});

