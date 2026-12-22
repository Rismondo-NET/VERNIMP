// Windows destinations for a new binding: the services offered come from the active host's own
// inspection, the certificate store is a place of its own, and an administrator can remove a consumer.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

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
  const ctx = vm.createContext({ window: { Vernimp: V }, location, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'forms', 'model', 'pieces', 'views-certs']) {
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
  assert.deepEqual(plain(calls.find(([name]) => name === 'host')), ['host', { id: 'h1' }], 'the detail of the active host of this consumer');
  const kind = fields().kind;
  assert.deepEqual(plain(kind.options.map((o) => o.value)), ['windows_store', 'iis', 'sstp']);
  assert.equal(kind.options[0].label, 'Windows Certificate Store (Local Computer → Personal)');
  assert.equal(kind.options[1].label, 'IIS website (HTTPS binding) · found on this host');
  assert.equal(kind.options[2].label, 'SSTP VPN (Routing and Remote Access) · not confirmed');
  assert.ok(!kind.options.some((o) => /LDAPS|Gateway/.test(o.label)), 'absent services are left out');
  assert.match(page, /href="#hosts\/h1">web01\.example\.test<\/a>/);
  assert.match(page, /found them missing: Remote Desktop Gateway, Active Directory LDAPS/);
  assert.match(page, /not a live check/);
  assert.match(page, /Use Windows Certificate Store/);
  assert.match(page, /#consumers\/web\/bind\?kind=windows_store&amp;place=windows_store/);
  assert.match(fields({ kind: 'sstp' }).kind.hint.text, /could not confirm that this service is installed/);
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
    assert.match(page, /data-action="inspect-host" data-id="h1">Inspect host<\/button>/);
    assert.doesNotMatch(page, /then come back here/);
    const options = fields().kind.options;
    assert.deepEqual(plain(options.map((o) => o.value)), ['windows_store', 'iis', 'rdgw', 'ldaps', 'sstp']);
    assert.ok(options.slice(1).every((o) => o.label.endsWith(' · not confirmed')), 'nothing is shown as installed');
  }
  const { V } = consoleFor('admin');
  const missing = await bindingPage(V, answers({ hosts: [{ ...activeHost, state: 'suspended' }] }));
  assert.match(missing.page, /No active host is linked to this consumer/);
  assert.ok(!missing.calls.some(([name]) => name === 'host'));
});

test('SQL Server is offered only in a consumer of its own', async () => {
  const sql = { kind: 'sql_server', description: 'SQL Server instance (Windows Server 2019, build 17763, or later)', agent_platform: 'windows', params: ['instance'], own_consumer: true };
  const replies = (bindings) => answers({ kinds: [...windowsKinds, sql], detail: activeHost, consumer: { bindings } });
  const { V } = consoleFor('admin');
  const empty = await bindingPage(V, replies([]));
  assert.ok(empty.fields().kind.options.some((o) => o.value === 'sql_server'));
  assert.match(empty.fields({ certificateId: 'cert', kind: 'sql_server' }).kind.hint.text, /This consumer then takes no other binding/);
  assert.doesNotMatch(empty.page, /consumer of its own/);

  const shared = await bindingPage(V, replies([{ id: 'b', kind: 'iis' }]));
  assert.ok(!shared.fields().kind.options.some((o) => o.value === 'sql_server'));
  assert.ok(shared.fields().kind.options.some((o) => o.value === 'rdgw'), 'the other services are still offered');
  const add = /href="#consumers\/new\?connection=p&amp;kind=sql_server&amp;place=sql_server[^"]*">Add another consumer</;
  assert.match(shared.page, /SQL Server is not listed, because it needs a consumer of its own/);
  assert.match(shared.page, add);

  const view = V.views['binding-new'];
  const wanted = view.render(shared.data, { kind: 'sql_server', place: 'sql_server', certificate: 'cert' }).text;
  assert.match(wanted, /SQL Server needs a consumer of its own/);
  assert.match(wanted, add);
  assert.match(wanted, /certificate=cert/);
  assert.doesNotMatch(wanted, /form-host/);

  V.api.call = async (name) => replies([{ id: 'b', kind: 'sql_server' }])[name];
  const reserved = view.render(await view.load({ id: 'web' }), {}).text;
  assert.match(reserved, /Web server is only for SQL Server/);
  assert.match(reserved, /href="#consumers\/new\?connection=p">Add another consumer</);
  assert.doesNotMatch(reserved, /form-host/);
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
  assert.equal(spec.submit, 'Create binding');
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
  assert.match(drawn.kind.hint.text, /No service is changed/);
  assert.match(drawn.kind.hint.text, /never shown as verified/);
  let request;
  V.approvals = { standingOf: () => [], perform: (asked) => { request = asked; return 'sent'; } };
  V.api.call = async () => ({ approvals: [] });
  assert.equal(await spec.onSubmit({ certificateId: 'cert', kind: 'windows_store' }), 'sent');
  assert.deepEqual(JSON.parse(JSON.stringify(request.request()[1])), { params: { id: 'web' }, body: { certificateId: 'cert', kind: 'windows_store', params: {}, endpoints: [] } });
  assert.match(request.body.text, /Windows Certificate Store \(Local Computer → Personal\)/);
});

test('several certificates can share the store, but one certificate is paired with it once', async () => {
  const { V } = consoleFor('admin');
  const consumer = { bindings: [{ id: 'b1', kind: 'windows_store', certificateId: 'other', certificateName: 'Mail' }] };
  const { spec, fields } = await bindingPage(V, answers({ consumer }));
  assert.match(fields({ certificateId: 'cert', kind: 'windows_store' }).kind.hint.text, /Already in this store: Mail\. Each certificate is its own binding/);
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
    const review = await spec.onSubmit(values);
    assert.equal(review.confirm, label);
    assert.equal(review.request()[1].body.firstDelivery, value);
    assert.match(review.body.text, value === 'hold' ? /stays on hold/ : /immediately/);
    const c = consumerDetail({ bindings: [{ ...b, firstDelivery: value }] });
    const text = V.views.consumer.render(c).text;
    assert.doesNotMatch(text, /Never delivered|View job/);
    assert.match(text, value === 'hold' ? /First delivery on hold/ : /Delivery requested/);
    assert.equal(V.views.consumer.busy(c), value === 'automatic');
  }
  const deployment = { id: 'dep', state: 'pending', mode: 'deploy', stage: 'issued', versionNumber: 1,
    jobId: 'actual', bindings: [], endpoints: [] };
  const text = V.views.consumer.render(consumerDetail({ bindings: [{ ...b, deployment }] })).text;
  assert.match(text, /href="#jobs\/actual">View job/);
  assert.match(text, /In progress/);
  assert.doesNotMatch(text, /Never delivered|Delivery requested/);
});

test('Remove consumer… is in the consumer’s admin zone, also when it is empty, never for viewers or a system target', () => {
  const { V } = consoleFor('admin');
  const empty = V.views.consumer.render(consumerDetail()).text;
  assert.match(empty, /Remove this consumer/);
  assert.match(empty, /data-action="remove-consumer" data-id="web"/);
  assert.match(V.views.consumer.render(consumerDetail({ bindings: [] })).text, /delivery history, VERNIMP keeps it and you can pause it instead.*installed certificates stay in place/);
  // A known blocker is said before anyone types a name, with the way that works next to it.
  for (const [extra, reason] of [
    [{ deliveryHistory: true }, /Cannot remove: delivery history is recorded\./],
    [{ removable: false, removalBlockedReason: 'has_delivery_history' }, /Cannot remove: delivery history is recorded\./],
    [{ bindings: [{ id: 'b1', kind: 'windows_store', label: 'Store', certificateName: 'Intranet', params: {}, endpoints: [], versions: [] }] }, /Cannot remove: bindings remain\./],
  ]) {
    const page = V.views.consumer.render(consumerDetail(extra)).text;
    assert.match(page, /Retire or pause this consumer/);
    assert.match(page, /data-action="remove-consumer" data-id="web"[^>]*>|disabled aria-describedby="[^"]+" data-action="remove-consumer"/);
    assert.match(page, /<button type="button" class="danger" disabled aria-describedby="reason-\d+" data-action="remove-consumer"/);
    assert.match(page, reason);
    assert.match(page, /data-action="pause-consumer" data-id="web" data-paused="true">Pause scheduling/);
  }
  const paused = V.views.consumer.render(consumerDetail({ deliveryHistory: true, paused: true })).text;
  assert.match(paused, /data-action="pause-consumer" data-id="web" data-paused="false">Resume scheduling/);
  assert.doesNotMatch(paused, /class="button primary" href="#consumers\/web\/bind"/, 'a paused consumer has no prominent Add a binding');
  const empty1 = V.views.consumer.render(consumerDetail()).text;
  assert.equal((empty1.match(/href="#consumers\/web\/bind"/g) || []).length, 1, 'one Add a binding, in the empty state');
  const system = consumerDetail({ manifest: { type: 'console', capabilities: { in_process: true }, binding_kinds: [] } });
  assert.doesNotMatch(V.views.consumer.render(system).text, /remove-consumer/);
  const viewer = consoleFor('viewer').V;
  assert.doesNotMatch(viewer.views.consumer.render(consumerDetail()).text, /remove-consumer/);
});

test('removing a consumer needs its name, explains a refusal and leaves for the list on success', async () => {
  const { V, location } = consoleFor('admin', { dom: true });
  const blocked = consumerDetail({ bindings: [{ id: 'b1', kind: 'windows_store', label: 'Store', certificateName: 'Intranet', params: {}, endpoints: [] }] });
  V.current.data = blocked;
  V.actions.run('remove-consumer', { dataset: { id: 'web' } });
  assert.equal(V.modal, undefined, 'a consumer with bindings opens no dialog that is certain to fail');
  const consumer = consumerDetail();
  V.current.data = consumer;
  V.actions.run('remove-consumer', { dataset: { id: 'web' } });
  assert.match(V.modal, /Remove Web server\?/);
  assert.match(V.modal, /It has no bindings/);
  assert.match(V.modal, /Type <strong class="approval-expected break">Web server<\/strong> to confirm/);
  const typed = V.elements.get('#remove-consumer-name');
  const submit = V.elements.get('#remove-consumer-submit');
  const error = V.elements.get('#remove-consumer-error');
  const form = V.elements.get('#remove-consumer-form');
  assert.equal(typed.focused, true);
  typed.value = 'Web';
  await typed.fire('input');
  assert.equal(submit.disabled, true);
  typed.value = ' web server ';
  await typed.fire('input');
  assert.equal(submit.disabled, false);
  const calls = [];
  V.api.call = async () => { throw Object.assign(new Error('not found'), { status: 404 }); };
  await form.fire('submit');
  assert.match(error.innerHTML, /no longer exists/);
  assert.equal(submit.disabled, false, 'after a 404 the person can look and try again');
  V.api.call = async (name, options) => {
    calls.push([name, options]);
    if (name === 'removeConsumer') throw Object.assign(new Error('conflict: consumer "Web server" is still in use and was not removed: a delivery to it is recorded and its history keeps the consumer (pause the consumer instead)'), { status: 409 });
    return null;
  };
  await form.fire('submit');
  assert.deepEqual(plain(calls), [['removeConsumer', { params: { id: 'web' } }]]);
  assert.match(error.innerHTML, /Web server couldn’t be removed\.<\/strong> Still in use: a delivery to it is recorded and its history keeps the consumer \(pause the consumer instead\)\./);
  assert.doesNotMatch(error.innerHTML, /conflict:|was not removed\./);
  assert.match(error.innerHTML, /Nothing was changed/);
  assert.equal(submit.disabled, true, 'retrying the same removal cannot succeed');
  assert.equal(typed.disabled, true);
  assert.match(V.elements.get('#remove-consumer-footer').innerHTML, /id="remove-consumer-cancel">Cancel<\/button>[\s\S]*class="primary" id="remove-consumer-pause">Pause scheduling/);
  const pause = V.elements.get('#remove-consumer-pause');
  assert.equal(pause.focused, true);
  await pause.onclick();
  assert.deepEqual(plain(calls.at(-1)), ['pauseConsumer', { params: { id: 'web' }, body: { paused: true } }]);
  assert.equal(V.modal, null);
  assert.match(V.toasts.at(-1), /Scheduling paused for Web server/);
  // A refusal that pausing cannot settle (a job and a pre-authorized request rule) offers no Pause, and
  // names both holds as the server words them.
  V.current.data = consumerDetail();
  V.actions.run('remove-consumer', { dataset: { id: 'web' } });
  const other = V.elements.get('#remove-consumer-name');
  other.value = 'Web server';
  await other.fire('input');
  V.api.call = async () => { throw Object.assign(new Error('conflict: consumer "Web server" is still in use and was not removed: a job for it is queued, running or waiting for attention (let it finish or resolve it in Jobs); a preauthorized request rule in the server configuration names it (remove it from request_policy first)'), { status: 409 }); };
  await V.elements.get('#remove-consumer-form').fire('submit');
  const refused = V.elements.get('#remove-consumer-error').innerHTML;
  assert.match(refused, /Still in use: a job for it is queued[\s\S]*request_policy first\)\. Nothing was changed\./);
  assert.doesNotMatch(refused, /past deliveries|Pause scheduling/);
  assert.doesNotMatch(V.elements.get('#remove-consumer-footer').innerHTML, /remove-consumer-pause/);
  assert.match(V.elements.get('#remove-consumer-footer').innerHTML, /id="remove-consumer-cancel">Close<\/button>/);
  V.current.data = consumerDetail();
  V.actions.run('remove-consumer', { dataset: { id: 'web' } });
  const again = V.elements.get('#remove-consumer-name');
  again.value = 'Web server';
  await again.fire('input');
  V.api.call = async () => null;
  await V.elements.get('#remove-consumer-form').fire('submit');
  assert.equal(V.modal, null);
  assert.equal(location.hash, '#consumers');
  assert.match(V.toasts.at(-1), /Web server removed/);
});
