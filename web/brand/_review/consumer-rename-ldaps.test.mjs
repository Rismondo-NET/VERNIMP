// Renaming a consumer changes its label only, and a Windows LDAPS binding can only name the
// domain controller its consumer delivers to, with a certificate that carries that exact name.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const plain = (value) => JSON.parse(JSON.stringify(value));

function consoleFor(role, document) {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {} }, api: { isSample: () => false, keyed: () => ({}), ApiError: class ApiError extends Error {} },
    actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { role } }, reloads: 0, reload() { this.reloads++; } }, settingsTitle: () => '',
    confirm: { note: () => '' }, handlers, toasts: [],
  };
  const location = { origin: 'https://console.example.test', hash: '' };
  const ctx = vm.createContext({ window: { Vernimp: V, CSS: document?.css }, document, location, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'inventory', 'causes', 'causes/binding', 'model', 'pieces', 'views-certs', 'views-teams', 'views-hosts', 'views-settings']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
    if (script !== 'ui') continue;
    V.ui.openModal = (markup) => { V.modal = markup.text; return { querySelector: () => ({}) }; };
    V.ui.closeModal = () => { V.modal = null; };
    V.ui.focusEditor = () => {};
    V.ui.toast = (text) => V.toasts.push(text);
    V.ui.$ = document?.querySelector || (() => ({}));
  }
  return { V, location };
}

const ldapsKind = { kind: 'ldaps', description: 'Active Directory LDAPS on TCP 636 (Windows Server 2019, build 17763, or later)', agent_platform: 'windows', params: ['dc_fqdn'], endpoint_from_target: true };
const manifest = { type: 'hostagent', capabilities: { async_external_actor: true }, binding_kinds: [ldapsKind] };
const dcHost = { id: 'h1', hostname: 'dc01.corp.example.test', state: 'active', connection_profile_id: 'p', agent_version: '1.4.0' };
const site = { id: 'site', name: 'Site', adapter: 'Windows', connectionProfileId: 'p', connection: 'host.vernimp.invalid', environment: 'lab', ownerTeamId: 'team' };

test('automatic redraw preserves an open row menu or host destination review and resumes on close', () => {
  let open = '';
  const document = {
    css: { supports: (selector) => selector === 'selector(:popover-open)' },
    querySelector: (selector) => selector === open ? {} : null,
  };
  const { V } = consoleFor('admin', document);
  for (const list of [V.views.consumers, V.views.connections, V.views.hosts]) {
    open = '#main .connection-more:popover-open';
    assert.equal(list.holdRefresh(), true);
    open = '';
    assert.equal(list.holdRefresh(), false);
  }
  open = '#host-request-policy[open]';
  assert.equal(V.views.host.holdRefresh(), true);
  open = '';
  assert.equal(V.views.host.holdRefresh(), false);
  document.css.supports = () => false;
  open = '#main .connection-more:popover-open';
  assert.equal(V.views.consumers.holdRefresh(), false);
});

test('consumer shortcuts follow the owner and connection grants, leaving removal to a fresh detail review', () => {
  const rows = { consumers: [site], hosts: [dcHost] };
  const { V } = consoleFor('admin');
  const list = V.views.consumers.render(rows).text;
  assert.match(list, /href="#consumers\/site\?review=removal"/);
  assert.match(list, /Pause scheduling/);
  assert.match(list, /data-action="inspect-host"/);
  assert.doesNotMatch(list, /data-action="remove-consumer"/);
  const adminOnly = /review=removal|rename-consumer/;
  const readonly = /review=removal|rename-consumer|pause-consumer|inspect-host/;
  const team = { id: 'team', access: 'manage', connections: [] };
  const scoped = consoleFor('scoped').V.views.consumers;
  assert.match(scoped.render({ ...rows, teams: [team] }).text, /Pause scheduling/);
  assert.doesNotMatch(scoped.render({ ...rows, teams: [team] }).text, adminOnly);
  assert.doesNotMatch(scoped.render({ ...rows, teams: [{ ...team, access: 'read' }] }).text, readonly);
  assert.doesNotMatch(consoleFor('viewer').V.views.consumers.render({ ...rows, teams: [team] }).text, readonly);
  assert.doesNotMatch(V.views.consumers.render({ ...rows, selected: { id: 'cert', environment: 'lab' } }).text, readonly);
  assert.doesNotMatch(V.views.consumers.render({ consumers: [{ ...site, systemManaged: true }] }).text, readonly);
  V.api.isSample = () => true;
  assert.doesNotMatch(V.views.consumers.render(rows).text, readonly);
});

test('scheduling uses the chosen row once, ignores stale state and recovers after failure', async () => {
  const { V } = consoleFor('admin');
  const pause = el => V.actions.run('pause-consumer', el);
  const button = { dataset: { id: 'site', paused: 'true' } };
  V.current.data = { consumers: [{ ...site, id: 'other' }, { ...site }] };
  const calls = [];
  V.api.call = async (...args) => { calls.push(plain(args)); };
  await Promise.all([pause(button), pause(button)]);
  assert.deepEqual(calls, [['pauseConsumer', { params: { id: 'site' }, body: { paused: true } }]]);
  V.current.data.consumers[1].paused = true;
  await pause(button);
  assert.equal(calls.length, 1);
  assert.match(V.views.consumers.render(V.current.data).text, /Resume scheduling/);
  button.dataset.paused = 'false';
  V.forms = { explain: () => 'Try again' };
  V.api.call = async () => { throw new Error(); };
  await pause(button);
  assert.equal(button.disabled, false);
  assert.equal(V.toasts.at(-1), 'Try again');
  V.api.call = async (...args) => { calls.push(plain(args)); };
  await pause(button);
  assert.deepEqual(calls[1], ['pauseConsumer', { params: { id: 'site' }, body: { paused: false } }]);
});

test('row inspection follows only an active matching host and opens its report after queueing', async () => {
  const { V, location } = consoleFor('operator');
  const rows = { consumers: [site], connectionProfiles: [{ id: 'p', name: 'Web', adapter: 'hostagent', environment: 'lab', pins: [] }], adapters: [manifest] };
  const inspect = el => V.actions.run('inspect-host', el);
  const button = { dataset: { id: dcHost.id, report: 'host' }, closest: () => null };
  const calls = [];
  V.api.call = async (...args) => { calls.push(plain(args)); return { jobId: 'job' }; };
  for (const host of [{ ...dcHost, state: 'suspended' }, { ...dcHost, state: 'revoked' }, { ...dcHost, connection_profile_id: 'elsewhere' }]) {
    V.current.data = { ...rows, hosts: [host] };
    for (const view of [V.views.consumers, V.views.connections]) assert.doesNotMatch(view.render(V.current.data).text, /inspect-host/);
    if (host.state !== 'active') await inspect(button);
  }
  V.current.data = { ...rows, hosts: [dcHost] };
  for (const view of [V.views.consumers, V.views.connections]) assert.match(view.render(V.current.data).text, /inspect-host/);
  await Promise.all([inspect(button), inspect(button)]);
  assert.deepEqual(calls, [['inspectHost', { params: { id: dcHost.id } }]]);
  assert.equal(location.hash, '#hosts/h1');
});

const ldapsRead = { ...dcHost, observations: { inventory: { observed_at: '2026-12-12T08:00:00Z', result: { certificates: [], discovery: { coverage: { ldaps: 'read' }, uses: [] } } }, bindings: [] } };
const certificates = [
  { id: 'exact', name: 'DC01', environment: 'production', currentVersion: 1, names: ['DC01.corp.example.test'] },
  { id: 'wildcard', name: 'Corp wildcard', environment: 'production', currentVersion: 1, names: ['*.corp.example.test'] },
  { id: 'both', name: 'Corp wildcard and DC01', environment: 'production', currentVersion: 1, names: ['*.corp.example.test', 'dc01.corp.example.test'] },
  { id: 'other', name: 'DC02', environment: 'production', currentVersion: 1, names: ['dc02.corp.example.test'] },
];

function answers({ hosts = [dcHost], detail = ldapsRead } = {}) {
  return {
    consumer: { id: 'dc', name: 'DC01 LDAPS', adapterType: 'hostagent', agentPlatform: 'windows', connectionProfileId: 'p', bindings: [] },
    certificates: { certificates }, adapters: { adapters: [manifest] }, hosts: { hosts }, host: detail,
  };
}

async function bindingPage(V, replies, route = {}) {
  V.api.call = async (name) => {
    const reply = replies[name];
    if (reply instanceof Error) throw reply;
    return reply;
  };
  const view = V.views['binding-new'];
  const data = await view.load({ id: 'dc', ...route });
  let spec;
  V.forms = { ...V.forms, mount: (_, form) => { spec = form; }, CANCELLED: Symbol.for('cancelled') };
  view.bind({ querySelector: () => ({}) }, data, route);
  const fields = (values = {}) => Object.fromEntries(spec.fields(values).map((f) => [f.name, f]));
  return { spec, fields };
}

const textOf = (value) => (typeof value === 'string' ? value : value?.text || '');

test('a team binding stays in its team editor and cannot open the global certificate form', async () => {
  const { V, location } = consoleFor('scoped');
  const { fields, spec } = await bindingPage(V, answers());
  const field = fields({ kind: 'ldaps' }).certificateId;
  assert.ok(field.options.length > 0);
  assert.equal(field.options.some((option) => option.value === '+new'), false);
  assert.match(textOf(field.hint), /owned by this team/);
  const before = location.hash;
  await assert.rejects(spec.onSubmit({ certificateId: '+new', kind: 'ldaps' }), /owned by this team/);
  assert.equal(location.hash, before);
});

test('the domain controller is the enrolled host, read-only, whatever a link or request suggests', async () => {
  const { V } = consoleFor('admin');
  const { fields } = await bindingPage(V, answers(), { kind: 'ldaps', place: 'ldaps?dc_fqdn=dc02.corp.example.test' });
  const dc = fields({ certificateId: 'exact', kind: 'ldaps', 'param.dc_fqdn': 'dc02.corp.example.test' })['param.dc_fqdn'];
  assert.equal(dc.value, 'dc01.corp.example.test');
  assert.equal(dc.readOnly, true);
  assert.equal(dc.derivedValue, true, 'a typed or suggested value never replaces the enrolled name');
  assert.match(textOf(dc.hint), /Set from the enrolled host/);
});

test('without an active enrolled host, or without a full DNS name, LDAPS cannot be paired and says why', async () => {
  for (const [hosts, words] of [
    [[{ ...dcHost, state: 'revoked' }], /needs the active enrolled host of DC01 LDAPS/],
    [[{ ...dcHost, hostname: 'dc01' }], /has no full DNS name/],
  ]) {
    const { V } = consoleFor('admin');
    const { fields } = await bindingPage(V, answers({ hosts, detail: { ...ldapsRead, ...hosts[0] } }));
    const dc = fields({ certificateId: 'exact', kind: 'ldaps' })['param.dc_fqdn'];
    assert.equal(dc.value, '');
    assert.equal(dc.readOnly, true);
    assert.match(textOf(dc.hint), words);
    assert.match(dc.requiredText, /LDAPS is not available/);
  }
});

test('a certificate without the exact controller name is marked and refused; a wildcard with the exact name is fine', async () => {
  const { V } = consoleFor('admin');
  const { fields } = await bindingPage(V, answers());
  const options = fields({ kind: 'ldaps' }).certificateId.options;
  assert.ok(options.some((option) => option.value === '+new'), 'an administrator can define a certificate while pairing');
  const label = (id) => options.find((o) => o.value === id).label;
  assert.doesNotMatch(label('exact'), /does not name/, 'names match without regard to case');
  assert.doesNotMatch(label('both'), /does not name/);
  assert.match(label('wildcard'), /does not name dc01\.corp\.example\.test/);
  assert.match(label('other'), /does not name dc01\.corp\.example\.test/);
  const field = fields({ kind: 'ldaps', certificateId: 'wildcard' }).certificateId;
  assert.match(field.validate('wildcard'), /does not contain the exact name dc01\.corp\.example\.test.*A wildcard name alone is not enough/);
  // The reason is said once, by the field's error; the hint carries the way forward instead of repeating it.
  assert.doesNotMatch(textOf(field.hint), /does not contain the exact name|wildcard name alone/);
  assert.match(field.hint.text, /href="#certificates\/new\?consumer=dc&amp;kind=ldaps&amp;host=dc01\.corp\.example\.test&amp;place=ldaps">Create a certificate for dc01\.corp\.example\.test</);
  assert.equal(field.validate('both'), '');
  assert.equal(field.validate('+new'), '', 'a new certificate is checked when it is paired');
  assert.equal(fields({ kind: 'ldaps', certificateId: 'both' }).certificateId.validate('both'), '');
});

const detail = (extra = {}) => ({
  id: 'dc', name: 'DC01 LDAPS', adapter: 'Host agent', adapterType: 'hostagent', environment: 'production', paused: false,
  capabilities: [], verificationNote: '', connection: 'agent', bindings: [], manifest, jobs: [], ...extra,
});

test('renewal scope comes from the manifest and empty services never count as delivered', () => {
  const { V } = consoleFor('admin');
  const kinds = [{ kind: 'first', description: 'Administration' }, { kind: 'other', description: 'Portal' },
    { kind: 'linuxOnly', description: 'Other platform', agent_platform: 'linux' }];
  const page = V.views.consumer.render(detail({ agentPlatform: 'windows', manifest: { ...manifest, binding_kinds: kinds } })).text;
  assert.match(page, /Which services can receive a renewal/);
  assert.match(page, /Administration · <strong>No bindings/);
  assert.match(page, /Portal · <strong>No bindings/);
  assert.doesNotMatch(page, /Other platform/);
});

test('maintenance window explains the constraint and uses the server clock in list and detail', () => {
  const deliveryWindow = { days: 'Friday', startUtc: '23:30', endUtc: '01:00', revision: 'Friday 23:30-01:00',
    checkedAt: '2026-12-18T21:40:00Z', state: 'outside_window', opensAt: '2026-12-18T23:30:00Z', closesAt: '2026-12-19T01:00:00Z' };
  const c = detail({ deliveryWindow });
  const { V } = consoleFor('viewer');
  for (const page of [V.views.consumers.render({ consumers: [c] }), V.views.consumer.render(c)]) {
    assert.match(page.text, /Outside maintenance window. Next opening 2026-12-18 23:30 UTC/);
    assert.doesNotMatch(page.text, /data-action="delivery-window"/);
  }
  assert.match(V.views.consumer.render(c).text, /ends the next day/);
  deliveryWindow.state = 'open';
  assert.match(V.views.consumer.render(c).text, /Window open until 2026-12-19 01:00 UTC/);
  deliveryWindow.state = 'invalid';
  assert.match(V.views.consumer.render(c).text, /Automatic delivery blocked/);
});

test('maintenance window editor validates times and explicitly removes the displayed rule', async () => {
  const { V } = consoleFor('admin');
  let form, sent;
  V.forms = { mount: (_, spec) => { form = spec; } };
  V.api.call = (name, request) => { sent = plain({ name, request }); };
  assert.match(V.views.consumer.render(detail()).text, /Set maintenance window/);
  assert.doesNotMatch(V.views.consumer.render(detail({ systemManaged: true })).text, /data-action="delivery-window"/);
  V.current.data = detail();
  const edit = () => V.actions.run('delivery-window', { dataset: { id: 'dc' } });
  edit();
  assert.match(V.modal, /all bindings on this consumer/);
  assert.equal(form.fields[1].showWhen({ days: 'off' }), false);
  assert.match(form.fields[2].validate('01:00', { startUtc: '01:00' }), /different/);
  const window = { days: 'daily', startUtc: '23:00', endUtc: '01:00', timeZone: 'Europe/Vienna' };
  await form.onSubmit(window);
  assert.deepEqual(sent, { name: 'setDeliveryWindow', request: { params: { id: 'dc' }, body: { current: 'off', ...window } } });
  V.current.data = detail({ deliveryWindow: { ...window, revision: 'daily 23:00-01:00 Europe/Vienna' } });
  const shown = { ...window, state: 'open', checkedAt: '2027-01-10T22:30:00Z', opensAt: '2027-01-10T22:00:00Z', closesAt: '2027-01-11T00:00:00Z' };
  assert.match(V.views.consumer.render(detail({ deliveryWindow: shown })).text, /23:00–01:00 Europe\/Vienna/);
  edit();
  assert.equal(form.fields[1].value, '23:00');
  assert.equal(form.fields[3].value, 'Europe/Vienna');
  await form.onSubmit({ days: 'off' });
  assert.deepEqual(sent.request.body, { current: 'daily 23:00-01:00 Europe/Vienna', days: 'off', startUtc: '', endUtc: '', timeZone: '' });
});

test('Rename… is offered to administrators on a normal consumer only', () => {
  const admin = consoleFor('admin').V;
  assert.match(admin.views.consumer.render(detail()).text, /data-action="rename-consumer" data-id="dc"/);
  const system = detail({ manifest: { type: 'console', capabilities: { in_process: true }, binding_kinds: [] } });
  assert.doesNotMatch(admin.views.consumer.render(system).text, /rename-consumer/);
  for (const role of ['operator', 'viewer']) {
    assert.doesNotMatch(consoleFor(role).V.views.consumer.render(detail()).text, /rename-consumer/, role);
  }
});

test('the rename dialog says only the label changes and sends the name that was shown', async () => {
  const { V } = consoleFor('admin');
  let spec;
  V.forms = { ...V.forms, mount: (_, form) => { spec = form; } };
  const sent = [];
  V.api.call = async (name, request) => { sent.push([name, request]); return null; };
  // The module reads the current page through V.current.data.
  V.current.data = detail();
  V.actions.run('rename-consumer', { dataset: { id: 'dc' } });
  assert.ok(spec, 'the dialog mounts its form');
  assert.match(V.modal, /Rename DC01 LDAPS/);
  assert.match(V.modal, /Only the name shown in VERNIMP changes/);
  assert.match(V.modal, /Nothing changes on the system/);
  const [field] = spec.fields;
  assert.equal(field.value, 'DC01 LDAPS');
  assert.match(field.validate('DC01 LDAPS'), /Enter a different name/);
  assert.match(field.validate('-bad'), /starting with a letter or digit/);
  assert.match(field.validate('x'.repeat(65)), /Use up to 64/);
  assert.equal(field.validate('Domain controller 01'), '');
  await spec.onSubmit({ name: '  Domain controller 01 ' });
  assert.deepEqual(plain(sent), [['renameConsumer', { params: { id: 'dc' }, body: { name: 'Domain controller 01', currentName: 'DC01 LDAPS' } }]]);
  await spec.onSuccess(null, { name: 'Domain controller 01' });
  assert.equal(V.modal, null);
  assert.deepEqual(plain(V.toasts), ['Renamed to Domain controller 01.']);
});

test('a stored LDAPS binding the server refuses shows why and how to correct it, without changing it', () => {
  const { V } = consoleFor('admin');
  const placeProblem = {
    code: 'binding_ldaps_host_mismatch', severity: 'error',
    summary: 'This LDAPS binding names the domain controller dc02.corp.example.test, but its consumer delivers to the enrolled host dc01.corp.example.test.',
    evidence: { dcFqdn: 'dc02.corp.example.test', enrolledHost: 'dc01.corp.example.test' },
  };
  const binding = { id: 'b1', kind: 'ldaps', label: ldapsKind.description, params: { dc_fqdn: 'dc02.corp.example.test' }, certificateId: 'other',
    certificateName: 'DC02', endpoints: [], verification: 'probe', deployment: null, versions: [], forceRenew: { allowed: true }, rollback: { allowed: false }, placeProblem };
  const page = V.views.consumer.render(detail({ bindings: [binding] })).text;
  assert.match(page, /data-cause="binding_ldaps_host_mismatch"/);
  assert.match(page, /names the domain controller dc02\.corp\.example\.test/);
  assert.match(page, /Remove this binding, then add LDAPS on the consumer of the intended domain controller/);
  assert.match(page, /Enrolled host/);
  assert.match(page, /data-action="remove-binding"/, 'the way to correct it is on the binding; nothing is removed for the operator');
});

test('the consumer table offers Open and renames the selected row only', async () => {
  const { V } = consoleFor('admin');
  let form, sent;
  V.consumerTabs = () => '';
  V.current.data = { consumers: [detail(), { ...detail(), id: 'local', name: 'Local', systemManaged: true }] };
  const page = V.views.consumers.render(V.current.data).text;
  assert.match(page, /Open<span/);
  assert.match(page, /data-action="rename-consumer" data-id="dc"/);
  assert.doesNotMatch(page, /data-action="rename-consumer" data-id="local"/);
  V.forms = { mount: (_, f) => { form = f; } };
  V.api.call = (key, request) => { sent = plain({ key, request }); };
  V.actions.run('rename-consumer', { dataset: { id: 'dc' } });
  await form.onSubmit({ name: 'South' });
  assert.equal(sent.key, 'renameConsumer');
  assert.equal(sent.request.params.id, 'dc');
  assert.equal(sent.request.body.currentName, detail().name);
});
