// Renaming a consumer changes its label only, and a Windows LDAPS binding can only name the
// domain controller its consumer delivers to, with a certificate that carries that exact name.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const plain = (value) => JSON.parse(JSON.stringify(value));

function consoleFor(role) {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {} }, api: { isSample: () => false, keyed: () => ({}), ApiError: class ApiError extends Error {} },
    actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { role } }, reloads: 0, reload() { this.reloads++; } }, settingsTitle: () => '',
    confirm: { note: () => '' }, handlers, toasts: [],
  };
  const location = { origin: 'https://console.example.test', hash: '' };
  const ctx = vm.createContext({ window: { Vernimp: V }, location, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'causes', 'causes/binding', 'model', 'pieces', 'views-certs']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
    if (script !== 'ui') continue;
    V.ui.openModal = (markup) => { V.modal = markup.text; return { querySelector: () => ({}) }; };
    V.ui.closeModal = () => { V.modal = null; };
    V.ui.toast = (text) => V.toasts.push(text);
    V.ui.$ = () => ({});
  }
  return { V, location };
}

const ldapsKind = { kind: 'ldaps', description: 'Active Directory LDAPS on TCP 636 (Windows Server 2019, build 17763, or later)', agent_platform: 'windows', params: ['dc_fqdn'], endpoint_from_target: true };
const manifest = { type: 'hostagent', capabilities: { async_external_actor: true }, binding_kinds: [ldapsKind] };
const dcHost = { id: 'h1', hostname: 'dc01.corp.example.test', state: 'active', connection_profile_id: 'p', agent_version: '1.4.0' };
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
