// Hosts: adoption requests without a code and reusable bulk enrollment codes. No browser, no network.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const FP = 'ab'.repeat(32);
const NOW = Date.parse('2026-12-13T10:00:00Z');

/** A console with the Hosts views, a recording API and a tiny stand-in for the dialog DOM. */
function hostsConsole(role = 'admin', { sample = false, answers = {} } = {}) {
  const handlers = new Map();
  const calls = [];
  const elements = new Map();
  const element = (key) => {
    if (!elements.has(key)) elements.set(key, { value: '', textContent: '', disabled: false, focus() {}, append() {} });
    return elements.get(key);
  };
  const dialog = { open: true, listeners: [], addEventListener(type, fn) { this.listeners.push(fn); } };
  const root = { markup: '', closest: () => dialog, contains: () => true };
  const V = {
    views: {}, current: { data: {} }, handlers, calls, element, dialog, root, toasts: [], performed: [],
    api: { isSample: () => sample, keyed: () => () => '' },
    actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { role } }, reload() {} }, settingsTitle: () => '',
    approvals: { perform: (spec) => V.performed.push(spec) },
    settingsFields: { environment: () => ({ name: 'environment', label: 'Environment', type: 'select', value: 'staging' }) },
  };
  V.api.call = async (name, options) => {
    calls.push([name, options]);
    if (!Object.hasOwn(answers, name)) throw new Error('unexpected call ' + name);
    const answer = answers[name];
    if (answer instanceof Error) throw answer;
    return typeof answer === 'function' ? answer(options) : answer;
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test', hostname: 'console.example.test' },
    URL, URLSearchParams, Intl, document: { createElement: () => element('created') } });
  vm.runInContext(readFileSync(new URL('../../static/ui.js', import.meta.url), 'utf8'), ctx);
  V.ui.clock.now = () => NOW;
  V.ui.$ = (selector) => element(selector);
  V.ui.put = (target, markup) => { target.markup = markup?.text ?? String(markup); };
  V.ui.openModal = (markup) => { root.markup = markup.text; return root; };
  V.ui.toast = (text) => V.toasts.push(text);
  V.forms = { mount: (_, spec) => { V.form = spec; } };
  vm.runInContext(readFileSync(new URL('../../static/views-hosts.js', import.meta.url), 'utf8'), ctx);
  return V;
}

const pendingHost = (fields = {}) => ({ id: 'h1', hostname: 'app01.example.test', address: '192.0.2.10', state: 'pending',
  environment: 'staging', fingerprint: FP, created: '2026-12-13T09:00:00Z', ...fields });
const listData = (hosts, extra = {}) => ({ hosts, updates: null, alerts: [], connectionProfiles: [], ...extra });
const codes = [
  { id: 'c1', name: 'Vienna rollout', environment: 'production', createdAt: '2026-12-01T08:00:00Z', uses: 3 },
  { id: 'c2', name: 'Lab batch', environment: 'lab', createdAt: '2026-12-02T08:00:00Z', expiresAt: '2026-12-20T08:00:00Z', uses: 0 },
  { id: 'c3', name: 'Old batch', environment: 'staging', createdAt: '2026-11-01T08:00:00Z', expiresAt: '2026-11-05T08:00:00Z', uses: 7 },
  { id: 'c4', name: 'Withdrawn', environment: 'staging', createdAt: '2026-11-02T08:00:00Z', uses: 1, revokedAt: '2026-11-03T08:00:00Z' },
];

test('an adoption request is adopted, a code-enrolled host is reviewed, and pending hosts are explained', () => {
  const V = hostsConsole('admin');
  const page = V.views.hosts.render(listData([
    pendingHost(), pendingHost({ id: 'h2', enrollmentMethod: 'adoption' }), pendingHost({ id: 'h3', enrollmentMethod: 'bulk', bulkCodeName: 'Vienna rollout' }),
  ])).text;
  assert.match(page, /data-action="adopt-host" data-id="h2">Adopt…/);
  assert.match(page, /data-action="review-host" data-id="h1">Review…/);
  assert.match(page, /data-action="review-host" data-id="h3">Review…/);
  assert.match(page, /Adoption request without a code/);
  assert.match(page, /Bulk code Vienna rollout/);
  assert.match(page, /3 hosts wait for review, one of them an adoption request without a code\./);
  assert.match(page, /gets no work and no keys until an administrator confirms it\. It then starts in Inspect only\./);
  const single = V.views.hosts.render(listData([pendingHost({ enrollmentMethod: 'adoption' })])).text;
  assert.match(single, /One adoption request waits for review\./);
  assert.doesNotMatch(V.views.hosts.render(listData([pendingHost({ state: 'active' })])).text, /id="hosts-pending"/);
});

test('viewers and operators see adoption requests without a usable Adopt action', () => {
  for (const role of ['viewer', 'operator']) {
    const V = hostsConsole(role);
    const host = pendingHost({ enrollmentMethod: 'adoption' });
    const page = V.views.hosts.render(listData([host])).text;
    assert.match(page, /disabled[^>]*>Adopt…/);
    assert.match(page, /disabled aria-describedby="[^"]+" data-action="adopt-host"/);
    V.current.data = { hosts: [host] };
    V.handlers.get('adopt-host')({ dataset: { id: 'h1' } });
    assert.equal(V.root.markup, '', role + ' must not open the adoption dialog');
  }
});

test('adopting confirms the source environment and needs the full typed fingerprint', async () => {
  const V = hostsConsole('admin', { answers: { approvals: { approvals: [] } } });
  V.current.data = { hosts: [pendingHost({ enrollmentMethod: 'adoption', environment: 'production' })] };
  V.handlers.get('adopt-host')({ dataset: { id: 'h1' } });
  assert.match(V.root.markup, /<h2 id="modal-title">Adopt app01\.example\.test/);
  assert.doesNotMatch(V.root.markup, /<select id="adopt-environment"/);
  assert.match(V.root.markup, /Determined by the host’s source address/);
  assert.doesNotMatch(V.root.markup, new RegExp(FP), 'the held key is never shown whole before a match');
  assert.match(V.root.markup, /no work and no keys/);
  assert.match(V.root.markup, /Inspect only/);
  assert.match(V.root.markup, /data-action="reject-host"/, 'Reject stays available');
  const field = V.element('#review-fingerprint');
  const confirm = V.element('#host-confirm');
  const submit = () => V.element('#host-review').onsubmit({ preventDefault() {} });
  field.value = FP.slice(0, 60);
  field.oninput();
  assert.equal(confirm.disabled, true);
  submit();
  assert.equal(V.performed.length, 0, 'a partial fingerprint never reaches confirmation');
  field.value = FP.toUpperCase() + ' ';
  field.oninput();
  assert.equal(confirm.disabled, false);
  submit();
  const spec = V.performed.at(-1);
  assert.equal(spec.confirm, 'Adopt host');
  assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['confirmHost', { params: { id: 'h1' }, body: { fingerprint: FP, environment: 'production' } }]);
  assert.equal(spec.subjects[0].environment, 'production');
  assert.match(spec.body.text, /<strong>Production<\/strong>/);
  const need = await spec.fallbackNeed();
  assert.equal(need.production, true, 'adopting into production needs a production approval');
  assert.equal(need.required, 'single_use');
});

test('a host without a recognized source environment cannot be adopted', () => {
  const V = hostsConsole('admin');
  V.current.data = { hosts: [pendingHost({ enrollmentMethod: 'adoption', environment: '' })] };
  V.handlers.get('adopt-host')({ dataset: { id: 'h1' } });
  assert.match(V.root.markup, /Unknown environment/);
  const field = V.element('#review-fingerprint');
  field.value = FP;
  field.oninput();
  assert.equal(V.element('#host-confirm').disabled, true);
  V.element('#host-review').onsubmit({ preventDefault() {} });
  assert.equal(V.performed.length, 0);
});

test('normal and bulk confirmation send only the fingerprint and keep the stored environment', () => {
  for (const fields of [{}, { enrollmentMethod: 'bulk', bulkCodeName: 'Vienna rollout' }]) {
    const V = hostsConsole('admin');
    V.current.data = { hosts: [pendingHost(fields)] };
    V.handlers.get('adopt-host')({ dataset: { id: 'h1' } });
    assert.equal(V.root.markup, '', 'Adopt is only for adoption requests');
    V.handlers.get('review-host')({ dataset: { id: 'h1' } });
    assert.doesNotMatch(V.root.markup, /adopt-environment/);
    if (fields.bulkCodeName) assert.match(V.root.markup, /Bulk code Vienna rollout/);
    V.element('#review-fingerprint').value = FP;
    V.element('#review-fingerprint').oninput();
    V.element('#host-review').onsubmit({ preventDefault() {} });
    const spec = V.performed.at(-1);
    assert.equal(spec.confirm, 'Confirm host');
    assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['confirmHost', { params: { id: 'h1' }, body: { fingerprint: FP } }]);
    assert.equal(spec.subjects[0].environment, 'staging');
  }
  const V = hostsConsole('admin');
  V.current.data = { hosts: [pendingHost({ enrollmentMethod: 'adoption' })] };
  V.handlers.get('review-host')({ dataset: { id: 'h1' } });
  assert.equal(V.root.markup, '', 'an adoption request is never confirmed without choosing its environment');
});

test('the host page offers Adopt for an adoption request and names how a host enrolled', () => {
  const V = hostsConsole('admin');
  const data = { host: pendingHost({ enrollmentMethod: 'adoption' }), alerts: [], connectionProfiles: [], consumers: [], services: [] };
  const page = V.views.host.render(data).text;
  assert.match(page, /data-action="adopt-host" data-id="h1"/);
  assert.match(page, /Adoption request without a code/);
  assert.match(page, /Determined by the host’s source address/);
  assert.match(page, /no work and no keys/);
  const active = V.views.host.render({ ...data, host: pendingHost({ state: 'active', mode: 'inspect', enrollmentMethod: 'adoption' }) }).text;
  assert.doesNotMatch(active, /adopt-host|Adoption request/);
});

test('Windows setup describes the enrollment code as optional', () => {
  const V = hostsConsole('admin');
  V.current.data = { workerPort: '9443', workerNames: ['worker.lab.test'], packages: [
    { platform: 'windows-amd64', binary_sha256: 'a'.repeat(64), setup_sha256: 'f'.repeat(64), version: '1.2.3' }] };
  V.handlers.get('agent-downloads')();
  assert.match(V.root.markup, /enrollment code is optional in the wizard/);
  assert.match(V.root.markup, /adoption request/);
  assert.doesNotMatch(V.root.markup, /Use <strong>Add a host<\/strong> to create the code and enter it in the wizard/);
  V.current.data.workerNames = [];
  V.handlers.get('agent-downloads')();
  assert.match(V.root.markup, /enrollment code is optional in the wizard/);
});

test('only administrators outside sample mode read and see bulk codes', async () => {
  const base = { hosts: { hosts: [] }, alerts: { alerts: [] }, connectionProfiles: { connectionProfiles: [] } };
  for (const [role, sample] of [['viewer', false], ['operator', false], ['scoped', false], ['admin', true]]) {
    const V = hostsConsole(role, { sample, answers: base });
    const data = await V.views.hosts.load();
    assert.ok(!V.calls.some(([name]) => name === 'hostEnrollmentCodes'), `${role}${sample ? ' sample' : ''} must not read bulk codes`);
    assert.doesNotMatch(V.views.hosts.render(data).text, /Bulk enrollment codes|new-enrollment-code/);
    assert.doesNotMatch(V.views.hosts.render({ ...data, enrollmentCodes: { items: codes } }).text, /Vienna rollout/, 'stale data never leaks to another role');
  }
  const V = hostsConsole('admin', { answers: { ...base, hostEnrollmentCodes: { items: codes } } });
  const data = await V.views.hosts.load();
  assert.deepEqual(V.calls.find(([name]) => name === 'hostEnrollmentCodes'), ['hostEnrollmentCodes', undefined]);
  assert.equal(data.enrollmentCodes.items.length, 4);
});

test('the bulk code list shows expiry, no expiry, uses, expired and revoked codes', () => {
  const V = hostsConsole('admin');
  const page = V.views.hosts.render(listData([], { enrollmentCodes: { items: codes } })).text;
  assert.match(page, /Bulk enrollment codes/);
  assert.match(page, /No expiry/);
  assert.match(page, /data-action="revoke-enrollment-code" data-id="c1">Revoke…/);
  assert.match(page, /data-action="revoke-enrollment-code" data-id="c2">Revoke…/);
  assert.doesNotMatch(page, /data-id="c3">Revoke|data-id="c4">Revoke/);
  assert.match(page, /Expired/);
  assert.match(page, /Revoked/);
  assert.match(page, /<td[^>]*>3<\/td>/);
  assert.match(page, /data-action="new-enrollment-code"/);
  assert.match(page, /still waits here as pending/);
  assert.ok(page.indexOf('Withdrawn') > page.indexOf('Old batch'), 'revoked codes come last');
  const none = V.views.hosts.render(listData([], { enrollmentCodes: { items: [] } })).text;
  assert.match(none, /No bulk codes/);
  assert.match(none, /data-action="new-enrollment-code"/);
  const failed = V.views.hosts.render(listData([], { enrollmentCodes: { error: 'The server answered 500.' } })).text;
  assert.match(failed, /Bulk codes could not be read\. The server answered 500\./);
});

test('a failed bulk code read does not block the Hosts page, but a session end still does', async () => {
  const base = { hosts: { hosts: [] }, alerts: { alerts: [] }, connectionProfiles: { connectionProfiles: [] } };
  const failure = Object.assign(new Error('The server answered 500.'), { status: 500 });
  const V = hostsConsole('admin', { answers: { ...base, hostEnrollmentCodes: failure } });
  assert.deepEqual(JSON.parse(JSON.stringify((await V.views.hosts.load()).enrollmentCodes)), { error: 'The server answered 500.' });
  const ended = Object.assign(new Error('Signed out.'), { status: 401 });
  const W = hostsConsole('admin', { answers: { ...base, hostEnrollmentCodes: ended } });
  await assert.rejects(W.views.hosts.load(), /Signed out/);
});

test('a new bulk code is created with or without an expiry and shown once', async () => {
  const created = { id: 'c9', name: 'Vienna rollout', environment: 'production', createdAt: '2026-12-13T10:00:00Z', uses: 0 };
  let sent;
  const V = hostsConsole('admin', { answers: { createHostEnrollmentCode: (options) => { sent = options; return { ...created, code: 'SECRET-CODE-1' }; } } });
  V.handlers.get('new-enrollment-code')();
  const spec = V.form;
  assert.equal(spec.submit, 'Create bulk code');
  const field = (name) => spec.fields.find((f) => f.name === name);
  assert.equal(field('name').validate('x'.repeat(64)), '');
  assert.match(field('name').validate('x'.repeat(65)), /at most 64/);
  assert.match(field('name').validate('   '), /required/);
  assert.equal(field('lifetime').value, 'expires', 'no expiry is a deliberate choice');
  assert.deepEqual(JSON.parse(JSON.stringify(field('lifetime').options.map((o) => o.value))), ['expires', 'never']);
  assert.equal(field('expiresAt').showWhen({ lifetime: 'never' }), false);
  assert.equal(field('expiresAt').showWhen({ lifetime: 'expires' }), true);
  assert.match(field('expiresAt').validate('2026-12-01T10:00'), /future/);
  assert.equal(field('expiresAt').validate('2027-01-01T10:00'), '');

  await spec.onSubmit({ name: ' Vienna rollout ', environment: 'production', lifetime: 'never' });
  assert.deepEqual(JSON.parse(JSON.stringify(sent.body)), { name: 'Vienna rollout', environment: 'production' });
  await spec.onSubmit({ name: 'Lab batch', environment: 'lab', lifetime: 'expires', expiresAt: '2027-01-01T10:00' });
  assert.equal(sent.body.name, 'Lab batch');
  assert.equal(sent.body.environment, 'lab');
  assert.ok(Number.isFinite(Date.parse(sent.body.expiresAt)) && sent.body.expiresAt.endsWith('Z'), 'RFC 3339 in UTC');

  const result = { ...created, code: 'SECRET-CODE-1' };
  spec.onSuccess(result);
  assert.equal(V.element('#bulk-code').textContent, 'SECRET-CODE-1');
  assert.equal(result.code, '', 'the answer object no longer holds the code');
  assert.doesNotMatch(V.root.markup, /SECRET-CODE-1/, 'the code is never part of the markup');
  assert.match(V.root.markup, /cannot be shown again/);
  assert.match(V.root.markup, /Do not put it in a URL, command line, script or log/);
  assert.match(V.root.markup, /No expiry<small>It works until you revoke it\./);
  assert.match(V.root.markup, /waits for your review/);
  V.dialog.listeners.forEach((fn) => fn());
  assert.equal(V.element('#bulk-code').textContent, '', 'closing discards the code');
  assert.equal(V.root.markup, '');
});

test('a bulk code that arrives after its dialog closed is revoked without revealing it', async () => {
  const V = hostsConsole('admin', { answers: { revokeHostEnrollmentCode: {} } });
  V.handlers.get('new-enrollment-code')();
  V.dialog.open = false;
  const result = { id: 'c9', name: 'Late', environment: 'lab', code: 'SECRET-CODE-2' };
  await V.form.onSuccess(result);
  assert.equal(result.code, '');
  assert.deepEqual(JSON.parse(JSON.stringify(V.calls)), [['revokeHostEnrollmentCode', { params: { id: 'c9' } }]]);
  assert.match(V.toasts.at(-1), /unused code was revoked/);
});

test('if the unused code cannot be revoked the administrator is told how to find it', async () => {
  const V = hostsConsole('admin');
  V.handlers.get('new-enrollment-code')();
  V.dialog.open = false;
  const result = { id: 'c9', name: 'Late', environment: 'lab', code: 'SECRET-CODE-2' };
  await V.form.onSuccess(result);
  assert.equal(result.code, '');
  assert.notEqual(V.element('#bulk-code').textContent, 'SECRET-CODE-2');
  assert.match(V.toasts.at(-1), /Check Bulk enrollment codes and revoke/);
});

test('disabled adoption leaves rejection available and offers only code-based installation', async () => {
  const V = hostsConsole('admin', { answers: {
    hosts: { adoptionDisabled: true, hosts: [pendingHost({ enrollmentMethod: 'adoption' })] },
    alerts: { alerts: [] }, connectionProfiles: { connectionProfiles: [] }, hostEnrollmentCodes: { items: [] },
  } });
  const data = await V.views.hosts.load();
  V.current.data = data;
  const page = V.views.hosts.render(data).text;
  assert.match(page, /Adoption is disabled/);
  assert.match(page, /data-action="reject-host"/);
  assert.doesNotMatch(page, /data-action="adopt-host"/);
  V.handlers.get('agent-downloads')();
  assert.doesNotMatch(V.root.markup, /enroll --adopt|code is optional/);
});

test('creating and revoking bulk codes is for administrators outside sample mode only', () => {
  for (const [role, sample] of [['viewer', false], ['operator', false], ['admin', true]]) {
    const V = hostsConsole(role, { sample });
    V.handlers.get('new-enrollment-code')();
    assert.equal(V.form, undefined, `${role}${sample ? ' sample' : ''} cannot open the form`);
    V.current.data = { enrollmentCodes: { items: codes } };
    V.handlers.get('revoke-enrollment-code')({ dataset: { id: 'c1' } });
    assert.equal(V.performed.length, 0);
  }
});

test('revoking a bulk code confirms by name and sends DELETE for that code only', () => {
  const V = hostsConsole('admin');
  V.current.data = { enrollmentCodes: { items: codes } };
  V.handlers.get('revoke-enrollment-code')({ dataset: { id: 'c4' } });
  assert.equal(V.performed.length, 0, 'a revoked code is not revoked again');
  V.handlers.get('revoke-enrollment-code')({ dataset: { id: 'c1' } });
  const spec = V.performed[0];
  assert.equal(spec.heading, 'Revoke Vienna rollout');
  assert.equal(spec.confirm, 'Revoke code');
  assert.equal(spec.tone, 'danger');
  assert.match(spec.body.text, /cannot be undone/);
  assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['revokeHostEnrollmentCode', { params: { id: 'c1' } }]);
});

test('the API knows the bulk code endpoints', () => {
  const ctx = vm.createContext({ window: {}, crypto: globalThis.crypto });
  vm.runInContext(readFileSync(new URL('../../static/api.js', import.meta.url), 'utf8'), ctx);
  const { ENDPOINTS } = ctx.window.Vernimp.api;
  assert.deepEqual([...ENDPOINTS.hostEnrollmentCodes], ['GET', '/api/v1/hosts/enrollment-codes']);
  assert.deepEqual([...ENDPOINTS.createHostEnrollmentCode], ['POST', '/api/v1/hosts/enrollment-codes']);
  assert.deepEqual([...ENDPOINTS.revokeHostEnrollmentCode], ['DELETE', '/api/v1/hosts/enrollment-codes/{id}']);
  assert.deepEqual([...ENDPOINTS.confirmHost], ['POST', '/api/v1/hosts/{id}/confirm']);
});
