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
  const root = { markup: '', closest: () => dialog, contains: () => true, querySelectorAll: () => V.copies || [] };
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
  vm.runInContext(readFileSync(new URL('../../static/tables.js', import.meta.url), 'utf8'), ctx);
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

test('adopting compares the match code without typing and submits the exact observed key', async () => {
  const V = hostsConsole('admin', { answers: { approvals: { approvals: [] } } });
  V.current.data = { hosts: [pendingHost({ enrollmentMethod: 'adoption', environment: 'production', matchCode: 'ABAB ABAB ABAB ABAB' })] };
  V.handlers.get('adopt-host')({ dataset: { id: 'h1' } });
  assert.match(V.root.markup, /<h2 id="modal-title">Adopt app01\.example\.test/);
  assert.doesNotMatch(V.root.markup, /<select id="adopt-environment"/);
  assert.doesNotMatch(V.root.markup, /review-fingerprint/, 'no fingerprint is typed for adoption');
  assert.match(V.root.markup, /Determined by the host’s source address/);
  assert.match(V.root.markup, /192\.0\.2\.10/);
  assert.match(V.root.markup, /class="match-code"[^>]*>ABAB ABAB ABAB ABAB</);
  assert.match(V.root.markup, new RegExp('<summary>Full key fingerprint</summary><code class="break">' + FP), 'the full key stays available in a disclosure');
  assert.match(V.root.markup, /Inspect only/);
  assert.match(V.root.markup, /data-action="reject-host"/, 'Reject stays available');
  const box = V.element('#adopt-matched');
  const adopt = V.element('#adopt-confirm');
  const submit = () => V.element('#host-adopt').onsubmit({ preventDefault() {} });
  submit();
  assert.equal(V.performed.length, 0, 'nothing is adopted before the deliberate comparison');
  box.checked = true;
  box.onchange();
  assert.equal(adopt.disabled, false);
  submit();
  const spec = V.performed.at(-1);
  assert.equal(spec.confirm, 'Adopt host');
  assert.deepEqual(JSON.parse(JSON.stringify(spec.question)), { action: 'confirm_worker', workerHostId: 'h1' });
  assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['confirmHost', { params: { id: 'h1' }, body: { fingerprint: FP, environment: 'production' } }]);
  assert.equal(spec.subjects.length, 1);
  assert.equal(spec.subjects[0].environment, 'production');
  assert.match(spec.body.text, /<strong>Production<\/strong>/);
  const need = await spec.fallbackNeed();
  assert.equal(need.production, true, 'adopting into production needs a production approval');
  assert.equal(need.required, 'single_use');
});

test('an unassigned request is adopted only into a chosen environment, named in the approval', () => {
  const V = hostsConsole('admin');
  V.current.data = { hosts: [pendingHost({ enrollmentMethod: 'adoption', environment: '', unassigned: true })] };
  const row = V.views.hosts.render(listData(V.current.data.hosts)).text;
  assert.match(row, />Unassigned</);
  assert.match(row, /Adoption request from an unassigned network/);
  V.handlers.get('adopt-host')({ dataset: { id: 'h1' } });
  assert.match(V.root.markup, /<select id="adopt-environment" required/);
  assert.match(V.root.markup, /<option value="" selected>Choose an environment/, 'no environment is preselected');
  assert.match(V.root.markup, /Your network settings do not change/);
  assert.match(V.root.markup, /ABAB ABAB ABAB ABAB/, 'the match code is derived from the key when the server sends none');
  const box = V.element('#adopt-matched');
  const select = V.element('#adopt-environment');
  const adopt = V.element('#adopt-confirm');
  box.checked = true;
  box.onchange();
  assert.equal(adopt.disabled, true, 'an environment has to be chosen');
  V.element('#host-adopt').onsubmit({ preventDefault() {} });
  assert.equal(V.performed.length, 0);
  select.value = 'lab';
  select.onchange();
  assert.equal(adopt.disabled, false);
  V.element('#host-adopt').onsubmit({ preventDefault() {} });
  const spec = V.performed.at(-1);
  assert.deepEqual(JSON.parse(JSON.stringify(spec.question)), { action: 'confirm_worker', workerHostId: 'h1', adoptionEnvironment: 'lab' });
  assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['confirmHost', { params: { id: 'h1' }, body: { fingerprint: FP, environment: 'lab' } }]);
  assert.deepEqual(JSON.parse(JSON.stringify(spec.subjects.map((s) => [s.type, s.id]))), [['worker_host', 'h1'], ['adoption_environment', 'lab']]);
});

test('a request without a recognized environment that is not unassigned cannot be adopted', () => {
  const V = hostsConsole('admin');
  V.current.data = { hosts: [pendingHost({ enrollmentMethod: 'adoption', environment: '' })] };
  V.handlers.get('adopt-host')({ dataset: { id: 'h1' } });
  assert.equal(V.root.markup, '');
  assert.match(V.toasts.at(-1), /Refresh Hosts/);
  assert.equal(V.performed.length, 0);
});

test('with unassigned adoption switched off, an unassigned request can only be rejected', () => {
  const V = hostsConsole('admin');
  const host = pendingHost({ enrollmentMethod: 'adoption', environment: '', unassigned: true, unassignedAdoptionDisabled: true });
  V.current.data = { hosts: [host] };
  const page = V.views.hosts.render(listData([host])).text;
  assert.match(page, /Adoption from unassigned networks is disabled/);
  assert.doesNotMatch(page, /data-action="adopt-host"/);
  V.handlers.get('adopt-host')({ dataset: { id: 'h1' } });
  assert.equal(V.root.markup, '');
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

test('a removed host can be deleted for good, a host in use cannot', () => {
  const removed = pendingHost({ state: 'revoked' });
  const page = (V, hosts) => V.views.hosts.render(listData(hosts)).text;
  const V = hostsConsole('admin');
  assert.match(page(V, [removed]), /Removed and rejected hosts \(1\).*data-action="delete-host" data-id="h1">Delete permanently…<span class="visually-hidden"> app01\.example\.test/s);
  assert.doesNotMatch(page(V, [pendingHost({ state: 'active' }), pendingHost({ id: 'h2', state: 'suspended' })]), /delete-host/);
  const detail = (host) => V.views.host.render({ host, alerts: [], connectionProfiles: [], consumers: [], services: [] }).text;
  assert.match(detail(removed), /data-action="delete-host"/);
  assert.doesNotMatch(detail(removed), /revoke-host/);
  assert.doesNotMatch(detail(pendingHost({ state: 'active', mode: 'inspect' })), /delete-host/);
  assert.doesNotMatch(page(hostsConsole('operator'), [removed]), /delete-host/);
  assert.doesNotMatch(page(hostsConsole('admin', { sample: true }), [removed]), /delete-host/);

  V.current.data = listData([removed, pendingHost({ id: 'h2', state: 'active' })]);
  V.handlers.get('delete-host')({ dataset: { id: 'h2' } });
  assert.equal(V.performed.length, 0, 'an active host has to be removed first');
  V.handlers.get('delete-host')({ dataset: { id: 'h1' } });
  const [spec] = V.performed;
  assert.match(spec.heading, /Delete app01\.example\.test permanently/);
  assert.match(spec.body.text, /cannot be undone/);
  assert.match(spec.body.text, /can enroll again as a new host/);
  assert.equal(spec.noDefault, true);
  assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['deleteHost', { params: { id: 'h1' } }]);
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
  assert.deepEqual([...ENDPOINTS.deleteHost], ['POST', '/api/v1/hosts/{id}/delete']);
  assert.deepEqual([...ENDPOINTS.hostEnrollmentCodes], ['GET', '/api/v1/hosts/enrollment-codes']);
  assert.deepEqual([...ENDPOINTS.deleteHostEnrollmentCode], ['DELETE', '/api/v1/hosts/enrollment-codes/{id}/record']);
  assert.deepEqual([...ENDPOINTS.createHostEnrollmentCode], ['POST', '/api/v1/hosts/enrollment-codes']);
  assert.deepEqual([...ENDPOINTS.revokeHostEnrollmentCode], ['DELETE', '/api/v1/hosts/enrollment-codes/{id}']);
  assert.deepEqual([...ENDPOINTS.confirmHost], ['POST', '/api/v1/hosts/{id}/confirm']);
});

const devices = [
  { id: 'h-a', hostname: 'app01.example.test', state: 'active' },
  { id: 'h-b', hostname: 'app01.example.test', state: 'pending' },
  { id: 'h-c', hostname: 'app02.example.test', state: 'revoked' },
  { id: 'h-d', hostname: 'app03.example.test', state: 'suspended' },
];
const withDevices = [
  { ...codes[0], devices },
  codes[1], codes[2], codes[3],
];

test('each bulk code lists its devices by host ID with state, links and confirmed or submitted stage', () => {
  const V = hostsConsole('admin');
  const page = V.views.hosts.render(listData([], { enrollmentCodes: { items: withDevices } })).text;
  assert.match(page, /<details class="code-devices"><summary>4 devices<small>1 active, 1 paused, 1 waiting for review<\/small><\/summary>/);
  assert.match(page, /aria-label="Devices that used Vienna rollout"/);
  for (const id of ['h-a', 'h-b', 'h-c', 'h-d']) assert.match(page, new RegExp(`href="#hosts/${id}"`), id + ' links by its ID');
  assert.match(page, /Host ID h-a/, 'same-named hosts are told apart by ID');
  assert.match(page, /Host ID h-b/);
  assert.doesNotMatch(page, /Host ID h-c/, 'a unique name needs no ID');
  assert.match(page, /Submitted · waiting for review/);
  assert.match(page, />Confirmed</);
  assert.match(page, /Confirmed · paused after restore/);
  assert.match(page, /Removed or rejected/);
  assert.match(page, /Waiting for your review/);
  assert.match(page, /<span class="muted">None<\/span>/, 'a code without devices says so');
  assert.doesNotMatch(page, /SECRET|digest/i);
});

test('expired identities and requests are neither active nor waiting for review', () => {
  const V = hostsConsole('admin');
  const code = { ...codes[0], devices: [
    { id: 'expired', hostname: 'old.example.test', state: 'expired' },
    { id: 'timed-out', hostname: 'late.example.test', state: 'request_expired' },
  ] };
  const page = V.views.hosts.render(listData([], { enrollmentCodes: { items: [code] } })).text;
  assert.match(page, /2 devices<\/summary>/);
  assert.match(page, /Identity expired/);
  assert.match(page, /Request expired/);
  assert.doesNotMatch(page, /1 active|1 waiting for review/);
});

test('the page keeps no list of deleted codes, and a host names the code it used', () => {
  const V = hostsConsole('admin');
  const page = V.views.hosts.render(listData([], { enrollmentCodes: { items: withDevices } })).text;
  assert.match(page, /panel-count">4</);
  assert.doesNotMatch(page, /Deleted bulk codes/);
});

test('Revoke stays for usable codes and Delete is offered for every code', () => {
  const V = hostsConsole('admin');
  const page = V.views.hosts.render(listData([], { enrollmentCodes: { items: withDevices } })).text;
  for (const id of ['c1', 'c2']) assert.match(page, new RegExp(`data-action="revoke-enrollment-code" data-id="${id}">Revoke…`));
  for (const id of ['c3', 'c4']) assert.doesNotMatch(page, new RegExp(`data-action="revoke-enrollment-code" data-id="${id}"`));
  for (const id of ['c1', 'c2', 'c3', 'c4']) assert.match(page, new RegExp(`data-action="delete-enrollment-code" data-id="${id}">Delete…`));
  assert.match(page, /Expired/);
  assert.match(page, /Revoked/);
});

test('deleting explains its effects and sends the record DELETE for that code only', () => {
  const V = hostsConsole('admin');
  V.current.data = { enrollmentCodes: { items: withDevices } };
  V.handlers.get('delete-enrollment-code')({ dataset: { id: 'c1' } });
  const active = V.performed[0];
  assert.equal(active.heading, 'Delete Vienna rollout');
  assert.equal(active.confirm, 'Delete code');
  assert.equal(active.tone, 'danger');
  assert.match(active.body.text, /revokes the code now/);
  assert.match(active.body.text, /Created/);
  assert.match(active.body.text, /rejects all pending requests/);
  assert.match(active.body.text, /1 device is waiting for review/);
  assert.match(active.body.text, /Confirmed hosts keep their access/);
  assert.match(active.body.text, /Each host that used this code still shows its name\./);
  assert.match(active.body.text, /cannot be undone/);
  assert.deepEqual(JSON.parse(JSON.stringify(active.request())), ['deleteHostEnrollmentCode', { params: { id: 'c1' } }]);
  for (const id of ['c3', 'c4']) {
    V.handlers.get('delete-enrollment-code')({ dataset: { id } });
    const spec = V.performed.at(-1);
    assert.match(spec.body.text, /already inactive/);
    assert.doesNotMatch(spec.body.text, /still shows its name/, 'no host used it');
    assert.doesNotMatch(spec.body.text, /revokes the code now/);
    assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['deleteHostEnrollmentCode', { params: { id } }]);
  }
});

test('deleting is for administrators outside sample mode only', () => {
  for (const [role, sample] of [['viewer', false], ['operator', false], ['admin', true]]) {
    const V = hostsConsole(role, { sample });
    V.current.data = { enrollmentCodes: { items: withDevices } };
    V.handlers.get('delete-enrollment-code')({ dataset: { id: 'c1' } });
    assert.equal(V.performed.length, 0, `${role}${sample ? ' sample' : ''} cannot delete`);
  }
});

test('the Hosts page reads bulk codes', async () => {
  const V = hostsConsole('admin', { answers: { hosts: { hosts: [] }, alerts: { alerts: [] }, connectionProfiles: { connectionProfiles: [] },
    hostEnrollmentCodes: { items: withDevices } } });
  const data = await V.views.hosts.load();
  assert.ok(V.calls.some(([name]) => name === 'hostEnrollmentCodes'));
  assert.equal(data.enrollmentCodes.items.length, 4);
});

test('the source of the agent is next to every download', () => {
  const source = 'https://source.example.test/tree/v1.2.3';
  const link = `href="${source}" target="_blank" rel="noopener noreferrer">Source code of version 1.2.3</a>`;
  const packages = [
    { platform: 'windows-amd64', binary_sha256: 'a'.repeat(64), setup_sha256: 'f'.repeat(64), version: '1.2.3', source },
    { platform: 'linux-amd64', binary_sha256: 'b'.repeat(64), version: '1.2.3', source },
  ];
  const shown = (data) => {
    const V = hostsConsole('admin');
    V.current.data = { packages, workerPort: 9443, ...data };
    V.handlers.get('agent-downloads')();
    return V.root.markup;
  };
  // With a configured installer: once at the installers and once at the manual downloads.
  // Without one: once for each platform.
  for (const workerNames of [['worker.example.test'], []]) {
    assert.equal(shown({ workerNames }).split(link).length - 1, 2);
  }
  // A build that does not name its source leads to the page that says so.
  const unnamed = shown({ workerNames: [], packages: packages.map((p) => ({ ...p, source: 'javascript:alert(1)' })) });
  assert.doesNotMatch(unnamed, /javascript:|Source code of version/);
  assert.match(unnamed, /href="\.\.\/legal\/" target="_blank" rel="noopener">License and source<\/a>/);
});

test('silent installation explains code files, omitting them for adoption, and the optional prompt', () => {
  const packages = [
    { platform: 'windows-amd64', binary_sha256: 'a'.repeat(64), setup_sha256: 'f'.repeat(64), version: '1.2.3' },
    { platform: 'linux-amd64', binary_sha256: 'b'.repeat(64), version: '1.2.3' },
  ];
  for (const adoptionDisabled of [false, true]) {
    const V = hostsConsole('admin');
    V.app.internalCaFingerprint = '';
    V.current.data = { packages, workerPort: 9443, workerNames: ['worker.example.test'], adoptionDisabled };
    V.handlers.get('agent-downloads')();
    const m = V.root.markup;
    assert.match(m, /Codes go in a protected file because the system and deployment tools can record command lines\./);
    assert.match(m, /\/CODEFILE/);
    assert.match(m, /--code-file PATH/);
    if (adoptionDisabled) {
      assert.doesNotMatch(m, /To request adoption, omit/);
      assert.doesNotMatch(m, /prompt is optional|a code is optional/);
    } else {
      assert.match(m, /To request adoption, omit <code>\/CODEFILE<\/code>/);
      assert.match(m, /To request adoption, omit <code>--code-file<\/code>/);
      assert.match(m, /In the interactive wizard, the code prompt is optional\./);
      assert.match(m, /Enrolling by hand, a code is optional\./);
    }
  }
});

const linuxHost = (blockers, extra = {}) => ({ id: 'h7', hostname: 'web01.example.test', state: 'active', mode: 'inspect', linux: { arch: 'amd64', units: [], paths: [] },
  observations: { host_id: 'h7', bindings: [], inventory: { job_id: 'j', observed_at: '2026-12-13T08:00:00Z', result: { certificates: [], linux_services: { status: 'read', services: [
    { id: 'nginx', label: 'nginx', unit: 'nginx.service', state: 'running', action: 'reload', config_test: true, check: 'tls', port: 443, uses: [
      { config: '/etc/nginx/conf.d/www.conf', line: 7, layout: 'separate', state: 'read', certificate: '/etc/ssl/www.pem', key: '/etc/ssl/www.key', kind: 'nginx', blockers, ...extra }] }] } } } } });
const hostPage = (V, host) => V.views.host.render({ host, alerts: [], connectionProfiles: [], consumers: [], services: [], known: [] }).text;
const plan = (extra = {}) => ({ service: 'nginx', label: 'nginx', unit: 'nginx.service', certificate: '/etc/ssl/www.pem', key: '/etc/ssl/www.key', directory: '/etc/nginx-tls',
  not_after: '2027-03-01T00:00:00Z', steps: [
    { title: 'Change it', text: 'Changes <b>one</b> file.', lines: [{ file: '/etc/nginx/a b.conf', line: 7, current: '/etc/ssl/www.pem', new: '/etc/nginx-tls/www.pem', written: 'ssl_certificate /etc/nginx-tls/www.pem;' }],
      commands: [{ text: 'Save it.', command: "sudo cp -p -- '/etc/nginx/a b.conf' /root/x" }], undo: { text: 'Put it back.', commands: ['sudo cp -- /root/x /etc/x'] } },
    { title: 'Set up the delivery', text: 'In the console.' }], ...extra });
const steps = async (V, data = {}) => {
  V.root.querySelector = () => null;
  await V.handlers.get('linux-host-steps')({ dataset: { id: 'h7', service: 'nginx', certificate: '/etc/ssl/www.pem', key: '/etc/ssl/www.key', chain: '', ...data } });
  return V.root.markup;
};

test('host steps are offered only where the files have to move or need a conversion', () => {
  const V = hostsConsole('viewer');
  const button = /data-action="linux-host-steps" data-id="h7" data-service="nginx" data-certificate="\/etc\/ssl\/www\.pem" data-key="\/etc\/ssl\/www\.key" data-chain=""/;
  for (const blocker of ['symbolic_link', 'acme_client', 'shared_directory', 'java_keystore']) assert.match(hostPage(V, linuxHost([blocker])), button, blocker);
  for (const blockers of [undefined, ['path_not_allowed', 'unit_not_allowed'], ['no_live_check'], ['container']]) assert.doesNotMatch(hostPage(V, linuxHost(blockers)), /linux-host-steps/);
  assert.doesNotMatch(hostPage(V, linuxHost(['unresolved'], { certificate: undefined })), /linux-host-steps/);
  assert.doesNotMatch(hostPage(hostsConsole('viewer', { sample: true }), linuxHost(['symbolic_link'])), /linux-host-steps/);
});

test('host steps show what changes, exact lines, commands to copy and the way back', async () => {
  const V = hostsConsole('viewer', { answers: { hostServiceSteps: { serviceSteps: [plan({ key: '/etc/ssl/other.key' }), plan()] } } });
  V.copies = [{ dataset: { copy: '0' } }, { dataset: { copy: '1' } }];
  const page = await steps(V);
  assert.deepEqual(V.calls.map(([op, args]) => [op, args.params.id]), [['hostServiceSteps', 'h7']]);
  assert.match(page, /<h2 id="modal-title">Move the certificate files of nginx<\/h2>/);
  assert.match(page, /VERNIMP does not run them/);
  assert.match(page, /<h3>Change it<\/h3><p>Changes &lt;b&gt;one&lt;\/b&gt; file\.<\/p>/);
  assert.match(page, /Line 7/);
  assert.match(page, /ssl_certificate \/etc\/nginx-tls\/www\.pem;/);
  assert.match(page, /<summary>Undo this step<\/summary><p>Put it back\.<\/p>/);
  assert.equal(page.match(/<summary>Undo/g).length, 1);
  assert.equal(page.match(/data-copy=/g).length, 2);
  await V.copies[0].onclick();
  assert.match(V.toasts.at(-1), /Could not copy/);
});

test('host steps say why they are missing', async () => {
  const answer = (serviceSteps) => hostsConsole('viewer', { answers: { hostServiceSteps: serviceSteps instanceof Error ? serviceSteps : { serviceSteps } } });
  const refused = await steps(answer([plan({ steps: [], directory: undefined, unavailable: 'The owner is <unknown>.' })]));
  assert.match(refused, /The owner is &lt;unknown&gt;\./);
  assert.doesNotMatch(refused, /<ol|root administrator/);
  assert.match(await steps(answer([plan({ convert: true })])), /Convert the keystore of nginx/);
  for (const list of [undefined, [], [plan({ certificate: '/etc/ssl/new.pem' })]]) assert.match(await steps(answer(list)), /no longer lists this certificate/);
  assert.match(await steps(answer(new Error('The server is not reachable.'))), /The steps could not be loaded\. The server is not reachable\./);
});

test('a dialog opened in the meantime is not replaced by host steps', async () => {
  const V = hostsConsole('viewer', { answers: { hostServiceSteps: () => { V.dialog.open = false; return { serviceSteps: [plan()] }; } } });
  assert.match(await steps(V), /Loading the steps/);
});
