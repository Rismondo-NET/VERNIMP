import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const now = '2026-03-01T00:00:00Z';
const ca = {
  id: 'ca_1', name: 'Lab issuer', kind: 'root', status: 'active', environment: 'lab',
  activeGeneration: 1, generations: [], notAfter: '2027-01-01T00:00:00Z',
  crlNextUpdate: '2026-03-05T00:00:00Z',
  policy: { ekuTemplate: 'tls_client', keyUsages: ['digital_signature'], leafValidityDays: 45 },
};
const profile = {
  id: 'acp_1', name: 'Lab clients', caId: ca.id, environment: 'lab', directory: 'https://acme.example.test/directory',
  identifiers: ['node.example.test'], validityDays: 30, challenges: ['dns-01'], keyTypes: ['ecdsa-p256'],
};

function consoleFor(role) {
  const V = { views: {}, api: { isSample: () => false }, actions: { register() {} }, app: { session: { user: { role } } } };
  const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams });
  for (const script of ['ui', 'tables', 'views-adcs', 'views-settings', 'views-templates', 'views-issuingca']) {
    vm.runInContext(readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8'), ctx);
  }
  V.ui.clock.now = () => Date.parse(now);
  return V;
}

async function detail({ role = 'viewer', issuer = ca, profiles = [] } = {}) {
  const V = consoleFor(role);
  const calls = [];
  V.api.call = async (name) => {
    calls.push(name);
    if (name === 'issuingCa') return issuer;
    if (name === 'issuingRevocations') return { revocations: [] };
    if (name === 'acmeProfiles' && profiles instanceof Error) throw profiles;
    return { profiles };
  };
  const view = V.views['issuing-ca'];
  const page = view.render(await view.load({ id: ca.id })).text;
  const panel = page.match(/<h2 id="panel-machine-tls-certificates">([\s\S]*?)<\/section>/)?.[1];
  assert.ok(panel, 'machine TLS guidance missing');
  assert.doesNotMatch(panel, /<button|<form|verified/i);
  return { panel, calls };
}

test('machine TLS uses the CA default and only reads enrollment profiles for this issuer', async () => {
  const { panel, calls } = await detail({ profiles: [
    { ...profile, name: '<Lab clients>', id: 'profile/1' }, { ...profile, caId: 'ca_2', name: 'Other issuer' },
  ] });
  assert.deepEqual(calls, ['issuingCa', 'issuingRevocations', 'acmeProfiles', 'alerts', 'caPolicy']);
  assert.match(panel, /Client authentication only/);
  assert.match(panel, /DNS.*45 days/);
  assert.match(panel, /#settings\/acme\/profile%2F1">&lt;Lab clients&gt;/);
  assert.match(panel, /Directory configured/);
  assert.match(panel, /node\.example\.test/);
  assert.match(panel, /EAB/);
  assert.match(panel, /#settings\/scep">SCEP or EST profile<\/a>\./);
  assert.doesNotMatch(panel, /Other issuer|<Lab clients>|#certificates\/sign-csr/);
});

test('dual use is explicit and an administrator can navigate to CSR review without an ACME profile', async () => {
  const { panel } = await detail({ role: 'admin', issuer: { ...ca, policy: { ...ca.policy, ekuTemplate: 'tls_both' } } });
  assert.match(panel, /Server and client authentication/);
  assert.match(panel, /#certificates\/sign-csr\?machine=ca_1">Request machine certificate/);
  assert.match(panel, /No ACME profile/);
});

test('server use, absent signing generation, expiry and incomplete policy do not offer enrollment', async () => {
  for (const [changes, reason] of [
    [{ policy: { ...ca.policy, ekuTemplate: 'tls_server' } }, /server authentication only/],
    [{ policy: { ...ca.policy, ekuTemplate: 'unknown' } }, /Check the issuance policy/],
    [{ policy: { ...ca.policy, keyUsages: ['key_encipherment'] } }, /digital signature/],
    [{ activeGeneration: 0 }, /active signing generation/],
    [{ status: 'pending_activation' }, /active signing generation/],
    [{ notAfter: now }, /expired/],
    [{ notAfter: undefined }, /expiry/],
    [{ notAfter: 'unavailable' }, /expiry/],
    [{ policy: { ...ca.policy, keyUsages: undefined } }, /digital signature/],
  ]) {
    const { panel, calls } = await detail({ role: 'admin', issuer: { ...ca, ...changes }, profiles: [profile] });
    assert.match(panel, reason);
    assert.doesNotMatch(panel, /#certificates\/sign-csr|Directory configured/);
    assert.deepEqual(calls, ['issuingCa', 'issuingRevocations', ...(changes.activeGeneration === 0 ? [] : ['alerts', 'caPolicy'])]);
  }
});

test('a DNS allowlist still excludes IP addresses on an IP-enabled ACME profile', async () => {
  const { panel } = await detail({
    issuer: { ...ca, policy: { ...ca.policy, allowedNamePatterns: ['node.example.test'] } },
    profiles: [{ ...profile, identifiers: ['192.0.2.1'], allowIp: true, challenges: ['http-01'] }],
  });
  assert.match(panel, /192\.0\.2\.1 · http-01 · ecdsa-p256 · 30 days/);
  assert.match(panel, /DNS allowlist excludes IP addresses/);
});

test('an ACME directory alone cannot establish enrollment or a production grant', async () => {
  const prod = { ...profile, environment: 'production' };
  const { panel } = await detail({ issuer: { ...ca, environment: 'production', crlNextUpdate: now }, profiles: [
    { ...prod, activationPending: true }, { ...prod, directory: '' }, profile,
    { ...prod, validityDays: 46 }, prod,
  ] });
  assert.match(panel, /Awaiting activation/);
  assert.match(panel, /Check the server address/);
  assert.match(panel, /Environment mismatch/);
  assert.match(panel, /Validity exceeds CA policy/);
  assert.equal(panel.match(/Directory configured/g)?.length, 1);
  assert.match(panel, /enrollment grant/);
  assert.match(panel, /revocation list/);
});

test('unavailable profiles do not hide CSR guidance, leak errors or appear as an empty list', async () => {
  for (const profiles of [new Error('private detail'), null, {}]) {
    const { panel } = await detail({ issuer: { ...ca, crlPublicationParked: true }, profiles });
    assert.match(panel, /ACME profiles could not be read/);
    assert.match(panel, /revocation list/);
    assert.match(panel, /DNS/);
    assert.doesNotMatch(panel, /private detail|No ACME profile/);
  }
});

test('the console still handles access errors and update holds during the profile read', async () => {
  for (const state of [{ status: 401 }, { status: 403 }, { status: 503, updateHold: true }]) {
    const failure = Object.assign(new Error('console unavailable'), state);
    await assert.rejects(detail({ profiles: failure }), (error) => error === failure);
  }
});

test('the CA list distinguishes AD CS tolerance from a dedicated client CA', () => {
  const V = consoleFor('viewer');
  const list = (allowClientAuth) => V.views['settings-ca'].render({ caProfiles: [
    { id: 'adcs', name: 'AD CS', source: 'adcs', adcs: { template: 'Example', allowClientAuth } },
  ], entries: [] }).text;
  assert.match(list(true), /Server authentication required.*client authentication allowed/);
  assert.match(list(false), /Server authentication only/);
  assert.match(list(false), /Devices and people/);
});

function machineFlow({ role = 'admin', issuer = ca, source = 'vernimp', environment = ca.environment, sample = false } = {}) {
  const handlers = new Map(), calls = [], approvals = [];
  const location = { hash: '' };
  const V = {
    views: {}, api: { isSample: () => sample, on() {} },
    actions: { register: (name, action) => handlers.set(name, action) },
    approvals: { perform: (spec) => approvals.push(spec) },
    forms: { mount: (_, spec) => { V.form = spec; } },
  };
  const ctx = vm.createContext({ window: { Vernimp: V, matchMedia: () => ({}) }, location,
    document: { addEventListener() {} }, URL, URLSearchParams, Event });
  for (const script of ['ui', 'model', 'tables', 'views-templates', 'views-issuingca', 'views-acmes', 'app']) {
    const js = readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8');
    vm.runInContext(js.replace('async function enter(session)', 'V.parseRoute = parseRoute; async function enter(session)'), ctx);
  }
  V.ui.clock.now = () => Date.parse(now);
  V.app.session = { user: { role } };
  V.draft = { certificateId: 'draft', caId: ca.id, names: ['node.example.test'], validityDays: 7,
    environment: issuer.environment, keyType: 'ecdsa-p256' };
  V.api.call = async (name, options) => {
    calls.push({ name, options });
    if (name === 'caProfiles') return { caProfiles: [{ id: ca.id, name: ca.name, environment, source },
      { id: 'foreign', name: 'Other profile', source: 'adcs' }] };
    if (name === 'issuingCa') return issuer;
    if (name === 'prepareCSR' || name === 'csrRequest') {
      if (V.draft instanceof Error) throw V.draft;
      return V.draft;
    }
    assert.fail('Unexpected call ' + name);
  };
  const pemField = { name: 'pem', value: '', dispatchEvent() {}, focus() {} };
  const host = { isConnected: true, querySelector: () => pemField };
  pemField.oninput = () => host.oninput({ target: pemField });
  const upload = {}, error = {};
  const root = { querySelector: (selector) => ({ '#csr-prepare-form': host, '#csr-upload': upload, '#csr-file-error': error })[selector] };
  async function visit(hash = '#certificates/sign-csr?machine=ca_1') {
    const { name, params } = V.parseRoute(hash);
    const view = V.views[name];
    V.current.data = await view.load(params);
    const markup = view.render(V.current.data).text;
    view.bind?.(root, V.current.data);
    return markup;
  }
  return { V, visit, approvals, calls, location, upload, pemField, error, sign: handlers.get('sign-reviewed-csr') };
}

test('the selected machine CA is fixed, preparation only saves a draft and explicit signing uses the existing approval', async () => {
  const issuer = { ...ca, policy: { ...ca.policy, ekuTemplate: 'tls_both', leafValidityDays: 7 } };
  const { V, visit, approvals, calls, location, sign } = machineFlow({ issuer });
  const page = await visit();
  assert.match(page, /Server and client authentication/);
  assert.match(page, /Lab issuer/);
  assert.doesNotMatch(page, /Other profile/);
  assert.match(page, /#settings\/scep">SCEP or EST profile<\/a>\./);
  const field = (name) => V.form.fields.find((item) => item.name === name);
  assert.equal(field('caId'), undefined);
  assert.equal(field('validityDays').value, 7);
  assert.equal(field('validityDays').max, 7);
  assert.equal(V.form.cancel.href, '#settings/ca/vernimp/ca_1');
  const pem = '-----BEGIN CERTIFICATE REQUEST-----\nAA==\n-----END CERTIFICATE REQUEST-----';
  const values = { machineDnsName: 'node.example.test', pem, validityDays: 7 };
  assert.equal(field('machineDnsName').validate(values.machineDnsName), '');
  assert.equal(field('pem').validate(pem), '');
  V.form.onSuccess(await V.form.onSubmit(values));
  assert.deepEqual({ ...calls.at(-1).options.body }, { ...values, caId: ca.id });
  assert.equal(location.hash, '#certificates/sign-csr/draft?machine=ca_1');
  const review = await visit(location.hash);
  assert.match(review, /Unsigned draft/);
  assert.match(review, /node\.example\.test/);
  assert.match(review, /Server and client authentication/);
  assert.deepEqual(calls.map((c) => c.name), ['caProfiles', 'issuingCa', 'prepareCSR', 'csrRequest', 'caProfiles', 'issuingCa']);
  assert.equal(approvals.length, 0);
  sign();
  assert.equal(approvals.length, 1);
  const [approval] = approvals;
  assert.match(approval.body.text, /Server and client authentication/);
  assert.deepEqual({ ...approval.question }, { action: 'issue', certificateId: 'draft' });
  assert.deepEqual(Array.from(approval.subjects, (s) => s.id), ['draft', ca.id]);
  assert.deepEqual(JSON.parse(JSON.stringify(approval.request())), ['signCSR', { params: { id: 'draft' }, body: {} }]);
  let signedPage;
  V.app.reload = async () => { signedPage = await visit(location.hash); };
  V.draft = { ...V.draft, versionId: 'version', certificateId: 'inventory' };
  await approval.after();
  assert.match(signedPage, /Certificate signed/);
  assert.match(signedPage, /csr-requests\/draft\/certificate\/pem/);
  assert.match(signedPage, /#certificates\/inventory/);
  assert.doesNotMatch(signedPage, /Sign certificate…|sign-reviewed-csr/);
  sign();
  assert.equal(approvals.length, 1);
});

test('a synthetic production draft names the environment and requires a separate single-use approval', async () => {
  const { visit, calls, approvals, sign } = machineFlow({ issuer: { ...ca, environment: 'production' }, environment: 'production' });
  assert.match(await visit(), /Signing in production requires single-use approval/);
  const page = await visit('#certificates/sign-csr/draft?machine=ca_1');
  assert.match(page, /Client authentication only/);
  assert.match(page, /Production signing requires single-use approval/);
  assert.equal(approvals.length, 0);
  sign();
  assert.deepEqual(Array.from(approvals[0].subjects, (s) => s.environment), ['production', 'production']);
  assert.equal(approvals[0].silentWhenFree, undefined);
  assert.ok(calls.every(({ name }) => ['caProfiles', 'issuingCa', 'csrRequest'].includes(name)));
});

test('unknown, mismatched and unavailable machine profiles never fall back to unrestricted CSR selection', async () => {
  for (const [options, id] of [
    [{}, ''], [{}, 'missing'], [{}, 'foreign'], [{ sample: true }], [{ source: 'adcs' }],
    [{ issuer: { ...ca, id: 'other' } }], [{ issuer: { ...ca, environment: 'production' } }],
    [{ issuer: { ...ca, policy: null } }], [{ issuer: { ...ca, activeGeneration: 0 } }],
    [{ issuer: { ...ca, policy: { ...ca.policy, ekuTemplate: 'tls_server' } } }],
  ]) {
    const { V, visit } = machineFlow(options);
    assert.match(await visit('#certificates/sign-csr?machine=' + (id ?? ca.id)), /Machine request unavailable/);
    assert.equal(V.form, undefined);
  }
  for (const role of ['operator', 'viewer', 'scoped']) {
    const { V, visit, calls, sign, approvals } = machineFlow({ role });
    assert.match(await visit(), /Administrator access required/);
    assert.equal(V.form, undefined);
    assert.equal(calls.length, 0);
    await visit('#certificates/sign-csr/draft?machine=ca_1');
    sign();
    assert.equal(approvals.length, 0);
  }
});

test('machine input rejects broad identities, key files, mixed blocks and oversized uploads locally', async () => {
  const { V, visit, upload, pemField, error, calls } = machineFlow();
  await visit();
  const field = (name) => V.form.fields.find((item) => item.name === name);
  for (const name of ['*.example.test', '127.0.0.1', 'node', 'node.test.', 'user@example.test', 'node.test,alias.test']) {
    assert.ok(field('machineDnsName').validate(name));
  }
  const key = '-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----';
  const csr = '-----BEGIN CERTIFICATE REQUEST-----\nAA==\n-----END CERTIFICATE REQUEST-----';
  pemField.value = key;
  pemField.oninput();
  assert.equal(pemField.value, '');
  assert.match(error.textContent, /Private key removed/);
  pemField.value = csr;
  for (const pem of [key, csr + '\n' + key, key + '\n' + csr, csr + '\n' + csr, 'invalid']) {
    assert.ok(field('pem').validate(pem));
    upload.files = [{ size: pem.length, text: async () => pem }];
    await upload.onchange();
    assert.equal(pemField.value, '');
    assert.match(error.textContent, /one PEM certificate request/);
    assert.doesNotMatch(error.textContent, /AA==/);
  }
  upload.files = [{ size: 16385, text: () => assert.fail('oversized file read') }];
  await upload.onchange();
  assert.match(error.textContent, /16 KiB/);
  let finish;
  upload.files = [{ size: csr.length, text: () => new Promise((resolve) => { finish = resolve; }) }];
  const pending = upload.onchange();
  pemField.value = 'new input';
  pemField.oninput();
  finish(csr);
  await pending;
  assert.equal(pemField.value, 'new input');
  assert.deepEqual(calls.map((c) => c.name), ['caProfiles', 'issuingCa']);
});

test('mismatched and expired drafts cannot open approval and access errors propagate', async () => {
  const { V, visit, approvals, sign } = machineFlow();
  const review = '#certificates/sign-csr/draft?machine=ca_1';
  const draft = V.draft;
  for (const change of [{ caId: 'other' }, { certificateId: 'other' }, { environment: 'production' },
    { validityDays: 46 }, { names: ['*.example.test'] }, { names: ['node.test', 'alias.test'] }]) {
    V.draft = { ...draft, ...change };
    assert.match(await visit(review), /Request unavailable/);
    sign();
  }
  V.draft = Object.assign(new Error('internal detail'), { status: 404 });
  assert.match(await visit(review), /expire after 24 hours/);
  sign();
  assert.equal(approvals.length, 0);
  V.draft.status = 403;
  await assert.rejects(visit(review), (error) => error === V.draft);
});
