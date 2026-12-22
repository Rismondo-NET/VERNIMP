import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

// The real html, chip, table and panel helpers, so escaping and markup are the ones people get.
function load({ role = 'admin', api = {}, overrides = {} } = {}) {
  const handlers = new Map();
  const forms = [];
  const node = () => ({ classList: { toggle() {}, remove() {}, add() {} }, addEventListener() {}, removeEventListener() {}, focus() {}, showModal() {}, close() {}, querySelector: node, closest: node, querySelectorAll: () => [] });
  const document = { querySelector: node, getElementById: node, createElement: node, addEventListener() {}, documentElement: { dataset: {} } };
  const window = { Vernimp: {
    api: { isSample: () => false, keyed: () => () => 'key', call: async (name, options) => api[name]?.(options) },
    views: {}, model: {}, pieces: {}, app: { session: { user: { id: 'u', role } }, reload: async () => {} },
    actions: { handlers, register: (name, handler) => handlers.set(name, handler) }, current: { data: null, token: 1 },
  }, addEventListener() {}, matchMedia: () => ({ matches: false, addEventListener() {} }) };
  const context = vm.createContext({ window, document, location: { hash: '' }, navigator: {}, setTimeout, clearTimeout, URL, URLSearchParams, Intl, Date, console, CSS: { escape: (s) => s } });
  const run = (file) => vm.runInContext(readFileSync(new URL('../../static/' + file, import.meta.url), 'utf8'), context);
  run('ui.js');
  const V = window.Vernimp;
  V.settingsTitle = (_, description, actions) => V.ui.html`${description}${actions}`;
  V.forms = { mount: (_, spec) => forms.push(spec), explain: (e) => e.message };
  Object.assign(V.ui, overrides);
  run('views-scep.js');
  return { V, forms, handlers };
}

const caProfiles = [{ id: 'ca_1', name: 'Lab issuing CA', source: 'vernimp', environment: 'lab' }, { id: 'ca_2', name: 'Public', source: 'acme', environment: 'staging' }];
const names = { dns: ['*.example.test'], commonNames: [], ipRanges: [], emailDomains: [], upnSuffixes: [], uriPrefixes: [], subject: { O: ['Example'] } };
const profile = { id: 'scp_1', name: '<Printers>', caId: 'ca_1', environment: 'lab', enabled: true, authorization: 'one_time', names, keyTypes: ['rsa-2048'],
  keyUsages: ['digital_signature', 'key_encipherment'], extendedKeyUsages: ['client_auth'], validityDays: 90, allowRenewal: true, renewalDays: 18, maxPerHour: 60,
  allowHttp: false, status: 'active', pending: 0, url: 'https://pki.example.test/scep/scp_1', caFingerprint: 'AB:CD' };
const request = { id: 'q_1', names: ['printer01.example.test'], state: 'issued', certificateId: 'crt_1', versionId: 'ver_1', keyType: 'rsa-2048', keySha256: 'ff', createdAt: '2027-01-01T00:00:00Z' };
const page = (V, data) => (V.views['settings-scep-profile'].render({ profile, ca: caProfiles[0], caProfiles, requests: [], challenges: [], ...data })).text;

test('the profile page gives the address, the fingerprint and instructions, and escapes names', () => {
  const { V } = load();
  const out = page(V, {});
  assert.match(out, /https:\/\/pki\.example\.test\/scep\/scp_1/);
  assert.match(out, /AB:CD/);
  assert.match(out, /Set up a printer or network device/);
  assert.match(out, /&lt;Printers&gt;/);
  assert.doesNotMatch(out, /<Printers>|\bundefined\b|\[object/);
});

test('the history shows outcome and cause, and offers only fitting actions', () => {
  const { V } = load();
  const refused = { ...request, id: 'q_2', state: 'refused', certificateId: '', message: 'The challenge password is missing or wrong.' };
  const pending = { ...request, id: 'q_3', state: 'pending', certificateId: '' };
  const out = page(V, { requests: [pending, request, refused] });
  assert.match(out, /The challenge password is missing or wrong\./);
  assert.match(out, /href="#certificates\/crt_1"/);
  assert.equal(out.match(/data-action="approve-scep-request"/g).length, 1);
  assert.equal(out.match(/data-action="revoke-scep-certificate"/g).length, 1);
  assert.doesNotMatch(out, /delete-scep-profile/, 'a profile with certificates cannot be deleted');
  assert.match(page(V, { requests: [refused] }), /delete-scep-profile/);
});

test('an enrollment that retention deleted stays without names and without actions', () => {
  const { V } = load();
  const out = page(V, { requests: [{ ...request, names: [], state: 'deleted', versionId: '' }] });
  assert.match(out, /Expired and deleted/);
  assert.match(out, /Name deleted with the certificate/);
  assert.doesNotMatch(out, /data-action="(?:revoke|approve|deny)-scep/);
});

test('people without administrator rights see the state without actions', () => {
  const { V } = load({ role: 'viewer' });
  const out = page(V, { requests: [{ ...request, state: 'pending', certificateId: '' }] });
  assert.doesNotMatch(out, /data-action="(?!copy-scep-value)/);
  assert.doesNotMatch(out, /One-time challenges/);
});

test('a production profile without a grant asks for the approval of exactly this profile', async () => {
  let spec;
  const { V, forms, handlers } = load();
  V.approvals = { perform: (s) => { spec = s; } };
  const production = { ...profile, environment: 'production', status: 'grant_needed' };
  assert.match(page(V, { profile: production }), /Approve enrollment…/);
  V.current.data = { profile: production, ca: caProfiles[0] };
  handlers.get('grant-scep-profile')();
  assert.equal(forms[0].fields[0].max, 90);
  forms[0].onSubmit({ grantDays: 30 });
  assert.deepEqual(JSON.parse(JSON.stringify(spec.question)), { action: 'scep_grant_create', scepProfileId: 'scp_1' });
  assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['grantSCEPProfile', { params: { id: 'scp_1' }, body: { grantDays: 30 } }]);
});

const dnsProfiles = [{ id: 'dns_1', name: 'Zone', environment: 'staging', zones: ['example.test'] }];
const publicProfile = { ...profile, caId: 'ca_2', environment: 'staging', dnsProfileIds: ['dns_1'], keyUsages: [], extendedKeyUsages: ['server_auth'], validityDays: 0, renewalDays: 30 };

test('a public CA gets only the settings it supports, and the form says what it does not issue', async () => {
  const sent = [];
  const { V, forms } = load({ api: { createSCEPProfile: ({ body }) => { sent.push(body); return profile; } } });
  V.views['settings-scep-new'].bind(null, { caProfiles, dnsProfiles }, {}, { host: {}, onSaved: async () => {}, onCancel() {} });
  const [form] = forms;
  assert.ok(form.redrawOn.includes('caId'));
  const fields = form.fields({ caId: 'ca_2' });
  const field = (name) => fields.find((f) => f.name === name);
  assert.deepEqual([...field('caId').options].map((o) => o.value), ['ca_1', 'ca_2']);
  assert.match(field('publicLimits').value, /User names.*internal names.*only for client authentication/);
  assert.deepEqual([...field('authorization').options].map((o) => o.value), ['one_time', 'manual', 'intune']);
  for (const name of ['commonNames', 'ipRanges', 'emailDomains', 'upnSuffixes', 'uriPrefixes', 'extendedKeyUsages', 'keyUsage', 'validityDays']) assert.equal(field(name), undefined, name);
  await form.onSubmit({ name: 'Edge', caId: 'ca_2', authorization: 'one_time', dnsProfileIds: ['dns_1'], dns: ['*.example.test'], ipRanges: ['192.0.2.0/24'], keyUsage: 'ca',
    keyTypes: ['rsa-2048'], validityDays: 30, renewalDays: null, maxPerHour: 60, allowRenewal: true }, { keyFor: () => 'k' });
  const body = JSON.parse(JSON.stringify(sent[0]));
  assert.deepEqual([body.dnsProfileIds, body.keyUsages, body.extendedKeyUsages, body.validityDays, body.names.dns, body.names.ipRanges],
    [['dns_1'], [], ['server_auth'], 0, ['*.example.test'], []], 'values typed for another CA are not sent');
});

test('a profile of a public CA shows its orders and never links to a VERNIMP CA', () => {
  const { V } = load();
  const out = page(V, { profile: publicProfile, ca: caProfiles[1], dnsProfiles, requests: [{ ...request, id: 'q_4', state: 'issuing' }, request] });
  assert.match(out, /Waiting for the public CA/);
  assert.match(out, /Registration certificate fingerprint/);
  assert.match(out, /Set by the CA/);
  assert.match(out, /Zone/);
  assert.equal(out.match(/Open to revoke/g).length, 1);
  assert.doesNotMatch(out, /settings\/ca\/vernimp|revoke-scep-certificate|approve-scep-request|undefined/);
  assert.doesNotMatch(out, /delete-scep-profile/, 'an open order keeps the profile');
});

test('the form sends one policy, keeps settings on edit and never keeps a challenge', async () => {
  const sent = [];
  const saved = [];
  const { V, forms } = load({ api: { createSCEPProfile: ({ body }) => { sent.push(body); return { ...profile, challenge: 'synthetic-challenge' }; } } });
  V.views['settings-scep-new'].bind(null, { caProfiles }, {}, { host: {}, onSaved: async (r) => saved.push({ ...r }), onCancel() {} });
  const [form] = forms;
  const fields = form.fields({});
  const field = (name) => fields.find((f) => f.name === name);
  assert.deepEqual([...field('caId').options].map((o) => o.value), ['ca_1'], 'a public CA needs a DNS provider');
  assert.match(field('subject').validate(['X=1']), /Line 1/);
  assert.equal(field('subject').validate(['O=Example', 'ou=Print room']), '');
  assert.match(field('dns').validate([], { dns: [] }), /at least one/);
  const result = await form.onSubmit({ name: 'Printers', caId: 'ca_1', authorization: 'static', dns: ['*.example.test'], subject: ['O=Example', 'ou=A', 'OU=B'],
    keyTypes: ['rsa-2048'], keyUsage: 'ca', extendedKeyUsages: [], validityDays: null, renewalDays: null, maxPerHour: 60, allowRenewal: true, allowHttp: false }, { keyFor: () => 'k' });
  assert.deepEqual(JSON.parse(JSON.stringify(sent[0].names.subject)), { O: ['Example'], OU: ['A', 'B'] });
  assert.equal(sent[0].validityDays, 0);
  assert.equal(sent[0].keyUsages.length, 0, 'the CA decides without a choice');
  await form.onSuccess(result);
  assert.equal(saved[0].challenge, '');
  assert.equal(V.views['settings-scep-new'].destination(profile), '#settings/scep/scp_1');
});

const intune = { tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002' };
const intuneProfile = { ...profile, authorization: 'intune', intune, intuneCertificate: { pem: 'public', sha256: 'aa'.repeat(32), expiresAt: '2027-12-01T00:00:00Z', replacing: false } };

test('an Intune profile gives the certificate, the permissions and the settings for both Intune profiles', () => {
  const { V } = load();
  const out = page(V, { profile: intuneProfile });
  for (const part of [intune.tenantId, intune.clientId, 'scep_challenge_provider', 'Application.Read.All', 'Grant admin consent', 'Trusted certificate', 'SCEP Server URLs', 'at most 20 %', 'download-scep-intune-certificate', 'check-scep-intune'])
    assert.ok(out.includes(part), part);
  assert.doesNotMatch(out, /Set up a printer|One-time challenges|undefined|\[object/);
  assert.match(page(V, { profile: { ...intuneProfile, intuneCertificate: { ...intuneProfile.intuneCertificate, replacing: true } } }), /uses the previous one until Entra ID accepts/);
  const expired = page(V, { profile: { ...intuneProfile, status: 'credential_needed', intuneCertificate: undefined } });
  assert.equal(expired.match(/replace-scep-intune-certificate/g).length, 1);
  assert.doesNotMatch(expired, /check-scep-intune|download-scep-intune/);
  const viewer = load({ role: 'viewer' });
  assert.doesNotMatch(page(viewer.V, { profile: intuneProfile }), /scep-intune/);
});

test('the history says when Intune has no report and the device has no certificate', () => {
  const { V } = load();
  const out = page(V, { profile: intuneProfile, requests: [{ ...request, report: 'pending' }, { ...request, id: 'q_5', report: 'failed', message: 'Revoke the certificate.' }, { ...request, id: 'q_6', report: 'sent' }] });
  assert.equal(out.match(/Reporting to Intune/g).length, 1);
  assert.equal(out.match(/Issued, not delivered/g).length, 1);
  assert.equal(out.match(/revoke-scep-certificate/g).length, 3);
});

test('the form asks for both Entra IDs with Intune only, and turning a profile off keeps them', async () => {
  const sent = [];
  const { V, forms, handlers } = load({ overrides: { toast() {} }, api: { createSCEPProfile: ({ body }) => { sent.push(body); return intuneProfile; }, updateSCEPProfile: ({ body }) => { sent.push(body); return intuneProfile; } } });
  V.views['settings-scep-new'].bind(null, { caProfiles }, {}, { host: {}, onSaved: async () => {}, onCancel() {} });
  const tenant = forms[0].fields({}).find((f) => f.name === 'tenantId');
  assert.equal(tenant.showWhen({ authorization: 'intune' }), true);
  assert.equal(tenant.showWhen({ authorization: 'one_time' }), false);
  assert.match(tenant.validate('example.test'), /Enter the ID/);
  assert.equal(tenant.validate(' ' + intune.tenantId + ' '), '');
  const values = { name: 'Clients', caId: 'ca_1', ...intune, commonNames: ['*'], keyTypes: ['rsa-2048'], keyUsage: 'ca', extendedKeyUsages: [], maxPerHour: 60, allowRenewal: true };
  await forms[0].onSubmit({ ...values, authorization: 'intune' }, { keyFor: () => 'k' });
  await forms[0].onSubmit({ ...values, authorization: 'one_time' }, { keyFor: () => 'k' });
  V.current.data = { profile: { ...intuneProfile, enabled: false }, ca: caProfiles[0] };
  await handlers.get('start-scep-profile')();
  assert.deepEqual(JSON.parse(JSON.stringify(sent.map((b) => b.intune || null))), [intune, null, intune]);
});
