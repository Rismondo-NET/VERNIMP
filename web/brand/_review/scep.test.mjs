import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

// The real html, chip, table and panel helpers, so escaping and markup are the ones people get.
function load({ role = 'admin', api = {}, overrides = {} } = {}) {
  const handlers = new Map();
  const forms = [];
  const choosers = [];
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
  run('parts.js');
  const V = window.Vernimp;
  V.settingsTitle = (_, description, actions) => V.ui.html`${description}${actions}`;
  V.forms = { mount: (_, spec) => forms.push(spec), explain: (e) => e.message };
  Object.assign(V.ui, overrides);
  V.adcs = { chooser: (spec) => { choosers.push(spec); return () => {}; } };
  run('views-scep.js');
  return { V, forms, handlers, choosers };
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

test('attempts show the address and next step separately from enrollments, without client text', async () => {
  const marker = 'never-copy-this.example.test';
  const row = { sources: [{ source: '192.0.2.9' }], protocol: 'scep', profileId: profile.id, count: 12, firstAt: '2026-03-20T08:00:00Z', lastAt: '2026-03-21T08:00:00Z',
    message: 'The server could not read the request.', nextStep: 'Check the device settings.', body: marker, challenge: marker, password: marker, authorization: marker };
  const sources = Array.from({ length: 30 }, (_, i) => ({ source: '192.0.2.' + (10 + i), count: 100, firstAt: row.firstAt, lastAt: row.lastAt }));
  const tls = { ...row, sources, count: 3000, protocol: 'est', profileId: undefined, cause: 'client_key', message: 'The device could not prove it holds the key for its certificate.' };
  const { V } = load({ role: 'viewer', api: { scepProfile: () => profile, caProfiles: () => ({ caProfiles }), dnsProfiles: () => ({ dnsProfiles: [] }),
    scepRequests: () => ({ requests: [request], attempts: [row] }), scepProfiles: () => ({ profiles: [profile], attempts: [row] }) } });
  const list = V.views['settings-scep'], detail = V.views['settings-scep-profile'];
  const data = await list.load();
  const profilePage = detail.render(await detail.load({ id: profile.id })).text;
  for (const out of [list.render(data).text, profilePage]) {
    for (const text of [row.sources[0].source, row.message, row.nextStep, '12 attempts', '20 Mar 2026', '21 Mar 2026', 'restart']) assert.ok(out.includes(text), text);
    assert.doesNotMatch(out, /never-copy-this|192\.0\.2\.5|<Printers>|\bundefined\b/);
  }
  assert.match(profilePage, /printer01\.example\.test/);
  assert.match(page(V, { requests: [request] }), /<summary>Missing a request\?<\/summary>.*href="#settings\/scep"/s);
  const noisy = Array.from({ length: 5 }, () => ({ ...row, cause: 'password', message: 'Missing password.' }));
  const all = list.render({ ...data, attempts: noisy, unmatchedAttempts: [tls] }).text;
  assert.ok(all.indexOf(tls.message) >= 0 && all.indexOf(tls.message) < all.indexOf('Missing password.'));
  assert.match(all, /<summary>30 addresses<\/summary>/);
  assert.match(all, /3,?000 attempts/);
  assert.equal(all.match(/100 attempts/g).length, 30);
  assert.equal(all.split(tls.message).length, 2);
  assert.match(all, /192\.0\.2\.39/);
  const full = { ...tls, sources: [...sources, { ...sources[0], source: '192.0.2.40' }, { ...sources[0], source: '192.0.2.41' }], count: 3200, moreSources: true };
  assert.match(list.render({ ...data, unmatchedAttempts: [full] }).text, /Counts cover only the 32 most recent sources/);
  assert.match(all, /No profile identified/);
  assert.doesNotMatch(all, /never-copy-this/);
  const empty = list.render({ ...data, attempts: [] }).text;
  assert.match(empty, /these profiles/);
  for (const out of [empty, list.render(data).text, profilePage]) {
    assert.match(out, /[Aa]n administrator/);
    assert.doesNotMatch(out, /platform administrator/);
  }
  V.app.session.activeTenantId = 'tenant_1';
  for (const out of [list.render({ ...data, attempts: [] }).text, list.render(data).text, page(V, {})]) {
    assert.match(out, /platform administrator/);
  }
  assert.match(list.render({ ...data, attempts: [], unmatchedAttempts: [] }).text, /without sending a request/);
  assert.doesNotMatch(empty, /is-amber|is-red|No profile identified/);
});

test('a source can represent a whole IPv6 network on the list and the profile', () => {
  const { V } = load();
  const row = { protocol: 'est', profileId: profile.id, count: 1, lastAt: '2026-03-20T08:00:00Z' };
  const v6 = { source: '2001:db8::/64', count: 1, lastAt: row.lastAt };
  const v4 = { ...v6, source: '192.0.2.1' };
  const list = V.views['settings-scep'];
  for (const sources of [[v6], [v4, v6]]) {
    const attempts = [{ ...row, sources }];
    for (const out of [list.render({ profiles: [profile], caProfiles, attempts }).text, page(V, { attempts })]) {
      assert.match(out, /IPv6 addresses in the same \/64 network count as one source/);
    }
  }
  assert.doesNotMatch(page(V, { attempts: [{ ...row, sources: [v4] }] }), /IPv6 addresses/);
});

test('the history shows outcome and cause, and offers only fitting actions', () => {
  const { V } = load();
  const refused = { ...request, id: 'q_2', state: 'refused', certificateId: '', message: 'The challenge or enrollment secret is missing or wrong.' };
  const pending = { ...request, id: 'q_3', state: 'pending', certificateId: '' };
  const out = page(V, { requests: [pending, request, refused] });
  assert.match(out, /The challenge or enrollment secret is missing or wrong\./);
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
  const { V, forms, handlers } = load({ overrides: { openEditor: () => ({ addEventListener() {} }), $: () => ({ querySelector: () => ({ focus() {} }) }) } });
  V.approvals = { perform: (s) => { spec = s; } };
  const production = { ...profile, environment: 'production', status: 'grant_needed' };
  assert.match(page(V, { profile: production }), /Approve enrollment…/);
  V.current.data = { profile: production, ca: caProfiles[0] };
  handlers.get('grant-scep-profile')({ dataset: {} });
  const [days] = forms[0].fields;
  assert.deepEqual([days.name, days.value, days.min, days.max], ['grantDays', 90, 1, 36500]);
  assert.match(days.hintFor(365), /^If you approve it now, it ends on /);
  for (const wrong of [0, 36501, 1.5, NaN, null]) assert.equal(days.hintFor(wrong), 'Choose 1 to 36500 days.');
  forms[0].onSubmit({ grantDays: 30 });
  assert.deepEqual(JSON.parse(JSON.stringify(spec.question)), { action: 'scep_grant_create', scepProfileId: 'scp_1', grantDays: 30 });
  assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['grantSCEPProfile', { params: { id: 'scp_1' }, body: { grantDays: 30 } }]);
});

const dnsProfiles = [{ id: 'dns_1', name: 'Zone', environment: 'staging', zones: ['example.test'] }];
const publicProfile = { ...profile, caId: 'ca_2', environment: 'staging', dnsProfileIds: ['dns_1'], keyUsages: [], extendedKeyUsages: ['server_auth'], validityDays: 0, renewalDays: 30 };

test('a public CA gets only the settings it supports, and the form says what it does not issue', async () => {
  const sent = [];
  const { V, forms } = load({ api: { createSCEPProfile: ({ body }) => { sent.push(body); return profile; } } });
  V.views['settings-scep-new'].bind({ addEventListener() {} }, { caProfiles, dnsProfiles }, {}, { host: {}, onSaved: async () => {}, onCancel() {} });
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
  const out = page(V, { profile: { ...publicProfile, caFingerprintOf: 'registration_authority' }, ca: caProfiles[1], dnsProfiles, requests: [{ ...request, id: 'q_4', state: 'issuing' }, request] });
  assert.match(out, /Waiting for the public CA/);
  assert.match(out, /Registration certificate fingerprint/);
  assert.match(out, /Set by the CA/);
  assert.match(out, /Zone/);
  assert.equal(out.match(/Open to revoke/g).length, 1);
  assert.doesNotMatch(out, /settings\/ca\/vernimp|revoke-scep-certificate|approve-scep-request|undefined/);
  assert.doesNotMatch(out, /delete-scep-profile/, 'an open order keeps the profile');
});

const adcsCA = { id: 'ca_3', name: 'Office CA', source: 'adcs-agent', environment: 'production', adcs: { hostId: 'h_1', hostIds: ['h_1', 'h_2'], agents: [{ id: 'h_1', name: 'agent1.example.test' }, { id: 'h_2', name: '<agent2>' }], caConfig: 'ca01.example.test\\Office CA', template: 'WebServer' } };
const adcsProfile = { ...profile, caId: 'ca_3', issuer: 'adcs', template: 'DeviceAuth', environment: 'production', validityDays: 0, renewalDays: 30, grantId: 'apr_1', grantState: 'active', grantExpiresAt: '2027-03-01T00:00:00Z' };
const plain = (value) => JSON.parse(JSON.stringify(value));

test('an AD CS CA asks for the template and its uses and warns about client authentication', async () => {
  const sent = [];
  const { V, forms, choosers } = load({ api: { createSCEPProfile: ({ body }) => { sent.push(body); return profile; } } });
  V.views['settings-scep-new'].bind({ addEventListener() {} }, { caProfiles: [...caProfiles, adcsCA] }, {}, { host: {}, onSaved: async () => {}, onCancel() {} });
  const [form] = forms;
  const fields = form.fields({ caId: 'ca_3' });
  const field = (name) => fields.find((f) => f.name === name);
  assert.deepEqual([...field('caId').options].map((o) => o.label), ['Lab issuing CA (lab)', 'Office CA (AD CS, production)']);
  assert.equal(field('template').required, true);
  assert.match(field('template').validate({ template: 'Device Auth' }), /not the display name/);
  assert.equal(field('template').validate({ template: 'DeviceAuth' }), '');
  // The shared chooser judges for devices, and a redraw keeps only a template of the same CA.
  const chooser = (template) => { form.fields({ caId: 'ca_3', template }).find((f) => f.name === 'template').enhance(null, null, null); return choosers.at(-1); };
  assert.deepEqual([chooser().devices, chooser().ca, plain(chooser().agents()).length], [true, 'ca01.example.test\\Office CA', 2]);
  assert.equal(chooser({ caConfig: 'ca01.example.test\\Office CA', template: 'DeviceAuth' }).value.template, 'DeviceAuth');
  assert.equal(chooser({ caConfig: 'other.example.test\\Other CA', template: 'DeviceAuth' }).value.template, '');
  assert.deepEqual([...field('authorization').options].map((o) => o.value), ['one_time', 'manual', 'intune'], 'the CA would see a shared challenge');
  for (const name of ['commonNames', 'dns', 'ipRanges', 'emailDomains', 'upnSuffixes', 'uriPrefixes', 'subject']) assert.ok(field(name), name);
  assert.equal(field('validityDays'), undefined);
  assert.equal(field('publicLimits'), undefined);
  assert.equal(field('extendedKeyUsages').required, true);
  assert.equal([...field('keyUsage').options][0].value, 'digital_signature,key_encipherment', 'the first option replaces the choice of another CA');
  assert.match(field('agentLimits').value, /adcs-operations\.json/);
  assert.equal(field('agentLimits').showWhen({ emailDomains: [''], uriPrefixes: ['https://example.test/devices'] }), false);
  for (const names of [{ emailDomains: ['example.test'] }, { upnSuffixes: ['example.test'] }, { subject: ['O=Example', ' emailaddress = *@example.test'] }, { uriPrefixes: ['tag:microsoft.com,2022-09-14:sid:'] }]) assert.equal(field('agentLimits').showWhen(names), true);
  assert.equal(field('clientAuthNote').showWhen({ extendedKeyUsages: ['server_auth'] }), false);
  assert.equal(field('clientAuthNote').showWhen({ extendedKeyUsages: ['client_auth'] }), true);
  assert.match(field('clientAuthNote').value, /KB5014754/);
  assert.equal(form.fields({ caId: 'ca_1' }).find((f) => f.name === 'template'), undefined);
  await form.onSubmit({ name: 'Notebooks', caId: 'ca_3', template: { caConfig: 'ca01.example.test\\Office CA', template: 'DeviceAuth' }, authorization: 'one_time', dns: ['*.example.test'], keyUsage: 'digital_signature', extendedKeyUsages: ['client_auth'],
    keyTypes: ['rsa-2048'], validityDays: 30, renewalDays: null, maxPerHour: 60, allowRenewal: true }, { keyFor: () => 'k' });
  assert.deepEqual([sent[0].template, sent[0].validityDays, plain(sent[0].keyUsages), plain(sent[0].extendedKeyUsages)], ['DeviceAuth', 0, ['digital_signature'], ['client_auth']]);
});

test('an AD CS profile shows the template, the CA request and why the agent or the CA refused', () => {
  const { V } = load();
  const waiting = { ...request, id: 'q_5', state: 'issuing', adcsRequestId: 73, caMessage: '<Taken under submission>' };
  const refused = { ...request, id: 'q_6', state: 'refused', certificateId: 'crt_2', adcsRequestId: 74, message: 'The CA refused the request.' };
  const show = (data) => page(V, { profile: adcsProfile, ca: adcsCA, requests: [], ...data });
  const out = show({ requests: [{ ...request, adcsRequestId: 72 }, waiting, refused] });
  assert.match(out, /DeviceAuth/);
  assert.match(out, /Set by the template/);
  assert.match(out, /href="#settings\/ca\/adcs\/ca_3"/);
  assert.match(out, /Waiting for AD CS/);
  assert.match(out, /A CA manager may have to issue the request/);
  assert.match(out, /AD CS request 73: &lt;Taken under submission&gt;/);
  assert.match(out, /The CA refused the request\..*AD CS request 74/s);
  assert.equal(out.match(/data-action="record-scep-revocation"/g).length, 1);
  assert.doesNotMatch(out, /public CA|revoke-scep-certificate|settings\/ca\/vernimp|undefined|\[object|NaN|Infinity/i);
  const renewed = { ...request, id: 'q_7', renewal: true, renewsRevoked: true };
  assert.match(show({ requests: [renewed] }), /A certificate that this one was renewed from is revoked\..*Revoke it too\./s);
  assert.doesNotMatch(show({ requests: [{ ...renewed, revoked: true }] }), /Revoke it too/);
  const outdated = { ...adcsProfile, status: 'agent_update_needed' };
  const ordinary = show({ profile: outdated });
  assert.ok(ordinary.includes('1.1.42') && ordinary.includes('href="#agents"') && !ordinary.includes('1.1.51'));
  const windows = show({ profile: { ...outdated, authorization: 'intune', intune } });
  assert.ok(windows.includes('Windows requests with a validity period wait') && windows.includes('1.1.51'));
  assert.ok(windows.includes('without a validity period') && windows.includes('1.1.42') && windows.includes('href="#agents"'));
  assert.match(out, /agent1\.example\.test, &lt;agent2&gt;/);
  assert.match(show({ profile: { ...adcsProfile, unapprovedAgents: ['<agent2>'] } }), /does not name &lt;agent2&gt;.*Approve enrollment/s);
  assert.match(show({ profile: { ...adcsProfile, status: 'grant_needed', grantState: 'scope_changed' } }), /none of the approved Windows agents is left.*Approve enrollment/s);
  assert.doesNotMatch(show({ profile: { ...adcsProfile, authorization: 'intune', intune: { tenantId: 't', clientId: 'c' } } }), /NaN|Infinity|Renewal threshold/);
});

const registrations = { ca_3: [{ id: 'crt_r', name: '<pki.example.test>', expiresAt: '2027-05-01T00:00:00Z' }, { id: 'crt_w', name: 'web.example.test', expiresAt: '2027-05-01T00:00:00Z', problem: 'key_usage', message: 'its key usage has to allow both' }] };
const registrationForm = (fields) => ({ field: fields.find((f) => f.name === 'registrationCertificateId'), warning: fields.find((f) => f.name === 'registrationWarning') });

test('a SCEP profile of AD CS offers the certificates that fit as its registration certificate', () => {
  const { V, forms } = load();
  const bind = (list) => { V.views['settings-scep-new'].bind({ addEventListener() {} }, { caProfiles: [...caProfiles, adcsCA], estAvailable: true, registrations: list }, {}, { host: {}, onSaved: async () => {}, onCancel() {} }); return forms.at(-1); };
  const form = bind(registrations);
  const { field, warning } = registrationForm(form.fields({ caId: 'ca_3' }));
  assert.equal(field.value, 'crt_r', 'the only one that fits is chosen');
  assert.deepEqual([...field.options].map((o) => o.value), ['', 'crt_r']);
  assert.match(field.options[1].label, /<pki\.example\.test> \(valid until .*2027\)/);
  assert.match(field.hint, /Windows and Microsoft Intune need a certificate from the same CA/);
  assert.doesNotMatch(field.hint, /issued none/);
  assert.equal(warning.showWhen({ authorization: 'intune', registrationCertificateId: '' }), true);
  assert.equal(warning.showWhen({ authorization: 'intune', registrationCertificateId: 'crt_r' }), false);
  assert.equal(warning.showWhen({ authorization: 'one_time', registrationCertificateId: '' }), false);
  assert.equal(registrationForm(form.fields({ caId: 'ca_3', registrationCertificateId: '' })).field.value, '', 'a redraw keeps the choice of none');
  assert.equal(registrationForm(form.fields({ caId: 'ca_3', registrationCertificateId: 'of_another_ca' })).field.value, 'crt_r');
  const second = { ca_3: [...registrations.ca_3, { id: 'crt_s', name: 'second.example.test', expiresAt: '2027-06-01T00:00:00Z' }] };
  assert.equal(registrationForm(bind(second).fields({ caId: 'ca_3' })).field.value, '', 'with two, a person decides');
  const none = registrationForm(bind({ ca_3: registrations.ca_3.slice(1) }).fields({ caId: 'ca_3' })).field;
  assert.equal(none.value, '');
  assert.match(none.hint, /issued none that fits.*Not usable: web\.example\.test, because its key usage/);
  assert.match(none.help.text, /data-registration-add/);
  for (const values of [{ caId: 'ca_3', protocol: 'est' }, { caId: 'ca_1' }, { caId: 'ca_2' }]) assert.equal(registrationForm(form.fields(values)).field, undefined);
});

test('the registration certificate is sent, and turning a profile on or editing it keeps it', async () => {
  const sent = [];
  const { V, forms, handlers } = load({ api: { createSCEPProfile: ({ body }) => { sent.push(body); return profile; }, updateSCEPProfile: ({ body }) => { sent.push(body); return adcsProfile; } },
    overrides: { toast() {}, openEditor: () => ({ addEventListener() {} }), focusEditor() {}, $: () => ({ querySelector: () => null, addEventListener() {} }) } });
  const values = { name: 'Notebooks', caId: 'ca_3', template: { template: 'DeviceAuth' }, authorization: 'one_time', dns: ['*.example.test'], keyUsage: 'digital_signature', extendedKeyUsages: ['client_auth'], keyTypes: ['rsa-2048'], allowRenewal: true };
  const data = { caProfiles: [...caProfiles, adcsCA], estAvailable: true, registrations };
  V.views['settings-scep-new'].bind({ addEventListener() {} }, data, {}, { host: {}, onSaved: async () => {}, onCancel() {} });
  await forms[0].onSubmit({ ...values, registrationCertificateId: 'crt_r' }, { keyFor: () => 'k' });
  await forms[0].onSubmit({ ...values, protocol: 'est', estKeyTypes: ['rsa-2048'], registrationCertificateId: 'crt_r' }, { keyFor: () => 'k' });
  assert.deepEqual(sent.map((b) => b.registrationCertificateId), ['crt_r', undefined]);
  // One that does not work any more stays in the form, marked, until a person replaces it.
  const broken = { ...adcsProfile, registrationCertificateId: 'crt_old', registrationCertificate: { id: 'crt_old', name: 'old.example.test', problem: 'expired', message: 'it has expired. Renew it' } };
  V.current.data = { profile: broken, ca: adcsCA, ...data };
  await handlers.get('start-scep-profile')();
  assert.equal(sent[2].registrationCertificateId, 'crt_old');
  handlers.get('edit-scep-profile')({ dataset: {} });
  const { field } = registrationForm(forms.at(-1).fields({}));
  assert.deepEqual([field.value, field.options[1].label, field.options.length], ['crt_old', 'old.example.test (cannot be used)', 3]);
});

test('the profile page shows the registration certificate, what is wrong with it and which fingerprint to compare', () => {
  const { V } = load();
  const good = { ...adcsProfile, registrationCertificateId: 'crt_r', registrationCertificate: { id: 'crt_r', name: '<pki.example.test>', expiresAt: '2027-05-01T00:00:00Z' }, caFingerprint: 'AB:CD', caFingerprintOf: 'issuing_ca', caThumbprint: 'a1b2' };
  const show = (p) => page(V, { profile: p, ca: adcsCA });
  const out = show(good);
  assert.match(out, /<dt>CA fingerprint \(SHA-256\)/);
  assert.match(out, /CA thumbprint \(SHA-1\).*a1b2.*Windows shows it/s);
  assert.match(out, /href="#certificates\/crt_r">&lt;pki\.example\.test&gt;<\/a>\s*<small>Valid until/);
  assert.doesNotMatch(out, /registration certificate of VERNIMP|undefined|\[object|<pki/);
  const without = show({ ...adcsProfile, caFingerprintOf: 'registration_authority' });
  assert.match(without, /Registration certificate fingerprint \(SHA-256\)/);
  assert.match(without, /Made by VERNIMP<small>Windows devices cannot use this profile/);
  assert.doesNotMatch(without, /SHA-1\)|undefined/);
  const broken = show({ ...good, status: 'registration_needed', registrationCertificate: { ...good.registrationCertificate, problem: 'revoked', message: 'its current version is revoked. Renew it' } });
  assert.match(broken, /Needs a registration certificate.*its current version is revoked\. Renew it\..*does not use another one instead.*Choose another certificate/s);
  assert.match(show({ ...good, status: 'registration_needed', registrationCertificate: { id: 'crt_r', name: '', problem: 'missing', message: 'it does not exist or was deleted' } }), /because the chosen certificate cannot be/);
  assert.match(show({ ...good, registrationCertificate: { ...good.registrationCertificate, otherIssuer: true } }), /now signs with a new CA certificate/);
  assert.match(show({ ...good, registrationCertificate: { ...good.registrationCertificate, delivered: true } }), /&lt;pki\.example\.test&gt;<\/a>\. Whoever has its key on that system.*Choose another certificate/s);
  assert.match(show({ ...good, status: 'registration_needed', registrationCertificate: { ...good.registrationCertificate, problem: 'expired', message: 'it has expired', delivered: true } }), /it has expired.*A delivery is or was set up/s);
  assert.doesNotMatch(out, /A delivery is or was set up/);
  const managed = { ...adcsProfile, authorization: 'intune', intune: { tenantId: 't', clientId: 'c' } };
  assert.match(show(managed), /Windows devices cannot enroll\. They need a registration certificate from Office CA.*data-action="edit-scep-profile"/s);
  assert.doesNotMatch(show({ ...good, authorization: 'intune', intune: managed.intune }), /Windows devices cannot enroll/);
});

test('a revocation at AD CS is only recorded, and the dialog says so', async () => {
  const calls = [];
  let shown;
  const buttons = {};
  const { V, handlers } = load({ api: { recordSCEPRevocation: (o) => { calls.push(o); } }, overrides: {
    openModal: (content) => { shown = content.text; return {}; }, closeModal() {}, $: (selector) => (buttons[selector] ||= { focus() {} }) } });
  V.current.data = { profile: adcsProfile, ca: adcsCA, requests: [{ ...request, adcsRequestId: 72 }] };
  handlers.get('record-scep-revocation')({ dataset: { id: 'q_1' } });
  assert.match(shown, /First revoke the certificate at Office CA.*under request 72\. VERNIMP cannot do that/s);
  assert.equal(calls.length, 0, 'the dialog alone records nothing');
  await buttons['#scep-decision-confirm'].onclick();
  assert.deepEqual(plain(calls[0].params), { id: 'scp_1', request: 'q_1' });
});

test('the certificate page records the revocation of one version at AD CS', async () => {
  const calls = [];
  let shown;
  const buttons = {};
  const { V, handlers } = load({ api: { recordSCEPRevocation: (o) => { calls.push(o); } }, overrides: {
    openModal: (content) => { shown = content.text; return {}; }, closeModal() {}, $: (selector) => (buttons[selector] ||= { focus() {} }) } });
  const version = (id, number, more) => ({ id, number, serial: 'a1b2', notAfter: '2027-03-22T08:00:00Z', ...more });
  V.current.data = { id: 'crt_1', names: ['<laptop.example.test>'], caProfile: 'Office CA', versions: [
    version('v2', 2, { adcsDevice: { profileId: 'scp_1', id: 'q_9', requestId: 91 } }),
    version('v1', 1, { caProfile: 'Earlier CA', adcsDevice: { profileId: 'scp_1', id: 'q_1', requestId: 72 } }), version('v0', 0, {})] };
  handlers.get('record-version-revocation')({ dataset: { id: 'v0' } });
  assert.equal(shown, undefined, 'a version of another source has nothing to record');
  handlers.get('record-version-revocation')({ dataset: { id: 'v1' } });
  assert.match(shown, /Mark version 1 as revoked.*&lt;laptop\.example\.test&gt;.*a1b2.*First revoke the certificate at Earlier CA.*under request 72\. VERNIMP cannot do that/s);
  assert.equal(calls.length, 0, 'the dialog alone records nothing');
  await buttons['#scep-decision-confirm'].onclick();
  assert.deepEqual(plain(calls[0].params), { id: 'scp_1', request: 'q_1' });
});

test('turning an AD CS profile on keeps its template', async () => {
  const sent = [];
  const { V, handlers } = load({ api: { updateSCEPProfile: ({ body }) => { sent.push(body); return adcsProfile; } }, overrides: { toast() {} } });
  V.current.data = { profile: { ...adcsProfile, enabled: false, revision: 'opened' }, ca: adcsCA };
  await handlers.get('start-scep-profile')();
  assert.equal(sent[0].revision, 'opened');
  assert.deepEqual([sent[0].template, sent[0].enabled, sent[0].validityDays], ['DeviceAuth', true, 0]);
});

test('the form sends one policy, keeps settings on edit and never keeps a challenge', async () => {
  const sent = [];
  const saved = [];
  const { V, forms } = load({ api: { createSCEPProfile: ({ body }) => { sent.push(body); return { ...profile, challenge: 'synthetic-challenge' }; } } });
  V.views['settings-scep-new'].bind({ addEventListener() {} }, { caProfiles }, {}, { host: {}, onSaved: async (r) => saved.push({ ...r }), onCancel() {} });
  const [form] = forms;
  const fields = form.fields({});
  const field = (name) => fields.find((f) => f.name === name);
  assert.deepEqual([...field('caId').options].map((o) => o.value), ['ca_1'], 'a public CA needs a DNS provider');
  assert.match(field('subject').validate(['X=1']), /Line 1/);
  assert.equal(field('subject').validate(['O=Example', 'ou=Print room', 'emailAddress=*@example.test', 'DC=example', 'uid=7', 'unstructuredName=*', 'unstructuredAddress=*']), '');
  assert.match(field('subject').hint, /UNSTRUCTUREDADDRESS\. The certificate contains them/);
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
  const polling = 'Windows checks a pending request three times, one minute apart.';
  assert.ok(out.includes(polling) && out.includes('new request at the next Intune sync') && out.includes('earlier certificate'));
  assert.ok(!page(V, { profile }).includes(polling));
  assert.match(page(V, { profile: { ...intuneProfile, intuneCertificate: { ...intuneProfile.intuneCertificate, replacing: true } } }), /uses the previous one until Entra ID accepts/);
  const expired = page(V, { profile: { ...intuneProfile, status: 'credential_needed', intuneCertificate: undefined } });
  assert.equal(expired.match(/replace-scep-intune-certificate/g).length, 1);
  assert.doesNotMatch(expired, /check-scep-intune|download-scep-intune/);
  const viewer = load({ role: 'viewer' });
  assert.doesNotMatch(page(viewer.V, { profile: intuneProfile }), /scep-intune/);
});

const script = { script: '# script', appName: 'VERNIMP <Clients>', certificateProfiles: ['VERNIMP <Clients>, issuing CA', 'VERNIMP <Clients>, root CA'], scepProfile: 'VERNIMP <Clients>, device certificate', subject: 'CN={{AAD_Device_ID}}' };
const unconnected = { ...intuneProfile, intune: undefined, status: 'connect_needed' };

test('the Intune guide warns only for a known validity below five days', () => {
  const { V } = load();
  const hint = 'Microsoft recommends at least 5 days';
  const short = page(V, { profile: { ...unconnected, validityDays: 4, allowRenewal: false }, script });
  assert.ok(short.includes(hint) && short.includes('before installation'));
  const template = (validitySeconds) => page(V, { ca: adcsCA, profile: { ...adcsProfile, authorization: 'intune', intune },
    script: { ...script, validitySeconds } });
  assert.ok(template(5 * 86400 - 1).includes(hint));
  for (const out of [template(5 * 86400), template(undefined), page(V, { profile: { ...intuneProfile, validityDays: 5 } }),
    page(V, { profile: { ...profile, validityDays: 4 } })]) assert.ok(!out.includes(hint));
});

test('a profile without IDs offers the script first and names everything it changes', () => {
  const { V } = load();
  const out = page(V, { profile: unconnected, script });
  assert.match(out, /Connect to Intune/);
  assert.match(out, /not connected to Intune yet, so devices cannot enroll/);
  assert.equal(out.match(/class="[^"]*primary/g).length, 1, 'one primary action');
  assert.match(out, /class="primary"[^>]*data-action="copy-scep-intune-script"|data-action="copy-scep-intune-script"[^>]*class="primary"/);
  assert.ok(out.indexOf('copy-scep-intune-script') < out.indexOf('What the script needs and changes'), 'the button comes before the details');
  assert.ok(out.indexOf('copy-scep-intune-script') < out.indexOf('Set up by hand') && out.indexOf('Set up by hand') < out.indexOf('CA fingerprint'), 'what is left to do comes first');
  for (const part of ['PowerShell 7', 'Global Administrator', 'Intune Administrator', 'VERNIMP &lt;Clients&gt;</strong>, without a password', 'What the script needs and changes', 'scep_challenge_provider', 'Application.Read.All', 'issuing CA', 'root CA', 'device certificate', 'CN={{AAD_Device_ID}}', 'assigned to nobody', 'macOS, iOS and Android by hand'])
    assert.ok(out.includes(part), part);
  assert.doesNotMatch(out, /check-scep-intune"|undefined|\[object|<Clients>/);

  const limited = /leaves out client authentication\. .*before you run the script/;
  assert.match(page(V, { profile: { ...unconnected, extendedKeyUsages: ['server_auth'] }, script }), limited);
  assert.doesNotMatch(page(V, { profile: { ...unconnected, extendedKeyUsages: ['client_auth', 'server_auth'] }, script }), limited);

  const byHand = page(V, { profile: unconnected, script: { script: '#', appName: 'A', missing: 'Allow a common name.' } });
  assert.match(byHand, /The script cannot create them for this profile\.<\/strong> Allow a common name\./);
  assert.doesNotMatch(byHand, /Intune Administrator/);
  assert.match(page(V, { profile: unconnected, script: { ...script, verify: 'The template decides.' } }), /<p>The template decides\.<\/p>/);
  assert.match(page(V, { profile: unconnected, script: { problem: 'No answer from the server.' } }), /could not be created\. No answer/);

  const again = page(V, { profile: { ...intuneProfile, keyTypes: ['rsa-2048', 'rsa-3072'] }, script });
  assert.match(again, /Set up again with a script/);
  assert.doesNotMatch(again, /id="scep-intune-connect"/, 'the IDs are saved already');
  assert.match(again, /Check the connection/);
  assert.match(again, /Key size<\/strong> to 2048 and/, 'Intune has no 3072');
  assert.doesNotMatch(again, /undefined/);

  const viewer = page(load({ role: 'viewer' }).V, { profile: unconnected, script: null });
  assert.match(viewer, /An administrator connects it on this page/);
  assert.doesNotMatch(viewer, /scep-intune|undefined/);
});

test('the page says when Windows starts to renew, and that the grant has to be valid then', () => {
  const { V } = load();
  const now = V.ui.clock.now();
  const inDays = (n) => new Date(now + n * 864e5).toISOString();
  const text = (profile, more) => page(V, { profile: { ...intuneProfile, ...profile }, script: { ...script, renewalThreshold: 12, validitySeconds: 730 * 86400, validityReadAt: '2026-07-10T08:00:00Z', ...more } });
  const starts = /With the Intune profile from the script, Windows starts to renew about 88 days before a certificate expires \(AD CS template read on [^)]*2026\)/;
  const covers = /production grant has to be valid then/;
  assert.match(text({}), starts);
  assert.doesNotMatch(text({}), covers, 'the lab needs no grant');
  const production = { environment: 'production', grantId: 'apr_1', grantState: 'active', grantExpiresAt: inDays(90) };
  assert.match(text(production), /2026\), and the production grant has to be valid then: it ends on [^,<]+, and a certificate issued today is renewed after about 642 days\./);
  // A certificate of 90 days with 20 percent starts after 72 days.
  assert.doesNotMatch(text(production, { renewalThreshold: 20, validitySeconds: 90 * 86400 }), covers, 'the grant ends after that');
  assert.match(text({ ...production, grantExpiresAt: inDays(71) }, { renewalThreshold: 20, validitySeconds: 90 * 86400 }), covers);
  // Only what is shown is rounded: 730 days start after 642.4 days, and one day after 19.2 hours.
  assert.doesNotMatch(text({ ...production, grantExpiresAt: inDays(642.45) }), covers);
  assert.match(text({ ...production, grantExpiresAt: inDays(642.35) }), covers);
  const oneDay = { renewalThreshold: 20, validitySeconds: 86400, validityReadAt: undefined };
  assert.match(text({ ...production, grantExpiresAt: inDays(0.5) }, oneDay), /about 5 hours before a certificate expires, and the production grant has to be valid then: it ends on [^<]+ is renewed after about 19 hours\./);
  assert.doesNotMatch(text({ ...production, grantExpiresAt: inDays(0.81) }, oneDay), covers);
  assert.match(text({ ...production, grantId: '', grantState: '', grantExpiresAt: undefined, status: 'grant_needed' }), /2026\), and the production grant has to be valid then\./);
  assert.match(text(production, { validitySeconds: undefined, validityReadAt: undefined }), /renew when about 12 % of the validity is left, and the production grant has to be valid then\./);
  for (const none of [text({ allowRenewal: false }), text({}, { renewalThreshold: undefined, validitySeconds: undefined })]) assert.doesNotMatch(none, /starts to renew/);
  assert.doesNotMatch(text(production, { validitySeconds: undefined, validityReadAt: undefined }), /undefined|NaN|Invalid/);
});

test('the result of the script fills both IDs and checks the connection, and a wrong line changes nothing', async () => {
  const calls = [];
  let answer = { ok: true, message: 'Fine.' };
  const dialogs = [];
  const { V, forms } = load({ overrides: { toast() {}, openModal: (body) => { dialogs.push(body.text); return { querySelector: () => ({ focus() {} }) }; } },
    api: { connectSCEPIntune: ({ params, body }) => { assert.equal(params.id, 'scp_1'); calls.push(body); return intuneProfile; }, checkSCEPIntune: () => { calls.push('check'); return answer; } } });
  V.app.reload = async () => { calls.push('reload'); };
  const data = { profile: unconnected, script };
  V.current.data = data;
  V.views['settings-scep-profile'].bind({ querySelector: () => ({ querySelector: () => null }) }, data);
  const [form] = forms;
  const problem = form.fields[0].validate;
  const line = `VERNIMP-INTUNE:scp_1:${intune.tenantId}:${intune.clientId}`;
  for (const wrong of ['', 'Done. Next:', intune.tenantId, line.slice(0, -1), `VERNIMP-INTUNE:scp_1:${intune.tenantId}`, "Write-Host \"VERNIMP-INTUNE:$($v.ProfileId):$($tenant.id):$($app.appId)\""]) assert.match(problem(wrong), /not the result of the script/, wrong);
  assert.match(problem(line.replace('scp_1', 'scp_2')), /belongs to another profile/);
  for (const right of [line, `  ${line}\r\n`, line.slice(0, 40) + '\r\n' + line.slice(40), 'Done. Next:\n\n' + line.toUpperCase().replace('SCP_1', 'scp_1')]) assert.equal(problem(right), '', right);
  await form.onSuccess(await form.onSubmit({ result: line }));
  assert.deepEqual(plain(calls), [intune, 'check', 'reload']);
  assert.match(dialogs[0], /VERNIMP can sign in.*in Intune, assign the profiles that the script named to the same group/s);
  await form.onSuccess({ ...intuneProfile, status: 'grant_needed' });
  assert.match(dialogs[1], /approve the enrollment on this page.*Then assign the profiles that the script named in Intune/s);
  answer = { ok: false, message: 'Unknown app.' };
  await form.onSuccess(intuneProfile);
  assert.match(dialogs[2], /does not work yet.*IDs are saved.*few minutes/s);
});

test('the history says when Intune has no report and the device has no certificate', () => {
  const { V } = load();
  const out = page(V, { profile: intuneProfile, requests: [{ ...request, report: 'pending' }, { ...request, id: 'q_5', report: 'failed', message: 'Revoke the certificate.' }, { ...request, id: 'q_6', report: 'sent' }] });
  assert.equal(out.match(/Reporting to Intune/g).length, 1);
  assert.equal(out.match(/retries the report for up to 7 days after receiving the request/g)?.length, 1);
  assert.equal(out.match(/Issued, not delivered/g).length, 1);
  assert.equal(out.match(/Reported to Intune/g)?.length, 1);
  assert.match(out, /Check installation on the device/);
  assert.equal(out.match(/revoke-scep-certificate/g).length, 3);
});

test('the form asks for the Entra IDs only if there is an app registration already, and turning a profile off keeps them', async () => {
  const sent = [];
  const { V, forms, handlers } = load({ overrides: { toast() {} }, api: { createSCEPProfile: ({ body }) => { sent.push(body); return intuneProfile; }, updateSCEPProfile: ({ body }) => { sent.push(body); return intuneProfile; } } });
  V.views['settings-scep-new'].bind({ addEventListener() {} }, { caProfiles }, {}, { host: {}, onSaved: async () => {}, onCancel() {} });
  const field = (name) => forms[0].fields({}).find((f) => f.name === name);
  const choice = field('appRegistration');
  assert.equal(choice.value, 'script');
  assert.equal(choice.showWhen({ authorization: 'one_time' }), false);
  const tenant = field('tenantId');
  assert.equal(tenant.showWhen({ authorization: 'intune', appRegistration: 'script' }), false);
  assert.equal(tenant.showWhen({ authorization: 'intune', appRegistration: 'existing' }), true);
  assert.equal(tenant.showWhen({ authorization: 'one_time', appRegistration: 'existing' }), false);
  assert.ok(tenant.required);
  assert.match(tenant.validate('example.test'), /Enter the ID/);
  assert.equal(tenant.validate(' ' + intune.tenantId + ' '), '');
  const values = { name: 'Clients', caId: 'ca_1', ...intune, commonNames: ['*'], keyTypes: ['rsa-2048'], keyUsage: 'ca', extendedKeyUsages: [], maxPerHour: 60, allowRenewal: true };
  await forms[0].onSubmit({ ...values, authorization: 'intune', appRegistration: 'existing' }, { keyFor: () => 'k' });
  await forms[0].onSubmit({ ...values, authorization: 'intune', appRegistration: 'script' }, { keyFor: () => 'k' });
  await forms[0].onSubmit({ ...values, authorization: 'one_time', appRegistration: 'existing' }, { keyFor: () => 'k' });
  V.current.data = { profile: { ...intuneProfile, enabled: false }, ca: caProfiles[0] };
  await handlers.get('start-scep-profile')();
  assert.deepEqual(JSON.parse(JSON.stringify(sent.map((b) => b.intune || null))), [intune, null, null, intune]);
});

test('switching a connected profile away from Intune says before saving that open reports are lost', () => {
  let opened;
  const { V, forms, handlers } = load({ overrides: { openEditor: (_, options) => { opened = options; return { addEventListener() {} }; }, focusEditor() {}, $: () => ({ querySelector: () => null, addEventListener() {} }) } });
  const edit = (p) => {
    V.current.data = { profile: p, ca: caProfiles[0], caProfiles };
    handlers.get('edit-scep-profile')({ dataset: {} });
    return forms.at(-1).fields({}).find((f) => f?.name === 'leavesIntune');
  };
  const warning = edit(intuneProfile);
  assert.deepEqual(['one_time', 'static', 'manual', 'intune'].map((authorization) => warning.showWhen({ authorization })), [true, true, true, false]);
  assert.match(warning.value, /drops all reports.*without a report, even if you connect the profile again/);
  assert.doesNotMatch(opened.description, /next request/);
  assert.equal(edit({ ...intuneProfile, names: { ...intuneProfile.names, intune: ['common_name'] } }), undefined, 'names managed by Intune keep the profile there');
  assert.equal(edit(profile), undefined);
  assert.match(opened.description, /Changes apply to the next request/);
  assert.equal(edit({ ...intuneProfile, intune: undefined }), undefined, 'a profile that was never connected has nothing to lose');
});

const estProfile = { ...profile, id: 'est_1', protocol: 'est', keyTypes: ['rsa-2048', 'ecdsa-p256'], url: 'https://pki.example.test:8444/.well-known/est/est_1' };
const estValues = { name: 'Switches', protocol: 'est', caId: 'ca_1', dns: ['*.example.test'], keyUsage: 'ca', extendedKeyUsages: [], maxPerHour: 60, allowRenewal: true };

test('the form offers EST only with a listener and says how to get one', () => {
  const { V, forms } = load();
  const form = (estAvailable, serverAddressSet = true) => {
    V.views['settings-scep-new'].bind({ addEventListener() {} }, { caProfiles, estAvailable, serverAddressSet }, {}, { host: {}, onSaved: async () => {}, onCancel() {} });
    return forms.at(-1);
  };
  const names = (fields) => fields.map((f) => f.name);
  const protocol = (...state) => form(...state).fields({}).find((f) => f.name === 'protocol');
  const hint = (...state) => String(protocol(...state).hint.text).replace(/\s+/g, ' ').trim();
  const LISTENER = '<a href="#settings/server/listeners?setting=est_listen">Settings → Server settings → Listeners → EST</a>.';
  const ADDRESS = '<a href="#settings/server/console?setting=public_url">Settings → Server settings → Console access → Server address</a>.';
  const ALWAYS = 'The device must support the protocol. The choice cannot be changed later.';
  for (const state of [[false, true], [false, false]]) {
    assert.deepEqual([...protocol(...state).options].map((o) => [o.value, o.disabled]), [['scep', false], ['est', true]], 'EST is shown and cannot be chosen');
    assert.equal(protocol(...state).value, 'scep');
  }
  assert.equal(hint(false, true), `EST is not available because its listener has no address. Set it under ${LISTENER} ${ALWAYS}`);
  assert.equal(hint(false, false), `The server address is not set. SCEP and EST profiles both need it. Set it under ${ADDRESS} Also check the EST listener address under ${LISTENER} ${ALWAYS}`);
  assert.deepEqual([...protocol(true).options].map((o) => o.disabled), [false, false]);
  assert.equal(hint(true), ALWAYS);
  // An answer without the field says nothing about the server address, so neither does the form.
  assert.equal(hint(true, null), ALWAYS);
  const spec = form(true);
  assert.ok(spec.redrawOn.includes('protocol'));
  assert.deepEqual([...spec.fields({}).find((f) => f.name === 'protocol').options].map((o) => o.value), ['scep', 'est']);
  for (const name of ['allowHttp', 'allow3des']) assert.ok(names(spec.fields({})).includes(name), name);
  const est = spec.fields({ protocol: 'est' });
  for (const name of ['authorization', 'tenantId', 'clientId', 'allowHttp', 'allow3des']) assert.ok(!names(est).includes(name), name);
  assert.deepEqual([...est.find((f) => f.name === 'estKeyTypes').value], ['rsa-2048', 'rsa-3072', 'rsa-4096', 'ecdsa-p256', 'ecdsa-p384']);
  // EST device certificates usually authenticate the device to a network, so a chosen use
  // that leaves out client authentication warns. An empty use keeps what the CA issues, and
  // the positive AD CS note never applies to EST.
  const estWarn = est.find((f) => f.name === 'estClientAuthWarning');
  assert.equal(estWarn.showWhen({ extendedKeyUsages: [] }), false);
  assert.equal(estWarn.showWhen({ extendedKeyUsages: ['server_auth'] }), true);
  assert.equal(estWarn.showWhen({ extendedKeyUsages: ['client_auth'] }), false);
  assert.equal(estWarn.showWhen({ extendedKeyUsages: ['client_auth', 'server_auth'] }), false);
  assert.match(estWarn.value, /client authentication/);
  assert.equal(est.find((f) => f.name === 'clientAuthNote'), undefined, 'the AD CS note does not apply to EST');
});

test('an EST profile is sent with its own keys and without values typed for SCEP', async () => {
  const sent = [];
  const { V, forms, handlers } = load({ overrides: { toast() {} }, api: { createSCEPProfile: ({ body }) => { sent.push(body); return estProfile; }, updateSCEPProfile: ({ body }) => { sent.push(body); return estProfile; } } });
  V.views['settings-scep-new'].bind({ addEventListener() {} }, { caProfiles, estAvailable: true }, {}, { host: {}, onSaved: async () => {}, onCancel() {} });
  await forms[0].onSubmit({ ...estValues, estKeyTypes: ['ecdsa-p256'], keyTypes: ['rsa-2048'], authorization: 'intune', ...intune, allowHttp: true, allow3des: true }, { keyFor: () => 'k' });
  const body = JSON.parse(JSON.stringify(sent[0]));
  assert.equal(body.allow3des, undefined);
  assert.deepEqual([body.protocol, body.authorization, body.keyTypes, body.allowHttp, body.intune], ['est', 'one_time', ['ecdsa-p256'], false, undefined]);
  V.current.data = { profile: { ...estProfile, enabled: false }, ca: caProfiles[0] };
  await handlers.get('start-scep-profile')();
  assert.equal(sent[1].protocol, 'est', 'the protocol stays when a profile is turned on');
});

test('an EST profile shows its address, the secrets with their use and commands without the secret', () => {
  const { V } = load();
  const secrets = [{ id: 'sco_1', names: [], maxUses: 10, uses: 2, state: 'open', createdAt: '2027-01-01T00:00:00Z', expiresAt: '2027-01-02T00:00:00Z' },
    { id: 'sco_2', names: ['switch01.example.test'], maxUses: 1, uses: 1, state: 'used', createdAt: '2027-01-01T00:00:00Z', expiresAt: '2027-01-02T00:00:00Z' }];
  const out = page(V, { profile: estProfile, challenges: secrets });
  assert.match(out, /EST URL/);
  assert.match(out, /2 of 10/);
  assert.match(out, /Every name of the profile/);
  assert.match(out, /Used up/);
  assert.equal(out.match(/revoke-scep-challenge/g).length, 1);
  assert.match(out, /ec_paramgen_curve:P-256/);
  assert.match(out, /read -rsp/, 'the shell asks for the secret');
  assert.doesNotMatch(out, /--user|--fail/, 'the secret is no argument, and the helper reads the status itself');
  assert.match(out, /EST=https:[^\n]*est_1\n/);
  assert.match(out, /-keyout device-new\.key[\s\S]*est simplereenroll device-new\.crt [^\n]*@device-new\.b64/, 'a renewal starts with a new key and request');
  assert.match(out, /device01\.example\.test/);
  assert.doesNotMatch(out, /SCEP|One-time challenge|Plain HTTP|undefined|\[object/);
  const viewer = page(load({ role: 'viewer' }).V, { profile: estProfile });
  assert.doesNotMatch(viewer, /Enrollment secrets/);
});

test('a stopped profile names the certificates to revoke and offers to go on', async () => {
  const sent = [];
  const { V, handlers } = load({ api: { resumeSCEPProfile: ({ params }) => { sent.push(params.id); return null; } } });
  const stopped = { ...adcsProfile, status: 'stopped', stopped: { at: '2027-01-01T00:00:00Z', certificates: [{ adcsRequestId: 104, names: ['laptop<1>.example.test'], certificateId: 'crt_9' }] } };
  const out = page(V, { profile: stopped, ca: caProfiles.find((c) => c.source === 'adcs-agent') });
  assert.match(out, /Stopped/);
  assert.match(out, /CA request 104: <a [^>]*href="#certificates\/crt_9">laptop&lt;1&gt;\.example\.test/);
  assert.match(out, /data-action="resume-scep-profile"/);
  assert.doesNotMatch(out, /undefined|\[object|<details class="destination"><summary>Show/);
  const many = page(V, { profile: { ...stopped, stopped: { ...stopped.stopped, certificates: Array.from({ length: 130 }, (_, i) => ({ adcsRequestId: 1000 + i, names: [`d${i}.example.test`], certificateId: `crt_${i}` })) } }, ca: caProfiles.find((c) => c.source === 'adcs-agent') });
  assert.match(many, /CA request 1019:.*<summary>Show 110 more<\/summary>.*CA request 1020:.*CA request 1129:/s);
  const viewer = page(load({ role: 'viewer' }).V, { profile: stopped, ca: caProfiles.find((c) => c.source === 'adcs-agent') });
  assert.match(viewer, /An administrator then lets the profile go on/);
  assert.doesNotMatch(viewer, /resume-scep-profile/);
  assert.ok(handlers.has('resume-scep-profile'));
});

test('without the listener an EST profile says what is missing', () => {
  const { V } = load();
  const out = page(V, { profile: { ...estProfile, status: 'listener_needed', url: undefined } });
  assert.match(out, /Needs the EST listener/);
  assert.match(out, /It needs the address of the EST listener and the server address\.[^]*href="#settings\/server\/listeners\?setting=est_listen"/);
  assert.doesNotMatch(out, /EST URL|undefined/);
});

test('a secret for one device needs its names, a secret for several does not', async () => {
  const sent = [];
  const { V, forms, handlers } = load({ api: { createSCEPChallenge: ({ body }) => { sent.push(body); return { challenge: 'synthetic-secret' }; } } });
  V.current.data = { profile: estProfile, ca: caProfiles[0] };
  handlers.get('new-scep-challenge')();
  const [form] = forms;
  const field = form.fields.find((f) => f.name === 'names');
  assert.match(field.validate([], { maxUses: '1' }), /Enter the names/);
  assert.equal(field.validate([], { maxUses: '25' }), '');
  assert.equal(field.validate(['switch01.example.test'], { maxUses: '1' }), '');
  await form.onSubmit({ names: [], validMinutes: '1440', maxUses: 25 }, { keyFor: () => 'k' });
  assert.deepEqual(JSON.parse(JSON.stringify(sent[0])), { names: [], validMinutes: 1440, maxUses: 25 });
  V.current.data = { profile, ca: caProfiles[0] };
  handlers.get('new-scep-challenge')();
  await forms[1].onSubmit({ names: ['printer01.example.test'], validMinutes: '60' }, { keyFor: () => 'k' });
  assert.equal(sent[1].maxUses, undefined, 'a SCEP challenge works once');
});

test('3DES is off, can be accepted for old devices, and stays when a profile is turned on', async () => {
  const sent = [], scep = { ...profile, allow3des: true };
  const { V, forms, handlers, render } = load({ overrides: { toast() {} }, api: { updateSCEPProfile: ({ body }) => { sent.push(body); return scep; } } });
  V.views['settings-scep-new'].bind({ addEventListener() {} }, { caProfiles, estAvailable: false }, {}, { host: {}, onSaved: async () => {}, onCancel() {} });
  const field = forms.at(-1).fields({}).find((f) => f.name === 'allow3des');
  assert.equal(field.value, false);
  assert.match(field.hint, /a profile of their own/);
  V.current.data = { profile: { ...scep, enabled: false }, ca: caProfiles[0] };
  await handlers.get('start-scep-profile')();
  assert.equal(sent[0].allow3des, true);
});

test('editing a profile turns 3DES on and off and leaves it alone otherwise', async () => {
  const sent = [];
  const { V, forms, handlers } = load({ api: { updateSCEPProfile: ({ body }) => { sent.push(body); return profile; } },
    overrides: { toast() {}, openEditor: () => ({ addEventListener() {} }), focusEditor() {}, $: () => ({ querySelector: () => null, addEventListener() {} }) } });
  for (const [before, after] of [[true, false], [undefined, true], [true, true], [undefined, false]]) {
    V.current.data = { profile: { ...profile, allow3des: before }, ca: caProfiles[0], caProfiles, estAvailable: true };
    handlers.get('edit-scep-profile')({ dataset: {} });
    const form = forms.at(-1);
    const box = form.fields({}).find((f) => f.name === 'allow3des');
    assert.equal(box.value, !!before);
    await form.onSubmit({ name: 'Renamed', authorization: 'one_time', dns: ['*.example.test'], keyUsage: 'digital_signature', extendedKeyUsages: ['client_auth'], keyTypes: ['rsa-2048'], allow3des: after }, { keyFor: () => 'k' });
    assert.equal(sent.at(-1).allow3des, after, `${before} to ${after}`);
  }
  V.current.data = { profile: estProfile, ca: caProfiles[0], caProfiles, estAvailable: true };
  handlers.get('edit-scep-profile')({ dataset: {} });
  await forms.at(-1).onSubmit({ name: 'EST', estKeyTypes: ['ecdsa-p256'], dns: ['*.example.test'], keyUsage: 'digital_signature', extendedKeyUsages: ['client_auth'] }, { keyFor: () => 'k' });
  assert.equal(sent.at(-1).allow3des, undefined);
});

test('a new Intune profile leaves the common names to Intune, and the lists are one step further', async () => {
  const sent = [];
  const { V, forms } = load({ api: { createSCEPProfile: ({ body }) => { sent.push(plain(body)); return intuneProfile; } } });
  V.views['settings-scep-new'].bind({ addEventListener() {} }, { caProfiles: [...caProfiles, adcsCA], dnsProfiles, intuneNames: true }, {}, { host: {}, onSaved: async () => {}, onCancel() {} });
  const [form] = forms;
  const fields = (values) => { const all = form.fields(values); return (name) => all.find((f) => f.name === name); };
  let field = fields({ caId: 'ca_1', authorization: 'intune' });
  assert.deepEqual(plain(form.redrawOn), ['caId', 'protocol', 'authorization', 'nameSource', 'intuneKinds']);
  assert.equal(field('nameSource').value, 'intune');
  assert.deepEqual([...field('nameSource').options].map((o) => o.value), ['intune', 'list']);
  assert.deepEqual([plain(field('intuneKinds').value), field('intuneKinds').advanced], [['common_name'], true]);
  for (const name of ['dns', 'commonNames', 'ipRanges', 'subject']) assert.equal(field(name).advanced, true, name);
  // How Intune compares alternative names is not documented, so only the subject can be left to it.
  assert.deepEqual([...field('intuneKinds').options].map((o) => o.value), ['common_name', 'subject']);
  // A new profile has no ID yet, so the form says where the exact text will be.
  assert.equal(field('intuneSubject').value, 'CN={{AAD_Device_ID}},OU=<ID of this profile>');
  assert.match(field('intuneSubject').hint, /its page shows the exact text to copy/);
  // One of the two says what to enter: the whole subject, or what to add to another one.
  for (const [v, whole] of [[{}, true], [{ intuneKinds: ['common_name'], commonNames: ['Device-*'] }, false], [{ intuneKinds: ['subject'], dns: ['*.example.test'] }, false]])
    assert.deepEqual([field('intuneSubject').showWhen(v), field('intuneMark').showWhen(v)], [whole, !whole]);
  assert.match(field('intuneChecks').value, /renewals included.*ID of this profile.*VERNIMP still checks/);
  assert.equal(field('intuneSignIn'), undefined);
  const adcs = fields({ caId: 'ca_3', authorization: 'intune' });
  assert.match(adcs('intuneSignIn').value, /sign-in of the account/);
  assert.equal(adcs('clientAuthNote'), undefined, 'one note about the sign-in is enough');
  assert.equal(adcs('agentLimits').showWhen({ authorization: 'intune', nameSource: 'intune', intuneKinds: ['subject'] }), true);
  assert.equal(adcs('agentLimits').showWhen({ authorization: 'intune', nameSource: 'intune', intuneKinds: ['common_name'] }), false);
  // Entries typed before stay in sight, because they still count.
  field = fields({ caId: 'ca_1', authorization: 'intune', dns: ['*.example.test'] });
  assert.equal(field('dns').advanced, undefined);
  assert.deepEqual([field('dns').label, field('commonNames').label], ['Allowed DNS names', 'Allowed common names']);
  assert.doesNotMatch(field('dns').hint, /Intune manages/);
  assert.equal(field('dns').validate, undefined);
  // The hints follow the kinds that are selected.
  assert.match(field('commonNames').hint, /Intune manages these names.*even if it repeats an alternative name/);
  assert.doesNotMatch(field('subject').hint, /Intune manages/);
  field = fields({ caId: 'ca_1', authorization: 'intune', intuneKinds: ['subject'] });
  assert.match(field('subject').hint, /Intune manages these fields.*needs no entry/);
  assert.match(field('commonNames').hint, /not also an alternative name/);
  assert.match(field('intuneKinds').validate(['subject'], {}), /Select common names too/);
  assert.equal(field('intuneKinds').validate(['subject'], { dns: ['*.example.test'] }), '');
  // The other choice is the form of before, and only Intune has the choice.
  field = fields({ caId: 'ca_1', authorization: 'intune', nameSource: 'list' });
  assert.equal(field('intuneKinds'), undefined);
  assert.match(field('dns').validate([], { dns: [] }), /at least one/);
  assert.equal(fields({ caId: 'ca_1', authorization: 'one_time' })('nameSource'), undefined);
  for (const values of [{}, { authorization: 'one_time' }, { authorization: 'intune' }, { authorization: 'intune', nameSource: 'list' }])
    assert.equal(form.fields({ caId: 'ca_1', ...values }).filter((f) => f?.section === 'Allowed names').length, 1, 'one heading for the names');
  assert.equal(fields({ caId: 'ca_1' })('intuneKinds'), undefined);
  assert.equal(fields({ caId: 'ca_2', authorization: 'intune' })('nameSource'), undefined, 'a public CA checks the names itself');
  assert.equal(fields({ caId: 'ca_1', protocol: 'est', authorization: 'intune' })('nameSource'), undefined);

  const values = { name: 'Clients', caId: 'ca_1', intuneKinds: ['common_name', 'subject'], nameSource: 'intune', keyTypes: ['rsa-2048'], keyUsage: 'ca', extendedKeyUsages: ['client_auth'], maxPerHour: 60, allowRenewal: true };
  for (const change of [{ authorization: 'intune' }, { authorization: 'intune', nameSource: 'list', commonNames: ['Device-*'] }, { authorization: 'one_time', commonNames: ['*'] }, { authorization: 'intune', caId: 'ca_2', dns: ['a.example.test'], dnsProfileIds: ['dns_1'] }])
    await form.onSubmit({ ...values, ...change }, { keyFor: () => 'k' });
  assert.deepEqual(sent.map((body) => body.names.intune), [['common_name', 'subject'], undefined, undefined, undefined]);
});

test('a new Intune profile asks for a list while the server does not leave names to Intune', async () => {
  const sent = [];
  const { V, forms } = load({ api: { createSCEPProfile: ({ body }) => { sent.push(plain(body)); return intuneProfile; } } });
  V.views['settings-scep-new'].bind({ addEventListener() {} }, { caProfiles: [...caProfiles, adcsCA], dnsProfiles, intuneNames: false }, {}, { host: {}, onSaved: async () => {}, onCancel() {} });
  const [form] = forms;
  for (const caId of ['ca_1', 'ca_3']) {
    const all = form.fields({ caId, authorization: 'intune' });
    const field = (name) => all.find((f) => f.name === name);
    for (const name of ['nameSource', 'nameSourceInfo', 'intuneChecks', 'intuneSubject', 'intuneMark', 'intuneKinds']) assert.equal(field(name), undefined, `${caId} ${name}`);
    assert.deepEqual([field('anyCommonName').section, field('dns').advanced, field('dns').label], ['Allowed names', undefined, 'DNS names']);
    assert.match(field('dns').validate([], { dns: [] }), /at least one/);
    assert.equal(all.filter((f) => f?.section === 'Allowed names').length, 1, 'one heading for the names');
  }
  await form.onSubmit({ name: 'Clients', caId: 'ca_1', authorization: 'intune', nameSource: 'intune', commonNames: ['Device-*'], keyTypes: ['rsa-2048'], keyUsage: 'ca', extendedKeyUsages: ['client_auth'], maxPerHour: 60, allowRenewal: true }, { keyFor: () => 'k' });
  assert.deepEqual([sent[0].names.intune, sent[0].names.commonNames], [undefined, ['Device-*']]);
});

const managedProfile = { ...intuneProfile, names: { ...names, dns: [], subject: {}, intune: ['common_name'] } };

test('an existing Intune profile shows its fixed name source as plain text and keeps managed names on edit', async () => {
  const sent = [];
  let description = '';
  const root = { querySelector: () => null, isConnected: false };
  const { V, forms, handlers } = load({ overrides: { toast() {}, openEditor: (_t, o) => { description = o.description; return root; }, focusEditor() {}, $: () => ({ querySelector: () => null, addEventListener() {} }) }, api: { updateSCEPProfile: ({ body }) => { sent.push(plain(body)); return managedProfile; } } });
  const open = (profile, ca = caProfiles[0]) => { V.current.data = { profile, ca, caProfiles }; handlers.get('edit-scep-profile')({}); return forms.at(-1); };
  const listedForm = open(intuneProfile);
  const listed = listedForm.fields({});
  assert.equal(listed.find((f) => f.name === 'nameSource'), undefined, 'no radio on edit');
  assert.equal(listed.find((f) => f.name === 'nameSourceInfo'), undefined, 'only its lists');
  assert.equal(listed.filter((f) => f.section === 'Allowed names').length, 1, 'one heading for the names');
  assert.equal(listed.find((f) => f.name === 'intuneKinds'), undefined);
  assert.doesNotMatch(description, /certificate to revoke/, 'non-AD CS profile omits CA revoke note');

  const managedForm = open({ ...managedProfile, names: { ...managedProfile.names, intune: ['common_name', 'subject'] } }, adcsCA);
  const managed = managedForm.fields({});
  assert.match(description, /A request that already waits at the CA can end with a certificate to revoke/, 'AD CS profile warns about waiting requests');
  assert.equal(managed.find((f) => f.name === 'authorization'), undefined, 'managed profile keeps Intune');
  assert.equal(managed.find((f) => f.name === 'authorizationInfo').value, 'Microsoft Intune');
  assert.equal(managed.find((f) => f.name === 'tenantId'), undefined, 'connected managed profile fixes tenant');
  assert.equal(managed.find((f) => f.name === 'tenantIdInfo').value, managedProfile.intune.tenantId);
  assert.ok(managed.find((f) => f.name === 'clientId'), 'app registration in same tenant stays editable');
  assert.equal(managed.find((f) => f.name === 'nameSource'), undefined);
  assert.equal(managed.find((f) => f.name === 'intuneKinds'), undefined);
  assert.equal(managed.find((f) => f.name === 'nameSourceInfo').value, 'Names managed by Intune (common names and other subject fields)');
  assert.match(managed.find((f) => f.name === 'nameSourceInfo').hint, /create a new profile here and in Intune/);
  assert.equal(managed.find((f) => f.name === 'intuneSubject').value, `CN={{AAD_Device_ID}},OU=${managedProfile.id}`);
  assert.doesNotMatch(managed.find((f) => f.name === 'intuneSubject').hint, /existing Intune profile/);
  assert.equal(managed.find((f) => f.name === 'intuneMark').value, `OU=${managedProfile.id}`);
  assert.doesNotMatch(managed.find((f) => f.name === 'intuneMark').hint, /existing Intune profile/);
  // Without a change, the hints follow the stored kinds.
  assert.match(open({ ...managedProfile, names: { ...managedProfile.names, dns: ['*.example.test'], intune: ['subject'] } }).fields({}).find((f) => f.name === 'commonNames').hint, /not also an alternative name/);
  V.current.data = { profile: { ...managedProfile, enabled: false }, ca: caProfiles[0] };
  await handlers.get('start-scep-profile')();
  assert.deepEqual(sent[0].names.intune, ['common_name']);
});

test('a profile-changed history row shows the AD CS request number once', () => {
  const { V } = load();
  const changed = { ...request, state: 'refused', cause: 'adcs_profile_changed', adcsRequestId: 901,
    message: 'The profile was changed while the CA worked on this request. Revoke the certificate at the CA (request 901). The device can ask again.' };
  const denied = { ...request, id: 'r2', state: 'refused', cause: 'adcs_denied', adcsRequestId: 902, caMessage: 'Denied by policy', message: 'The AD CS CA denied the request.' };
  const out = page(V, { profile: managedProfile, ca: adcsCA, requests: [changed, denied] });
  assert.equal(out.match(/901/g).length, 1, 'request 901 appears once');
  assert.doesNotMatch(out, /AD CS request 901/);
  assert.match(out, /AD CS request 902: Denied by policy/);
});

test('the page of a profile with managed names says what to enter in Intune and what was confirmed', () => {
  const { V } = load();
  const out = page(V, { profile: managedProfile, requests: [{ ...request, namesConfirmedByIntune: true }] });
  const whole = `CN={{AAD_Device_ID}},OU=${managedProfile.id}`;
  assert.ok(out.includes(`set <strong>Subject name format</strong> to <code class="break">${whole}</code>`));
  assert.ok(out.includes(`data-value="${whole}"`), 'it can be copied');
  assert.match(out, /Leave <strong>Subject alternative name<\/strong> empty/);
  assert.match(out, /Managed by Intune<\/dt><dd>Common names/);
  assert.match(out, /Name confirmed by Intune/);
  assert.doesNotMatch(out, /Entra device ID|\bundefined\b|\[object/);
  const more = page(V, { profile: { ...managedProfile, names: { ...managedProfile.names, dns: ['*.example.test'], commonNames: ['Device-*'], intune: ['common_name', 'subject'] } } });
  assert.match(more, /Common names and other subject fields/);
  assert.match(more, /common name that this profile allows: <span class="break">Device-\*<\/span>\. Add <code class="break">OU=/);
  assert.ok(more.includes(`data-value="OU=${managedProfile.id}"`));
  assert.match(more, /add only names that match: <span class="break">\*\.example\.test</);
  const fields = page(V, { profile: { ...managedProfile, names: { ...managedProfile.names, subject: { O: ['One', 'Two', 'Three', 'Four', 'Five'] } } } });
  assert.match(fields, /Leave <strong>Subject alternative name<\/strong> empty/);
  assert.doesNotMatch(out + more, /adcs-operations|Windows may accept/);
  const adcs = page(V, { profile: managedProfile, ca: adcsCA });
  assert.match(adcs, /Windows may accept such a certificate/);
  assert.match(adcs, /adcs-operations\.json.*OU=/s);
  assert.doesNotMatch(page(V, { profile: intuneProfile, requests: [request] }), /Name confirmed|Managed by Intune/);
});

test('what the script cannot create is on the page at once, with the fields for a profile made by hand', () => {
  const { V } = load();
  const kiosk = { ...managedProfile, names: { ...managedProfile.names, commonNames: ['kiosk'] } };
  for (const profile of [kiosk, { ...kiosk, intune: undefined, status: 'connect_needed' }]) {
    const out = page(V, { profile, script: { script: 'x', appName: 'VERNIMP Clients', certificateProfiles: [], missing: 'None on the list fits a whole group of devices.' } });
    const direct = out.replace(/<details[\s\S]*?<\/details>/g, '');
    assert.match(direct, /The script cannot create them for this profile\.<\/strong> None on the list fits/);
    assert.ok(direct.includes(`OU=${kiosk.id}`), 'the ID of the profile');
    assert.match(direct, /Trusted certificate/);
    assert.equal(out.match(/<h3>Certificate profiles in Intune<\/h3>/g).length, 1, 'said once');
  }
});

test('the approval of a profile says that Intune decides about the names', () => {
  let spec;
  const { V, forms, handlers } = load({ overrides: { openEditor: () => ({ addEventListener() {} }), $: () => ({ querySelector: () => ({ focus() {} }) }) } });
  V.approvals = { perform: (s) => { spec = s; } };
  for (const [p, says] of [[managedProfile, true], [intuneProfile, false]]) {
    V.current.data = { profile: { ...p, environment: 'production', status: 'grant_needed' }, ca: caProfiles[0] };
    handlers.get('grant-scep-profile')({ dataset: {} });
    forms.at(-1).onSubmit({ grantDays: 30 });
    assert.equal(/Intune decides about these names.*common names/s.test(spec.body.text), says);
  }
});

test('an Intune profile can allow any common name without an asterisk to guess', async () => {
  const sent = [];
  const root = { querySelector: () => null, isConnected: false };
  const { V, forms, handlers } = load({ overrides: { toast() {}, openEditor: () => root, focusEditor() {}, $: () => ({ querySelector: () => null, addEventListener() {} }) },
    api: { updateSCEPProfile: ({ body }) => { sent.push(plain(body)); return intuneProfile; }, createSCEPProfile: ({ body }) => { sent.push(plain(body)); return intuneProfile; } } });
  const edit = (profile, ca = caProfiles[0]) => { V.current.data = { profile, ca, caProfiles: [...caProfiles, adcsCA] }; handlers.get('edit-scep-profile')({}); return forms.at(-1); };
  const find = (form, name, values = {}) => form.fields(values).find((f) => f?.name === name);
  const values = { name: 'Clients', caId: 'ca_1', authorization: 'intune', tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002',
    keyTypes: ['rsa-2048'], keyUsage: 'digital_signature', extendedKeyUsages: ['client_auth'], validityDays: 90, allowRenewal: true, renewalDays: 18, maxPerHour: 60 };

  // A profile with a list: emptying it names the way out, and the choice is one.
  const listed = edit(intuneProfile);
  assert.equal(find(listed, 'anyCommonName').value, false, 'nothing is widened by opening the form');
  assert.match(find(listed, 'dns').validate([], { dns: [] }), /at least one kind of name, or select “Allow any common name”/);
  assert.equal(find(listed, 'dns').validate([], { dns: [], anyCommonName: true }), '');
  assert.ok(find(listed, 'dns').validateWith.includes('anyCommonName'), 'the choice clears the message');
  assert.deepEqual([find(listed, 'commonNames').showWhen({}), find(listed, 'commonNames').showWhen({ anyCommonName: true })], [true, false]);
  assert.equal(listed.fields({}).filter((f) => /^Allowed names/.test(f?.section)).length, 1, 'one heading for the names');
  await listed.onSubmit({ ...values, anyCommonName: true, dns: [], commonNames: ['Old-*'], subject: ['O=Example'] });
  assert.deepEqual([sent[0].names.commonNames, sent[0].names.dns, sent[0].names.subject], [['*'], [], { O: ['Example'] }]);

  // It comes back as the same choice, and taking it back needs a list again.
  const open = edit({ ...intuneProfile, names: { ...intuneProfile.names, dns: [], commonNames: ['*'] } });
  assert.equal(find(open, 'anyCommonName').value, true);
  assert.deepEqual(plain(find(open, 'commonNames').value), [], 'no asterisk to explain');
  assert.match(find(open, 'dns').validate([], { dns: [], anyCommonName: false }), /at least one/);
  await open.onSubmit({ ...values, anyCommonName: false, commonNames: ['Device-*'] });
  assert.deepEqual(sent[1].names.commonNames, ['Device-*']);
  // An asterisk next to other entries stays the list that somebody wrote.
  const mixed = edit({ ...intuneProfile, names: { ...intuneProfile.names, commonNames: ['*', 'Device-*'] } });
  assert.deepEqual([find(mixed, 'anyCommonName').value, plain(find(mixed, 'commonNames').value)], [false, ['*', 'Device-*']]);

  // Changing the method never selects the box over a list that somebody sees or has just entered.
  const oneTime = edit({ ...intuneProfile, authorization: 'one_time', intune: undefined, names: { ...intuneProfile.names, dns: [], commonNames: ['*'] } });
  for (const v of [{ authorization: 'intune', commonNames: ['*'] }, { authorization: 'intune', commonNames: ['Device-*'] }]) {
    assert.equal(find(oneTime, 'anyCommonName', v).value, false);
    assert.equal(find(oneTime, 'commonNames', v).showWhen(v), true, 'the list stays in sight');
  }
  assert.equal(find(open, 'anyCommonName', { authorization: 'intune', commonNames: ['Device-*'] }).value, false, 'to another method, a list, and back');
  assert.deepEqual(plain(find(open, 'commonNames', { authorization: 'one_time' }).value), [], 'another method starts without the asterisk');
  assert.equal(find(open, 'commonNames').showWhen({}), false, 'hidden from the first moment');
  const kept = { authorization: 'one_time', anyCommonName: true };
  open.fields(kept);
  assert.equal('anyCommonName' in kept, false, 'a tick from before the change is forgotten');
  const cleared = { authorization: 'one_time', anyCommonName: false, commonNames: [], dns: ['*.example.test'] };
  open.fields(cleared);
  assert.equal(cleared.anyCommonName, false, 'a cleared box stays cleared');
  // Names managed by Intune can have an asterisk on their list. An unrelated edit must not empty it.
  const managed = edit({ ...managedProfile, names: { ...managedProfile.names, commonNames: ['*'] } });
  assert.deepEqual(plain(find(managed, 'commonNames').value), ['*']);
  // Only Intune has it. A value left from before the change to another method must not open the profile.
  for (const [profile, v] of [[intuneProfile, { authorization: 'one_time' }], [{ ...intuneProfile, authorization: 'one_time', intune: undefined }, {}], [managedProfile, {}]])
    assert.equal(find(edit(profile), 'anyCommonName', v), undefined);
  await edit(intuneProfile).onSubmit({ ...values, authorization: 'one_time', anyCommonName: true, dns: ['*.example.test'] });
  assert.deepEqual(sent[2].names.commonNames, []);

  // A new profile, also with AD CS, but not with a public CA or for the other purposes.
  for (const [purpose, caId, offered] of [['intune', 'ca_1', true], ['intune', 'ca_3', true], [undefined, 'ca_2', false], ['printer', 'ca_1', false], ['est', 'ca_1', false]]) {
    V.views['settings-scep-new'].bind({ addEventListener() {} }, { purpose, caProfiles: [...caProfiles, adcsCA], dnsProfiles, registrations: {} }, {}, { host: {}, onSaved: async () => {}, onCancel() {} });
    const field = find(forms.at(-1), 'anyCommonName', { caId, authorization: 'intune' });
    assert.equal(!!field, offered, `${purpose} with ${caId}`);
    if (offered) assert.equal(field.value, false, 'an administrator chooses it');
  }
  await V.views['settings-scep-new'].bind({ addEventListener() {} }, { purpose: 'intune', caProfiles, dnsProfiles, registrations: {} }, {}, { host: {}, onSaved: async () => {}, onCancel() {} });
  await forms.at(-1).onSubmit({ ...values, appRegistration: 'script', anyCommonName: true }, { keyFor: () => 'k' });
  assert.deepEqual([sent[3].names.commonNames, sent[3].names.intune], [['*'], undefined]);
});

test('the page of a profile with any common name says so, and what Intune may add', () => {
  const { V } = load();
  const any = { ...intuneProfile, names: { ...intuneProfile.names, dns: [], commonNames: ['*'], subject: {} } };
  const out = page(V, { profile: any });
  assert.match(out, /<dt>Common names<\/dt><dd class="break">Any</);
  assert.match(out, /use any common name.*Add no other field/s);
  assert.match(out, /Leave <strong>Subject alternative name<\/strong> empty/);
  const more = page(V, { profile: { ...any, names: { ...any.names, dns: ['*.example.test'], subject: { O: ['Example'] } } } });
  assert.match(more, /add only: <span class="break">O=Example/);
  assert.match(more, /add only names that match: <span class="break">\*\.example\.test/);
});
