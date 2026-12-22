// Settings, Sign-in: the Microsoft protocol picker, without a browser. Loads views-signin.js with a
// stand-in for the console's html helper and checks what each protocol asks for and sends.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const flat = (v) => (v === false || v === null || v === undefined ? '' : Array.isArray(v) ? v.map(flat).join('') : String(v));
const html = (strings, ...values) => strings.reduce((out, s, i) => out + s + (i < values.length ? flat(values[i]) : ''), '');

function signInView() {
  const V = {
    api: { isSample: () => false },
    ui: { html, put() {}, chip: (_, t) => t, panel: (h, b) => h + b, may: () => true, inTenant: () => false, roleReason: () => '', button: (t) => t, toast() {}, when: (t) => t, date: (t) => t,
      $: (selector) => (selector === '#gate' ? { dataset: { taglineFirst: 'Certificates', taglineSecond: 'kept current' } } : null), clock: { now: () => 0 } },
    actions: { register() {} },
    confirm: { passwordFields: () => [{ name: 'ownPassword', type: 'secret' }], note: () => '' },
    views: {},
  };
  vm.runInNewContext(readFileSync(new URL('../../static/views-signin.js', import.meta.url), 'utf8'), { window: { Vernimp: V }, URL, location: { origin: 'https://console.example.test' } });
  return V;
}

const saved = {
  tenantId: '11111111-2222-3333-4444-555555555555', clientId: '66666666-7777-8888-9999-000000000000', protocol: 'oidc',
  redirectUri: 'https://console.example.test/api/v1/auth/entra/callback?x=1', localSignIn: 'break_glass_only', directorySessionMinutes: 60,
  roleSources: { appRoles: true, groupMapping: false, groups: [] },
};

test('the sign-in button uses the chosen label and falls back to the Microsoft wording', () => {
  const V = signInView();
  const page = (options) => V.signInPage({ options: { directory: true, startUrl: '/start', ...options }, username: '', message: '' });
  assert.match(page({ loginLabel: 'Sign in with Contoso' }), /<\/svg>Sign in with Contoso<\/a>/);
  assert.match(page({ loginLabel: '   ' }), /<\/svg>Sign in with Microsoft<\/a>/);
  assert.match(page({ protocol: 'saml' }), /<\/svg>Sign in with Microsoft<\/a>/);
});

test('SAML asks for the identifier and Entra certificate instead of a client ID', () => {
  const { signInProtocol: p } = signInView();
  const names = (protocol) => p.protocolFields(protocol, saved).map((f) => f.name);
  assert.ok(names('oidc').includes('clientId') && !names('oidc').includes('samlEntityId'));
  assert.ok(!names('saml').includes('clientId'));
  for (const name of ['tenantId', 'samlEntityId', 'samlSigningCertificate', 'loginLabel']) assert.ok(names('saml').includes(name), name);
  const fields = Object.fromEntries(p.protocolFields('saml', saved).map((f) => [f.name, f]));
  assert.equal(fields.samlEntityId.value, 'https://console.example.test', 'the origin of the reply URL, without path or query');
  assert.equal(p.entityIdFor('http://console.example.test/cb'), '', 'only an HTTPS reply URL is suggested');
  assert.match(fields.samlEntityId.validate('https://console.example.test/?a=1'), /query/);
  assert.match(fields.samlSigningCertificate.validate('MIIB...'), /BEGIN CERTIFICATE/);
  const cert = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----';
  assert.ok(fields.samlSigningCertificate.validate(cert + '\n' + cert));
  assert.ok(fields.samlSigningCertificate.validate(cert + '\n-----BEGIN PRIVATE KEY-----'));
  assert.ok(fields.samlSigningCertificate.validate('a'.repeat(16385)));
  assert.match(fields.samlEntityId.validate('urn:vernimp'), /HTTPS/);
  assert.equal(fields.samlEntityId.validate('https://console.example.test'), '');
  assert.equal(fields.samlSigningCertificate.validate('-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'), '');
  assert.match(fields.loginLabel.validate('x'.repeat(49)), /48/);
  assert.equal(fields.loginLabel.validate('x'.repeat(48)), '');
  assert.equal(fields.loginLabel.validate('🔑'.repeat(48)), '');
});

test('saving sends only fields for the selected protocol', () => {
  const { signInProtocol: p } = signInView();
  const typed = { tenantId: saved.tenantId, clientId: 'ignored', samlEntityId: 'https://console.example.test', samlSigningCertificate: ' -----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE----- ',
    loginLabel: ' Sign in with Contoso ', localSignIn: 'break_glass_only', minutes: 60, appRoles: true, groupMapping: false, groups: [] };
  const samlBody = p.protocolChange('saml', typed, saved);
  assert.equal(samlBody.protocol, 'saml');
  assert.equal(samlBody.clientId, '');
  assert.equal(samlBody.loginLabel, 'Sign in with Contoso');
  assert.ok(samlBody.samlSigningCertificate.startsWith('-----BEGIN'));
  const oidcBody = p.protocolChange('oidc', { ...typed, clientId: saved.clientId }, { ...saved, samlEntityId: 'urn:kept', samlSigningCertificate: 'kept' });
  assert.equal(oidcBody.protocol, 'oidc');
  assert.equal(oidcBody.clientId, saved.clientId);
  assert.ok(!('samlEntityId' in oidcBody) && !('samlSigningCertificate' in oidcBody));
  assert.ok(!('samlEntityId' in p.protocolChange('oidc', typed, saved)), 'no empty SAML identifier is sent');
});

test('a typed value survives a switch of protocol', () => {
  const { signInProtocol: p } = signInView();
  const fields = Object.fromEntries(p.protocolFields('saml', { ...saved, tenantId: '' }, { tenantId: saved.tenantId, loginLabel: 'Contoso' }).map((f) => [f.name, f]));
  assert.equal(fields.tenantId.value, saved.tenantId);
  assert.equal(fields.loginLabel.value, 'Contoso');
});

test('the settings page offers no certificate step for SAML and shows the picker empty before a first save', () => {
  const V = signInView();
  V.settingsTitle = () => '';
  const view = V.views['settings-signin'];
  const fresh = view.render({ ...saved, tenantId: '', clientId: '', protocol: 'oidc' });
  assert.doesNotMatch(fresh, /name="signin-protocol"[^>]*checked/);
  assert.match(fresh, /Choose a protocol/);
  const saml = view.render({ ...saved, protocol: 'saml', clientId: '', samlEntityId: 'https://console.example.test', samlSigningCertificate: '-----BEGIN CERTIFICATE-----' });
  assert.match(saml, /id="signin-protocol-saml" value="saml" checked/);
  assert.match(saml, /Reply URL to register/);
  assert.doesNotMatch(saml, /Register the public certificate|Prepare a certificate/);
  assert.match(saml, /2\. Test and switch on/);
  const expired = view.render({ ...saved, redirectUriHostAllowed: true, protocol: 'saml', clientId: '', samlEntityId: 'https://console.example.test', samlSigningCertificate: 'public',
    prepared: { sha256: 'ABCD1234', notAfter: '1969-12-31T23:59:59Z' } });
  assert.match(expired, /ABCD1234/);
  assert.match(expired, /1969-12-31/);
  assert.match(expired, /Replace the expired Entra signing certificate/);
  assert.doesNotMatch(expired, /Discard the expired certificate/);
  const oidc = view.render({ ...saved, certificate: { thumbprint: 'AA', sha256: 'BB', notAfter: '2099-01-01T00:00:00Z' } });
  assert.match(oidc, /2\. Register the public certificate/);
});

test('administrator opt-ins sit in a closed disclosure, both off, with plain guidance', () => {
  const V = signInView();
  const page = V.signInPage({ options: {}, username: '', message: '' });
  const block = page.match(/<details class="login-admin-options" id="signin-admin-options">[\s\S]*?<\/details>/)?.[0];
  assert.ok(block, 'the disclosure exists');
  assert.doesNotMatch(block.split('>')[0], /\bopen\b/);
  assert.match(block, /<summary[^>]*>Session approval options \(administrators only\)<span class="login-admin-state"/);
  for (const name of ['orderInstallConfirm', 'renewalConfirm']) {
    const input = block.match(new RegExp(`<input type="checkbox" name="${name}"[^>]*>`))?.[0];
    assert.ok(input, name + ' is inside the disclosure');
    assert.doesNotMatch(input, /\bchecked\b/);
  }
  assert.match(block, /without typing your password again/);
  assert.match(block, /explicit approval/);
  assert.ok(page.indexOf('</details>') < page.indexOf('id="sign-in-submit"'), 'the options come before Sign in');
});

test('tenant mode offers no sign-in choice, because each approval needs its own confirmation', () => {
  const page = signInView().signInPage({ options: { sessionChoices: false }, username: '', message: '' });
  assert.doesNotMatch(page, /type="checkbox"/);
  assert.match(page, /<p class="hint" id="signin-admin-options">Administrators confirm each approval separately\.<\/p>/);
});

test('with tenants the sign-in form asks for a directory code and keeps LDAP out of the way of everybody else', () => {
  const V = signInView();
  const page = (options, more) => V.signInPage({ options: { ldap: true, directoryCode: true, sessionChoices: false, ...options }, username: '', message: '', ...more });
  const plain = page({});
  assert.match(plain, /value="local" selected/);
  assert.match(plain, /id="signin-directory-field" hidden>/);
  assert.doesNotMatch(plain, /id="sign-in-form"[^>]* hidden/);
  const linked = page({}, { source: 'ldap', code: 'k3vm-7q2x-h9wd' });
  assert.match(linked, /value="ldap" selected/);
  assert.match(linked, /id="signin-directory-field"><label/);
  assert.match(linked, /name="directory"[^>]*value="k3vm-7q2x-h9wd"/);
  // Microsoft stays the first choice; a person with a code finds the form open.
  const microsoft = { directory: true, startUrl: '/api/v1/auth/start', localSignIn: 'break_glass_only' };
  assert.match(page(microsoft), /id="sign-in-form"[^>]* hidden/);
  assert.match(page(microsoft), /Sign in with a name and password<\/button>/);
  assert.doesNotMatch(page(microsoft, { source: 'ldap' }), /id="sign-in-form"[^>]* hidden/);
  // An ordinary installation has one directory and no code.
  assert.doesNotMatch(V.signInPage({ options: { ldap: true }, username: '', message: '' }), /signin-directory/);
});

test('LDAP sign-in and setup explain fresh checks and reserve session choices for local accounts', () => {
  const V = signInView();
  const page = source => V.signInPage({ options: { ldap: true }, source, username: '', message: '' });
  assert.match(page('ldap'), /id="signin-admin-options" hidden>/);
  assert.match(page('ldap'), /id="signin-ldap-confirm">Each approval requires your LDAP password/);
  assert.match(page('local'), /id="signin-admin-options">/);
  assert.match(page('local'), /id="signin-ldap-confirm" hidden>/);
  V.settingsTitle = () => '';
  const setup = V.views['settings-signin'].render({ ...saved, ldapConfig: { version: 0 } });
  assert.match(setup, /Each new approval requires the LDAP password and a current role check/);
});

test('recent confirmation excludes LDAP and fresh actions, and expires at the ten-minute boundary', () => {
  const V = signInView();
  vm.runInNewContext(readFileSync(new URL('../../static/confirm.js', import.meta.url), 'utf8'), { window: { Vernimp: V } });
  const session = {
    user: { source: 'local' },
    recentConfirmation: { method: 'password', confirmedAt: new Date(0).toISOString(), expiresAt: new Date(600000).toISOString() },
    confirmationRules: { standing: { fresh: true } },
  };
  V.ui.clock.now = () => 599999;
  assert.equal(V.confirm.recent(session, 'standing'), null);
  assert.equal(V.confirm.recent(session, 'issue'), session.recentConfirmation);
  assert.match(V.confirm.recentNote(session.recentConfirmation), /10 minutes/);
  session.user.source = 'ldap';
  assert.equal(V.confirm.recent(session, 'issue'), null);
  session.recentConfirmation.method = 'ldap';
  assert.equal(V.confirm.recent(session, 'issue'), null);
  session.user.source = 'entra';
  session.recentConfirmation.method = 'directory';
  assert.equal(V.confirm.recent(session, 'renew'), session.recentConfirmation);
  V.ui.clock.now = () => 600000;
  assert.equal(V.confirm.recent(session, 'renew'), null);
});

test('the sign-in form says whose directory gets the password before it asks for one', () => {
  const V = signInView();
  const page = (code, options) => {
    const text = V.signInPage({ options: { ldap: true, directoryCode: true, ...options }, username: '', message: '', source: 'ldap', code });
    const owner = text.match(/<div id="signin-directory-owner" role="status">([^]*?)<\/div>/);
    assert.ok(owner && owner.index < text.indexOf('id="signin-username"') && owner.index < text.indexOf('id="signin-password"'), 'before the user name and the password');
    return owner[1];
  };
  assert.match(page('k3vm-7q2x-h9wd', { directoryTenant: 'North' }), /goes to the directory of the tenant <strong[^>]*>North<\/strong>, not to the one of this installation/);
  assert.match(page('k3vm-7q2x-h9wd'), /Do not enter your password/);
  assert.match(page(''), /goes to the directory of this installation/);
});

test('a sign-in link does not replace the directory that this browser keeps', () => {
  const code = readFileSync(new URL('../../static/app.js', import.meta.url), 'utf8').match(/const DIRECTORY_KEY[^]*?(?=\n {2}let countdown)/)[0];
  const browser = (kept) => {
    const store = new Map(kept === undefined ? [] : [['vernimp-directory', kept]]);
    const localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) };
    const open = (search) => vm.runInNewContext(`${code}; ({ lastDirectory, keepDirectory })`, { location: { search }, localStorage, URLSearchParams });
    return { open, kept: () => store.get('vernimp-directory') };
  };
  for (const own of ['mine', '']) {
    const b = browser(own);
    const linked = b.open('?directory=other');
    assert.equal(linked.lastDirectory().code, 'other', 'the link counts for the page it opened');
    linked.keepDirectory({ source: 'ldap', directory: 'other' });
    assert.equal(b.kept(), own);
    assert.equal(b.open('').lastDirectory().code, own, 'the next sign-in starts with the own directory');
    // A code that the person typed is their choice, also on a page that a link opened.
    linked.keepDirectory({ source: 'ldap', directory: 'typed' });
    assert.equal(b.kept(), 'typed');
  }
  const first = browser();
  first.open('?directory=other').keepDirectory({ source: 'ldap', directory: 'other' });
  assert.equal(first.kept(), 'other', 'a browser without a directory keeps the first one that worked');
});

test('no password is sent before the form names the directory of the code', async () => {
  const code = readFileSync(new URL('../../static/app.js', import.meta.url), 'utf8').replaceAll('\r\n', '\n').match(/function wirePasswordSignIn\(wait\) \{[^]*?\n {2}\}\n/)[0];
  const nodes = {};
  const node = (selector) => (nodes[selector] ??= { hidden: false, disabled: false, textContent: '', remove() {}, focus() {} });
  const form = Object.assign(node('#sign-in-form'), { addEventListener() {}, username: { value: 'alice' }, password: { value: '', focus() {} }, source: { value: 'ldap' }, directory: { value: 'known' } });
  const submit = node('#sign-in-submit');
  const owner = () => node('#signin-directory-owner').text;
  const sent = [];
  const lookups = [];
  const api = { call: (name, { params, body }) => (name === 'authOptions'
    ? new Promise((resolve, reject) => lookups.push({ code: params.directory, resolve, reject }))
    : (sent.push(body), Promise.reject(Object.assign(new Error('wrong'), { status: 401 })))) };
  vm.runInNewContext(`let countdown; ${code}; wirePasswordSignIn(0);`, { $: node, api, html, put: (to, text) => { to.text = text; }, V: signInView(),
    keepDirectory() {}, enter() {}, setInterval() {}, clearInterval() {}, setTimeout() {} });
  const settled = () => new Promise((resolve) => setImmediate(resolve));
  const press = async () => {
    form.password.value = 'example';
    await Promise.race([form.onsubmit({ preventDefault() {} }), settled()]);
  };
  const type = (value) => { form.directory.value = value; form.directory.onchange(); };

  await press();
  assert.deepEqual(sent.map((body) => body.directory), ['known'], 'the page named this directory when it opened');

  type('first');
  type('second');
  assert.equal(submit.disabled, true);
  await press();
  lookups[0].resolve({ directoryTenant: 'First' });
  await settled();
  assert.equal(submit.disabled, true, 'an answer about an older code opens nothing');
  await press();
  assert.equal(sent.length, 1);
  lookups[1].resolve({ directoryTenant: 'Second' });
  await settled();
  assert.match(owner(), /Second/);
  assert.equal(submit.disabled, false);
  await press();
  assert.equal(sent.at(-1).directory, 'second');

  type('third');
  lookups[2].reject(new Error('offline'));
  await settled();
  assert.match(owner(), /Do not enter your password yet/);
  await press();
  assert.equal(sent.length, 2, 'after a failed check, Sign in checks the code again');
  assert.equal(lookups[3].code, 'third');
  assert.equal(form.password.value, '');
  lookups[3].resolve({ directoryTenant: 'Third' });
  await settled();
  await press();
  assert.equal(sent.at(-1).directory, 'third');

  // A code that changed without an event, for example filled in by the browser.
  form.directory.value = 'filled';
  await press();
  assert.equal(sent.length, 3);
  assert.equal(lookups[4].code, 'filled');
});
