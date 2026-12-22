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
    ui: { html, put() {}, chip: (_, t) => t, panel: (h, b) => h + b, may: () => true, roleReason: () => '', button: (t) => t, toast() {}, when: (t) => t, date: (t) => t,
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
