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
  for (const script of ['ui', 'views-settings', 'views-templates', 'views-issuingca']) {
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
  assert.deepEqual(calls, ['issuingCa', 'issuingRevocations', 'acmeProfiles']);
  assert.match(panel, /Client authentication only/);
  assert.match(panel, /DNS.*45 days/);
  assert.match(panel, /#settings\/acme\/profile%2F1">&lt;Lab clients&gt;/);
  assert.match(panel, /Directory configured/);
  assert.match(panel, /node\.example\.test/);
  assert.match(panel, /EAB/);
  assert.match(panel, /SCEP, EST and Intune.*unsupported/);
  assert.doesNotMatch(panel, /Other issuer|<Lab clients>|#certificates\/sign-csr/);
});

test('dual use is explicit and an administrator can navigate to CSR review without an ACME profile', async () => {
  const { panel } = await detail({ role: 'admin', issuer: { ...ca, policy: { ...ca.policy, ekuTemplate: 'tls_both' } } });
  assert.match(panel, /Server and client authentication/);
  assert.match(panel, /#certificates\/sign-csr/);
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
    assert.deepEqual(calls, ['issuingCa', 'issuingRevocations']);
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
  assert.match(list(false), /TLS client/);
});
