// A device identity profile in a browser: chosen at the start, a short form that asks only what an
// administrator decides, the page of the profile, its edit form and the notice after a withheld certificate.
// All IDs are invented.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

const at = '2026-12-11T09:00:00Z';
const ID = 'scp_0123456789abcdef01234567';
const DEVICE = '0dc7b83d-1f2e-4a5b-9c8d-7e6f5a4b3c2d';
const OTHER = '6f1e2d3c-4b5a-4c6d-8e7f-0a1b2c3d4e5f';

test('a device identity profile asks only for what an administrator decides', () => runConsoleWalk('scep-device-identity', async ({ page, dev, capture }) => {
  const stored = { id: ID, kind: 'device_identity', name: 'Wi-Fi laptops', caId: 'own', issuer: 'vernimp', environment: 'lab', enabled: true, status: 'active', protocol: 'scep', authorization: 'intune', pending: 0, challengeSet: false,
    intune: { tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002' }, intuneCertificate: { pem: 'public', sha256: 'aa'.repeat(32), expiresAt: '2027-12-01T00:00:00Z', replacing: false },
    names: { dns: [], commonNames: [DEVICE, OTHER], ipRanges: [], emailDomains: [], upnSuffixes: [], uriPrefixes: [], subject: {} },
    keyTypes: ['rsa-2048'], keyUsages: ['digital_signature'], extendedKeyUsages: ['client_auth'], validityDays: 90, allowRenewal: true, renewalDays: 18, maxPerHour: 60, allowHttp: false,
    url: 'https://pki.example.test/scep/' + ID, caFingerprint: 'AB:CD', createdAt: at };
  const stopped = { ...stored, id: 'scp2', status: 'stopped', stopped: { at, certificates: [{ certificateId: 'crt9', names: [DEVICE] }] } };
  const answers = {
    health: { status: 'ok', bootstrapRequired: false }, session: { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at },
    'console/names': { names: [] }, 'setup-guide': { finished: true }, updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] }, jobs: { jobs: [] },
    'dns-profiles': { dnsProfiles: [] }, 'scep-profiles': { profiles: [], estAvailable: true, serverAddressSet: true },
    'ca-profiles': { caProfiles: [{ id: 'own', name: 'Own CA', source: 'vernimp', environment: 'lab' }, { id: 'ad', name: 'Company AD CS', source: 'adcs-agent', environment: 'lab' }] },
    [`scep-profiles/${ID}`]: stored, [`scep-profiles/${ID}/requests`]: { requests: [] },
    [`scep-profiles/${ID}/intune-script`]: { script: 'x', subject: 'CN={{AAD_Device_ID}}', certificateProfiles: ['Root'], scepProfile: 'Wi-Fi laptops' },
    'scep-profiles/scp2': stopped, 'scep-profiles/scp2/requests': { requests: [] },
  };
  const path = (url) => new URL(url).pathname.replace('/api/v1/', '');
  await page.size(1280, 900);
  await page.rules([
    { match: (url, m) => m === 'POST' && path(url) === 'scep-profiles', fulfill: { code: 201, body: stored } },
    { match: (url, m) => m === 'PUT' && path(url) === `scep-profiles/${ID}`, fulfill: { body: stored } },
    ...Object.entries(answers).map(([name, body]) => ({ match: (url, m) => m === 'GET' && path(url) === name, fulfill: { body } })),
    { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { body: {} } },
  ]);
  const looks = async (name, at) => {
    for (const width of capture ? [1920, 1280, 390] : [1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval(`(() => { const d = document.querySelector('#modal[open]'); return document.documentElement.scrollWidth <= innerWidth && (!d || d.scrollWidth <= d.clientWidth + 1); })()`), `${name} at ${width}: nothing overflows sideways`);
      assert.deepEqual((await page.eval(SPACING)).tight, [], `${name} at ${width}: button spacing`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        if (at) await page.eval(`document.querySelector(${JSON.stringify(at)}).scrollIntoView({ block: 'start' })`);
        await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
      }
    }
    await page.size(1280, 900);
    await page.scheme('light');
  };
  const inside = (form) => ({
    shown: (name) => page.eval(`(() => { const f = document.querySelector('${form} [data-field=${name}]'); return !!f && f.checkVisibility(); })()`),
    exists: (name) => page.eval(`!!document.querySelector('${form} [data-field=${name}]')`),
    text: (name) => page.text(`${form} [data-field=${name}]`),
    submit: () => page.click(`${form}-submit`),
  });
  const sent = (method) => JSON.parse(page.requests.filter((r) => r.method === method && path(r.url).startsWith('scep-profiles')).at(-1).body);

  // The choice at the start names it.
  await page.goto(dev.info.url + '/?fixture=names#settings/scep/new?purpose=choose');
  await page.wait(`!!document.querySelector('a[href$="purpose=device-id"]')`, 'the choice', 8000);
  assert.match(await page.text('a[href$="purpose=device-id"]'), /Entra device ID/);
  await looks('choice');
  await page.click('a[href$="purpose=device-id"]');
  await page.wait(`!!document.querySelector('#scep-profile [name=caId]')`, 'the form', 8000);
  const form = inside('#scep-profile');
  assert.match(await page.text('#modal'), /Choose which Intune devices get a certificate/);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#scep-profile [name=caId] option')].map((o) => o.value).filter(Boolean)`), ['own'], 'VERNIMP CAs only');
  for (const name of ['dns', 'ipRanges', 'subject', 'extendedKeyUsages', 'keyUsage', 'allowHttp', 'allow3des', 'authorization', 'nameSource', 'intuneKinds', 'protocol'])
    assert.equal(await form.exists(name), false, `${name} is fixed`);
  for (const name of ['commonNames', 'deviceCertificate', 'deviceNoSID', 'authorizationInfo', 'appRegistration']) assert.equal(await form.shown(name), true, name);
  assert.equal(await form.shown('tenantId'), false, 'the script makes the app registration');
  assert.match(await form.text('deviceCertificate'), /CN=\{\{AAD_Device_ID\}\}/);
  assert.match(await form.text('deviceNoSID'), /no SID-based Kerberos mapping/);
  await page.fill('#scep-profile [name=name]', 'Wi-Fi laptops');
  await page.fill('#scep-profile [name=caId]', 'own');
  await page.fill('#scep-profile [name=commonNames]', `${DEVICE}\nlaptop-01`);
  await form.submit();
  assert.match(await form.text('commonNames'), /“laptop-01” is not an Entra device ID/);
  await looks('form', '#scep-profile [data-field=commonNames]');
  // An existing app registration asks for its two IDs.
  await page.click('#scep-profile [name=appRegistration][value=existing]');
  await page.wait(`document.querySelector('#scep-profile [data-field=tenantId]')?.checkVisibility()`, 'the IDs', 8000);
  await page.click('#scep-profile [name=appRegistration][value=script]');
  await page.fill('#scep-profile [name=commonNames]', `${DEVICE}\n ${OTHER} \n`);
  await form.submit();
  await page.wait(`document.querySelector('#main').textContent.includes('Entra device ID')`, 'the profile page', 8000);
  const body = sent('POST');
  assert.deepEqual([body.kind, body.protocol, body.authorization, body.names.commonNames, body.keyUsages, body.extendedKeyUsages, body.allowHttp, body.intune],
    ['device_identity', 'scep', 'intune', [DEVICE, OTHER], ['digital_signature'], ['client_auth'], false, undefined]);
  assert.match(await page.text('#main'), /Allowed device IDs/);
  await looks('page');
  await page.eval(`document.querySelectorAll('#main details').forEach((d) => { d.open = true; })`);
  assert.match(await page.text('#main'), /Subject name format to CN=\{\{AAD_Device_ID\}\}\s/);
  assert.doesNotMatch(await page.text('#main'), /OU=scp_/, 'no profile mark in the subject');

  // The edit form keeps the kind, the tenant and the CA.
  await page.click('[data-action=edit-scep-profile]');
  await page.wait(`!!document.querySelector('#scep-profile-edit [data-field=commonNames]')`, 'the editor', 8000);
  const edit = inside('#scep-profile-edit');
  for (const name of ['tenantId', 'extendedKeyUsages', 'keyUsage', 'allowHttp', 'dns']) assert.equal(await edit.exists(name), false, `${name} fixed on edit`);
  assert.equal(await edit.shown('tenantIdInfo'), true);
  await looks('edit', '#scep-profile-edit [data-field=commonNames]');
  await page.fill('#scep-profile-edit [name=commonNames]', DEVICE);
  await edit.submit();
  await page.wait(`!document.querySelector('#modal').open`, 'the profile to be saved', 8000);
  const put = sent('PUT');
  assert.deepEqual([put.kind, put.names.commonNames, put.intune.tenantId], ['device_identity', [DEVICE], stored.intune.tenantId]);

  // After a withheld certificate the page says what happened with this kind, not with AD CS.
  await page.eval(`location.hash = 'settings/scep/scp2'`);
  await page.wait(`document.querySelector('#main').textContent.includes('issues no certificates')`, 'the stopped notice', 8000);
  assert.doesNotMatch(await page.text('#main .notice'), /AD CS/);
  assert.match(await page.text('#main .notice'), /Revoked certificate: /);
  await looks('stopped', '#main .notice');
}));
