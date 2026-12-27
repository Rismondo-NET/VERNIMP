// What the certificate profiles of Intune can request, on the page of a SCEP profile: never read, reading,
// refused, read, failed after a good reading, none, another connection, and nothing of it for a viewer.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

const at = '2026-12-11T09:00:00Z';
const ID = 'scp_0123456789abcdef01234567';
const item = (name, format, cls, reason, more = {}) => ({ name, format, class: cls, reason, platform: 'Windows', certificateType: 'machine', here: false, ...more });
const REMEDY = 'For device certificates, make the common name {{AAD_Device_ID}} and nothing else. For user certificates, add fixed text with an @ to the common name, for example CN={{UserName}}@users.example.test.';
const profiles = [
  item('VERNIMP Laptops, device certificate', `CN={{AAD_Device_ID}},OU=${ID}`, 'device_id', 'The common name is always the ID that the device itself has in Entra ID.', { here: true }),
  item('Kiosks <b>north</b>', 'CN={{SerialNumber}}', 'open', 'Somebody who holds the device can influence {{SerialNumber}}, so the common name could be the ID of another device.', { remedy: REMEDY }),
  item('Shared tablets with a long name that somebody gave them years ago', 'CN={{AAD_Device_ID}},CN={{DeviceName}}', 'unknown', 'The subject name format has more than one common name.',
    { platform: 'Android, corporate-owned', remedy: 'Write the subject name format as plain fields with one common name, for example CN={{AAD_Device_ID}}, without quotation marks, backslashes or plus signs.' }),
  item('Staff VPN', 'CN={{UserName}}@users.example.test', 'not_device_id', 'The common name always contains an @, and a device ID never does.', { platform: 'iOS and iPadOS', certificateType: 'user' }),
];

test('the names in the Intune profiles are read on demand and explained', () => runConsoleWalk('scep-intune-profiles', async ({ page, dev, capture }) => {
  const stored = { id: ID, name: 'Laptops', caId: 'own', issuer: 'vernimp', environment: 'lab', enabled: true, status: 'active', protocol: 'scep', authorization: 'intune', pending: 0, challengeSet: false,
    intune: { tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002' }, intuneCertificate: { pem: 'public', sha256: 'aa'.repeat(32), expiresAt: '2027-12-01T00:00:00Z', replacing: false },
    names: { dns: [], commonNames: ['Device-*'], ipRanges: [], emailDomains: [], upnSuffixes: [], uriPrefixes: [], subject: {} },
    keyTypes: ['rsa-2048'], keyUsages: ['digital_signature'], extendedKeyUsages: ['client_auth'], validityDays: 90, allowRenewal: true, renewalDays: 18, maxPerHour: 60, allowHttp: false,
    url: 'https://pki.example.test/scep/' + ID, caFingerprint: 'AB:CD', createdAt: at };
  const session = { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at };
  const answers = {
    health: { status: 'ok', bootstrapRequired: false }, session, 'console/names': { names: [] }, 'setup-guide': { finished: true }, updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] }, jobs: { jobs: [] },
    'dns-profiles': { dnsProfiles: [] }, 'scep-profiles': { profiles: [stored], estAvailable: true, serverAddressSet: true, intuneNames: false }, 'ca-profiles': { caProfiles: [{ id: 'own', name: 'Own CA', source: 'vernimp', environment: 'lab' }] },
    [`scep-profiles/${ID}`]: stored, [`scep-profiles/${ID}/requests`]: { requests: [] },
  };
  const path = (url) => new URL(url).pathname.replace('/api/v1/', '');
  const connection = () => ({ profileId: ID, ...stored.intune, certificateSha256: stored.intuneCertificate.sha256 });
  const REFUSED = 'Microsoft Graph refused access. The app registration may lack the application permission DeviceManagementConfiguration.Read.All with admin consent, or Entra ID does not apply it yet. The cause can also be a missing Intune license or a policy of the tenant.';
  let result = { state: 'refused', message: REFUSED, readAt: at, profiles: [] };
  let foreign = {};
  await page.size(1280, 900);
  await page.rules([
    { match: (url, m) => m === 'POST' && path(url) === `scep-profiles/${ID}/intune-profiles`, get fulfill() { return result.refused || { body: { connection: { ...connection(), ...foreign }, ...result } }; } },
    { match: (url, m) => m === 'GET' && path(url) === `scep-profiles/${ID}/intune-script` && new URL(url).searchParams.get('for') === 'reading', get fulfill() { return { body: { script: 'reading script', connection: { ...connection(), ...foreign } } }; } },
    { match: (url, m) => m === 'GET' && path(url) === `scep-profiles/${ID}/intune-script`, fulfill: { body: { script: 'x', subject: 'CN=Device-{{AAD_Device_ID}}', certificateProfiles: ['Root'], scepProfile: 'Laptops' } } },
    ...Object.entries(answers).map(([name, body]) => ({ match: (url, m) => m === 'GET' && path(url) === name, get fulfill() { return { body: answers[name] ?? body }; } })),
    { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { body: {} } },
  ]);
  const looks = async (name) => {
    for (const width of capture ? [1920, 1280, 390] : [1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${name} at ${width}: nothing overflows sideways`);
      assert.deepEqual((await page.eval(SPACING)).tight, [], `${name} at ${width}: button spacing`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        await page.eval(`document.querySelector('#scep-intune-names').scrollIntoView({ block: 'start' })`);
        await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
      }
    }
    await page.size(1280, 900);
    await page.scheme('light');
  };
  const names = () => page.text('#scep-intune-names');
  const READ = '[data-action=read-scep-intune-profiles]';
  const settled = (words) => page.wait(`document.querySelector('#scep-intune-names ${READ}').getAttribute('aria-disabled') === 'false' && document.querySelector('#scep-intune-names').textContent.includes(${JSON.stringify(words)})`, words, 8000);
  const sent = () => page.requests.filter((r) => r.method === 'POST' && path(r.url).endsWith('/intune-profiles')).length;
  const read = async (words) => { await page.eval(`document.querySelector('${READ}').focus()`); await page.click(READ); await settled(words); };

  await page.goto(dev.info.url + '/?fixture=profiles#settings/scep/' + ID);
  await page.wait(`!!document.querySelector('${READ}')`, 'the section', 8000);
  assert.match(await names(), /Not read yet/);
  assert.equal(sent(), 0, 'the page asks Microsoft only when somebody wants it');
  await looks('never');

  await read('refused access');
  assert.match(await names(), /DeviceManagementConfiguration\.Read\.All.*Intune license.*policy of the tenant.*Devices enroll without this list/s);
  assert.match(await names(), /If the permission is missing/, 'nobody is told to grant what may be there');
  assert.match(await names(), /all device configuration and compliance policies.*assignments.*without a signed-in user/s);
  assert.match(await names(), /00000000-0000-4000-8000-000000000002/, 'the app that gets the permission');
  assert.match(await names(), /every permission in that list.*nobody expects/s);
  assert.equal(await page.eval(`document.activeElement.dataset.action`), 'read-scep-intune-profiles', 'the focus stays on the button');
  await page.eval(`navigator.clipboard.writeText = async (text) => { window.copied = text; }`);
  await page.click('[data-action=copy-scep-intune-read-script]');
  await page.wait(`window.copied === 'reading script'`, 'the script for the permission', 8000);
  await page.eval(`document.querySelector('[data-detail=intune-read-by-hand]').open = true; Vernimp.ui.hideToast?.()`);
  await looks('permission');

  // The page shows that it reads, and a second click asks nothing.
  result = { state: 'read', readAt: at, profiles };
  await page.eval(`(() => { const call = window.plainCall = Vernimp.api.call; Vernimp.api.call = async (name, ...rest) => { if (name === 'readSCEPIntuneProfiles') await new Promise((go) => { window.go = go; }); return call(name, ...rest); }; })()`);
  await page.click(READ);
  await page.wait(`document.querySelector('#scep-intune-names').textContent.includes('Reading the profiles')`, 'reading', 8000);
  const before = sent();
  await page.click(READ);
  assert.equal(await page.text('#scep-intune-names-status'), 'Reading the profiles.');
  await looks('reading');
  await page.eval('window.go()');
  await settled('Kiosks');
  assert.equal(sent(), before + 1, 'one reading at a time');
  await page.eval('Vernimp.api.call = window.plainCall; true');
  assert.equal(await page.text('#scep-intune-names-status'), '4 profiles read.');
  assert.match(await names(), /Always the device ID.*Uses this SCEP profile|Uses this SCEP profile.*Always the device ID/s);
  assert.match(await names(), /Could be the ID of another device.*Somebody who holds the device can influence/s);
  assert.match(await names(), /Kiosks <b>north<\/b>/, 'a name of Intune is text');
  assert.match(await names(), /Before you change a profile in Intune.*Kiosks/s, 'the warning comes before the first remedy');
  await looks('read');
  await page.eval(`document.querySelectorAll('#scep-intune-names details').forEach((d) => { d.open = true; })`);
  await looks('read-open');

  // A page that draws itself again keeps the list and what is open.
  await page.eval('Vernimp.app.reload()');
  await settled('Kiosks');
  assert.equal(await page.eval(`document.querySelectorAll('#scep-intune-names details[open]').length`), 2);

  // A failure keeps the earlier list and says so.
  result = { state: 'failed', message: 'Microsoft Graph limits the number of requests at the moment. Wait a few minutes. Then read the profiles again.', readAt: at, profiles: [] };
  await read('could not be read');
  assert.match(await names(), /limits the number of requests.*This is the earlier result.*Kiosks/s);
  await looks('failed');
  result = { refused: { code: 502, body: { error: 'unavailable' } } };
  await read('could not be read');
  result = { state: 'read', readAt: at, profiles: [] };
  await read('No SCEP profiles returned');
  assert.match(await names(), /for this app in device configurations/);
  assert.doesNotMatch(await names(), /Kiosks/);
  await looks('none');
  // An empty result is no news after a failure.
  result = { state: 'failed', message: 'x', readAt: at, profiles: [] };
  await read('could not be read');
  assert.doesNotMatch(await names(), /No SCEP profiles returned/);

  // What was read belongs to one connection. Another tenant, app or certificate ends it, also while a reading runs.
  const original = structuredClone({ intune: stored.intune, intuneCertificate: stored.intuneCertificate });
  for (const change of [{ intune: { ...original.intune, tenantId: '00000000-0000-4000-8000-000000000003' } }, { intune: { ...original.intune, clientId: '00000000-0000-4000-8000-000000000004' } },
    { intuneCertificate: { ...original.intuneCertificate, sha256: 'bb'.repeat(32) } }]) {
    const what = JSON.stringify(change);
    Object.assign(stored, original);
    await page.eval('Vernimp.app.reload()');
    result = { state: 'read', readAt: at, profiles };
    await read('Kiosks');
    result = { state: 'refused', message: REFUSED, readAt: at, profiles: [] };
    await read('refused access');
    Object.assign(stored, change);
    await page.eval('Vernimp.app.reload()');
    await page.wait(`document.querySelector('#scep-intune-names')?.textContent.includes('Not read yet') && !document.querySelector('[data-action=copy-scep-intune-read-script]')`, 'nothing of the earlier connection after ' + what, 8000);
    assert.doesNotMatch(await names(), /Kiosks/, what);
  }
  // The answer of the server decides, also when this page does not know of the change yet.
  foreign = { clientId: '00000000-0000-4000-8000-000000000005' };
  for (const state of [{ state: 'read', readAt: at, profiles }, { state: 'refused', message: REFUSED, readAt: at, profiles: [] }]) {
    result = state;
    await read('connection to Intune changed');
    assert.doesNotMatch(await names(), /Kiosks|Copy script/);
  }
  foreign = {};
  // A reading that is still on its way when the connection changes.
  result = { state: 'read', readAt: at, profiles };
  await page.eval(`Vernimp.api.call = async (name, ...rest) => { const out = await window.plainCall(name, ...rest); if (name === 'readSCEPIntuneProfiles') await new Promise((go) => { window.go = go; }); return out; }; window.go = null; true`);
  await page.click(READ);
  await page.wait('!!window.go', 'the answer on its way', 8000);
  Object.assign(stored, original);
  await page.eval('Vernimp.app.reload()');
  await page.wait(`document.querySelector('#scep-intune-names')?.textContent.includes('Not read yet')`, 'the new connection', 8000);
  await page.eval('window.go(); Vernimp.api.call = window.plainCall; true');
  await page.eval('new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))');
  assert.match(await names(), /Not read yet/, 'an answer for the earlier connection is not shown');

  // Leaving the page ends it.
  await page.eval(`location.hash = 'settings/scep'`);
  await page.wait(`!document.querySelector('#scep-intune-names')`, 'another page', 8000);
  await page.eval(`location.hash = 'settings/scep/${ID}'`);
  await page.wait(`document.querySelector('#scep-intune-names')?.textContent.includes('Not read yet')`, 'a new visit', 8000);

  for (const role of ['operator', 'viewer']) {
    answers.session = { ...session, user: { ...session.user, role } };
    await page.goto(dev.info.url + `/?fixture=${role}#settings/scep/` + ID);
    await page.wait(`document.querySelector('#main').textContent.includes('Directory (tenant) ID')`, 'the page of a ' + role, 8000);
    assert.equal(await page.eval(`!!document.querySelector('#scep-intune-names') || !!document.querySelector('${READ}')`), false, role);
  }
}));
