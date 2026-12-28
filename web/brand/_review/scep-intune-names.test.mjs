// Names managed by Intune in a browser: a new profile for devices, by keyboard, then the page of the
// profile and the same form for a profile that exists. Without intuneNames, as in every release so far, the
// form asks for the list.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

const at = '2026-12-11T09:00:00Z';
// As long as a real one, so that the narrow page shows how it breaks.
const ID = 'scp_0123456789abcdef01234567';
const SUBJECT = 'CN={{AAD_Device_ID}},OU=' + ID;

test('a new Intune profile leaves the common name to Intune, and a list stays one choice away', () => runConsoleWalk('scep-intune-names', async ({ page, dev, capture }) => {
  const stored = { id: ID, name: 'Laptops', caId: 'own', issuer: 'vernimp', environment: 'lab', enabled: true, status: 'active', protocol: 'scep', authorization: 'intune', pending: 0, challengeSet: false,
    intune: { tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002' }, intuneCertificate: { pem: 'public', sha256: 'aa'.repeat(32), expiresAt: '2027-12-01T00:00:00Z', replacing: false },
    names: { dns: [], commonNames: [], ipRanges: [], emailDomains: [], upnSuffixes: [], uriPrefixes: [], subject: {}, intune: ['common_name'] },
    keyTypes: ['rsa-2048'], keyUsages: ['digital_signature', 'key_encipherment'], extendedKeyUsages: ['client_auth'], validityDays: 90, allowRenewal: true, renewalDays: 18, maxPerHour: 60, allowHttp: false,
    url: 'https://pki.example.test/scep/' + ID, caFingerprint: 'AB:CD', createdAt: at };
  const request = { id: 'q1', transactionId: 't', renewal: false, names: ['0f0e0d0c-1b1a-4998-8776-554433221100'], identity: {}, subject: [], keyType: 'rsa-2048', keySha256: 'ff', state: 'issued', revoked: false,
    certificateId: 'crt1', versionId: 'ver1', notAfter: '2027-03-01T00:00:00Z', namesConfirmedByIntune: true, createdAt: at, updatedAt: at };
  const listed = { ...stored, id: 'scp2', name: 'Older laptops', names: { ...stored.names, commonNames: ['Device-*'], intune: undefined } };
  const kiosk = { ...stored, id: 'scp3', name: 'Kiosks', status: 'connect_needed', intune: undefined, names: { ...stored.names, commonNames: ['kiosk'] } };
  // Another method with an asterisk: moving it to Intune must keep the list that somebody enters.
  const shared = { ...stored, id: 'scp4', name: 'Shared', authorization: 'one_time', intune: undefined, intuneCertificate: undefined, names: { ...stored.names, commonNames: ['*'], intune: undefined } };
  const open = { ...stored, id: 'scp5', name: 'Any laptop', names: { ...stored.names, commonNames: ['*'], intune: undefined } };
  const answers = {
    health: { status: 'ok', bootstrapRequired: false }, session: { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at },
    'console/names': { names: [] }, 'setup-guide': { finished: true }, updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] }, jobs: { jobs: [] },
    'dns-profiles': { dnsProfiles: [] }, 'scep-profiles': { profiles: [], estAvailable: true, serverAddressSet: true, intuneNames: true }, 'ca-profiles': { caProfiles: [{ id: 'own', name: 'Own CA', source: 'vernimp', environment: 'lab' }] },
    [`scep-profiles/${ID}`]: stored, [`scep-profiles/${ID}/requests`]: { requests: [request] }, 'scep-profiles/scp2': listed, 'scep-profiles/scp2/requests': { requests: [] },
    [`scep-profiles/${ID}/intune-script`]: { script: 'x', subject: SUBJECT, certificateProfiles: ['Root'], scepProfile: 'Laptops' },
    'scep-profiles/scp4': shared, 'scep-profiles/scp4/requests': { requests: [] }, 'scep-profiles/scp4/challenges': { challenges: [] },
    'scep-profiles/scp5': open, 'scep-profiles/scp5/requests': { requests: [] },
    'scep-profiles/scp3': kiosk, 'scep-profiles/scp3/requests': { requests: [] },
    'scep-profiles/scp3/intune-script': { script: 'x', appName: 'VERNIMP Kiosks', certificateProfiles: [], missing: 'Intune manages the common names, but none on the list of this profile fits a whole group of devices. Empty that list, or allow a name with an asterisk, for example Device-*.' },
  };
  const path = (url) => new URL(url).pathname.replace('/api/v1/', '');
  await page.size(1280, 900);
  await page.rules([
    { match: (url, m) => m === 'POST' && path(url) === 'scep-profiles', fulfill: { code: 201, body: stored } },
    { match: (url, m) => m === 'PUT' && path(url) === `scep-profiles/${ID}`, fulfill: { body: stored } },
    { match: (url, m) => m === 'PUT' && path(url) === 'scep-profiles/scp2', fulfill: { body: listed } },
    { match: (url, m) => m === 'PUT' && path(url) === 'scep-profiles/scp4', fulfill: { body: shared } },
    { match: (url, m) => m === 'PUT' && path(url) === 'scep-profiles/scp5', fulfill: { body: open } },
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
    text: (name) => page.text(`${form} [data-field=${name}]`),
    submit: () => page.click(`${form}-submit`),
  });
  const sent = (method) => JSON.parse(page.requests.filter((r) => r.method === method && path(r.url).startsWith('scep-profiles')).at(-1).body);

  await page.goto(dev.info.url + '/?fixture=names#settings/scep/new');
  await page.wait(`!!document.querySelector('#scep-profile [name=caId]')`, 'the form', 8000);
  const form = inside('#scep-profile');
  await page.fill('#scep-profile [name=name]', 'Laptops');
  await page.fill('#scep-profile [name=caId]', 'own');
  assert.equal(await form.shown('nameSource'), false, 'the choice belongs to Intune alone');
  assert.equal(await form.shown('dns'), true);
  await page.click('#scep-profile-authorization-intune');
  await page.wait(`!!document.querySelector('#scep-profile [data-field=intuneChecks]')`, 'the form for managed names', 8000);
  assert.equal(await page.eval(`document.activeElement.value`), 'intune', 'the focus stays on the choice');
  assert.deepEqual([await form.shown('nameSource'), await form.shown('intuneChecks'), await form.shown('intuneSubject')], [true, true, true]);
  for (const name of ['dns', 'commonNames', 'intuneKinds', 'intuneMark']) assert.equal(await form.shown(name), false, `${name} is one step further`);
  assert.match(await form.text('intuneSubject'), /CN=\{\{AAD_Device_ID\}\},OU=<ID of this profile>/);
  await looks('managed', '#scep-profile [data-field=nameSource]');

  // By keyboard to the other choice and back. The focus follows.
  await page.eval(`document.querySelector('#scep-profile [name=nameSource]:checked').focus()`);
  await page.key('ArrowDown', 40);
  await page.wait(`!document.querySelector('#scep-profile [data-field=intuneChecks]')`, 'the lists', 8000);
  assert.equal(await page.eval(`document.activeElement.name + '=' + document.activeElement.value`), 'nameSource=list');
  assert.equal(await form.shown('commonNames'), true);
  await form.submit();
  assert.match(await form.text('dns'), /Allow at least one kind of name/);
  await looks('list', '#scep-profile [data-field=nameSource]');
  await page.eval(`document.querySelector('#scep-profile [name=nameSource]:checked').focus()`);
  await page.key('ArrowUp', 38);
  await page.wait(`!!document.querySelector('#scep-profile [data-field=intuneChecks]')`, 'managed names again', 8000);
  assert.equal(await page.eval(`document.activeElement.value`), 'intune');

  // One step further: the other subject fields. The hints follow, and the focus and the open part stay.
  await page.eval(`document.querySelectorAll('#scep-profile details').forEach((d) => { d.open = true; })`);
  assert.doesNotMatch(await form.text('subject'), /Intune manages these fields/);
  await page.click('#scep-profile [name=intuneKinds][value=subject]');
  assert.match(await form.text('subject'), /Intune manages these fields/);
  assert.equal(await page.eval(`document.activeElement.name + '=' + document.activeElement.value`), 'intuneKinds=subject');
  assert.equal(await form.shown('intuneKinds'), true);
  await looks('kinds', '#scep-profile [data-field=intuneKinds]');
  // Without the common names the form shows what to add to another subject.
  await page.click('#scep-profile [name=intuneKinds][value=common_name]');
  assert.deepEqual([await form.shown('intuneSubject'), await form.shown('intuneMark')], [false, true]);
  await form.submit();
  assert.match(await form.text('intuneKinds'), /Select common names too/);
  await page.click('#scep-profile [name=intuneKinds][value=common_name]');
  await page.click('#scep-profile [name=intuneKinds][value=subject]');
  await page.click('#scep-profile [name=extendedKeyUsages][value=client_auth]');
  await form.submit();
  await page.wait(`document.querySelector('#main').textContent.includes('Managed by Intune')`, 'the profile page', 8000);
  assert.deepEqual(sent('POST').names, { dns: [], commonNames: [], ipRanges: [], emailDomains: [], upnSuffixes: [], uriPrefixes: [], subject: {}, intune: ['common_name'] });
  assert.match(await page.text('#main'), /Name confirmed by Intune/);
  await looks('page');
  await page.eval(`document.querySelectorAll('#main details').forEach((d) => { d.open = true; })`);
  assert.match(await page.text('#main'), new RegExp('Subject name format to ' + SUBJECT.replace(/[{}]/g, '\\$&')));
  await looks('page-steps', '#main li:has(> [data-value^="CN="])');

  // What the script cannot create stands on the page, not behind a disclosure.
  await page.eval(`location.hash = 'settings/scep/scp3'`);
  await page.wait(`document.querySelector('#main').textContent.includes('The script cannot create them')`, 'the reason', 8000);
  assert.equal(await page.eval(`(() => { const b = document.querySelector('#main [data-value="OU=scp3"]'); return !!b && b.checkVisibility(); })()`), true, 'the ID of the profile can be copied');
  await looks('by-hand', '#main li:has(> [data-value="OU=scp3"])');

  // An existing list-only profile has only its lists.
  await page.eval(`location.hash = 'settings/scep/scp2'`);
  await page.wait(`document.querySelector('#main').textContent.includes('Older laptops') && !!document.querySelector('[data-action=edit-scep-profile]')`, 'the older profile', 8000);
  await page.click('[data-action=edit-scep-profile]');
  await page.wait(`!!document.querySelector('#scep-profile-edit [data-field=commonNames]')`, 'the list-only editor', 8000);
  assert.equal(await page.eval(`!!document.querySelector('#scep-profile-edit [name=nameSource]')`), false, 'no radio on edit');
  for (const [name, shown] of [['nameSourceInfo', false], ['intuneChecks', false], ['commonNames', true]]) assert.equal(await inside('#scep-profile-edit').shown(name), shown, name);
  await looks('edit-listed', '#scep-profile-edit [data-field=anyCommonName]');
  // Without any name the form says what to do, and the choice it names clears the message and the list from sight.
  await page.fill('#scep-profile-edit [name=commonNames]', '');
  await inside('#scep-profile-edit').submit();
  assert.match(await inside('#scep-profile-edit').text('dns'), /select “Allow any common name”/);
  await looks('edit-no-name', '#scep-profile-edit [data-field=anyCommonName]');
  await page.click('#scep-profile-edit [name=anyCommonName]');
  assert.doesNotMatch(await inside('#scep-profile-edit').text('dns'), /at least one kind/);
  assert.equal(await inside('#scep-profile-edit').shown('commonNames'), false);
  await looks('edit-any', '#scep-profile-edit [data-field=anyCommonName]');
  await inside('#scep-profile-edit').submit();
  await page.wait(`!document.querySelector('#modal').open`, 'the profile with any common name to be saved', 8000);
  assert.deepEqual([sent('PUT').names.commonNames, sent('PUT').names.intune, sent('PUT').intune.tenantId], [['*'], undefined, stored.intune.tenantId]);
  await page.click('[data-action=edit-scep-profile]');
  await page.wait(`!!document.querySelector('#scep-profile-edit [data-field=commonNames]')`, 'the list-only editor again', 8000);
  // Leaving Intune says what is lost before it is saved, and choosing Intune again takes it back.
  assert.equal(await inside('#scep-profile-edit').shown('leavesIntune'), false);
  await page.click('#scep-profile-edit [name=authorization][value=one_time]');
  await page.wait(`document.querySelector('#scep-profile-edit [data-field=leavesIntune]')?.checkVisibility()`, 'the warning', 8000);
  assert.match(await inside('#scep-profile-edit').text('leavesIntune'), /drops all reports/);
  assert.equal(await page.eval(`[...document.querySelectorAll('#scep-profile-edit .form-section-title')].filter((h) => h.textContent === 'Allowed names' && h.checkVisibility()).length`), 1, 'one heading for the names');
  await looks('edit-leaves', '#scep-profile-edit [data-field=leavesIntune]');
  await page.click('#scep-profile-edit [name=authorization][value=intune]');
  await page.wait(`!document.querySelector('#scep-profile-edit [data-field=leavesIntune]')?.checkVisibility()`, 'the warning to go', 8000);
  await page.click('#scep-profile-edit-cancel');
  await page.click('#modal [data-discard-edits]');
  await page.wait(`!document.querySelector('#modal').open`, 'close list-only editor', 8000);

  await page.eval(`location.hash = 'settings/scep/scp4'`);
  await page.wait(`document.querySelector('#main h1')?.textContent.includes('Shared') && !!document.querySelector('[data-action=edit-scep-profile]')`, 'the profile with another method', 8000);
  await page.click('[data-action=edit-scep-profile]');
  await page.wait(`!!document.querySelector('#scep-profile-edit [data-field=commonNames]')`, 'its editor', 8000);
  await page.fill('#scep-profile-edit [name=commonNames]', 'Device-*');
  await page.click('#scep-profile-edit [name=authorization][value=intune]');
  await page.wait(`!!document.querySelector('#scep-profile-edit [name=anyCommonName]')`, 'the choice', 8000);
  assert.equal(await page.eval(`document.querySelector('#scep-profile-edit [name=anyCommonName]').checked`), false);
  assert.equal(await inside('#scep-profile-edit').shown('commonNames'), true);
  await inside('#scep-profile-edit').submit();
  await page.wait(`!document.querySelector('#modal').open`, 'the moved profile to be saved', 8000);
  assert.deepEqual([sent('PUT').authorization, sent('PUT').names.commonNames], ['intune', ['Device-*']]);

  // A profile with any common name: to another method, a list there, and back. The list counts, not the old tick.
  await page.eval(`location.hash = 'settings/scep/scp5'`);
  await page.wait(`document.querySelector('#main h1')?.textContent.includes('Any laptop') && !!document.querySelector('[data-action=edit-scep-profile]')`, 'the profile with any common name', 8000);
  await page.click('[data-action=edit-scep-profile]');
  await page.wait(`!!document.querySelector('#scep-profile-edit [name=anyCommonName]')`, 'its editor', 8000);
  const box = () => page.eval(`document.querySelector('#scep-profile-edit [name=anyCommonName]').checked`);
  assert.deepEqual([await box(), await inside('#scep-profile-edit').shown('commonNames')], [true, false]);
  await page.click('#scep-profile-edit [name=authorization][value=one_time]');
  await page.wait(`!document.querySelector('#scep-profile-edit [name=anyCommonName]')`, 'the form for another method', 8000);
  assert.equal(await page.eval(`document.querySelector('#scep-profile-edit [name=commonNames]').value`), '');
  await page.fill('#scep-profile-edit [name=commonNames]', 'Device-*');
  await page.click('#scep-profile-edit [name=authorization][value=intune]');
  await page.wait(`!!document.querySelector('#scep-profile-edit [name=anyCommonName]')`, 'the choice again', 8000);
  assert.deepEqual([await box(), await inside('#scep-profile-edit').shown('commonNames')], [false, true]);
  await inside('#scep-profile-edit').submit();
  await page.wait(`!document.querySelector('#modal').open`, 'the list to be saved', 8000);
  assert.deepEqual([sent('PUT').authorization, sent('PUT').names.commonNames], ['intune', ['Device-*']]);
  // The same way with the box cleared first: it stays cleared, and only the DNS names are saved.
  await page.click('[data-action=edit-scep-profile]');
  await page.wait(`!!document.querySelector('#scep-profile-edit [name=anyCommonName]')`, 'the editor again', 8000);
  await page.click('#scep-profile-edit [name=anyCommonName]');
  await page.fill('#scep-profile-edit [name=dns]', '*.example.test');
  await page.click('#scep-profile-edit [name=authorization][value=one_time]');
  await page.wait(`!document.querySelector('#scep-profile-edit [name=anyCommonName]')`, 'another method', 8000);
  await page.click('#scep-profile-edit [name=authorization][value=intune]');
  await page.wait(`!!document.querySelector('#scep-profile-edit [name=anyCommonName]')`, 'the cleared choice', 8000);
  assert.deepEqual([await box(), await inside('#scep-profile-edit').shown('commonNames')], [false, true]);
  await inside('#scep-profile-edit').submit();
  await page.wait(`!document.querySelector('#modal').open`, 'the DNS names to be saved', 8000);
  assert.deepEqual([sent('PUT').names.commonNames, sent('PUT').names.dns], [[], ['*.example.test']]);

  // An existing managed-names profile shows authorization, tenant and managed kinds as plain text, while lists and client ID remain editable.
  await page.eval(`location.hash = 'settings/scep/${ID}'`);
  await page.wait(`document.querySelector('#main').textContent.includes('Managed by Intune') && !!document.querySelector('[data-action=edit-scep-profile]')`, 'the managed profile', 8000);
  await page.click('[data-action=edit-scep-profile]');
  await page.wait(`!!document.querySelector('#scep-profile-edit [data-field=nameSourceInfo]')`, 'the managed editor', 8000);
  assert.equal(await page.eval(`!!document.querySelector('#scep-profile-edit [name=authorization]')`), false, 'authorization fixed');
  assert.equal(await page.eval(`!!document.querySelector('#scep-profile-edit [name=tenantId]')`), false, 'tenant fixed');
  assert.equal(await page.eval(`!!document.querySelector('#scep-profile-edit [name=intuneKinds]')`), false, 'kinds fixed');
  assert.match(await inside('#scep-profile-edit').text('nameSourceInfo'), /Names managed by Intune \(common names\).*create a new profile here and in Intune/s);
  assert.match(await inside('#scep-profile-edit').text('intuneSubject'), new RegExp(SUBJECT.replace(/[{}]/g, '\\$&')));
  await looks('edit-managed', '#scep-profile-edit [data-field=nameSourceInfo]');
  await page.eval(`document.querySelectorAll('#scep-profile-edit details').forEach((d) => { d.open = true; })`);
  await page.fill('#scep-profile-edit [name=commonNames]', 'Device-*');
  await inside('#scep-profile-edit').submit();
  await page.wait(`!document.querySelector('#modal').open`, 'the profile to be saved', 8000);
  assert.deepEqual([sent('PUT').authorization, sent('PUT').intune.tenantId, sent('PUT').names.commonNames, sent('PUT').names.intune],
    ['intune', stored.intune.tenantId, ['Device-*'], ['common_name']]);
}));
