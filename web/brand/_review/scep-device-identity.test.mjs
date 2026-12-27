// A device identity profile in a browser: chosen at the start, a short form that asks only what an
// administrator decides, the page of the profile, its edit form and the notice after a withheld certificate.
// All IDs are invented.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

const at = '2026-12-11T09:00:00Z';
const ID = 'scp_0123456789abcdef01234567';
const DEVICE = '0dc7b83d-1f2e-4a5b-9c8d-7e6f5a4b3c2d';
const OTHER = '6f1e2d3c-4b5a-4c6d-8e7f-0a1b2c3d4e5f';

test('the API description and the runbook name both limits of the check', () => {
  const read = (file) => readFileSync(new URL('../../../' + file, import.meta.url), 'utf8');
  const field = read('api/openapi.yaml').split('\n').find((line) => line.trim().startsWith('withoutList:'));
  for (const text of [field, read('docs/RUNBOOK.md').split('\n').find((line) => line.startsWith('**What VERNIMP does not see.**'))]) {
    assert.match(text, /settings catalog/);
    assert.match(text, /does not notice what somebody changes and takes back between two readings/);
  }
});

test('a device identity profile asks only for what an administrator decides', () => runConsoleWalk('scep-device-identity', async ({ page, dev, capture }) => {
  const stored = { id: ID, kind: 'device_identity', name: 'Wi-Fi laptops', caId: 'own', issuer: 'vernimp', environment: 'lab', enabled: true, status: 'active', protocol: 'scep', authorization: 'intune', pending: 0, challengeSet: false,
    intune: { tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002' }, intuneCertificate: { pem: 'public', sha256: 'aa'.repeat(32), expiresAt: '2027-12-01T00:00:00Z', replacing: false },
    names: { dns: [], commonNames: [DEVICE, OTHER], ipRanges: [], emailDomains: [], upnSuffixes: [], uriPrefixes: [], subject: {} },
    keyTypes: ['rsa-2048'], keyUsages: ['digital_signature'], extendedKeyUsages: ['client_auth'], validityDays: 90, allowRenewal: true, renewalDays: 18, maxPerHour: 60, allowHttp: false,
    url: 'https://pki.example.test/scep/' + ID, caFingerprint: 'AB:CD', createdAt: at };
  const stopped = { ...stored, id: 'scp2', status: 'stopped', stopped: { at, certificates: [{ certificateId: 'crt9', names: [DEVICE] }] } };
  // Without a list, and before the first connection.
  const open = { ...stored, id: 'scp3', name: 'All laptops', withoutList: true, names: { ...stored.names, commonNames: [] } };
  const bare = { ...open, id: 'scp4', status: 'connect_needed', intune: undefined };
  const subject = `CN=${'A2'.repeat(13)}-{{AAD_Device_ID}}`;
  const script = { script: 'x', subject, appName: 'VERNIMP All laptops', certificateProfiles: ['Root'], scepProfile: 'All laptops' };
  let enrollment = { state: 'on', markLost: false, readAt: at };
  let overall = 'active'; // what the profile says once the check has passed
  const shownOpen = () => ({ ...open, status: enrollment.state === 'on' ? overall : 'proof_needed', deviceEnrollment: enrollment });
  const answers = {
    health: { status: 'ok', bootstrapRequired: false }, session: { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at },
    'console/names': { names: [] }, 'setup-guide': { finished: true }, updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] }, jobs: { jobs: [] },
    'dns-profiles': { dnsProfiles: [] }, 'scep-profiles': { profiles: [], estAvailable: true, serverAddressSet: true },
    'ca-profiles': { caProfiles: [{ id: 'own', name: 'Own CA', source: 'vernimp', environment: 'lab' }, { id: 'ad', name: 'Company AD CS', source: 'adcs-agent', environment: 'lab' }] },
    [`scep-profiles/${ID}`]: stored, [`scep-profiles/${ID}/requests`]: { requests: [] },
    [`scep-profiles/${ID}/intune-script`]: { ...script, scepProfile: 'Wi-Fi laptops' },
    'scep-profiles/scp2': stopped, 'scep-profiles/scp2/requests': { requests: [] },
    'scep-profiles/scp3/requests': { requests: [] }, 'scep-profiles/scp3/intune-script': script,
    'scep-profiles/scp4': bare, 'scep-profiles/scp4/requests': { requests: [] }, 'scep-profiles/scp4/intune-script': script,
  };
  const path = (url) => new URL(url).pathname.replace('/api/v1/', '');
  await page.size(1280, 900);
  await page.rules([
    { match: (url, m) => m === 'POST' && path(url) === 'scep-profiles', fulfill: { code: 201, body: stored } },
    { match: (url, m) => m === 'PUT' && path(url) === `scep-profiles/${ID}`, fulfill: { body: stored } },
    { match: (url, m) => m === 'POST' && path(url) === 'scep-profiles/scp3/intune-assignments', fulfill: { code: 409, body: { error: 'The assignments in Intune are no longer those that you were asked about.' } } },
    { match: (url, m) => m !== 'GET' && /^scep-profiles\/scp[34]/.test(path(url)), fulfill: { body: open } },
    { match: (url, m) => m === 'GET' && path(url) === 'scep-profiles/scp3', get fulfill() { return { body: shownOpen() }; } },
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
  assert.match(await page.text('#modal'), /Intune devices request a certificate with their Entra device ID\. Test one device first/);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#scep-profile [name=caId] option')].map((o) => o.value).filter(Boolean)`), ['own'], 'VERNIMP CAs only');
  for (const name of ['dns', 'ipRanges', 'subject', 'extendedKeyUsages', 'keyUsage', 'allowHttp', 'allow3des', 'authorization', 'nameSource', 'intuneKinds', 'protocol'])
    assert.equal(await form.exists(name), false, `${name} is fixed`);
  assert.equal(await form.shown('commonNames'), false, 'no list is the default');
  assert.match(await form.text('devices'), /Anyone who can edit or assign SCEP profiles in this Intune tenant can then cause certificates/);
  assert.match(await form.text('unseenInfo'), /settings catalog.*CN=\{\{DeviceName\}\} does.*does not protect.*Changes between two readings.*A list limits/s, 'the limit stands in the form');
  for (const name of ['devices', 'deviceCertificate', 'deviceNoSID', 'authorizationInfo', 'appRegistration']) assert.equal(await form.shown(name), true, name);
  assert.equal(await form.shown('tenantId'), false, 'the script makes the app registration');
  assert.match(await form.text('deviceCertificate'), /CN=<Entra device ID>/);
  assert.match(await form.text('deviceNoSID'), /no SID-based Kerberos mapping/);
  await page.fill('#scep-profile [name=name]', 'Wi-Fi laptops');
  await page.fill('#scep-profile [name=caId]', 'own');
  await looks('form', '#scep-profile [data-field=devices]');
  await form.submit();
  await page.wait(`location.hash.includes('${ID}')`, 'the profile without a list', 8000);
  const all = sent('POST');
  assert.deepEqual([all.withoutList, all.names.commonNames], [true, []]);

  // The optional list.
  await page.goto(dev.info.url + '/?fixture=names#settings/scep/new?purpose=device-id');
  await page.wait(`!!document.querySelector('#scep-profile [name=caId]')`, 'the form', 8000);
  await page.fill('#scep-profile [name=name]', 'Wi-Fi laptops');
  await page.fill('#scep-profile [name=caId]', 'own');
  await page.click('#scep-profile [name=devices][value=list]');
  await page.wait(`document.querySelector('#scep-profile [data-field=commonNames]')?.checkVisibility()`, 'the list', 8000);
  assert.equal(await form.shown('unseenInfo'), false);
  await page.fill('#scep-profile [name=commonNames]', `${DEVICE}\nlaptop-01`);
  await form.submit();
  assert.match(await form.text('commonNames'), /“laptop-01” is not an Entra device ID/);
  await looks('form-list', '#scep-profile [data-field=devices]');
  // An existing app registration asks for its two IDs.
  await page.click('#scep-profile [name=appRegistration][value=existing]');
  await page.wait(`document.querySelector('#scep-profile [data-field=tenantId]')?.checkVisibility()`, 'the IDs', 8000);
  await page.click('#scep-profile [name=appRegistration][value=script]');
  await page.fill('#scep-profile [name=commonNames]', `${DEVICE}\n ${OTHER} \n`);
  await form.submit();
  await page.wait(`document.querySelector('#main').textContent.includes('Entra device ID')`, 'the profile page', 8000);
  const body = sent('POST');
  assert.equal(body.withoutList, undefined);
  assert.deepEqual([body.kind, body.protocol, body.authorization, body.names.commonNames, body.keyUsages, body.extendedKeyUsages, body.allowHttp, body.intune],
    ['device_identity', 'scep', 'intune', [DEVICE, OTHER], ['digital_signature'], ['client_auth'], false, undefined]);
  assert.match(await page.text('#main'), /Allowed device IDs/);
  await looks('page');
  await page.eval(`document.querySelectorAll('#main details').forEach((d) => { d.open = true; })`);
  assert.match(await page.text('#main'), /Subject name format to CN=(A2){13}-\{\{AAD_Device_ID\}\}\./);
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

  // The switch from a list says that the devices have to enroll again, in the form and in the question.
  await page.click('[data-action=edit-scep-profile]');
  await page.wait(`!!document.querySelector('#scep-profile-edit [name=devices][value=all]')`, 'the choice of devices', 8000);
  assert.equal(await edit.shown('unlistedInfo'), false);
  await page.click('#scep-profile-edit [name=devices][value=all]');
  await page.wait(`document.querySelector('#scep-profile-edit [data-field=unlistedInfo]')?.checkVisibility()`, 'what changes', 8000);
  assert.match(await edit.text('unlistedInfo'), /new mark.*one device first/s);
  assert.equal(await edit.shown('unseenInfo'), true);
  await looks('edit-unlist', '#scep-profile-edit [data-field=devices]');
  await edit.submit();
  await page.wait(`!document.querySelector('#modal').open`, 'the list to be removed', 8000);
  assert.deepEqual([sent('PUT').withoutList, sent('PUT').names.commonNames], [true, []]);
  await page.click('[data-action=unlist-scep-profile]');
  await page.wait(`document.querySelector('#modal').open`, 'the question about the list', 8000);
  assert.match(await page.text('#modal'), /Every device that Intune assigns the profile to.*Limit of this check:.*does not protect/s);
  await looks('unlist');
  await page.click('#scep-decision-confirm');
  await page.wait(`!document.querySelector('#modal').open`, 'the list to be removed', 8000);
  assert.deepEqual([sent('PUT').withoutList, sent('PUT').names.commonNames], [true, []]);

  // After a withheld certificate the page says what happened with this kind, not with AD CS.
  await page.eval(`location.hash = 'settings/scep/scp2'`);
  await page.wait(`document.querySelector('#main').textContent.includes('issues no certificates')`, 'the stopped notice', 8000);
  assert.doesNotMatch(await page.text('#main .notice'), /AD CS/);
  assert.match(await page.text('#main .notice'), /still valid until you revoke it/);
  assert.doesNotMatch(await page.text('#main .notice'), /VERNIMP revoked/);
  await looks('stopped', '#main .notice');
  await page.click('[data-action=resume-scep-profile]');
  await page.wait(`document.querySelector('#modal').open`, 'the question', 8000);
  assert.match(await page.text('#modal'), /new Intune challenge/);
  assert.doesNotMatch(await page.text('#modal'), /template/);
  await page.click('#scep-decision-confirm');
  await page.wait(`!document.querySelector('#modal').open`, 'the profile to go on', 8000);

  // A new profile can be connected by hand: its edit form asks for the two IDs and sends them.
  await page.goto(dev.info.url + '/?fixture=names&by=hand#settings/scep/scp4');
  await page.wait(`!!document.querySelector('[data-action=edit-scep-profile]') && document.querySelector('#main h1')?.textContent.includes('All laptops') && !!document.querySelector('#scep-intune-connect')`, 'the unconnected profile', 8000);
  await page.click('[data-action=edit-scep-profile]');
  await page.wait(`!!document.querySelector('#scep-profile-edit [name=appRegistration]')`, 'the choice on edit', 8000);
  assert.equal(await edit.shown('tenantId'), false);
  await page.click('#scep-profile-edit [name=appRegistration][value=existing]');
  await page.wait(`document.querySelector('#scep-profile-edit [data-field=tenantId]')?.checkVisibility()`, 'the IDs on edit', 8000);
  await page.fill('#scep-profile-edit [name=tenantId]', stored.intune.tenantId);
  await page.fill('#scep-profile-edit [name=clientId]', stored.intune.clientId);
  await edit.submit();
  await page.wait(`!document.querySelector('#modal').open`, 'the connection to be saved', 8000);
  assert.deepEqual([sent('PUT').intune, sent('PUT').withoutList], [stored.intune, true]);

  // Each state names one thing, and offers the button that settles it.
  const states = [
    ['unread', {}, /VERNIMP reads them by itself/, 'check-scep-intune'], ['failed', { detail: 'Microsoft Graph did not answer in time.' }, /did not answer in time\..*VERNIMP tries again/s, 'check-scep-intune'],
    ['format', { intuneProfile: 'All laptops' }, /has the mark, but other settings.*(A2){13}/s, 'check-scep-intune', 'copy-scep-value'], ['copy', { intuneProfile: 'All laptops (copy)' }, /Another Intune profile has the same mark/, 'check-scep-intune'],
    ['refused', {}, /adds the permission that is missing/, 'check-scep-intune'], ['missing', {}, /(A2){13}/, 'check-scep-intune', 'copy-scep-value'], ['assign', { intuneProfile: 'All laptops' }, /All laptops is assigned to nobody/, 'check-scep-intune'],
    ['confirm', { intuneProfile: 'All laptops', assignmentsRevision: 'groups-1', assignments: [{ kind: 'group', groupId: 'group-one', filterId: 'filter-one', filterMode: 'include' }, { kind: 'excluded_group', groupId: 'group-two' }] }, /accept them/, 'confirm-scep-intune-assignments'],
    ['open', { intuneProfile: 'Old Wi-Fi', detail: 'Somebody who holds the device can influence {{DeviceName}}, so the common name could be the ID of another device. For device certificates, make the common name {{AAD_Device_ID}} and nothing else. For user certificates, add fixed text with an @ to the common name, for example CN={{UserName}}@users.example.test.', markLost: true, cause: 'open' }, /Old Wi-Fi could request the ID of any device\. .*new mark after that/s, 'check-scep-intune'],
    ['new_mark', { markLost: true, cause: 'restored' }, /restored from a backup/, 'new-scep-intune-mark'],
  ];
  for (const [state, more, says, ...actions] of states) {
    enrollment = { state, markLost: false, readAt: at, ...more };
    await page.goto(dev.info.url + '/?fixture=names&state=' + state + '#settings/scep/scp3');
    await page.wait(`!!document.querySelector('#main .notice')`, state, 8000);
    assert.match(await page.text('#main .notice'), says, state);
    assert.deepEqual(await page.eval(`[...document.querySelectorAll('#main .notice .actions button')].map((b) => b.dataset.action)`), actions, state);
    await looks('state-' + state);
    if (state !== 'confirm') continue;
    // The answer names what was seen. Other groups by then: nothing is accepted, and the page asks about the new ones.
    await page.click('#main .notice [data-action=confirm-scep-intune-assignments]');
    await page.wait(`document.querySelector('#modal').open`, 'the question about the groups', 8000);
    assert.deepEqual(await page.eval(`[...document.querySelectorAll('#scep-assignments li')].map((e) => e.textContent)`), ['Group group-one, only devices that match the filter filter-one', 'Excluded group group-two']);
    await looks('accept');
    enrollment = { ...enrollment, intuneProfile: 'All laptops, new groups', assignmentsRevision: 'groups-2', assignments: [{ kind: 'all_devices' }] };
    await page.click('#scep-decision-confirm');
    await page.wait(`!document.querySelector('#modal').open && /new groups/.test(document.querySelector('#main .notice')?.textContent)`, 'the new question', 8000);
    assert.equal(sent('POST').revision, 'groups-1');
    assert.match(await page.text('body'), /no longer those that you were asked about/);
    await page.click('#main .notice [data-action=confirm-scep-intune-assignments]');
    await page.wait(`document.querySelector('#modal').open`, 'the question about the new groups', 8000);
    assert.deepEqual(await page.eval(`[...document.querySelectorAll('#scep-assignments li')].map((e) => e.textContent)`), ['All devices']);
    await page.key('Escape', 27);
    await page.wait(`!document.querySelector('#modal').open`, 'the question to close', 8000);
  }
  await page.click('#main .notice [data-action=new-scep-intune-mark]');
  await page.wait(`document.querySelector('#modal').open`, 'the question', 8000);
  assert.match(await page.text('#modal'), /never counts again/);
  await looks('new-mark');
  enrollment = { state: 'on', markLost: false, readAt: at };
  await page.click('#scep-decision-confirm');
  await page.wait(`!document.querySelector('#main .notice') && document.querySelector('#main').textContent.includes('Check of the Intune profilesPassed')`, 'the check to pass', 8000);
  assert.ok(page.requests.some((r) => r.method === 'POST' && path(r.url) === 'scep-profiles/scp3/intune-mark'));
  await page.eval(`document.querySelectorAll('#main details').forEach((d) => { d.open = true; })`);
  assert.match(await page.text('#main'), /Limit of this check: .*settings catalog.*does not protect/s);
  assert.match(await page.text('#main'), /three application permissions/);
  // By hand it is one profile for Windows, and nobody gets it before VERNIMP asks for that.
  assert.match(await page.text('#main'), /exactly one SCEP certificate profile, for Windows\. Do not assign it yet.*Wait until this page asks you to assign the profile/s);
  assert.doesNotMatch(await page.text('#main'), /each platform|Android|macOS/);
  await looks('on', '#main details');
  // The check can pass while the profile is off or waits for its approval. The page then promises nothing.
  for (const status of ['disabled', 'grant_needed']) {
    overall = status;
    await page.goto(dev.info.url + `/?fixture=names&by=${status}#settings/scep/scp3`);
    await page.wait(`document.querySelector('#main').textContent.includes('Check of the Intune profilesPassed')`, 'the check of a profile that is not active', 8000);
    assert.doesNotMatch(await page.text('#main'), /Enrollment is on|Devices can enroll\./);
    await looks('passed-' + status);
  }
  overall = 'active';
  // A list can be added again: the change says so itself, because the profile had none.
  await page.goto(dev.info.url + '/?fixture=names&by=list#settings/scep/scp3');
  await page.wait(`!!document.querySelector('[data-action=edit-scep-profile]')`, 'the profile without a list', 8000);
  await page.click('[data-action=edit-scep-profile]');
  await page.wait(`!!document.querySelector('#scep-profile-edit [name=devices][value=list]')`, 'the choice of devices', 8000);
  await page.click('#scep-profile-edit [name=devices][value=list]');
  await page.wait(`document.querySelector('#scep-profile-edit [data-field=commonNames]')?.checkVisibility()`, 'the list', 8000);
  await page.fill('#scep-profile-edit [name=commonNames]', DEVICE);
  await looks('edit-relist', '#scep-profile-edit [data-field=devices]');
  await edit.submit();
  await page.wait(`!document.querySelector('#modal').open`, 'the list to be saved', 8000);
  assert.deepEqual([sent('PUT').withoutList, sent('PUT').names.commonNames], [false, [DEVICE]]);
  // Where the script cannot create the profile, the steps by hand have the subject with the mark all the same.
  Object.assign(script, { missing: 'For RSA 4096 in software, create the Intune profile by hand.', certificateProfiles: undefined, scepProfile: undefined });
  await page.goto(dev.info.url + '/?fixture=names&by=missing#settings/scep/scp3');
  await page.wait(`document.querySelector('#main').textContent.includes('The script cannot create them')`, 'the steps by hand', 8000);
  assert.match(await page.text('#main'), /cannot create them for this profile.*Subject name format to CN=(A2){13}-/s);
  await page.eval(`(() => { const list = [...document.querySelectorAll('#main ol')].find((o) => o.textContent.includes('exactly one')); list.id = 'by-hand'; for (let e = list; e; e = e.parentElement) if (e.tagName === 'DETAILS') e.open = true; })()`);
  await looks('by-hand', '#by-hand');
}));
