// From the page of a SCEP profile to the names that its Intune profiles need: the comparison, the form with
// the entries filled in, and saving it the usual way. Also without the permission, with nothing missing, from
// a refused enrollment and after the check of the connection.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

const at = '2026-12-11T09:00:00Z';
const ID = 'scp_0123456789abcdef01234567';
const SID = 'tag:microsoft.com,2022-09-14:sid:';
const item = (name, format, names, more = {}) => ({ name, format, class: 'open', reason: 'The common name has more than the ID of the device in it.', platform: 'Windows', certificateType: 'machine', here: true, ...(names && { names }), ...more });
const UPN = { list: 'upnSuffixes', reason: '{{UserPrincipalName}} does not show the domain after the at sign.' };
const profiles = [
  item('Laptops <b>north</b>', 'CN={{DeviceName}}.ad.example.test', { missing: [{ list: 'commonNames', value: '*.ad.example.test' }, { list: 'dns', value: '*.ad.example.test', wider: ['PC-{{DeviceName}}.ad.example.test'] }, { list: 'uriPrefixes', value: SID }, { list: 'subject', value: 'O=Example' }], open: [] }),
  item('Staff', 'CN={{UserPrincipalName}}', { missing: [{ list: 'dns', value: '*.ad.example.test' }], open: [UPN] }, { certificateType: 'user' }),
  item('Tablets', 'CN=Tablet', { missing: [{ list: 'commonNames', value: 'Tablet' }], open: [] }, { here: false }),
  item('Printers of another server', 'CN=Printer', null, { here: false }),
];

test('the names of the Intune profiles reach the form and are saved with it', () => runConsoleWalk('scep-intune-proposal', async ({ page, dev, capture }) => {
  const names = () => ({ dns: ['kiosk.example.test'], commonNames: ['Kiosk-*'], ipRanges: [], emailDomains: [], upnSuffixes: [], uriPrefixes: [], subject: {} });
  const stored = { id: ID, revision: 'original', name: 'Laptops', caId: 'ad', issuer: 'adcs', environment: 'lab', enabled: true, status: 'active', protocol: 'scep', authorization: 'intune', pending: 0, challengeSet: false, template: 'Laptops',
    intune: { tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002' }, intuneCertificate: { pem: 'public', sha256: 'aa'.repeat(32), expiresAt: '2027-12-01T00:00:00Z', replacing: false },
    names: names(), keyTypes: ['rsa-2048'], keyUsages: ['digital_signature', 'key_encipherment'], extendedKeyUsages: ['client_auth'], validityDays: 0, allowRenewal: true, renewalDays: 30, maxPerHour: 60, allowHttp: false,
    url: 'https://pki.example.test/scep/' + ID, caFingerprint: 'AB:CD', createdAt: at };
  const request = { id: 'q1', transactionId: 't', renewal: false, names: ['pc01.ad.example.test'], identity: {}, subject: [], keyType: 'rsa-2048', keySha256: 'ff', state: 'refused', cause: 'name', message: 'A requested name is not allowed by this profile.', revoked: false, createdAt: at, updatedAt: at };
  const session = { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at };
  const answers = {
    health: { status: 'ok', bootstrapRequired: false }, session, 'console/names': { names: [] }, 'setup-guide': { finished: true }, updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] }, jobs: { jobs: [] }, certificates: { certificates: [] },
    'dns-profiles': { dnsProfiles: [] }, 'scep-profiles': { profiles: [stored], estAvailable: true, serverAddressSet: true, intuneNames: false },
    'ca-profiles': { caProfiles: [{ id: 'ad', name: 'Example AD CS', source: 'adcs-agent', environment: 'lab', adcs: { caConfig: 'ca.example.test\\Example', agents: [] } }] },
    [`scep-profiles/${ID}`]: stored, [`scep-profiles/${ID}/requests`]: { requests: [request, { ...request, id: 'q2', cause: 'algorithm', message: 'The device used an algorithm that is not accepted.' }] },
  };
  const path = (url) => new URL(url).pathname.replace('/api/v1/', '');
  const connection = { profileId: ID, ...stored.intune, certificateSha256: stored.intuneCertificate.sha256 };
  let result = { state: 'refused', message: 'Microsoft Graph refused access.', readAt: at, profiles: [] };
  await page.size(1280, 900);
  let stale = false;
  await page.rules([
    { match: (url, m) => m === 'POST' && path(url) === `scep-profiles/${ID}/intune-profiles`, get fulfill() { return { body: { connection, ...(result.state === 'read' && { comparedNames: stored.names }), ...result } }; } },
    { match: (url, m) => m === 'POST' && path(url) === `scep-profiles/${ID}/intune-check`, fulfill: { body: { ok: true, message: 'Entra ID accepts the certificate.' } } },
    { match: (url, m) => m === 'PUT' && path(url) === `scep-profiles/${ID}`, get fulfill() { return stale ? { code: 409, body: { code: 'scep_profile_changed', error: 'Someone else changed this profile.' } } : { body: stored }; } },
    { match: (url, m) => m === 'GET' && path(url) === `scep-profiles/${ID}/intune-script`, get fulfill() { return { body: { script: 'script', connection } }; } },
    ...Object.keys(answers).map((name) => ({ match: (url, m) => m === 'GET' && path(url) === name, get fulfill() { return { body: answers[name] }; } })),
    { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { body: {} } },
  ]);
  const looks = async (name, where) => {
    for (const width of capture ? [1920, 1280, 390] : [1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${name} at ${width}: nothing overflows sideways`);
      assert.deepEqual((await page.eval(SPACING)).tight, [], `${name} at ${width}: button spacing`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        await page.eval(`document.querySelector(${JSON.stringify(where)})?.scrollIntoView({ block: 'start' })`);
        await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
      }
    }
    await page.size(1280, 900);
    await page.scheme('light');
  };
  const PANEL = '#scep-intune-names';
  const READ = '[data-action=read-scep-intune-profiles]';
  const ADD = '[data-action=add-scep-intune-names]';
  const panel = () => page.text(PANEL);
  const settled = (words) => page.wait(`document.querySelector('${PANEL} ${READ}')?.getAttribute('aria-disabled') === 'false' && document.querySelector('${PANEL}').textContent.includes(${JSON.stringify(words)})`, words, 8000);
  const value = (name) => page.eval(`document.querySelector('#scep-profile-edit [name=${name}]').value`);
  const seen = (name) => page.eval(`document.querySelector('#scep-profile-edit [data-field=${name}]').checkVisibility()`);
  const puts = () => page.requests.filter((r) => r.method === 'PUT' && path(r.url) === `scep-profiles/${ID}`);

  await page.goto(dev.info.url + '/?fixture=profiles#settings/scep/' + ID);
  await page.wait(`!!document.querySelector('${READ}')`, 'the page', 8000);

  // Only the refusal because of a name leads to the comparison. Without the permission that shows the way to it.
  assert.equal(await page.eval(`document.querySelectorAll('[data-action=compare-scep-intune-names]').length`), 1);
  await page.click('[data-action=compare-scep-intune-names]');
  await settled('refused access');
  assert.match(await panel(), /If the permission is missing, grant it.*Copy script/s);
  assert.doesNotMatch(await panel(), /Names this profile has to allow/);

  // Nothing missing is one line. A domain that is there already is only worth a look.
  result = { state: 'read', readAt: at, profiles: [item('Laptops', 'CN=Kiosk-1', { missing: [], open: [] })] };
  await page.click(READ);
  await settled('No entries are missing.');
  assert.equal(await page.eval(`!!document.querySelector('${ADD}')`), false);
  await looks('nothing-missing', PANEL);
  result.profiles = [item('Staff', 'CN=Kiosk-1', { missing: [], open: [{ ...UPN, listed: true }] })];
  await page.click(READ);
  await settled('Check that the entries under User principal name domains cover it.');
  assert.equal(await page.eval(`!!document.querySelector('${ADD}')`), false);

  // A profile that cannot be saved gives the reason and no way to entries.
  result.profiles = [item('Laptops', 'CN=Kiosk-1', { missing: [], open: [{ reason: 'VERNIMP proposes no entries, because this SCEP profile cannot be saved as it is: the validity exceeds what the CA allows. Choose Edit on this page and correct this first.' }] })];
  await page.click(READ);
  await settled('Choose Edit on this page');
  assert.equal(await page.eval(`!!document.querySelector('${ADD}')`), false);
  assert.doesNotMatch(await panel(), /No entries are missing/);
  await looks('blocked', PANEL);

  // No Intune profile sends its devices here.
  result.profiles = [profiles[3]];
  await page.click(READ);
  await settled('has the address of this profile');
  assert.match(await panel(), new RegExp(`enter ${stored.url} under SCEP Server URLs`));

  result.profiles = profiles;
  await page.click(READ);
  await settled('Names this profile has to allow');
  const proposal = await page.text(`${PANEL} .intune-names`);
  assert.match(proposal, /Laptops <b>north<\/b>.*DNS names.*\*\.ad\.example\.test.*O=Example.*Staff.*Enter it under User principal name domains.*Tablets.*sent no server address/s);
  assert.doesNotMatch(proposal, /another server/);
  assert.equal(proposal.split('Wider than').length, 2);
  assert.match(proposal, /Wider than PC-\{\{DeviceName\}\}\.ad\.example\.test in Intune\./);
  assert.match(await panel(), /can sign in to Windows as that account/);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('[name=intuneSource]')].map((c) => c.checked)`), [true, true, false], 'without an address nothing is selected');
  await looks('proposal', PANEL);

  assert.ok(await page.eval(`(() => { const row = document.querySelector('${ADD}').closest('.actions'); return row.nextElementSibling.getBoundingClientRect().top - row.getBoundingClientRect().bottom >= 12; })()`), 'the button keeps its distance from the text below');

  // A redraw keeps the choice.
  await page.click('[name=intuneSource][value="2"]');
  await page.eval('Vernimp.app.reload()');
  await page.wait(`document.querySelector('[name=intuneSource][value="2"]')?.checked`, 'the choice after a redraw', 8000);
  await page.click('[name=intuneSource][value="2"]');

  // Somebody else changes the names after the comparison. The form does not open on top of that.
  const before = stored.names;
  stored.names = { ...names(), dns: ['kiosk.example.test', 'colleague.example.test'] };
  await page.click(ADD);
  await settled('The allowed names changed after this comparison');
  assert.equal(await page.eval(`document.querySelector('#modal').open`), false);
  assert.match(await page.text('#toast'), /changed after the comparison.*Read again/s);
  assert.equal(await page.eval(`document.activeElement?.matches('${READ}')`), true);
  // Somebody changes them while this page still shows the earlier ones. One reading is enough to go on.
  stored.names = before;
  await page.click(READ);
  await settled('Laptops <b>north</b>');
  assert.equal(await page.eval(`!!document.querySelector('${ADD}')`), true);
  // Another setting that somebody changed meanwhile is in the form, so saving keeps it.
  stored.maxPerHour = 25;
  stored.revision = 'opened';

  // Each of two Intune profiles fits into the last place of a list, both do not.
  const kept = stored.names;
  stored.names = { ...names(), dns: Array.from({ length: 199 }, (_, i) => `h${i}.example.test`) };
  result.profiles = ['a', 'b'].map((name) => item(`Last ${name}`, 'CN=Kiosk-1', { missing: [{ list: 'dns', value: `${name}.example.org` }], open: [] }));
  await page.click(READ);
  await settled('Last b');
  await page.click(ADD);
  await page.wait(`document.querySelector('#toast')?.textContent.includes('DNS names would have 201 entries')`, 'the full list', 8000);
  assert.match(await page.text('#toast'), /holds up to 200\. Select fewer Intune profiles/);
  assert.equal(await page.eval(`document.querySelector('#modal').open`), false);
  await page.click('[name=intuneSource][value="1"]');
  await page.click(ADD);
  await page.wait(`!!document.querySelector('#scep-profile-edit')`, 'the form with one of them', 8000);
  assert.equal((await value('dns')).split('\n').length, 200);
  await page.click('#scep-profile-edit-cancel');
  await page.wait(`!document.querySelector('#modal').open`, 'closed again', 8000);
  stored.names = kept;
  result.profiles = profiles;
  await page.click(READ);
  await settled('Laptops <b>north</b>');

  // While one of the two actions waits for its answer, the other one does not start, and both work afterwards.
  await page.eval(`(() => { const send = window.fetch; window.asked = []; window.fetch = async (url, o = {}) => {
    const path = new URL(url, location.href).pathname, kind = path.endsWith('/intune-profiles') ? 'read' : path.endsWith('/${ID}') && (o.method || 'GET') === 'GET' ? 'profile' : '';
    if (kind) window.asked.push(kind);
    if (kind && kind === window.held) await new Promise((go) => { window.go = go; });
    return send(url, o); }; })()`);
  const asked = () => page.eval('window.asked.join()');
  const start = async (kind, action, other) => {
    await page.eval(`window.asked = []; window.go = null; window.held = '${kind}'`);
    await page.click(action);
    await page.wait('!!window.go', kind + ' is waiting', 8000);
    await page.click(other);
    assert.equal(await asked(), kind, 'nothing else starts');
    await page.eval(`window.held = ''; window.go()`);
  };
  await start('profile', ADD, READ);
  await page.wait(`!!document.querySelector('#scep-profile-edit')`, 'the form after waiting', 8000);
  await page.click('#scep-profile-edit-cancel');
  await page.wait(`!document.querySelector('#modal').open`, 'closed after waiting', 8000);
  await page.eval('window.asked = []');
  await page.click(READ);
  await settled('Laptops <b>north</b>');
  assert.equal(await asked(), 'read', 'reading works again');
  await start('read', READ, ADD);
  await settled('Laptops <b>north</b>');
  assert.equal(await page.eval(`document.querySelector('#modal').open`), false);

  // The form has what was there and what is new, in sight, and nothing is sent yet.
  await page.click(ADD);
  await page.wait(`!!document.querySelector('#scep-profile-edit')`, 'the form', 8000);
  assert.equal(await page.text('#modal-title'), 'Add names to Laptops');
  assert.equal(await value('dns'), 'kiosk.example.test\n*.ad.example.test');
  assert.equal(await value('commonNames'), 'Kiosk-*\n*.ad.example.test');
  assert.equal(await value('uriPrefixes'), SID);
  assert.equal(await value('subject'), 'O=Example');
  for (const name of ['uriPrefixes', 'upnSuffixes', 'subject', 'agentLimits']) assert.equal(await seen(name), true, name + ' is in sight');
  assert.equal(await page.eval(`document.querySelector('#scep-profile-edit [name=dns]').getBoundingClientRect().bottom < innerHeight && document.querySelector('#scep-profile-edit .form-section-title').textContent.startsWith('Allowed names')`), true, 'the names come first');
  assert.equal(await seen('emailDomains'), false, 'what nobody needs stays folded');
  assert.match(await page.text('#form-host'), /Check them, then save.*does not show the domain.*Enter it under User principal name domains/s);
  assert.equal(puts().length, 0);
  await looks('form', '#modal-title');
  await page.eval(`(() => { const f = document.querySelector('#scep-profile-edit [name=upnSuffixes]'); f.value = 'example.test'; f.dispatchEvent(new Event('input', { bubbles: true })); f.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  // Another administrator saves after the proposal opens. Resolve the overlap with the keyboard.
  await page.eval(`(() => { const send = window.fetch; window.fetch = (url, o = {}) => { if (o.method === 'PUT') window.sent = o.body; return send(url, o); }; })()`);
  await page.fill('#scep-profile-edit [name=name]', 'My laptops');
  stale = true;
  Object.assign(stored, { revision: 'latest', name: 'Office laptops', maxPerHour: 31, names: { ...names(), dns: ['other.example.test'] }, challenge: 'never-display-this' });
  await page.click('#scep-profile-edit-submit');
  await page.wait(`document.activeElement?.matches('#scep-review h3')`, 'review changes', 8000);
  assert.equal(JSON.parse(await page.eval('window.sent')).revision, 'opened');
  assert.equal(await value('dns'), 'kiosk.example.test\n*.ad.example.test');
  assert.match(await page.text('#scep-review'), /Someone else changed.*DNS names.*other.example.test.*Keep mine.*kiosk.example.test.*Certificates per hour.*31/s);
  assert.doesNotMatch(await page.text('#modal'), /never-display-this/);
  for (const width of [1280, 390]) for (const scheme of ['light', 'dark']) {
    await page.size(width, 900);
    await page.scheme(scheme);
    assert.ok(await page.eval(`['#modal', '#scep-review'].every((s) => document.querySelector(s).scrollWidth <= document.querySelector(s).clientWidth)`));
    assert.ok(await page.eval(`document.querySelector('#scep-review').clientHeight >= 300`));
    if (capture) await page.shot(`conflict-${scheme}-${width}`, { viewport: true });
  }
  await page.key('Tab', 9);
  assert.equal(await page.eval('document.activeElement.value'), 'mine');
  await page.key('ArrowRight', 39);
  assert.equal(await page.eval('document.activeElement.value'), 'latest');
  await page.key('Tab', 9);
  await page.key(' ', 32, ' ');
  await page.key('Tab', 9);
  await page.key('Enter', 13, '\r');
  await page.wait(`!document.querySelector('#scep-review')`, 'merged form', 8000);
  assert.equal(await value('name'), 'Office laptops');
  assert.equal(await value('maxPerHour'), '31');
  assert.equal(await value('upnSuffixes'), 'example.test');
  assert.equal(puts().length, 1, 'updating the form does not save it');
  await page.size(1280, 900);
  await page.scheme('light');
  stale = false;
  delete stored.challenge;
  // The server answers the page after saving with the new names.
  Object.assign(stored, { names: { ...names(), dns: ['kiosk.example.test', '*.ad.example.test'] } });
  await page.click('#scep-profile-edit-submit');
  await page.wait(`!document.querySelector('#modal').open`, 'saved', 8000);
  const body = JSON.parse(await page.eval('window.sent'));
  assert.deepEqual(body.names, { dns: ['kiosk.example.test', '*.ad.example.test'], commonNames: ['Kiosk-*', '*.ad.example.test'], ipRanges: [], emailDomains: [], upnSuffixes: ['example.test'], uriPrefixes: [SID], subject: { O: ['Example'] } });
  assert.equal(body.template, 'Laptops');
  assert.equal(body.maxPerHour, 31, 'the change of somebody else stays');
  assert.equal(body.revision, 'latest');
  assert.equal(body.challenge, undefined);
  assert.equal(puts().length, 2);
  // The comparison was made with the earlier names.
  await settled('The allowed names changed after this comparison');
  assert.equal(await page.eval(`!!document.querySelector('${ADD}')`), false);

  // Any common name is the box that the form has for it.
  result.profiles = [item('Any', 'CN={{AAD_Device_ID}}', { missing: [{ list: 'commonNames', value: '*' }, { list: 'commonNames', value: 'Tablet' }], open: [] })];
  await page.click(READ);
  await settled('Any common name');
  await page.click(ADD);
  await page.wait(`document.querySelector('#scep-profile-edit [name=anyCommonName]')?.checked`, 'the box', 8000);
  assert.match(await page.text('#scep-profile-edit [data-field=anyCommonName]'), /VERNIMP asks Intune about each request/);
  // Clearing the box brings back the entries from before and the narrower ones from Intune.
  assert.equal(await seen('commonNames'), false);
  await page.click('#scep-profile-edit [name=anyCommonName]');
  assert.equal(await seen('commonNames'), true);
  assert.equal(await value('commonNames'), 'Kiosk-*\nTablet');
  await page.click('#scep-profile-edit-cancel');
  await page.click('.editor-discard [data-discard-edits]');
  await page.wait(`!document.querySelector('#modal').open`, 'closed', 8000);
  assert.equal(puts().length, 2, 'cancel saves nothing');

  // Turning a profile off also replaces the settings. Ask again with the latest ones.
  await page.click('[data-action=stop-scep-profile]');
  stale = true;
  Object.assign(stored, { revision: 'after-opening', maxPerHour: 44 });
  await page.click('#scep-decision-confirm');
  await page.wait(`document.querySelector('#modal').textContent.includes('Someone else changed')`, 'review before turning off', 8000);
  assert.equal(JSON.parse(await page.eval('window.sent')).revision, 'latest');
  assert.match(await page.text('#modal'), /Certificates per hour.*44/s);
  stale = false;
  await page.click('#scep-decision-confirm');
  await page.wait(`!document.querySelector('#modal').open`, 'turned off', 8000);
  const off = JSON.parse(await page.eval('window.sent'));
  assert.deepEqual([off.enabled, off.revision, off.maxPerHour], [false, 'after-opening', 44]);

  // After the check of the connection.
  result.profiles = [item('Laptops', 'CN=Kiosk-1', { missing: [], open: [] })];
  await page.click('[data-action=check-scep-intune]');
  await page.wait(`!!document.querySelector('#modal [data-action=compare-scep-intune-names]')`, 'the way after connecting', 8000);
  await looks('connected', '#modal-title');
  await page.click('#modal [data-action=compare-scep-intune-names]');
  await settled('No entries are missing.');
  assert.equal(await page.eval(`document.querySelector('#modal').open`), false);

  // Nobody else gets there.
  answers.session = { ...session, user: { ...session.user, role: 'operator' } };
  await page.goto(dev.info.url + '/?fixture=operator#settings/scep/' + ID);
  await page.wait(`document.querySelector('#main').textContent.includes('A requested name is not allowed')`, 'the page of an operator', 8000);
  assert.equal(await page.eval(`!!document.querySelector('[data-action=compare-scep-intune-names], ${PANEL}')`), false);
}));
