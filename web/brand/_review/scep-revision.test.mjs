import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
const at = '2026-12-11T09:00:00Z', ID = 'scp_0123456789abcdef01234567';
test('a late profile conflict preserves the draft and explains changes', () => runConsoleWalk('scep-revision', async ({ page, dev }) => {
  const base = () => ({ id: ID, revision: 'r1', name: 'Printers', caId: 'v', issuer: 'vernimp', environment: 'production', enabled: true, status: 'grant_needed', protocol: 'scep', authorization: 'one_time', pending: 0, challengeSet: false,
    names: { dns: ['a.example.test'], commonNames: ['Printer-*'], ipRanges: [], emailDomains: [], upnSuffixes: [], uriPrefixes: [], subject: {} }, keyTypes: ['rsa-2048'], keyUsages: ['digital_signature', 'key_encipherment'], extendedKeyUsages: ['client_auth'],
    validityDays: 30, allowRenewal: true, renewalDays: 10, maxPerHour: 60, allowHttp: false, url: 'https://pki.example.test/scep/' + ID, createdAt: at });
  let stored = base(), stale = true;
  const session = { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at };
  const answers = { health: { status: 'ok', bootstrapRequired: false }, session, 'console/names': { names: [] }, 'setup-guide': { finished: true }, updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] }, jobs: { jobs: [] }, certificates: { certificates: [] },
    'dns-profiles': { dnsProfiles: ['East', 'West'].map((name, i) => ({ id: 'dns_' + i, name, zones: ['example.test'], environment: 'lab' })) }, 'ca-profiles': { caProfiles: [{ id: 'public', name: 'Public', source: 'acme', environment: 'lab' }, { id: 'v', name: 'Lab CA', source: 'vernimp', environment: 'production' }, { id: 'ad', name: 'AD', source: 'adcs-agent', environment: 'lab', adcs: { caConfig: 'ca\\Example', agents: [] } }] },
    'ca-profiles/ad/registration-certificates': { certificates: [{ id: 'cert_aaaa', name: 'Old RA', expiresAt: '2028-01-01T00:00:00Z' }, { id: 'cert_bbbb', name: 'New RA', expiresAt: '2028-01-01T00:00:00Z' }] },
    [`scep-profiles/${ID}/requests`]: { requests: [] }, [`scep-profiles/${ID}/challenges`]: { challenges: [] } };
  const path = (u) => new URL(u).pathname.replace('/api/v1/', '');
  await page.rules([
    { match: (u, m) => m === 'PUT' && path(u) === `scep-profiles/${ID}`, get fulfill() { return stale ? { code: 409, body: { code: 'scep_profile_changed', error: 'Someone else changed this profile.' } } : { body: stored }; } },
    { match: (u, m) => m === 'GET' && path(u) === `scep-profiles/${ID}`, get fulfill() { return { body: stored }; } },
    { match: (u, m) => m === 'GET' && path(u) === 'scep-profiles', get fulfill() { return { body: { profiles: [stored], estAvailable: true, serverAddressSet: true, intuneNames: false } }; } },
    ...Object.keys(answers).map((n) => ({ match: (u, m) => m === 'GET' && path(u) === n, fulfill: { body: answers[n] } })),
    { match: (u, m) => m === 'GET' && new URL(u).pathname.startsWith('/api/v1/'), fulfill: { body: {} } },
  ]);
  const open = async (n) => {
    await page.goto(dev.info.url + `/?fixture=profiles&n=${n}#settings/scep/` + ID);
    await page.wait(`!!document.querySelector('[data-action=edit-scep-profile]')`, 'page', 8000);
    await page.eval(`(() => {
      const send = window.fetch;
      window.fetch = async (url, o = {}) => {
        if (o.method === 'PUT') {
          window.sent = o.body;
          if (window.hold) await new Promise((resolve) => { window.release = resolve; });
        }
        return send(url, o);
      };
    })()`);
  };
  const edit = async () => {
    await page.click('[data-action=edit-scep-profile]');
    await page.wait(`!!document.querySelector('#scep-profile-edit')`, 'form', 8000);
  };
  const set = (name, v) => page.fill(`#scep-profile-edit [name=${name}]`, v);
  const submit = () => page.eval(`document.querySelector('#scep-profile-edit-submit').click()`);
  const review = async () => { await submit(); await page.wait(`!!document.querySelector('#scep-review')`, 'review', 8000); return (await page.text('#scep-review')).replace(/\s+/g, ' '); };
  await open(1);
  await edit();
  await set('name', 'My printers');
  stored = { ...base(), revision: 'r2', grantState: 'active', status: 'active', authorization: 'manual',
    names: { ...base().names, commonNames: ['*'] }, extendedKeyUsages: ['client_auth', 'server_auth'] };
  const details = await review();
  await page.click('#scep-review button[type=submit]');
  stale = false;
  await submit();
  await page.wait(`!document.querySelector('#modal').open`, 'saved', 8000);
  const saved = JSON.parse(await page.eval('window.sent'));
  assert.deepEqual(saved.names.commonNames, ['*']);
  assert.equal(saved.name, 'My printers');
  assert.equal(saved.revision, 'r2');
  assert.match(details, /ends the production grant/);
  assert.match(details, /Manual approval/);
  assert.match(details, /Client authentication, Server authentication/);
  assert.doesNotMatch(details, /client_auth|server_auth|manual/);

  // The other person leaves Intune and keeps any common name. The box is gone, the permission is not.
  const names = { ...base().names, commonNames: ['*'] };
  for (const [n, authorization, dns] of [[6, 'one_time', ['a.example.test']], [7, 'manual', ['b.example.test']]]) {
    stale = true;
    stored = { ...base(), authorization: 'intune', intune: { tenantId: '11111111-2222-3333-4444-555555555555', clientId: '66666666-7777-8888-9999-000000000000' }, names };
    await open(n);
    await edit();
    assert.equal(await page.eval(`document.querySelector('#scep-profile-edit [name=anyCommonName]').checked`), true);
    await set('name', 'My printers');
    stored = { ...base(), revision: 'r2', authorization, names: { ...names, dns } };
    await review();
    await page.click('#scep-review button[type=submit]');
    assert.equal(await page.eval(`document.querySelector('#scep-profile-edit [name=commonNames]').value`), '*');
    stale = false;
    await submit();
    await page.wait(`!document.querySelector('#modal').open`, 'saved', 8000);
    const kept = JSON.parse(await page.eval('window.sent'));
    assert.deepEqual([kept.names.commonNames, kept.names.dns, kept.name], [['*'], dns, 'My printers']);
  }

  // A new tick relies on the check by Intune, and cleared names stay cleared. Neither may end as any common name.
  const intune = { tenantId: '11111111-2222-3333-4444-555555555555', clientId: '66666666-7777-8888-9999-000000000000' };
  const kiosk = { ...base().names, commonNames: ['Kiosk-*'] };
  const pick = (value) => page.click(`#scep-profile-edit [name=authorization][value=${value}]`);
  const printer = { ...base().names, commonNames: ['Printer-*'] };
  const type = async () => { await set('commonNames', 'Typed'); await tick(); };
  const clear = async () => { await tick(); await pick('manual'); };
  const tick = () => page.click('#scep-profile-edit [name=anyCommonName]');
  for (const [n, before, act, after, choice, want, then] of [
    [8, { authorization: 'intune', intune, names: kiosk }, tick, { authorization: 'one_time', names: kiosk }, '', ['Kiosk-*']],
    [9, { authorization: 'intune', intune, names: kiosk }, tick, { authorization: 'manual', names: kiosk }, '', ['Kiosk-*']],
    [10, { names: kiosk }, async () => { await pick('intune'); await tick(); }, { authorization: 'manual', names: kiosk }, 'authorization:latest', ['Kiosk-*']],
    [11, { names: kiosk }, () => set('commonNames', ''), { authorization: 'intune', intune, names }, 'commonNames:mine', []],
    [12, { names: kiosk }, () => set('commonNames', ''), { authorization: 'intune', intune, names }, 'commonNames:latest', ['*']],
    [13, { authorization: 'intune', intune, names }, tick, { authorization: 'intune', intune, names, maxPerHour: 90 }, '', []],
    [14, { authorization: 'intune', intune, names: kiosk }, tick, { authorization: 'intune', intune, names: kiosk, maxPerHour: 90 }, '', ['*']],
    // The entries behind the box come back, and an empty list that only the change of the method made is no edit.
    [15, { authorization: 'intune', intune, names: kiosk }, tick, { authorization: 'intune', intune, names: kiosk, maxPerHour: 90 }, '', ['Kiosk-*'], tick],
    [16, { authorization: 'intune', intune, names }, () => pick('manual'), { authorization: 'one_time', names }, 'authorization:latest', ['*']],
    // Any name that one person ticked under Intune does not reach the method of the other.
    [17, { authorization: 'intune', intune, names: kiosk }, tick, { authorization: 'manual', names: { ...names, commonNames: ['Printer-*'] } }, 'commonNames:mine', ['Printer-*']],
    [18, { authorization: 'intune', intune, names: kiosk }, () => pick('manual'), { authorization: 'intune', intune, names }, '', ['Kiosk-*']],
    // Typed entries stay behind the box when both tick it, and stay in the list when the box is gone.
    [19, { authorization: 'intune', intune, names: kiosk }, type, { authorization: 'intune', intune, names }, '', ['Typed'], tick],
    [20, { authorization: 'intune', intune, names: kiosk }, type, { authorization: 'manual', names: kiosk }, '', ['Typed']],
    [21, { authorization: 'intune', intune, names: kiosk }, type, { authorization: 'manual', names: printer }, 'commonNames:mine', ['Typed']],
    // A list that a person emptied stays empty, also when the other method would allow any common name.
    [22, { authorization: 'intune', intune, names }, clear, { authorization: 'one_time', names }, 'authorization:latest', []],
    [23, { authorization: 'intune', intune, names }, clear, { authorization: 'one_time', names: printer }, 'authorization:latest commonNames:mine', []],
    [24, { authorization: 'intune', intune, names }, async () => { await tick(); await set('commonNames', 'Typed'); await set('commonNames', ''); await pick('manual'); }, { authorization: 'one_time', names }, 'authorization:latest', []],
    // Only the method changed here, so the names of the other person count without a question.
    [25, { authorization: 'intune', intune, names }, () => pick('manual'), { authorization: 'one_time', names: printer }, 'authorization:latest', ['Printer-*']],
    // Both allow any name, the other one without Intune. Typed entries that are narrower win, and never the reverse.
    [26, { authorization: 'intune', intune, names: kiosk }, type, { authorization: 'manual', names }, '', ['Typed']],
    [27, { authorization: 'intune', intune, names: kiosk }, tick, { authorization: 'manual', names }, '', ['*']],
    // Any and any again, but with a typed entry behind the box. The form asks instead of dropping it.
    [28, { authorization: 'intune', intune, names }, async () => { await tick(); await type(); }, { authorization: 'intune', intune, names: printer }, 'commonNames:mine', ['Typed'], tick],
  ]) {
    stale = true;
    stored = { ...base(), ...before };
    await open(n);
    await edit();
    await act();
    stored = { ...base(), ...after, revision: 'r2' };
    await review();
    assert.equal(await page.eval(`document.querySelectorAll('#scep-review [role=radiogroup]').length`), choice ? choice.split(' ').length : 0, `questions ${n}`);
    for (const one of choice ? choice.split(' ') : []) await page.click(`#scep-review [name=${one.split(':')[0]}][value=${one.split(':')[1]}]`);
    await page.click('#scep-review button[type=submit]');
    const notice = await page.text('#toast');
    assert.equal(notice.includes('needs Microsoft Intune'), n < 11 || [17, 18, 20, 21, 26].includes(n), `notice ${n}: ${notice}`);
    if (then) await then();
    stale = false;
    await submit();
    await page.wait(`!document.querySelector('#modal').open`, 'saved ' + n, 8000);
    assert.deepEqual(JSON.parse(await page.eval('window.sent')).names.commonNames || [], want, `case ${n}`);
  }

  // Typed entries count in every later conflict too, not only against the settings of the last one.
  stale = true;
  stored = { ...base(), authorization: 'intune', intune, names: kiosk };
  await open(29);
  await edit();
  await type();
  stored = { ...stored, revision: 'r2', names: { ...names, commonNames: ['Typed'] } };
  await review();
  await page.click('#scep-review [name=commonNames][value=mine]');
  await page.click('#scep-review button[type=submit]');
  stored = { ...base(), revision: 'r3', authorization: 'manual', names };
  await review();
  await page.click('#scep-review button[type=submit]');
  assert.match(await page.text('#toast'), /needs Microsoft Intune/);
  stale = false;
  await submit();
  await page.wait(`!document.querySelector('#modal').open`, 'saved 29', 8000);
  assert.deepEqual(JSON.parse(await page.eval('window.sent')).names.commonNames, ['Typed']);

  stale = true;
  stored = { ...base(), caId: 'ad', issuer: 'adcs', template: 'Devices', registrationCertificateId: 'cert_aaaa' };
  await open(2);
  await edit();
  stored = { ...stored, revision: 'r2', registrationCertificateId: 'cert_bbbb' };
  const registration = await review();
  assert.match(registration, /New RA/);
  assert.doesNotMatch(registration, /cert_bbbb/);

  stored = { ...base(), caId: 'public', issuer: 'acme', dnsProfileIds: ['dns_0'], extendedKeyUsages: ['server_auth'] };
  await open(3);
  await edit();
  stored = { ...stored, revision: 'r2', dnsProfileIds: ['dns_1'] };
  const providers = await review();
  assert.match(providers, /DNS providers.*West/);
  assert.doesNotMatch(providers, /dns_1/);

  stored = { ...base(), enabled: false, status: 'disabled' };
  await open(4);
  stored = { ...stored, revision: 'r2', maxPerHour: 90 };
  await page.click('[data-action=start-scep-profile]');
  await page.wait(`!!document.querySelector('#scep-decision-confirm.primary')`, 'turn on again', 8000);
  stale = false;
  await page.click('#scep-decision-confirm');
  await page.wait(`document.querySelector('#toast').textContent.includes('Profile turned on.')`, 'turned on', 8000);

  stale = true;
  stored = base();
  await open(5);
  await page.eval('window.hold = true');
  await page.click('[data-action=stop-scep-profile]');
  await page.click('#scep-decision-confirm');
  await page.wait('!!window.release', 'pending save', 8000);
  await page.click('#scep-decision-cancel');
  await edit();
  await set('name', 'Do not lose this');
  await page.eval('window.release()');
  await page.wait(`document.querySelector('#toast').textContent.includes('Someone else changed')`, 'late conflict', 8000);
  assert.equal(await page.eval(`document.querySelector('#scep-profile-edit [name=name]').value`), 'Do not lose this');
}));
