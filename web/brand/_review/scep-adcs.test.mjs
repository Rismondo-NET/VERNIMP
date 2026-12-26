// A SCEP profile with Microsoft AD CS in a browser: the template that the agents read, what it fills in,
// a local file without limits for devices, and the note about accounts.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

const at = '2026-12-11T09:00:00Z';
const template = (name, displayName, devices, more = {}) => ({ name, displayName, problems: ['It does not include Server Authentication.'], warnings: [], clientAuth: true, validityDays: 365, renewalDays: 42,
  minKeySize: 2048, keyPolicies: [], enroll: 'yes', devices: { problems: [], warnings: [], extendedKeyUsages: ['client_auth'], keyUsages: ['digital_signature'], ...devices }, ...more });

test('a SCEP profile takes its template from the shared list', () => runConsoleWalk('scep-adcs', async ({ page, dev, capture }) => {
  const config = 'ca.example.test\\Office CA';
  const directory = { truncated: false, authorities: [{ config, name: 'Office CA', roots: [], templates: [
    template('DeviceAuth', 'Device authentication', {}),
    template('DeviceTLS', 'Device TLS', { extendedKeyUsages: ['client_auth', 'server_auth'], keyUsages: ['digital_signature', 'key_encipherment'], warnings: ['A CA manager has to approve each request, renewals included.'] }, { problems: [], renewalDays: 0 }),
    template('Users', 'Users', { problems: ['The file adcs-operations.json on one.example.test has no limits for devices for this template.'] }, { problems: [] }),
  ] }] };
  const adcs = { hostId: 'one', hostIds: ['one'], agents: [{ id: 'one', name: 'one.example.test' }], caConfig: config, template: 'WebServer', allowedNames: [], allowedSuffixes: [], renewalDays: 0 };
  const answers = {
    health: { status: 'ok', bootstrapRequired: false }, session: { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at },
    'console/names': { names: [] }, 'setup-guide': { finished: true }, updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] }, jobs: { jobs: [] },
    'dns-profiles': { dnsProfiles: [] }, 'scep-profiles': { profiles: [], estAvailable: true }, 'hosts/one/adcs-directory': { supported: true, permission: 'file', jobId: 'j', readAt: at, directory },
    'ca-profiles/office/registration-certificates': { certificates: [{ id: 'reg', name: 'pki.example.test', expiresAt: '2027-05-01T00:00:00Z' }] },
    'ca-profiles': { caProfiles: [{ id: 'own', name: 'Own CA', source: 'vernimp', environment: 'lab' }, { id: 'office', name: 'Office CA', source: 'adcs-agent', environment: 'staging', adcs }] },
  };
  const path = (url) => new URL(url).pathname.replace('/api/v1/', '');
  await page.size(1280, 900);
  await page.rules([
    { match: (url, m) => m === 'POST' && path(url) === 'scep-profiles', fulfill: { code: 201, body: { id: 'scp1', name: 'Notebooks' } } },
    ...Object.entries(answers).map(([name, body]) => ({ match: (url, m) => m === 'GET' && path(url) === name, fulfill: { body } })),
    { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { body: {} } },
  ]);
  const seen = (text) => page.wait(`document.querySelector('#scep-profile').textContent.replace(/\\s+/g, ' ').includes(${JSON.stringify(text)})`, text, 8000);
  const checked = (name) => page.eval(`[...document.querySelectorAll('#scep-profile [name=${name}]:checked')].map((i) => i.value)`);
  const value = (name) => page.eval(`document.querySelector('#scep-profile [name=${name}]').value`);
  const hidden = (name) => page.eval(`document.querySelector('#scep-profile [data-field=${name}]').hidden`);
  const pick = (label) => page.eval(`[...document.querySelectorAll('.adcs-templates label')].find((l) => l.querySelector('span').firstChild.textContent === ${JSON.stringify(label)}).querySelector('input').click()`);
  const looks = async (name, part) => {
    for (const width of [1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval(`(() => { const d = document.querySelector('#modal'); return document.documentElement.scrollWidth <= innerWidth && d.scrollWidth <= d.clientWidth + 1; })()`), `${name} at ${width}`);
      assert.deepEqual((await page.eval(SPACING)).tight, [], `${name} at ${width}: button spacing`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        if (part) await page.eval(`document.querySelector('#scep-profile [data-field=${part}]').scrollIntoView({ block: 'center' })`);
        await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
      }
    }
    await page.size(1280, 900);
    await page.scheme('light');
  };

  await page.goto(dev.info.url + '/?fixture=scep#settings/scep/new');
  await page.wait(`!!document.querySelector('#scep-profile [name=caId]')`, 'the form', 8000);
  await page.fill('#scep-profile [name=caId]', 'office');
  await seen('Read from Active Directory');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('.adcs-templates input')].map((i) => i.value)`), ['DeviceAuth', 'DeviceTLS'], 'judged for devices, not for servers');
  await seen('1 template that cannot be used');
  assert.match(await page.text('.adcs-unfit'), /Users.*no limits for devices/);
  await page.click('#scep-profile-submit');
  await seen('Choose a template.');

  await pick('Device TLS');
  assert.deepEqual(await checked('extendedKeyUsages'), ['client_auth', 'server_auth']);
  assert.equal(await value('keyUsage'), 'digital_signature,key_encipherment');
  await pick('Device authentication');
  await seen('Filled in from the template');
  assert.deepEqual(await checked('extendedKeyUsages'), ['client_auth']);
  assert.deepEqual([await value('keyUsage'), await value('renewalDays')], ['digital_signature', '42']);
  assert.equal(await page.text('#scep-profile [data-field=extendedKeyUsages] .field-error'), '', 'the error is gone with the choice');
  assert.equal(await hidden('clientAuthNote'), false, 'the choice shows the note about client authentication');
  assert.equal(await hidden('agentLimits'), true);
  await looks('choose');

  // The only certificate that fits is chosen. Without it, Intune gets a warning.
  assert.equal(await value('registrationCertificateId'), 'reg');
  await page.click('#scep-profile-authorization-intune');
  assert.equal(await hidden('registrationWarning'), true);
  await page.fill('#scep-profile [name=registrationCertificateId]', '');
  assert.equal(await hidden('registrationWarning'), false);
  await looks('registration', 'registrationCertificateId');
  await page.click('#scep-profile-authorization');
  assert.equal(await hidden('registrationWarning'), true);

  // Another protocol draws the form again and keeps the choice.
  await page.eval(`document.querySelector('#scep-profile [name=protocol][value=est]').click()`);
  await page.wait(`!!document.querySelector('#scep-profile [name=estKeyTypes]') && document.querySelector('.adcs-templates input:checked')?.value === 'DeviceAuth'`, 'the choice after the redraw', 8000);

  await page.eval(`document.querySelectorAll('#scep-profile details').forEach((d) => { d.open = true; })`);
  await page.fill('#scep-profile [name=upnSuffixes]', 'example.test');
  assert.equal(await hidden('agentLimits'), false, 'accounts need the local file');
  await looks('accounts');
  await page.fill('#scep-profile [name=name]', 'Notebooks');
  await page.fill('#scep-profile [name=dns]', '*.example.test');
  await page.click('#scep-profile-submit');
  await page.wait(`!document.querySelector('#modal').open`, 'the profile to be saved', 8000);
  const sent = JSON.parse(page.requests.filter((r) => r.method === 'POST' && path(r.url) === 'scep-profiles').at(-1).body);
  assert.deepEqual([sent.caId, sent.template, sent.extendedKeyUsages, sent.keyUsages, sent.renewalDays, sent.protocol], ['office', 'DeviceAuth', ['client_auth'], ['digital_signature'], 42, 'est']);

  // The CA of a profile that exists is shown and cannot be changed. So it is neither required nor optional.
  const profile = { ...sent, id: 'scp1', enabled: true, status: 'active', grantState: 'none', deviceNames: [], createdAt: at };
  await page.rules([{ match: (url, m) => m === 'GET' && path(url) === 'scep-profiles/scp1', fulfill: { body: profile } }, { match: (url, m) => m === 'GET' && path(url) === 'scep-profiles/scp1/requests', fulfill: { body: { requests: [] } } },
    { match: (url, m) => m === 'GET' && path(url) === 'scep-profiles/scp1/challenges', fulfill: { body: { challenges: [] } } },
    ...Object.entries(answers).map(([name, body]) => ({ match: (url, m) => m === 'GET' && path(url) === name, fulfill: { body } })), { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { body: {} } }]);
  await page.goto(dev.info.url + '/?fixture=edit#settings/scep/scp1');
  await page.wait(`!!document.querySelector('[data-action=edit-scep-profile]')`, 'the profile', 8000);
  await page.click('[data-action=edit-scep-profile]');
  await page.wait(`!!document.querySelector('#scep-profile-edit [data-field=caId]')`, 'the editor', 8000);
  assert.match(await page.text('#scep-profile-edit [data-field=caId]'), /^Issuing CA\s+Office CA/);
  for (const [width, scheme] of capture ? [[1920, 'light'], [1280, 'dark'], [390, 'light']] : []) {
    await page.size(width, 900);
    await page.scheme(scheme);
    await page.shot(`edit-${scheme}-${width}`, { viewport: true });
  }
}));
