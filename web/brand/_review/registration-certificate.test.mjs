// The registration certificate of a SCEP profile in a browser: what the console offers for it, the way from the form
// of the profile to a new one and back, and what the pages around it say. All answers of the server are invented.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { leafKeys } from './leaf-keys.mjs';
import { SPACING } from './geometry-walk.mjs';

const at = '2026-12-11T09:00:00Z';
const later = (days) => new Date(Date.parse(at) + days * 864e5).toISOString();
const NAME = 'pki.example.test';
const path = (url) => new URL(url).pathname.replace('/api/v1/', '');

const base = (role = 'admin') => ({
  health: { status: 'ok', bootstrapRequired: false }, session: { user: { id: 'u', name: 'Person', role, source: 'local' }, leafKeys, version: 'test', serverTime: at },
  'console/names': { names: [{ name: NAME }] }, 'setup-guide': { finished: true }, updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] }, jobs: { jobs: [] },
  approvals: { approvals: [] }, 'ca-profiles': { caProfiles: [] }, 'dns-profiles': { dnsProfiles: [] }, consumers: { consumers: [] }, deployments: { deployments: [] }, hosts: { hosts: [] }, adapters: { adapters: [] }, 'connection-profiles': { connectionProfiles: [] },
});
const version = (n = 1) => ({ id: 'v' + n, number: n, issuedAt: later(-10), notBefore: later(-10), notAfter: later(300), fingerprint: String(n).repeat(64), serial: '0' + n, use: {} });
const certificate = (id, more = {}) => ({ id, name: id, names: [NAME], environment: 'lab', caProfile: 'Office CA', caProfileId: 'office', dnsProfiles: [], keyPolicy: 'rsa-3072', renewBeforeDays: 0, paused: false, state: 'valid',
  notAfter: later(300), issuedAt: later(-10), renewalStartsAt: later(200), renewalSource: 'fraction', approvalNeededBy: null, currentVersion: 1, totalBindings: 0, verifiedBindings: 0, servedNotAfter: null, lastCheckedAt: null, systems: [],
  status: { level: 'grey', code: 'unused' }, next: { kind: 'renew', at: later(200) }, renewal: 'renew', versions: [version()], deployments: [], destinations: [], places: [], revisionLinks: [], revocations: [],
  actions: { forceRenew: { allowed: true }, retryOrder: { allowed: true }, issue: { allowed: false } }, ...more });
const LAPTOPS = { id: 'scp1', name: 'Laptops', protocol: 'scep' };

/** Answers every request of the page from `answers`, whose values a test may change on the way. */
const serve = (page, answers, rules = []) => page.rules([...rules,
  ...Object.keys(answers).map((name) => ({ match: (url, m) => m === 'GET' && path(url) === name, fulfill: { get body() { return answers[name]; } } })),
  { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { body: {} } }]);

async function looks(page, capture, name, part = '') {
  for (const width of [1920, 1280, 390]) {
    await page.size(width, 900);
    assert.ok(await page.eval(`(() => { const d = document.querySelector('#modal'); return document.documentElement.scrollWidth <= innerWidth && (!d.open || d.scrollWidth <= d.clientWidth + 1); })()`), `${name} at ${width}`);
    assert.deepEqual((await page.eval(SPACING)).tight, [], `${name} at ${width}: button spacing`);
    for (const scheme of capture ? ['light', 'dark'] : []) {
      await page.scheme(scheme);
      if (part) await page.eval(`document.querySelector(${JSON.stringify(part)}).scrollIntoView({ block: 'center' })`);
      await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
    }
  }
  await page.size(1280, 900);
  await page.scheme('light');
}

const main = (page) => page.eval(`document.querySelector('#main').innerText.replace(/\\s+/g, ' ')`);
const has = (page, selector) => page.eval(`!!document.querySelector(${JSON.stringify(selector)})`);
const there = (page, text, root = '#main') => page.wait(`document.querySelector(${JSON.stringify(root)})?.textContent.replace(/\\s+/g, ' ').includes(${JSON.stringify(text)})`, text)
  .catch(async (error) => { throw new Error(`${error.message}\n${await page.eval(`[...document.querySelectorAll('.field-error')].map((e) => e.textContent).filter(Boolean).join(' | ')`)}\n${await main(page)}\n${page.problems.join('\n')}`); });
const focused = (page, selector) => page.wait(`document.activeElement?.matches(${JSON.stringify(selector)})`, 'the focus on ' + selector)
  .catch(async (error) => { throw new Error(`${error.message}, it is on ${await page.eval('document.activeElement?.outerHTML.slice(0, 200)')}`); });
const enter = (page) => page.key('Enter', 13, '\r');
/** The main button is the last one at the bottom of the form, and it can be seen without scrolling. */
const mainButton = (page, id) => page.eval(`(() => { const b = document.querySelector('#${id}'), all = [...b.closest('.dialog-footer, .form-actions').querySelectorAll('button, a.button')].filter((x) => x.offsetWidth), r = b.getBoundingClientRect(), box = b.closest('dialog').getBoundingClientRect();
  return [all.at(-1) === b && box.right - r.right < 60, r.top >= 0 && r.bottom <= innerHeight && document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)?.closest('button') === b]; })()`);
/** Another page of the console, without loading it again. */
const open = (page, hash) => page.eval(`location.hash = ${JSON.stringify(hash)}`);

const adcs = { hostId: 'one', hostIds: ['one'], agents: [{ id: 'one', name: 'one.example.test' }], caConfig: 'ca.example.test\\Office CA', template: 'WebServer', allowedNames: [], allowedSuffixes: ['example.test'], renewalDays: 0 };
const office = (environment = 'lab') => ({ id: 'office', name: 'Office CA', source: 'adcs-agent', environment, adcs });
const device = { name: 'DeviceAuth', displayName: 'Device authentication', problems: [], warnings: [], clientAuth: true, validityDays: 365, renewalDays: 42, minKeySize: 2048, keyPolicies: [], enroll: 'yes', devices: { problems: [], warnings: [], extendedKeyUsages: ['client_auth'], keyUsages: ['digital_signature'] } };
const directory = { supported: true, permission: 'file', jobId: 'j', readAt: at, directory: { truncated: false, authorities: [{ config: adcs.caConfig, name: 'Office CA', roots: [], warnings: [], templates: [device] }] } };

test('only the ordinary one of two certificates for the same name is offered to the console and to systems', () => runConsoleWalk('registration-pair', async ({ page, dev, capture }) => {
  const used = certificate('Devices', { registrationFor: [LAPTOPS], keyDeliveryRestricted: true }), ordinary = certificate('Console');
  const reserved = certificate('Reserved', { registrationOnly: true, keyDeliveryRestricted: true });
  const answers = { ...base(), certificates: { certificates: [used, ordinary, reserved] }, 'certificates/Reserved': reserved, 'certificates/Devices': used, 'certificates/Console': ordinary };
  await page.size(1280, 900);
  await serve(page, answers);
  await page.goto(dev.info.url + '/?fixture=pair#certificates');
  await there(page, 'Used by SCEP profile Laptops');
  const offers = () => page.eval(`[...document.querySelectorAll('#main a')].filter((a) => a.textContent.startsWith('Set up console HTTPS')).map((a) => a.closest('tr').querySelector('strong').textContent)`);
  assert.deepEqual(await offers(), ['Console']);
  assert.equal(await has(page, '#main a[href="#settings/scep/scp1"]'), true);
  await looks(page, capture, 'registration-list');
  await open(page, '#certificates/Reserved');
  await there(page, 'Reserved for SCEP registration');
  assert.doesNotMatch(await main(page), /Add to a system|Delivery bundle|console HTTPS|on no system/i);

  await open(page, '#certificates/Devices');
  await there(page, 'It is valid until');
  await there(page, 'Used by SCEP profile Laptops.');
  assert.doesNotMatch(await main(page), /Add to a system|Delivery bundle|console HTTPS|on no system/i);
  await looks(page, capture, 'registration-page');
  await open(page, '#certificates/Console');
  await there(page, 'Add to a system…');

  // One that is on a system already keeps its place, and the page says what that means.
  Object.assign(used, { systems: [{ id: 's1', name: 'web.example.test' }], totalBindings: 1, verifiedBindings: 1, status: { level: 'green', code: 'valid' },
    places: [{ system: { id: 's1', name: 'web.example.test' }, label: 'Web Server (IIS)', seen: 'right', version: 1, checkedAt: at }] });
  await open(page, '#certificates/Devices');
  await there(page, 'Its places keep working and are renewed');
  assert.doesNotMatch(await main(page), /Add to a system/);
  await looks(page, capture, 'registration-placed');

  // A team member reads that a profile uses it, not which one. A viewer reads the name and gets no link to change it.
  used.registrationFor = [{ id: '', name: '', protocol: 'scep' }];
  Object.assign(answers, { 'team-access': { teams: [{ id: 't', name: 'Engineering', access: 'manage' }] }, session: { ...answers.session, user: { ...answers.session.user, role: 'scoped' } } });
  await page.goto(dev.info.url + '/?fixture=team#certificates');
  await there(page, 'Used by a SCEP profile');
  used.registrationFor = [LAPTOPS];
  answers.session = { ...answers.session, user: { ...answers.session.user, role: 'viewer' } };
  await page.goto(dev.info.url + '/?fixture=viewer#certificates');
  await there(page, 'Used by SCEP profile Laptops');
  assert.deepEqual(await offers(), []);
}));

test('purpose first opens the five enrollment paths by keyboard and Back returns to the choices', () => runConsoleWalk('first-purpose', async ({ page, dev, capture }) => {
  const answers = forForm({ 'system-setups': { systemSetups: [] } });
  answers['scep-profiles'].serverAddressSet = true;
  const sent = [];
  await serve(page, answers, [{ match: (url, m) => m === 'POST' && path(url) === 'scep-profiles' && sent.push('profile'), fulfill: { code: 201, body: { id: 'scp1' } } }]);
  let visit = 0;
  const choose = async (choice) => {
    await page.goto(dev.info.url + '/?fixture=' + choice + ++visit + '#settings/scep');
    await there(page, 'New profile');
    await page.click('#main a[href="#settings/scep/new?purpose=choose"]');
    await there(page, 'How will devices enroll?', '#modal');
    await focused(page, '#modal-title');
    const choices = ['intune', 'device-id', 'printer', 'est', 'all'];
    assert.deepEqual(await page.eval("[...document.querySelectorAll('#modal a strong')].map(e => e.textContent)"),
      ['Devices managed by Microsoft Intune', 'Intune devices: certificate with the Entra device ID', 'Printer or other device that uses SCEP', 'Device that uses EST', 'All options']);
    for (let i = 0; i <= choices.indexOf(choice); i++) await page.key('Tab', 9);
    await focused(page, `#modal a[href="#settings/scep/new${choice === 'all' ? '' : '?purpose=' + choice}"]`);
    const est = await page.text('#modal a[href$="purpose=est"]');
    assert.doesNotMatch(await page.text('#modal a[href$="purpose=printer"]'), /Intune|Windows|AD CS/);
    if (choice === 'printer') {
      assert.doesNotMatch(est, /Off|no EST address/);
      await looks(page, capture, 'purpose-on');
    }
    if (choice === 'est' && !answers['scep-profiles'].estAvailable && answers['scep-profiles'].serverAddressSet) {
      assert.equal(await page.text('#modal a[href$="purpose=est"] .state'), 'Off. This server has no EST address yet.');
      await looks(page, capture, 'purpose');
    }
    await enter(page);
  };
  const start = async (choice) => {
    await choose(choice);
    await page.wait(`!!document.querySelector('#scep-profile [name=caId]')`, 'the profile form');
    await page.fill('#scep-profile [name=caId]', 'office');
    await page.wait(`!!document.querySelector('.adcs-templates input')`, 'the templates');
    await page.click('.adcs-templates input');
    await page.fill('#scep-profile [name=name]', choice);
    await page.fill('#scep-profile [name=dns]', choice + '.example.test');
  };
  const submit = async (auth, id, protocol = 'scep') => {
    await page.click('#scep-profile-submit');
    await page.wait(`!document.querySelector('#scep-profile')`, 'created the profile');
    const body = JSON.parse(page.requests.filter((r) => r.method === 'POST' && path(r.url) === 'scep-profiles').at(-1).body);
    assert.deepEqual([body.protocol, body.authorization, body.registrationCertificateId], [protocol, auth, id]);
    assert.deepEqual(body.names.dns, [body.name + '.example.test']);
    assert.equal(body.names.intune, undefined);
    return body;
  };
  await start('printer');
  assert.doesNotMatch(await page.eval("document.querySelector('#modal').textContent"), /Intune|Entra ID/i);
  assert.match(await page.text('#scep-profile [data-field=authorizationInfo]'), /One-time password[\s\S]*Windows computers with AD CS[\s\S]*registration certificate/);
  assert.ok(await has(page, '#scep-profile a[href="#settings/scep/new"]'));
  assert.ok(!await has(page, '#scep-profile [name=registrationCertificateId]'));
  assert.ok(!page.requests.some((r) => path(r.url).endsWith('/registration-certificates')));
  await looks(page, capture, 'printer', '#scep-profile [data-field=authorizationInfo]');
  await submit('one_time', '');
  await start('intune');
  assert.ok(!await has(page, '#scep-profile [name=nameSource]'));
  await page.click('#scep-profile-submit');
  await there(page, 'Choose a certificate issued by this CA', '#scep-profile');
  assert.equal(sent.length, 1, 'a Windows profile waits for its registration certificate');
  await looks(page, capture, 'intune-required', '[data-registration-add]');
  answers['ca-profiles/office/registration-certificates'].certificates = [{ id: 'reg', name: NEW, expiresAt: later(300) }];
  await start('intune');
  assert.ok((await hint(page)).includes(NEW + ' is valid until'));
  await looks(page, capture, 'intune', '#scep-profile [name=registrationCertificateId]');
  await submit('intune', 'reg');
  await start('est');
  assert.doesNotMatch(await page.eval("document.querySelector('#modal').textContent"), /Intune|registration certificate|Entra ID|SCEP/i);
  for (const name of ['protocol', 'authorization', 'appRegistration', 'registrationCertificateId', 'allowHttp', 'allow3des'])
    assert.ok(!await has(page, `#scep-profile [name=${name}]`), name);
  await there(page, 'Enrollment secret', '#scep-profile');
  await looks(page, capture, 'est', '#scep-profile [name=dns]');
  const key = '#scep-profile [name=estKeyTypes][value=ecdsa-p256]';
  if (!await has(page, key + ':checked')) await page.click(key);
  const body = await submit('one_time', undefined, 'est');
  assert.ok(body.keyTypes.includes('ecdsa-p256'));
  assert.deepEqual([body.allowHttp, body.allow3des], [false, undefined]);
  const back = async () => {
    await page.eval('history.back()');
    await there(page, 'How will devices enroll?', '#modal');
    await focused(page, '#modal-title');
  };
  await choose('all');
  await there(page, 'Authorization of new devices', '#scep-profile');
  assert.ok(await has(page, '#scep-profile [name=protocol][value=est]'));
  await back();
  answers['scep-profiles'].estAvailable = false;
  await choose('est');
  await there(page, 'This server has no EST address yet.', '#modal');
  assert.ok(await has(page, '#modal:not(.wide-dialog) .dialog-footer [data-est-address].primary'));
  assert.deepEqual(await page.eval("[...document.querySelectorAll('#modal .dialog-footer button')].map(e => e.textContent)"), ['Cancel', 'Set the EST address…']);
  assert.ok(!await has(page, '#scep-profile'));
  await looks(page, capture, 'est-off');
  await back();
  answers['scep-profiles'].serverAddressSet = false;
  await choose('est');
  await there(page, 'EST needs a server address.', '#modal');
  await there(page, 'Also check the EST listener address', '#modal');
  assert.ok(await has(page, '#modal a[href="#settings/server/console?setting=public_url"]'));
  assert.ok(await has(page, '#modal a[href="#settings/server/listeners?setting=est_listen"]'));
}));

test('EST listener setup returns to an unsubmitted EST form only after the restart', () => runConsoleWalk('first-est-listener', async ({ page, dev, capture }) => {
  const address = '192.0.2.1:8446';
  const listener = { key: 'est_listen', group: 'listeners', startValue: '', value: '' };
  const settings = { revision: 1, settings: [listener], serverAddresses: ['192.0.2.1'], restarting: false, workingJobs: 0 };
  const profiles = { profiles: [], estAvailable: false, serverAddressSet: true };
  const answers = forForm({ 'scep-profiles': profiles });
  let polls = 0;
  const saves = () => page.requests.filter((r) => r.method === 'PUT' && path(r.url) === 'server-settings');
  await serve(page, answers, [
    { match: (url, m) => m === 'GET' && path(url) === 'server-settings', fulfill: { get body() {
      if (settings.restarting && ++polls === 2) {
        listener.value = address;
        settings.restarting = false;
        profiles.estAvailable = true;
      }
      return settings;
    } } },
    { match: (url, m) => m === 'POST' && path(url) === 'server-settings/review',
      fulfill: { body: { changes: [{ key: 'est_listen', from: '', to: address }], effects: [], workingJobs: 0 } } },
    { match: (url, m) => m === 'PUT' && path(url) === 'server-settings',
      fulfill: { get body() { settings.revision++; settings.restarting = true; return { workingJobs: 0 }; } } },
  ]);
  const route = '#settings/scep/new?purpose=est';
  await page.goto(dev.info.url + '/?fixture=off' + route);
  await there(page, 'Set the EST address…', '#modal');
  await focused(page, '#modal-title');
  await page.key('Tab', 9);
  await focused(page, '#modal .dialog-footer [data-action=cancel-editor]');
  await page.key('Tab', 9);
  await focused(page, '#modal [data-est-address]');
  assert.ok(await page.eval("document.querySelector('#modal').getBoundingClientRect().bottom - document.activeElement.getBoundingClientRect().bottom >= 12"));
  await enter(page);
  await focused(page, '#server-form [name=est_listen]');
  assert.equal(await value(page, 'est_listen', '#server-form'), address);
  await looks(page, capture, 'est-address');
  await page.click('#server-form [type=submit]');
  await there(page, 'Save and restart', '#modal');
  assert.equal(saves().length, 0);
  await looks(page, capture, 'est-review');
  await page.click('#server-confirm-form [type=submit]');
  await there(page, 'VERNIMP restarts', '#modal-title');
  assert.equal(saves().length, 1);
  assert.deepEqual(JSON.parse(saves()[0].body).values, { est_listen: address });
  assert.ok(!await has(page, '#scep-profile'));
  await there(page, 'Enrollment secret', '#scep-profile');
  assert.equal(polls, 2, 'wait for the server to start with the new setting');
  assert.equal(await page.eval('location.hash'), route);
  assert.ok(!await has(page, '#scep-profile [name=protocol]'));
  assert.equal(page.requests.filter((r) => r.method === 'POST' && path(r.url) === 'scep-profiles').length, 0);
  await looks(page, capture, 'est-return');

  profiles.estAvailable = false;
  Object.assign(answers.session, { activeTenantId: 'north', tenantIds: ['north'], tenants: [{ id: 'north', name: 'North' }], platformAdmin: false });
  const reads = () => page.requests.filter((r) => r.method === 'GET' && path(r.url) === 'server-settings').length;
  const before = reads();
  await page.goto(dev.info.url + '/?fixture=tenant' + route);
  await there(page, 'Ask a platform administrator to set it.', '#modal');
  assert.ok(!await has(page, '#modal [data-est-address], #modal a[href*="settings/server"]'));
  await looks(page, capture, 'est-off-tenant');
  await page.click('#modal [data-action=cancel-editor]');
  await page.wait("location.hash === '#settings/scep' && !document.querySelector('#modal').open", 'the profile list');
  assert.equal(reads(), before);
}));

test('EST address exits return focus to New profile and a saved but unused address links to its reason', () => runConsoleWalk('first-est-exits', async ({ page, dev }) => {
  const listener = { key: 'est_listen', group: 'listeners', startValue: '', value: '' };
  const settings = { revision: 1, settings: [listener], serverAddresses: ['192.0.2.1'], restarting: false, workingJobs: 0 };
  const address = '192.0.2.1:8446';
  const answers = forForm({ 'scep-profiles': { profiles: [], estAvailable: false, serverAddressSet: true }, 'server-settings': settings });
  let stored = false;
  await serve(page, answers, [
    { match: (url, m) => m === 'POST' && path(url) === 'server-settings/review',
      fulfill: { body: { changes: [{ key: 'est_listen', from: '', to: address }], effects: [], workingJobs: 0 } } },
    { match: (url, m) => m === 'PUT' && path(url) === 'server-settings',
      fulfill: { get body() {
        if (stored) {
          settings.revision++;
          Object.assign(listener, { savedValue: address, notApplied: 'The address is already in use.' });
        }
        return { workingJobs: 0 };
      } } },
  ]);
  await page.goto(dev.info.url + '/?fixture=off#settings/scep');
  const opener = '#main a[href="#settings/scep/new?purpose=choose"]';
  await there(page, 'New profile');
  const edit = async () => {
    await open(page, '#settings/scep/new?purpose=est');
    await there(page, 'Set the EST address…', '#modal');
    await page.click('#modal [data-est-address]');
    await focused(page, '#server-form [name=est_listen]');
  };
  await edit();
  await page.key('Escape', 27);
  await focused(page, opener);
  await edit();
  await page.click('#server-form-cancel');
  await focused(page, opener);
  const save = async () => {
    await edit();
    await page.click('#server-form [type=submit]');
    await there(page, 'Save and restart', '#modal');
    await page.click('#server-confirm-form [type=submit]');
  };
  await save();
  await there(page, 'did not store the change', '#modal');
  await page.click('#modal [data-close]');
  await focused(page, opener);
  stored = true;
  await save();
  await there(page, 'saved value is not used', '#toast');
  assert.ok(await has(page, '#toast a[href="#settings/server/listeners?setting=est_listen"]'));
  assert.ok(!await has(page, '#scep-profile'));
}));

test('a standalone certificate is reachable from Add a certificate in a populated inventory', () => runConsoleWalk('first-standalone', async ({ page, dev, capture }) => {
  const certificates = Array.from({ length: 32 }, (_, i) => certificate('printer-' + i, {
    name: 'Printer enrollment for floor ' + (i + 1) + ' of the East Building', names: [`printer-${i}.example.test`],
    registrationOnly: true, keyDeliveryRestricted: true,
    ...(!i && { status: { level: 'red', code: 'failed' }, next: { kind: 'repair' } }),
  }));
  await serve(page, forForm({ 'system-setups': { systemSetups: [] }, certificates: { certificates } }));
  await page.goto(dev.info.url + '/?fixture=standalone#certificates');
  await there(page, 'Reserved for SCEP registration');
  await looks(page, capture, 'inventory');
  await page.click('#main a[href="#secure"]');
  await there(page, 'Create a certificate without a system');
  await looks(page, capture, 'standalone');
  await page.click('#main a[href="#certificates/new"]');
  await there(page, 'Create certificate', '#certificate-form');
}));

test('an AD CS order says what waits and gives the verified cause before cleanup', () => runConsoleWalk('first-order', async ({ page, dev, capture }) => {
  const request = { jobId: 'order', state: 'submitting', startedAt: later(-1) };
  const job = { id: 'order', kind: 'issue', subjectId: 'reg', state: 'queued', createdAt: later(-1), nextRunAt: later(1) };
  const reg = certificate('reg', { registrationOnly: true, keyDeliveryRestricted: true, state: 'not_issued', currentVersion: 0,
    versions: [], notAfter: null, issuedAt: null, next: { kind: 'attempt', at: later(1) }, status: { level: 'amber', code: 'ca_decides' },
    latestIssueJob: job, adcsRequest: request });
  const answers = forForm({ 'certificates/reg': reg });
  await serve(page, answers);
  const show = async (text) => {
    await page.goto(dev.info.url + '/?fixture=' + request.state + job.state + '#certificates/reg');
    await there(page, text, '.certificate-next');
    return page.eval("document.querySelector('.certificate-next').innerText.replace(/\\s+/g, ' ')");
  };
  assert.match(await show('Waiting for a Windows agent'), /Request started .+VERNIMP asks again/);
  Object.assign(request, { state: 'pending', requestId: 74 });
  assert.match(await show('approve request 74'), /Request started .+VERNIMP asks again/);
  await looks(page, capture, 'waiting');
  job.state = 'needs_attention';
  assert.doesNotMatch(await show('retry the order'), /asks again/);
  Object.assign(request, { state: 'failed', disposition: 'adcs_invalid_certificate' });
  Object.assign(job, { state: 'failed', error: `terminal: The AD CS certificate chains to another root, "Other CA" (SHA-256 ${'a'.repeat(64)}). The profile trusts "Office" (SHA-256 ${'b'.repeat(64)}). Revoke the certificate for CA request 74. It is still valid at the CA. Find it under Issued Certificates in Certification Authority. VERNIMP does not revoke it. Update the AD CS profile to resume automatic renewal, or use Force renew to start one new request.`,
    cause: { code: request.disposition, summary: 'The certificate failed verification.' } });
  assert.match(await show('Issued Certificates'), /"Other CA" .*"Office" .*Revoke .*request 74.*Issued Certificates/);
  const profileLink = '.certificate-next a[href="#settings/ca/adcs/office"]';
  assert.ok(await has(page, profileLink));
  assert.deepEqual(await page.eval("[...document.querySelectorAll('.certificate-next .fingerprint')].map(e => e.title)"), ['a'.repeat(64), 'b'.repeat(64)]);
  assert.match(await main(page), /AD CS issued the certificate, but VERNIMP withheld it/);
  assert.doesNotMatch(await main(page), /terminal: |No certificate has been issued yet|tries again by itself/);
  await looks(page, capture, 'withheld');
  answers.session.user.role = 'viewer';
  await page.goto(dev.info.url + '/?fixture=withheld-viewer#certificates/reg');
  await there(page, 'Issued Certificates', '.certificate-next');
  assert.ok(!await has(page, profileLink));
}));

const NEW = 'SCEP registration ' + NAME;
/** The browser with an open profile form whose CA is Office CA. The answers can change on the way. */
const forForm = (more = {}) => ({ ...base(), certificates: { certificates: [] }, 'ca-profiles': { caProfiles: [office('production'), { ...office('production'), id: 'other', name: 'Other CA', adcs: { ...adcs, caConfig: 'other.example.test\\Other CA' } }] },
  'scep-profiles': { profiles: [], estAvailable: true }, 'hosts/one/adcs-directory': directory, 'ca-profiles/office/registration-certificates': { certificates: [] }, 'certificate-templates': { templates: [] }, ...more });
const created = (sent) => ({ match: (url, m) => m === 'POST' && path(url) === 'certificates' && sent.push('certificate'), fulfill: { code: 201, body: { id: 'reg', name: NEW } } });
const value = (page, name, form = '#scep-profile') => page.eval(`document.querySelector('${form} [name=${name}]')?.value`);
const hint = (page, form = '#scep-profile') => page.eval(`document.querySelector('${form} [data-field=registrationCertificateId] .hint').textContent.replace(/\\s+/g, ' ').trim()`);
/** With the keyboard alone: the button follows the field. */
async function toCertificateForm(page) {
  await page.eval(`document.querySelector('#modal [name=registrationCertificateId]').focus()`);
  await page.key('Tab', 9);
  await focused(page, '[data-registration-add]');
  await enter(page);
  await page.wait(`!!document.querySelector('#certificate-form [name=caProfileId]')`, 'the certificate form');
  await focused(page, '#certificate-form *');
}
const back = (page, form = '#scep-profile') => page.wait(`document.querySelector('${form} [name=registrationCertificateId]') === document.activeElement && !document.querySelector('${form}').closest('[inert]')`, 'the profile form with the focus on the field');
const stored = (page) => page.eval('JSON.stringify([Object.keys(localStorage), Object.keys(sessionStorage), JSON.stringify([{ ...localStorage }, { ...sessionStorage }]).includes("Laptops")])');

test('the profile form keeps what was typed while a registration certificate is added', () => runConsoleWalk('registration-way', async ({ page, dev, capture }) => {
  const reg = certificate('reg', { name: NEW, registrationOnly: true, currentVersion: 0, versions: [], actions: { issue: { allowed: true } } });
  const answers = forForm({ 'certificates/reg': reg }), sent = [];
  await page.size(1280, 900);
  await serve(page, answers, [created(sent),
    { match: (url, m) => m === 'POST' && path(url) === 'approvals/preview', fulfill: { body: { required: 'none', production: false } } },
    { match: (url, m) => m === 'POST' && path(url) === 'certificates/reg/issue' && sent.push('issue'), fulfill: { code: 202, body: { id: 'order' } } },
    { match: (url, m) => m === 'POST' && path(url) === 'scep-profiles' && sent.push('profile'), fulfill: { code: 201, body: { id: 'scp1', name: 'Laptops' } } }]);
  await page.goto(dev.info.url + '/?fixture=way#settings/scep/new');
  await page.wait(`!!document.querySelector('#scep-profile [name=caId]')`, 'the form');
  const before = await stored(page);
  await page.fill('#scep-profile [name=caId]', 'office');
  await there(page, 'This CA has issued none that fits. Add one, issue it, and choose it here then.', '#scep-profile');
  await there(page, 'approves it and chooses for how long, 90 days by default', '#scep-profile');
  await page.fill('#scep-profile [name=name]', 'Laptops');
  await page.fill('#scep-profile [name=dns]', '*.example.test');
  await page.wait(`!!document.querySelector('.adcs-templates input')`, 'the templates');
  await page.click('.adcs-templates input');
  await looks(page, capture, 'form', '#scep-profile [data-registration-add]');
  const typed = async () => [await value(page, 'name'), await value(page, 'caId'), await value(page, 'dns'), await value(page, 'registrationCertificateId'), await page.eval(`document.querySelector('.adcs-templates input').checked`)];

  for (const width of [1280, 390]) {
    await page.size(width, 900);
    for (const way of ['Escape', 'Back', 'Cancel']) {
      await toCertificateForm(page);
      if (way === 'Escape') await page.key('Escape', 27);
      else if (way === 'Back') await page.eval('history.back()');
      else { await page.eval(`document.querySelector('#certificate-form-cancel').focus()`); await enter(page); }
      await back(page);
      assert.deepEqual(await typed(), ['Laptops', 'office', '*.example.test', '', true], `${way} at ${width}`);
      assert.equal(await page.eval('location.hash'), '#settings/scep/new');
    }
  }
  await page.size(1280, 900);
  assert.deepEqual(await mainButton(page, 'scep-profile-submit'), [true, true]);

  await toCertificateForm(page);
  await there(page, 'The devices of this SCEP profile will enroll with it.', '#modal');
  assert.deepEqual([await value(page, 'caProfileId', '#certificate-form'), await value(page, 'name', '#certificate-form'), await page.eval(`document.querySelector('#certificate-form [data-field=names]').querySelector('textarea, input').value`)], ['office', NEW, NAME]);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#certificate-form [name=caProfileId] option')].map((o) => o.value).filter(Boolean)`), ['office'], 'only the CA of the profile');
  assert.ok(await page.eval(`[...document.querySelectorAll('#certificate-form [name=keyPolicy] option')].map((o) => o.value).filter(Boolean).every((v) => v.startsWith('rsa'))`), 'only RSA keys');
  assert.deepEqual(await mainButton(page, 'certificate-form-submit'), [true, true]);
  await looks(page, capture, 'certificate');
  // Leaving for another page asks about both forms, as everywhere, and staying keeps them.
  await open(page, '#systems');
  await page.wait(`document.querySelector('.editor-discard:not([hidden])') && document.querySelector('#scep-profile')`, 'the question about the profile form');
  await page.click('[data-keep-editing]');
  assert.deepEqual(await typed(), ['Laptops', 'office', '*.example.test', '', true]);

  await toCertificateForm(page);
  await page.click('#certificate-form-submit');
  await back(page);
  assert.match(await hint(page), new RegExp(`^${NEW} has not been issued yet`));
  assert.deepEqual(await typed(), ['Laptops', 'office', '*.example.test', '', true]);
  await looks(page, capture, 'not-issued', '#scep-profile [name=registrationCertificateId]');
  assert.deepEqual(sent, ['certificate'], 'the profile is not saved by itself');
  const posted = (endpoint) => JSON.parse(page.requests.find((r) => r.method === 'POST' && path(r.url) === endpoint).body);
  assert.equal(posted('certificates').registrationOnly, true);
  assert.ok(page.requests.some((r) => path(r.url) === 'certificates/reg' && new URL(r.url).searchParams.get('include') === 'destinations'), 'check the latest order before offering Issue');
  const order = async () => {
    await page.click('[data-registration-check]');
    await page.wait(`!!document.querySelector('#action-submit:not([disabled])')`, 'explicit issuance');
    await there(page, 'private key stay in VERNIMP', '#modal');
  };
  await order();
  await page.click('#action-cancel');
  await back(page);
  assert.deepEqual(sent, ['certificate']);
  await order();
  assert.equal(posted('approvals/preview').certificateId, 'reg');
  Object.assign(reg, { latestIssueJob: { id: 'order', state: 'queued' }, adcsRequest: { state: 'pending', requestId: 74 } });
  await page.click('#action-submit');
  await back(page);
  await there(page, 'waiting for approval at the CA (request 74)', '#scep-profile');
  assert.deepEqual(sent, ['certificate', 'issue']);
  reg.currentVersion = 1;
  answers['ca-profiles/office/registration-certificates'].certificates = [{ id: 'reg', name: NEW, expiresAt: later(300) }];
  await page.click('[data-registration-check]');
  await back(page);
  assert.deepEqual(await typed(), ['Laptops', 'office', '*.example.test', 'reg', true]);
  await looks(page, capture, 'selected', '#scep-profile [name=registrationCertificateId]');
  assert.equal(await stored(page), before, 'nothing about the profile is stored');
  await page.click('#scep-profile-submit');
  await page.wait(`!document.querySelector('#scep-profile')`, 'the profile saved');
  assert.deepEqual(sent, ['certificate', 'issue', 'profile']);
  assert.equal(posted('scep-profiles').registrationCertificateId, 'reg');
  assert.equal(await stored(page), before);
}));

test('only exactly the new certificate is chosen, and the form says why another one is not', () => runConsoleWalk('registration-choice', async ({ page, dev, capture }) => {
  const other = { id: 'console', name: 'Console', expiresAt: later(300) }, own = { id: 'reg', name: NEW, expiresAt: later(300) };
  const answers = forForm({ 'certificates/reg': {} }), sent = [];
  const list = answers['ca-profiles/office/registration-certificates'], issued = certificate('reg', { name: NEW });
  let gone = false;
  await page.size(1280, 900);
  await serve(page, answers, [created(sent), { match: (url, m) => gone && m === 'GET' && path(url) === 'certificates/reg', fulfill: { code: 404, body: { error: 'not found' } } }]);
  for (const [name, item, found, chosen, says] of [
    ['right', issued, [own], 'reg', /^Windows and Microsoft Intune need/],
    ['pending', { ...issued, currentVersion: 0 }, [], '', /has not been issued yet/],
    ['archived', { ...issued, archived: true }, [], '', /is archived\. Choose another certificate/],
    ['gone', null, [], '', /does not exist any more/],
    ['unusable', issued, [{ ...own, problem: 'usage', message: 'its key usage does not allow key encipherment' }], '', /cannot be used, because its key usage does not allow key encipherment\./],
    ['unlisted', issued, [], '', /cannot be used for this profile\./],
    ['delivered', issued, [{ ...own, delivered: true }], '', /set up for another system, so its key may be there too/],
  ]) for (const kept of ['', 'console']) {
    list.certificates = [other];
    await page.goto(`${dev.info.url}/?fixture=${name}${kept}#settings/scep/new`);
    await page.wait(`!!document.querySelector('#scep-profile [name=caId]')`, 'the form');
    await page.fill('#scep-profile [name=caId]', 'office');
    await page.wait(`document.querySelector('#scep-profile [name=registrationCertificateId]')?.value === 'console'`, 'the only one that fits in a fresh form');
    await page.fill('#scep-profile [name=registrationCertificateId]', kept);
    await toCertificateForm(page);
    list.certificates = [other, ...found];
    gone = !item;
    if (item) answers['certificates/reg'] = item;
    await page.click('#certificate-form-submit');
    await back(page);
    assert.equal(await value(page, 'registrationCertificateId'), chosen || kept, `${name}, before: ${kept || 'none'}`);
    assert.match(await hint(page), says, name);
    if (name !== 'delivered' || kept) continue;
    // Whoever chooses it anyway reads what that means in full, below the field.
    await looks(page, capture, 'delivered', '#scep-profile [name=registrationCertificateId]');
    const warned = `document.querySelector('#scep-profile [data-field=registrationDelivered]')?.offsetHeight > 0`;
    assert.equal(await page.eval(warned), false);
    await page.fill('#scep-profile [name=registrationCertificateId]', 'reg');
    await page.wait(warned, 'the warning');
    await looks(page, capture, 'delivered-chosen', '#scep-profile [name=registrationCertificateId]');
  }
}));

test('an existing profile only chooses among the certificates that are there', () => runConsoleWalk('registration-existing', async ({ page, dev }) => {
  const profile = { ...LAPTOPS, caId: 'office', environment: 'production', enabled: true, status: 'active', authorization: 'one_time', template: 'DeviceAuth', dnsProfileIds: [],
    names: { dns: ['*.example.test'], commonNames: [], ipRanges: [], emailDomains: [], upnSuffixes: [], uriPrefixes: [], subject: {} }, keyTypes: ['rsa-2048'], keyUsages: ['digital_signature'], extendedKeyUsages: ['client_auth'],
    validityDays: 90, allowRenewal: true, renewalDays: 18, maxPerHour: 60, allowHttp: false, pending: 0, url: 'https://pki.example.test/scep/scp1', caFingerprint: 'AB:CD' };
  const answers = forForm({ 'scep-profiles/scp1': profile, 'scep-profiles/scp1/requests': { requests: [] }, 'scep-profiles/scp1/challenges': { challenges: [] } });
  const form = '#scep-profile-edit', list = answers['ca-profiles/office/registration-certificates'];
  await page.size(1280, 900);
  await serve(page, answers, [{ match: (url, m) => m === 'PUT' && path(url) === 'scep-profiles/scp1', fulfill: { body: profile } }]);
  const start = async (fixture, certificates) => {
    list.certificates = certificates;
    await page.goto(`${dev.info.url}/?fixture=${fixture}#settings/scep/scp1`);
    await page.wait(`!!document.querySelector('[data-action="edit-scep-profile"]')`, 'the page of the profile');
    await page.eval(`(() => { const send = window.fetch; window.fetch = (url, options) => { if (options?.method === 'PUT') window.SENT = options.body; return send(url, options); }; })()`);
    await page.click('[data-action="edit-scep-profile"]');
    await page.wait(`!!document.querySelector('${form} .adcs-templates input')`, 'the form');
    assert.equal(await page.eval(`!!document.querySelector('${form} [data-registration-add]')`), false, 'no way out of the form');
    assert.equal(await value(page, 'registrationCertificateId', form), '', 'nothing is chosen by itself');
  };
  await start('none', []);
  await there(page, 'This CA has issued none that fits. Create one on the Certificates page, issue it, and choose it here then.', form);
  await start('one', [{ id: 'reg', name: NEW, expiresAt: later(300) }]);
  await page.fill(form + ' [name=registrationCertificateId]', 'reg');
  await page.click(form + '-submit');
  await page.wait('!!window.SENT', 'the saved profile');
  assert.equal(JSON.parse(await page.eval('window.SENT')).registrationCertificateId, 'reg');
}));

test('a grant says when it ends, and a CA form asks no computer that takes no requests', () => runConsoleWalk('registration-notes', async ({ page, dev, capture }) => {
  const profile = { ...LAPTOPS, caId: 'office', environment: 'production', enabled: true, status: 'active', grantId: 'g', grantState: 'active', grantExpiresAt: later(9.5), authorization: 'one_time', template: 'DeviceAuth',
    names: { dns: ['*.example.test'], commonNames: [], ipRanges: [], emailDomains: [], upnSuffixes: [], uriPrefixes: [], subject: {} }, keyTypes: ['rsa-2048'], keyUsages: ['digital_signature'], extendedKeyUsages: ['client_auth'],
    validityDays: 90, allowRenewal: true, renewalDays: 18, maxPerHour: 60, allowHttp: false, pending: 0, url: 'https://pki.example.test/scep/scp1', caFingerprint: 'AB:CD' };
  const refusal = 'each AD CS trust anchor must be a self-signed CA certificate';
  const answers = { ...base(), 'ca-profiles': { caProfiles: [office('production')] }, 'scep-profiles': { profiles: [profile] }, 'scep-profiles/scp1': profile, 'scep-profiles/scp1/requests': { requests: [] }, 'scep-profiles/scp1/challenges': { challenges: [] },
    hosts: { hosts: [{ id: 'one', hostname: 'one.example.test', state: 'active', mode: 'deliver', agent_version: '1', connection_profile_id: 'p', not_after: later(300), environment: 'lab', os: 'windows', adcs_permission: 'off', last_seen: at }] }, 'hosts/one/adcs-directory': { supported: true, permission: 'off' } };
  const asked = [];
  await page.size(1280, 900);
  await serve(page, answers, [{ match: (url, m) => m === 'POST' && path(url).endsWith('adcs-directory') && asked.push(url), fulfill: { code: 202, body: {} } },
    { match: (url, m) => m === 'POST' && path(url) === 'ca-profiles/adcs', fulfill: { code: 400, body: { error: refusal } } }]);
  await page.goto(dev.info.url + '/?fixture=notes#settings/scep/scp1');
  await there(page, 'The production grant ends in 9 days.', 'section:has(> #panel-production-grant), section:has(#panel-production-grant)');
  await looks(page, capture, 'grant-ends');
  await page.eval(`[...document.querySelectorAll('#main .notice button')].find((b) => b.textContent.trim() === 'Extend…').focus()`);
  await enter(page);
  await there(page, 'Extend enrollment for Laptops', '#modal');
  await there(page, 'The new one replaces it and counts from the approval.', '#modal');
  assert.deepEqual(await mainButton(page, 'scep-grant-submit'), [true, true]);
  await looks(page, capture, 'grant-extend');
  await page.key('Escape', 27);
  await focused(page, '[data-action="grant-scep-profile"]');
  await open(page, '#settings/scep');
  await there(page, 'Grant ends in 9 days');
  await looks(page, capture, 'grant-list');
  await open(page, '#settings/ca/adcs/new');
  await page.wait(`!!document.querySelector('#adcs-form')`, 'the AD CS form');
  await there(page, 'Certificate requests are not allowed on one.example.test yet.', '#adcs-form');
  assert.match(await page.text('#adcs-form [data-field="issuerRootsPem"] .hint'), /self-signed|root/i);
  await looks(page, capture, 'adcs-form', '#adcs-form [data-field="issuerRootsPem"]');
  assert.deepEqual(asked, []);

  // What the server refuses about the root stands at its field.
  for (const [field, text] of [['name', 'Office CA'], ['environment', 'lab'], ['allowedSuffixes', 'example.test'], ['issuerRootsPem', 'not a root']]) await page.fill(`#adcs-form [name=${field}]`, text);
  await page.fill('#adcs-form [data-adcs-part=caConfig]', adcs.caConfig);
  await page.fill('#adcs-form [data-adcs-part=template]', 'WebServer');
  await page.click('#adcs-form-submit');
  await there(page, 'trust anchor', '#adcs-form [data-field="issuerRootsPem"] .field-error');
  await looks(page, capture, 'adcs-refused', '#adcs-form [data-field="issuerRootsPem"]');
}));

test('the sample offers no button to a page that it does not have', () => runConsoleWalk('registration-sample', async ({ page, dev }) => {
  await page.goto(dev.info.url + '/?sample#settings/acme');
  await page.wait(`document.querySelector('#main h1') && !document.querySelector('#main .spinner')`, 'the ACME page');
  assert.equal(await has(page, 'a[href="#settings/acme/new"]'), false);
  await open(page, '#secure');
  await there(page, 'Not part of the sample');
  assert.equal(await has(page, '#main button, #main a.button'), true, 'a way out');
}));
