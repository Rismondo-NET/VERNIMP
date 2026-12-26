// The registration certificate of a SCEP profile in a browser: what the console offers for it, the way from the form
// of the profile to a new one and back, and what the pages around it say. All answers of the server are invented.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

const at = '2026-12-11T09:00:00Z';
const later = (days) => new Date(Date.parse(at) + days * 864e5).toISOString();
const NAME = 'pki.example.test';
const path = (url) => new URL(url).pathname.replace('/api/v1/', '');

const base = (role = 'admin') => ({
  health: { status: 'ok', bootstrapRequired: false }, session: { user: { id: 'u', name: 'Person', role, source: 'local' }, version: 'test', serverTime: at },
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
  const answers = { ...base(), certificates: { certificates: [used, ordinary] }, 'certificates/Devices': used, 'certificates/Console': ordinary };
  await page.size(1280, 900);
  await serve(page, answers);
  await page.goto(dev.info.url + '/?fixture=pair#certificates');
  await there(page, 'Used by SCEP profile Laptops');
  const offers = () => page.eval(`[...document.querySelectorAll('#main a')].filter((a) => a.textContent.startsWith('Set up console HTTPS')).map((a) => a.closest('tr').querySelector('strong').textContent)`);
  assert.deepEqual(await offers(), ['Console']);
  assert.equal(await has(page, '#main a[href="#settings/scep/scp1"]'), true);
  await looks(page, capture, 'registration-list');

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
  const answers = forForm({ 'certificates/reg': certificate('reg', { name: NEW, currentVersion: 0, versions: [] }) }), sent = [];
  await page.size(1280, 900);
  await serve(page, answers, [created(sent), { match: (url, m) => m === 'POST' && path(url) === 'scep-profiles' && sent.push('profile'), fulfill: { code: 201, body: { id: 'scp1', name: 'Laptops' } } }]);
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
  assert.match(await hint(page), new RegExp(`^${NEW} has not been issued yet\\. Save the profile, issue the certificate on its page and choose it here later\\.`));
  assert.deepEqual(await typed(), ['Laptops', 'office', '*.example.test', '', true]);
  await looks(page, capture, 'not-issued', '#scep-profile [name=registrationCertificateId]');
  assert.deepEqual(sent, ['certificate'], 'the profile is not saved by itself');
  assert.equal(await stored(page), before, 'nothing about the profile is stored');
  await page.click('#scep-profile-submit');
  await page.wait(`!document.querySelector('#scep-profile')`, 'the profile saved');
  assert.deepEqual(sent, ['certificate', 'profile']);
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
