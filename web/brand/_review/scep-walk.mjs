// Review tool: walks the SCEP and EST pages against the real development server in headless Edge.
//
//   VERNIMP_CHECK_SHOTS=<folder> node scep-walk.mjs
//
// The enrollment history is filled by an interception rule, because the walk has no SCEP client. The
// protocol itself is covered by the Go tests. Only the processes started here are stopped.
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { startDevServer } from './devserver.mjs';
import { launch } from './browser.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..', '..', '..');
const shots = process.env.VERNIMP_CHECK_SHOTS || join(here, 'screens');
const go = [join(root, '.tools', 'go', 'bin', 'go.exe')].find(existsSync) || 'go';
const outDir = mkdtempSync(join(process.env.VERNIMP_CHECK_PROFILES || tmpdir(), 'vernimp-scep-walk-'));
const ADMIN = { username: 'admin', password: 'correct-horse-battery-1' };
let failures = 0;
const check = (name, ok, detail = '') => { if (!ok) failures++; console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${ok ? '' : ': ' + String(detail).slice(0, 300)}`); };

let dev;
let browser;
try {
  dev = await startDevServer({ root, outDir, go });
  browser = await launch({ spki: dev.info.tlsSpkiSha256, shots, profileRoot: outDir });
  const api = dev.client();
  const must = async (method, path, body) => {
    const r = await api.call(method, path, body);
    if (r.status >= 300) throw new Error(`${path} answered ${r.status}: ${JSON.stringify(r.body)}`);
    return r.body;
  };
  await must('POST', '/api/v1/bootstrap', { token: dev.info.bootstrapToken, ...ADMIN });
  await must('POST', '/api/v1/session', ADMIN);
  await must('POST', '/api/v1/issuing-cas', { name: 'Device issuing CA', environment: 'lab' });
  const { ca, dns, dnsProviderId, zone } = dev.info;
  await must('POST', '/api/v1/ca-profiles', { name: 'Example public CA', directoryUrl: ca.directoryUrl, environment: 'lab', tlsRootsPem: ca.tlsRootsPem, issuerRootsPem: ca.issuerRootsPem, allowLoopback: true });
  await must('POST', '/api/v1/dns-profiles', { name: 'Example DNS', provider: dnsProviderId, environment: 'lab', zones: [zone], allowLoopback: true, credential: { management_url: dns.managementUrl, dns_address: dns.dnsAddress } });

  const page = await browser.newPage({ scheme: 'light' });
  await page.goto(dev.info.url + '/');
  await page.wait("document.querySelector('#sign-in-form') && !document.querySelector('#sign-in-form').closest('[hidden]')", 'the sign-in form');
  await page.fill('#sign-in-form [name=username]', ADMIN.username);
  await page.fill('#sign-in-form [name=password]', ADMIN.password);
  await page.click('#sign-in-form button[type=submit]');
  await page.wait("!document.querySelector('#shell').hidden", 'the console');
  const both = async (name) => {
    for (const [scheme, width] of [['light', 1280], ['dark', 1280], ['light', 390]]) {
      await page.size(width, 900);
      await page.scheme(scheme);
      await page.shot(`${name}-${scheme}-${width}`);
      check(`${name} ${width}: nothing overflows sideways`, await page.eval('document.documentElement.scrollWidth <= window.innerWidth'), await page.eval('document.documentElement.scrollWidth'));
    }
    await page.size(1280, 900);
    await page.scheme('light');
  };

  await page.eval("location.hash = 'settings/scep'");
  await page.wait("/No profiles/.test(document.querySelector('#main').textContent)", 'the empty list');
  await both('scep-empty');
  check('list: nothing about failures before there is a profile', !/early failures/.test(await page.text('#main')));
  await page.clickText('New profile', '#main');
  await page.wait("document.querySelector('#modal a[href=\"#settings/scep/new\"]')", 'the choice of the device');
  await both('scep-choose');
  await page.click('#modal a[href="#settings/scep/new"]');
  await page.wait("document.querySelector('#scep-profile')", 'the profile form');
  await both('scep-new');
  const namesError = () => page.eval("[document.querySelector('#scep-profile-dns').getAttribute('aria-invalid'), document.querySelector('[data-field=dns]').classList.contains('has-error')].join()");
  await page.eval("document.querySelector('#scep-profile-dns').focus(); document.querySelector('#scep-profile-commonNames').focus()");
  check('form: leaving the first empty list says that a name is needed', (await namesError()) === 'true,true', await namesError());
  await page.fill('#scep-profile-commonNames', 'Device-*');
  check('form: a name in another list answers that at once', (await namesError()) !== 'true,true' && !/true/.test(await namesError()), await namesError());
  await page.shot('scep-new-name-in-second-list');
  await page.fill('#scep-profile-commonNames', '');
  await page.click('#scep-profile-submit');
  check('form: an empty form names the missing fields', /attention/.test(await page.text('#scep-profile-error')));
  await page.fill('#scep-profile-name', 'Office printers');
  await page.eval("(()=>{const s=document.querySelector('#scep-profile-caId'); s.value=[...s.options].find(o=>/Device issuing CA/.test(o.text)).value; s.dispatchEvent(new Event('change',{bubbles:true}))})()");
  await page.fill('#scep-profile-dns', '*.printers.example.test');
  await page.click('#scep-profile-submit');
  await page.wait("/#settings\\/scep\\/.+/.test(location.hash) && !location.hash.endsWith('new') && /SCEP URL/.test(document.querySelector('#main').textContent)", 'the profile page', 8000);
  const id = (await page.eval('location.hash')).split('/').at(-1);
  await both('scep-profile');
  await page.click('[data-action=new-scep-challenge]');
  await page.fill('#scep-challenge-names', 'printer01.printers.example.test');
  await page.shot('scep-challenge-form', { viewport: true });
  await page.click('#scep-challenge-submit');
  await page.wait("document.querySelector('#scep-challenge-value')?.textContent", 'the challenge');
  const secret = await page.text('#scep-challenge-value');
  await page.shot('scep-challenge-shown', { viewport: true });
  await page.click('#close-scep-challenge');
  await page.wait("/printer01/.test(document.querySelector('#main').textContent)", 'the list of challenges');
  check('challenge: it is gone from the page after Done', !(await page.eval('document.documentElement.outerHTML')).includes(secret) && secret.length > 10);

  await page.click('[data-action=edit-scep-profile]');
  await page.wait("document.querySelector('#scep-profile-edit')", 'the edit form');
  await page.check('#scep-profile-edit-authorization-static');
  await page.fill('#scep-profile-edit-subject', 'O=Example');
  await page.shot('scep-edit', { viewport: true });
  await page.click('#scep-profile-edit-submit');
  await page.wait("document.querySelector('#scep-challenge-value')?.textContent", 'the shared challenge');
  await page.click('#close-scep-challenge');
  await page.wait("/Replace challenge/.test(document.querySelector('#main').textContent)", 'the shared challenge panel');
  const saved = await must('GET', '/api/v1/scep-profiles/' + id);
  check('edit: the server holds the new policy', saved.authorization === 'static' && saved.names.subject.O[0] === 'Example' && saved.validityDays > 0, JSON.stringify(saved));

  const row = { id: 'q', transactionId: 't', renewal: false, names: ['printer01.printers.example.test'], identity: { sans: [] }, subject: [{ type: 'CN', value: 'printer01.printers.example.test' }],
    keyType: 'rsa-2048', keySha256: '9f2c'.repeat(16), revoked: false, createdAt: '2026-12-22T08:00:00Z', updatedAt: '2026-12-22T08:00:00Z' };
  await page.rules([{ match: (url) => url.endsWith('/requests'), fulfill: { body: { requests: [
    { ...row, state: 'pending' },
    { ...row, id: 'q2', state: 'issued', certificateId: 'crt', versionId: 'ver', notAfter: '2027-03-22T08:00:00Z', renewal: true },
    { ...row, id: 'q3', state: 'refused', cause: 'name', message: 'A requested name is not allowed by this profile.' },
    { ...row, id: 'q4', state: 'denied', message: 'An administrator denied the request.', decidedBy: 'admin' },
  ] } } }]);
  await page.eval("location.hash = 'settings/scep'");
  await page.wait("/Office printers/.test(document.querySelector('#main').textContent)", 'the list');
  await both('scep-list');
  await page.eval(`location.hash = 'settings/scep/${id}'`);
  await page.wait("document.querySelector('[data-action=approve-scep-request]')", 'the history');
  await page.eval("document.querySelectorAll('details').forEach(d => d.open = true)");
  await both('scep-history');
  await page.click('[data-action=approve-scep-request]');
  await page.shot('scep-approve', { viewport: true });
  await page.click('#scep-decision-cancel');
  await page.rules([]);

  const choose = (name) => page.eval(`(()=>{const s=document.querySelector('#scep-profile-caId'); s.value=[...s.options].find(o=>o.text.includes('${name}')).value; s.dispatchEvent(new Event('change',{bubbles:true}))})()`);
  const created = "/#settings\\/scep\\/.+/.test(location.hash) && !location.hash.endsWith('new') && /SCEP URL/.test(document.querySelector('#main').textContent)";
  await page.eval("location.hash = 'settings/scep/new'");
  await page.wait("document.querySelector('#scep-profile-caId')", 'the profile form');
  await choose('Example public CA');
  await page.wait("/does not issue/.test(document.querySelector('#scep-profile').textContent)", 'the limits of a public CA');
  await both('scep-new-public');
  await page.fill('#scep-profile-name', 'Edge devices');
  await page.fill('#scep-profile-dns', '*.' + zone);
  await page.click('#scep-profile-submit');
  await page.wait(created, 'the profile of the public CA', 8000);
  await both('scep-profile-public');

  // The walk has no Windows agent, so the answers for the AD CS CA and its profile are intercepted.
  const authorities = await must('GET', '/api/v1/ca-profiles');
  const adcs = { ...authorities.caProfiles[0], id: 'ca_adcs', name: 'Office CA', source: 'adcs-agent', environment: 'production', adcs: { hostId: 'h', hostIds: ['h'], agents: [{ id: 'h', name: 'enroll01.example.test' }], caConfig: 'ca01.example.test\\Office CA', template: 'WebServer', allowedNames: [], allowedSuffixes: [], renewalDays: 0 } };
  const devices = { ...saved, id: 'scp_adcs', name: 'Notebooks', caId: adcs.id, issuer: 'adcs', template: 'DeviceAuthentication', environment: 'production', authorization: 'one_time', extendedKeyUsages: ['client_auth'], validityDays: 0, renewalDays: 30, status: 'grant_needed', grantId: 'apr', grantState: 'scope_changed' };
  const registration = { id: 'crt_registration', name: 'pki.example.test', expiresAt: '2027-12-01T08:00:00Z' };
  Object.assign(devices, { registrationCertificateId: registration.id, registrationCertificate: registration, caFingerprintOf: 'issuing_ca', caThumbprint: '5d1e'.repeat(10) });
  await page.rules([
    { match: (url) => url.endsWith('/ca_adcs/registration-certificates'), fulfill: { body: { certificates: [registration] } } },
    { match: (url) => url.endsWith('/ca-profiles'), fulfill: { body: { ...authorities, caProfiles: [...authorities.caProfiles, adcs] } } },
    { match: (url) => url.endsWith('/hosts/h/adcs-directory'), fulfill: { body: { supported: false } } },
    { match: (url) => url.endsWith('/scep-profiles/scp_adcs'), fulfill: { body: devices } },
    { match: (url) => url.endsWith('/scp_adcs/challenges'), fulfill: { body: { challenges: [] } } },
    { match: (url) => url.endsWith('/scp_adcs/requests'), fulfill: { body: { requests: [
      { ...row, state: 'issuing', certificateId: 'crt1', adcsRequestId: 73, caMessage: 'Taken Under Submission' },
      { ...row, id: 'q2', state: 'issued', certificateId: 'crt2', versionId: 'ver', notAfter: '2027-03-22T08:00:00Z', adcsRequestId: 72 },
      { ...row, id: 'q3', state: 'refused', certificateId: 'crt3', adcsRequestId: 71, caMessage: 'Denied by Policy Module', message: 'The CA denied the request.' },
    ] } } },
  ]);
  await page.eval("location.hash = 'settings/scep/new'");
  await page.wait("document.querySelector('#scep-profile-caId')", 'the profile form');
  check('AD CS: the first CA asks for no template', !(await page.eval("!!document.querySelector('#scep-profile-template')")));
  await choose('Office CA');
  await page.wait("document.querySelector('#scep-profile-template')", 'the template field');
  check('AD CS: the only fitting registration certificate is chosen', (await page.eval("document.querySelector('#scep-profile-registrationCertificateId').value")) === registration.id);
  await page.fill('#scep-profile-template-name', 'Device Authentication');
  await page.eval("(()=>{const c=[...document.querySelectorAll('#scep-profile input')].find(i=>i.value==='client_auth'); if(!c.checked) c.click()})()");
  await page.wait("/KB5014754/.test(document.querySelector('#scep-profile').innerText)", 'the note about client authentication');
  await both('scep-new-adcs');
  await page.click('#scep-profile-submit');
  check('AD CS: a display name is refused', /not the display name/.test(await page.text('#scep-profile')));
  await page.click('#close-modal');
  await page.click('[data-discard-edits]');
  await page.eval("location.hash = 'settings/scep/scp_adcs'");
  await page.wait("/AD CS request 73/.test(document.querySelector('#main').textContent)", 'the AD CS profile');
  await page.eval("document.querySelectorAll('details').forEach(d => d.open = true)");
  await both('scep-profile-adcs');
  await page.click('[data-action=record-scep-revocation]');
  await page.shot('scep-adcs-revoked', { viewport: true });
  await page.click('#scep-decision-cancel');

  // The profile after a wrong certificate, and the page of a certificate that a device got in two versions.
  const held = (n) => ({ adcsRequestId: n, names: [`laptop${n}.example.test`], certificateId: 'crt3' });
  const version = (number, requestId, revoked) => ({ id: 'v' + number, number, issuedAt: '2026-12-01T08:00:00Z', notBefore: '2026-12-01T08:00:00Z', notAfter: '2027-11-01T08:00:00Z', serial: '61000000' + number, fingerprint: String(number).repeat(64),
    adcsDevice: { profileId: 'scp_adcs', id: 'q' + number, requestId, revoked } });
  const enrolled = { id: 'crt2', name: 'laptop.example.test', names: ['laptop.example.test'], source: 'scep', scepProfileId: 'scp_adcs', environment: 'production', caProfile: adcs.name, caProfileId: adcs.id, state: 'valid', notAfter: '2027-11-01T08:00:00Z',
    currentVersion: 2, dnsProfiles: [], totalBindings: 0, versions: [version(2, 91, false), version(1, 72, true)], deployments: [], destinations: [], latestIssueJob: null, actions: {},
    adcsRequest: { state: 'issued', requestId: 91, jobId: 'job', device: true, hostId: 'h', hostName: 'enroll01.example.test' } };
  await page.rules([
    { match: (url) => url.endsWith('/ca_adcs/registration-certificates'), fulfill: { body: { certificates: [registration] } } },
    { match: (url) => url.endsWith('/ca-profiles'), fulfill: { body: { ...authorities, caProfiles: [...authorities.caProfiles, adcs] } } },
    { match: (url) => url.endsWith('/scep-profiles/scp_adcs'), fulfill: { body: { ...devices, status: 'stopped', grantState: 'active', stopped: { at: '2026-12-22T08:00:00Z', certificates: [held(104), held(105)] } } } },
    { match: (url) => url.endsWith('/scp_adcs/challenges'), fulfill: { body: { challenges: [] } } },
    { match: (url) => url.endsWith('/scp_adcs/requests'), fulfill: { body: { requests: [] } } },
    { match: (url) => url.includes('/certificates/crt2'), fulfill: { body: enrolled } },
  ]);
  await page.eval("location.hash = 'settings/scep'");
  await page.wait("/Office printers/.test(document.querySelector('#main').textContent)", 'the list');
  await page.eval("location.hash = 'settings/scep/scp_adcs'");
  await page.wait("document.querySelector('[data-action=resume-scep-profile]')", 'the stopped profile');
  await both('scep-profile-stopped');
  await page.click('[data-action=resume-scep-profile]');
  await page.shot('scep-resume', { viewport: true });
  await page.click('#scep-decision-cancel');
  await page.eval("location.hash = 'certificates/crt2'");
  await page.wait("document.querySelector('[data-action=record-version-revocation]')", 'the certificate of a device');
  check('AD CS: only the version that is not marked offers it', (await page.eval("document.querySelectorAll('[data-action=record-version-revocation]').length")) === 1);
  await both('certificate-device-adcs');
  await page.click('[data-action=record-version-revocation]');
  await page.shot('certificate-device-revoked', { viewport: true });
  await page.click('#scep-decision-cancel');
  await page.rules([]);

  await page.eval("location.hash = 'settings/scep/new'");
  await page.wait("document.querySelector('#scep-profile-caId')", 'the profile form');
  await choose('Device issuing CA');
  check('Intune: the IDs are hidden before Intune is chosen', !(await page.visible('#scep-profile-tenantId')));
  await page.check('#scep-profile-authorization-intune');
  await page.wait("document.querySelector('#scep-profile-appRegistration').offsetParent", 'the choice for Intune');
  check('Intune: the script is chosen and asks for no ID', !(await page.visible('#scep-profile-tenantId')) && await page.eval("document.querySelector('#scep-profile-appRegistration').checked"));
  await page.fill('#scep-profile-name', 'Managed clients');
  await page.fill('#scep-profile-dns', '*.clients.example.test');
  await both('scep-new-intune');
  const entra = { tenantId: '00000000-0000-4000-8000-000000000001', clientId: '00000000-0000-4000-8000-000000000002' };
  await page.check('#scep-profile-appRegistration-existing');
  await page.wait("document.querySelector('#scep-profile-tenantId').offsetParent", 'the fields for an existing app registration');
  await page.fill('#scep-profile-tenantId', entra.tenantId);
  await page.click('#scep-profile-submit');
  check('Intune: one ID alone is an error at the empty field', /Enter the Application/.test(await page.text('#scep-profile-clientId-error')) && !(await page.text('#scep-profile-tenantId-error')));
  await page.shot('scep-new-intune-one-id');
  await page.check('#scep-profile-appRegistration');
  await page.click('#scep-profile-submit');
  await page.wait(created, 'the Intune profile', 8000);
  const managed = (await page.eval('location.hash')).split('/').at(-1);
  await page.wait("document.querySelector('#scep-intune-result')", 'the field for the result');
  await both('scep-profile-connect');
  await page.size(1920, 1000);
  await page.shot('scep-profile-connect-light-1920');
  await page.size(1280, 900);
  await page.eval("document.querySelectorAll('details').forEach(d => d.open = true)");
  await both('scep-profile-connect-by-hand');
  const { script } = await must('GET', `/api/v1/scep-profiles/${managed}/intune-script`);
  await page.eval("window.copied = ''; Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (text) => { window.copied = text; } } })");
  await page.click('[data-action=copy-scep-intune-script]');
  await page.wait('window.copied', 'the copied script');
  // The time in it is the only difference between two readings.
  const timeless = (text) => text.replace(/Now = '[^']+'/, '');
  check('Intune: the button copies the script of this profile', timeless(await page.eval('window.copied')) === timeless(script) && script.includes(managed));
  await page.fill('#scep-intune-result', 'Done. Next:');
  await page.click('#scep-intune-submit');
  check('Intune: another line is refused in words', /not the result of the script/.test(await page.text('#scep-intune-result-error')));
  await both('scep-profile-connect-wrong');
  await page.fill('#scep-intune-result', `VERNIMP-INTUNE:scp_0:${entra.tenantId}:${entra.clientId}`);
  await page.click('#scep-intune-submit');
  check('Intune: the line of another profile is refused', /belongs to another profile/.test(await page.text('#scep-intune-result-error')));
  check('Intune: a wrong line changes nothing', (await must('GET', '/api/v1/scep-profiles/' + managed)).status === 'connect_needed');
  await page.eval("location.hash = 'settings/scep'");
  await page.wait("/Connect to Intune/.test(document.querySelector('#main').textContent)", 'the state in the list');
  await both('scep-list-connect');
  await page.eval(`location.hash = 'settings/scep/${managed}'`);
  await page.wait("document.querySelector('#scep-intune-result')", 'the field for the result');
  // The development server must not reach Microsoft, so every answer of the check is intercepted.
  await page.rules([{ match: (url) => url.endsWith('/intune-check'), fulfill: { body: { ok: true, message: 'Entra ID accepts the certificate, and Microsoft Graph names the validation service of this tenant. Whether Intune accepts the permission shows with the first device.' } } }]);
  await page.fill('#scep-intune-result', `VERNIMP-INTUNE:${managed}:${entra.tenantId}:${entra.clientId}`);
  await page.click('#scep-intune-submit');
  await page.wait("document.querySelector('#close-scep-check')", 'the check that follows by itself', 8000);
  await page.shot('scep-intune-connected', { viewport: true });
  const connected = await must('GET', '/api/v1/scep-profiles/' + managed);
  check('Intune: the line fills both IDs', connected.status === 'active' && connected.intune.tenantId === entra.tenantId && connected.intune.clientId === entra.clientId, JSON.stringify(connected.intune));
  await page.click('#close-scep-check');
  await page.wait("document.querySelector('[data-action=check-scep-intune]')", 'the connected profile');
  await both('scep-profile-intune');
  await page.eval("document.querySelectorAll('details').forEach(d => d.open = true)");
  await both('scep-profile-intune-open');
  const first = await must('GET', '/api/v1/scep-profiles/' + managed);
  await page.click('[data-action=replace-scep-intune-certificate]');
  await page.shot('scep-intune-replace', { viewport: true });
  await page.click('#scep-decision-confirm');
  await page.wait("/uses the previous one until/.test(document.querySelector('#main').textContent)", 'the replacement', 8000);
  const second = await must('GET', '/api/v1/scep-profiles/' + managed);
  check('Intune: a new certificate exists and the old one stays in use', second.intuneCertificate.replacing && second.intuneCertificate.sha256 !== first.intuneCertificate.sha256);
  await page.rules([{ match: (url) => url.endsWith('/intune-check'), fulfill: { body: { ok: false, message: 'Entra ID does not know the certificate. Upload the current certificate to the app registration.' } } }]);
  await page.click('[data-action=check-scep-intune]');
  await page.wait("document.querySelector('#close-scep-check')", 'the result of the check');
  await page.shot('scep-intune-check', { viewport: true });
  await page.click('#close-scep-check');

  await page.eval("location.hash = 'settings/scep/new'");
  await page.wait("document.querySelector('#scep-profile-protocol-est')", 'the choice of the protocol');
  await page.check('#scep-profile-protocol-est');
  await page.wait("!document.querySelector('#scep-profile-authorization') && document.querySelector('#scep-profile-estKeyTypes, [data-field=estKeyTypes]')", 'the fields for EST');
  await choose('Device issuing CA');
  await page.fill('#scep-profile-name', 'Access switches');
  await page.fill('#scep-profile-dns', '*.switches.example.test');
  await both('est-new');
  await page.click('#scep-profile-submit');
  await page.wait("/EST URL/.test(document.querySelector('#main').textContent)", 'the EST profile', 8000);
  await page.click('[data-action=new-scep-challenge]');
  await page.click('#scep-challenge-submit');
  check('EST: a secret for one device needs its names', /attention|names of the device/.test(await page.text('#scep-challenge-form')));
  await page.fill('#scep-challenge-maxUses', '25');
  await page.shot('est-secret-form', { viewport: true });
  await page.click('#scep-challenge-submit');
  await page.wait("document.querySelector('#scep-challenge-value')?.textContent", 'the enrollment secret');
  await page.shot('est-secret-shown', { viewport: true });
  await page.click('#close-scep-challenge');
  await page.wait("/0 of 25/.test(document.querySelector('#main').textContent)", 'the list of secrets');
  await page.eval("document.querySelectorAll('details').forEach(d => d.open = true)");
  await both('est-profile');
  await page.eval("location.hash = 'settings/scep'");
  await page.wait("/Access switches/.test(document.querySelector('#main').textContent)", 'the list with both protocols');
  await both('est-list');
  check('no browser errors', page.problems.length === 0, page.problems.join(' | '));
} catch (error) {
  failures++;
  console.log('FAIL ' + error.stack);
} finally {
  await browser?.close();
  await dev?.stop();
  try { rmSync(outDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); }
  catch (error) { console.log(`     left behind: ${outDir} (${error.code})`); }
}
process.exitCode = failures ? 1 : 0;
