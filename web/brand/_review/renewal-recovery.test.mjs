// From a new device to a renewed certificate, and what the console offers when a delivery is rolled back, a version is
// revoked or a key leaks. Real console and API on the loopback lab doubles only. All credentials are disposable.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test as step } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-renewal-'));
const shots = process.env.VERNIMP_SHOTS || outDir;
const password = randomUUID();
let dev, browser, page, s, client, certificate, consumer, lab;
// A request for appliance.example.test. Its private key was thrown away.
const requesterCSR = [
  '-----BEGIN CERTIFICATE REQUEST-----',
  'MIIBEDCBtwIBADAhMR8wHQYDVQQDDBZhcHBsaWFuY2UuZXhhbXBsZS50ZXN0MFkw',
  'EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEwqpXnJW64iJWVjNuh38vH7Lv+9XZQRqL',
  '7MjDgptwLv521bylWePOJB5h+TV9rR226BuV6UZEllRLBfuhwMigEKA0MDIGCSqG',
  'SIb3DQEJDjElMCMwIQYDVR0RBBowGIIWYXBwbGlhbmNlLmV4YW1wbGUudGVzdDAK',
  'BggqhkjOPQQDAgNIADBFAiA6ro9quuqklniusr/tyNvPj35nobl124EDMq3DX3fW',
  'EQIhAKC2yImN5Bjzk7/TUcld5FpJMk5Oyi0ZUJmNGoxhxFp7',
  '-----END CERTIFICATE REQUEST-----',
].join('\n');
const js = JSON.stringify;
// Each step continues where the one before ended, so the first failure is the one to read.
let broken = '';
const test = (name, body) => step(name, async () => {
  assert.equal(broken, '', 'an earlier step failed');
  try {
    await body();
  } catch (error) {
    broken = name;
    const dialog = await page.eval(`document.querySelector('#modal[open]')?.innerText.replace(/\\s+/g, ' ').slice(-900) || ''`).catch(() => '');
    if (dialog) error.message += `\nThe dialog said: ${dialog}`;
    throw error;
  }
});
const get = async (path) => (await client.call('GET', '/api/v1/' + path)).body;
const request = async (path, body, method = 'POST') => {
  const { status, body: result } = await client.call(method, '/api/v1/' + path, body);
  assert.ok(status < 300, `${path} returned ${status}: ${js(result)}`);
  return result;
};
const wait = (selector) => page.wait(`document.querySelector(${js(selector)})`, selector, 8000);
const says = (selector, pattern, timeout = 12000) => page.wait(`(() => { const e = document.querySelector(${js(selector)}); return !!e && ${pattern}.test(e.innerText.replace(/\\s+/g, ' ')); })()`, `${selector} to say ${pattern}`, timeout);
const go = async (hash) => {
  await page.eval(`document.querySelector('#modal').open && document.querySelector('#modal').close(); location.hash = '#overview'`);
  await page.wait(`!document.querySelector('#modal').open && document.querySelector('#main .overview h1')`, 'the overview');
  await page.eval(`location.hash = ${js(hash)}`);
};
const certificatePage = async () => {
  await go('#certificates/' + certificate);
  await page.wait(`/^fw/.test(document.querySelector('#main h1')?.textContent || '')`, 'the certificate page');
};
/** Fills in what the approval asks for and goes on. */
const approve = async () => {
  await page.wait(`document.querySelector('#modal[open] #approval-heading') && !document.querySelector('#approval-status')`, 'the approval', 8000);
  if (await page.exists('#approval-confirm')) await page.fill('#approval-confirm', await page.text('.approval-expected'));
  if (await page.exists('#approval-password')) await page.fill('#approval-password', password);
  if (await page.exists('#acknowledge')) await page.check('#acknowledge');
  await page.wait(`(() => { const b = document.querySelector('#modal button[type=submit], #modal .danger, #modal .primary'); return b && !b.disabled; })()`, 'the confirmation', 5000);
  await page.click('#modal button[type=submit], #modal .danger, #modal .primary');
};
/** An action of the certificate page that is needed seldom: it is in the More menu. */
const more = async (label) => {
  await page.click('[popovertarget=certificate-more]');
  await page.clickText(label, '#certificate-more');
};
const confirm = async (label) => {
  await page.wait(`[...document.querySelectorAll('#modal[open] button')].some((b) => b.textContent.trim() === ${js(label)} && !b.disabled)`, `the button ${label}`, 15000);
  await page.clickText(label, '#modal');
};
// With VERNIMP_SHOTS every state is kept in both schemes, on a phone, a laptop and a wide screen.
const shot = async (name) => {
  if (!process.env.VERNIMP_SHOTS) return;
  for (const width of [390, 1920, 1280]) {
    await page.size(width, 900);
    for (const scheme of ['light', 'dark']) {
      await page.scheme(scheme);
      await page.shot(`${name}-${width}-${scheme}`);
    }
  }
};
const binding = async () => (await get('consumers/' + consumer)).bindings[0];
const settled = async (what, ok) => {
  for (let i = 0; i < 150; i++) {
    const b = await binding();
    if (ok(b)) return b;
    await new Promise((done) => setTimeout(done, 200));
  }
  assert.fail(`waited for ${what}: ${js((await binding()).deployment)}`);
};

// The pictures show an inventory in use: most certificates are issued, some are due, a few are not ordered yet.
const inventory = async (caProfileId, dnsProfileId) => {
  const uses = ['portal', 'mail gateway', 'VPN access', 'ticket system', 'file exchange', 'monitoring', 'time recording', 'intranet'];
  const sites = ['Customer services northern distribution centre', 'Vienna', 'Graz', 'Linz'];
  const made = [];
  for (const [i, site] of sites.entries()) for (const [k, use] of uses.entries()) {
    const { id } = await request('certificates', { name: `${site} ${use}`, names: [`${use.toLowerCase().replace(' ', '-')}.site-${i + 1}.${s.zone}`], caProfileId, dnsProfileId,
      environment: 'lab', keyPolicy: 'ecdsa-p256' });
    made.push(id);
  }
  const issued = made.filter((_, i) => i % 9 !== 8);
  for (const id of issued) await request(`certificates/${id}/issue`);
  for (let i = 0; i < 600; i++) {
    const { certificates } = await get('certificates');
    if (issued.every((id) => certificates.find((c) => c.id === id)?.currentVersion)) break;
    assert.ok(i < 599, `issued ${certificates.filter((c) => c.currentVersion).length} of ${issued.length}`);
    await new Promise((done) => setTimeout(done, 500));
  }
  for (const id of issued.slice(3, 5)) await request(`certificates/${id}/paused`, { paused: true }, 'PUT');
};

before(async () => {
  dev = await startDevServer({ root, outDir, go: 'go' });
  s = dev.info;
  client = dev.client();
  const user = { username: 'admin', password };
  await request('bootstrap', { ...user, token: s.bootstrapToken });
  await request('session', user);
  const ca = await request('ca-profiles', { name: 'Lab CA', environment: 'lab', allowLoopback: true,
    directoryUrl: s.ca.directoryUrl, tlsRootsPem: s.ca.tlsRootsPem, issuerRootsPem: s.ca.issuerRootsPem });
  const dns = await request('dns-profiles', { name: 'Lab DNS', provider: s.dnsProviderId, environment: 'lab', zones: [s.zone], allowLoopback: true,
    credential: { management_url: s.dns.managementUrl, dns_address: s.dns.dnsAddress } });
  ({ id: certificate } = await request('certificates', { name: 'fw certificate', names: ['*.' + s.zone, 'fw.' + s.zone], caProfileId: ca.id, dnsProfileId: dns.id,
    environment: 'lab', keyPolicy: 'ecdsa-p256' }));
  if (process.env.VERNIMP_SHOTS) await inventory(ca.id, dns.id);
  lab = { ca: ca.id, dns: dns.id };
  browser = await launch({ spki: s.tlsSpkiSha256, shots });
  page = await browser.newPage();
  await page.goto(s.url);
  await wait('#signin-username');
  await page.fill('#signin-username', user.username);
  await page.fill('#signin-password', user.password);
  await page.click('#sign-in-submit');
  await wait('#shell:not([hidden]) #main h1');
});
after(async () => {
  await browser?.close();
  await dev?.stop();
  rmSync(outDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

// The form reads the certificate by itself. The person confirms its key.
const trustKey = async () => {
  await wait('#connection-form [data-approve-key]');
  await page.check('#connection-form [data-approve-key]');
};

test('a new connection leads to its system, and a certificate that is not ordered yet comes along', async () => {
  await go('#consumers/connections/new');
  await wait('#connection-form-adapter');
  await page.fill('#connection-form-adapter', s.adapterType);
  await wait('#connection-form-host');
  await page.fill('#connection-form-name', 'Example firewall');
  await page.check('#connection-form [name=environment][value=lab]');
  await page.fill('#connection-form-host', s.device.host);
  await page.fill('#connection-form-port', String(s.device.port));
  await page.check('#connection-form-allowLoopback');
  await trustKey();
  await page.fill('#connection-form-token', s.device.token);
  await shot('01-connection');
  await page.click('#connection-form-submit');
  await page.wait(`location.hash.startsWith('#secure/system/')`, 'the system that was added', 15000);
  await wait('[data-place]');
  assert.deepEqual((await get('consumers')).consumers, [], 'nothing is made before it is confirmed');

  await go('#secure?certificate=' + certificate);
  await wait('#secure-systems a');
  await page.click('#secure-systems a');
  await wait('[data-place*="admin-server-cert"]');
  await page.check('[data-place*="admin-server-cert"]');
  await page.wait(`document.querySelector('input[name=secure-certificate]:checked')?.value === '${certificate}'`, 'the certificate that came along');
  await page.clickText('Review', '#main');
  await wait('#secure-confirm');
  await shot('02-review');
});

test('one confirmation orders, delivers and leads to the verified result', async () => {
  if (await page.exists('#secure-password')) await page.fill('#secure-password', password);
  await page.click('#secure-confirm button[type=submit]');
  await says('#main h1', /serves the new certificate/, 30000);
  consumer = (await get('consumers')).consumers[0].id;
  await certificatePage();
  await says('#main .answer', /^Example firewall serves the right certificate, until \d+ \w+ \d{4}\. Seen by connecting to /);
  assert.equal(await page.eval(`document.querySelectorAll('#main .primary').length`), 0, 'nothing is left to do');
  await shot('03-issued-and-delivered');
  const b = await binding();
  assert.equal(b.deployment.stage, 'verified');
  assert.equal(b.deployment.versionNumber, 1);
});

test('a leaked key is replaced first and revoked after the new version is verified', async () => {
  await certificatePage();
  await more('Replace a leaked key…');
  await wait('[data-leaked=replace]');
  assert.match(await page.text('#modal'), /new private key/);
  await shot('04-key-leaked');
  await page.click('[data-leaked=replace]');
  await page.wait(`location.hash.endsWith('?leaked=1')`, 'the steps in the address');
  // Somebody leaves here. The report stays: on the page without the address, and as an alert that leads to it.
  await confirm('Cancel');
  await page.wait(`!document.querySelector('#modal').open`, 'the closed dialog');
  await certificatePage();
  await says('[aria-labelledby=leaked-key]', /Reported by admin on .*Renew with a new private key\s*Next/);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#main .primary')].map((b) => b.textContent.trim())`), ['Renew now…']);
  assert.equal(await page.eval(`document.querySelector('#main .answer').classList.contains('is-red')`), true, 'red until the replacement was seen');
  await shot('05a-leaked-key-open');
  await go('#certificates');
  await page.wait(`[...document.querySelectorAll('#main tr')].some((r) => /fw certificate/.test(r.textContent) && /Key leaked/.test(r.textContent))`, 'the state in the list');
  await shot('05e-list-key-leaked');
  for (let i = 0; i < 200 && !(await get('alerts')).alerts.some((x) => x.condition === 'leaked_key' && x.state === 'open'); i++) await new Promise((done) => setTimeout(done, 200));
  await go('#overview');
  await says('#main', /Leaked key still valid/);
  await shot('05b-overview-leaked-key');
  await go('#alerts');
  await says('#main', /The leaked key of fw certificate is still valid/);
  await shot('05c-alert-leaked-key');
  // The mark can be removed, and set again.
  await certificatePage();
  await page.clickText('Remove leaked mark…');
  await wait('[data-withdraw]');
  await shot('05d-remove-mark');
  await page.click('[data-withdraw]');
  await page.wait(`!document.querySelector('#leaked-key') && !document.querySelector('#modal').open`, 'the page without the steps');
  await says('#main .answer', /^Example firewall serves the right certificate/);
  await more('Replace a leaked key…');
  await wait('[data-leaked=replace]');
  await page.click('[data-leaked=replace]');
  await confirm('Renew and deliver');
  await says('#main', /Version 2 has a different key/);
  await says('#main', /The binding uses version 2/);
  await shot('05-replaced');
  // Going back would bring the leaked key back. The dialog says so before.
  await go('#consumers/' + consumer + '?binding=' + (await binding()).id);
  await page.wait(`[...document.querySelectorAll('#main button')].some((b) => /^Roll back/.test(b.textContent.trim()) && !b.disabled)`, 'the rollback', 8000);
  await page.eval(`document.querySelector('#main button[data-action=rollback]').click()`);
  await says('#modal', /The private key of this certificate leaked\. The alert stays open until it is revoked or expired\./);
  await shot('05f-rollback-leaked-key');
  await go('#certificates/' + certificate + '?leaked=1');
  await says('#main', /The binding uses version 2/);
  // A reload keeps the steps.
  await page.eval('window.beforeReload = true; location.reload()');
  await page.wait('!window.beforeReload', 'the reload');
  await says('#main', /The binding uses version 2, seen live\./);
  await page.click('[data-action=revoke-leaked]');
  await wait('#acknowledge');
  assert.match(await page.text('#modal'), /Key compromise/);
  await page.check('#acknowledge');
  await page.wait("document.querySelector('#approval-confirm')", 'the approval to confirm');
  await page.fill('#approval-confirm', 'fw certificate');
  await confirm('Revoke version');
  await says('#main', /Leaked key replaced/);
  await shot('06-old-version-revoked');
  assert.equal((await get('alerts')).alerts.filter((a) => a.condition === 'revoked_in_use').length, 0);
  for (let i = 0; i < 100 && (await get('alerts')).alerts.some((a) => a.condition === 'leaked_key' && a.state === 'open'); i++) await new Promise((done) => setTimeout(done, 200));
  assert.equal((await get('alerts')).alerts.filter((a) => a.condition === 'leaked_key' && a.state === 'open').length, 0);
});

test('the overview shows the renewal and leads to its certificate', async () => {
  await go('#overview');
  await page.wait(`/fw certificate was (renewed and )?delivered to .*, seen live/.test(document.querySelector('#panel-done')?.closest('section').textContent.replace(/\\s+/g, ' '))`, 'the renewal in what was done');
  await shot('07-overview-renewed');
  await page.click('.feed.is-done a');
  await says('#main h1', /fw certificate/);
});

test('a rolled back delivery says what is served, when the next attempt runs, and can be repeated', async () => {
  await dev.control('POST', '/scenario/bind-fails');
  await dev.control('POST', '/fixture/orders-aged?certificate=' + certificate);
  await request(`certificates/${certificate}/force-renew`);
  await settled('the rollback', (b) => b.deployment?.state === 'rolled_back' && b.redelivery?.state === 'scheduled');
  await certificatePage();
  await says('#main', /Version 2 is still served and expires on .*Next automatic attempt: .*\(1 of 10\)/);
  await shot('09-rolled-back');
  await go('#alerts');
  await says('#main', /Next automatic attempt/);
  await shot('10-alert');
  // The page of the system says the same and has the way on in its answer. Nothing there says what happens if nobody acts.
  const due = (await get('incidents')).incidents.find((i) => i.nextAttemptAt);
  await go('#systems');
  await page.wait(`document.querySelector('.systems a.next[href^="#systems/${due.systems[0].id}?place="]')?.textContent.trim() === 'See why it failed'`, 'the way on in the list');
  await go('#systems/' + due.systems[0].id);
  await says('.answer', /VERNIMP tries again by itself (today|tomorrow|\d)/);
  assert.equal(await page.eval(`document.querySelector('.answer .actions .primary').textContent.trim()`), 'Deliver again…');
  assert.doesNotMatch(await page.text('.answer'), /If nobody acts/);
  await shot('10b-system');
  await page.click('#open-alerts');
  await says('#alerts-preview', /was not delivered[^]*Tries again/);
  assert.equal(await page.eval(`document.querySelectorAll('#alerts-preview [data-matter]').length`), Number.parseInt(await page.text('#alert-count'), 10));
  await shot('10c-bell');
  await page.key('Escape', 27);
  await dev.control('POST', '/scenario/healthy');
  await certificatePage();
  await page.clickText('Deliver again');
  await wait('#modal[open]');
  await confirm('Deliver');
  await settled('the repeated delivery', (b) => b.deployment?.stage === 'verified' && b.deployment.versionNumber === 3);
});

test('a revoked version in use is reported, and one button replaces it', async () => {
  const c = await get('certificates/' + certificate);
  const v = c.versions[0];
  await request(`certificates/${certificate}/versions/${v.id}/revoke-acme`, { caProfileId: c.caProfileId, fingerprint: v.fingerprint, typedName: c.name, reasonCode: 1 });
  await certificatePage();
  await says('#main .answer', /^Example firewall still uses a revoked certificate/);
  await page.wait(`document.querySelector('#main .primary')?.textContent.trim() === 'Renew now…'`, 'the main button');
  await shot('11-revoked-in-use');
  // The next scheduler pass opens the alert.
  for (let i = 0; i < 200 && !(await get('alerts')).alerts.some((x) => x.condition === 'revoked_in_use' && x.state === 'open'); i++) await new Promise((done) => setTimeout(done, 200));
  await go('#overview');
  await says('#main', /Revoked certificate still in use/);
  assert.equal(await page.eval(`[...document.querySelectorAll('.work-row strong')].filter((e) => /revoked/i.test(e.textContent)).length`), 1, 'one item for it');
  await shot('12-overview-revoked');
  await dev.control('POST', '/fixture/orders-aged?certificate=' + certificate);
  await certificatePage();
  await page.clickText('Renew now…', '#main');
  await confirm('Renew and deliver');
  await settled('the replacement', (b) => b.deployment?.stage === 'verified' && b.deployment.versionNumber === 4 && !b.revokedInUse?.length);
  await says('#main .answer', /^Example firewall serves the right certificate/);
  for (let i = 0; i < 50 && (await get('alerts')).alerts.some((a) => a.condition === 'revoked_in_use' && a.state === 'open'); i++) await new Promise((done) => setTimeout(done, 200));
  assert.equal((await get('alerts')).alerts.filter((a) => a.condition === 'revoked_in_use' && a.state === 'open').length, 0);
});

test('an order names the DNS provider that does not answer, and its repair comes before the retry', async () => {
  const zone = 'branch.' + s.zone;
  const right = { management_url: s.dns.managementUrl, dns_address: s.dns.dnsAddress };
  const dns = await request('dns-profiles', { name: 'Branch office DNS', provider: s.dnsProviderId, environment: 'lab', zones: [zone], allowLoopback: true,
    credential: { ...right, management_url: 'http://127.0.0.1:9' } });
  const { id } = await request('certificates', { name: 'Branch portal', names: ['portal.' + zone], caProfileId: lab.ca, dnsProfileId: dns.id, environment: 'lab', keyPolicy: 'ecdsa-p256' });
  await request(`certificates/${id}/issue`);
  await go('#certificates/' + id);
  await says('#main', /DNS provider Branch office DNS/, 40000);
  await page.wait(`[...document.querySelectorAll('#main .primary')].map((b) => b.textContent.trim()).join() === 'Check DNS provider…'`, 'one main button: the check', 8000);
  await shot('14-dns-provider-silent');
  await page.clickText('Check DNS provider…', '#main');
  await confirm('Check now');
  await page.wait(`document.querySelector('#modal .error-text') && document.querySelector('#repair-go')?.textContent === 'Check again'`, 'the check that failed', 30000);
  await shot('15-dns-check-failed');
  await request(`dns-profiles/${dns.id}/credential`, { credential: right }, 'PUT');
  await confirm('Check again');
  await says('#modal', /The new version is issued\. No system uses it yet\./, 30000);
  await confirm('Done');
  await page.wait(`/^Branch/.test(document.querySelector('#main h1')?.textContent || '')`, 'the same page');
  await page.wait(`!/Check DNS provider/.test(document.querySelector('#main').innerText)`, 'the repair to be done', 8000);
});

test('a rejected device credential is replaced over the certificate page, and the delivery continues', async () => {
  const profile = (await get('connection-profiles')).connectionProfiles.find((p) => p.name === 'Example firewall');
  await request(`connection-profiles/${profile.id}/credential`, { token: randomUUID() }, 'PUT');
  const before = await binding();
  await request('certificates/' + certificate + '/force-renew');
  await settled('the stopped delivery', (b) => b.deployment?.id !== before.deployment?.id && b.deployment?.state === 'needs_attention');
  await certificatePage();
  await page.wait(`[...document.querySelectorAll('#main .primary')].map((b) => b.textContent.trim()).join() === 'Replace credential…'`, 'one main button: the repair', 8000);
  assert.doesNotMatch(await page.text('#main'), /Retry delivery/, 'a retry would only stop again');
  await says('#main', /Example firewall rejected the stored credential/);
  await shot('16-credential-rejected');
  await page.clickText('Replace credential…', '#main');
  await wait('#repair-form-token');
  await shot('17-replace-credential');
  await page.fill('#repair-form-token', s.device.token);
  await page.click('#repair-form-submit');
  await settled('the delivery that continued by itself', (b) => b.deployment?.stage === 'verified');
  await says('#modal', /Example firewall serves the new certificate, seen live/);
  await confirm('Done');
  await says('#main .answer', /^Example firewall serves the right certificate/);
  assert.match(await page.eval('location.hash'), new RegExp('^#certificates/' + certificate), 'the page is the same');
});

test('a leaked key that the requester holds is not ordered again, and the page says what to do', async () => {
  const person = { username: 'requester', password: randomUUID() };
  const user = await request('users', { ...person, role: 'requester', ownPassword: password });
  const team = await request('teams', { name: 'Appliances', allowedNamePatterns: ['*.example.test'], caProfileIds: [lab.ca], dnsProfileIds: [lab.dns],
    memberSources: [{ source: 'local', principal: user.id, access: 'read' }] });
  const requester = dev.client();
  assert.equal((await requester.call('POST', '/api/v1/session', person)).status, 200);
  const sent = await requester.call('POST', '/api/v1/requests', { type: 'new_certificate', name: 'Appliance portal', teamId: team.id, caProfileId: lab.ca, environment: 'lab',
    names: ['appliance.example.test'], csrPem: requesterCSR });
  assert.equal(sent.status, 201, js(sent.body));
  const { id } = sent.body;
  await request(`requests/${id}/approve`);
  let made;
  for (let i = 0; i < 150 && !made?.currentVersion; i++) {
    made = (await get('certificates')).certificates.find((c) => c.name === 'Appliance portal');
    await new Promise((done) => setTimeout(done, 200));
  }
  assert.equal(made?.currentVersion, 1);
  await go('#certificates/' + made.id);
  await page.wait(`/^Appliance/.test(document.querySelector('#main h1')?.textContent || '')`, 'the certificate page');
  await more('Replace a leaked key…');
  await wait('[data-leaked=replace]');
  assert.match(await page.text('#modal'), /They have to create a new key and send a new request/);
  assert.doesNotMatch(await page.text('#modal'), /Replace first/);
  await shot('18-requester-key-leaked');
  await page.click('[data-leaked=replace]');
  await says('[aria-labelledby=leaked-key]', /Get a certificate with a new private key\s*Next.*Revoke version 1\s*To do/);
  await says('#main .answer', /^The private key of version 1 leaked\..*The requester holds its private key/);
  assert.equal(await page.eval(`document.querySelector('#modal').open`), false, 'nothing is ordered');
  assert.equal(await page.eval(`document.querySelectorAll('#main .primary').length`), 0);
  await shot('19-requester-key-steps');
  // The same CSR in a new request is refused in the form, before anybody reviews it.
  await go('#requests');
  await wait('[data-action=new-portal-request]:not([disabled])');
  await page.click('[data-action=new-portal-request]');
  await wait('#portal-request-names');
  await page.fill('#portal-request-name', 'Appliance portal again');
  await page.fill('#portal-request-names', 'appliance.example.test');
  await page.fill('#portal-request-environment', 'lab');
  await page.eval(`(() => { const files = new DataTransfer(); files.items.add(new File([${js(requesterCSR)}], 'appliance.csr')); const input = document.querySelector('#portal-request-csr');
    input.files = files.files; input.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await page.click('#modal button[type=submit]');
  await says('#modal', /This private key was reported as leaked\. A new certificate needs a new key and a new request\./);
  assert.equal((await get('requests')).requests.filter((r) => r.input?.certificateName === 'Appliance portal again' || r.name === 'Appliance portal again').length, 0);
  await shot('21-leaked-key-in-a-new-request');
  await go('#certificates/' + made.id + '?leaked=1');
  await says('[aria-labelledby=leaked-key]', /Get a certificate with a new private key/);
  await page.clickText('Remove leaked mark…');
  await says('#modal', /Automatic renewal also starts again and uses the same key/);
  await confirm('Cancel');
  await page.wait(`!document.querySelector('#modal').open`, 'the closed dialog');
  await page.click('[data-action=revoke-leaked]');
  await wait('#acknowledge');
  await page.check('#acknowledge');
  await wait('#approval-confirm'); // appears when the console knows that an approval is needed
  await page.fill('#approval-confirm', 'Appliance portal');
  await confirm('Revoke version');
  await says('#main', /Leaked key no longer valid.*No version with the leaked key is valid any more/);
  await shot('20-requester-key-revoked');
});

test('the console made no script errors and called nobody else', async () => {
  assert.deepEqual(page.problems.filter((p) => !/40[49]|not found|conflict/i.test(p)), []);
  assert.deepEqual(await page.external(), []);
});
