// One confirmation for a set time: the sign-in counts, the dialog says so in one line, and only the proof is asked for
// when it ended meanwhile. The setting decides how long. Real server, real browser.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { sleep } from './browser.mjs';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

test('confirm again', () => runConsoleWalk('confirm again', async ({ page, browser, dev, capture, phase }) => {
  const { info } = dev;
  const admin = { username: 'admin', password: randomUUID() };
  const client = dev.client();
  const must = async (method, path, body) => {
    const answer = await client.call(method, '/api/v1/' + path, body);
    assert.ok(answer.status < 300, `${path}: ${answer.status} ${JSON.stringify(answer.body)}`);
    return answer.body;
  };
  await must('POST', 'bootstrap', { ...admin, token: info.bootstrapToken });
  await must('POST', 'session', admin);
  const ca = await must('POST', 'ca-profiles', { name: 'Lab CA', directoryUrl: info.ca.directoryUrl, environment: 'lab', tlsRootsPem: info.ca.tlsRootsPem, issuerRootsPem: info.ca.issuerRootsPem, allowLoopback: true });
  const dns = await must('POST', 'dns-profiles', { name: 'Lab DNS', provider: info.dnsProviderId, environment: 'lab', zones: [info.zone], allowLoopback: true,
    credential: { management_url: info.dns.managementUrl, dns_address: info.dns.dnsAddress } });
  const name = 'shop.' + info.zone;
  const cert = await must('POST', 'certificates', { name, names: [name], caProfileId: ca.id, dnsProfileId: dns.id, environment: 'lab', keyPolicy: 'ecdsa-p256' });
  // A lab certificate shows the approval once it has one. Signing in is all that this needed.
  const { scopeHash } = await must('POST', 'approvals/preview', { action: 'standing', certificateId: cert.id });
  await must('POST', 'approvals', { kind: 'standing', certificateId: cert.id, scopeHash, bindingIds: [], actions: ['renew'] });

  const seen = (expression, what, ms = 8000) => page.wait(expression, what, ms);
  const wait = (selector) => seen(`document.querySelector(${JSON.stringify(selector)})`, selector);
  const closed = () => seen(`!document.querySelector('#modal').open`, 'the dialog to close');
  const value = (selector) => page.eval(`document.querySelector(${JSON.stringify(selector)}).value`);
  const looks = async (label, at = '.confirm-again', p = page) => {
    for (const width of [1920, 1280, 390]) {
      await p.size(width, 900);
      if (await p.exists(at)) await p.eval(`document.querySelector(${JSON.stringify(at)}).scrollIntoView({ block: 'nearest' })`);
      assert.ok(await p.eval(`(() => { const d = document.querySelector('#modal'); return document.documentElement.scrollWidth <= innerWidth && (!d.open || d.scrollWidth <= d.clientWidth + 1); })()`), `${label} fits at ${width}`);
      assert.deepEqual((await p.eval(SPACING)).tight, [], `${label} at ${width}: button spacing`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await p.scheme(scheme);
        await p.shot(`${label}-${scheme}-${width}`, { viewport: true });
      }
    }
    await p.size(1280, 900);
  };

  await page.size(1280, 900);
  await page.goto(info.url + '/#certificates/' + cert.id);
  await wait('#sign-in-form');
  assert.equal(await page.exists('#sign-in-form input[type=checkbox]'), false);
  await looks('sign-in');
  await page.fill('#signin-username', admin.username);
  await page.fill('#signin-password', admin.password);
  await page.click('#sign-in-submit');
  await seen(`!document.querySelector('#shell').hidden && document.querySelector('#main h1')`, 'the shell');
  await page.eval(`location.hash = '#certificates/${cert.id}'`);
  phase('sign-in');

  // ---- the sign-in covers the approval for unattended renewal ----
  const approve = async () => {
    await wait('[data-action=standing-approval]');
    await page.click('[data-action=standing-approval]');
    await wait('#standing-form-submit');
  };
  const approvals = async () => (await must('GET', 'approvals')).approvals;
  await approve();
  assert.match(await page.text('#modal [data-confirmed]'), /^Confirmed (\d{1,2} \w+ \d{4}, )?\d\d:\d\d( \w+)? when you signed in\.$/);
  assert.equal(await page.exists('#modal input[type=password]'), false);
  await looks('quiet-line', '#standing-form-submit');
  await page.click('#standing-form-submit');
  await closed();
  assert.equal((await approvals()).filter((a) => a.state === 'active').length, 1, 'it replaced the first one');
  phase('covered by the sign-in');

  // ---- the time runs out while the dialog is open: the entries stay, only the proof is asked for ----
  await approve();
  const reason = 'Approved for the shop.';
  await page.fill('#standing-form-reason', reason);
  await must('PUT', 'settings/confirm-again', { value: 'always' });
  await page.click('#standing-form-submit');
  await wait('.confirm-again input');
  assert.match(await page.text('.confirm-again'), /Confirm once more\. Your last confirmation has ended\. Your entries stay as they are\./);
  assert.equal(await page.eval(`document.activeElement === document.querySelector('.confirm-again input')`), true);
  assert.equal(await value('#standing-form-reason'), reason);
  assert.equal(await page.visible('#modal [data-confirmed]'), false, 'the earlier line is no longer true');
  assert.equal(await page.visible('#standing-form-submit'), false, 'one set of buttons');
  await looks('ended-meanwhile');
  await page.click('.confirm-again [data-again]');
  assert.equal(await page.text('.confirm-again [role=alert]'), 'Enter your password.');
  await page.fill('.confirm-again input', 'not-the-password');
  await page.click('.confirm-again [data-again]');
  await seen(`/password is wrong.* Type it again\\./i.test(document.querySelector('.confirm-again [role=alert]')?.textContent || '')`, 'the refusal in the same place');
  assert.equal(await value('.confirm-again input'), '');
  assert.equal(await value('#standing-form-reason'), reason);
  assert.equal((await approvals()).filter((a) => a.state === 'active').length, 1, 'a wrong password approves nothing');
  // Cancel leaves the form as it is and usable.
  await page.click('.confirm-again [data-stop]');
  assert.equal(await page.exists('.confirm-again'), false);
  await seen(`!document.querySelector('#standing-form-submit').disabled`, 'the form again');
  await page.click('#standing-form-submit');
  await wait('.confirm-again input');
  await page.fill('.confirm-again input', admin.password);
  await page.key('Enter', 13, '\r');
  await closed();
  assert.equal((await approvals()).find((a) => a.state === 'active').reason, reason);
  phase('ended meanwhile');

  // ---- a single approval under "Every time" asks in the dialog, as before ----
  await approve();
  assert.equal(await page.exists('#modal [data-confirmed]'), false);
  assert.ok(await page.visible('#standing-form-ownPassword'));
  await page.key('Escape', 27);
  await closed();

  // ---- the setting: more often at once, less often with the person ----
  await page.eval(`location.hash = '#settings/signin'`);
  await wait('#confirm-again-value');
  assert.equal(await value('#confirm-again-value'), 'always');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#confirm-again-value option')].map((o) => o.textContent)`),
    ['Every time', 'After 15 minutes', 'After 1 hour', 'After 8 hours', 'Not again in this session']);
  await page.fill('#confirm-again-value', '8h');
  await wait('#confirm-again-ownPassword');
  await looks('setting-longer');
  await page.click('#confirm-again-submit');
  assert.equal((await must('GET', 'settings/confirm-again')).value, 'always', 'asking less often never goes without a proof');
  await page.fill('#confirm-again-ownPassword', admin.password);
  await page.click('#confirm-again-submit');
  await seen(`/Saved/.test(document.querySelector('#toast')?.textContent || '')`, 'the saved setting');
  await seen(`document.querySelector('#confirm-again-value')?.value === '8h'`, 'the setting on the page');
  await seen(`!document.querySelector('#confirm-again-ownPassword')?.getClientRects().length`, 'no password field');
  assert.equal((await must('GET', 'settings/confirm-again')).value, '8h');
  await looks('setting');
  await page.fill('#confirm-again-value', '15m');
  assert.equal(await page.visible('#confirm-again-ownPassword'), false);
  await page.click('#confirm-again-submit');
  for (let i = 0; i < 40 && (await must('GET', 'settings/confirm-again')).value !== '15m'; i++) await sleep(100);
  assert.equal((await must('GET', 'settings/confirm-again')).value, '15m');
  phase('setting');

  // ---- what always asks, although the last confirmation was a moment ago ----
  await page.eval(`location.hash = '#settings/mcp'`);
  await wait('#mcp-enabled');
  await page.click('#mcp-enabled');
  await wait('#confirm-form-ownPassword');
  assert.match(await page.text('#modal'), /VERNIMP always asks again for this\./);
  await looks('always-asks');
  await page.key('Escape', 27);
  await closed();
  phase('always asks');

  // ---- a person of the directory: the line names Microsoft, and so does the button ----
  const entra = 'auth/entra/';
  const config = await must('GET', entra + 'config');
  await must('PUT', entra + 'config', { tenantId: info.signIn.tenantId, clientId: info.signIn.clientId, protocol: 'oidc', localSignIn: 'break_glass_only',
    directorySessionMinutes: 60, roleSources: config.roleSources, ownPassword: admin.password });
  await must('POST', entra + 'credential/prepare', { ownPassword: admin.password });
  assert.equal((await dev.control('POST', '/fixture/sign-in-register'))?.error, undefined);
  const person = await browser.newPage({ context: await browser.newContext() });
  const pick = async (p) => {
    const button = `[...document.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Ada Admin')`;
    await p.wait(button + ' && true', 'the account at the directory', 15000);
    await p.eval(`void setTimeout(() => ${button}.click(), 0)`);
  };
  await page.eval(`location.hash = '#settings/signin'`);
  await wait('[data-action=signin-test]:enabled');
  await page.click('[data-action=signin-test]');
  await pick(await browser.popup((u) => u.startsWith('https://localhost:'), 'the Microsoft window'));
  for (let i = 0; i < 100 && !(await must('GET', entra + 'config')).canActivate; i++) await sleep(100);
  await must('POST', entra + 'credential/activate', { ownPassword: admin.password });
  await must('PUT', 'settings/confirm-again', { value: '1h', ownPassword: admin.password });
  await person.size(1280, 900);
  await person.goto(info.url + '/#certificates/' + cert.id);
  await person.wait(`document.querySelector('#sign-in-microsoft')`, 'the Microsoft button', 8000);
  await person.click('#sign-in-microsoft');
  await pick(person);
  await person.wait(`location.hostname === '127.0.0.1' && document.querySelector('#shell')?.hidden === false && document.querySelector('#main h1')`, 'the console after the sign-in', 15000);
  await person.eval(`location.hash = '#certificates/${cert.id}'`);
  await person.wait(`document.querySelector('[data-action=standing-approval]')`, 'the certificate', 8000);
  await person.click('[data-action=standing-approval]');
  await person.wait(`document.querySelector('#standing-form-submit')`, 'the approval', 8000);
  // Microsoft let this person in without asking. The last real sign-in was an hour ago, and that is what counts.
  assert.equal(await person.exists('#modal [data-confirmed]'), false);
  await person.key('Escape', 27);
  await person.wait(`!document.querySelector('#modal').open`, 'the dialog to close', 8000);
  await must('PUT', 'settings/confirm-again', { value: '8h', ownPassword: admin.password });
  await person.click('[data-action=standing-approval]');
  await person.wait(`document.querySelector('#modal [data-confirmed]')`, 'the quiet line', 8000);
  // This proof is about an hour old. Shortly after midnight it is from yesterday, and the note gives the date.
  assert.match(await person.text('#modal [data-confirmed]'), /^Confirmed (\d{1,2} \w+ \d{4}, )?\d\d:\d\d( [A-Z]{3,4})? when you signed in at Microsoft\.$/);
  await person.fill('#standing-form-reason', 'Given at Microsoft.');
  await must('PUT', 'settings/confirm-again', { value: 'always' });
  await person.click('#standing-form-submit');
  await person.wait(`document.querySelector('.confirm-again')`, 'the question', 8000);
  assert.equal(await person.exists('.confirm-again input'), false);
  assert.equal(await person.text('.confirm-again [data-again]'), 'Sign in at Microsoft');
  await looks('ended-meanwhile-microsoft', '.confirm-again', person);
  await person.click('.confirm-again [data-again]');
  await pick(await browser.popup((u) => u.startsWith('https://localhost:'), 'the Microsoft window'));
  await person.wait(`!document.querySelector('#modal').open`, 'the approval', 20000);
  assert.equal((await approvals()).find((a) => a.state === 'active').reason, 'Given at Microsoft.');
  phase('microsoft');
}));
