// F221: one EST profile answers at the address without a label too, in the real console and API on the loopback
// dev server. All credentials are disposable. With VERNIMP_SHOTS the states are kept at 390, 1280 and 1920 px,
// light and dark.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test as step } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-est-without-label-'));
const admin = { username: 'admin', password: randomUUID() };
const js = JSON.stringify;
let dev, browser, page, client, broken = '';
const at = {};

const test = (name, body) => step(name, async () => {
  assert.equal(broken, '', 'an earlier step failed');
  try {
    await body();
    assert.deepEqual(page.problems, [], 'the console reported a problem');
  } catch (error) {
    broken = name;
    error.message += '\nThe page said: ' + await page.eval(`(document.querySelector('#modal[open]') || document.querySelector('#main')).innerText.replace(/\\s+/g, ' ').slice(0, 1500)`).catch(() => '');
    throw error;
  }
});
const must = async (method, path, body) => {
  const { status, body: result } = await client.call(method, '/api/v1/' + path, body);
  assert.ok(status < 300, `${path} returned ${status}: ${js(result)}`);
  return result;
};
const says = (selector, pattern, timeout = 15000) => page.wait(`(() => { const e = document.querySelector(${js(selector)}); return !!e && ${pattern}.test(e.innerText.replace(/\\s+/g, ' ')); })()`, `${selector} to say ${pattern}`, timeout);
const go = async (id) => {
  await page.eval(`document.querySelector('#modal').open && document.querySelector('#modal').close(); location.hash = '#settings'`);
  await page.wait(`!document.querySelector('#modal').open && location.hash === '#settings'`, 'the page in between');
  await page.eval(`location.hash = ${js('#settings/scep/' + id)}`);
  await page.wait(`/Address without a label/.test(document.querySelector('#main')?.innerText || '')`, 'the profile ' + id);
};
const shot = async (name) => {
  const viewport = await page.eval(`!!document.querySelector('#modal')?.open`);
  for (const width of [390, 768, 1920, 1280]) {
    await page.size(width, width === 390 ? 844 : 900);
    const over = await page.eval(`(() => { const m = document.querySelector('#modal'); return [document.documentElement.scrollWidth - innerWidth, m.open ? m.scrollWidth - m.clientWidth : 0]; })()`);
    assert.ok(Math.max(...over) <= 0, `${name} at ${width}: ${over} px too wide`);
    if (!process.env.VERNIMP_SHOTS || width === 768) continue;
    for (const scheme of ['light', 'dark']) { await page.scheme(scheme); await page.shot(`${name}-${width}-${scheme}`, { viewport }); }
  }
  await page.scheme('light');
};
const row = () => page.eval(`[...document.querySelectorAll('#main dt')].find((d) => d.textContent === 'Address without a label')?.nextElementSibling.innerText.replace(/\\s+/g, ' ')`);
// What an EST client gets at the address without a label: only the status counts here.
const cacerts = () => new Promise((done, fail) => {
  const req = httpsRequest(dev.info.estUrl + '/.well-known/est/cacerts', { ca: dev.info.tlsCertPem }, (res) => { res.resume(); res.on('end', () => done(res.statusCode)); });
  req.on('error', fail);
  req.end();
});

before(async () => {
  dev = await startDevServer({ root, outDir, go: 'go' });
  client = dev.client();
  await must('POST', 'bootstrap', { ...admin, token: dev.info.bootstrapToken });
  await must('POST', 'session', admin);
  const ca = (await must('POST', 'issuing-cas', { name: 'Example Device CA', environment: 'lab' })).id;
  const profile = (name) => must('POST', 'scep-profiles', { name, caId: ca, protocol: 'est', authorization: 'one_time', validityDays: 30, allowRenewal: true,
    extendedKeyUsages: ['server_auth'], names: { dns: ['*.example.test'] } });
  at.points = (await profile('Access points')).id;
  at.phones = (await profile('Desk phones')).id;
  browser = await launch({ spki: dev.info.tlsSpkiSha256, shots: process.env.VERNIMP_SHOTS || outDir, profileRoot: outDir });
  page = await browser.newPage();
  await page.goto(dev.info.url);
  await page.wait(`document.querySelector('#signin-username')?.getClientRects().length`, 'the sign-in');
  await page.fill('#signin-username', admin.username);
  await page.fill('#signin-password', admin.password);
  await page.click('#sign-in-submit');
  await page.wait(`document.querySelector('#shell:not([hidden]) #main h1')`, 'the console');
});
after(async () => {
  await browser?.close();
  await dev?.stop();
  await rm(outDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

test('the address without a label is off until an administrator lets one profile answer there', async () => {
  assert.equal(await cacerts(), 404, 'off by default');
  await go(at.points);
  assert.match(await row(), /^Off\. No profile answers there now\./);
  await page.eval(`document.querySelector('#main [data-action=scep-without-label]').scrollIntoView({ block: 'center' })`);
  await shot('07-est-off');
  await page.click('#main [data-action=scep-without-label]');
  await says('#modal', /Let Access points answer without a label/);
  await shot('08-est-dialog');
  await page.click('#scep-decision-confirm');
  await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');
  await page.wait(`/\\/\\.well-known\\/est Copy/.test(${'[...document.querySelectorAll("#main dt")].find((d) => d.textContent === "Address without a label")?.nextElementSibling.innerText || ""'})`, 'the address');
  assert.equal(await cacerts(), 200, 'the profile answers there');
  await page.eval(`document.querySelector('#main [data-action=scep-without-label]').scrollIntoView({ block: 'center' })`);
  await shot('09-est-on');
});

test('another profile names the one that answers there, and stopping gives the old answer', async () => {
  await go(at.phones);
  assert.match(await row(), /Access points answers there now\./);
  await page.click('#main [data-action=scep-without-label]');
  await says('#modal', /Access points answers there now\. Its clients that use this address then reach Desk phones/);
  await shot('10-est-replace-dialog');
  await page.eval(`document.querySelector('#scep-decision-cancel').click()`);
  // The holder is turned off: both pages say that nobody gets an answer, and a profile that is off cannot take it.
  const profile = async (id, enabled) => {
    const { name, protocol, caId, authorization, names, keyTypes, keyUsages, extendedKeyUsages, validityDays, allowRenewal, renewalDays, maxPerHour } = await must('GET', 'scep-profiles/' + id);
    await must('PUT', 'scep-profiles/' + id, { name, protocol, caId, authorization, names, keyTypes, keyUsages, extendedKeyUsages, validityDays, allowRenewal, renewalDays, maxPerHour, enabled });
  };
  await profile(at.points, false);
  assert.equal(await cacerts(), 404, 'nobody answers there');
  await go(at.points);
  assert.match(await row(), /Nobody gets an answer there now, because this profile is turned off\./);
  await page.eval(`document.querySelector('#main [data-action=scep-without-label]').scrollIntoView({ block: 'center' })`);
  await shot('13-est-holder-off');
  await go(at.phones);
  assert.match(await row(), /Access points is chosen for it and turned off, so nobody gets an answer there now\./);
  await profile(at.points, true);
  await profile(at.phones, false);
  await go(at.phones);
  assert.match(await row(), /Turn on this profile first\. Then it can answer there\. Turn on$/);
  const refused = await client.call('PUT', `/api/v1/scep-profiles/${at.phones}/without-label`, { on: true, current: at.points });
  assert.equal(refused.status, 409);
  assert.equal(await cacerts(), 200, 'the present one keeps answering');
  await go(at.points);
  await page.click('#main [data-action=scep-without-label]');
  await says('#modal', /Stop answering without a label/);
  await page.click('#scep-decision-confirm');
  await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');
  await page.wait(`/^Off\\./.test(${'[...document.querySelectorAll("#main dt")].find((d) => d.textContent === "Address without a label")?.nextElementSibling.innerText || ""'})`, 'off again');
  assert.equal(await cacerts(), 404, 'the same answer as before');
});
