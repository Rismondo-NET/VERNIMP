// A place with its own maintenance window, in the real console and API on the loopback lab doubles. All credentials
// are disposable. With VERNIMP_SHOTS the states are kept as pictures at 390, 1280 and 1920 px, light and dark.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test as step } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch, poll } from './browser.mjs';
import { startDevServer } from './devserver.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-place-window-'));
const admin = { username: 'admin', password: randomUUID() };
const js = JSON.stringify, KIND = 'system.global/admin-server-cert';
let dev, browser, page, s, client, broken = '';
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
const get = async (path) => (await client.call('GET', '/api/v1/' + path)).body;
const request = async (path, body, method = 'POST') => {
  const { status, body: result } = await client.call(method, '/api/v1/' + path, body);
  assert.ok(status < 300, `${path} returned ${status}: ${js(result)}`);
  return result;
};
const until = (what, read, ok, timeout = 30000) => { let last; return poll(async () => `${what}: ${js(last)?.slice(0, 1500)}`, async () => { last = await read(); return ok(last) && last; }, timeout); };
const says = (selector, pattern, timeout = 15000) => page.wait(`(() => { const e = document.querySelector(${js(selector)}); return !!e && ${pattern}.test(e.innerText.replace(/\\s+/g, ' ')); })()`, `${selector} to say ${pattern}`, timeout);
const wait = (selector, timeout = 12000) => page.wait(`document.querySelector(${js(selector)})?.getClientRects().length`, selector, timeout);
const go = async (hash, heading) => {
  await page.eval(`document.querySelector('#modal').open && document.querySelector('#modal').close(); location.hash = '#settings'`);
  await page.wait(`!document.querySelector('#modal').open && location.hash.startsWith('#settings')`, 'the page in between');
  await page.eval(`location.hash = ${js(hash)}`);
  await page.wait(`${heading}.test(document.querySelector('#main h1')?.textContent || '')`, 'the page ' + hash);
};
const openPlace = () => page.eval(`(() => { const d = document.querySelector('#place-${at.place}'); if (d) d.open = true; return !!d; })()`);
const shot = async (name) => {
  for (const width of [390, 768, 1920, 1280]) {
    await page.size(width, width === 390 ? 844 : 900);
    const over = await page.eval(`(() => { const m = document.querySelector('#modal'); return [document.documentElement.scrollWidth - innerWidth, m.open ? m.scrollWidth - m.clientWidth : 0]; })()`);
    assert.ok(Math.max(...over) <= 0, `${name} at ${width}: ${over} px too wide`);
    if (!process.env.VERNIMP_SHOTS || width === 768) continue;
    for (const scheme of ['light', 'dark']) { await page.scheme(scheme); await page.shot(`${name}-${width}-${scheme}`, { viewport: true }); }
  }
  await page.scheme('light');
};

before(async () => {
  dev = await startDevServer({ root, outDir, go: 'go' });
  s = dev.info;
  client = dev.client();
  await request('bootstrap', { ...admin, token: s.bootstrapToken });
  await request('session', admin);
  at.ca = (await request('ca-profiles', { name: 'Example CA', environment: 'lab', allowLoopback: true, directoryUrl: s.ca.directoryUrl, tlsRootsPem: s.ca.tlsRootsPem, issuerRootsPem: s.ca.issuerRootsPem })).id;
  at.dns = (await request('dns-profiles', { name: 'Example DNS', provider: s.dnsProviderId, environment: 'lab', zones: [s.zone], allowLoopback: true, credential: { management_url: s.dns.managementUrl, dns_address: s.dns.dnsAddress } })).id;
  const info = s.device;
  at.connection = (await request('connection-profiles', { name: 'Mail gateway', adapter: s.adapterType, host: info.host, port: info.port, environment: 'lab', pins: [info.pin], token: info.token, allowLoopback: true })).id;
  at.consumer = (await request('consumers', { name: 'Mail gateway', connectionProfileId: at.connection, adapter: s.adapterType })).id;
  at.certificate = (await request('certificates', { name: `mail.${s.zone}`, names: [`mail.${s.zone}`], caProfileId: at.ca, dnsProfileId: at.dns, environment: 'lab', keyPolicy: 'ecdsa-p256' })).id;
  await request('approvals', { kind: 'single_use', action: 'pair', password: admin.password, objects: [{ type: 'certificate', id: at.certificate }, { type: 'consumer', id: at.consumer }, { type: 'binding_place', id: `${KIND} {}` }] });
  await request(`consumers/${at.consumer}/bindings`, { certificateId: at.certificate, kind: KIND, params: {}, endpoints: [{ host: info.host, port: info.port, sni: `mail.${s.zone}` }] });
  await request(`certificates/${at.certificate}/issue`);
  await until('version 1 in use', () => get('consumers/' + at.consumer), (c) => c.bindings[0]?.deployment?.stage === 'verified');
  // The system may only be changed at night, in a window that is closed now.
  const hour = (new Date().getUTCHours() + 6) % 24, pad = (n) => String(n).padStart(2, '0');
  await request(`consumers/${at.consumer}/delivery-window`, { current: 'off', days: 'daily', startUtc: `${pad(hour)}:00`, endUtc: `${pad((hour + 2) % 24)}:00`, timeZone: 'UTC' }, 'PUT');
  at.place = (await get('consumers/' + at.consumer)).bindings[0].id;
  browser = await launch({ spki: s.tlsSpkiSha256, shots: process.env.VERNIMP_SHOTS || outDir });
  page = await browser.newPage();
  await page.goto(s.url);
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

test('a place follows its system until it gets a window of its own', async () => {
  await go('#systems/' + at.connection, /^Mail gateway/);
  assert.ok(await openPlace(), 'the place row');
  await says('#main', /Maintenance window Same as the system Every day, \d\d:00 to \d\d:00 UTC\./);
  await page.eval(`document.querySelector('[popovertarget="place-more-${at.place}"]').click()`);
  await wait('[data-action=delivery-window][data-place]');
  await shot('01-place-follows');
  await page.click('[data-action=delivery-window][data-place]');
  await wait('#delivery-window-form form');
  await says('#modal', /Its own window replaces the one of the system\. Blackout periods still apply\./);
  await says('#modal', /Same as the system: Every day, \d\d:00 to \d\d:00 UTC\./);
  await says('#window-impact', /Earliest queue entry/);
  await shot('02-dialog-follows');
  await page.eval(`(() => { const f = document.querySelector('#delivery-window-form [name$=days]'); f.value = 'off'; f.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await says('#window-impact', /Now · No time restriction/);
  await shot('03-dialog-any-time');
  await page.click('#delivery-window-form button[type=submit]');
  await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');
  const b = await until('the own window', () => get('consumers/' + at.consumer), (c) => c.bindings[0].deliveryWindow?.days === 'off');
  assert.equal(b.bindings[0].deliveriesHeld, undefined, 'nothing holds the place');
  assert.ok(b.deliveriesHeld, 'the system itself is still held');
});

test('the place and the system say which window applies', async () => {
  await go('#systems/' + at.connection, /^Mail gateway/);
  assert.ok(await openPlace(), 'the place row');
  await says('#main', /Maintenance window Any time Its own window, instead of the system’s\./);
  await shot('04-place-own');
  await page.eval(`document.querySelector('#system-settings').open = true`);
  await says('#main', /One place has a window of its own: .*\(any time\)\. Change it at the place\./);
  await page.eval(`document.querySelector('#system-settings').scrollIntoView()`);
  await shot('05-system-settings');
  await page.click('#main [data-action=delivery-window]:not([data-place])');
  await wait('#delivery-window-form form');
  await says('#modal', /for the places without their own window/);
  await says('#window-impact', /Every certificate here keeps to the window of its own place\./);
  await shot('06-system-dialog');
});
