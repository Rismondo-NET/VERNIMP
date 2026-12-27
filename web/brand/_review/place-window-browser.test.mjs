// A place with its own maintenance window, in the real console and API on the loopback lab doubles. All credentials
// are disposable. With VERNIMP_SHOTS the states are kept as pictures at 390, 1280 and 1920 px, light and dark.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync } from 'node:fs';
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
const shot = async (name, to = '') => {
  for (const width of [390, 768, 1920, 1280]) {
    await page.size(width, width === 390 ? 844 : 900);
    if (to) await page.eval(`document.querySelector(${js(to)}).scrollIntoView({ block: 'center' })`);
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
  const [startUtc, endUtc] = [`${pad(hour)}:00`, `${pad((hour + 2) % 24)}:00`];
  await request(`consumers/${at.consumer}/delivery-window`, { current: 'off', days: 'daily', startUtc, endUtc, timeZone: 'UTC' }, 'PUT');
  // Whether it ends the next day depends on the time of day of this run.
  at.window = `Every day, ${startUtc} to ${endUtc} UTC${endUtc < startUtc ? ', ends the next day' : ''}`;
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
  await says('#main', new RegExp(`Maintenance window Same as the system ${at.window}\\.`));
  await page.eval(`document.querySelector('[popovertarget="place-more-${at.place}"]').click()`);
  await wait('[data-action=delivery-window][data-place]');
  await shot('01-place-follows');
  await page.click('[data-action=delivery-window][data-place]');
  await wait('#delivery-window-form form');
  await says('#modal', /Its own window replaces the one of the system\. Blackout periods still apply\. A change that has started is finished\. A service that is delivered apart/);
  await says('#modal', new RegExp(`Same as the system: ${at.window}\\.`));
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
  // The closed settings speak for the whole system, so they do not say that nothing new comes before the night.
  await says('#system-settings > summary', /maintenance windows differ by place/);
  assert.doesNotMatch(await page.eval(`document.querySelector('#system-settings > summary').innerText`), /nothing new before/);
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

test('the page of the certificate does not show the window of the system for a place with its own', async () => {
  await go('#certificates/' + at.certificate, /^mail\./);
  await page.wait(`/Mail gateway/.test(document.querySelector('#main').innerText)`, 'its system');
  assert.doesNotMatch(await page.eval(`document.querySelector('#main').textContent`), /Outside maintenance window/);
  await shot('11-certificate');
});

test('a window that somebody else changed meanwhile is shown before anything is saved', async () => {
  await go('#systems/' + at.connection, /^Mail gateway/);
  assert.ok(await openPlace(), 'the place row');
  await page.eval(`document.querySelector('[popovertarget="place-more-${at.place}"]').click()`);
  await page.click('[data-action=delivery-window][data-place]');
  await wait('#delivery-window-form form');
  const [b] = (await get('consumers/' + at.consumer)).bindings;
  await request(`consumers/${at.consumer}/delivery-window`, { current: b.deliveryWindowReview, place: b.id, days: 'weekends', startUtc: '01:00', endUtc: '03:00', timeZone: 'UTC' }, 'PUT');
  await page.eval(`(() => { const f = document.querySelector('#delivery-window-form [name$=days]'); f.value = 'system'; f.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await page.click('#delivery-window-form button[type=submit]');
  await says('#modal', /This changed in the meantime\. The form shows what applies now\. Your entries were not saved\./);
  assert.equal(await page.eval(`document.querySelector('#delivery-window-form [name$=days]').value`), 'weekends');
  await says('#window-impact', /Earliest queue entry/);
  await shot('12-dialog-changed');
  assert.equal((await get('consumers/' + at.consumer)).bindings[0].deliveryWindow.days, 'weekends', 'nothing was saved over it');
});

test('the review of a new place and of a switch say which window applies afterwards', async () => {
  const second = (await request('certificates', { name: `gate.${s.zone}`, names: [`mail.${s.zone}`], caProfileId: at.ca, dnsProfileId: at.dns, environment: 'lab', keyPolicy: 'ecdsa-p256' })).id;
  await request(`certificates/${second}/issue`);
  await until('its version', () => get('certificates/' + second), (c) => c.currentVersion === 1);
  const draft = await request('system-setups', { connectionProfileId: at.connection, plan: { certificateId: at.certificate, unattended: true,
    places: [{ kind: 'user.setting/auth-cert', params: {}, endpoints: [{ host: s.device.host, port: s.device.authPort, sni: `mail.${s.zone}` }] }] } });
  at.setup = draft.id;
  await page.eval(`location.hash = ${js('#secure/' + draft.id)}`);
  await says('#main', /Maintenance window: its own, Saturday and Sunday, 01:00 to 03:00 UTC\. The certificate already has it on this system\./);
  await page.eval(`[...document.querySelectorAll('#main small')].find((e) => e.textContent.startsWith('Maintenance window')).scrollIntoView({ block: 'center' })`);
  await shot('14-new-place-review');
  // The other certificate is on no place here yet, so it takes the window along. With one place that follows the
  // system it takes that rule, and the review says so.
  await request('approvals', { kind: 'single_use', action: 'pair', password: admin.password, objects: [{ type: 'certificate', id: second }, { type: 'consumer', id: at.consumer }, { type: 'binding_place', id: 'user.setting/auth-cert {}' }] });
  await request(`consumers/${at.consumer}/bindings`, { certificateId: second, kind: 'user.setting/auth-cert', params: {}, firstDelivery: 'hold', endpoints: [{ host: s.device.host, port: s.device.authPort, sni: `mail.${s.zone}` }] });
  await go('#systems/' + at.connection, /^Mail gateway/);
  assert.ok(await openPlace(), 'the place row');
  await page.eval(`document.querySelector('[popovertarget="place-more-${at.place}"]').click()`);
  await page.click(`#place-more-${at.place} [data-action=switch-binding]`);
  await wait('#switch-form select');
  await page.eval(`(() => { const f = document.querySelector('#switch-form select'); f.value = ${js(second)}; f.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await page.click('#switch-form button[type=submit]');
  await says('#modal', new RegExp(`Maintenance window of this place afterwards Same as the system: ${at.window}`));
  await shot('15-switch-review');
});

test('a setup that stopped shows the rule of now, and its button agrees to exactly that', async () => {
  const own = async (days) => {
    const b = (await get('consumers/' + at.consumer)).bindings.find((x) => x.certificateId === at.certificate);
    await request(`consumers/${at.consumer}/delivery-window`, { current: b.deliveryWindowReview, place: b.id, days, startUtc: '', endUtc: '' }, 'PUT');
  };
  const { bindings } = await get('consumers/' + at.consumer);
  await request(`consumers/${at.consumer}/bindings/${bindings.find((b) => b.certificateId !== at.certificate).id}`, undefined, 'DELETE');
  await own('off');
  const read = () => get('system-setups/' + at.setup);
  const agreed = (await read()).review.revision;
  assert.equal((await request(`system-setups/${at.setup}/continue`, { revision: agreed })).needs, 'approval');
  // The window goes back to the one of the system before the approval of the pairing is given.
  await own('system');
  await request('approvals', { kind: 'single_use', action: 'pair', password: admin.password, objects: [{ type: 'certificate', id: at.certificate }, { type: 'consumer', id: at.consumer }, { type: 'binding_place', id: 'user.setting/auth-cert {}' }] });
  const stopped = await until('the stop', read, (x) => x.needs === 'repair');
  assert.notEqual(stopped.review.revision, agreed);
  await page.eval(`location.hash = '#settings'`);
  await page.eval(`location.hash = ${js('#secure/' + at.setup)}`);
  await says('#main', new RegExp(`It stopped\\. Read the cause.* Review .*maintenance window of this certificate on the system changed.*Maintenance window: the same as the system, ${at.window.replace('Every', 'every')}\\..* Continue Progress .*The cause is in the review above\\.`));
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('[data-action=secure-continue]')].map((b) => b.dataset.revision)`), [stopped.review.revision]);
  await shot('16-setup-stopped');
  await shot('17-setup-stopped-continue', '[data-action=secure-continue]');
  // Meanwhile somebody changes it again: the button that is still on the screen agrees to nothing.
  await own('off');
  const places = async () => (await get('consumers/' + at.consumer)).bindings.length;
  await page.eval(`document.querySelector('[data-action=secure-continue]').click()`);
  await says('#main', /Maintenance window: its own, any time\./);
  assert.equal(await places(), 1, 'nothing was added');
  await page.click('[data-action=secure-continue]');
  await until('the new place', places, (n) => n === 2);
});

test('a window of one minute promises no opening on any page', async () => {
  // The server refuses to save one, but an older version has. Its answers are kept by a test of the server.
  const answers = JSON.parse(readFileSync(new URL('./one-minute-window.json', import.meta.url), 'utf8'));
  await page.eval(`(() => { const real = window.fetch; window.fetch = async (url, options) => {
    const r = await real(url, options);
    if ((options?.method || 'GET') !== 'GET' || !window.oneMinute || !/consumers|certificates/.test(url) || !r.ok) return r;
    const body = await r.json();
    // Every system in the answer, wherever it stands in it.
    const put = (x) => {
      if (!x || typeof x !== 'object') return;
      if (Array.isArray(x.bindings) && x.adapter) Object.assign(x, window.oneMinute.system, { bindings: x.bindings.map(({ deliveryWindow, deliveriesHeld, ...b }) => b) });
      Object.values(x).forEach(put);
    };
    put(body);
    return new Response(JSON.stringify(body), { status: r.status, headers: { 'Content-Type': 'application/json' } });
  }; })()`);
  for (const [when, answer] of Object.entries(answers)) {
    await page.eval(`window.oneMinute = ${js(answer)}`);
    await go('#systems/' + at.connection, /^Mail gateway/);
    assert.ok(await openPlace(), 'the place row');
    await says('#system-settings > summary', /a maintenance window has to be corrected/);
    await says('#main', /Maintenance window Same as the system Every day, .* Automatic delivery blocked\. An administrator needs to correct the maintenance window\./);
    await page.eval(`document.querySelector('#system-settings').open = true`);
    const text = await page.eval(`document.querySelector('#main').innerText`);
    assert.doesNotMatch(text, /Next opening|Window open until|Too little time|nothing new before|As soon as a certificate is renewed/, when);
    await shot(`18-one-minute-${when}`, '#system-settings [data-action=delivery-window]');
    await go('#certificates/' + at.certificate, /^mail\./);
    await says('#main', /Automatic delivery blocked/);
    assert.doesNotMatch(await page.eval(`document.querySelector('#main').textContent`), /Next opening|Window open until|Too little time/, when);
  }
  await page.eval(`window.oneMinute = null`);
});
