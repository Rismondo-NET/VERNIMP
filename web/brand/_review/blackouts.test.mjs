// A blackout period from the first warning to the one delivery that goes anyway. Real console and API on the loopback
// lab doubles, and the rules of the next step without a browser. All credentials are disposable.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test as step } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { launch, poll } from './browser.mjs';
import { startDevServer } from './devserver.mjs';

const HOUR = 3600e3, DAY = 24 * HOUR;

step('what goes by itself says until when it waits, and the button is there only where it helps', () => {
  const V = { ui: { dateTime: (x) => 'at ' + x, clock: { now: () => Date.parse('2026-12-24T10:00:00Z') } } };
  vm.runInContext(readFileSync(new URL('../../static/model.js', import.meta.url), 'utf8'), vm.createContext({ window: { Vernimp: V }, Intl }));
  const held = { deliveriesHeld: { until: '2027-01-07T06:00:00Z', blackout: { name: 'Year end' } } };
  const place = (used, change = {}) => ({ id: 'b1', kind: 'x', versions: [{ number: 2, notAfter: '2027-06-01T00:00:00Z' }, { number: 1, notAfter: used }],
    deployment: { state: 'succeeded', mode: 'deploy', versionNumber: 1, bindings: [{ bindingId: 'b1' }], endpoints: [] }, endpoints: [], ...change });
  const next = (b, c = held) => V.model.nextStep(b, c);
  const calm = next(place('2027-03-01T00:00:00Z'));
  assert.deepEqual([calm.label, calm.primary, calm.waits], ['Deliver now…', false, true]);
  assert.match(calm.note, /^Version 2 is ready and waits\. Blackout period “Year end”\. Nothing new is delivered until at 2027-01-07/);
  assert.doesNotMatch(calm.note, /before that/);
  const early = next(place('2027-01-02T00:00:00Z'));
  assert.equal(early.primary, true, 'the version in use ends first');
  assert.match(early.note, /The one in use ends at 2027-01-02T00:00:00Z, before that\.$/);
  // One that was already in line, and a first one that was asked for, can start now as well.
  const line = (evidence) => next(place('2027-03-01T00:00:00Z', { deployment: { state: 'pending', mode: 'deploy', versionNumber: 2, failure: { code: 'delivery_window_closed', evidence }, bindings: [{ bindingId: 'b1' }], endpoints: [] } }));
  const inLine = line({});
  assert.deepEqual([inLine.kind, inLine.label, inLine.version, inLine.waits], ['deliver', 'Deliver now…', 2, true]);
  // One that has started waits at a single place, and cannot be let go there.
  const within = line({ started: true });
  assert.equal(within.kind, 'wait');
  assert.match(within.note, /^The delivery of version 2 waits\. Blackout period “Year end”\. .* It then goes on by itself\.$/);
  assert.equal(next(place('2027-03-01T00:00:00Z', { deployment: { state: 'pending', mode: 'deploy', versionNumber: 2, bindings: [{ bindingId: 'b1' }], endpoints: [] } })).kind, 'wait', 'what runs is finished');
  const first = next(place('2027-03-01T00:00:00Z', { deployment: null, firstDelivery: 'automatic', waiting: { opensAt: '2027-01-07T06:00:00Z' } }));
  assert.deepEqual([first.label, first.version], ['Deliver now…', 2]);
  // A person has to approve it, so it does not wait for the end only.
  assert.equal(next(place('2027-03-01T00:00:00Z', { approvalNeeded: true })).primary, true);
  // Delivered or without a rule nothing is different.
  assert.equal(next(place('2027-03-01T00:00:00Z', { deployment: { state: 'succeeded', mode: 'deploy', versionNumber: 2, bindings: [{ bindingId: 'b1' }], endpoints: [] } })).kind, next(place('x', { deployment: { state: 'succeeded', mode: 'deploy', versionNumber: 2, bindings: [{ bindingId: 'b1' }], endpoints: [] } }), {}).kind);
  assert.equal(next(place('2027-03-01T00:00:00Z'), {}).label, 'Deliver');
  assert.match(next(place('2027-03-01T00:00:00Z'), { deliveriesHeld: { until: null } }).note, /The maintenance window has to be corrected first\. The one in use ends at [^,]*\.$/);
});

step('while a rule holds the system, the delivery dialogs say so and stay what they are otherwise', () => {
  let reloaded = 0;
  const V = { app: { session: { user: { role: 'admin' } }, reload: () => { reloaded++; } }, actions: { register() {} }, api: { isSample: () => false }, forms: {}, views: {} };
  const ctx = vm.createContext({ window: { Vernimp: V }, URLSearchParams, Intl });
  for (const script of ['ui', 'parts', 'tables', 'model']) vm.runInContext(readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8'), ctx);
  const said = [];
  V.ui.toast = (text) => said.push(text);
  vm.runInContext(readFileSync(new URL('../../static/views-blackouts.js', import.meta.url), 'utf8'), ctx);
  const request = () => ['deploy', { body: { versionNumber: 2 } }], question = { action: 'deliver' };
  const spec = { heading: 'Deliver version 2 to fw', body: V.ui.html`<p>Where it goes</p>`, confirm: 'Deliver', done: 'x', question, request, details: () => '', detailsRequired: true };
  const place = (deployment) => ({ id: 'b1', certificateId: 'c1', reviewToken: 'r1', kind: 'x', versions: [], deployment });
  const system = (deployment, more = { deliveriesHeld: { until: '2027-01-07T06:00:00Z', blackout: { name: 'Year end' } } }) => ({ id: 's1', name: 'Example firewall', bindings: [place(deployment), { id: 'b2', certificateId: 'c1', reviewToken: 'r2', versions: [] }, { id: 'b3', certificateId: 'c2', reviewToken: 'r3', versions: [] }], ...more });
  const now = (consumer, version = 2) => V.blackouts.now(spec, { consumer, certificateId: 'c1', version });
  assert.equal(now(system(null, {})), spec, 'no rule');
  assert.equal(now(undefined), spec);
  for (const d of [null, { state: 'needs_attention', mode: 'deploy', versionNumber: 2, jobId: 'j1' }]) {
    const held = now(system(d));
    assert.match(String(held.body.text), /Blackout period “Year end”\. Nothing new is delivered until .*This one delivery goes out anyway\. Later ones wait again\..*Where it goes/);
    assert.deepEqual([held.heading, held.confirm, held.request, held.question, held.detailsRequired, held.reason], ['Deliver to Example firewall now', 'Deliver now', request, question, true, undefined]);
  }
  const waits = { state: 'pending', mode: 'deploy', versionNumber: 2, jobId: 'j1', failure: { code: 'delivery_window_closed' }, bindings: [] };
  const let_go = now(system(waits));
  assert.equal(js(let_go.request()), js(['runJobNow', { params: { id: 'j1' }, body: { reviewedBindings: ['r1', 'r2'] } }]), 'what waits is only let go, for the places that are shown');
  assert.deepEqual([let_go.question, let_go.detailsRequired, let_go.confirm], [null, false, 'Deliver now']);
  // The answer says what happened, also when somebody was faster.
  assert.equal(let_go.done, '');
  for (const result of [{ started: true, state: 'queued' }, { started: false, state: 'running' }, { started: false, state: 'queued' }, { started: false, state: 'succeeded' }, { started: false, state: 'needs_attention' }]) let_go.after(result);
  assert.deepEqual(said, ['Delivery started.', 'Nothing was changed. The delivery is already running.', 'Nothing was changed. The delivery goes on by itself.',
    'Nothing was changed. The delivery is already finished.', 'Nothing was changed. The delivery has stopped.']);
  assert.equal(reloaded, 5);
  assert.equal(now(system({ ...waits, failure: { code: 'delivery_window_closed', evidence: { started: true } } })).request, request, 'one that has started is not let go');
  assert.equal(now(system(waits), 3).request, request, 'another version is a delivery of its own');
  assert.match(now(system(null, { deliveriesHeld: { until: '2027-01-07T06:00:00Z' } })).body.text, /The maintenance window is closed until .*goes out anyway/);
});

const root = fileURLToPath(new URL('../../../', import.meta.url));
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-blackouts-'));
const admin = { username: 'admin', password: randomUUID() }, viewer = { username: 'reader', password: randomUUID() };
const js = JSON.stringify, KIND = 'system.global/admin-server-cert';
let dev, browser, page, s, client, broken = '';
const at = {}, production = {};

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
/** The new version is there before its order has ended. Until then the page shows the order and not the next step. */
const renewed = (version) => until('version ' + version, () => get('certificates/' + at.certificate), (c) => c.currentVersion === version && c.next.kind !== 'running');
const until = (what, read, ok, timeout = 30000) => { let last; return poll(async () => `${what}: ${js(last)?.slice(0, 1500)}`, async () => { last = await read(); return ok(last) && last; }, timeout); };
const says = (selector, pattern, timeout = 15000, p = page) => p.wait(`(() => { const e = document.querySelector(${js(selector)}); return !!e && ${pattern}.test(e.innerText.replace(/\\s+/g, ' ')); })()`, `${selector} to say ${pattern}`, timeout);
const wait = (selector, timeout = 12000) => page.wait(`document.querySelector(${js(selector)})?.getClientRects().length`, selector, timeout);
const go = async (hash, heading, p = page) => {
  await p.eval(`document.querySelector('#modal').open && document.querySelector('#modal').close(); location.hash = '#settings'`);
  await p.wait(`!document.querySelector('#modal').open && location.hash.startsWith('#settings')`, 'the page in between');
  await p.eval(`location.hash = ${js(hash)}`);
  await p.wait(`${heading}.test(document.querySelector('#main h1')?.textContent || '')`, 'the page ' + hash);
};
const primaryIs = (label) => page.wait(`[...document.querySelectorAll('#main .primary')].filter((b) => b.getClientRects().length).map((b) => b.textContent.trim()).join() === ${js(label)}`, `one main button: ${label}`, 15000);
const press = (label, root = '#main') => page.eval(`[...document.querySelectorAll(${js(root + ' button')})].find((b) => b.getClientRects().length && b.textContent.trim() === ${js(label)}).click()`);
const posts = (path) => page.requests.filter((r) => r.method === 'POST' && new RegExp(path).test(r.url)).length;
/** Every state fits every width. With VERNIMP_SHOTS it is also kept as a picture. */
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
const signIn = async (p, user) => {
  await p.goto(s.url);
  await p.wait(`document.querySelector('#signin-username')?.getClientRects().length`, 'the sign-in');
  await p.fill('#signin-username', user.username);
  await p.fill('#signin-password', user.password);
  await p.click('#sign-in-submit');
  await p.wait(`document.querySelector('#shell:not([hidden]) #main h1')`, 'the console');
};
const binding = async (x = at) => (await get('consumers/' + x.consumer)).bindings.find((b) => b.kind === KIND);
const verified = (version, x = at) => until(`version ${version} in use`, () => binding(x), (b) => b.deployment?.versionNumber === version && b.deployment.stage === 'verified');
const connect = async (x, name, info) => {
  x.connection = (await request('connection-profiles', { name, adapter: s.adapterType, host: info.host, port: info.port, environment: 'lab', pins: [info.pin], token: info.token, allowLoopback: true })).id;
  x.consumer = (await request('consumers', { name, connectionProfileId: x.connection, adapter: s.adapterType })).id;
  x.certificate = (await request('certificates', { name: `${x.host}.${s.zone}`, names: [`${x.host}.${s.zone}`], caProfileId: at.ca, dnsProfileId: at.dns, environment: 'lab', keyPolicy: 'ecdsa-p256' })).id;
  await request('approvals', { kind: 'single_use', action: 'pair', password: admin.password, objects: [{ type: 'certificate', id: x.certificate }, { type: 'consumer', id: x.consumer }, { type: 'binding_place', id: `${KIND} {}` }] });
  await request(`consumers/${x.consumer}/bindings`, { certificateId: x.certificate, kind: KIND, params: {}, endpoints: [{ host: info.host, port: info.port, sni: `${x.host}.${s.zone}` }] });
  await request(`certificates/${x.certificate}/issue`);
  await verified(1, x);
};
const local = (time) => new Date(time).toISOString().slice(0, 16);
const change = async (id, times) => {
  const p = (await get('blackouts')).blackouts.find((x) => x.id === id);
  await request('blackouts/' + id, { name: p.name, reason: p.reason, starts: p.starts, ends: p.ends, timeZone: p.timeZone, allSystems: p.allSystems, consumerIds: p.systems.map((x) => x.id), revision: p.revision, ...times }, 'PUT');
};

before(async () => {
  dev = await startDevServer({ root, outDir, go: 'go' });
  s = dev.info;
  client = dev.client();
  await request('bootstrap', { ...admin, token: s.bootstrapToken });
  await request('session', admin);
  at.ca = (await request('ca-profiles', { name: 'Example CA', environment: 'lab', allowLoopback: true, directoryUrl: s.ca.directoryUrl, tlsRootsPem: s.ca.tlsRootsPem, issuerRootsPem: s.ca.issuerRootsPem })).id;
  at.dns = (await request('dns-profiles', { name: 'Example DNS', provider: s.dnsProviderId, environment: 'lab', zones: [s.zone], allowLoopback: true, credential: { management_url: s.dns.managementUrl, dns_address: s.dns.dnsAddress } })).id;
  await connect(Object.assign(at, { host: 'fw' }), 'Example firewall', s.device);
  browser = await launch({ spki: s.tlsSpkiSha256, shots: process.env.VERNIMP_SHOTS || outDir });
  page = await browser.newPage();
  await signIn(page, admin);
});
after(async () => {
  await browser?.close();
  await dev?.stop();
  await rm(outDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

test('the dialog answers for the values that are typed, in their zone', async () => {
  await go('#settings/blackouts', /^Blackout periods$/);
  await primaryIs('Add a period…');
  await says('#main', /does not hold agent updates, a change of the root certificate that agents trust, or what a person or an approved assistant starts/);
  await shot('01-empty');
  await press('Add a period…');
  await wait('#blackout-form form');
  await says('#blackout-effects', /Choose the times and the systems/);
  // The message counts down with the fields, and goes with the last one.
  const [starts, ends] = [local(Date.now() + 2 * DAY), local(Date.now() + 3 * DAY)];
  await page.click('#blackout-form button[type=submit]');
  await says('#blackout-form .form-error', /^4 fields need attention/);
  await page.fill('#blackout-form [name$=name]', 'Year end');
  await page.fill('#blackout-form [name$=timeZone]', 'UTC');
  await page.fill('#blackout-form [name$=reason]', 'No changes while the accounts are closed');
  await page.fill('#blackout-form [name$=starts]', starts);
  await says('#blackout-form .form-error', /^One field needs attention/);
  await page.fill('#blackout-form [name$=ends]', local(Date.now() + DAY));
  await page.click('#blackout-form button[type=submit]');
  await says('#modal', /Choose a time after the start\./);
  await page.fill('#blackout-form [name$=ends]', ends);
  await page.wait(`document.querySelector('#blackout-form .form-error').textContent === ''`, 'the message to go');
  await says('#blackout-effects', /No certificate is affected\./);
  // An answer to other values is withdrawn at once.
  const typed = (field, value) => page.eval(`(() => { const i = document.querySelector('#blackout-form [name$=${field}]'); i.value = ${js(value)}; i.dispatchEvent(new Event('input', { bubbles: true })); return document.querySelector('#blackout-effects').innerText; })()`);
  assert.match(await typed('ends', local(Date.now() + 4 * DAY)), /^\s*Checking which certificates are affected…\s*$/);
  // The clocks change on the last Sunday of March and of October.
  const sunday = (month) => { const d = new Date(Date.UTC(new Date().getUTCFullYear() + 1, month, 31)); d.setUTCDate(31 - d.getUTCDay()); return d.toISOString().slice(0, 10); };
  await typed('timeZone', 'Europe/Vienna');
  await typed('starts', sunday(2) + 'T02:30');
  await typed('ends', sunday(2) + 'T12:00');
  await says('#blackout-effects', /From .* Mar \d+, 03:00 (CEST|GMT\+2) to .* Mar \d+, 12:00 (CEST|GMT\+2)\. 02:30 does not exist on that day, because the clocks change\. .*03:00 (CEST|GMT\+2) counts\./);
  await shot('02-clock-change');
  await typed('starts', sunday(9) + 'T01:00');
  await typed('ends', sunday(9) + 'T02:30');
  await says('#blackout-effects', /01:00 (CEST|GMT\+2) to .* Oct \d+, 02:30 (CEST|GMT\+2)\. 02:30 comes twice on that day, because the clocks change\. The first one counts/);
  await page.click('#blackout-form-cancel, #modal [id$=-cancel]');
  await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');
});

test('a warning is on the page before the period is saved, and the list says what it means', async () => {
  const { notAfter } = (await get('certificates/' + at.certificate)).versions[0];
  await press('Add a period…');
  await wait('#blackout-form form');
  await page.fill('#blackout-form [name$=name]', 'Year end');
  await page.fill('#blackout-form [name$=reason]', 'No changes while the accounts are closed');
  await page.fill('#blackout-form [name$=timeZone]', 'UTC');
  await page.fill('#blackout-form [name$=starts]', local(Date.now() + 2 * DAY));
  // Saved at once, before the answer is there: the answer comes first, and the entries stay.
  await page.eval(`(() => { const i = document.querySelector('#blackout-form [name$=ends]'); i.value = ${js(local(Date.parse(notAfter) + 3 * DAY))}; i.dispatchEvent(new Event('input', { bubbles: true })); document.querySelector('#blackout-form button[type=submit]').click(); })()`);
  await says('#blackout-effects', /^ ?Not saved yet\. Read what this means, then save again\. From .*1 certificate ends before a new version can be delivered\. Renew it in time for a delivery before .* UTC.*fw\..* on Example firewall ends .* UTC\. A new version can be delivered from .* UTC\./);
  assert.equal((await get('blackouts')).blackouts.length, 0);
  assert.equal(await page.eval(`document.querySelector('#blackout-form [name$=name]').value`), 'Year end');
  await page.wait(`!document.querySelector('#blackout-form button[type=submit]').disabled`, 'the button');
  await shot('02-warning');
  await page.click('#blackout-form button[type=submit]');
  await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');
  await says('#main', /Year end.*1 certificate ends before a new version can be delivered.*Upcoming.*All systems.*1 ends too early/);
  await shot('03-list');
  at.period = (await get('blackouts')).blackouts[0].id;
});

test('certificate, system and overview name the period and lead out of it', async () => {
  await go('#certificates/' + at.certificate, /^fw/);
  await primaryIs('Renew now');
  await says('#main', /nothing is delivered to Example firewall at that time\. Renew it before .*Blackout period “Year end”/);
  await shot('04-certificate-before');
  await go('#systems/' + at.connection, /^Example firewall/);
  await page.eval(`document.querySelector('#system-settings').open = true`);
  await says('#main', /Blackout periods Year end, .* to .*No changes while the accounts are closed/);
  await shot('05-system-before');
  await go('#overview', /^Overview$/);
  await says('#main', /Year end: nothing new is delivered to any system from .* until .*, 1 certificate ends before a new version can be delivered/);
  await shot('06-overview-before');
});

test('in the period the renewed certificate waits, and every page says until when', async () => {
  await change(at.period, { starts: local(Date.now() - HOUR), ends: local(Date.now() + 5 * DAY) });
  await dev.control('POST', '/fixture/orders-aged?certificate=' + at.certificate);
  await request(`certificates/${at.certificate}/force-renew`);
  await renewed(2);
  await go('#certificates/' + at.certificate, /^fw/);
  await says('#main', /Version 2 is ready and waits\. Blackout period “Year end”\. Nothing new is delivered until/);
  await shot('07-certificate-waits');
  await go('#systems/' + at.connection, /^Example firewall/);
  await says('#main', /Version 2 is ready and waits\. Blackout period “Year end”/);
  await shot('08-system-waits');
  await go('#overview', /^Overview$/);
  await says('#main', /Year end: nothing new is delivered to any system until .*, 1 new version waits/);
  await go('#settings/blackouts', /^Blackout periods$/);
  await says('#main', /Running.*1 new version waits/);
  assert.equal((await binding()).deployment.versionNumber, 1);
});

test('Deliver now is the ordinary delivery, once, and the next version waits again', async () => {
  await go('#certificates/' + at.certificate, /^fw/);
  await page.wait(`[...document.querySelectorAll('#main button')].some((b) => b.getClientRects().length && b.textContent.trim() === 'Deliver now…')`, 'the button');
  await press('Deliver now…');
  await says('#modal', /Deliver to Example firewall now.*Blackout period “Year end”.*This one delivery goes out anyway\. Later ones wait again\./);
  await page.wait(`[...document.querySelectorAll('#modal button')].some((b) => b.textContent.trim() === 'Deliver now' && !b.disabled)`, 'the confirmation');
  assert.equal(await page.exists('#action-reason'), false, 'nothing more is asked than without a rule');
  await shot('09-deliver-now');
  page.clear();
  await press('Deliver now', '#modal');
  await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');
  assert.equal(posts('/deploy$'), 1);
  const { deployment } = await verified(2);
  // The page of a delivery that was in line when the period began.
  await go('#deployments/' + deployment.id, /^fw/);
  await page.wait(`Vernimp.current.data?.setupConsumer?.deliveriesHeld`, 'the delivery with its system');
  const draw = (started) => page.eval(`String(Vernimp.views.deployment.render({ ...Vernimp.current.data, state: 'pending', failure: { code: 'delivery_window_closed', summary: 'x', evidence: { blackout: 'Year end', opensAt: Vernimp.current.data.setupConsumer.deliveriesHeld.until, ...${js(started)} } } }).text)`);
  const drawn = await draw({});
  assert.match(drawn, /data-action="deliver"[^>]*>\s*Deliver now…/);
  assert.match(drawn, /Waits\.<\/strong> Blackout period “Year end”/);
  assert.match(drawn, /It then starts by itself/);
  assert.match(drawn, /To deliver earlier, choose Deliver now\./);
  const started = await draw({ started: true });
  assert.doesNotMatch(started, /Deliver now/);
  assert.match(started, /It then goes on by itself/);
  assert.match(started, /To deliver earlier, end the blackout period\./);
  await dev.control('POST', '/fixture/orders-aged?certificate=' + at.certificate);
  await request(`certificates/${at.certificate}/force-renew`);
  await renewed(3);
  await go('#systems/' + at.connection, /^Example firewall/);
  await says('#main', /Version 3 is ready and waits/);
});

test('in production the approval is the one of an ordinary delivery', async () => {
  await go('#settings/blackouts', /^Blackout periods$/);
  // The system gets its first certificate while nothing holds it.
  await change(at.period, { allSystems: false, consumerIds: [at.consumer] });
  await connect(Object.assign(production, { host: 'gate' }), 'Production firewall', s.production.device);
  assert.ok((await dev.control('POST', '/fixture/legacy-production-consumer?consumer=' + production.consumer)).ok);
  await change(at.period, { allSystems: true, consumerIds: [] });
  await go('#consumers/' + production.consumer, /^Production firewall/);
  const { id: place } = await binding(production);
  await page.eval(`(() => { const b = document.createElement('button'); b.dataset.action = 'redeploy'; b.dataset.consumer = ${js(production.consumer)}; b.dataset.binding = ${js(place)}; b.id = 'again'; document.querySelector('#main').append(b); b.click(); })()`);
  await says('#modal', /Deliver to Production firewall now.*This one delivery goes out anyway/);
  await page.wait(`document.querySelector('#modal #approval-heading')`, 'the approval', 15000);
  if (await page.exists('#approval-reason')) await page.fill('#approval-reason', 'The gateway needs it today');
  if (await page.exists('#approval-confirm')) await page.fill('#approval-confirm', await page.text('.approval-expected'));
  if (await page.exists('#approval-password')) await page.fill('#approval-password', admin.password);
  await shot('10-deliver-now-production');
  page.clear();
  await page.wait(`(() => { const b = document.querySelector('#modal button[type=submit], #modal .primary'); return b && !b.disabled; })()`, 'the confirmation');
  await page.click('#modal button[type=submit], #modal .primary');
  await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close', 20000);
  assert.deepEqual([posts('/approvals$'), posts('/redeploy$')], [1, 1]);
});

test('a viewer reads the rule and what it means, and has nothing to press', async () => {
  await request('users', { ...viewer, role: 'viewer', ownPassword: admin.password });
  const context = await browser.newContext(), p = await browser.newPage({ context });
  await signIn(p, viewer);
  await go('#settings/blackouts', /^Blackout periods$/, p);
  await says('#main', /Year end.*Running.*1 new version waits/, 15000, p);
  assert.deepEqual(await p.eval(`[...document.querySelectorAll('#main button')].filter((b) => /period|Change|Delete/.test(b.textContent)).length`), 0);
  await go('#certificates/' + at.certificate, /^fw/, p);
  await says('#main', /Version 3 is ready and waits/, 15000, p);
  assert.equal(await p.eval(`[...document.querySelectorAll('#main button')].filter((b) => /Deliver now/.test(b.textContent) && !b.disabled).length`), 0);
  await browser.disposeContext(context);
});

test('deleting the period ends it, and what waited is delivered by itself', async () => {
  await go('#settings/blackouts', /^Blackout periods$/);
  await page.click('#main [data-action=delete-blackout]').catch(async () => { await page.click('#main .row-menu summary, #main [aria-haspopup]'); await page.click('[data-action=delete-blackout]'); });
  await says('#modal', /Delete Year end\?.*The period ends now\. Deliveries that wait go on by themselves/);
  await shot('11-delete');
  await press('Delete period', '#modal');
  await says('#main', /No blackout periods/);
  await verified(3);
});
