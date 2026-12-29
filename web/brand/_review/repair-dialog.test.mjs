// From something that stopped to the certificate that is served again, in one dialog. Real console and API on the loopback
// lab doubles. The lab DNS server knows no credential, so a gate in front of it refuses every key but the current one: the
// key is the path of its management address. All credentials are disposable.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { createServer, request as forward } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test as step } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch, poll } from './browser.mjs';
import { startDevServer } from './devserver.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-repair-'));
const shots = process.env.VERNIMP_SHOTS || outDir;
const admin = { username: 'admin', password: randomUUID() };
const SERVICES = ['portal', 'mail', 'vpn', 'tickets', 'files', 'monitoring', 'timesheets', 'intranet', 'wiki', 'shop'];
const js = JSON.stringify;
let dev, browser, page, s, client, lab, gate, key = randomUUID();
const turned = {}; // how often the gate refused which key

let broken = '';
const test = (name, body) => step(name, async () => {
  assert.equal(broken, '', 'an earlier step failed');
  try {
    await body();
    assert.deepEqual(page.problems, [], 'the console reported a problem');
  } catch (error) {
    broken = name;
    const dialog = await page.eval(`document.querySelector('#modal[open]')?.innerText.replace(/\\s+/g, ' ').slice(0, 1200) || ''`).catch(() => '');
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
// When each step of the two newest jobs began and ended, so that a slow one names itself.
const stepsOfNewest = async () => (await Promise.all((await get('jobs')).jobs.slice(0, 2).map(async (job) => {
  const { kind, createdAt, steps = [] } = await get('jobs/' + job.id);
  const at = (time) => time ? `${((Date.parse(time) - Date.parse(createdAt)) / 1000).toFixed(1)} s` : 'open';
  return `\n${kind}: ` + steps.map((s) => `${s.name} ${s.state} ${at(s.intentAt)} to ${at(s.finishedAt)}`).join(', ');
}))).join('');
const until = (what, read, ok, timeout = 20000) => {
  let last; // `read` can start something, so the message does not ask again
  return poll(async () => `${what}: ${js(last)?.slice(0, 1500)}\nThe newest jobs: ${js((await get('jobs')).jobs.slice(0, 4))}${await stepsOfNewest()}`, async () => {
    last = await read();
    return ok(last) && last;
  }, timeout);
};
const wait = (selector, timeout = 12000) => page.wait(`document.querySelector(${js(selector)})?.getClientRects().length`, selector, timeout);
const says = (selector, pattern, timeout = 10000) => page.wait(`(() => { const e = document.querySelector(${js(selector)}); return !!e && ${pattern}.test(e.innerText.replace(/\\s+/g, ' ')); })()`, `${selector} to say ${pattern}`, timeout);
const titled = (pattern, timeout = 10000) => page.wait(`document.querySelector('#modal').open && ${pattern}.test(document.querySelector('#modal-title').textContent)`, `the dialog ${pattern}`, timeout);
const gone = () => page.wait(`!document.querySelector('#modal').open`, 'the dialog to close', 8000);
const go = async (hash, heading, p = page) => {
  await p.eval(`document.querySelector('#modal').open && document.querySelector('#modal').close(); location.hash = '#settings'`);
  await p.wait(`!document.querySelector('#modal').open && location.hash.startsWith('#settings')`, 'the page in between');
  await p.eval(`location.hash = ${js(hash)}`);
  await p.wait(`${heading}.test(document.querySelector('#main h1')?.textContent || '')`, 'the page ' + hash);
};
const buttons = (root = '#main') => page.eval(`[...document.querySelectorAll(${js(root + ' .primary')})].filter((b) => b.getClientRects().length).map((b) => b.textContent.trim())`);
const primaryIs = (label, root = '#main') => page.wait(`[...document.querySelectorAll(${js(root + ' .primary')})].filter((b) => b.getClientRects().length).map((b) => b.textContent.trim()).join() === ${js(label)}`, `one main button: ${label}`, 15000);
const posts = (path) => page.requests.filter((r) => ['POST', 'PUT'].includes(r.method) && new RegExp(path).test(r.url)).length;
/** Texts of the dialog below 4.5:1. */
const PALE = `(() => {
  const rgb = (c) => { const k = document.createElement('canvas').getContext('2d'); k.fillStyle = c; k.fillRect(0, 0, 1, 1); return k.getImageData(0, 0, 1, 1).data; };
  const light = (c) => [...c].slice(0, 3).map((v) => (v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4).reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
  const paper = (e) => { for (; e; e = e.parentElement) { const c = rgb(getComputedStyle(e).backgroundColor); if (c[3] === 255) return c; } return [255, 255, 255]; };
  const walk = document.createTreeWalker(document.querySelector('#modal'), NodeFilter.SHOW_TEXT), bad = [];
  for (let n; n = walk.nextNode();) {
    const e = n.parentElement;
    if (!n.data.trim() || !e.getClientRects().length || e.closest('.visually-hidden, :disabled')) continue;
    const [a, b] = [light(rgb(getComputedStyle(e).color)), light(paper(e))].sort((x, y) => y - x);
    if ((a + 0.05) / (b + 0.05) < 4.5) bad.push(n.data.trim().slice(0, 40) + ' ' + ((a + 0.05) / (b + 0.05)).toFixed(2));
  }
  return bad;
})()`;
/** Every state fits every width, at the same place as the others, and is readable in both schemes. With VERNIMP_SHOTS it is also kept as a picture. */
const places = {};
const shot = async (name) => {
  for (const width of [390, 768, 1024, 1920, 1280]) {
    await page.size(width, width === 390 ? 844 : 900);
    const open = await page.eval(`(() => { const m = document.querySelector('#modal'), r = m.getBoundingClientRect();
      const small = [...m.querySelectorAll('button, summary, input, select')].filter((e) => e.getClientRects().length && !e.closest('#approval-heading, .field-flag') && e.getBoundingClientRect().height < ${width === 390 ? 44 : 28}).map((e) => e.textContent.trim() || e.id);
      return m.open && { place: [r.top, r.left, r.width].map(Math.round).join(), small, approval: !!m.querySelector('#approval-heading') }; })()`);
    if (open) {
      assert.equal(open.place, places[width] ||= open.place, `${name} at ${width}: the dialog moved`);
      if (!open.approval) assert.deepEqual(open.small, [], `${name} at ${width}: too small to hit`);
    }
    const over = await page.eval(`(() => { const m = document.querySelector('#modal'); return [document.documentElement.scrollWidth - innerWidth, m.open ? m.scrollWidth - m.clientWidth : 0]; })()`);
    assert.ok(Math.max(...over) <= 0, `${name} at ${width}: ${over} px too wide`);
    if (!process.env.VERNIMP_SHOTS || [768, 1024].includes(width)) continue;
    for (const scheme of ['light', 'dark']) {
      await page.scheme(scheme);
      await page.shot(`${name}-${width}-${scheme}`, { viewport: true });
    }
  }
  for (const scheme of ['light', 'dark']) {
    await page.scheme(scheme);
    await page.eval(`Promise.allSettled(document.getAnimations().filter((a) => a instanceof CSSTransition).map((a) => a.finished))`); // colours that fade
    if (await page.eval(`document.querySelector('#modal').open`)) assert.deepEqual(await page.eval(PALE), [], `${name}, ${scheme}: too pale`);
  }
};
const signIn = async (p, user) => {
  await p.goto(s.url);
  await p.wait(`document.querySelector('#signin-username')?.getClientRects().length`, 'the sign-in');
  await p.fill('#signin-username', user.username);
  await p.fill('#signin-password', user.password);
  await p.click('#sign-in-submit');
  await p.wait(`document.querySelector('#shell:not([hidden]) #main h1')`, 'the console');
};
const asked = () => page.wait(`document.querySelector('#modal[open] #approval-heading') && !document.querySelector('#approval-status')`, 'the approval', 15000);
const approve = async () => {
  await asked();
  if (await page.exists('#approval-confirm')) await page.fill('#approval-confirm', await page.text('.approval-expected'));
  if (await page.exists('#approval-password')) await page.fill('#approval-password', admin.password);
  await page.wait(`(() => { const b = document.querySelector('#modal button[type=submit], #modal .primary'); return b && !b.disabled; })()`, 'the confirmation', 5000);
  await page.click('#modal button[type=submit], #modal .primary');
};

const zone = () => 'sites.' + s.zone;
const access = (value) => ({ management_url: `${gate.url}/${value}`, dns_address: s.dns.dnsAddress });
const enterDns = async (value) => {
  await page.fill('#repair-form [name*=management_url]', access(value).management_url);
  await page.fill('#repair-form [name*=dns_address]', s.dns.dnsAddress);
  await page.click('#repair-form-submit');
};
const ADMIN = 'system.global/admin-server-cert', PORTAL = 'user.setting/auth-cert';
const binding = async (consumer, kind = ADMIN) => (await get('consumers/' + consumer)).bindings.find((b) => b.kind === kind);
const device = async (name, info) => {
  const { id: connection } = await request('connection-profiles', { name, adapter: s.adapterType, host: info.host, port: info.port, environment: 'lab', pins: [info.pin], token: info.token, allowLoopback: true });
  const { id: consumer } = await request('consumers', { name, connectionProfileId: connection, adapter: s.adapterType });
  return { connection, consumer, info };
};
const bind = async (at, certificate, sni, kind = ADMIN, port = at.info.port) => {
  await request('approvals', { kind: 'single_use', action: 'pair', password: admin.password, objects: [{ type: 'certificate', id: certificate }, { type: 'consumer', id: at.consumer }, { type: 'binding_place', id: `${kind} {}` }] });
  return request(`consumers/${at.consumer}/bindings`, { certificateId: certificate, kind, params: {}, endpoints: [{ host: at.info.host, port, sni }] });
};
/** The stopped delivery holds the connection for a moment after it shows that it stopped. Until then the server asks to wait. */
const testConnection = (at) => until('the test of the connection', () => client.call('POST', `/api/v1/connection-profiles/${at.connection}/test-connection`), ({ status, body }) => {
  assert.ok(status < 300 || status === 409 && /current operation/.test(body.error), `the test returned ${status}: ${js(body)}`);
  return status < 300;
});
/** The delivery before can still be running on a slow computer. Until it has ended the server refuses a renewal. */
const forceRenew = (certificate) => until('the forced renewal', () => client.call('POST', `/api/v1/certificates/${certificate}/force-renew`), ({ status, body }) => {
  assert.ok(status < 300 || status === 409 && /is being delivered/.test(body.error), `the renewal returned ${status}: ${js(body)}`);
  return status < 300;
});
/** A delivery that stops because the device rejects the stored token. */
const rejectedDelivery = async (certificate, at) => {
  await request(`connection-profiles/${at.connection}/credential`, { token: randomUUID() }, 'PUT');
  await dev.control('POST', '/fixture/orders-aged?certificate=' + certificate);
  const before = await binding(at.consumer);
  await forceRenew(certificate);
  return (await until('the stopped delivery', () => binding(at.consumer), (b) => b.deployment?.id !== before.deployment?.id && b.deployment?.state === 'needs_attention')).deployment;
};

before(async () => {
  dev = await startDevServer({ root, outDir, go: 'go' });
  s = dev.info;
  const target = new URL(s.dns.managementUrl);
  const server = createServer((req, res) => {
    const [, given, ...rest] = req.url.split('/');
    if (given !== key) { turned[given] = (turned[given] || 0) + 1; req.resume(); return res.writeHead(401).end(); }
    const out = forward({ host: target.hostname, port: target.port, method: req.method, path: '/' + rest.join('/'), headers: { ...req.headers, host: target.host } }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
    out.on('error', () => res.writeHead(502).end());
    req.pipe(out);
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  gate = { server, url: `http://127.0.0.1:${server.address().port}` };
  client = dev.client();
  await request('bootstrap', { ...admin, token: s.bootstrapToken });
  await request('session', admin);
  const ca = await request('ca-profiles', { name: 'Example CA', environment: 'lab', allowLoopback: true, directoryUrl: s.ca.directoryUrl, tlsRootsPem: s.ca.tlsRootsPem, issuerRootsPem: s.ca.issuerRootsPem });
  const dns = await request('dns-profiles', { name: 'Example DNS', provider: s.dnsProviderId, environment: 'lab', zones: [s.zone], allowLoopback: true, credential: { management_url: s.dns.managementUrl, dns_address: s.dns.dnsAddress } });
  const sites = await request('dns-profiles', { name: 'Sites DNS', provider: s.dnsProviderId, environment: 'lab', zones: [zone()], allowLoopback: true, credential: access(key) });
  lab = { ca: ca.id, dns: dns.id, sites: sites.id, certificates: [] };
  browser = await launch({ spki: s.tlsSpkiSha256, shots });
  page = await browser.newPage();
  await signIn(page, admin);
});
after(async () => {
  await browser?.close();
  await dev?.stop();
  gate?.server.close();
  await rm(outDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

const orderOf = async (certificate) => (await get('jobs')).jobs.find((j) => j.kind === 'issue' && j.subjectId === certificate);
const orders = async () => (await get('jobs')).jobs.filter((j) => j.kind === 'issue' && lab.certificates.includes(j.subjectId));

test('34 orders stop at one DNS credential, and the overview has one button for them', async () => {
  for (let i = 0; i < 34; i++) {
    const name = `${SERVICES[i % 10]}-${1 + Math.floor(i / 10)}.${zone()}`;
    lab.certificates.push((await request('certificates', { name, names: [name], caProfileId: lab.ca, dnsProfileId: lab.sites, environment: 'lab', keyPolicy: 'ecdsa-p256' })).id);
  }
  key = randomUUID();
  for (const id of lab.certificates) await request(`certificates/${id}/issue`);
  await until('34 stopped orders', orders, (jobs) => jobs.filter((j) => ['failed', 'needs_attention'].includes(j.state)).length === 34, 30000);
  await go('#overview', /^Overview$/);
  await page.wait(`document.querySelectorAll('#main [data-action=open-repair]').length === 1`, 'one repair', 15000);
  await shot('01-overview');
});

test('a rejected input keeps the dialog open, says why and asks again; the right one continues all 34', async () => {
  await page.click('#main [data-action=open-repair]');
  await titled(/^Replace the credential of Sites DNS$/);
  await wait('#repair-form');
  await says('#modal', /tries it with one order\. If that works, the other 33 orders continue\./);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#repair-form label')].map((l) => l.firstChild.textContent.trim())`), ['Management API', 'Server address'], 'labels are nouns');
  assert.equal(await page.text('#repair-form-submit'), 'Replace and check');
  await shot('02-enter');
  page.clear();
  await page.answers(); // none from before this input
  await enterDns('wrong-one');
  await says('#modal', /rejected.*Enter another one\./, 20000);
  await wait('#repair-form');
  assert.equal(await page.eval(`document.querySelector('#repair-form [name*=management_url]').value`), '', 'the rejected credential is not shown again');
  await says('#modal', /the other 33 orders continue\./);
  await shot('04-rejected');
  assert.equal(turned['wrong-one'], 1, 'the provider was asked once');
  // All of them stopped again on the server. The dialog sends what it shows, so it has to know that too, from an
  // answer after this input.
  const settled = async () => {
    await until('34 orders that stopped again', orders, (jobs) => jobs.filter((j) => ['failed', 'needs_attention'].includes(j.state)).length === 34, 30000);
    await page.wait(`window.answers.repair.items.filter((x) => x.canContinue).length === 34`, 'the dialog to know the 34 orders', 30000);
    await page.eval('delete window.answers.repair');
  };
  await settled();
  await enterDns('wrong-two');
  await says('#modal', /rejected.*Enter another one\./, 20000);
  assert.equal(turned['wrong-two'], 1);
  await settled();
  await enterDns(key);
  await says('#modal', /Continue 34 orders.*of 34/, 20000);
  await shot('05-continuing');
  await titled(/done$/, 120000);
  assert.equal(await page.text('#modal-title'), 'All 34 orders are done');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#modal .form-actions button')].map((b) => b.textContent)`), ['Done'], 'no other task at the end');
  assert.deepEqual([posts('/repairs$'), posts('/retry$')], [3, 0], 'the server continues them, with one request for each credential');
  await shot('06-done');
  assert.equal((await orders()).filter((j) => j.state === 'succeeded').length, 34);
  await page.click('#repair-close');
  await gone();
  await page.wait(`!document.querySelector('#main [data-action=open-repair]')`, 'an overview without it', 15000);
});

test('a rejected device token is replaced and the delivery is followed until it is seen live', async () => {
  const at = lab.firewall = await device('Example firewall', s.device);
  const { id } = await request('certificates', { name: 'fw.' + s.zone, names: ['fw.' + s.zone], caProfileId: lab.ca, dnsProfileId: lab.dns, environment: 'lab', keyPolicy: 'ecdsa-p256' });
  at.certificate = id;
  await bind(at, id, 'fw.' + s.zone);
  await request(`certificates/${id}/issue`);
  await until('the first delivery', () => binding(at.consumer), (b) => b.deployment?.stage === 'verified' && b.deployment.state === 'succeeded');
  const d = await rejectedDelivery(id, at);
  for (const [hash, heading] of [['#certificates/' + id, /^fw/], ['#deployments/' + d.id, /./]]) {
    await go(hash, heading);
    await primaryIs('Replace credential…');
    assert.equal(await page.eval(`document.querySelectorAll('#main [data-action=open-repair]').length`), 1);
  }
  await page.click('#main [data-action=open-repair]');
  await titled(/^Replace the credential of Example firewall$/);
  await says('#modal', /Example firewall, FortiGate.*, lab/);
  await shot('07-token');
  for (const token of [randomUUID(), randomUUID()]) {
    await page.fill('#repair-form-token', token);
    await page.click('#repair-form-submit');
    await says('#repair-form-token-error', /Example firewall rejected this API token\. Enter another one\./, 30000);
    assert.equal(await page.eval(`document.activeElement.id + document.activeElement.value + document.activeElement.type`), 'repair-form-tokenpassword', 'the empty field has the focus');
  }
  await shot('08-token-rejected');
  await page.fill('#repair-form-token', s.device.token);
  await page.click('#repair-form-submit');
  await titled(/^Example firewall serves the new certificate, seen live$/, 20000);
  await says('.repair-proof', /Serves now Version 2.*Seen live.*Before Version 1.*seen/);
  assert.equal((await binding(at.consumer)).deployment.stage, 'verified');
  await shot('09-seen-live');
  await page.key('Escape', 27);
  await gone();
});

test('closed in the middle: the server goes on without the browser', async () => {
  const at = lab.firewall;
  const d = await rejectedDelivery(at.certificate, at);
  await go('#deployments/' + d.id, /./);
  await primaryIs('Replace credential…');
  await page.click('#main [data-action=open-repair]');
  await wait('#repair-form-token');
  await says('#modal', /443|:\d+/); // where it goes is shown before it starts
  let release;
  await page.rules([{ match: (url, method) => method === 'POST' && /\/repairs$/.test(url), holdResponse: new Promise((done) => { release = done; }) }]);
  await page.fill('#repair-form-token', s.device.token);
  await page.click('#repair-form-submit');
  await says('.repair-steps', /Save the new credential.*Done.*Sign in to Example firewall.*Now/);
  await says('#modal', /Sending…/);
  assert.doesNotMatch(await page.text('#modal'), /if you close this window/, 'not promised before the server has it');
  await shot('21-sending');
  await page.click('#repair-close');
  await gone();
  await page.goto('about:blank');
  release();
  await page.rules([]);
  await until('the delivery without a browser', () => get('deployments/' + d.id), (x) => x.stage === 'verified');
  await page.goto(s.url);
  await page.wait(`document.querySelector('#shell:not([hidden]) #main h1')`, 'the console');
});

test('what another person stored is not asked twice, and a place that changed is shown before anything starts', async () => {
  const at = lab.firewall;
  const d = await rejectedDelivery(at.certificate, at);
  await request(`connection-profiles/${at.connection}/credential`, { token: s.device.token }, 'PUT');
  await testConnection(at);
  await go('#deployments/' + d.id, /./);
  await primaryIs('Continue delivery…');
  await page.click('#main [data-action=open-repair]');
  await titled(/^Continue the delivery of fw\..* to Example firewall$/);
  await says('#modal', /The credential was replaced\./);
  assert.equal(await page.exists('#repair-form'), false, 'nothing is asked twice');
  await shot('10-reopened');
  const place = await binding(at.consumer);
  const endpoints = (list) => request(`consumers/${at.consumer}/bindings/${place.id}/endpoints`, { endpoints: list }, 'PUT');
  await endpoints([{ host: at.info.host, port: at.info.port, sni: 'other.' + s.zone }]);
  page.clear();
  await page.click('#repair-go');
  await says('#modal', /What continues has changed\. Check it before you start it\..*other\./);
  assert.equal(posts('/repairs$'), 1, 'the server decides that');
  assert.equal((await get('deployments/' + d.id)).state, 'needs_attention', 'nothing started');
  await shot('19-changed');
  await endpoints([{ host: at.info.host, port: at.info.port, sni: 'fw.' + s.zone }]);
  await page.click('#repair-go');
  await until('the second refusal', async () => posts('/repairs$'), (n) => n === 2);
  await says('#modal', /What continues has changed/);
  await page.click('#repair-go');
  await titled(/^Example firewall serves the new certificate, seen live$/, 20000);
  assert.equal(posts('/repairs$'), 3);
  await page.click('#repair-close');
  await gone();
});

test('an outcome that is not known says so and is checked, never repeated blindly', async () => {
  const at = lab.firewall;
  const d = await rejectedDelivery(at.certificate, at);
  await go('#deployments/' + d.id, /./);
  await primaryIs('Replace credential…');
  await page.click('#main [data-action=open-repair]');
  await wait('#repair-form-token');
  // The server stores it, its answer is lost.
  page.clear();
  await page.rules([{ match: (url, method) => method === 'PUT' && /\/credential$/.test(url), fail: true }]);
  await request(`connection-profiles/${at.connection}/credential`, { token: s.device.token }, 'PUT');
  await page.fill('#repair-form-token', s.device.token);
  await page.click('#repair-form-submit');
  await titled(/^No answer about Example firewall$/);
  await says('#modal', /not known whether the new credential was saved/);
  await shot('11-unknown');
  await page.rules([]);
  assert.equal(posts('/repairs$|/retry$'), 0, 'nothing was started on top of it');
  await page.click('#repair-read');
  await titled(/^Continue the delivery/);
  // The same for the request that starts it: the state comes first, whatever would be offered next.
  await page.rules([{ match: (url, method) => method === 'POST' && /\/repairs$/.test(url), fail: true }]);
  await page.click('#repair-go');
  await titled(/^No answer about Example firewall$/);
  await says('#modal', /not known whether the sign-in worked and the work continued/);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#modal .form-actions button')].map((b) => b.textContent)`), ['Close', 'Check what happened']);
  await page.rules([]);
  await page.click('#repair-read');
  await titled(/^Continue the delivery/);
  await page.click('#repair-go');
  await titled(/seen live$/, 20000);
  await page.click('#repair-close');
  await gone();
});

test('a stored token that works again needs no typing', async () => {
  const at = lab.firewall;
  await dev.control('POST', '/scenario/credential-rejected');
  await dev.control('POST', '/fixture/orders-aged?certificate=' + at.certificate);
  const before = await binding(at.consumer);
  await forceRenew(at.certificate);
  const { deployment } = await until('the stopped delivery', () => binding(at.consumer), (b) => b.deployment?.id !== before.deployment?.id && b.deployment?.state === 'needs_attention', 20000);
  await dev.control('POST', '/scenario/healthy');
  await go('#deployments/' + deployment.id, /./);
  await primaryIs('Replace credential…');
  await page.click('#main [data-action=open-repair]');
  await wait('#repair-stored');
  await page.click('#repair-stored');
  await titled(/^Example firewall serves the new certificate, seen live$/, 30000);
  await page.click('#repair-close');
  await gone();
});

test('solved elsewhere meanwhile: the dialog says so and starts nothing', async () => {
  const at = lab.firewall;
  const d = await rejectedDelivery(at.certificate, at);
  await go('#deployments/' + d.id, /./);
  await primaryIs('Replace credential…');
  await request(`connection-profiles/${at.connection}/credential`, { token: s.device.token }, 'PUT');
  await testConnection(at);
  await request(`deployments/${d.id}/retry`);
  await until('the other person', () => binding(at.consumer), (b) => b.deployment?.stage === 'verified');
  page.clear();
  await page.eval(`Vernimp.repairDialog.open({ type: 'connection_profile', id: ${js(at.connection)}, kind: 'credential', name: 'Example firewall', delivery: ${js(d.id)} })`);
  await titled(/^Example firewall serves the new certificate, seen live$/);
  assert.equal(page.requests.filter((r) => r.method !== 'GET').length, 0);
  await page.click('#repair-close');
  await gone();
  await page.eval(`Vernimp.repairDialog.open({ certificates: [], jobs: [], alerts: [], object: { name: 'Example firewall' }, id: 'connection_profile:' + ${js(at.connection)} + ':credential' })`);
  await titled(/^This is solved$/);
  await shot('12-solved');
  await page.click('#repair-close');
  await gone();
  await page.wait(`!document.querySelector('#main [data-action=open-repair]')`, 'a page that knows it too');
});

test('a missing approval is asked for in the same dialog, and backing out changes nothing', async () => {
  const at = lab.production = await device('Production firewall', s.production.device);
  const { id } = await request('certificates', { name: 'shop.' + s.zone, names: ['shop.' + s.zone], caProfileId: lab.ca, dnsProfileId: lab.dns, environment: 'lab', keyPolicy: 'ecdsa-p256' });
  at.certificate = id;
  await bind(at, id, 'shop.' + s.zone);
  await request(`certificates/${id}/issue`);
  await until('the first delivery', () => binding(at.consumer), (b) => b.deployment?.stage === 'verified' && b.deployment.state === 'succeeded');
  const d = await rejectedDelivery(id, at);
  assert.ok((await dev.control('POST', '/fixture/legacy-production-consumer?consumer=' + at.consumer)).ok);
  const day = new Date(Date.now() + 3 * 86400000).toLocaleDateString('en-GB', { weekday: 'long', timeZone: 'UTC' });
  await request(`consumers/${at.consumer}/delivery-window`, { current: 'off', days: day, startUtc: '02:00', endUtc: '03:00', timeZone: 'UTC' }, 'PUT');
  page.clear();
  await go('#deployments/' + d.id, /./);
  await primaryIs('Replace credential…');
  await page.click('#main [data-action=open-repair]');
  await wait('#repair-form-token');
  await page.fill('#repair-form-token', s.production.device.token);
  await page.click('#repair-form-submit');
  await titled(/Replace the credential of Production firewall/);
  await asked();
  await page.wait(`document.querySelector('#modal [data-confirmed]')`, 'the approval, confirmed by the sign-in');
  assert.equal(await page.exists('#approval-password'), false);
  await shot('13-approval');
  await page.clickText('Cancel', '#modal');
  await titled(/^Replace the credential of Production firewall$/);
  assert.equal((await get('connection-profiles')).connectionProfiles.find((p) => p.id === at.connection).status, 'credential_rejected');
  await page.fill('#repair-form-token', s.production.device.token);
  await page.click('#repair-form-submit');
  await approve();
  // The delivery to a production system needs its own approval; the dialog asks for it.
  await titled(/Continue the delivery of shop\./, 30000);
  await says('#modal', /Starts by itself .*To start it now, choose Deliver now on the delivery\./);
  await asked();
  await shot('14-approval-delivery');
  // No answer to the approved start: the state comes first, and the approval that was given is not asked for again.
  await page.rules([{ match: (url, method) => method === 'POST' && /\/repairs$/.test(url), fail: true }]);
  await approve();
  await titled(/^No answer about Production firewall$/, 20000);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#modal .form-actions button')].map((b) => b.textContent)`), ['Close', 'Check what happened']);
  await page.rules([]);
  await page.click('#repair-read');
  await titled(/^Continue the delivery of shop\./);
  await says('#modal', /Starts by itself/);
  await page.click('#repair-go');
  await titled(/^The delivery of shop\..* goes on later$/, 30000);
  await says('#modal', /starts by itself /);
  await shot('22-approved-window');
  assert.equal(posts('/retry$'), 0, 'an approval does not turn it into a retry that starts at once');
  assert.notEqual((await get('deployments/' + d.id)).stage, 'verified');
  await page.click('#repair-close');
  await gone();
});

test('keyboard alone is enough, and the focus returns to the button', async () => {
  const at = lab.firewall;
  const d = await rejectedDelivery(at.certificate, at);
  await go('#deployments/' + d.id, /./);
  await primaryIs('Replace credential…');
  await page.eval(`document.querySelector('#main [data-action=open-repair]').focus()`);
  await page.key('Enter', 13, '\r');
  await wait('#repair-form-token');
  assert.equal(await page.eval('document.activeElement.id'), 'repair-form-token');
  // Something typed is not thrown away without a question; nothing typed closes at once.
  await page.key('Escape', 27);
  await gone();
  await page.wait(`document.activeElement?.dataset.action === 'open-repair'`, 'the focus on the button', 8000);
  await page.key('Enter', 13, '\r');
  await wait('#repair-form-token');
  await page.cdp('Input.insertText', { text: s.device.token });
  await page.key('Escape', 27);
  assert.equal(await page.eval(`document.querySelector('#modal').open`), true, 'typed input is not lost');
  await says('#modal', /Discard|Keep editing/i);
  await page.clickText('Keep editing', '#modal');
  await page.eval(`document.querySelector('#repair-form-token').focus()`);
  await page.key('Enter', 13, '\r');
  // An attempt that VERNIMP began by itself can still run with the old token. The dialog asks again when that one stopped.
  await page.wait(`/seen live$/.test(document.querySelector('#modal-title').textContent) || document.querySelector('#repair-go')?.getClientRects().length`, 'the end or the next question', 20000);
  if (await page.exists('#repair-go')) {
    // Exactly this question, and reached by keyboard: the focus must still be in the dialog.
    assert.equal(await page.eval(`document.querySelector('#repair-go').textContent.trim()`), 'Check and continue');
    assert.equal(await page.eval(`document.querySelector('#modal').contains(document.activeElement)`), true, 'the focus stays in the dialog when it asks again');
    for (let i = 0; i < 8 && await page.eval('document.activeElement.id') !== 'repair-go'; i++) await page.key('Tab', 9);
    assert.equal(await page.eval('document.activeElement.id'), 'repair-go', 'Tab reaches the button');
    await page.key('Enter', 13, '\r');
  }
  await titled(/seen live$/, 20000);
  assert.equal(await page.eval(`document.querySelector('#modal').contains(document.activeElement)`), true, 'the focus stays in the dialog');
  await page.key('Enter', 13, '\r');
  await gone();
});

test('a silent provider is checked until it answers, and a delivery outside its maintenance window says when it goes on', async () => {
  const at = lab.firewall;
  const day = new Date(Date.now() + 3 * 86400000).toLocaleDateString('en-GB', { weekday: 'long', timeZone: 'UTC' });
  await request(`consumers/${at.consumer}/delivery-window`, { current: 'off', days: day, startUtc: '02:00', endUtc: '03:00', timeZone: 'UTC' }, 'PUT');
  await request(`dns-profiles/${lab.dns}/credential`, { credential: { management_url: 'http://127.0.0.1:9', dns_address: s.dns.dnsAddress } }, 'PUT');
  // A new name: the CA has not validated it before, so the order needs the DNS provider.
  const { id } = await request('certificates', { name: 'login.' + s.zone, names: ['login.' + s.zone], caProfileId: lab.ca, dnsProfileId: lab.dns, environment: 'lab', keyPolicy: 'ecdsa-p256' });
  await bind(at, id, 'login.' + s.zone, PORTAL, at.info.authPort);
  await request(`certificates/${id}/issue`);
  await go('#certificates/' + id, /^login/);
  await primaryIs('Check DNS provider…');
  // The page names its order: opened in the second an attempt runs, the dialog follows that instead of finding nothing.
  assert.equal(await page.eval(`document.querySelector('#main [data-action=open-repair]').dataset.job`), (await orderOf(id)).id);
  await page.click('#main [data-action=open-repair]');
  // An automatic attempt may still run. The dialog says so, and asks once it stopped.
  await wait('#repair-go', 30000);
  await titled(/^Check whether Example DNS answers$/);
  await shot('15-silent');
  // While somebody reads, the order goes on by itself until its last attempt. The click then follows what the server does.
  await until('the last attempt by itself', () => orderOf(id), (job) => job.state === 'needs_attention', 60000);
  await page.click('#repair-go');
  await page.wait(`document.querySelector('#modal .error-text')?.textContent && document.querySelector('#repair-go')?.textContent === 'Check again'`, 'the check that failed', 20000);
  await shot('16-still-silent');
  await request(`dns-profiles/${lab.dns}/credential`, { credential: { management_url: s.dns.managementUrl, dns_address: s.dns.dnsAddress } }, 'PUT');
  await page.click('#repair-go');
  await titled(/goes on later$/, 30000);
  await says('#modal', /The new version is issued\. Its delivery to Example firewall starts by itself .*\. Nothing new is delivered to Example firewall before that\./);
  await shot('17-window');
  await page.click('#repair-close');
  await gone();
  const { deliveryWindow } = await get('consumers/' + at.consumer);
  await request(`consumers/${at.consumer}/delivery-window`, { current: deliveryWindow.revision, days: 'off', startUtc: '', endUtc: '', timeZone: '' }, 'PUT');
});

test('the dialog says what the server says: proven, open, ended, not started, no longer repairable', async () => {
  const at = lab.firewall, d = (await binding(at.consumer)).deployment;
  const seen = { bindingId: 'b1', label: 'Sign-in page', endpoint: 'fw.example.test:443', certificate: { id: 'c1', name: 'fw' }, system: { id: 's1', name: 'Example firewall' }, consumerId: at.consumer, seen: 'right',
    currentVersion: 7, servedVersion: 7, servedNotAfter: '2027-03-01T00:00:00Z', checkedAt: '2026-12-23T10:00:00Z', attemptedAt: '2026-12-23T10:00:00Z', installedVersion: 7, installedAt: null };
  const old = { ...seen, bindingId: 'b2', endpoint: 'fw.example.test:8443', seen: 'old', servedVersion: 6, checkedAt: '2026-12-20T10:00:00Z' };
  const item = { kind: 'delivery', jobId: d.jobId || 'j1', deliveryId: d.id, certificate: seen.certificate, consumer: { id: at.consumer, name: 'Example firewall' }, environment: 'lab', adapter: s.adapterType, state: 'live', at: null, cause: null,
    affected: false, passed: true, canContinue: false, review: 'r', destinations: [], windowOpensAt: null, places: [seen, old] };
  // Answers of the server that take long to bring about here. Its own tests cover when it gives them.
  const say = (...answers) => page.eval(`(() => { const real = Vernimp.realCall ||= Vernimp.api.call, list = ${js(answers)}; window.sent = []; window.reads = 0;
    Vernimp.api.call = (name, o) => name === 'repair' ? Promise.resolve({ at: '2026-12-23T10:00:00Z', items: ++window.reads && list.length > 1 ? list.shift() : list[0] }) : name === 'continueRepair' ? (sent.push(o.body), Promise.resolve({ items: o.body.items.map((x, i) => i ? { jobId: x.jobId, started: false, error: 'it changed since it was shown' } : { jobId: x.jobId, started: true }) })) : real(name, o); })()`);
  const open = (kind = 'silent') => page.eval(`void Vernimp.repairDialog.open({ type: 'connection_profile', id: ${js(at.connection)}, kind: ${js(kind)}, name: 'Example firewall' })`);
  const close = async () => { await page.click('#repair-close'); await gone(); };
  const looks = { ...old, nextCheckAt: new Date(Date.now() + 1800000).toISOString() };
  await say([{ ...item, state: 'done', reason: 'not_seen', places: [seen, looks] }]);
  await open();
  await titled(/is done, but not seen live everywhere$/);
  await says('#modal', /Not seen live yet: .*:8443\. Next live check: \d+ \w+ \d+, \d\d:\d\d/);
  await says('#modal', /fw\.example\.test:443.*Serves now Version 7.*Seen live.*fw\.example\.test:8443.*Earlier version Version 6.*Last seen.*Seen live: .*:443\. Not seen live yet: .*:8443\./);
  await shot('20-partly-seen');
  await close();
  await say([{ ...item, state: 'done', reason: 'not_seen' }]);
  await open();
  await says('#modal', /VERNIMP does not check it again by itself\. See the certificate for .* Open the certificate/);
  await close();
  await say([{ ...item, state: 'stopped', reason: 'not_delivered', system: 'Example firewall' }]);
  await open();
  await says('#modal', /The delivery to Example firewall was closed, so the new version does not get there by itself\. Deliver it again from the certificate\. Open the certificate/);
  assert.doesNotMatch(await page.text('#modal'), /is delivered|issued and delivered|is done/, 'a closed delivery is not called delivered');
  await close();
  for (const [reason, title] of [['replaced', /was replaced$/], ['closed', /was closed$/], ['gone', /no longer exists$/]]) {
    await say([{ ...item, state: 'running' }], [{ ...item, state: 'ended', reason, places: [] }]);
    await open();
    await titled(title);
    const reads = await page.eval('reads');
    assert.ok(reads > 1, 'it was followed until it ended');
    await page.eval('new Promise((done) => setTimeout(done, 1600))'); // later than the next read, which would come after 1500 ms
    assert.equal(await page.eval('reads'), reads, 'nothing is polled any more');
    await close();
  }
  // One starts, one is refused, one needs an approval: only the first counts.
  const stopped = { ...item, state: 'stopped', affected: true, passed: false, canContinue: true, cause: { code: 'device_unreachable', summary: 'It did not answer.', severity: 'error', evidence: {} }, places: [] };
  await say([stopped], [{ ...item, affected: false, state: 'stopped', reason: 'not_delivered', system: 'Example firewall' }]);
  await open();
  await wait('#repair-go');
  await page.click('#repair-go');
  await titled(/^fw was not delivered everywhere$/);
  await says('#modal', /The delivery to Example firewall was closed/);
  await close();
  const three = [stopped, { ...stopped, jobId: 'j2' }, { ...stopped, jobId: 'j3', state: 'approval', canContinue: false }];
  await say(three, [{ ...three[0], state: 'running', canContinue: false }, three[1], three[2]]);
  await open();
  await titled(/^Check whether Example firewall answers$/);
  await page.click('#repair-go');
  await says('.repair-steps', /Continue 3 deliveries 1 of 3/);
  assert.deepEqual(await page.eval('sent[0].items.map((x) => x.jobId)'), [item.jobId, 'j2']);
  await says('#modal', /It was not started: it changed since it was shown/);
  await close();
  // The click comes while the server's own attempt runs: that attempt is the check, and what it finds is said here.
  const nextSoon = { ...stopped, state: 'waiting', reason: 'next_attempt', at: new Date(Date.now() + 5000).toISOString() }, itsOwn = { ...stopped, state: 'running', canContinue: false };
  await say([nextSoon], [itsOwn], [itsOwn], [itsOwn], [stopped]);
  await open();
  await page.wait('reads >= 2', 'the attempt that runs');
  await page.click('#repair-go');
  await page.wait(`document.querySelector('#modal .error-text')?.textContent && document.querySelector('#repair-go')?.textContent === 'Check again'`, 'the check that failed', 15000);
  await titled(/^Check whether Example firewall answers$/);
  await close();
  // The click sends what is shown, not what a later answer says: a row that was to stay stopped is never sent.
  const stays = { ...stopped, jobId: 'j3', canContinue: false, reason: 'refused', error: 'This host only allows inspection.' };
  await say([stopped, stays], [{ ...stopped, review: 'later' }, { ...stopped, jobId: 'j3' }]);
  await open();
  await says('#modal', /Stays stopped\. This host only allows inspection\./);
  await page.click('#repair-go');
  await page.wait('sent.length', 'the request');
  assert.deepEqual(await page.eval('sent[0].items'), [{ jobId: item.jobId, review: 'r' }]);
  await close();
  // Closed right after the click: the request is on its way already, nothing is read before it.
  await say([stopped]);
  await open();
  await wait('#repair-go');
  await page.eval(`(() => { const say = Vernimp.api.call; Vernimp.api.call = (name, o) => name === 'repair' ? new Promise(() => {}) : say(name, o); document.querySelector('#repair-go').click(); document.querySelector('#repair-close').click(); })()`);
  await gone();
  assert.deepEqual(await page.eval('sent[0]?.items'), [{ jobId: item.jobId, review: 'r' }]);
  // Continued by this repair earlier and stopped for another reason since: told, not counted and not sent.
  const past = { ...stopped, jobId: 'j4', certificate: { id: 'c4', name: 'old.example.test' }, affected: false, canContinue: false, passed: true, cause: { code: 'device_refused', summary: 'The system refused the change.', severity: 'error', evidence: {} } };
  await say([stopped, past]);
  await open();
  await says('#modal', /, the delivery of fw to Example firewall continues\./);
  await says('#modal', /Continued earlier and stopped for another reason since\. This does not start it again\. The delivery of old\.example\.test to Example firewall\. The system refused the change\./);
  await shot('23-history');
  await page.click('#repair-go');
  await page.wait('sent.length', 'the request');
  assert.deepEqual(await page.eval('sent[0].items.map((x) => x.jobId)'), [item.jobId]);
  await close();
  // No answer for a moment: the server asks again in seconds, and the dialog waits for that.
  const soon = { ...stopped, state: 'waiting', reason: 'next_attempt', at: new Date(Date.now() + 5000).toISOString() };
  await say([stopped], [soon], [soon], [{ ...item, places: [seen] }]);
  await open();
  await titled(/^Check whether Example firewall answers$/);
  await page.click('#repair-go');
  await says('#modal', /It did not answer\. Next attempt: /);
  await titled(/^Example firewall serves the new certificate, seen live$/);
  await close();
  // It continues, stops at something that has no input here, and Try again shows that instead of failing.
  const other = { code: 'device_refused', summary: 'The system refused the change.', severity: 'error', evidence: {} };
  await say([stopped], [{ ...stopped, affected: false, cause: other }]);
  await open();
  await titled(/^Check whether Example firewall answers$/);
  await page.click('#repair-go');
  await titled(/stopped$/);
  await page.click('#repair-retry');
  await page.wait(`!document.querySelector('.repair-steps') && !/Reading what stopped/.test(document.querySelector('#modal').textContent) && document.querySelector('#modal .form-actions button')`, 'the other cause');
  await page.eval('Vernimp.api.call = Vernimp.realCall');
  await close();
});

test('an EAB credential is entered in the same dialog', async () => {
  const { id } = await request('ca-profiles', { name: 'Second CA', environment: 'lab', allowLoopback: true, directoryUrl: s.ca.directoryUrl, tlsRootsPem: s.ca.tlsRootsPem, issuerRootsPem: s.ca.issuerRootsPem });
  await page.eval(`Vernimp.repairDialog.open({ type: 'ca_profile', id: ${js(id)}, kind: 'eab', name: 'Second CA' })`);
  await titled(/^Enter the EAB credential of Second CA$/);
  await page.fill('#repair-form [name=eabKid]', 'kid-1');
  await page.fill('#repair-form [name=eabHmacKey]', Buffer.from(randomUUID()).toString('base64url'));
  assert.equal(await page.text('#repair-form-submit'), 'Save', 'no order waits, so nothing checks it now');
  await shot('18-eab');
  await page.click('#repair-form-submit');
  await titled(/^The new credential is saved$/);
  await says('#modal', /No order waits\. The next one uses it\./);
  assert.equal((await get('ca-profiles')).caProfiles.find((p) => p.id === id).eabConfigured, true);
  await page.click('#repair-close');
  await gone();
});

test('a viewer and a team member read what stopped and get no action', async () => {
  const at = lab.firewall;
  const viewer = { username: 'viewer', password: randomUUID() }, member = { username: 'member', password: randomUUID() };
  await request('users', { ...viewer, role: 'viewer', ownPassword: admin.password });
  const person = await request('users', { ...member, role: 'requester', ownPassword: admin.password });
  await request('teams', { name: 'Network', allowedNamePatterns: ['*.' + s.zone], caProfileIds: [lab.ca], dnsProfileIds: [lab.dns], memberSources: [{ source: 'local', principal: person.id, access: 'read' }] });
  const d = await rejectedDelivery(at.certificate, at);
  for (const user of [viewer, member]) {
    const context = await browser.newContext();
    const p = await browser.newPage({ context });
    await signIn(p, user);
    await p.eval(`location.hash = '#deployments/${d.id}'`);
    // A member's console leads from there to their own requests. The address changes only when that has happened.
    const address = user === viewer ? `#deployments/${d.id}` : '#requests';
    await p.wait(`location.hash === ${js(address)} && Vernimp.current.hash === location.hash && Vernimp.current.data && document.querySelector('#main h1')`, 'the delivery, or the own requests');
    await p.idle();
    assert.equal(await p.exists('#main [data-action=open-repair]'), false, user.username);
    p.clear();
    await p.eval(`Vernimp.repairDialog.open({ type: 'connection_profile', id: ${js(at.connection)}, kind: 'credential', name: 'Example firewall', delivery: ${js(d.id)} })`);
    await p.wait(`document.querySelector('#modal').open && !/Reading/.test(document.querySelector('#modal').textContent)`, 'the dialog', 10000);
    const text = await p.text('#modal');
    if (user === viewer) assert.match(text, /Ask an administrator to replace the credential of Example firewall\./);
    else assert.doesNotMatch(text, /fw\.|FortiGate/, 'a member sees nothing of a certificate that is not theirs');
    assert.deepEqual(await p.eval(`[...document.querySelectorAll('#modal-body button')].filter((b) => b.getClientRects().length).map((b) => b.textContent.trim())`), ['Close']);
    assert.equal(p.requests.filter((r) => r.method !== 'GET').length, 0);
    if (process.env.VERNIMP_SHOTS) await p.shot('15-' + user.username, { viewport: true });
    await browser.disposeContext(context);
  }
});
