// Local browser smoke test. Uses the same static preview and installed Edge as other console walks.
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { build, output, prefix, preview } from '../../../tools/public-demo.mjs';
import { launch } from './browser.mjs';
import { CONTRAST } from './layout-audit.mjs';

const tag = 'v0.0.0', commit = 'a'.repeat(40);
const assets = await build({ tag, commit });
const shots = join(output, '..', 'public-demo-shots');
const server = await preview(assets, 0);
const origin = `http://127.0.0.1:${server.address().port}`;
const entry = origin + prefix;

const heading = (page, text) => page.wait(
  `document.querySelector('#main h1')?.textContent.includes(${JSON.stringify(text)})`, text,
);
const has = (page, selector) => page.wait(
  `!!document.querySelector(${JSON.stringify(selector)})`, selector,
);
const fits = async (page) => assert.equal(await page.eval('document.documentElement.scrollWidth <= innerWidth'), true);
const legible = async (page) => {
  const { judged, bad } = await page.eval(CONTRAST);
  assert.ok(judged > 10, 'The contrast check must include the visible console text.');
  assert.deepEqual(bad, []);
};

function staticOnly(page) {
  assert.ok(page.requests.length > 10, 'The browser must have loaded the static bundle.');
  for (const { url, method } of page.requests) {
    const request = new URL(url);
    assert.equal(method, 'GET', url);
    assert.equal(request.origin, origin, url);
    assert.ok(request.pathname.startsWith(prefix), url);
    assert.ok(assets.has(request.pathname.slice(prefix.length) || 'index.html'), url);
  }
  assert.deepEqual(page.problems, []);
}

let browser;
try {
  const redirect = await fetch(origin + '/VERNIMP', { redirect: 'manual' });
  assert.equal(redirect.headers.get('location'), prefix);
  assert.equal((await fetch(entry + 'api/v1/session')).status, 404);
  assert.equal((await fetch(entry + 'api/v1/session', { method: 'POST' })).status, 405);
  assert.match(await (await fetch(entry + 'legal/source.txt')).text(), new RegExp(`/tree/${commit}`));
  browser = await launch({ shots });

  const desktop = await browser.newPage({ width: 1280, height: 900, scheme: 'light' });
  await desktop.goto(entry);
  await heading(desktop, 'Overview');
  assert.match(await desktop.text('#banners'), /Public demo.*fictional/);
  assert.equal(await desktop.text('#demo-source'), `Release ${tag} · Commit ${commit}`);
  assert.equal(await desktop.eval('document.documentElement.dataset.theme'), 'light');
  await fits(desktop);
  await legible(desktop);
  await desktop.shot('overview-desktop-light', { viewport: true });
  await desktop.scheme('dark');
  assert.equal(await desktop.eval('document.documentElement.dataset.theme'), 'dark');
  await legible(desktop);
  await desktop.scheme('light');

  await desktop.key('Tab', 9);
  assert.equal(await desktop.eval('document.activeElement.matches(".skip")'), true);
  await desktop.key('Enter', 13);
  assert.equal(await desktop.eval('document.activeElement.id'), 'main');

  const count = desktop.requests.length;
  await desktop.cdp('Network.emulateNetworkConditions', { offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0 });
  await desktop.click('#open-alerts');
  await has(desktop, '#alerts-panel[open]');
  assert.match(await desktop.text('#alerts-panel'), /VPN gateway/);
  await desktop.key('Escape', 27);
  await desktop.click('#main a[href="#systems/con_vpn"]');
  await heading(desktop, 'VPN gateway');
  assert.match(await desktop.text('#main'), /serves an older version/);
  assert.equal(await desktop.exists('#main [data-action="rollback"]'), false, 'A viewer must not be offered a rollback.');
  await desktop.click('#main summary');
  await desktop.click('#main a[href="#deployments/dep_vpn2"]');
  await heading(desktop, 'vpn.example.test on VPN gateway');
  const delivery = await desktop.eval('Vernimp.current.data');
  assert.match(await desktop.text('#main'), /The public demo is read-only/);
  assert.equal(delivery.endpoints[0].host, 'vpn.example.test');
  assert.equal(delivery.endpoints[0].port, 10428);
  assert.equal(delivery.versionFingerprint, delivery.failure.evidence.expectedFingerprint);
  assert.notEqual(delivery.endpoints[0].servedFingerprint, delivery.versionFingerprint);
  await fits(desktop);
  await desktop.shot('vpn-delivery-desktop-light', { viewport: true });

  await desktop.click('#main a[href="#jobs/job_dep_vpn2"]');
  await has(desktop, '#main h1');
  await desktop.wait('Vernimp.current.name === "job" && !!Vernimp.current.data', 'VPN job steps');
  assert.match(await desktop.text('#main'), /The endpoint vpn\.example\.test:10428 served another certificate/);
  await desktop.click('#main-navigation a[data-section="certificates"]');
  await heading(desktop, 'Certificates');
  await desktop.fill('#main input[type=search]', 'vpn');
  await desktop.wait(`!document.querySelector('#main a[href="#certificates/crt_fw"]')?.getClientRects().length`, 'the certificate search to narrow the results');
  await desktop.click('#main a[href="#certificates/crt_vpn"]');
  await heading(desktop, 'vpn.example.test');
  assert.equal(await desktop.exists('#main a[href^="#settings"]'), false);
  await desktop.eval(`location.hash = '#certificates/crt_new'`);
  await heading(desktop, 'portal.example.test');
  assert.equal(await desktop.exists('#main [data-action="issue"]:disabled'), true);
  assert.match(await desktop.text('#main'), /The public demo is read-only/);

  await desktop.click('#find-task');
  await desktop.fill('#task-query', 'Edge firewall');
  await has(desktop, '#task-objects a[href="#consumers/cns_fw"]');
  await desktop.click('#task-objects a[href="#consumers/cns_fw"]');
  await heading(desktop, 'Edge firewall');
  assert.match(await desktop.text('#main'), /The right certificate is served/i);

  const routes = [
    ['#activity', 'deployments', 'Activity'], ['#activity?show=jobs', 'jobs', 'Activity'],
    ['#activity?show=history', 'history', 'Activity'], ['#activity?show=alerts', 'alerts', 'Activity'],
    ['#approvals', 'approvals', 'Approvals'], ['#reports', 'reports-inventory', 'Reports'],
    ['#certificates/new', 'not-found', 'Page unavailable'], ['#certificates/%', 'not-found', 'Page unavailable'],
  ];
  for (const [hash, view, name] of routes) {
    await desktop.eval(`location.hash = ${JSON.stringify(hash)}`);
    await desktop.wait(`Vernimp.current.name === ${JSON.stringify(view)} && !!Vernimp.current.data`, hash);
    await heading(desktop, name);
    await fits(desktop);
  }
  const refused = await desktop.eval(`Vernimp.api.call('retryDeployment', { params: { id: 'dep_vpn2' } })
    .then(() => false, (error) => error.sample && error.message.includes('nothing changed'))`);
  assert.equal(refused, true);
  assert.equal(desktop.requests.length, count, 'Navigation and interactions after load must remain offline.');
  staticOnly(desktop);

  const mobile = await browser.newPage({ width: 390, height: 844, scheme: 'dark', context: await browser.newContext() });
  await mobile.goto(entry);
  await heading(mobile, 'Overview');
  assert.equal(await mobile.eval('document.documentElement.dataset.theme'), 'dark');
  await fits(mobile);
  await legible(mobile);
  await mobile.shot('overview-mobile-dark', { viewport: true });
  await mobile.click('#nav-toggle');
  assert.equal(await mobile.eval('document.querySelector("#nav-toggle").getAttribute("aria-expanded")'), 'true');
  await mobile.click('#menu-account input[value="light"]');
  assert.equal(await mobile.eval('document.documentElement.dataset.theme'), 'light');
  await mobile.click('#main-navigation a[data-section="reports"]');
  await heading(mobile, 'Reports');
  assert.equal(await mobile.eval('location.hash'), '#reports/inventory');
  assert.equal(await mobile.eval('document.querySelector("#nav-toggle").getAttribute("aria-expanded")'), 'false');
  assert.equal(await mobile.eval('document.activeElement.id'), 'main');
  await mobile.click('#main [data-jump="report-agenda"]');
  await fits(mobile);
  await mobile.shot('report-mobile-light', { viewport: true });
  await mobile.size(320, 740);
  await fits(mobile);
  await mobile.goto(entry + 'index.html#deployments/dep_fw3');
  await heading(mobile, 'fw.example.test on Edge firewall');
  assert.match(await mobile.text('#main'), /Seen live.*Verification recorded/);
  await fits(mobile);
  staticOnly(mobile);
  console.log(`Public demo visitor paths passed. Screenshots in ${shots}`);
} finally {
  await browser?.close();
  await new Promise((done, fail) => server.close((error) => error ? fail(error) : done()));
}
