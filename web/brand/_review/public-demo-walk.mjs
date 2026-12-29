// Local browser smoke test. Uses the same static preview and installed Chrome or Edge as other console walks.
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { build, output, prefix, preview } from '../../../tools/public-demo.mjs';
import { launch } from './browser.mjs';
import { CONTRAST } from './layout-audit.mjs';

const tag = 'v0.0.0', commit = 'a'.repeat(40);
const assets = await build({ tag, commit });
const shots = process.argv[2] || join(output, '..', 'public-demo-shots');
const server = await preview(assets, 0);
const served = [];
server.on('request', (req) => served.push(`${req.method} ${req.url}`));
const origin = `http://127.0.0.1:${server.address().port}`;
const entry = origin + prefix;

// Addresses that only an administrator is offered. The viewer gets a page that says so, or the list behind it.
const GUARDED = ['#certificates/new', '#certificates/replace', '#certificates/incident', '#certificates/manual/new', '#certificates/sign-csr', '#secure',
  '#settings/ca/new', '#settings/scep/new', '#settings/users', '#settings/signin', '#settings/teams', '#settings/server', '#settings/secret-stores', '#settings/setup'];
const STORIES = ['#deployments/dep_vpn2', '#certificates/crt_fw', '#discovery', '#certificates?list=devices'];
const DETAILS = [...STORIES, '#discovery/sightings/sight_archive', '#settings/scep/scp_scep', '#settings/scep/scp_est', '#certificates/crt_vpn', '#systems/con_vpn', '#deployments/dep_vpn2', '#jobs/job_dep_vpn2', '#activity?show=jobs', '#activity?show=history', '#activity?show=alerts', '#reports/inventory', '#reports/trust'];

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

/** Opens an address of the console and waits until its page is drawn. */
async function open(page, hash) {
  await page.eval(`location.hash = ${JSON.stringify(hash)}`);
  await page.wait(`Vernimp.current.hash === location.hash && document.querySelector('#main').textContent.trim() !== 'Loading…'`, hash);
  await page.settle();
}
const links = (page, where) => page.eval(`[...new Set([...document.querySelectorAll(${JSON.stringify(where)})].map((a) => a.getAttribute('href')))]`);

/**
 * The first control of each kind that a visitor can press in a part of the page: one per action, and every other button by its words.
 * Rows count by themselves, because they can open different dialogs. The headings of a table only sort it.
 */
const CONTROLS = (where) => `[...document.querySelectorAll('${where} :is([data-action], button, summary)')].filter((el) => !el.matches(':disabled, th *, [hidden], [hidden] *'))`;
const pressable = (page, where) => page.eval(`${CONTROLS(where)}
  .map((el, at) => ({ at, name: [el.dataset.action || el.textContent.replace(/\\s+/g, ' ').trim() || el.getAttribute('aria-label'), el.dataset.id].filter(Boolean).join(' ') }))
  .filter(({ name }, at, all) => all.findIndex((other) => other.name === name) === at)`);
async function press(page, where, { at, name }) {
  await page.eval(`(() => { const el = ${CONTROLS(where)}[${at}]; if (!el) throw new Error('no control ' + ${JSON.stringify(name)} + ' on ' + location.hash); el.click(); })()`);
  await page.settle();
}
const takesNothing = async (page, where) =>
  assert.equal(await page.exists('input[type=password], input[type=file], textarea.secret-text'), false, `${where} asks for a password, a secret or a file`);

function staticOnly(page) {
  assert.ok(page.requests.length > 10, 'The browser must have loaded the static bundle.');
  for (const { url, method } of page.requests) {
    if (url.startsWith('data:')) continue; // part of a file that is already here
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
  // The walk changes the address faster than a person. Edge would drop some of these changes to protect itself.
  browser = await launch({ shots, flags: ['--disable-ipc-flooding-protection'] });

  const desktop = await browser.newPage({ width: 1280, height: 900, scheme: 'light' });
  await desktop.goto(entry);
  await heading(desktop, 'Overview');
  assert.match(await desktop.text('#banners'), /Public demo.*fictional and read-only/);
  assert.equal(await desktop.text('#demo-source'), `Release ${tag} · Commit ${commit.slice(0, 12)}`);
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

  // An image inside a file that is already here counts as a request to the browser. It leaves nothing.
  const requested = () => desktop.requests.map(({ url }) => url).filter((url) => !url.startsWith('data:'));
  const loaded = requested();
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
  assert.match(await desktop.text('#main'), /Only an operator or an administrator can do this/);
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
  await has(desktop, '.entry-drawer .column-actions a');
  await desktop.click('.entry-drawer .column-actions a');
  await heading(desktop, 'vpn.example.test');
  assert.match(await desktop.text('#operator-identity'), /sample-viewer.*Viewer/s);
  await desktop.eval(`location.hash = '#certificates/crt_new'`);
  await heading(desktop, 'portal.example.test');
  assert.equal(await desktop.exists('#main [data-action="issue"]:disabled'), true);
  assert.match(await desktop.text('#main'), /You are signed in as a viewer/);

  await desktop.click('#find-task');
  await desktop.fill('#task-query', 'Edge firewall');
  await has(desktop, '#task-objects a[href="#consumers/cns_fw"]');
  await desktop.click('#task-objects a[href="#consumers/cns_fw"]');
  await heading(desktop, 'Edge firewall');
  assert.match(await desktop.text('#main'), /Both places serve the right certificate/i);

  // Every page that a link of the demo leads to opens, and no link leads out of it.
  const menu = await links(desktop, '#main-navigation a:not([hidden])');
  assert.ok(menu.length >= 8, menu.join(' '));
  assert.deepEqual(await links(desktop, '#banners a'), STORIES);
  await desktop.eval("document.querySelector('#banners a').focus()");
  for (const hash of STORIES) {
    assert.equal(await desktop.eval('document.activeElement.hash'), hash);
    await desktop.key('Tab', 9);
  }
  for (const [i, words] of [/VPN gateway/, /Administrative HTTPS listener.*Authentication portal/i, /archive.example.test.*Not managed/, /Access switches/].entries()) {
    await desktop.eval(`document.querySelector('#banners a[href="${STORIES[i]}"]').focus()`);
    await desktop.key('Enter', 13, '\r');
    await desktop.wait(`Vernimp.current.hash === "${STORIES[i]}" && !!Vernimp.current.data`, STORIES[i]);
    assert.match(await desktop.text('#main'), words);
  }
  const found = new Set([...menu, ...STORIES, ...GUARDED]), settings = [], pressed = new Set(), nested = new Set();
  for (const hash of found) {
    await open(desktop, hash);
    assert.equal(await desktop.eval(`Vernimp.current.name === 'not-found' || /could not be loaded/.test(document.querySelector('#main h1')?.textContent)`), false, `${hash} does not open`);
    assert.doesNotMatch(await desktop.text('#main'), /has no answer for this/, hash);
    await fits(desktop);
    const next = await links(desktop, '#main a[href]');
    // What a visitor may still press, also in the menus of the rows and inside the dialog it opens, never asks for a secret or a file.
    // Some addresses open a dialog over the page before them: that is the round without a control, and the only one there.
    const dialog = await desktop.exists('#modal[open]');
    for (const target of [null, ...dialog ? [] : await pressable(desktop, '#main')]) {
      const place = [target?.name, hash].filter(Boolean).join(' on ');
      const start = async () => {
        await desktop.eval('Vernimp.ui.closeModal()');
        await open(desktop, hash === '#overview' ? '#settings' : '#overview');
        await open(desktop, hash);
        if (target) await press(desktop, '#main', target);
        await takesNothing(desktop, place);
      };
      await start();
      if (target) pressed.add(target.name);
      for (const inner of await pressable(desktop, '#modal[open] #modal-body')) {
        await start();
        await press(desktop, '#modal-body', inner);
        await takesNothing(desktop, `${inner.name} in the dialog of ${place}`);
        nested.add(`${target?.name || hash} > ${inner.name}`);
      }
    }
    await desktop.eval('Vernimp.ui.closeModal()');
    await open(desktop, hash);
    assert.deepEqual(next.filter((href) => !href.startsWith('#')), [], `${hash} leads out of the demo`);
    // The monthly reports differ only in their date.
    for (const href of next) if (!/^#reports.*\d{4}-\d\d$/.test(href)) found.add(href);
    if (hash === '#settings') settings.push(...next);
  }
  assert.ok(settings.length >= 12, settings.join(' '));
  const refused = await desktop.eval(`Vernimp.api.call('retryDeployment', { params: { id: 'dep_vpn2' } })
    .then(() => false, (error) => error.sample && error.message.includes('nothing was sent'))`);
  assert.equal(refused, true);
  assert.deepEqual(requested(), loaded, 'Navigation and interactions after load must remain offline.');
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
  assert.equal(await mobile.eval('document.querySelector("#nav-toggle").getAttribute("aria-expanded")'), 'false');
  assert.equal(await mobile.eval('document.activeElement.id'), 'main');
  await open(mobile, '#reports/inventory');
  await mobile.click('#main [data-jump="report-agenda"]');
  assert.equal(await mobile.eval('document.activeElement.id'), 'report-agenda');
  await fits(mobile);
  await mobile.shot('report-mobile-light', { viewport: true });
  await mobile.size(320, 740);
  await fits(mobile);
  await mobile.goto(entry + 'index.html#deployments/dep_fw3');
  await heading(mobile, 'fw.example.test on Edge firewall');
  assert.match(await mobile.text('#main'), /Seen live.*Verification recorded/);
  await fits(mobile);
  staticOnly(mobile);

  // Every menu entry and every settings page, wide and narrow, light and dark.
  await Promise.all([[1280, 900, 'light'], [1280, 900, 'dark'], [800, 900, 'light'], [800, 900, 'dark'], [390, 844, 'light'], [390, 844, 'dark']].map(async ([width, height, scheme]) => {
    const page = await browser.newPage({ width, height, scheme, context: await browser.newContext() });
    await page.goto(entry);
    await heading(page, 'Overview');
    for (const hash of new Set([...menu, ...settings, ...DETAILS])) {
      await open(page, hash);
      await fits(page);
      await legible(page);
      await page.shot(`${width}-${scheme}-${hash.replace(/\W+/g, '-').slice(1)}`);
    }
    staticOnly(page);
  }));

  // The policy of the page itself refuses what the console never tries.
  const probe = await browser.newPage({ width: 1280, height: 900, scheme: 'light', context: await browser.newContext() });
  await probe.goto(entry);
  await heading(probe, 'Overview');
  served.length = 0;
  const tried = await probe.eval(`(async () => {
    const refused = (attempt) => new Promise((done) => {
      const timer = setTimeout(() => done('no refusal'), 5000);
      document.addEventListener('securitypolicyviolation', (event) => { clearTimeout(timer); done(event.effectiveDirective); }, { once: true });
      try { Promise.resolve(attempt()).catch(() => {}); } catch { /* the event says why */ }
    });
    const form = document.createElement('form');
    Object.assign(form, { action: 'api/v1/session', method: 'post' });
    document.body.append(form);
    const inline = document.createElement('script');
    inline.textContent = 'window.inlineRan = true';
    return [await refused(() => fetch('api/v1/session')), await refused(() => fetch('https://console.example.test/')),
      await refused(() => navigator.sendBeacon('api/v1/session', 'x')), await refused(() => new WebSocket('wss://console.example.test/')),
      await refused(() => form.submit()), await refused(() => { new Image().src = 'https://console.example.test/x.png'; }),
      await refused(() => document.head.append(inline)), window.inlineRan === true];
  })()`);
  assert.deepEqual(tried, ['connect-src', 'connect-src', 'connect-src', 'connect-src', 'form-action', 'img-src', 'script-src-elem', false]);
  assert.deepEqual(served, [], 'Nothing may arrive at the server.');
  assert.ok(probe.problems.every((problem) => /Content Security Policy/.test(problem)), probe.problems.join('\n'));
  console.log(`${found.size} pages opened, ${pressed.size} controls pressed, and ${nested.size} inside their dialogs (${[...nested].join(', ')}). Public demo visitor paths passed. Screenshots in ${shots}`);
} finally {
  await browser?.close();
  await new Promise((done, fail) => server.close((error) => error ? fail(error) : done()));
}
