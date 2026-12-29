// Review tool: walks the console the way a person uses it, against the real server, in headless Edge.
//
// Before every release, from the repository root:
//   node web/brand/_review/check.mjs                    every part, with a summary at the end
// For a change, the parts it touches:
//   node web/brand/_review/check.mjs start dialogs      these parts
//   node web/brand/_review/check.mjs --dialogs-only     one part in this process, with its whole output
//
// Every part has its own development server, its own data and its own browser, so the parts need no order. PARTS below
// lists them. With more than one, they run beside each other, at most two browsers at a time, and only while the
// computer has room: one browser from 3 GB of free memory, a second one from 6 GB. No part takes more than about
// five minutes. The output of each part goes to screens/<part>/output.log, its screenshots go beside it
// (git-ignored). --keep-screens keeps the screenshots of the run before. --one-browser never starts a second one.
//
// A part starts cmd/vernimp-devserver (the real application on in-process doubles, loopback only, lab only), opens the
// console served by it, does what a person does and asserts what the page shows, not what the code did. What a part
// needs to begin with is made through the API (`seed`). Nothing leaves the machine; only the processes started here
// are stopped.
//
// VERNIMP_CHECK_SHOTS, VERNIMP_CHECK_BUILD and VERNIMP_CHECK_PROFILES name other folders for the screenshots, the build
// of the development server and the browser profiles, for a run beside another one.
import { spawn } from 'node:child_process';
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, readdirSync, rmSync, unlinkSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { freemem, tmpdir } from 'node:os';
import { buildDevServer, startDevServer } from './devserver.mjs';
import { launch, sleep } from './browser.mjs';
import { startWalk } from './start-walk.mjs';
import { productionPart } from './production-walk.mjs';
import { operationsWalk } from './operations-walk.mjs';
import { samplesWalk, screensWalk } from './screens-walk.mjs';
import { hostsWalk } from './hosts-walk.mjs';
import { seedDelivered, seedProduction, seedProductionDelivered } from './lab-seed.mjs';
import { causesWalk } from './causes-walk.mjs';
import { causeCoverage } from './cause-coverage.mjs';
import { discoveryWalk } from './discovery-walk.mjs';
import { signInWalk } from './signin-walk.mjs';
import { issuingCaWalk } from './issuing-ca-walk.mjs';
import { templateApprovalWalk, templatesWalk } from './templates-walk.mjs';
import { setupEditorsWalk, setupGuideWalk } from './setup-guide-walk.mjs';
import { teamsWalk } from './teams-walk.mjs';
import { requestsWalk } from './requests-walk.mjs';
import { dialogsWalk } from './dialogs-walk.mjs';
import { monitoringWalk } from './monitoring-walk.mjs';
import { firstConnectionWalk } from './first-connection-walk.mjs';
import { CONTRAST, OVERFLOW } from './layout-audit.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..', '..', '..');
const shotsRoot = process.env.VERNIMP_CHECK_SHOTS || join(here, 'screens');
const buildRoot = process.env.VERNIMP_CHECK_BUILD || join(tmpdir(), 'vernimp-check-build');
const go = [join(root, '.tools', 'go', 'bin', 'go.exe'), join(root, '.tools', 'go', 'bin', 'go')].find(existsSync) || 'go';

// What a part begins with. Each step includes the ones before it.
const EMPTY = 0; // a server without an administrator, and a page that shows it
const ADMINISTRATOR = 1; // the first administrator, signed in
const PROFILES = 2; // the CA, the DNS provider and the connection of the lab
const DELIVERED = 3; // a certificate on the firewall, seen live

/**
 * The parts, the longest first. `errors` is what the browser may report because the part provokes it; every other
 * console error fails the part. A part with `own` is a program of its own.
 */
const PARTS = {
  setup: { seed: ADMINISTRATOR, errors: ['409'], async run(c) {
    await setupGuideWalk(c);
    // Long lists: what a person adds has to stay in view.
    const { must, server } = c;
    for (let i = 1; i <= 5; i++) {
      await must('POST', '/api/v1/ca-profiles', { name: `Earlier CA ${i}`, directoryUrl: server.ca.directoryUrl, environment: 'lab',
        tlsRootsPem: server.ca.tlsRootsPem, issuerRootsPem: server.ca.issuerRootsPem, allowLoopback: true });
      await must('POST', '/api/v1/notification-channels', { name: `Earlier channel ${i}`, kind: 'webhook', settings: {}, secrets: { url: server.url + '/unused' } });
    }
    await setupEditorsWalk(c);
    await monitoringWalk(c);
  } },
  start: { seed: EMPTY, errors: ['Failed to load resource'], run: startWalk },
  production: { seed: PROFILES, errors: ['Failed to load resource'], run: productionPart },
  // Cancelled and refused sign-ins cost an attempt, and this part makes several: it has the limit of the product.
  microsoft: { seed: PROFILES, limits: [], errors: ['Failed to load resource'], run: async (c) => signInWalk(c, await seedProductionDelivered(c)) },
  causes: { seed: DELIVERED, errors: ['Failed to load resource'], async run(c) { await causeCoverage(c); await readBackChecks(c); await causesWalk(c); } },
  operations: { seed: DELIVERED, errors: ['Failed to load resource'], run: operationsWalk },
  screens: { seed: DELIVERED, errors: ['Failed to load resource'], run: async (c) => screensWalk({ ...c, production: await seedProduction(c) }, 1280) },
  'screens-narrow': { seed: DELIVERED, errors: ['Failed to load resource'], run: async (c) => screensWalk({ ...c, production: await seedProduction(c) }, 390) },
  dialogs: { seed: PROFILES, errors: ['409', 'Failed to load resource'], run: dialogsWalk },
  'first-connection': { seed: ADMINISTRATOR, errors: ['Failed to load resource'], run: firstConnectionWalk },
  discovery: { seed: PROFILES, errors: ['Failed to load resource'], run: discoveryWalk },
  teams: { seed: PROFILES, issuing: true, errors: ['Failed to load resource'], run: teamsWalk },
  requests: { seed: PROFILES, issuing: true, errors: ['Failed to load resource'], run: requestsWalk },
  hosts: { seed: ADMINISTRATOR, errors: [], run: hostsWalk },
  templates: { seed: ADMINISTRATOR, errors: ['409 (Conflict)'], async run(c) { await templatesWalk(c); await templateApprovalWalk(c); } },
  samples: { seed: DELIVERED, errors: ['Failed to load resource'], run: async (c) => samplesWalk({ ...c, production: await seedProduction(c) }) },
  signin: { seed: EMPTY, errors: ['Failed to load resource'], run: async (c) => { await c.bootstrap(); await signInDesign(c); } },
  'issuing-ca': { seed: ADMINISTRATOR, errors: [], run: issuingCaWalk },
  scep: { own: ['scep-walk.mjs'] },
  tenants: { own: ['tenants-walk.mjs', '<shots>'] },
  'server-settings': { own: ['--test', 'server-settings.test.mjs'] },
  'console-ux': { own: ['--test', 'console-ux.test.mjs'] },
  'console-ldaps': { own: ['--test', 'console-ldaps.test.mjs'] },
};

let failures = 0;
const check = (name, ok, detail = '') => {
  if (!ok) failures++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${detail && !ok ? ': ' + String(detail).slice(0, 400) : ''}`);
};
const info = (text) => console.log('     ' + text);

const ADMIN = { username: 'admin', password: 'correct-horse-battery-1' };

/** What an empty, an unknown and a selected read-back look like. */
async function readBackChecks({ page, check }) {
  const configured = await page.eval(`(() => {
    const { ui, pieces } = Vernimp;
    const holder = document.createElement('div');
    const fp = 'a'.repeat(64);
    const at = '2026-01-02T03:04:05Z';
    const rdp = { bindingId: 'rdp', kind: 'rdp_listener', configuredFingerprint: '', configuredReadAt: at };
    const delivery = { versionFingerprint: fp, versionNumber: 1, state: 'rolled_back', endpoints: [], bindings: [rdp] };
    const configured = (configuredFingerprint, configuredReadAt, bindingId) => {
      ui.put(holder, pieces.endpointBlock({ host: 'test.example', port: 9443, configuredFingerprint, configuredReadAt, bindingId }, delivery));
      const row = holder.querySelector('.endpoint-facts > div:nth-child(2)');
      if (!row) return { text: '' }; // nothing was read, so nothing is shown
      return { text: row.textContent, fingerprint: row.querySelector('code')?.title || '', readAt: row.querySelector('time')?.dateTime };
    };
    const empty = configured('', at);
    const fallback = configured('', at, rdp.bindingId);
    const unknown = configured(null, null);
    const selected = configured(fp, at);
    ui.put(holder, pieces.deliveryBody(delivery, { place: { configuredFingerprint: '', configuredReadAt: at } }));
    const place = holder.textContent;
    const placeTime = [...holder.querySelectorAll('time')].some((time) => time.dateTime === at);
    ui.put(holder, pieces.deliveryBody(delivery, { place: rdp }));
    const defaultLabel = 'No certificate selected. The service uses its default';
    return {
      empty: /Nothing selected/.test(empty.text) && empty.readAt === at && !empty.fingerprint,
      place: /Nothing selected/.test(place) && placeTime,
      defaultSelection: fallback.text.includes(defaultLabel) && fallback.readAt === at && holder.textContent.includes(defaultLabel),
      unknown: unknown.text === '',
      selected: selected.fingerprint === fp && /Read back/.test(selected.text),
    };
  })()`);
  check('read-back: an empty selection shows its read time, even without a probe endpoint', configured.empty && configured.place, JSON.stringify(configured));
  check('read-back: the RDP listener identifies its default certificate selection', configured.defaultSelection, JSON.stringify(configured));
  check('read-back: unknown and selected fingerprints retain their meaning', configured.unknown && configured.selected, JSON.stringify(configured));
}

async function signInDesign({ browser, server, check }) {
  console.log('\n-- sign-in layout and keyboard --');
  const context = await browser.newContext();
  const page = await browser.newPage({ context, scheme: 'light' });
  const theme = '.login-theme input';
  const recovery = '[data-action=show-local-sign-in]';
  try {
    // Rewrite the advertised methods to capture each layout on a fresh instance. The existing
    // sign-in walk tests the Microsoft round trip, and the local form here uses the real API.
    let ldap = false;
    await page.rules([{
      match: (url) => new URL(url).pathname === '/api/v1/auth/options',
      rewrite: (options) => ({ ...options, directory: true, ldap, localSignIn: 'break_glass_only', startUrl: '/api/v1/auth/start' }),
    }]);
    await page.goto(server.url + '/');
    await page.wait(`document.querySelector('#sign-in-microsoft .microsoft-mark') && document.querySelector('.login-art img').naturalWidth > 0`, 'the Microsoft sign-in and artwork to load');
    check('sign-in: the Microsoft link is labelled and local recovery starts closed',
      (await page.text('#sign-in-microsoft')).trim() === 'Sign in with Microsoft' && !(await page.visible('#sign-in-form')));
    await page.click(recovery);
    await page.click('[data-action=show-admin-recovery]');
    check('administrator recovery: the form names the command and the fifteen minutes',
      (await page.text('#gate-body')).includes('/opt/vernimp/current/vernimpd admin recover -config /etc/vernimp/vernimpd.json') && /15 minutes/.test(await page.text('#gate-body')));
    check('administrator recovery: code and passwords are masked', await page.eval(`['code', 'password', 'repeat'].every((n) => document.querySelector('#admin-recovery-form-' + n).type === 'password')`));
    await page.shot('gate-recovery-light-1280');
    await page.scheme('dark');
    await page.size(390, 844);
    await page.shot('gate-recovery-dark-390');
    check('administrator recovery: nothing is wider than a phone', (await page.eval(OVERFLOW)).scroll <= 0);
    await page.scheme('light');
    await page.size(1280, 900);
    await page.fill('#admin-recovery-form-code', 'AAAA-BBBB');
    await page.fill('#admin-recovery-form-username', ADMIN.username);
    await page.fill('#admin-recovery-form-password', 'another-horse-battery-2');
    await page.fill('#admin-recovery-form-repeat', 'another-horse-battery-2');
    await page.click('#admin-recovery-form-submit');
    await page.wait(`document.querySelector('#admin-recovery-form-error').textContent.trim()`, 'the refusal of a wrong code');
    check('administrator recovery: a wrong code is refused in words', /not valid or has expired/.test(await page.text('#admin-recovery-form-error')), await page.text('#admin-recovery-form-error'));
    await page.click('#admin-recovery-form .form-actions a');
    await page.wait(`document.querySelector('#sign-in-microsoft .microsoft-mark') && document.querySelector('.login-art img').naturalWidth > 0`, 'the sign-in page after going back');
    await page.cdp('DOM.enable', {});
    await page.cdp('CSS.enable', {});
    const { root } = await page.cdp('DOM.getDocument', {});
    const { nodeId } = await page.cdp('DOM.querySelector', { nodeId: root.nodeId, selector: '#sign-in-microsoft' });
    await page.cdp('CSS.forcePseudoState', { nodeId, forcedPseudoClasses: ['active'] });
    check('sign-in: the Microsoft button has a pressed state',
      await page.eval(`getComputedStyle(document.querySelector('#sign-in-microsoft')).boxShadow.includes('inset')`));
    await page.cdp('CSS.forcePseudoState', { nodeId, forcedPseudoClasses: [] });

    for (const [width, height] of [[1440, 736], [1280, 654], [390, 844]]) {
      await page.size(width, height);
      for (const scheme of ['light', 'dark']) {
        await page.scheme(scheme);
        const layout = await page.eval(`(() => {
          const gate = document.querySelector('#gate').getBoundingClientRect();
          const panel = document.querySelector('.login-panel').getBoundingClientRect();
          const art = document.querySelector('.login-art img');
          const artBox = art.getBoundingClientRect();
          const control = document.querySelector('.login-theme').getBoundingClientRect();
          return {
            theme: document.documentElement.dataset.theme,
            height: gate.height, width: gate.width, panelWidth: panel.width,
            centered: Math.abs(2 * (panel.y - gate.y) + panel.height - gate.height) < 1,
            artX: artBox.x, artHeight: artBox.height, cover: getComputedStyle(art).objectFit,
            themeAtTopRight: control.top === 20 && control.right === gate.right - 24,
            overflow: document.documentElement.scrollWidth > gate.width,
          };
        })()`);
        const desktop = width > 800;
        const split = desktop
          ? Math.abs(layout.artX - width * .44 - 1) < 1 && layout.artHeight === height && layout.cover === 'cover'
          : layout.artHeight === 0;
        check(`sign-in: split, alignment and theme control at ${width}px / ${scheme}`,
          layout.theme === scheme && layout.height === height && layout.width === width &&
          layout.panelWidth === Math.min(400, width - 48) && (!desktop || layout.centered) &&
          !layout.overflow && split && layout.themeAtTopRight, JSON.stringify(layout));
        const contrast = await page.eval(CONTRAST);
        check(`sign-in: visible text meets WCAG AA at ${width}px / ${scheme}`,
          contrast.judged > 0 && contrast.bad.length === 0, contrast.bad.join(' | '));
        await page.shot(`sign-in-${width}-${scheme}`);
      }
    }

    // Both actions of the artwork stay in view: the laptop with its Enter key and the live certificate.
    for (const [width, height] of [[1024, 768], [1280, 654], [1280, 1024], [1366, 768], [1440, 900], [1920, 1080], [2560, 1080], [3840, 1080]]) {
      await page.size(width, height);
      const seen = await page.eval(`(() => {
        const img = document.querySelector('.login-art img');
        const box = img.getBoundingClientRect(), panel = img.parentElement.getBoundingClientRect();
        const scale = Math.max(box.width, box.height) / img.naturalWidth;
        const [x, y] = getComputedStyle(img).objectPosition.split(' ').map((v) => parseFloat(v) / 100);
        const left = box.x + (box.width - img.naturalWidth * scale) * x, top = box.y + (box.height - img.naturalHeight * scale) * y;
        return [[320, 385, 835, 1010], [1050, 270, 1236, 505]].every(([x1, y1, x2, y2]) =>
          left + x1 * scale >= panel.x && top + y1 * scale >= panel.y && left + x2 * scale <= panel.right && top + y2 * scale <= panel.bottom);
      })()`);
      check(`sign-in: the artwork shows both actions at ${width}x${height}`, seen);
      await page.shot(`sign-in-art-${width}x${height}`);
    }

    await page.size(1440, 736);
    await page.cdp('Emulation.setEmulatedMedia', {
      features: [{ name: 'prefers-color-scheme', value: 'light' }, { name: 'prefers-reduced-motion', value: 'reduce' }],
    });
    check('sign-in: reduced motion leaves the entire layout static', await page.eval(`
      matchMedia('(prefers-reduced-motion: reduce)').matches && !document.querySelector('#gate').getAnimations({ subtree: true }).length`));
    await page.key('Tab', 9);
    check('sign-in: Tab starts at Microsoft and draws a focus ring', await page.eval(`
      document.activeElement.id === 'sign-in-microsoft' && getComputedStyle(document.activeElement).outlineStyle === 'solid'`));
    await page.key('Tab', 9);
    check('sign-in: Tab reaches local recovery next', await page.eval(`document.activeElement.matches(${JSON.stringify(recovery)})`));
    await page.key('Enter', 13, '\r');
    check('sign-in: Enter opens local recovery and focuses the required, labelled username', await page.eval(`
      document.querySelector(${JSON.stringify(recovery)}).getAttribute('aria-expanded') === 'true' &&
      document.activeElement.id === 'signin-username' && document.activeElement.required &&
      document.activeElement.labels[0].textContent === 'User name'`));
    await page.key('Tab', 9);
    check('sign-in: Tab reaches the required, labelled, masked password', await page.eval(`
      document.activeElement.id === 'signin-password' && document.activeElement.type === 'password' &&
      document.activeElement.required && document.activeElement.labels[0].textContent === 'Password'`));
    await page.key('Tab', 9);
    check('sign-in: Tab reaches the submit button', await page.eval(`document.activeElement.id === 'sign-in-submit'`));
    await page.key('Tab', 9);
    check('sign-in: Tab reaches administrator recovery', await page.eval(`document.activeElement.matches('[data-action=show-admin-recovery]')`));
    await page.key('Tab', 9);
    check('sign-in: Tab reaches the license and the source', await page.eval(`document.activeElement.matches('#gate-body a[href$="/legal/"]')`));
    await page.key('Tab', 9);
    check('sign-in: the theme group is the next stop', await page.eval(`document.activeElement.matches('${theme}:checked')`));
    await page.key('ArrowRight', 39);
    check('sign-in: theme radios have names and respond to arrow keys', await page.eval(`
      [...document.querySelectorAll('${theme}')].map(input => input.getAttribute('aria-label')).join() === 'Light,Dark,System' &&
      document.activeElement.value === 'light' && document.documentElement.dataset.theme === 'light' &&
      getComputedStyle(document.activeElement.nextElementSibling).outlineStyle === 'solid'`));
    await page.key('ArrowRight', 39);
    check('sign-in: selecting Dark overrides the browser theme', await page.eval(`document.documentElement.dataset.theme === 'dark'`));
    await page.key('ArrowRight', 39);
    check('sign-in: selecting System follows the browser theme again', await page.eval(`document.documentElement.dataset.theme === 'light'`));

    ldap = true;
    await page.goto(server.url + '/');
    await page.wait(`document.querySelector('#signin-source')`, 'the LDAP and local account selector');
    check('sign-in: the combined layout offers Microsoft, LDAP by default and local recovery', await page.eval(`
      document.querySelector('#sign-in-microsoft') && !document.querySelector('#sign-in-form').hidden &&
      document.querySelector('#signin-source').value === 'ldap' &&
      document.querySelector('#signin-source option[value=local]').textContent === 'Local administrator'`));
    await page.shot('sign-in-ldap-1440-light');
    await page.size(390, 844);
    await page.scheme('dark');
    await page.shot('sign-in-ldap-390-dark');
    const contrast = await page.eval(CONTRAST);
    check('sign-in: LDAP form text meets WCAG AA and fits at 390px',
      contrast.bad.length === 0 && (await page.eval(OVERFLOW)).scroll === 0, contrast.bad.join(' | '));
    await page.fill('#signin-password', 'unused-test-password');
    await page.eval(`document.querySelector('#signin-source').value = 'local';
      document.querySelector('#signin-source').dispatchEvent(new Event('change', { bubbles: true }));`);
    check('sign-in: changing from LDAP to local clears the password',
      await page.eval(`document.querySelector('#signin-password').value === ''`));
    await page.rules([]);
    await page.goto(server.url + '/');
    await page.wait(`document.querySelector('#sign-in-form')`, 'the local sign-in form');
    check('sign-in: the local-only layout has the password form and no directory controls',
      (await page.visible('#sign-in-form')) && !(await page.exists('#sign-in-microsoft, #signin-source')));
    await page.scheme('light');
    await page.shot('sign-in-local-390-light');
    await page.fill('#signin-username', ADMIN.username);
    await page.fill('#signin-password', ADMIN.password);
    await page.key('Enter', 13, '\r');
    await page.wait(`!document.querySelector('#shell').hidden`, 'local sign-in with Enter');
    check('sign-in: Enter submits the credentials and opens the console', true);
    check('sign-in: no browser errors or requests outside loopback', page.problems.length === 0 && page.external().length === 0,
      [...page.problems, ...page.external()].join(' | '));
  } finally {
    await page.close();
    await browser.disposeContext(context);
  }
}

/** Runs one part in this process: its server, its browser, its page, its walk, and what holds for every part. */
async function runPart(name) {
  const part = PARTS[name];
  const shots = join(shotsRoot, name);
  mkdirSync(shots, { recursive: true });
  if (!process.argv.includes('--keep-screens'))
    for (const f of readdirSync(shots)) if (f.endsWith('.png')) unlinkSync(join(shots, f));
  const outDir = join(buildRoot, name);
  mkdirSync(outDir, { recursive: true });
  const dev = await startDevServer({ root, outDir, go, args: part.limits ?? ['-signin-burst', '3', '-signin-every', '6s'] });
  const { info: server } = dev;
  info(`dev server at ${server.url}`);
  let browser;
  try {
    browser = await launch({ spki: server.tlsSpkiSha256, shots, profileRoot: process.env.VERNIMP_CHECK_PROFILES || undefined });
    info(`edge pid ${browser.pid}`);
    await walk({ part, name, dev, server, browser });
  } finally {
    await browser?.close();
    const code = await dev.stop();
    info(`dev server exited with ${code}`);
    if (dev.errors()) info('dev server stderr: ' + dev.errors().slice(0, 400));
  }
}

async function walk({ part, name, dev, server, browser }) {
  const control = (scenario, device = '') => dev.control('POST', '/scenario/' + scenario + (device ? '?device=' + device : ''));
  const problemsOf = (page, ignore = []) => page.problems.filter((p) => !ignore.some((i) => p.includes(i)));
  // The API client is an independent witness: what the page says is compared with what the server holds.
  const api = dev.client();
  const get = async (path) => {
    const r = await api.call('GET', path);
    if (r.status !== 200) throw new Error(`${path} answered ${r.status}`);
    return r.body;
  };
  const enter = async (p) => {
    await p.goto(server.url + '/');
    await p.wait(`!document.querySelector('#shell').hidden || !document.querySelector('#gate').hidden`, 'the page to start');
  };
  const hash = async (p, route) => {
    const token = await p.eval('Vernimp.current.token');
    if ((await p.eval('location.hash')) === '#' + route) {
      await p.eval('Vernimp.app.reload()');
      await sleep(300);
      return;
    }
    await p.eval(`location.hash=${JSON.stringify('#' + route)}`);
    await p.wait(`Vernimp.current.token!==${token} || document.querySelector('.editor-discard:not([hidden])')`, `navigation to ${route}`);
    if (await p.visible('[data-discard-edits]')) await p.click('[data-discard-edits]');
    await p.wait(`Vernimp.current.token!==${token} && !/^Loading/.test(document.querySelector('#main').textContent.trim()) && document.querySelector('#main h1')`, `the page ${route} to draw`);
    if (/^(consumers(?:\/connections)?|certificates|settings\/(?:ca(?:\/vernimp)?|dns|users))\/new(?:\?|$)/.test(route)) {
      await p.wait(`document.querySelector('#modal.editor-dialog[open]') && !document.querySelector('#modal #form-host > [role=status]')`, `the editor at ${route}`);
    }
    await sleep(150);
  };
  const signIn = async (p, who) => {
    await p.wait(`document.querySelector('#signin-username')`, 'the sign-in form');
    await p.fill('#signin-username', who.username);
    await p.fill('#signin-password', who.password);
    await p.click('#sign-in-submit');
    await p.wait(`!document.querySelector('#shell').hidden`, 'the shell after sign-in');
  };
  const selectLabel = (p, selector, part) =>
    p.eval(`(()=>{const s=document.querySelector(${JSON.stringify(selector)}); const o=[...s.options].find(o=>o.text.includes(${JSON.stringify(part)})); if(!o) throw new Error('no option ${part} in ${selector}: '+[...s.options].map(o=>o.text)); s.value=o.value; s.dispatchEvent(new Event('change',{bubbles:true})); return o.value})()`);
  const pasteNames = (p, text) => p.eval(`(() => {
    const data = new DataTransfer();
    data.setData('text/plain', ${JSON.stringify(text)});
    document.querySelector('#certificate-form-names').dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }));
  })()`);
  const submitForm = async (p, formId, route) => {
    const before = await p.eval('location.hash');
    await p.click(`#${formId}-submit`);
    await p.wait(`location.hash!==${JSON.stringify(before)} || document.querySelector('#${formId}-error')?.textContent`, `form ${formId} to be accepted`);
    const refused = await p.text(`#${formId}-error`);
    if (refused && !/Working/.test(refused)) throw new Error(`form ${formId} refused: ${refused}; fields: ${await p.eval(`[...document.querySelectorAll('#${formId} .field-error')].map(e=>e.textContent).filter(Boolean).join(' | ')`)}`);
    if (route) await p.wait(`location.hash===Vernimp.model.canonicalHash(${JSON.stringify('#' + route)}) && document.querySelector('#main h1')`, `the page ${route}`);
    await sleep(200);
    const error = await p.text(`#${formId}-error`);
    if (error) throw new Error(`form ${formId} refused: ${error}`);
  };
  const chips = (p, selector = '#main') => p.eval(`[...document.querySelectorAll(${JSON.stringify(`${selector} :is(.state, .tag)`)})].map(c=>c.textContent.replace(/\\s+/g,' ').trim())`);
  const confirmDialog = async (p, expectHeading) => {
    await p.wait(`document.querySelector('#modal').open`, 'the dialog to open');
    // The dialog asks the server first whether this needs an approval; it is ready when it knows.
    await p.wait(`!document.querySelector('#approval-status') && !document.querySelector('#modal-body').textContent.includes('Reading')`, 'the dialog to know what it needs');
    if (expectHeading) check(`dialog "${expectHeading}" opened`, (await p.text('#modal-title')).includes(expectHeading), await p.text('#modal-title'));
  };
  const submitDialog = async (p) => {
    await p.wait(`document.querySelector('#action-submit') && !document.querySelector('#action-submit').disabled`, 'the dialog button to be ready');
    await p.click('#action-submit');
  };
  /** Fills the confirmation fields the server's rules require for this session. */
  const approve = async (p, password = ADMIN.password) => {
    if (await p.exists('#approval-confirm')) await p.fill('#approval-confirm', await p.text('.approval-expected'));
    if (await p.exists('#approval-password')) await p.fill('#approval-password', password);
    await submitDialog(p);
  };
  const dialogGone = (p, what = 'the dialog to close') => p.wait(`document.querySelector('#modal')?.open===false`, what, 60000);
  const freshAdminSession = async (p, route) => {
    await p.click('#sign-out');
    await p.wait(`!document.querySelector('#gate').hidden && document.querySelector('#sign-in-form')`, 'the sign-in page after sign-out');
    await signIn(p, ADMIN);
    if (route) await hash(p, route);
  };
  const approvalsNow = async () => (await get('/api/v1/approvals')).approvals;
  /** Waits until an async question about the server's own state is answered yes. */
  const wait = async (question, what, timeout = 60000) => {
    const until = Date.now() + timeout;
    while (Date.now() < until) {
      if (await question().catch(() => false)) return;
      await sleep(400);
    }
    throw new Error(`timed out waiting for ${what}`);
  };
  const must = async (method, path, body) => {
    const r = await api.call(method, path, body);
    if (r.status >= 300) throw new Error(`${method} ${path} answered ${r.status}: ${JSON.stringify(r.body)}`);
    return r.body;
  };
  const fixture = async (what, query = {}) => {
    const result = await dev.control('POST', `/fixture/${what}?${new URLSearchParams(query)}`);
    if (result?.error) throw new Error(`fixture ${what}: ${result.error}`);
    return result;
  };
  const screenVariants = async (p, screen) => {
    for (const width of [1280, 390]) {
      await p.size(width, width === 1280 ? 900 : 844);
      for (const theme of ['dark', 'light']) {
        await p.scheme(theme);
        await p.shot(`${screen}-${theme}-${width}`);
      }
    }
    await p.size(1280, 900);
    await p.scheme('dark');
  };
  /** The walks try each action with its own password. confirm-again.test.mjs walks a sign-in that counts for an hour. */
  const askAgain = (value) => must('PUT', '/api/v1/settings/confirm-again', { value, ownPassword: ADMIN.password });
  const bootstrap = () => must('POST', '/api/v1/bootstrap', { token: server.bootstrapToken, username: ADMIN.username, password: ADMIN.password });

  // What a walk gets. `api` is its independent witness, signed in as the administrator unless the walk starts empty.
  const context = { browser, server, dev, root, api, get, must, askAgain, check, info, hash, enter, signIn, freshAdminSession, submitForm, selectLabel, pasteNames, confirmDialog, submitDialog, approve, dialogGone, approvalsNow, chips, ADMIN, OVERFLOW, CONTRAST, control, fixture, wait, problemsOf, screenVariants, bootstrap };
  if (part.seed >= ADMINISTRATOR) {
    await bootstrap();
    await must('POST', '/api/v1/session', ADMIN);
    await askAgain('always');
  }
  if (part.seed >= PROFILES) {
    await must('POST', '/api/v1/ca-profiles', { name: 'Lab CA', directoryUrl: server.ca.directoryUrl, environment: 'lab', tlsRootsPem: server.ca.tlsRootsPem, issuerRootsPem: server.ca.issuerRootsPem, allowLoopback: true });
    await must('POST', '/api/v1/dns-profiles', { name: 'Lab DNS', provider: server.dnsProviderId, environment: 'lab', zones: [server.zone], allowLoopback: true, credential: { management_url: server.dns.managementUrl, dns_address: server.dns.dnsAddress } });
    await must('POST', '/api/v1/connection-profiles', { name: 'Lab firewall', adapter: server.adapterType, host: server.device.host, port: server.device.port, environment: 'lab', pins: [server.device.pin], token: server.device.token, allowLoopback: true });
  }
  if (part.issuing) await must('POST', '/api/v1/issuing-cas', { name: 'Console issuing root', environment: 'lab' });
  if (part.seed >= DELIVERED) Object.assign(context, await seedDelivered(context));
  const page = await browser.newPage();
  await enter(page);
  if (part.seed >= ADMINISTRATOR) await signIn(page, ADMIN);
  await part.run({ ...context, page });
  const problems = problemsOf(page, part.errors);
  check(`${name}: no script error, CSP violation or unexpected console error`, problems.length === 0, problems.join(' | '));
  check(`${name}: no request left this machine`, page.external().length === 0, page.external().join(', '));
  await page.close();
}

/** Runs parts as programs of their own, at most two at a time, and says at the end how each went. */
async function runParts(names) {
  const free = () => freemem() / 2 ** 30;
  // One build for all of them. Each part starts its own copy.
  mkdirSync(buildRoot, { recursive: true });
  const exe = process.env.VERNIMP_TEST_SERVER || await buildDevServer({ root, go, outDir: join(buildRoot, 'shared') });
  const env = { ...process.env, VERNIMP_CHECK_SERVER: exe };
  const results = new Map();
  const begun = Date.now();
  const start = (name) => {
    const shots = join(shotsRoot, name);
    mkdirSync(shots, { recursive: true });
    const log = join(shots, 'output.log'), out = openSync(log, 'w'), at = Date.now(), own = PARTS[name].own;
    const args = own ? own.map((a) => (a.endsWith('.mjs') ? join(here, a) : a === '<shots>' ? shots : a)) : [fileURLToPath(import.meta.url), `--${name}-only`, ...(process.argv.includes('--keep-screens') ? ['--keep-screens'] : [])];
    return new Promise((done) => spawn(process.execPath, args, { cwd: root, stdio: ['ignore', out, out], windowsHide: true, env: own ? { ...env, VERNIMP_CHECK_SHOTS: shots } : env }).on('exit', (code) => {
      closeSync(out);
      const lines = readFileSync(log, 'utf8').split(/\r?\n/);
      results.set(name, code);
      console.log(`${code ? 'FAIL' : 'ok  '} ${name.padEnd(17)} ${String(Math.round((Date.now() - at) / 1000)).padStart(4)} s  ${lines.filter((l) => /^(ok |✔)/.test(l)).length} checks passed`);
      if (code) for (const line of lines.filter((l) => /^(FAIL|STOPPED|✖|not ok|AssertionError|Error:)/.test(l)).slice(0, 12)) console.log('       ' + line.slice(0, 600));
      done();
    }));
  };
  const queue = [...names], most = process.argv.includes('--one-browser') ? 1 : 2;
  let running = 0, last = 0;
  while (queue.length || running) {
    // A browser needs some seconds until its memory shows, so the next one waits for that.
    if (queue.length && Date.now() - last > 4000 && (running ? running < most && free() >= 6 : free() >= 3)) {
      running++;
      last = Date.now();
      start(queue.shift()).then(() => running--);
    }
    await sleep(500);
  }
  if (!process.env.VERNIMP_TEST_SERVER) rmSync(exe, { force: true, maxRetries: 10, retryDelay: 200 });
  const failed = names.filter((name) => results.get(name));
  failures += failed.length;
  console.log(`${names.length - failed.length} of ${names.length} parts passed in ${Math.round((Date.now() - begun) / 60000)} minutes${failed.length ? `. Failed: ${failed.join(', ')}` : ''}`);
}

try {
  const flags = process.argv.slice(2);
  const [alone] = flags.map((flag) => /^--(.+)-only$/.exec(flag)?.[1]).filter(Boolean);
  const names = flags.filter((flag) => !flag.startsWith('--'));
  const unknown = [alone, ...names].filter((name) => name && !PARTS[name]);
  if (unknown.length) throw new Error(`There is no part ${unknown.join(', ')}. The parts are ${Object.keys(PARTS).join(', ')}.`);
  if (alone && !PARTS[alone].own) await runPart(alone);
  else await runParts(alone ? [alone] : names.length ? names : Object.keys(PARTS));
} catch (error) {
  failures++;
  console.log('STOPPED:', error.stack || error.message);
} finally {
  console.log(failures ? `${failures} FAILED` : 'all checks passed');
  process.exitCode = failures ? 1 : 0;
}
