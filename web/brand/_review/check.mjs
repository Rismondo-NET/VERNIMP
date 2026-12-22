// Review tool: walks the console's goal end to end against the real server, in headless Edge.
//
//   node check.mjs [--keep-screens] [--production-only | --approvals-only | --hosts-only | --issuing-ca-only | --discovery-only | --setup-only | --causes-only | --dialogs-only | --signin-only | --teams-only | --requests-only | --templates-only | --first-connection-only]
//
// Run the complete walk before every release, from the repository root:
//   node web/brand/_review/check.mjs
// It takes about 28 minutes, so it is not a check for every change and has no CI job. For a single
// change, run the walk of the area it touches with its flag above, for example --dialogs-only.
// The single walks measured so far take from 20 seconds to 4 minutes.
//
// It starts cmd/vernimp-devserver (the real application on in-process doubles, loopback only, lab
// only), opens the real console served by it, and then does what a person does: sets up the first
// administrator, signs in (and is rate-limited), sets up a CA, DNS, a target and a certificate,
// issues it, delivers it and sees it verified on the wire, makes a delivery fail and roll back by
// itself, rolls back by hand, retries a stopped delivery, loses the server, loses the session, and
// opens everything as a viewer. Then the production half (approvals-walk.mjs): production objects,
// approvals given in place with the password typed again, a standing approval and what runs under it,
// the DNS provider form from the server's catalogue, the DNS plan and test, connection pins.
// --production-only runs that half alone, followed by signing in with Microsoft (signin-walk.mjs): the
// settings, the sign-in page, confirmations at Microsoft, disabling a person and what stays. Each step asserts what the page shows, not what the code did.
// Screenshots of every screen (both themes, 1280 and 390 wide) go to screens/ (git-ignored).
// Nothing leaves the machine; only the processes started here are stopped.
import { existsSync, readFileSync, readdirSync, unlinkSync, mkdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import vm from 'node:vm';
import { startDevServer } from './devserver.mjs';
import { launch, sleep } from './browser.mjs';
import { openReissue } from './renewal-dialog.mjs';
import { productionWalk } from './approvals-walk.mjs';
import { causesWalk } from './causes-walk.mjs';
import { causeCoverage } from './cause-coverage.mjs';
import { discoveryWalk } from './discovery-walk.mjs';
import { geometryWalk, SPACING } from './geometry-walk.mjs';
import * as fixes from './fixes-walk.mjs';
import { signInWalk } from './signin-walk.mjs';
import { issuingCaWalk } from './issuing-ca-walk.mjs';
import { templateApprovalWalk, templatesWalk } from './templates-walk.mjs';
import { setupEditorsWalk, setupGuideWalk } from './setup-guide-walk.mjs';
import { teamsWalk } from './teams-walk.mjs';
import { requestsWalk } from './requests-walk.mjs';
import { dialogsWalk } from './dialogs-walk.mjs';
import { monitoringWalk } from './monitoring-walk.mjs';
import { firstConnectionWalk } from './first-connection-walk.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..', '..', '..');
// A run of its own (another agent's walk at the same time) names its own folders: screenshots, the build of
// the development server and the browser profile. Unset, the shared defaults below are used.
const shots = process.env.VERNIMP_CHECK_SHOTS || join(here, 'screens');
const sampleDir = new URL('./samples/', import.meta.url);
const sampleAreas = await Promise.all(readdirSync(sampleDir, { withFileTypes: true })
  .filter((entry) => entry.isFile() && entry.name.endsWith('.mjs'))
  .map((entry) => entry.name).sort()
  .map((name) => import(new URL(name, sampleDir))));
const go = [join(root, '.tools', 'go', 'bin', 'go.exe'), join(root, '.tools', 'go', 'bin', 'go')].find(existsSync) || 'go';

let failures = 0;
const check = (name, ok, detail = '') => {
  if (!ok) failures++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${detail && !ok ? ': ' + String(detail).slice(0, 400) : ''}`);
};
const info = (text) => console.log('     ' + text);

const ADMIN = { username: 'admin', password: 'correct-horse-battery-1' };
const VIEWER = { username: 'viewer', password: 'a-viewer-password-12' };

// ---- shape of the console's sample data against the real server ------------------------------
const DYNAMIC = new Set(['previousBinding', 'params', 'detail', 'evidence', 'objectLabels']); // maps with data-dependent keys (evidence: per cause code, objectLabels: per object id)
const OPTIONAL = new Set(['error', 'cause', 'rollbackJobId', 'statusDetail', 'reason', 'internalCaFingerprint', 'confirmationRules', 'recentConfirmation', 'reissueDelivery']); // omitempty
const OPTIONAL_AT = { // omitempty in one view only
  'alerts.alerts[]': new Set(['certificateId', 'certificateName', 'clearToken', 'cleared']),
  'connectionProfiles.connectionProfiles[]': new Set(['availableTeamIds', 'inUse', 'environmentLocked']),
  'dnsProviders.providers[]': new Set(['help', 'tested', 'singleZone', 'common', 'journaledOnly', 'challenge', 'problem']),
};
function compareShape(sample, real, path, out) {
  if (sample === null || real === null || sample === undefined || real === undefined) return;
  if (Array.isArray(sample) !== Array.isArray(real)) return out.push(`${path}: array against non-array`);
  if (Array.isArray(real)) {
    // Items that name their type (the adapters) are compared with the sample item of the same type; the other lists by their first item.
    if (real.length && real.every((r) => typeof r?.type === 'string' && r.type)) {
      for (const r of real) {
        const match = sample.find((x) => x?.type === r.type);
        if (match) compareShape(match, r, path + '[]', out);
        else if (r.type === real[0].type && sample.length) compareShape(sample[0], r, path + '[]', out);
      }
      return;
    }
    if (sample.length && real.length) compareShape(sample[0], real[0], path + '[]', out);
    return;
  }
  if (typeof real !== 'object' || typeof sample !== 'object') {
    if (typeof real !== typeof sample) out.push(`${path}: ${typeof sample} against ${typeof real}`);
    return;
  }
  const last = path.split('.').pop();
  if (DYNAMIC.has(last)) return;
  for (const key of Object.keys(real)) if (!(key in sample) && !OPTIONAL.has(key) && !OPTIONAL_AT[path]?.has(key)) out.push(`${path}.${key}: the server sends it, the sample lacks it`);
  for (const key of Object.keys(sample)) if (!(key in real) && !OPTIONAL.has(key) && !OPTIONAL_AT[path]?.has(key)) out.push(`${path}.${key}: the sample has it, the server does not send it`);
  for (const key of Object.keys(sample)) if (key in real) compareShape(sample[key], real[key], `${path}.${key}`, out);
}

// ---- in-page audits ---------------------------------------------------------------------------
const CONTRAST = `(() => {
  const parse = (c) => {
    let m = c.match(/^rgba?\\(([^)]+)\\)$/);
    if (m) { const p = m[1].split(/[ ,\\/]+/).filter(Boolean).map(Number); return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 }; }
    m = c.match(/^color\\(srgb ([^)]+)\\)$/);
    if (m) { const p = m[1].split(/[ \\/]+/).filter(Boolean).map(Number); return { r: p[0] * 255, g: p[1] * 255, b: p[2] * 255, a: p.length > 3 ? p[3] : 1 }; }
    return null;
  };
  const lum = ({ r, g, b }) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }; return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b); };
  const over = (top, under) => ({ r: top.r * top.a + under.r * (1 - top.a), g: top.g * top.a + under.g * (1 - top.a), b: top.b * top.a + under.b * (1 - top.a), a: 1 });
  const background = (el) => {
    const stack = [];
    for (let e = el; e; e = e.parentElement) {
      const s = getComputedStyle(e);
      if (s.backgroundImage !== 'none') return null; // a gradient or image: not judged
      const c = parse(s.backgroundColor);
      if (c && c.a > 0) { stack.push(c); if (c.a >= 1) break; }
    }
    let base = { r: 255, g: 255, b: 255, a: 1 };
    if (!stack.length || stack[stack.length - 1].a < 1) base = parse(getComputedStyle(document.documentElement).backgroundColor) || base;
    if (base.a < 1) base = { r: 255, g: 255, b: 255, a: 1 };
    return stack.reduceRight((under, top) => over(top, under), base);
  };
  const bad = [];
  let judged = 0;
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  const seen = new Set();
  while (walker.nextNode()) {
    const node = walker.currentNode;
    if (!node.textContent.trim()) continue;
    const el = node.parentElement;
    if (!el || seen.has(el) || el.closest('[hidden],script,style,[disabled],.visually-hidden')) continue;
    seen.add(el);
    const s = getComputedStyle(el);
    if (s.visibility === 'hidden' || s.display === 'none' || !el.getClientRects().length) continue;
    if (el.closest('aside')) continue; // the sidebar is drawn on a gradient
    const fg = parse(s.color), bg = background(el);
    if (!fg || !bg) continue;
    const text = over(fg, bg);
    const [a, b] = [lum(text), lum(bg)].sort((x, y) => y - x);
    const ratio = (a + 0.05) / (b + 0.05);
    const size = parseFloat(s.fontSize), bold = parseInt(s.fontWeight, 10) >= 700;
    const need = size >= 24 || (size >= 18.66 && bold) ? 3 : 4.5;
    judged++;
    if (ratio < need) bad.push(el.tagName.toLowerCase() + (el.className && typeof el.className === 'string' ? '.' + el.className.split(' ')[0] : '') + ' ' + ratio.toFixed(2) + ' "' + node.textContent.trim().slice(0, 30) + '"');
  }
  return { judged, bad: [...new Set(bad)].slice(0, 8) };
})()`;
const OVERFLOW = `(() => {
  const width = document.documentElement.clientWidth;
  const over = [...document.querySelectorAll('main *, header *')]
    .filter((e) => e.getBoundingClientRect().right > width + 1 && !e.closest('.section-tabs, .table-wrap, [hidden]'))
    .slice(0, 3).map((e) => e.tagName + '.' + (e.className || ''));
  return { scroll: document.documentElement.scrollWidth - width, over };
})()`;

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
    check('sign-in: administrator options start collapsed and keyboard accessible', await page.eval(`
      document.activeElement.matches('#signin-admin-options:not([open]) > summary') &&
      !document.querySelector('#signin-admin-options input:checked')`));
    await page.key('Enter', 13, '\r');
    await page.key('Tab', 9);
    for (const [id, choice] of [['signin-order-install', 'orders and updates'], ['signin-host-adoption', 'host adoption and confirmation'], ['signin-renewal', 'standing approvals']]) {
      check('sign-in: Tab reaches the unchecked choice for ' + choice, await page.eval(`
        document.activeElement.id === '${id}' && document.activeElement.type === 'checkbox' &&
        !document.activeElement.checked && !!document.activeElement.labels[0].textContent.trim()`));
      await page.key('Tab', 9);
    }
    check('sign-in: Tab reaches the submit button', await page.eval(`document.activeElement.id === 'sign-in-submit'`));
    await page.key('Tab', 9);
    check('sign-in: Tab reaches administrator recovery', await page.eval(`document.activeElement.matches('[data-action=show-admin-recovery]')`));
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

async function main() {
  mkdirSync(shots, { recursive: true });
  if (!process.argv.includes('--keep-screens'))
    for (const f of readdirSync(shots)) if (f.endsWith('.png')) unlinkSync(join(shots, f));

  const outDir = process.env.VERNIMP_CHECK_BUILD || join(tmpdir(), 'vernimp-check-build');
  mkdirSync(outDir, { recursive: true });
  const dev = await startDevServer({ root, outDir, go, args: ['-signin-burst', '3', '-signin-every', '6s'] });
  const { info: server } = dev;
  info(`dev server at ${server.url}`);
  const browser = await launch({ spki: server.tlsSpkiSha256, shots, profileRoot: process.env.VERNIMP_CHECK_PROFILES || undefined });
  info(`edge pid ${browser.pid}`);
  const control = (name, device = '') => dev.control('POST', '/scenario/' + name + (device ? '?device=' + device : ''));
  const problemsOf = (page, ignore = []) => page.problems.filter((p) => !ignore.some((i) => p.includes(i)));
  let page;
  try {
    // The API client is an independent witness: what the page says is compared with what the server holds.
    const api = dev.client();
    const get = async (path) => {
      const r = await api.call('GET', path);
      if (r.status !== 200) throw new Error(`${path} answered ${r.status}`);
      return r.body;
    };
    const mcpRefusalLink = async (name, args, action) => {
      const settings = '/api/v1/settings/mcp';
      const tokens = '/api/v1/mcp/tokens';
      const setEnabled = async (enabled) => {
        const r = await api.call('PUT', settings, { enabled, ownPassword: ADMIN.password });
        if (r.status !== 200) throw new Error(`MCP setting answered ${r.status}`);
      };
      await setEnabled(true);
      let tokenId;
      try {
        const minted = await api.call('POST', tokens, { name: 'Approval review client', ownPassword: ADMIN.password });
        if (minted.status !== 201) throw new Error(`MCP token creation answered ${minted.status}`);
        tokenId = minted.body.id;
        const reply = await dev.client().call('POST', '/mcp', {
          jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args },
        }, { Authorization: 'Bearer ' + minted.body.token });
        const result = reply.body?.result;
        const refusal = result?.structuredContent;
        if (reply.status !== 200 || !result?.isError || refusal?.code !== 'approval_required' || !refusal.approvalUrl) {
          throw new Error(`MCP ${name} expected approval_required, got status ${reply.status}, code ${refusal?.code}`);
        }
        const link = new URL(refusal.approvalUrl);
        const query = new URLSearchParams(link.hash.split('?')[1]);
        if (link.origin !== server.url || !link.hash.startsWith('#settings/mcp?') || query.get('approval') !== action) {
          throw new Error(`MCP ${name} returned the wrong approval destination`);
        }
        return link.hash.slice(1);
      } finally {
        try {
          if (tokenId && (await api.call('DELETE', `${tokens}/${tokenId}`)).status !== 204) {
            throw new Error('MCP test credential revocation failed');
          }
        } finally {
          await setEnabled(false);
        }
      }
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
      if (route) await p.wait(`location.hash===${JSON.stringify('#' + route)} && document.querySelector('#main h1')`, `the page ${route}`);
      await sleep(200);
      const error = await p.text(`#${formId}-error`);
      if (error) throw new Error(`form ${formId} refused: ${error}`);
    };
    const chips = (p, selector = '#main') => p.eval(`[...document.querySelectorAll(${JSON.stringify(selector + ' .status-chip')})].map(c=>c.textContent.replace(/\\s+/g,' ').trim())`);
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
    const walkContext = (p) => ({ browser, page: p, server, dev, api, get, check, info, hash, enter, signIn, freshAdminSession, submitForm, selectLabel, confirmDialog, submitDialog, approve, dialogGone, approvalsNow, chips, ADMIN, OVERFLOW, CONTRAST, control, wait });

    page = await browser.newPage();
    await enter(page);
    await causeCoverage({ page, check, root });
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
        unknown: /Not reported/.test(unknown.text) && !/Nothing selected/.test(unknown.text),
        selected: selected.fingerprint === fp && /Read back/.test(selected.text),
      };
    })()`);
    check('read-back: an empty selection shows its read time, even without a probe endpoint', configured.empty && configured.place, JSON.stringify(configured));
    check('read-back: the RDP listener identifies its default certificate selection', configured.defaultSelection, JSON.stringify(configured));
    check('read-back: unknown and selected fingerprints retain their meaning', configured.unknown && configured.selected, JSON.stringify(configured));
    if (process.argv.includes('--causes-only')) {
      await page.close();
      return;
    }

    const issuingCAOnly = process.argv.includes('--issuing-ca-only');
    const templatesOnly = process.argv.includes('--templates-only');
    const setupOnly = process.argv.includes('--setup-only');
    const dialogsOnly = process.argv.includes('--dialogs-only');
    const signInOnly = process.argv.includes('--signin-only');
    const teamsOnly = process.argv.includes('--teams-only');
    const requestsOnly = process.argv.includes('--requests-only');
    const screenVariants = async (p, name) => {
      for (const width of [1280, 390]) {
        await p.size(width, width === 1280 ? 900 : 844);
        for (const theme of ['dark', 'light']) {
          await p.scheme(theme);
          await p.shot(`${name}-${theme}-${width}`);
        }
      }
      await p.size(1280, 900);
      await p.scheme('dark');
    };
    const hostEnrolment = async (page) => {
      await page.click('[data-action=agent-downloads]');
      check('host downloads explain the release prerequisite and both installers', /no installed agent packages/.test(await page.text('#modal')) && /UseWindowsDnsName/.test(await page.text('#modal')) && /vernimp-agent enroll/.test(await page.text('#modal')));
      await screenVariants(page, 'dialog-agent-downloads');
      await page.click('#modal [data-action=add-host]');
      await screenVariants(page, 'dialog-add-host');
      await page.fill('#host-enrollment-hostname', 'manual.example.test');
      await page.fill('#host-enrollment-address', '127.0.0.7');
      await page.fill('#host-enrollment-environment', 'lab');
      await page.click('#host-enrollment-submit');
      await page.wait(`document.querySelector('#enrollment-code')?.textContent.length===43`, 'the one-time enrollment code');
      const code = await page.text('#enrollment-code');
      check('host enrollment: code is displayed once with copy, expiry and an independent root check', /cannot be shown again/.test(await page.text('#modal')) && /Expires in .* minutes/.test(await page.text('#enrollment-expiry')) && await page.exists('#copy-enrollment') && /separate trusted channel/.test(await page.text('#modal')));
      await page.key('Escape', 27);
      await dialogGone(page);
      check('host enrollment: closing removes the code and it never enters a URL or browser storage', !(await page.exists('#enrollment-code')) && !page.requests.some((r) => r.url.includes(code)) && await page.eval(`!JSON.stringify({...localStorage,...sessionStorage}).includes(${JSON.stringify(code)})`));
    };
    const hostsOnly = process.argv.includes('--hosts-only');
    const approvalsOnly = process.argv.includes('--approvals-only');
    const firstConnectionOnly = process.argv.includes('--first-connection-only');
    // Focused walks bootstrap via the API. The issuing CA starts without DNS or target profiles.
    if (hostsOnly || firstConnectionOnly || approvalsOnly || issuingCAOnly || templatesOnly || setupOnly || dialogsOnly || signInOnly || teamsOnly || requestsOnly || process.argv.includes('--production-only') || process.argv.includes('--discovery-only')) {
      await page.close();
      const a = api;
      const must = async (method, path, body) => {
        const r = await a.call(method, path, body);
        if (r.status >= 300) throw new Error(`${method} ${path} answered ${r.status}: ${JSON.stringify(r.body)}`);
        return r.body;
      };
      await must('POST', '/api/v1/bootstrap', { token: server.bootstrapToken, username: ADMIN.username, password: ADMIN.password });
      if (signInOnly) {
        await signInDesign({ browser, server, check });
        return;
      }
      await must('POST', '/api/v1/session', ADMIN);
      if (firstConnectionOnly) {
        page = await browser.newPage();
        await enter(page);
        await signIn(page, ADMIN);
        await firstConnectionWalk(walkContext(page));
        check('first connection: no browser errors beyond the refused answers', problemsOf(page, ['Failed to load resource']).length === 0, problemsOf(page, ['Failed to load resource']).join(' | '));
        check('first connection: no request left this machine', page.external().length === 0, page.external().join(', '));
        await page.close();
        return;
      }
      if (hostsOnly) {
        page = await browser.newPage();
        await enter(page);
        await signIn(page, ADMIN);
        await hash(page, 'hosts');
        await hostEnrolment(page);
        check('hosts: no browser errors or external requests', !problemsOf(page, []).length && page.external().length === 0);
        await page.close();
        return;
      }
      if (setupOnly) {
        page = await browser.newPage();
        await enter(page);
        await signIn(page, ADMIN);
        await setupGuideWalk({ ...walkContext(page), api });
        await setupEditorsWalk({ ...walkContext(page), api });
        await monitoringWalk(walkContext(page));
        check('setup: no unexpected browser errors', problemsOf(page, ['409']).length === 0, problemsOf(page, ['409']).join(' | '));
        check('setup: no request left this machine', page.external().length === 0, page.external().join(', '));
        await page.close();
        return;
      }
      if (templatesOnly) {
        page = await browser.newPage();
        await enter(page);
        await signIn(page, ADMIN);
        await templatesWalk(walkContext(page));
        await templateApprovalWalk(walkContext(page));
        const unexpected = problemsOf(page, ['409 (Conflict)']);
        check('templates: no unexpected script or console errors', unexpected.length === 0, unexpected.join(' | '));
        check('templates: no request left this machine', page.external().length === 0, page.external().join(', '));
        await page.close();
        return;
      }
      if (issuingCAOnly) {
        page = await browser.newPage();
        await enter(page);
        await signIn(page, ADMIN);
        await issuingCaWalk(walkContext(page));
        check('issuing CA: no script or console errors', problemsOf(page).length === 0, problemsOf(page).join(' | '));
        check('issuing CA: no request left this machine', page.external().length === 0, page.external().join(', '));
        await page.close();
        return;
      }
      await must('POST', '/api/v1/ca-profiles', { name: 'Lab CA', directoryUrl: server.ca.directoryUrl, environment: 'lab', tlsRootsPem: server.ca.tlsRootsPem, issuerRootsPem: server.ca.issuerRootsPem, allowLoopback: true });
      await must('POST', '/api/v1/dns-profiles', { name: 'Lab DNS', provider: server.dnsProviderId, environment: 'lab', zones: [server.zone], allowLoopback: true, credential: { management_url: server.dns.managementUrl, dns_address: server.dns.dnsAddress } });
      await must('POST', '/api/v1/connection-profiles', { name: 'Lab firewall', adapter: server.adapterType, host: server.device.host, port: server.device.port, environment: 'lab', pins: [server.device.pin], token: server.device.token, allowLoopback: true });
      if (teamsOnly || requestsOnly) {
        await must('POST', '/api/v1/issuing-cas', { name: 'Console issuing root', environment: 'lab' });
      }
      page = await browser.newPage();
      await enter(page);
      await signIn(page, ADMIN);
      if (teamsOnly || requestsOnly || dialogsOnly) {
        if (teamsOnly) await teamsWalk({ ...walkContext(page), api });
        if (requestsOnly) await requestsWalk({ ...walkContext(page), api });
        if (dialogsOnly) {
          await dialogsWalk(walkContext(page));
          check('dialogs: no script or console errors', problemsOf(page, ['409', 'Failed to load resource']).length === 0, problemsOf(page, ['409', 'Failed to load resource']).join(' | '));
          check('dialogs: no request left this machine', page.external().length === 0, page.external().join(', '));
        }
        await page.close();
        return;
      }
      if (process.argv.includes('--discovery-only')) {
        await discoveryWalk(walkContext(page));
        check('discovery: no script or CSP error', problemsOf(page, ['Failed to load resource']).length === 0,
          problemsOf(page, ['Failed to load resource']).join(' | '));
        check('discovery: no request left this machine', page.external().length === 0, page.external().join(', '));
        await page.close();
        return;
      }
      const made = await productionWalk(walkContext(page));
      if (!approvalsOnly) await signInWalk(walkContext(page), made);
      await page.close();
      return;
    }

    // =========================================================================================
    // 1. A server with no administrator: the console must not leave a person at a dead end.
    // =========================================================================================
    console.log('\n-- first start --');
    check('first start: the server says it has no administrator, so the first-administrator form is shown at once', (await page.visible('#bootstrap-form')) && !(await page.visible('#sign-in-form')) && !(await page.visible('#shell')));
    check('first start: no sign-in link and no way back to a sign-in nobody can use', !(await page.exists('[data-action=show-bootstrap]')) && !(await page.exists('#bootstrap-form .form-actions a')));
    {
      // The fingerprint of the internal CA is on the first-start screen too, as `vernimpd init` printed it.
      const healthNow = (await api.call('GET', '/api/v1/health')).body;
      check('first start: the screen shows the fingerprint of the internal CA, in full, to compare with the terminal', /^[0-9a-f]{64}$/.test(healthNow.internalCaFingerprint || '') && (await page.text('#gate-ca')).replace(/\s+/g, '').toLowerCase().includes(healthNow.internalCaFingerprint) && /vernimpd init/.test(await page.text('#gate-ca')), await page.text('#gate-ca'));
    }
    await page.shot('gate-bootstrap-dark-1280');
    await page.scheme('light');
    await page.shot('gate-bootstrap-light-1280');
    await page.scheme('dark');
    await page.size(390, 844);
    await page.shot('gate-bootstrap-dark-390');
    await page.scheme('light');
    await page.shot('gate-bootstrap-light-390');
    await page.scheme('dark');
    await page.size(1280, 900);
    check('first start: token lifetime, terminal and recovery command are stated', /two hours/.test(await page.text('#gate-body')) && /never logged/.test(await page.text('#gate-body')) && (await page.text('#gate-body')).includes('/opt/vernimp/current/vernimpd init -config /etc/vernimp/vernimpd.json -new-token'));

    // Only a server that says nothing about it (an older one) gets the fallback link.
    const withoutField = await browser.newPage();
    await withoutField.rules([{ match: (u) => u.includes('/api/v1/health'), rewrite: (j) => { const { bootstrapRequired, ...rest } = j; void bootstrapRequired; return rest; } }]);
    await withoutField.goto(server.url + '/');
    await withoutField.wait(`document.querySelector('#sign-in-form')`, 'the sign-in page when health does not say');
    check('bootstrapRequired absent: the sign-in page offers the first-administrator link as a fallback', await withoutField.visible('[data-action=show-bootstrap]'));
    await withoutField.shot('gate-sign-in-fallback-dark-1280');
    await withoutField.rules([{ match: (u) => u.includes('/api/v1/health'), rewrite: (j) => ({ ...j, bootstrapRequired: false }) }]);
    await withoutField.goto(server.url + '/');
    await withoutField.wait(`document.querySelector('#sign-in-form')`, 'the sign-in page when an administrator exists');
    check('bootstrapRequired false: the sign-in page has no first-administrator link', !(await withoutField.exists('[data-action=show-bootstrap]')));
    await withoutField.close();

    // The same server answering that it needs an administrator goes straight to the form.
    const detect = await browser.newPage();
    await detect.goto(server.url + '/');
    await detect.wait(`document.querySelector('#bootstrap-form')`, 'the bootstrap form on bootstrapRequired');
    check('bootstrapRequired in health goes straight to the first-administrator form', true);
    await detect.close();

    await page.shot('gate-bootstrap-dark-1280');
    await page.click('#bootstrap-form-submit');
    check('bootstrap: an empty form is refused in words, nothing sent', /fields need attention/.test(await page.text('#bootstrap-form-error')) && !page.requests.some((r) => r.url.endsWith('/bootstrap')));
    await page.fill('#bootstrap-form-token', server.bootstrapToken);
    await page.fill('#bootstrap-form-username', ADMIN.username);
    await page.fill('#bootstrap-form-password', 'short');
    await page.fill('#bootstrap-form-repeat', 'different');
    await page.click('#bootstrap-form-submit');
    const weak = await page.text('#bootstrap-form-password-error');
    const differ = await page.text('#bootstrap-form-repeat-error');
    check('bootstrap: weak password and mismatch are explained next to the field', /at least 12/.test(weak) && /differ/.test(differ), weak + ' / ' + differ);
    check('bootstrap: the secret fields are masked', (await page.eval(`document.querySelector('#bootstrap-form-token').type`)) === 'password');
    await page.fill('#bootstrap-form-password', ADMIN.password);
    await page.fill('#bootstrap-form-repeat', ADMIN.password);
    await page.click('#bootstrap-form-submit');
    await page.wait(`document.querySelector('#sign-in-form')`, 'the sign-in page after bootstrap');
    check('bootstrap: lands on sign-in with the user name filled in and a message', (await page.eval(`document.querySelector('#signin-username').value`)) === ADMIN.username && /administrator was created/.test(await page.text('#sign-in-status[role=status]')) && !(await page.text('#sign-in-error')));
    const body = JSON.stringify(page.requests.filter((r) => r.url.includes('/bootstrap')).map((r) => r.url));
    check('bootstrap: the token is not in any URL', !body.includes(server.bootstrapToken));

    // =========================================================================================
    // 2. Sign-in: wrong password, then the rate limit with a visible wait, then the right one.
    // =========================================================================================
    console.log('\n-- sign-in --');
    await page.fill('#signin-password', 'wrong-password-123');
    await page.click('#sign-in-submit');
    await page.wait(`/wrong/.test(document.querySelector('#sign-in-error').textContent)`, 'the wrong-password message');
    check('sign-in: a wrong password is said plainly and the field is cleared', (await page.eval(`document.querySelector('#signin-password').value`)) === '');
    let limited = false;
    for (let i = 0; i < 5 && !limited; i++) {
      await page.fill('#signin-password', 'wrong-password-123');
      await page.click('#sign-in-submit');
      await sleep(400);
      limited = await page.eval(`document.querySelector('#sign-in-submit').disabled`);
    }
    check('sign-in: 429 disables the button and counts down in words', limited && /Too many sign-in attempts.*Wait \d+ seconds/.test(await page.text('#sign-in-error')) && /Try again in \d+ s/.test(await page.text('#sign-in-submit')), await page.text('#sign-in-error'));
    await page.shot('gate-sign-in-rate-limited-dark-1280');
    await page.wait(`!document.querySelector('#sign-in-submit').disabled`, 'the sign-in wait to end', 20000);
    check('sign-in: the button is back when the wait is over, saying so', /try again now/i.test(await page.text('#sign-in-error')));
    await page.fill('#signin-password', ADMIN.password);
    await page.click('#sign-in-submit');
    await page.wait(`!document.querySelector('#shell').hidden`, 'the shell after the right password');
    check('sign-in: the console opens as the administrator', (await page.text('#operator')) === ADMIN.username && /Administrator.*Local account/.test(await page.text('#operator-access')));
    const session = await api.call('POST', '/api/v1/session', ADMIN);
    check('independent API client can sign in too', session.status === 200);
    const cookies = await page.cdp('Network.getAllCookies');
    const sessionCookie = cookies.cookies.find((c) => c.name.includes('vernimp_session'));
    check('session cookie is Secure and HttpOnly (the page cannot read it)', !!sessionCookie?.secure && !!sessionCookie?.httpOnly && !(await page.eval('document.cookie')).includes('vernimp'));
    const stored = await page.eval(`JSON.stringify({l:Object.keys(localStorage), s:Object.keys(sessionStorage), url:location.href})`);
    check('no secret in browser storage or the address', !/password|token|secret/i.test(stored), stored);

    console.log('\n-- setup guide --');
    await setupGuideWalk({ ...walkContext(page), api });

    console.log('\n-- MCP settings --');
    const mcpPage = await browser.newPage();
    await mcpPage.goto(server.url + '/');
    await mcpPage.wait(`!document.querySelector('#shell').hidden`, 'the shell for Settings MCP');
    await hash(mcpPage, 'settings/mcp');
    check('MCP: off by default with a Streamable HTTP client example',
      await mcpPage.eval(`!document.querySelector('#mcp-enabled').checked && document.querySelector('#mcp-endpoint').textContent.endsWith('/mcp') && document.querySelector('#mcp-client-config').value.includes('Bearer <MCP token>')`));
    await mcpPage.click('#mcp-enabled');
    await mcpPage.wait(`document.querySelector('#confirm-form-ownPassword')`, 'MCP confirmation password');
    await mcpPage.fill('#confirm-form-ownPassword', ADMIN.password);
    await mcpPage.click('#confirm-form-submit');
    await mcpPage.wait(`document.querySelector('#mcp-enabled')?.checked && !document.querySelector('#modal').open`, 'MCP enabled');
    await mcpPage.click('[data-action=new-mcp-token]');
    await mcpPage.fill('#mcp-token-form-name', 'Certificate inventory');
    await mcpPage.fill('#mcp-token-form-ownPassword', ADMIN.password);
    await mcpPage.click('#mcp-token-form-submit');
    await mcpPage.wait(`document.querySelector('#mcp-token-value')`, 'MCP token revealed once');
    check('MCP: creation shows a token, copy control and one-time warning',
      await mcpPage.eval(`/^vmcp_[A-Za-z0-9_-]{43}$/.test(document.querySelector('#mcp-token-value').textContent) && !!document.querySelector('#mcp-copy-token') && document.querySelector('#modal').textContent.includes('shown only once')`));
    await mcpPage.click('#mcp-close-token');
    await mcpPage.wait(`document.querySelector('[data-action=revoke-mcp-token]')`, 'the saved token row');
    check('MCP: the token disappears on close and the table only shows metadata',
      await mcpPage.eval(`!document.querySelector('#mcp-token-value') && document.querySelector('#main table').textContent.includes('Certificate inventory') &&
        document.querySelector('#main table').textContent.includes('Created by') && !document.querySelector('#main').textContent.includes('vmcp_')`));
    await mcpPage.click('[data-action=revoke-mcp-token]');
    await confirmDialog(mcpPage, 'Revoke Certificate inventory');
    await submitDialog(mcpPage);
    await mcpPage.wait(`document.querySelector('#main table')?.textContent.includes('Revoked')`, 'revoked token state');
    await mcpPage.click('#mcp-enabled');
    await mcpPage.wait(`document.querySelector('#confirm-form-ownPassword')`, 'MCP disable confirmation');
    await mcpPage.fill('#confirm-form-ownPassword', ADMIN.password);
    await mcpPage.click('#confirm-form-submit');
    await mcpPage.wait(`document.querySelector('#mcp-enabled')?.checked === false && !document.querySelector('#modal').open`, 'MCP disabled again');
    check('MCP: a token can be revoked and the endpoint can be turned off', true);
    const mcpProofs = mcpPage.requests.filter((r) => (r.body || '').includes(ADMIN.password));
    check('MCP: the password is sent in the setting and token creation confirmations',
      mcpProofs.length === 3 && mcpProofs.filter((r) => r.method === 'PUT' && r.url.endsWith('/api/v1/settings/mcp')).length === 2 &&
      mcpProofs.filter((r) => r.method === 'POST' && r.url.endsWith('/api/v1/mcp/tokens')).length === 1 &&
      !mcpPage.requests.some((r) => r.url.includes(ADMIN.password)));
    check('MCP: lab and production default to requiring console approval',
      await mcpPage.eval(`document.querySelector('#mcp-lab-approval').checked && document.querySelector('#mcp-production-approval').checked &&
        !document.querySelector('#mcp-production-warning')`));
    check('MCP: the approvals panel explains that standing approvals apply only to scheduled work',
      (await mcpPage.text('#main')).includes('Standing approvals apply only to scheduled work.'));
    await mcpPage.click('#mcp-production-approval');
    await mcpPage.wait(`document.querySelector('#confirm-form-ownPassword')`, 'the production policy confirmation');
    await mcpPage.fill('#confirm-form-ownPassword', ADMIN.password);
    await mcpPage.click('#confirm-form-submit');
    await mcpPage.wait(`document.querySelector('#mcp-production-warning') && !document.querySelector('#modal').open`, 'production auto-approval warning');
    check('MCP: automatic production approval is warned about and leaves lab policy alone',
      await mcpPage.eval(`!document.querySelector('#mcp-production-approval').checked && document.querySelector('#mcp-lab-approval').checked &&
        document.querySelector('#mcp-production-warning').textContent.includes('Administrator tokens')`));
    await mcpPage.click('#mcp-production-approval');
    await mcpPage.wait(`document.querySelector('#confirm-form-ownPassword')`, 'the return to console approval confirmation');
    await mcpPage.fill('#confirm-form-ownPassword', ADMIN.password);
    await mcpPage.click('#confirm-form-submit');
    await mcpPage.wait(`document.querySelector('#mcp-production-approval')?.checked && !document.querySelector('#modal').open`, 'production requires console approval again');
    await mcpPage.close();

    // =========================================================================================
    // 3. Set-up from the console: every step is a form, in the order the overview names.
    // =========================================================================================
    console.log('\n-- set-up --');
    check('overview: shows setup progress and the next step', /Prepare your first delivery/.test(await page.text('.status-banner')) && /0 of 7/.test(await page.text('.status-banner')) && /certificate authority/.test(await page.text('.status-banner')));
    check('overview: lists seven steps, the first one marked next', (await page.eval(`document.querySelectorAll('.setup-step').length`)) === 7 && (await page.eval(`document.querySelector('.setup-step.is-next strong').textContent`)).includes('certificate authority'));
    await page.shot('overview-empty-dark-1280');
    await hash(page, 'reports');
    check('reports: empty inventory offers an administrator a certificate form', /No certificate events in the next 90 days/.test(await page.text('#main')) &&
      await page.exists('#main .empty a[href="#certificates/new"]'));
    const auditRangeRefused = await page.eval(`(() => {
      const form = document.querySelector('.report-audit');
      form.elements.from.value = '2026-03-03';
      form.elements.to.value = '2026-03-02';
      return !form.dispatchEvent(new Event('submit', { cancelable: true })) &&
        /start date before/.test(form.querySelector('[role=alert]').textContent);
    })()`);
    check('reports: an invalid audit date range is explained before submission', auditRangeRefused);
    await hash(page, 'overview');
    await page.click('.setup-step.is-next a');
    // The CA step opens the list, where the administrator chooses the kind of CA.
    await page.wait(`location.hash === '#settings/ca' && document.querySelector('#main .empty a[href="#settings/ca/new"]')`, 'the empty CA list');
    check('overview: the CA step offers an ACME CA, Microsoft AD CS and a VERNIMP CA',
      (await page.exists('#main a[href="#settings/ca/adcs/new"]')) && (await page.exists('#main a[href="#settings/ca/vernimp/new"]')));
    await page.click('#main .empty a[href="#settings/ca/new"]');
    await page.wait(`document.querySelector('#ca-form')`, 'the CA form');
    await page.shot('form-ca-dark-1280');
    await page.fill('#ca-form-name', 'Lab CA');
    await page.fill('#ca-form-directoryUrl', server.ca.directoryUrl);
    await page.fill('#ca-form-contactEmail', 'pki@example.test');
    await page.fill('#ca-form-environment', 'lab');
    check('CA form: the loopback box appears for the lab environment only', await page.visible('#ca-form-allowLoopback'));
    await page.fill('#ca-form-tlsRootsPem', server.ca.tlsRootsPem);
    await page.fill('#ca-form-issuerRootsPem', server.ca.issuerRootsPem);
    await page.check('#ca-form-allowLoopback');
    await submitForm(page, 'ca-form', 'settings/ca');
    check('CA: listed as configured before registration, lab', /Lab CA/.test(await page.text('#main')) && (await chips(page)).includes('Configured') && (await chips(page)).includes('Lab'));
    check('CA: the toast says it was added', /CA added/.test(await page.text('#toast')));
    // The message sits in the flow under the header: it never covers a button, and it does not hide the page's main one.
    check('toast: it does not cover any primary button at 1280', await page.eval(`(()=>{const t=document.querySelector('#toast').getBoundingClientRect(); if(!t.width) return false; const hit=[...document.querySelectorAll('button.primary, a.button.primary')].filter(b=>b.getClientRects().length).filter(b=>{const r=b.getBoundingClientRect(); return !(r.right<=t.left||r.left>=t.right||r.bottom<=t.top||r.top>=t.bottom)}); return hit.length===0 && getComputedStyle(document.querySelector('#toast')).position!=='fixed'})()`), await page.eval(`JSON.stringify(document.querySelector('#toast').getBoundingClientRect())`));
    await page.shot('toast-dark-1280');
    await page.click('[data-action=delete-issuer-profile][data-kind=ca]');
    await confirmDialog(page, 'Delete CA profile');
    check('CA deletion: focus starts on the heading and Tab reaches the labelled name field',
      await page.eval("document.activeElement.id === 'modal-title' && document.querySelector('#delete-profile-name').labels.length === 1"));
    await page.key('Tab', 9);
    check('CA deletion: the first field is the typed confirmation', await page.eval("document.activeElement.id === 'delete-profile-name'"));
    await page.click('#action-cancel');
    await dialogGone(page);

    await hash(page, 'settings/dns/new');
    await page.fill('#dns-form-name', 'Lab DNS');
    // The kinds of provider and their fields come from the server, not from the console.
    const catalogue = (await get('/api/v1/dns-providers')).providers;
    const offered = await page.eval(`[...document.querySelectorAll('#dns-form-provider option')].map(o=>({v:o.value,t:o.textContent.trim()})).filter(o=>o.v)`);
    check('DNS form: offers exactly the providers the server lists, lab-only ones marked', offered.length === catalogue.length && catalogue.every((c) => offered.some((o) => o.v === c.id && o.t.includes(c.displayName) && o.t.includes('lab only') === c.labOnly)), JSON.stringify({ offered, catalogue: catalogue.map((c) => [c.id, c.labOnly]) }));
    await page.fill('#dns-form-provider', server.dnsProviderId);
    await page.wait(`document.querySelector('#dns-form-credential_management_url')`, 'the fields of the chosen provider');
    const labFields = catalogue.find((c) => c.id === server.dnsProviderId).fields;
    const drawn = await page.eval(`[...document.querySelectorAll('#dns-form [name^=credential_]')].map(e=>e.name.replace('credential_',''))`);
    check('DNS form: the credential fields are the ones the server names for that provider', JSON.stringify(drawn) === JSON.stringify(labFields.map((f) => f.name)), JSON.stringify(drawn));
    check('DNS form: a lab-only provider says so beside the field', /only against a server in the lab/.test(await page.text('#dns-form-provider-hint')), await page.text('#dns-form-provider-hint'));
    await page.fill('#dns-form-zones', server.zone);
    await page.fill('#dns-form-credential_management_url', server.dns.managementUrl);
    await page.fill('#dns-form-credential_dns_address', server.dns.dnsAddress);
    await page.shot('form-dns-dark-1280');
    await page.check('#dns-form-allowLoopback');
    await submitForm(page, 'dns-form', 'settings/dns');
    check('DNS: listed, with its zone, and the credential is nowhere on the page', /Lab DNS/.test(await page.text('#main')) && new RegExp(server.zone).test(await page.text('#main')) && !(await page.text('#main')).includes(server.dns.managementUrl));

    await hash(page, 'consumers/connections/new');
    await page.fill('#connection-form-name', 'Lab firewall');
    await selectLabel(page, '#connection-form-adapter', 'FortiGate');
    await page.fill('#connection-form-host', server.device.host);
    await page.fill('#connection-form-port', String(server.device.port));
    await page.fill('#connection-form-environment', 'lab');
    await page.click('#connection-form-submit');
    check('connection form: pin or chain is required, in words', /attention/.test(await page.text('#connection-form-error')) || /token/i.test(await page.text('#connection-form-token-error')), await page.text('#connection-form-error'));
    await page.fill('#connection-form-token', server.device.token);
    await page.check('#connection-form-allowLoopback');
    await page.click('#connection-form [data-inspect-certificate]');
    await page.wait("document.querySelector('[data-approve-key]')", 'the device certificate', 7000);
    check('first contact asks before trusting a key', !(await page.eval("document.querySelector('[data-approve-key]').checked")));
    const inspection = page.requests.findLast((r) => r.url.includes('/connection-profiles/inspect-certificate'));
    check('first contact sends only the device address and policy', !!inspection?.body &&
      Object.keys(JSON.parse(inspection.body)).sort().join(',') === 'adapter,allowLoopback,environment,host,port');
    await page.check('[data-approve-key]');
    await page.fill('#connection-form-port', '65531');
    check('changing the port invalidates the confirmed key', !(await page.exists('[data-approve-key]')));
    await page.fill('#connection-form-port', String(server.device.port));
    await page.click('#connection-form [data-inspect-certificate]');
    await page.wait("document.querySelector('[data-approve-key]')", 'the refreshed device certificate', 7000);
    await page.check('[data-approve-key]');
    await submitForm(page, 'connection-form', 'consumers/connections');
    check('connection: before the first contact the list says the device is not known yet', /not contacted/i.test(await page.text('#main table')), await page.text('#main table'));
    check('connection: listed with its address and "1 pinned key", token not shown', /Lab firewall/.test(await page.text('#main')) && /1 pinned key/.test(await page.text('#main')) && !(await page.text('#main')).includes(server.device.token));

    await hash(page, 'certificates/new');
    await page.shot('form-certificate-dark-1280');
    await page.fill('#certificate-form-name', 'Lab wildcard');
    await pasteNames(page, `*.lab.${server.zone}\nlab.${server.zone}\nnot a name`);
    check('certificate form: multiline paste creates three DNS rows', await page.eval(`document.querySelectorAll('#certificate-form [data-dns-name]').length`) === 3);
    await selectLabel(page, '#certificate-form-caProfileId', 'Lab CA');
    await page.check('#certificate-form-dnsProfileIds-0');
    check('certificate form: the plan says who would answer each name before anything is saved', /Lab DNS/.test(await page.text('#plan-preview')) && new RegExp(server.zone).test(await page.text('#plan-preview')), await page.text('#plan-preview'));
    await page.fill('#certificate-form-environment', 'lab');
    await page.click('#certificate-form-submit');
    check('certificate form: a bad name is named in words and nothing is sent', /not a DNS name/.test(await page.text('#certificate-form-names-error')) && !page.requests.some((r) => r.method === 'POST' && r.url.endsWith('/api/v1/certificates')), await page.text('#certificate-form-names-error'));
    await page.click('#certificate-form [data-dns-name-row]:nth-child(4) [data-remove-dns-name]');
    await submitForm(page, 'certificate-form');
    await page.wait(`/^#certificates\\/crt_/.test(location.hash) || /^#certificates\\/\\w+/.test(location.hash)`, 'the certificate page');
    const certs = (await get('/api/v1/certificates')).certificates;
    const certificateId = certs[0].id;
    check('certificate: created and its page opens, saying the next step is to issue', /Lab wildcard/.test(await page.text('#main h1')) && /Issue/.test(await page.text('#main .actions')) && /No certificate has been issued yet/.test(await page.text('.next-step')));

    await hash(page, 'consumers/new');
    await selectLabel(page, '#consumer-form-adapter', 'FortiGate');
    await page.fill('#consumer-form-name', 'Lab firewall');
    await selectLabel(page, '#consumer-form-connectionProfileId', 'Lab firewall');
    await page.eval(`document.querySelector('#consumer-form-adapter').focus()`);
    await page.shot('form-consumer-dark-1280');
    await submitForm(page, 'consumer-form');
    await page.wait(`/^#consumers\\/\\w+\\/bind$/.test(location.hash)`, 'the binding form after the consumer');
    const consumerId = (await get('/api/v1/consumers')).consumers[0].id;
    check('consumer: created, and the console moves on to the binding', /New binding on Lab firewall/.test(await page.text('#main h1')));
    await freshAdminSession(page, `consumers/${consumerId}/bind`);
    await selectLabel(page, '#binding-form-certificateId', 'Lab wildcard');
    await selectLabel(page, '#binding-form-kind', 'administrative HTTPS');
    check('binding form: says this change touches the connection VERNIMP itself uses', /connection VERNIMP uses to manage/.test(await page.text('#binding-form-kind-hint')) || /rolled back if it fails/.test(await page.text('#main')), await page.text('#binding-form-kind-hint'));
    await page.fill('#binding-form-endpoints-0-host', server.device.host);
    await page.fill('#binding-form-endpoints-0-port', String(server.device.port));
    await page.fill('#binding-form-endpoints-0-sni', `fw.lab.${server.zone}`);
    await page.shot('form-binding-dark-1280');
    // Pairing a certificate with a system that receives its private key needs an approval in every environment.
    await page.click('#binding-form-submit');
    await confirmDialog(page, 'Approve: Pair');
    const pairing = await page.text('#modal');
    check('approval dialog: says what is approved, names every object with its environment, and what kind of approval it is', /Approval needed/.test(pairing) && /Lab wildcard/.test(pairing) && /Lab firewall/.test(pairing) && (await page.eval(`document.querySelectorAll('#modal .approval-objects li .status-chip').length`)) >= 2 && /single-use approval/.test(pairing) && /one hour/.test(pairing), pairing.slice(0, 500));
    check('approval dialog: a lab pairing explains private key access and the approval required in every environment',
      /Pairing allows .* to receive this certificate’s private key/.test(pairing) && /single-use approval in every environment/.test(pairing), pairing.slice(0, 300));
    check('approval dialog: the password is asked for again, masked, never filled in', (await page.eval(`document.querySelector('#approval-password').type`)) === 'password' && (await page.eval(`document.querySelector('#approval-password').value`)) === '' && (await page.eval(`document.querySelector('#approval-password').autocomplete`)) === 'new-password');
    await page.shot('dialog-approval-pair-dark-1280');
    await page.scheme('light');
    await page.shot('dialog-approval-pair-light-1280');
    await page.scheme('dark');
    await page.size(390, 844);
    await page.shot('dialog-approval-pair-dark-390');
    check('approval dialog at 390 px: nothing scrolls sideways', (await page.eval(OVERFLOW)).scroll <= 0);
    await page.size(1280, 900);
    // Pairing confirms the exact action and objects without asking for a typed name.
    const approvalsBefore = (await approvalsNow()).length;
    check('approval dialog: pairing has no typed-name field', !(await page.exists('#approval-confirm')));
    await submitDialog(page);
    check('approval dialog: without the password it says so and sends nothing', /Type your password/.test(await page.text('#approval-password-error')) && !page.requests.some((r) => r.method === 'POST' && r.url.endsWith('/api/v1/approvals')));
    await page.fill('#approval-password', 'not-the-password-123');
    await submitDialog(page);
    await page.wait(`/refused/i.test(document.querySelector('#approval-password-error')?.textContent||'')`, 'the wrong-password message at the field');
    const refusal = await page.text('#approval-password-error');
    check('approval dialog: a wrong password is refused in the server\'s words at the cleared, focused password field, says nothing was approved, and is said once', /Nothing was approved and nothing was done/.test(refusal) && (await page.eval(`document.querySelector('#approval-password').value`)) === '' && (await page.eval(`document.activeElement?.id`)) === 'approval-password' && (await page.eval(`document.querySelector('#approval-password').getAttribute('aria-invalid')`)) === 'true' && (await page.text('#action-error')) === '' && (await approvalsNow()).length === approvalsBefore, refusal);
    await page.shot('dialog-approval-wrong-password-dark-1280');
    await page.fill('#approval-password', ADMIN.password);
    await submitDialog(page);
    await dialogGone(page);
    await page.wait(`location.hash==='#certificates/${certificateId}' && document.querySelector('#main [data-action=issue]')`, 'unissued certificate after pairing');
    await hash(page, `consumers/${consumerId}`);
    const paired = (await approvalsNow()).find((x) => x.action === 'pair');
    check('pairing: one single-use approval was given and used up by this pairing', !!paired && paired.state === 'used' && paired.kind === 'single_use' && paired.usedBy.startsWith('binding:'), JSON.stringify(paired));
    check('pairing: the binding exists', (await get(`/api/v1/consumers/${consumerId}`)).bindings.length === 1);
    await sleep(200);
    await page.wait(`document.querySelector('.proof, .binding-certificate, #main h1')`, 'the consumer page');
    check('binding: created; consumer page offers delivery only once a version exists', /No valid version exists/.test(await page.text('#main .next-step')), await page.text('#main .next-step'));

    await hash(page, 'overview');
    check('overview: five of seven steps are done, issuing is next', /5 of 7/.test(await page.text('.status-banner')) && /Issue the certificate/.test(await page.text('.status-banner')), await page.text('.status-banner'));

    // =========================================================================================
    // 4. Issue, deliver, verified: the goal.
    // =========================================================================================
    console.log('\n-- issue and deliver --');
    await hash(page, `certificates/${certificateId}`);
    await page.clickText('Issue', '#main');
    await confirmDialog(page, 'Issue this certificate');
    await page.shot('dialog-issue-dark-1280');
    await submitDialog(page);
    await page.wait(`document.querySelector('#modal')?.open===false`, 'the dialog to close');
    await page.wait(`/Version 1|Current version/.test(document.querySelector('#main')?.textContent||'') && Vernimp.current.data?.versions?.length===1`, 'the first version to be issued', 90000);
    const versionsAfterIssue = (await get(`/api/v1/certificates/${certificateId}`)).versions;
    check('issue: one version exists on the server and the page shows its fingerprint', versionsAfterIssue.length === 1 && (await page.text('#main')).includes(versionsAfterIssue[0].fingerprint.slice(0, 8)));
    await page.shot('certificate-issued-dark-1280');

    // Issuing starts the delivery to every binding by itself; the console follows it.
    await hash(page, `consumers/${consumerId}`);
    await page.wait(`[...document.querySelectorAll('#main .status-chip')].some(c=>c.textContent.trim()==='Verified')`, 'the delivery to be verified', 90000);
    const delivery1 = (await get('/api/v1/deployments')).deployments[0];
    const serverDetail = await get(`/api/v1/deployments/${delivery1.id}`);
    const steps = await page.eval(`[...document.querySelectorAll('#main .proof > li')].map(li=>({cls:li.className, name:li.querySelector('strong').textContent, ev:(li.querySelector('.evidence')?.textContent||'').replace(/\\s+/g,' ').trim()}))`);
    check('verified: five stages, all complete', steps.length === 5 && steps.every((s) => s.cls.includes('is-complete')), JSON.stringify(steps.map((s) => s.name + ':' + s.cls)));
    check('verified: the issued stage shows the version and its fingerprint', steps[0].ev.includes(versionsAfterIssue[0].fingerprint.slice(0, 16)), steps[0].ev);
    check('verified: the bound stage names the place and what it replaced', /system\.global\/admin-server-cert/.test(steps[3].ev) && /Replaced/.test(steps[3].ev), steps[3].ev);
    const served = await page.eval(`[...document.querySelectorAll('#main .endpoint .fingerprint')].map(e=>e.title)`);
    const wanted = versionsAfterIssue[0].fingerprint;
    check('verified: intended, configured and served fingerprints on the page are the version\'s own', served.length === 3 && served.every((f) => f === wanted), JSON.stringify(served));
    check('verified: the configured value is what the server read back from the system, with when', !/Not reported/.test(await page.text('#main .endpoint-facts')) && /Read back/.test(await page.text('#main .endpoint-facts')), await page.text('#main .endpoint-facts'));
    check('verified: served fingerprint on the page equals the server\'s own live observation', serverDetail.endpoints[0].servedFingerprint === wanted && serverDetail.endpoints[0].fingerprintMatch === true);
    const results = await page.text('#main .endpoint-results');
    check('verified: fingerprint, chain and name are separate facts on the page', /Serves version 1/.test(results) && /Chain/.test(results) && /Covers the name/.test(results), results);
    check('verified: the live-check time is shown with its UTC time', /\d{4}-\d\d-\d\d \d\d:\d\d:\d\dZ? UTC/.test(await page.text('#main .endpoint')) || /UTC/.test(await page.text('#main .endpoint')));
    await page.shot('consumer-verified-dark-1280');
    await hash(page, 'overview');
    // A first certificate on an instance that has never recorded a backup is one thing that needs
    // attention, and the overview says so. The development server cannot take a backup, so the
    // warning is then switched off in the policy, as an operator may.
    check('overview: set-up is done and the one thing left is the missing backup', /Backup needed/.test(await page.text('#main .worklist')) && !(await page.exists('.setup-step')) && !(await page.exists('.status-banner')), await page.text('#main .worklist'));
    const policyNow = await get('/api/v1/policy');
    const noBackupWarning = await api.call('PUT', '/api/v1/policy', { ...policyNow, backupMaxAgeDays: 0 });
    check('policy: the backup warning can be switched off', noBackupWarning.status === 204, JSON.stringify(noBackupWarning.body));
    await hash(page, 'alerts');
    await hash(page, 'overview');
    await wait(async () => !(await get('/api/v1/alerts')).alerts.some((a) => a.state === 'open' && a.condition === 'backup_stale'), 'the backup warning to close on the server');
    await page.eval('Vernimp.app.reload()');
    await page.wait(`/No open work items/.test(document.querySelector('.status-banner')?.textContent||'')`, 'the overview to reflect the closed alert');
    check('overview: setup is complete and there are no open work items', /No open work items/.test(await page.text('.status-banner')) && !(await page.exists('.setup-step')), await page.text('.status-banner'));
    await hash(page, 'deployments');
    check('deliveries list: the delivery is Verified', /Verified/.test(await page.text('#main table')));

    // Preview and import-only are dialogs that explain before anything is written.
    await hash(page, `consumers/${consumerId}`);
    await page.clickText('Preview', '#main');
    await page.wait(`/Certificate object/.test(document.querySelector('#preview-result')?.textContent||'')`, 'the preview');
    check('preview: shows the object, says nothing is written', /already exists|would be created/.test(await page.text('#preview-result')) && /Nothing is written/.test(await page.text('#modal')), await page.text('#preview-result'));
    await page.shot('dialog-preview-dark-1280');
    await page.click('#action-cancel');
    await page.clickText('Import only…', '#main');
    await confirmDialog(page, 'Import only');
    check('import only: says plainly that nothing served changes', /Nothing that is served changes/.test(await page.text('#modal')));
    await page.click('#action-cancel');

    // =========================================================================================
    // 5. A delivery that cannot be verified rolls back by itself, and says why.
    // =========================================================================================
    console.log('\n-- failed verification, automatic rollback --');
    await control('stale-listeners');
    await hash(page, `certificates/${certificateId}`);
    await openReissue(page);
    await confirmDialog(page, 'Reissue and deliver');
    check('reissue: says it counts against the CA’s limits and names the delivery intent', /rate limits/.test(await page.text('#modal')) && /Reissue and deliver/.test(await page.text('#action-submit')));
    await page.shot('dialog-force-renewal-dark-1280');
    await submitDialog(page);
    await page.wait(`document.querySelector('#modal')?.open===false`, 'the force-renewal dialog to close');
    await hash(page, `consumers/${consumerId}`);
    await page.wait(`[...document.querySelectorAll('#main .status-chip')].some(c=>/Rolled back/.test(c.textContent))`, 'the failed delivery to roll back by itself', 120000);
    const rolled = (await get('/api/v1/deployments')).deployments[0];
    check('rollback: the server holds it as rolled back with a cause', rolled.state === 'rolled_back' && !!rolled.cause, JSON.stringify({ s: rolled.state, c: rolled.cause }));
    check('rollback: two versions exist, the renewal made one and the failure made no more', (await get(`/api/v1/certificates/${certificateId}`)).versions.length === 2);
    const text = await page.text('#main');
    check('rollback: the page says why, in the server\'s own words', text.includes(rolled.cause.slice(0, 40)), rolled.cause);
    check('rollback: the chain ends in a rollback stage naming what was restored', await page.exists('.proof .is-rollback') && /Restores/.test(await page.text('.proof .is-rollback')));
    check('rollback: the after-rollback check shows the previous version served', /After the rollback/.test(text) && (await page.eval(`[...document.querySelectorAll('#main h3.subheading ~ .endpoint .fingerprint')].map(e=>e.title)`)).includes(versionsAfterIssue[0].fingerprint));
    check('rollback: the overview lists the rollback as an open item', await (async () => { await hash(page, 'overview'); return /rolled back/i.test(await page.text('#main .worklist')) && !(await page.exists('.status-banner')); })());
    // A failure that was put back and checked is a warning, not an error: orange stripe, orange banner, and the server's sentence.
    check('rollback checked: the overview shows a warning with the sentence from the server', await page.eval(`(()=>{const c=document.querySelector('#main .worklist .cause[data-cause]'); return !!c && c.classList.contains('is-warning') && /previous selection was restored/.test(c.textContent) && !!c.closest('.worklist-row').querySelector('.status-chip.warning') && !document.querySelector('.status-banner')})()`), await page.text('#main .worklist'));
    check('rollback checked: the cause names its evidence as labelled facts, with fingerprints in the usual style', await page.eval(`!!document.querySelector('#main .worklist .cause-facts dt') && !!document.querySelector('#main .worklist .cause-facts .fingerprint')`));
    await page.shot('overview-attention-dark-1280');
    await hash(page, 'alerts');
    check('alerts: an open alert for the failed delivery, with its cause', /Delivery failed|Endpoint does not serve|not_serving|Delivery/.test(await page.text('#main')) && (await page.eval(`document.querySelectorAll('.worklist-row').length`)) >= 1, await page.text('#main'));

    // =========================================================================================
    // 6. Retry: a stopped delivery is retried with the same certificate, never reissued.
    // =========================================================================================
    console.log('\n-- retry --');
    await control('credential-rejected');
    await hash(page, `consumers/${consumerId}`);
    await page.clickText('Deliver again', '#main');
    await confirmDialog(page, 'Deliver version 2');
    check('deliver: the dialog names the stored version, certificate, consumer and binding', /stored version 2 of Lab wildcard/.test(await page.text('#modal')) && /Lab firewall/.test(await page.text('#modal')) && /admin-server-cert/.test(await page.text('#modal')));
    await page.shot('dialog-deliver-dark-1280');
    await submitDialog(page);
    await page.wait(`document.querySelector('#modal')?.open===false`, 'the dialog to close');
    await page.wait(`[...document.querySelectorAll('#main .status-chip')].some(c=>/Needs attention|Failed/.test(c.textContent)) && [...document.querySelectorAll('#main button')].some(b=>b.textContent.trim()==='Retry delivery')`, 'the delivery to stop with a retry offered', 120000);
    const stopped = (await get('/api/v1/deployments')).deployments[0];
    check('retry: the delivery stopped and the page shows the cause', ['failed', 'needs_attention'].includes(stopped.state) && !!stopped.failure && (await page.text('#main')).includes(stopped.failure.summary.slice(0, 40)) && (await page.exists(`#main .cause[data-cause=${stopped.failure.code}]`)), JSON.stringify({ error: stopped.error, failure: stopped.failure }));
    check('retry: "Retry delivery" is the primary action with the cause above it', /Retry delivery/.test(await page.text('#main .action-bar button.primary')) && /stopped/.test(await page.text('#main .next-step')));
    await page.shot('consumer-stopped-dark-1280');
    await hash(page, 'consumers/connections');
    check('connections: the target shows "Credential rejected" with a replace button', (await chips(page)).includes('Credential rejected') && (await page.visible('[data-action=replace-connection]')), (await chips(page)).join(','));
    await page.shot('settings-connection-rejected-dark-1280');
    await control('healthy');
    await page.click('[data-action=replace-connection]');
    await page.wait(`document.querySelector('#secret-form')`, 'the replace-credential form');
    await page.click('#secret-form-submit');
    check('replace credential: an empty secret is refused in words', /required/.test(await page.text('#secret-form-secret-error')), await page.text('#secret-form-secret-error'));
    check('replace credential (lab): no approval step', (await page.text('#secret-form-submit')) === 'Replace credential');
    await page.fill('#secret-form-secret', server.device.token);
    await page.click('#secret-form-submit');
    await dialogGone(page);
    await page.wait(`[...document.querySelectorAll('#main .status-chip')].some(c=>c.textContent.trim()==='Working')`, 'the target to be working again');
    check('replace credential: the target works again and the secret is not on the page', !(await page.text('body')).includes(server.device.token));
    await hash(page, `consumers/${consumerId}`);
    await page.clickText('Retry delivery', '#main');
    await confirmDialog(page, 'Retry the delivery');
    check('retry: the dialog says the same certificate is reused and nothing is ordered', /reuses the same certificate/.test(await page.text('#modal')) && /nothing is ordered from the CA/.test(await page.text('#modal')));
    await submitDialog(page);
    await page.wait(`document.querySelector('#modal')?.open===false`, 'the dialog to close');
    await page.wait(`[...document.querySelectorAll('#main .status-chip')].some(c=>c.textContent.trim()==='Verified')`, 'the retried delivery to be verified', 120000);
    check('retry: still two versions, so nothing was reissued', (await get(`/api/v1/certificates/${certificateId}`)).versions.length === 2);

    // =========================================================================================
    // 7. Manual rollback by an administrator.
    // =========================================================================================
    console.log('\n-- manual rollback --');
    await page.clickText('Roll back…', '#main');
    await confirmDialog(page, 'Roll back');
    const rbText = await page.text('#modal');
    const rollbackTarget = (await get('/api/v1/deployments')).deployments[0];
    const restores = rollbackTarget.bindings[0].replaces;
    check('rollback dialog: names the saved previous selection and the one it will replace', await page.exists('#approval-places') &&
      !!restores && rbText.includes(restores) && rbText.includes(rollbackTarget.objectName) && rbText.includes('restores and checks'), rbText);
    await page.shot('dialog-rollback-dark-1280');
    await submitDialog(page);
    await page.wait(`document.querySelector('#modal')?.open===false`, 'the dialog to close');
    await page.wait(`[...document.querySelectorAll('#main .status-chip')].some(c=>/Rolled back/.test(c.textContent))`, 'the manual rollback to finish', 90000);
    const manual = (await get('/api/v1/deployments')).deployments[0];
    check('manual rollback: rolled back on the server too, previous version served again', manual.state === 'rolled_back' && manual.rollbackEndpoints.some((e) => e.servedFingerprint === versionsAfterIssue[0].fingerprint));
    check('manual rollback: the page shows the checks made after it', /After the rollback/.test(await page.text('#main')));
    await hash(page, 'jobs');
    check('jobs: the list shows the rollback job, the delivery and the order, newest first', /Roll back a delivery/.test(await page.text('#main')) && /Order a certificate/.test(await page.text('#main')) && /Deliver a certificate/.test(await page.text('#main')));
    await page.click('#main table a');
    await page.wait(`/^#jobs\\//.test(location.hash) && document.querySelector('#main h1')`, 'the job page');
    check('job page: shows its steps with their state', (await page.eval(`document.querySelectorAll('#main table tbody tr').length`)) >= 1 && /Done|Failed|Started/.test(await page.text('#main table')));
    await hash(page, 'history');
    check('history: lists who did what, including the rollback', /rollback|deployment/i.test(await page.text('#main table')) && /admin/.test(await page.text('#main table')));
    await page.click('[data-action=verify-audit]');
    await page.wait(`/Intact|Broken/.test(document.querySelector('#verify-result')?.textContent||'')`, 'the chain verification');
    check('history: the hash chain verifies as intact', /Intact/.test(await page.text('#verify-result')), await page.text('#verify-result'));
    await page.fill('#audit-filter', 'certificate.created');
    await page.wait("/ matching/.test(document.querySelector('#audit-filter-count').textContent)", 'the searched history');
    check('history: the filter narrows the list', (await page.eval(`document.querySelectorAll('#audit-rows tbody tr').length`)) >= 1 && (await page.eval(`document.querySelectorAll('#audit-rows tbody tr').length`)) < 40);

    // =========================================================================================
    // 7b. Production: approvals, standing approvals, DNS providers from the catalogue, pins.
    // =========================================================================================
    const reviewMCPLink = async (p, link, description, object) => {
      await hash(p, link);
      await p.click('[data-action=review-mcp-approval]');
      await confirmDialog(p, 'MCP request');
      check(`MCP approval: ${description} link shows the server’s object and one-hour expiry`,
        (await p.text('#modal-body')).includes(object) &&
        /one hour|1 hour/i.test(await p.text('#modal-body')) && ((await p.exists('#approval-password')) || /Confirmed with/.test(await p.text('#modal-body'))));
      await p.click('#action-cancel');
    };
    const production = await productionWalk({
      ...walkContext(page),
      async reviewParkedDelivery(jobId) {
        const retryLink = await mcpRefusalLink('retry_job', { id: jobId }, 'retry');
        const p = await browser.newPage();
        await enter(p);
        await reviewMCPLink(p, retryLink, 'retry_job', 'Production firewall');
        await p.close();
      },
    });

    console.log('\n-- MCP approval --');
    const approvalPage = await browser.newPage();
    await approvalPage.goto(server.url + '/');
    await approvalPage.wait(`!document.querySelector('#shell').hidden`, 'the shell for MCP approval');
    await reviewMCPLink(approvalPage, await mcpRefusalLink('deliver', {
      certificateId: production.prodCertId, consumerId: production.prodConsumerId,
    }, 'deliver'), 'deliver', 'Production firewall');
    const grantQuestion = { action: 'force_renew', certificateId: production.prodCertId };
    const preview = (await api.call('POST', '/api/v1/approvals/preview', { ...grantQuestion, mcpPreview: true })).body;
    const grantLink = new URLSearchParams({ approval: grantQuestion.action, certificateId: grantQuestion.certificateId });
    for (const ref of preview.named) grantLink.append('object', `${ref.type}:${ref.id}`);
    const wrongScope = new URLSearchParams(grantLink);
    wrongScope.set('object', 'certificate:different');
    await hash(approvalPage, 'settings/mcp?' + wrongScope);
    await approvalPage.click('[data-action=review-mcp-approval]');
    await approvalPage.wait(`document.querySelector('#modal-body').textContent.includes('scope changed')`, 'changed MCP approval scope');
    check('MCP approval: a link with different object IDs cannot grant approval', await approvalPage.eval(`document.querySelector('#action-submit').disabled`));
    await approvalPage.click('#action-cancel');
    await hash(approvalPage, 'settings/mcp?' + grantLink);
    await approvalPage.click('[data-action=review-mcp-approval]');
    await confirmDialog(approvalPage, 'MCP request');
    check('MCP approval: the dialog shows the server’s object name and an hour of validity',
      !(await approvalPage.exists('#approval-confirm')) &&
      /one hour|1 hour/i.test(await approvalPage.text('#modal-body')));
    const beforeGrants = new Set((await get('/api/v1/approvals')).approvals.map((a) => a.id));
    const jobsForGrant = async () => (await get('/api/v1/jobs')).jobs.filter((j) => j.subjectId === production.prodCertId).length;
    const beforeGrantJobs = await jobsForGrant();
    await approve(approvalPage);
    await dialogGone(approvalPage, 'the MCP approval to be granted');
    const grant = (await get('/api/v1/approvals')).approvals.find((a) => !beforeGrants.has(a.id) && a.action === grantQuestion.action);
    check('MCP approval: granting leaves one unused single-use approval and starts no job',
      grant?.kind === 'single_use' && grant.state === 'active' && !grant.usedAt && grant.objects.length === 1 &&
      grant.objects[0].id === production.prodCertId && Date.parse(grant.expiresAt) - Date.parse(grant.createdAt) === 3600000 &&
      await jobsForGrant() === beforeGrantJobs);
    if (grant) {
      await hash(approvalPage, 'approvals');
      check('MCP approval: the Approvals page lists the unused grant and offers revocation',
        await approvalPage.eval(`document.querySelector('[data-action="revoke-approval"][data-id="${grant.id}"]')?.closest('tr')?.textContent.includes('Not used yet')`));
      await api.call('POST', `/api/v1/approvals/${grant.id}/revoke`, { typedName: grant.revokeName });
    }
    await approvalPage.close();

    // =========================================================================================
    // 7c. Causes, another device at the address, the internal CA, and idempotency keys.
    // =========================================================================================
    await causesWalk({ ...walkContext(page), api, consumerId, certificateId });
    await discoveryWalk(walkContext(page));

    // =========================================================================================
    // 8. The server goes away; the session ends in the middle of typing.
    // =========================================================================================
    console.log('\n-- unreachable and expired --');
    await hash(page, `consumers/${consumerId}`);
    await page.rules([{ match: (u) => u.includes('/api/'), fail: true }]);
    await page.eval('Vernimp.app.reload()');
    await page.wait(`document.querySelector('#stale-banner')`, 'the stale banner');
    check('unreachable: the page says so and keeps what it showed', /No answer from the server/.test(await page.text('#stale-banner')) && /Lab firewall/.test(await page.text('#main h1')));
    await page.shot('consumer-unreachable-dark-1280');
    await page.rules([]);
    await page.click('#stale-banner [data-action=reload-view]');
    await page.wait(`!document.querySelector('#stale-banner')`, 'the stale banner to go');
    check('unreachable: Try again brings the live data back', true);

    const lost = await browser.newPage();
    await lost.rules([{ match: (u) => u.includes('/api/'), fail: true }]);
    await lost.goto(server.url + '/');
    await lost.wait(`/did not answer/.test(document.querySelector('#gate-body')?.textContent||'')`, 'the no-answer page');
    check('unreachable at start: says so, offers to try again, shows no sample data', /Nothing was changed/.test(await lost.text('#gate-body')) && (await lost.visible('[data-action=reload-view]')) && (await lost.eval(`document.querySelector('#mode-chip').hidden`)));
    await lost.shot('gate-unreachable-dark-1280');
    await lost.rules([]);
    await lost.click('[data-action=reload-view]');
    await lost.wait(`!document.querySelector('#shell').hidden`, 'the shell once the server is back');
    check('unreachable at start: Try again opens the console when the server is back', true);
    await lost.close();

    await hash(page, 'certificates/new');
    await page.fill('#certificate-form-name', 'typed before expiry');
    await page.deleteCookies();
    await page.eval('Vernimp.app.reload()');
    await page.wait(`!document.querySelector('#gate').hidden && !document.querySelector('#modal').open`, 'the session-ended page');
    check('session expiry: says the session ended and that nothing typed is lost', /Your session ended/.test(await page.text('#gate-body')) && /still there/.test(await page.text('#gate-body')) && !(await page.visible('#shell')));
    await page.shot('gate-session-ended-dark-1280');
    check('session expiry: the user name is filled in', (await page.eval(`document.querySelector('#signin-username').value`)) === ADMIN.username);
    await page.fill('#signin-password', ADMIN.password);
    await page.click('#sign-in-submit');
    await page.wait(`!document.querySelector('#shell').hidden`, 'the shell after re-sign-in');
    check('session expiry: after signing in again the form still holds what was typed', (await page.eval(`document.querySelector('#certificate-form-name').value`)) === 'typed before expiry');
    await hash(page, 'overview');

    // =========================================================================================
    // 9. A viewer sees everything and can change nothing, and is told why.
    // =========================================================================================
    console.log('\n-- viewer --');
    await hash(page, 'settings/users/new');
    await page.fill('#user-form-username', VIEWER.username);
    await page.fill('#user-form-role', 'viewer');
    await page.fill('#user-form-password', VIEWER.password);
    await page.fill('#user-form-repeat', VIEWER.password);
    await page.fill('#user-form-ownPassword', ADMIN.password);
    await submitForm(page, 'user-form', 'settings/users');
    check('users: the new viewer is listed', /viewer/.test(await page.text('#main table')));
    await page.click('#sign-out');
    await page.wait(`!document.querySelector('#gate').hidden && document.querySelector('#sign-in-form')`, 'the sign-in page after sign-out');
    await page.wait(`!document.querySelector('#sign-in-submit').disabled`, 'the sign-in button');
    await signIn(page, VIEWER);
    check('viewer: signed in as viewer', (await page.text('#operator')) === VIEWER.username && /Viewer.*Local account/.test(await page.text('#operator-access')));
    await hash(page, `consumers/${consumerId}`);
    const disabled = await page.eval(`[...document.querySelectorAll('#main button[disabled]')].map(b=>({t:b.textContent.trim(), r:document.getElementById(b.getAttribute('aria-describedby'))?.textContent||''}))`);
    check('viewer: every action is visible, disabled, with the reason beside it', disabled.length >= 3 && disabled.every((d) => /operator|administrator|can do this/.test(d.r)), JSON.stringify(disabled));
    check('viewer: a disabled button and its reason do not push the other buttons out of line', await page.eval(`[...document.querySelectorAll('#main .action-bar .actions')].every(g=>{const tops=[...g.querySelectorAll(':scope > button, :scope > .action-slot > button')].map(b=>Math.round(b.getBoundingClientRect().top)); return tops.length>1 && tops.every(a=>tops.every(b=>Math.abs(a-b)<=1||Math.abs(a-b)>=30))})`));
    await page.shot('consumer-viewer-dark-1280');
    await hash(page, `certificates/${certificateId}`);
    // Renewal options, and Reissue in it, are for people who manage the certificate. A viewer sees the schedule, and the server refuses the order.
    check('viewer: the certificate shows its renewal start without the renewal options', /Renewal starts/.test(await page.text('#main .facts')) && !(await page.exists('#main [data-action=show-renewal], #main [data-action=force-renew]')));
    await hash(page, 'settings/users');
    check('viewer: the users page says why it is not shown', /administrator/.test(await page.text('#main')) && !(await page.exists('#main table')));
    await hash(page, 'reports');
    const reportDownloads = await page.eval(`Promise.all([...document.querySelectorAll('.report-downloads a[download]')].map(async (link) => {
      const response = await fetch(link.href);
      return response.ok && response.headers.get('Content-Disposition')?.startsWith('attachment;');
    }))`);
    check('reports: a viewer can download inventory, compliance and calendar files', reportDownloads.length === 4 && reportDownloads.every(Boolean));
    check('reports: a viewer can open the printable compliance report', await page.eval(`(async () => {
      const link = document.querySelector('.report-downloads a[href*="view=compliance"][target="_blank"]');
      if (!link || link.hasAttribute('download')) return false;
      const response = await fetch(link.href);
      return response.ok && response.headers.get('Content-Type')?.startsWith('text/html') &&
        (await response.text()).includes('<h1>Certificate compliance</h1>');
    })()`));
    const refused = await (async () => {
      const v = dev.client();
      await v.call('POST', '/api/v1/session', VIEWER);
      return {
        rollback: (await v.call('POST', `/api/v1/consumers/${consumerId}/rollback`, { bindingId: 'x' })).status,
        reissue: (await v.call('POST', `/api/v1/certificates/${certificateId}/force-renew`, {})).status,
      };
    })();
    check('viewer: and the server refuses the same action itself', refused.rollback === 403, refused.rollback);
    check('viewer: the server refuses a reissue as well', refused.reissue === 403, refused.reissue);
    await page.click('#sign-out');
    await page.wait(`document.querySelector('#sign-in-form')`, 'the sign-in page');
    await signIn(page, ADMIN);

    // =========================================================================================
    // 10. Text from the server is text.
    // =========================================================================================
    console.log('\n-- escaping --');
    const hostile = await browser.newPage();
    await hostile.goto(server.url + '/');
    await hostile.wait(`!document.querySelector('#shell').hidden`, 'the shell (shared session)');
    await hostile.rules([{ match: (u) => /\/api\/v1\/consumers\//.test(u), rewrite: (j) => ({ ...j, name: '<img src=x onerror="window.__pwned=1">', attention: '<b>boom</b>' }) }]);
    await hostile.eval(`location.hash='#consumers/${consumerId}'`);
    await sleep(1200);
    check('escaping: a hostile name is shown as text, never as markup', await hostile.eval(`!window.__pwned && !document.querySelector('#main img') && !document.querySelector('#main b') && document.querySelector('#main h1').textContent.startsWith('<img')`));
    await hostile.close();

    // =========================================================================================
    // 11. Sample data only on request, and always labelled.
    // =========================================================================================
    console.log('\n-- sample data --');
    const demo = await browser.newPage();
    await demo.goto(server.url + '/?sample');
    await demo.wait(`!document.querySelector('#shell').hidden`, 'the sample shell');
    check('sample: labelled in the header and in a banner, with the way out', !(await demo.eval(`document.querySelector('#mode-chip').hidden`)) && /Sample data/.test(await demo.text('#banners')) && /Leave sample mode/.test(await demo.text('#banners')));
    for (const route of sampleAreas.flatMap((area) => area.sampleRoutes || [])) {
      await hash(demo, route);
      const h1 = await demo.text('#main h1');
      check(`sample: ${route} renders (${h1})`, !!h1 && !/could not|Not found|not available/i.test(h1), h1);
    }
    await hash(demo, 'settings/mcp');
    check('sample: MCP shows example token metadata', (await demo.text('#main table')).includes('Certificate inventory'));
    await hash(demo, 'reports');
    for (const width of [1280, 390]) {
      await demo.size(width, width === 390 ? 844 : 900);
      for (const theme of ['dark', 'light']) {
        await demo.scheme(theme);
        const valid = await demo.eval(`(() => {
          return !!document.querySelector('.report-agenda .status-chip') &&
            !document.querySelector('#main a[download]') &&
            !document.querySelector('.report-month') &&
            !!document.querySelector('[aria-labelledby=report-timeline] svg') &&
            document.documentElement.scrollWidth <= innerWidth;
        })()`);
        check(`reports: weekly agenda and responsive timeline at ${width} px in ${theme}`, valid);
        await demo.shot(`reports-sample-${theme}-${width}`);
      }
    }
    await hash(demo, 'consumers/cns_vpn');
    await demo.clickText('Roll back…', '#main');
    await demo.wait(`document.querySelector('#modal').open`, 'the dialog');
    check('sample: an action says it sends nothing', /Sample data: confirming sends nothing/.test(await demo.text('#modal')));
    await demo.click('#action-submit');
    await sleep(500);
    check('sample: confirming it sends nothing and changes nothing', /nothing was sent/i.test(await demo.text('#action-error')) && !demo.requests.some((r) => r.url.includes('/api/')), JSON.stringify(demo.requests.filter((r) => r.url.includes('/api/')).map((r) => r.url)));
    check('sample: no script error', problemsOf(demo).length === 0, problemsOf(demo).join(' | '));
    await demo.close();

    // The sample set is held to the real shapes.
    const sandbox = { window: { Vernimp: { api: { ApiError: class extends Error {} } } } };
    vm.runInNewContext(readFileSync(join(root, 'web', 'static', 'sample.js'), 'utf8'), sandbox);
    const sample = sandbox.window.Vernimp.sample(Date.now());
    const deploymentsNow = (await get('/api/v1/deployments')).deployments;
    const jobsNow = (await get('/api/v1/jobs')).jobs;
    const sampleFixtures = { certificateId, consumerId, production, deploymentsNow, jobsNow, get };
    const pairs = sampleAreas.flatMap((area) => area.shapes?.(sampleFixtures) || []);
    for (const [name, params, path] of pairs) {
      const differences = [];
      compareShape(sample.handler(name, params), await get(path), name, differences);
      check(`sample shape: ${name} matches what the server sends`, differences.length === 0, differences.slice(0, 4).join('; '));
    }
    {
      const preview = await api.call('POST', '/api/v1/approvals/preview', { action: 'issue', certificateId: production.prodCertId });
      const differences = [];
      compareShape(sample.handler('approvalPreview', { action: 'issue' }), preview.body, 'approvalPreview', differences);
      check('sample shape: approvalPreview matches what the server sends', preview.status === 200 && differences.length === 0, differences.slice(0, 4).join('; '));
    }

    // =========================================================================================
    // 12. M5 pages and local fixture observations.
    // =========================================================================================
    console.log('\n-- M5 console --');
    const fixture = async (name, query = {}) => {
      const result = await dev.control('POST', `/fixture/${name}?${new URLSearchParams(query)}`);
      if (result?.error) throw new Error(`fixture ${name}: ${result.error}`);
      return result;
    };

    const fx = () => ({ ...walkContext(page), fixture, root, api });
    await hash(page, 'certificates/new');
    check('renewal: automatic CA timing is the default and no override appears', !(await page.visible('#certificate-form-renewBeforeDays')) && (await page.eval(`document.querySelector('#certificate-form-renewalMode').value`)) === 'auto');
    check('renewal: the first certificate was created without renewBeforeDays', page.requests.some((r) => r.method === 'POST' && r.url.endsWith('/api/v1/certificates') && JSON.parse(r.body || '{}').name === 'Lab wildcard' && !('renewBeforeDays' in JSON.parse(r.body))));
    await fixture('renewal-window', { certificate: production.prodCertId });
    const productionCert = `/api/v1/certificates/${production.prodCertId}`;
    await wait(async () => (await get(productionCert)).renewalSource === 'ari' && (await get('/api/v1/alerts')).alerts.some((a) => a.certificateId === production.prodCertId && a.condition === 'approval_due' && a.state === 'open'), 'the production ARI window and approval notice');
    const renewal = await get(productionCert);
    await hash(page, `certificates/${production.prodCertId}`);
    check('renewal: certificate shows the time selected by the server and the CA window', !!renewal.renewalWindow && await page.eval(`!![...document.querySelectorAll('time')].find(e=>e.dateTime===${JSON.stringify(renewal.renewalStartsAt)})`) && /CA recommended this window/.test(await page.text('#main')));
    await hash(page, 'overview');
    const dueRow = `[data-action=standing-approval][data-id="${production.prodCertId}"]`;
    check('renewal: overview names the uncovered renewal and offers one approval action',
      /Production shop: renewal approval needed\s*The next renewal is not covered/.test(await page.text('#main .worklist')) &&
      await page.eval(`document.querySelectorAll('${dueRow}').length === 1`));
    await fixes.overviewApprovalChecks(fx(), { prodCertId: production.prodCertId, renewal, row: dueRow });
    await screenVariants(page, 'overview-renewal-approval-due');
    await fixes.coveredAndSupersededChecks(fx(), { prodCertId: production.prodCertId, row: dueRow });
    // The walk ordered this certificate four times in a few minutes, which holds up an unattended order (checked
    // below). A renewal that is due months later would not see those orders.
    await fixture('orders-aged', { certificate: production.prodCertId });
    await fixture('renewal-due', { certificate: production.prodCertId });
    await wait(async () => (await get('/api/v1/jobs')).jobs.some((j) => j.approvalQuestion?.action === 'standing' && j.approvalQuestion.certificateId === production.prodCertId), 'the unapproved renewal to park');
    const parkedRenewal = (await get('/api/v1/jobs')).jobs.find((j) => j.approvalQuestion?.action === 'standing' && j.approvalQuestion.certificateId === production.prodCertId);
    await reviewMCPLink(page, await mcpRefusalLink('retry_job', { id: parkedRenewal.id }, 'renew'), 'parked renewal', 'Production shop');
    await hash(page, `jobs/${parkedRenewal.id}`);
    await page.click('[data-action=retry-job]');
    await page.wait(`document.querySelector('#standing-form')`, 'the standing approval preview');
    check('renewal: parked job opens the standing approval and private-key scope from the preview', /Production shop/.test(await page.text('#modal-title')) && /Receives the private key/.test(await page.text('#modal')));
    await fixes.standingCoverageChecks(fx());
    await screenVariants(page, 'dialog-renewal-approval');
    await page.key('Escape', 27);
    await dialogGone(page);
    await fixture('orders-recent', { certificate: production.prodCertId });
    const heldAlerts = async () => (await get('/api/v1/alerts')).alerts.filter((a) => a.condition === 'clock_offset' && a.state === 'open');
    await wait(async () => (await get(productionCert)).renewalProblem === 'clock_offset' && (await heldAlerts()).length === 1, 'the renewal to be held for the orders for these names');
    await hash(page, `certificates/${production.prodCertId}`);
    check('renewal: when the server holds it, the certificate page says that unattended renewal is paused', /Unattended renewal of this certificate is paused/.test(await page.text('#renewal-plan-note')), await page.text('#main'));
    await hash(page, 'alerts');
    const heldAlert = await page.text('[data-alert=clock_offset]');
    check('renewal: the alert says why it is held and what can be done, without codes', /ordered four times in the last seven days/.test(heldAlert) && /can be forced/.test(heldAlert) && !/undefined|null|order_limit/.test(heldAlert), heldAlert);
    await screenVariants(page, 'alerts-renewal-held');
    await fixture('orders-aged', { certificate: production.prodCertId });
    await wait(async () => (await heldAlerts()).length === 0, 'the hold to be over');
    const backupPolicy = await get('/api/v1/policy');
    const restoredLimit = await api.call('PUT', '/api/v1/policy', { ...backupPolicy, backupMaxAgeDays: 7 });
    check('backup: restore the default age limit for the stale fixture', restoredLimit.status === 204);
    await hash(page, 'settings/backup');
    await fixture('backup-stale');
    await page.eval('Vernimp.app.reload()');
    const oldBackup = await get('/api/v1/backup-status');
    await page.wait(`document.querySelector('#main')?.textContent.includes(${JSON.stringify(oldBackup.lastBackup.name)})`, 'the recorded backup to appear');
    check('backup: recorded date, archive name and audit head match API', (await page.text('#main')).includes(oldBackup.lastBackup.chainHead.hash) && oldBackup.ageSeconds >= 7 * 86400);
    await wait(async () => (await get('/api/v1/alerts')).alerts.some((a) => a.condition === 'backup_stale' && a.state === 'open'), 'the stale backup alert');
    await hash(page, 'alerts');
    check('backup: stale warning links to Backup', await page.exists('[data-alert=backup_stale] a[href="#settings/backup"]'));
    await fixture('backup');
    await wait(async () => !(await get('/api/v1/alerts')).alerts.some((a) => a.condition === 'backup_stale' && a.state === 'open'), 'the backup alert to close');
    check('backup: a fresh verified backup clears the warning', (await get('/api/v1/backup-status')).ageSeconds < 10);

    await fixture('host-pending');
    await fixture('host-active');
    await fixture('host-silent');
    await hash(page, 'hosts');
    const pending = (await get('/api/v1/hosts')).hosts.find((h) => h.state === 'pending');
    check('hosts: server-backed pending, active and silent states are shown', !!pending && /Waiting for your review/.test(await page.text('#main')) && /Active/.test(await page.text('#main')) && /Silent/.test(await page.text('#main')));
    await page.click(`[data-action=review-host][data-id="${pending.id}"]`);
    check('host review: not prefilled, and cannot confirm without matching the observed key', await page.eval(`document.querySelector('#review-fingerprint').value==='' && document.querySelector('#host-confirm').disabled`));
    await page.fill('#review-fingerprint', '0'.repeat(64));
    check('host review: mismatch is explained and no confirmation request was sent', /Do not confirm/.test(await page.text('#host-match')) && await page.eval(`document.querySelector('#host-confirm').disabled`) && !page.requests.some((r) => r.url.endsWith(`/hosts/${pending.id}/confirm`)));
    await screenVariants(page, 'dialog-review-host');
    await page.fill('#review-fingerprint', pending.fingerprint);
    await page.click('#host-confirm');
    await submitDialog(page);
    await dialogGone(page);
    const confirmed = (await get('/api/v1/hosts')).hosts.find((h) => h.id === pending.id);
    check('host review: a matching fingerprint activates the host and creates its connection', confirmed.state === 'active' && !!confirmed.connection_profile_id);
    await page.click(`[data-action=revoke-host][data-id="${pending.id}"]`);
    await confirmDialog(page, 'Remove');
    await submitDialog(page);
    check('host revoke: a missing name does not revoke', (await page.text('#approval-confirm-error')).includes(pending.hostname) && (await get('/api/v1/hosts')).hosts.find((h) => h.id === pending.id).state === 'active');
    await page.fill('#approval-confirm', pending.hostname);
    await submitDialog(page);
    await page.wait("document.querySelector('.approval-result [role=status]')?.textContent.includes('Host removed')", 'host removal result');
    await page.click('#action-cancel');
    await dialogGone(page);
    check('host revoke: typing the host name revokes its identity', (await get('/api/v1/hosts')).hosts.find((h) => h.id === pending.id).state === 'revoked');
    await hostEnrolment(page);
    await fixes.hostWalk(fx());
    await fixes.wordingChecks(fx());
    await fixes.alertJobChecks(fx());
    await fixes.dnsPlanThrottleChecks(fx(), { certificateId });
    await hash(page, 'settings/notifications');
    check('notifications: empty state explains relative links and how to set public_url', /No channels yet/.test(await page.text('#main')) && /messages contain relative links/.test(await page.text('#main')) && await page.exists('#main .notice a[href="#settings/address"]') && (await get('/api/v1/notification-channels')).channels.length === 0);
    await page.click('[data-action=edit-notification]');
    await selectLabel(page, '#notification-channel-form-kind', 'Teams');
    check('notifications: Teams shows a write-only Workflows URL and the migration hint', await page.eval(`document.querySelector('#notification-channel-form-teams_url').type === 'password'`) && /retired Office 365 connector/.test(await page.text('#modal')));
    await selectLabel(page, '#notification-channel-form-kind', 'Syslog');
    check('notifications: syslog defaults to TLS', await page.eval(`document.querySelector('#notification-channel-form-syslog_transport').value === 'tls'`) && !(await page.visible('#notification-channel-form-syslog_plaintext_ack')));
    await selectLabel(page, '#notification-channel-form-syslog_transport', 'TCP');
    check('notifications: plain syslog exposes its acknowledgement', await page.visible('#notification-channel-form-syslog_plaintext_ack'));
    await selectLabel(page, '#notification-channel-form-kind', 'webhook');
    await page.fill('#notification-channel-form-name', 'Console test webhook');
    check('notifications: catalogue marks the webhook address write-only', await page.eval(`document.querySelector('#notification-channel-form-webhook_url').type==='password'`));
    // URL is a loopback target. The base production notification transport must refuse it.
    await page.fill('#notification-channel-form-webhook_url', server.url + '/unused-notification');
    await page.click('#notification-channel-form-submit');
    await dialogGone(page);
    const channel = (await get('/api/v1/notification-channels')).channels.find((c) => c.name === 'Console test webhook');
    const rulesNow = (await get('/api/v1/notification-rules')).rules;
    check('notifications: channel is stored without its URL and the server seeded two default rules', !!channel?.secret_set?.url && !JSON.stringify(channel).includes('/unused-notification') && rulesNow.filter((r) => r.channel_ids.includes(channel.id)).length === 2);
    await page.click('[data-action=edit-notification-rule][data-id=""]');
    await page.fill('#notification-rule-form-name', 'Expiry planning');
    await selectLabel(page, '#notification-rule-form-delivery', 'Expiry digest');
    await page.fill('#notification-rule-form-expiry_days', '45');
    await page.click('#notification-rule-form-submit');
    await dialogGone(page);
    const digestRule = (await get('/api/v1/notification-rules')).rules.find((r) => r.name === 'Expiry planning');
    check('notifications: an expiry digest saves its daily schedule and horizon', digestRule?.schedule.frequency === 'daily' && digestRule?.expiry_days === 45);
    await fixes.notificationWording(fx());
    await page.wait(`document.querySelector('[data-action="test-notification"][data-id="${channel.id}"]')`, 'the test message button');
    await page.click(`[data-action=test-notification][data-id="${channel.id}"]`);
    await submitDialog(page);
    await page.wait(`document.querySelector('.approval-result')`, 'the test message result');
    check('notifications: delivery failure is explained and the outbox records its cause', /test was not accepted/i.test(await page.text('#modal')) && (await get('/api/v1/notification-outbox')).messages.some((m) => m.channel_id === channel.id && m.event === 'test' && !!m.result?.cause));
    await fixes.notificationStepWords(fx());
    await screenVariants(page, 'dialog-notification-test');
    await page.click('#action-cancel');
    await fixture('dns-providers');
    await hash(page, 'settings/dns/new');
    await page.fill('#dns-form-provider', 'acme-dns');
    check('DNS registrations: password is masked and adding a row adds a complete separate group', await page.eval(`document.querySelector('[data-account-part=password]').type==='password'`));
    await page.click('[data-add-account]');
    check('DNS registrations: two accounts can be entered', await page.eval(`document.querySelectorAll('[data-account-row]').length===2`));
    await screenVariants(page, 'form-dns-acme-dns');
    await fixes.acmeDnsPasswordChecks(fx());

    // The Entra stand-in lets the deployer's own guard reach loopback from here on, so it runs after every
    // check that a production object is refused there.
    await fixes.entraWalk(fx());
    await fixes.updateWalk(fx());

    // Cookies are shared by ports on the same hostname. Run the restore walk after
    // the main console's other checks and sign back in to the main origin after it.
    const { url: restoredUrl } = await fixture('restore-quarantine');
    const restoredApi = dev.client(restoredUrl);
    const restored = await browser.newPage();
    await restored.goto(restoredUrl + '/');
    await restored.wait(`document.querySelector('#sign-in-form')`, 'the restored instance to require fresh sign-in');
    await signIn(restored, ADMIN);
    const restoreLogin = await restoredApi.call('POST', '/api/v1/session', ADMIN);
    check('restore: fresh sign-in accepted by the restored instance', restoreLogin.status === 200);
    await restored.wait(`document.querySelector('#restore-banner')`, 'the global restore banner');
    await hash(restored, 'settings/backup');
    check('restore: review says MCP was turned off and restored tokens revoked', /turned MCP off and revoked every token/.test(await restored.text('#restore-review')));
    check('restore: inventory has certificate versions, pairings, paused consumers and uncontacted connections', /Certificates and versions/.test(await restored.text('#restore-review')) && /Lab wildcard/.test(await restored.text('#restore-review')) && /Paused consumers/.test(await restored.text('#restore-review')) && /Lab firewall/.test(await restored.text('#restore-review')));
    const restoredHosts = await fixes.restoreWalk(fx(), restored, restoredApi);
    const cannotStart = await restoredApi.call('POST', `/api/v1/certificates/${certificateId}/force-renew`, {});
    check('restore: the server refuses work in quarantine', cannotStart.status === 409 && /restored/.test(cannotStart.body?.error || ''));
    await screenVariants(restored, 'settings-backup-restore');
    await restored.click('[data-action=acknowledge-restore]');
    await confirmDialog(restored, 'Acknowledge the restore');
    check('restore: acknowledgement starts unchecked and cannot be submitted', await restored.eval(`!document.querySelector('#acknowledge').checked && document.querySelector('#action-submit').disabled`));
    await screenVariants(restored, 'dialog-restore-acknowledgement');
    await restored.click('#acknowledge');
    await submitDialog(restored);
    await dialogGone(restored);
    await restored.wait(`!document.querySelector('#restore-banner')`, 'the quarantine banner to clear');
    const pausedAfter = await restoredApi.call('GET', `/api/v1/consumers/${consumerId}`);
    check('restore: acknowledgement cleared quarantine without resuming consumers', pausedAfter.body?.paused === true && /Quarantine was acknowledged/.test(await restored.text('#restore-review')));
    await fixes.reinstateWalk(fx(), restored, restoredApi, restoredHosts.suspended);
    await restored.close();
    await enter(page);
    await signIn(page, ADMIN);

    // Every screen, both themes and widths.
    console.log('\n-- every screen --');
    const routes = (await Promise.all(sampleAreas.map((area) => area.liveRoutes?.(sampleFixtures) || []))).flat();
    const sweep = await browser.newPage({ width: 1280, height: 900 });
    await sweep.goto(server.url + '/');
    await sweep.wait(`!document.querySelector('#shell').hidden`, 'the shell for the sweep');
    const contrast = [];
    const tight = new Set();
    const held = new Set();
    const settingsHeads = [];
    const tabbed = new Set();
    const expectedTabs = new Set();
    for (const width of [1280, 390]) {
      await sweep.size(width, width === 390 ? 844 : 900);
      sweep.state.width = width;
      const sideways = [];
      for (const [name, route] of routes) {
        await hash(sweep, route);
        const h1 = await sweep.text('#main h1');
        if (!h1 || /could not|Not found|not available/i.test(h1)) check(`screen ${name} at ${width}`, false, h1);
        const o = await sweep.eval(OVERFLOW);
        const spacing = await sweep.eval(SPACING);
        spacing.tight.forEach((t) => tight.add(`${name} at ${width}: ${t}`));
        spacing.held.forEach((h) => held.add(`${name}: ${h}`));
        const head = await sweep.eval(`(() => {
          const nav = document.querySelector('#main .section-tabs[aria-label="Settings sections"]');
          if (!nav) return null;
          const h = document.querySelector('#main h1');
          return {
            title: h.textContent.trim(),
            tabs: [...nav.querySelectorAll('a')].map((link) => link.textContent.trim()),
            tab: nav.querySelector('[aria-current=page]')?.textContent.trim(),
            above: nav.getBoundingClientRect().bottom <= h.getBoundingClientRect().top,
          };
        })()`);
        if (head) {
          head.tabs.forEach((tab) => expectedTabs.add(tab));
          tabbed.add(head.tab);
          if (head.title !== head.tab || !head.above) settingsHeads.push(`${name} at ${width}: ${JSON.stringify(head)}`);
        }
        if (o.scroll > 0) sideways.push(`${name} +${o.scroll} ${o.over.join(',')}`);
        for (const scheme of ['dark', 'light']) {
          await sweep.scheme(scheme);
          await sweep.shot(`${name}-${scheme}-${width}`);
          if (width === 1280) {
            const c = await sweep.eval(CONTRAST);
            if (c.bad.length) contrast.push(`${name}/${scheme}: ${c.bad.join('; ')}`);
          }
        }
        await sweep.scheme('dark');
      }
      check(`no screen scrolls sideways at ${width} px`, sideways.length === 0, sideways.join(' | '));
    }
    check('contrast: every judged text meets WCAG AA on every screen in both themes', contrast.length === 0, contrast.join(' | '));
    console.log(`     button rows the spacing rule holds apart: ${[...held].join(' | ')}`);
    check('no button row touches the box, list or heading above it', tight.size === 0 && held.size > 0, [...tight].join(' | ') || 'the measure found no row at all');
    const missingTabs = [...expectedTabs].filter((tab) => !tabbed.has(tab));
    check('settings: on every tab the tabs stand above a title that names the tab', expectedTabs.size > 0 && missingTabs.length === 0 && settingsHeads.length === 0, [...missingTabs, ...settingsHeads].join(' | '));
    await sweep.size(390, 844);
    await sweep.click('#nav-toggle');
    check('390: the menu opens, and lists the console\'s sections without Platform', (await sweep.eval(`getComputedStyle(document.querySelector('#main-navigation')).display!=='none'`)) && !/Platform|Updates|Agents|Backup/.test(await sweep.text('#main-navigation')), await sweep.text('#main-navigation'));
    await sweep.shot('menu-open-dark-390');

    // One geometry in both themes, with the layout's measured values.
    console.log('\n-- geometry --');
    await geometryWalk({
      page: sweep, check, hash, shots: true,
      routes: [['overview', 'overview'], ['certificates', 'certificates'], ['consumer', `consumers/${consumerId}`], ['settings-updates', 'settings/updates'], ['settings-ca', 'settings/ca']],
    });
    await sweep.close();

    // =========================================================================================
    // 13. Keyboard.
    // =========================================================================================
    console.log('\n-- keyboard --');
    const kb = await browser.newPage();
    await kb.goto(server.url + `/#consumers/${consumerId}`);
    await kb.wait(`!document.querySelector('#shell').hidden && document.querySelector('#main h1')`, 'the consumer page');
    await kb.key('Tab', 9);
    check('keyboard: the first stop is the skip link', (await kb.eval(`document.activeElement.className`)) === 'skip');
    await kb.key('Enter', 13, '\r');
    check('keyboard: the skip link moves focus to the content and keeps the page', await kb.eval(`document.activeElement.id==='main' && location.hash==='#consumers/${consumerId}'`));
    await kb.key('Tab', 9);
    check('keyboard: the focus ring is visible on the next control', (await kb.eval(`getComputedStyle(document.activeElement).outlineStyle`)) === 'solid');
    await kb.eval(`[...document.querySelectorAll('#main button')].find(b=>b.textContent.trim()==='Preview').focus()`);
    await kb.key('Enter', 13, '\r');
    check('keyboard: Enter opens the preview dialog', await kb.eval(`document.querySelector('#modal').open`));
    await kb.key('Escape', 27);
    check('keyboard: Escape closes it and focus returns to the button', await kb.eval(`!document.querySelector('#modal').open && document.activeElement.dataset.action==='preview'`));
    await kb.close();

    await issuingCaWalk(walkContext(page));
    await signInWalk(walkContext(page), production);
    await signInDesign({ browser, server, check });
    await setupEditorsWalk({ ...walkContext(page), api });
    await templateApprovalWalk(walkContext(page));
    await teamsWalk({ ...walkContext(page), api });
    await requestsWalk({ ...walkContext(page), api });
    await dialogsWalk(walkContext(page));
    await firstConnectionWalk(walkContext(page));

    // =========================================================================================
    // 14. Whole-run facts.
    // =========================================================================================
    console.log('\n-- whole run --');
    check('no script error, CSP violation or console error on the main page', problemsOf(page, ['Failed to load resource']).length === 0, problemsOf(page, ['Failed to load resource']).join(' | '));
    check('no request left this machine', page.external().length === 0, page.external().join(', '));
    const writes = page.requests.filter((r) => r.method !== 'GET' && r.url.includes('/api/v1/') && !/session|bootstrap/.test(r.url));
    check('every write carried the CSRF header', writes.length > 0 && writes.every((r) => r.headers['X-CSRF-Token']), `${writes.length} writes`);
    const keyed = writes.filter((r) => /\/(deploy|redeploy|import|force-renew)$/.test(r.url));
    check('deliveries and force renewals carried an idempotency key', keyed.length > 0 && keyed.every((r) => r.headers['Idempotency-Key']), `${keyed.length} keyed writes`);
    check('no secret appears in any URL the page requested', !page.requests.some((r) => [ADMIN.password, server.device.token, server.bootstrapToken].some((s) => r.url.includes(s))));
    await page.close();
  } finally {
    await browser.close();
    const code = await dev.stop();
    info(`dev server exited with ${code}`);
    if (dev.errors()) info('dev server stderr: ' + dev.errors().slice(0, 400));
  }
}

try {
  await main();
} catch (error) {
  failures++;
  console.log('STOPPED:', error.stack || error.message);
} finally {
  console.log(failures ? `${failures} FAILED` : 'all checks passed');
  process.exitCode = failures ? 1 : 0;
}
