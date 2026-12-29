import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { OVERFLOW } from './layout-audit.mjs';
import { escapeTo, observe, press, ready, reload } from './sidebar.mjs';

const sha = data => createHash('sha256').update(data).digest('hex');
const pin = readFileSync(new URL('../../../tools/console-reference.json', import.meta.url));
assert.equal(sha(pin), 'fe5eb529b07b62d7394b08bfd65d634f409c98dbb5fe698620fd50ecbbc901c0', 'console reference pin');
const ref = JSON.parse(pin);
const { appearance, icons, navigation: nav, type } = ref;
const brand = ref.identity.VERNIMP;

// The reference names the icons. Pin the shapes separately, from Lucide 1.48.0
// (element names and SVG attributes in source order, without React keys).
const shapes = {
  'layout-dashboard': '4f6c38132bb34b1bca4c004198d4b89166ce9d0c9ba3cd38371c58e4ad83f7cb',
  'search': '7ef625bc9cd6f86bafe04b5b707937af56db855eeb74894d275f2b56b5d3c42e',
  'settings': '8dcacc98deff94829f32014b7ffcd4a3ca0ef23de0a1c5f3b266554a0e28d9ad',
  'history': '9a0f40bd4a739e2e201759b902496965b9ddc9f05412559ad2949e1a73649822',
  'bell': 'ea5c64f1d8088cd0adbab1423496f4914f7c6e243fef21b77d75a2011da11056',
  'sun': '00ac7e740a646c428ece1bf4633d12f2c4440e270b655e268edbd8720be80049',
  'moon': 'ce9f231702a2bbe88af18766efddfac13ff5f13229342399e90c1b5edc34d4dd',
  'monitor': '2aaec26650fb4136af44c80bddd0a86a8ad89dfa67aff54280336aa0bdfd6d1f',
  'menu': 'eb20c804a099dffe93b6d077b427da2fa84572d6d73b00be1f683cb82f4a8a42',
  'x': '7bf13b1e2e2ab7bb7226b828a7b6ded9a6482211bdeafc7a1e61ea450232d212',
};

async function checkIcons(page) {
  const selectors = {
    overview: '[data-section=overview]', search: '#find-task, .task-search',
    settings: '[data-section=settings]', activity: '[data-section=activity]', notifications: '#open-alerts',
    menu: '#nav-toggle svg:first-of-type', close: '#nav-toggle svg:last-of-type, #close-modal, #close-alerts',
    ...Object.fromEntries(appearance.order.map(name => [name, `[data-theme-option][value=${name}] + span`])),
  };
  for (const [role, name] of Object.entries(icons.map)) {
    const actual = await page.eval(`[...document.querySelectorAll('${selectors[role]}')].map(el => {
      const svg = el.matches('svg') ? el : el.querySelector('svg');
      const style = getComputedStyle(svg);
      const href = svg.querySelector('use').getAttribute('href');
      const nodes = [...document.querySelector(href).children].map(node =>
        [node.localName, Object.fromEntries([...node.attributes].map(a => [a.name, a.value]))]);
      return { href, size: [style.width, style.height], stroke: style.strokeWidth,
        box: svg.getAttribute('viewBox'), nodes };
    })`);
    const count = appearance.order.includes(role) || role === 'search' ? 2 : role === 'close' ? 3 : 1;
    assert.equal(actual.length, count, role);
    for (const { nodes, ...style } of actual) {
      assert.deepEqual(style, {
        href: '#icon-' + name, size: Array(2).fill(icons.sizePx + 'px'), stroke: icons.stroke + 'px',
        box: `0 0 ${icons.viewBox} ${icons.viewBox}`,
      }, role);
      assert.equal(sha(JSON.stringify(nodes)), shapes[name], role + ' icon paths');
    }
  }
}

async function checkTheme(page, theme) {
  const result = await page.eval(`(() => {
    const style = selector => getComputedStyle(document.querySelector(selector));
    const body = style('body');
    return {
      colors: [body.backgroundColor, style('main .panel').backgroundColor, body.color, style('#operator-access').color],
      brand: ['--accent', '--accent-ink'].map(key => body.getPropertyValue(key).trim()),
      stack: body.fontFamily.split(',').map(s => s.trim().replaceAll('"', '')),
      weights: ['body', '#operator', 'main h1'].map(s => Number(style(s).fontWeight)),
      sizes: ['#operator-access', '#mode-chip', 'body', 'main h2', '#alerts-heading', 'main h1'].map(s => parseFloat(style(s).fontSize)),
      leading: parseFloat(body.lineHeight) / parseFloat(body.fontSize),
      radius: parseFloat(style('#find-task').borderRadius),
      spacing: [1,2,3,4,5,6,8].map(n => parseFloat(body.getPropertyValue('--space-' + n))),
    };
  })()`);
  const rgb = hex => 'rgb(' + hex.slice(1).match(/../g).map(pair => parseInt(pair, 16)).join(', ') + ')';
  const { canvas, surface, text, secondaryText } = ref[theme];
  const { metadata, supporting, body, section, dialog, page: title } = type.referencePx;
  assert.deepEqual(result, {
    colors: [canvas, surface, text, secondaryText].map(rgb), brand: [brand.accent, brand.onAccent],
    stack: type.stack, weights: type.weights, sizes: [metadata, supporting, body, section, dialog, title],
    leading: type.bodyLineHeight, radius: ref.controlRadiusPx, spacing: ref.spacingPx,
  }, theme + ' console roles');
}

async function checkLayout(page, width, height) {
  await page.size(width, height);
  const phone = width <= nav.drawerMaxPx;
  const expected = phone ? width : width <= nav.railMaxPx ? nav.railPx : width <= nav.compactMaxPx ? nav.compactPx : nav.desktopPx;
  const label = width + ' x ' + height;
  assert.equal(await page.eval("document.querySelector('#shell > aside').offsetWidth"), expected, 'sidebar ' + label);
  assert.equal(await page.visible('#nav-collapse'), width >= nav.desktopChoiceMinPx, 'desktop choice ' + label);
  assert.equal(await page.visible('#nav-toggle'), phone, 'drawer ' + label);
  assert.equal(await page.visible('#main-navigation'), !phone, label);
  if (phone) {
    assert.ok(await page.visible('#nav-toggle use[href="#icon-menu"]'), 'menu icon');
    await press(page, '#nav-toggle');
    assert.ok(await page.visible('#nav-toggle use[href="#icon-x"]'), 'close icon');
    assert.ok(await page.eval(`[...document.querySelectorAll('#find-task, #open-alerts, #nav-toggle, #menu-account .appearance-option')]
      .every(el => Math.min(el.offsetWidth, el.offsetHeight) >= ${nav.touchMinPx})`), 'touch targets ' + label);
    await page.key('Tab', 9);
    assert.ok(await page.eval("document.activeElement.closest('#main-navigation') !== null"), 'Tab enters menu');
  }
  const min = phone ? nav.touchMinPx : nav.rowMinPx;
  assert.ok(await page.eval(`[...document.querySelectorAll('#main-navigation a:not([hidden])')].every(a =>
    a.innerText.trim() && a.offsetHeight >= ${min} && a.scrollWidth <= a.clientWidth)`), 'labels and targets ' + label);
  assert.equal((await page.eval(OVERFLOW)).scroll, 0, 'page width ' + label);
  if (phone) {
    await escapeTo(page, '#nav-toggle');
    assert.equal(await page.visible('#main-navigation'), false, 'Escape closes drawer');
  }
}

test('console reference ' + ref.version, () => runConsoleWalk('console reference', async ({ page, browser, dev }) => {
  const url = dev.info.url + '/?sample#overview';
  const theme = 'document.documentElement.dataset.theme';
  const selected = "document.querySelector('#account-parts input:checked').value";
  const current = `[...document.querySelectorAll('#main-navigation [${nav.activeAttribute}=page]')].map(a => a.dataset.section)`;
  await observe(page);
  await page.scheme('light');
  await page.goto(url);
  await page.wait(ready, 'overview');
  assert.equal(await page.eval(selected), appearance.default, 'default appearance');
  assert.equal(await page.eval('window.initialTheme'), 'light');
  assert.deepEqual(await page.eval(current), ['overview']);
  assert.ok(await page.eval(`[...document.querySelectorAll('.nav-group')].every(group =>
    group.ariaLabel === group.querySelector('.nav-heading').textContent)`), 'rail group names');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#main-navigation > a, #main-navigation > .nav-group')]
    .map(el => el.querySelector('.nav-heading')?.textContent || el.textContent.trim())`), nav.order.map(s => s.replace('{section}', brand.section)));
  for (const group of ['appearance', 'login-appearance']) {
    assert.deepEqual(await page.eval(`[...document.querySelectorAll('input[name="${group}"]')].map(el => el.value)`), appearance.order);
  }
  for (const scheme of ['light', 'dark']) {
    await page.scheme(scheme);
    await checkTheme(page, scheme);
    for (const w of [390, nav.drawerMaxPx, nav.drawerMaxPx + 1, 800, nav.railMaxPx, nav.desktopChoiceMinPx,
      980, nav.compactMaxPx, nav.compactMaxPx + 1, 1080, 1081, 1440]) {
      await checkLayout(page, w, scheme === 'light' ? 768 : 900);
    }
  }
  await press(page, '#find-task');
  await checkIcons(page);
  await escapeTo(page, '#find-task');
  await press(page, '[data-section=certificates]');
  await page.wait("document.querySelector('#main h1')?.textContent === 'Certificates'", 'certificate list');
  assert.deepEqual(await page.eval(current), ['certificates']);

  const choose = async (tab, value) => {
    await press(tab, '#account');
    await tab.click(`#account-parts input[value=${value}]`);
    await tab.key('Escape', 27);
    assert.equal(await tab.eval(selected), value);
  };
  await choose(page, 'light');
  await page.scheme('light');
  await page.scheme('dark');
  assert.equal(await page.eval(theme), 'light');
  await press(page, '#nav-collapse');
  await reload(page);
  assert.deepEqual(await page.eval('[window.initialTheme, window.initialNav]'), ['light', 'rail']);
  const other = await browser.newPage();
  await observe(other);
  await other.size(nav.desktopChoiceMinPx, 768);
  await other.goto(url);
  await other.wait(ready, 'second tab');
  assert.deepEqual(await other.eval('[window.initialTheme, window.initialNav]'), ['light', 'rail']);
  await choose(other, 'dark');
  await other.scheme('dark');
  await other.scheme('light');
  assert.equal(await other.eval(theme), 'dark');
  await press(other, '#nav-collapse');
  await page.wait(`${selected} === 'dark' && document.documentElement.dataset.nav === 'expanded'`, 'both choices sync');
  await other.size(nav.railMaxPx, 768);
  await reload(other);
  assert.equal(await other.eval('window.initialNav'), 'rail', 'saved expansion waits for desktop');
  await checkLayout(other, nav.railMaxPx, 768);
  await checkLayout(other, nav.desktopChoiceMinPx, 768);
  await choose(other, 'system');
  assert.equal(await other.eval(theme), 'light');
  await other.scheme('dark');
  assert.equal(await other.eval(theme), 'dark');

  await other.cdp('Page.addScriptToEvaluateOnNewDocument', { source: `
    Object.defineProperty(window, 'localStorage', { get() { throw new DOMException('Denied', 'SecurityError'); } });
  ` });
  await reload(other);
  assert.equal(await other.eval(selected), appearance.default);
  await choose(other, 'light');
  assert.equal(await other.eval(theme), 'light');
  await press(other, '#nav-collapse');
  assert.equal(await other.eval("document.querySelector('#shell > aside').offsetWidth"), nav.railPx);
  assert.deepEqual(other.problems, []);
}));
