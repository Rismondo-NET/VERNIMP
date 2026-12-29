import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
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
    overview: '[data-section=overview]', search: '#find-task, .task-search, [data-section=discovery]',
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
    const count = appearance.order.includes(role) ? 2 : ['search', 'close'].includes(role) ? 3 : 1;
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

// Measure instances on their open surfaces. SVG boxes alone survive a hidden stroke.
async function drawn(page, selector, count) {
  const elements = await page.eval(`[...document.querySelectorAll(${JSON.stringify(selector)})].map(el => {
    const visible = node => node.checkVisibility({ opacityProperty: true, visibilityProperty: true });
    const ink = color => color !== 'none' && !color.endsWith('/ 0)') &&
      !(color.startsWith('rgba(') && color.endsWith(', 0)'));
    const bounds = el.getBoundingClientRect();
    if (!visible(el) || !bounds.width || !bounds.height) return false;
    if (el.localName !== 'svg') return !!el.innerText.trim() && ink(getComputedStyle(el).color);
    const shape = el.firstElementChild;
    const style = getComputedStyle(shape);
    const box = el.getBBox();
    return visible(shape) && ink(style.stroke) && Number(style.strokeOpacity) > 0 &&
      box.width > 0 && box.height > 0 && (shape.localName !== 'use' ||
        (shape.href.baseVal.startsWith('#') && !!document.getElementById(shape.href.baseVal.slice(1))));
  })`);
  assert.equal(elements.length, count, selector);
  assert.ok(elements.every(Boolean), 'visible ' + selector);
}

const rgb = hex => 'rgb(' + hex.slice(1).match(/../g).map(pair => parseInt(pair, 16)).join(', ') + ')';

async function primary(page, selector) {
  await drawn(page, selector, 1);
  assert.deepEqual(await page.eval(`(() => {
    const el = document.querySelector('${selector}');
    const s = getComputedStyle(el);
    return [el.matches(':disabled, [aria-disabled=true]'), s.backgroundColor, s.borderColor, s.color];
  })()`), [false, rgb(brand.accent), rgb(brand.accent), rgb(brand.onAccent)], 'primary action ' + selector);
}

async function checkTheme(page, theme) {
  await primary(page, 'main .button.primary');
  await drawn(page, '#main-navigation .nav-heading', nav.order.length - 1);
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
      tokens: [1, 2, 3, 4, 5, 6, 8].map(n => body.getPropertyValue('--space-' + n).trim()),
    };
  })()`);
  const { canvas, surface, text, secondaryText } = ref[theme];
  const { metadata, supporting, body, section, dialog, page: title } = type.referencePx;
  const spacing = ref.spacingPx.map(n => n + 'px');
  assert.deepEqual(result, {
    colors: [canvas, surface, text, secondaryText].map(rgb), brand: [brand.accent, brand.onAccent],
    stack: type.stack, weights: type.weights, sizes: [metadata, supporting, body, section, dialog, title],
    leading: type.bodyLineHeight, radius: ref.controlRadiusPx, tokens: spacing,
  }, theme + ' console roles');
}

// The open appearance switch, navigation, header and Overview expose all seven distances.
// Use border boxes so margins and individual row or column overrides count too.
async function checkSpacing(page) {
  const distances = await page.eval(`(() => {
    const rect = selector => document.querySelector(selector).getBoundingClientRect();
    const control = document.querySelector('#account-menu .appearance-control');
    const icon = rect('#main-navigation a svg');
    return [
      rect('#account-menu .appearance-option').left - control.getBoundingClientRect().left - parseFloat(getComputedStyle(control).borderLeftWidth),
      rect('#main-navigation a span').left - icon.right,
      icon.left - rect('#main-navigation a').left,
      rect('#account').left - rect('#mode-chip').right,
      rect('.standing li .state').left - rect('.standing li').left,
      rect('.standing').top - rect('.page-title').bottom,
      rect('#find-task').left - rect('.workspace > header').left,
    ];
  })()`);
  near(distances, ref.spacingPx, 'rendered spacing in CSS pixels');
}

// With a fractional display scale the browser returns distances like 3.99993.
function near(actual, expected, message) {
  assert.equal(actual.length, expected.length, message);
  assert.ok(actual.every((n, i) => Math.abs(n - expected[i]) <= 0.01), `${message}: ${actual} instead of ${expected}`);
}

async function pointer(page, coarse) {
  await page.cdp('Emulation.setTouchEmulationEnabled', { enabled: coarse });
  assert.equal(await page.eval("matchMedia('(pointer: coarse)').matches"), coarse);
}

async function checkLayout(page, width, height, coarse = false) {
  await page.size(width, height);
  const phone = width <= nav.drawerMaxPx;
  const expected = phone ? width : width <= nav.railMaxPx ? nav.railPx : width <= nav.compactMaxPx ? nav.compactPx : nav.desktopPx;
  const label = width + ' x ' + height;
  assert.equal(await page.eval("document.querySelector('#shell > aside').offsetWidth"), expected, 'sidebar ' + label);
  assert.equal(await page.visible('#nav-collapse'), width >= nav.desktopChoiceMinPx, 'desktop choice ' + label);
  assert.equal(await page.visible('#nav-toggle'), phone, 'drawer ' + label);
  assert.equal(await page.visible('#main-navigation'), !phone, label);
  if (phone) {
    await drawn(page, '#nav-toggle-label', 1);
    await drawn(page, '#nav-toggle svg:first-of-type', 1);
    await press(page, '#nav-toggle');
    await drawn(page, '#nav-toggle svg:last-of-type', 1);
    await drawn(page, '.sidebar-legal', 1);
    await drawn(page, '#menu-account .appearance-icon svg', appearance.order.length);
    await page.key('Tab', 9);
    assert.ok(await page.eval("document.activeElement.closest('#main-navigation') !== null"), 'Tab enters menu');
  }
  await drawn(page, phone ? '#find-task svg, #open-alerts svg' : '#find-task svg, #open-alerts svg, #account svg', phone ? 2 : 3);
  if (phone || coarse) {
    const controls = phone ? '#nav-toggle, #menu-account .appearance-option' : '#account';
    const targets = await page.eval(`[...document.querySelectorAll('#find-task, #open-alerts, .sidebar-legal, ${controls}')]
      .map(el => Math.min(el.offsetWidth, el.offsetHeight))`);
    assert.equal(targets.length, phone ? 4 + appearance.order.length : 4, label);
    assert.ok(targets.every(n => n >= nav.touchMinPx), 'touch targets ' + label + ' ' + targets);
  }
  const links = '#main-navigation a:not([hidden])';
  await drawn(page, links + ' > span', 8);
  await drawn(page, links + ' > svg', 8);
  const rail = !phone && expected === nav.railPx;
  const rows = await page.eval(`[...document.querySelectorAll('${links}')].map((a, i, all) => {
    const row = a.getBoundingClientRect();
    const icon = a.querySelector('svg').getBoundingClientRect();
    const text = a.querySelector('span').getBoundingClientRect();
    const above = all[i - ${phone ? 2 : 1}];
    return {
      fits: a.scrollWidth <= a.clientWidth && row.height >= ${phone || coarse ? nav.touchMinPx : nav.rowMinPx},
      gap: ${rail} ? text.top - icon.bottom : text.left - icon.right,
      inset: icon.left - row.left,
      previous: above && (${phone} || above.parentElement === a.parentElement)
        ? row.top - above.getBoundingClientRect().bottom : null,
    };
  })`);
  assert.equal(rows.length, 8, label);
  const [small, medium, inset] = ref.spacingPx;
  for (const row of rows) {
    assert.ok(row.fits, 'navigation rows ' + label);
    near([row.gap], [rail ? small : medium], 'icon to label ' + label);
    if (!rail) near([row.inset], [inset], 'navigation inset ' + label);
  }
  // The drawer has two columns. Desktop groups keep their local two-pixel separation.
  const gaps = rows.filter(row => row.previous !== null).map(row => row.previous);
  near(gaps, Array(phone ? 6 : 4).fill(phone ? small : 2), 'between rows ' + label);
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
  await page.size(1440, 900);
  await page.scheme('light');
  await page.goto(url);
  await page.wait(ready, 'overview');
  assert.equal(await page.eval(selected), appearance.default, 'default appearance');
  assert.equal(await page.eval('window.initialTheme'), 'light');
  assert.deepEqual(await page.eval(current), ['overview']);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('.nav-group')].map(group => group.ariaLabel)`),
    nav.order.slice(1).map(s => s.replace('{section}', brand.section)), 'rail group names');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#main-navigation > a, #main-navigation > .nav-group')]
    .map(el => el.querySelector('.nav-heading')?.textContent || el.textContent.trim())`), nav.order.map(s => s.replace('{section}', brand.section)));
  for (const group of ['appearance', 'login-appearance']) {
    assert.deepEqual(await page.eval(`[...document.querySelectorAll('input[name="${group}"]')].map(el => el.value)`), appearance.order);
  }
  for (const scheme of ['light', 'dark']) {
    await page.scheme(scheme);
    const coarse = scheme === 'dark';
    await pointer(page, coarse);
    await checkTheme(page, scheme);
    await press(page, '#account');
    await drawn(page, '#account-menu .appearance-icon svg', appearance.order.length);
    await checkSpacing(page);
    await escapeTo(page, '#account');
    await checkLayout(page, nav.desktopChoiceMinPx, 384, coarse);
    for (const w of [390, nav.drawerMaxPx, nav.drawerMaxPx + 1, 800, nav.railMaxPx, nav.desktopChoiceMinPx,
      980, nav.compactMaxPx, nav.compactMaxPx + 1, 1080, 1081, 1440]) {
      await checkLayout(page, w, coarse ? 900 : 768, coarse);
    }
  }
  await press(page, '#open-alerts');
  await drawn(page, '#close-alerts svg', 1);
  await escapeTo(page, '#open-alerts');
  await press(page, '#find-task');
  await drawn(page, '.task-search svg, #close-modal svg', 2);
  await drawn(page, '#task-pages strong', 20);
  await drawn(page, '#task-pages svg', 20);
  await drawn(page, '#task-pages a[href^="#discovery"] svg', 3);
  await checkIcons(page);
  await escapeTo(page, '#find-task');
  await press(page, '[data-section=certificates]');
  await page.wait("document.querySelector('#main h1')?.textContent === 'Certificates'", 'certificate list');
  assert.deepEqual(await page.eval(current), ['certificates']);
  for (const coarse of [true, false]) {
    await pointer(page, coarse);
    for (let w = 1081; w <= 1091; w++) {
      // No header relocation in this range. Reading the wrapper forces layout.
      await page.cdp('Emulation.setDeviceMetricsOverride', { width: w, height: 768, deviceScaleFactor: 1, mobile: false });
      assert.deepEqual(await page.eval(`[...document.querySelectorAll('.certificate-list .table-wrap')]
        .map(el => el.scrollWidth - el.clientWidth)`), [0], 'certificate table at ' + w);
    }
  }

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

  // The disposable server starts at first setup. Create its local account to show sign-in.
  const setup = await dev.client().call('POST', '/api/v1/bootstrap', {
    username: 'admin', password: randomUUID(), token: dev.info.bootstrapToken,
  });
  assert.ok(setup.status < 300);
  await page.cdp('Page.bringToFront');
  await page.goto(dev.info.url + '/');
  await page.wait("document.querySelector('#sign-in-submit')", 'sign-in form');
  for (const scheme of ['light', 'dark']) {
    await page.click('.login-theme input[value=' + scheme + ']');
    assert.equal(await page.eval(theme), scheme);
    await drawn(page, '.login-theme .appearance-icon svg', appearance.order.length);
    await primary(page, '#sign-in-submit.primary');
  }
}));
