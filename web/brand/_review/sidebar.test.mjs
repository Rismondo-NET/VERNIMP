// The console shell with local sample answers only. No account or running server needed.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { launch } from './browser.mjs';
import { serveConsole } from './static-console.mjs';

const origin = await serveConsole();

const url = origin + '/?sample#overview';
const ready = "document.querySelector('#main h1') && !document.querySelector('#alert-count').hidden";
const rail = "document.documentElement.dataset.nav === 'rail'";
const toggle = '#nav-collapse';

async function reload(page) {
  await page.eval('window.beforeReload = true');
  await page.cdp('Page.reload');
  await page.wait('!window.beforeReload && ' + ready, 'fresh sample document');
}

async function press(page, selector) {
  await page.eval(`document.querySelector('${selector}').focus()`);
  await page.key('Enter', 13, '\r');
}

async function escapeTo(page, selector) {
  await page.key('Escape', 27);
  await page.wait(`document.activeElement.matches('${selector}')`, 'focus returns to ' + selector, 2500);
}

async function geometry(page, expected) {
  const result = await page.eval(`(() => {
    const aside = document.querySelector('.shell > aside');
    const button = document.querySelector('#nav-collapse');
    const current = aside.querySelector('[aria-current=page]');
    const visible = node => node.getClientRects().length > 0;
    return {
      width: aside.offsetWidth,
      overflow: document.documentElement.scrollWidth > innerWidth || aside.scrollWidth > aside.clientWidth,
      menu: visible(document.querySelector('#nav-toggle')),
      toggle: visible(button) && [button.ariaExpanded, button.ariaLabel, button.getAttribute('aria-controls')],
      current: visible(current) && [current.innerText, getComputedStyle(current, '::before').width],
      count: visible(document.querySelector('#alert-count')),
      labels: [...aside.querySelectorAll('nav a:not([hidden])')].filter(a =>
        a.innerText && visible(a.querySelector('svg')) && a.scrollWidth <= a.clientWidth).length
    };
  })()`);
  const phone = expected === 390 || expected === 700;
  assert.deepEqual(result, {
    width: expected, overflow: false, menu: phone,
    toggle: !phone && [String(expected !== 88), expected === 88 ? 'Expand menu' : 'Collapse menu', 'main-navigation'],
    current: !phone && ['Overview', '3px'], count: true, labels: phone ? 0 : 8,
  });
}

test('labelled sidebar, automatic widths and remembered desktop choice', async (t) => {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage();
  // Observe the state as soon as the parser reaches the body, before the shell or deferred scripts.
  const observe = tab => tab.cdp('Page.addScriptToEvaluateOnNewDocument', { source: `
    const observer = new MutationObserver(() => {
      if (!document.body) return;
      window.initialNav = document.documentElement.dataset.nav;
      observer.disconnect();
    });
    observer.observe(document, { childList: true, subtree: true });
  ` });
  await observe(page);
  await page.goto(url);
  await page.wait(ready, 'sample overview');
  for (const scheme of ['light', 'dark']) {
    await page.scheme(scheme);
    assert.equal(await page.eval('document.documentElement.dataset.theme'), scheme);
    for (const h of [768, 900]) {
      for (const w of [390, 700, 701, 800, 900, 901, 1000, 1001, 1440]) {
        await page.size(w, h);
        await geometry(page, w <= 700 ? w : w <= 900 ? 88 : w <= 1000 ? 224 : 232);
      }
    }
  }

  await press(page, toggle);
  await geometry(page, 88);
  assert.equal(await page.eval('document.activeElement.id'), 'nav-collapse');
  await reload(page);
  assert.equal(await page.eval('window.initialNav'), 'rail');
  await geometry(page, 88);
  const other = await browser.newPage();
  await observe(other);
  await other.size(701, 768);
  await other.goto(url);
  await other.wait(ready, 'second tab');
  await press(other, toggle);
  await geometry(other, 224);
  await page.wait('!(' + rail + ')', 'expansion in the first tab', 3000);
  await reload(other);
  assert.equal(await other.eval('window.initialNav'), 'expanded');
  await geometry(other, 224);
  await page.cdp('Page.bringToFront');
  await press(page, toggle);
  await other.wait(rail, 'collapse in the second tab', 3000);
  await other.cdp('Page.bringToFront');
  await other.size(700, 768);
  await geometry(other, 700);
  await press(other, '#nav-toggle');
  assert.ok(await other.visible('#menu-account'));
  await escapeTo(other, '#nav-toggle');
  await other.size(901, 768);
  await geometry(other, 88);

  for (const [selector, panel] of [['#account', '#account-menu:popover-open'], ['#find-task', '#modal[open]'], ['#open-alerts', '#alerts-panel[open]']]) {
    await press(other, selector);
    assert.ok(await other.visible(panel), panel);
    await escapeTo(other, selector);
  }

  // 1440 x 768 at 200% zoom. Tab through the whole sidebar, including the footer.
  await other.cdp('Emulation.setDeviceMetricsOverride', { width: 720, height: 384, deviceScaleFactor: 2, mobile: false });
  await geometry(other, 88);
  await other.eval("document.querySelector('aside .brand').focus()");
  for (let i = 0; i < 10; i++) {
    await other.key('Tab', 9);
    assert.ok(await other.eval(`(() => {
      const el = document.activeElement, r = el.getBoundingClientRect();
      return el.closest('aside') && r.top >= 0 && r.bottom <= innerHeight;
    })()`), 'reachable item ' + i);
  }
  assert.ok(await other.eval("document.activeElement.matches('.sidebar-legal')"));
  await press(other, toggle);
  await geometry(other, 224);
  assert.equal(await other.eval('document.activeElement.id'), 'nav-collapse');
  // The rail is taller, so the button moves. It must stay in view.
  await press(other, toggle);
  await geometry(other, 88);
  assert.ok(await other.eval(`(() => {
    const r = document.activeElement.getBoundingClientRect();
    return document.activeElement.id === 'nav-collapse' && r.top >= 0 && r.bottom <= innerHeight;
  })()`), 'the button stays in view after collapsing in a low window');
});

test('blocked storage, tenant switch, long names and restricted roles', async (t) => {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage();
  const sample = readFileSync(new URL('../../static/sample.js', import.meta.url), 'utf8');
  await page.cdp('Page.addScriptToEvaluateOnNewDocument', { source: `
    Object.defineProperty(window, 'localStorage', { get() { throw new DOMException('Denied', 'SecurityError'); } });
    ${sample}
    const makeSample = Vernimp.sample;
    Vernimp.sample = now => {
      const data = makeSample(now);
      data.session.user.name = 'Operator'.repeat(16);
      Object.assign(data.session, { activeTenantId: 'n', tenantIds: ['n', 's'],
        tenants: [{ id: 'n', name: 'North'.repeat(20) }, { id: 's', name: 'South' }] });
      return data;
    };
  ` });
  await page.size(901, 768);
  await page.goto(url);
  await page.wait(ready, 'tenant overview');
  await geometry(page, 224);
  await press(page, toggle);
  await geometry(page, 88);
  await page.size(1001, 768);
  await geometry(page, 88);
  assert.deepEqual(await page.eval(`(() => {
    const name = document.querySelector('#tenant-context bdi');
    return {
      short: name.offsetHeight <= 2 * parseFloat(getComputedStyle(name).lineHeight) + 1,
      full: name.title,
      toggle: document.querySelector('#nav-collapse').getBoundingClientRect().bottom <= innerHeight,
    };
  })()`), { short: true, full: 'North'.repeat(20), toggle: true });
  await press(page, '#tenant-context button');
  assert.ok(await page.visible('#tenant-query'));
  await escapeTo(page, '#tenant-context button');
  await page.size(720, 160);
  await press(page, '#account');
  assert.ok(await page.eval(`(() => {
    const menu = document.querySelector('#account-menu');
    return menu.matches(':popover-open') && menu.scrollWidth <= menu.clientWidth && menu.getBoundingClientRect().right <= innerWidth && menu.getBoundingClientRect().bottom <= innerHeight;
  })()`));
  await escapeTo(page, '#account');
  await page.eval("location.hash = '#certificates'");
  await page.wait("document.querySelector('[data-section=certificates][aria-current]')", 'certificates');
  for (const [role, count, groups] of [['operator', 8, 3], ['viewer', 8, 3], ['scoped', 4, 2], ['requester', 1, 1]]) {
    await page.eval(`Vernimp.app.session.user.role = '${role}'; Vernimp.app.redraw()`);
    assert.deepEqual(await page.eval(`['#main-navigation a', '.nav-group'].map(selector =>
      [...document.querySelectorAll(selector)].filter(el => el.getClientRects().length).length)`), [count, groups], role);
  }
  // The sample transport stays in place. Enable the platform visibility checks for these sessions.
  await page.eval(`Vernimp.api.isSample = () => false;
    Vernimp.app.session.platformAdmin = true;
    Vernimp.app.redraw()`);
  const labels = "[...document.querySelectorAll('#main-navigation a:not([hidden])')].map(a => a.innerText)";
  assert.deepEqual(await page.eval(labels), ['Alerts', 'Requests']);
  await page.eval(`Vernimp.app.session.user.role = 'viewer';
    Vernimp.app.session.tenantDirectoryReadOnly = true;
    Vernimp.app.redraw()`);
  assert.deepEqual(await page.eval(labels), ['Certificates']);
  assert.equal(await page.visible('#find-task'), false);
});
