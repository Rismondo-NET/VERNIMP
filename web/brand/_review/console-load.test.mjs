import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';

const missing = (file) => ({ match: (url) => new URL(url).pathname === '/' + file, fail: true });

test('retry keeps the setup link when a view fails to load', () => runConsoleWalk('console retry', async ({ page, dev, capture }) => {
  const { url, bootstrapToken } = dev.info;
  await page.rules([missing('views-certificates.js')], { scripts: true });
  await page.goto(url + '/?retry#setup=' + bootstrapToken);
  await page.wait("document.querySelector('#load-error button')?.checkVisibility()", 'Try again', 3000);
  assert.ok(await page.eval('location.hash') === '#setup=' + bootstrapToken);
  assert.ok(!(await page.text('body')).includes(bootstrapToken));
  assert.ok(!JSON.stringify(page.requests).includes(bootstrapToken));
  if (capture) for (const width of [1280, 390]) {
    await page.size(width, 900);
    for (const scheme of ['light', 'dark']) {
      await page.scheme(scheme);
      await page.shot(`load-error-${scheme}-${width}`, { viewport: true });
    }
  }
  await page.rules([]);
  await page.clickText('Try again', '#load-error');
  await page.wait("document.querySelector('#bootstrap-form-username')?.checkVisibility()", 'administrator form');
  assert.ok(await page.eval("document.querySelector('#bootstrap-form-token').value") === bootstrapToken);
  assert.ok(await page.eval("location.search === '?retry' && !location.hash"));
}));

test('either end of the script list can fail and the wait names the file', () => runConsoleWalk('console diagnostics', async ({ page, dev }) => {
  await page.cdp('Network.setCacheDisabled', { cacheDisabled: true });
  for (const file of ['app.js', 'theme.js']) {
    await page.rules([missing(file)], { scripts: true });
    await page.goto(dev.info.url + '/?file=' + file + '#setup=private');
    await page.wait("document.querySelector('#load-error button')?.checkVisibility()", 'Try again', 3000);
    await assert.rejects(page.wait('false', 'console', 1), ({ message }) =>
      message.includes('failed files: /' + file) && !/private|setup=|file=|https:/.test(message));
  }
}));

test('the console reports a startup that never ran even when every file arrived', () => runConsoleWalk('console startup', async ({ page, dev }) => {
  // Leave the scripts intact but skip the startup listener registered by app.js.
  await page.cdp('Page.addScriptToEvaluateOnNewDocument', { source: `
    const listen = document.addEventListener;
    document.addEventListener = function (type, ...args) {
      if (type === 'DOMContentLoaded' && document.currentScript?.src.endsWith('/app.js')) return;
      return listen.call(this, type, ...args);
    };
  ` });
  await page.goto(dev.info.url);
  assert.ok(await page.eval("window.Vernimp?.app && document.querySelector('#load-error button').checkVisibility()"));
}));

test('errors from an unrelated script do not block startup', () => runConsoleWalk('foreign script', async ({ page, dev }) => {
  await page.cdp('Page.addScriptToEvaluateOnNewDocument', { source: `
    document.addEventListener('DOMContentLoaded', () => {
      const other = document.createElement('script');
      other.type = 'text/plain';
      other.src = '/unrelated.js';
      document.head.append(other);
      other.dispatchEvent(new Event('error'));
      window.dispatchEvent(new ErrorEvent('error', { filename: other.src }));
    });
  ` });
  await page.goto(dev.info.url);
  assert.ok(await page.eval("Vernimp.app.started && document.querySelector('#load-error').hidden"));
}));

test('the first Tab reaches Try again when startup fails', () => runConsoleWalk('retry keyboard', async ({ page, dev }) => {
  await page.rules([missing('app.js')], { scripts: true });
  await page.goto(dev.info.url + '/#setup=private');
  await page.key('Tab', 9);
  assert.ok(await page.eval("document.activeElement === document.querySelector('#load-error button')"));
}));

test('a startup exception leaves the setup link available for retry', () => runConsoleWalk('startup exception', async ({ page, dev }) => {
  const { identifier } = await page.cdp('Page.addScriptToEvaluateOnNewDocument', { source: `
    const matches = Element.prototype.matches;
    Element.prototype.matches = function (selector) {
      if (selector === ':popover-open') throw new Error('Unsupported popover selector');
      return matches.call(this, selector);
    };
  ` });
  await page.goto(dev.info.url + '/#setup=' + dev.info.bootstrapToken);
  assert.ok(await page.eval("document.querySelector('#load-error button').checkVisibility()"));
  assert.ok(await page.eval('location.hash') === '#setup=' + dev.info.bootstrapToken);
  assert.equal(page.problems.length, 1);
  assert.match(page.problems[0], /Unsupported popover selector/);
  page.problems.length = 0;
  await page.cdp('Page.removeScriptToEvaluateOnNewDocument', { identifier });
  await page.clickText('Try again', '#load-error');
  await page.wait("document.querySelector('#bootstrap-form-username')?.checkVisibility()", 'administrator form');
  assert.ok(await page.eval("document.querySelector('#bootstrap-form-token').value") === dev.info.bootstrapToken);
}));
