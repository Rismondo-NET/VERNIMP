import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';

const missing = (file) => ({ match: (url) => new URL(url).pathname === '/' + file, fail: true });

test('every script of the console carries the mark that the load check needs', () => {
  const page = readFileSync(new URL('../../static/index.html', import.meta.url), 'utf8');
  const scripts = page.match(/<script\b[^>]*>/g);
  assert.ok(scripts.length > 70);
  assert.deepEqual(scripts.filter((tag) => !/ data-console>$/.test(tag)), []);
});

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

test('without the cause labels nothing opens, because they say what may be retried', () => runConsoleWalk('cause labels', async ({ page, dev }) => {
  const failures = { missing: missing('cause-labels.js'), broken: { match: (url) => new URL(url).pathname === '/cause-labels.js', fulfill: { text: 'throw new Error("broken");' } } };
  for (const [name, rule] of Object.entries(failures)) {
    await page.rules([rule], { scripts: true });
    await page.goto(dev.info.url + '/?labels=' + name);
    await page.wait("document.querySelector('#load-error button')?.checkVisibility()", 'Try again, ' + name, 3000);
    page.problems.length = 0;
  }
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
    new MutationObserver((_, observer) => {
      if (!document.body) return;
      observer.disconnect();
      const other = document.createElement('script');
      other.type = 'text/plain';
      other.src = 'unrelated.js';
      other.defer = true;
      other.async = false;
      document.head.append(other);
      other.dispatchEvent(new Event('error'));
      window.dispatchEvent(new ErrorEvent('error', { filename: other.src }));
      window.foreignScriptFailed = document.readyState;
    }).observe(document, { childList: true, subtree: true });
  ` });
  await page.goto(dev.info.url);
  assert.ok(await page.eval("window.foreignScriptFailed") === 'loading');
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

test('an exception while the first page is drawn offers to try again with the setup link', () => runConsoleWalk('first page exception', async ({ page, dev }) => {
  const { url, bootstrapToken } = dev.info;
  // The file arrives without its content, so no script error event says that something is missing.
  await page.rules([{ match: (address) => new URL(address).pathname === '/views-trust.js', fulfill: { text: '' } }], { scripts: true });
  await page.goto(url + '/?first#setup=older');
  await page.wait("document.querySelector('#load-error button').checkVisibility()", 'Try again', 5000);
  assert.ok(await page.eval("document.querySelector('#gate').hidden && document.querySelector('#shell').hidden"));
  assert.ok(await page.eval('location.hash') === '#setup=older');
  // Another link, opened in the same tab, has to wait for the next try as well.
  await page.eval("new Promise((done) => { addEventListener('hashchange', () => setTimeout(done)); location.hash = 'setup=" + bootstrapToken + "'; })");
  assert.ok(await page.eval('location.hash') === '#setup=' + bootstrapToken);
  assert.ok(!JSON.stringify([page.requests, page.problems]).includes(bootstrapToken));
  assert.equal(page.problems.length, 1);
  page.problems.length = 0;
  await page.rules([]);
  await page.clickText('Try again', '#load-error');
  await page.wait("document.querySelector('#bootstrap-form-username')?.checkVisibility()", 'administrator form');
  assert.ok(await page.eval("document.querySelector('#bootstrap-form-token').value") === bootstrapToken);
  assert.ok(await page.eval("location.search === '?first' && !location.hash"));
}));

test('the skip link cannot replace the setup link while a script is still loading', () => runConsoleWalk('slow script', async ({ page, dev }) => {
  const { url, bootstrapToken } = dev.info;
  let release;
  const held = new Promise((resolve) => { release = resolve; });
  await page.rules([{ match: (address) => new URL(address).pathname === '/views-certificates.js', holdRequest: held }], { scripts: true });
  const opened = page.goto(url + '/?slow#setup=' + bootstrapToken);
  try {
    await page.wait("location.search === '?slow' && document.querySelector('.skip') && document.readyState !== 'complete'", 'the page before its scripts', 5000);
    await page.key('Tab', 9);
    await page.key('Enter', 13);
    assert.ok(await page.eval('location.hash') === '#setup=' + bootstrapToken);
    assert.ok(await page.eval("!window.Vernimp?.app?.started && !document.activeElement.matches('.skip')"));
  } finally {
    release();
    await opened;
  }
  await page.wait("document.querySelector('#bootstrap-form-username')?.checkVisibility()", 'administrator form');
  assert.ok(await page.eval("document.querySelector('#bootstrap-form-token').value") === bootstrapToken);
  assert.ok(await page.eval("!document.querySelector('.skip').hidden"));
}));
