// Step the two-second interval by hand. A status read takes longer than one
// tick, including when a manual refresh overtakes the automatic read.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';

test('slow update reads survive automatic ticks and a manual refresh can still overtake them', async t => {
  const root = fileURLToPath(new URL('../../../', import.meta.url));
  const outDir = await mkdtemp(join(tmpdir(), 'vernimp-poll-'));
  let dev, browser;
  t.after(async () => {
    await browser?.close();
    await dev?.stop();
    if (dev && dev.child.exitCode === null && dev.child.signalCode === null)
      await once(dev.child, 'exit', { signal: AbortSignal.timeout(5000) });
    await rm(outDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  });
  dev = await startDevServer({ root, outDir, go: 'go' });
  browser = await launch({ spki: dev.info.tlsSpkiSha256, shots: outDir, profileRoot: outDir });
  const page = await browser.newPage();
  await page.cdp('Page.addScriptToEvaluateOnNewDocument', { source: `{
    const interval = window.setInterval;
    window.setInterval = (fn, delay, ...args) => {
      if (delay !== 2000) return interval(fn, delay, ...args);
      window.pollUpdates = fn;
    };
  }` });
  const free = { hold: { active: false, effects: [] }, state: 'Up to date', installedVersion: 'test', actions: [] };
  const busy = expiring => ({ ...free, state: 'Installing', hold: { active: true, effects: ['renewals'],
    localWarnings: { expiring, liveExpiring: 0, liveStale: 0, windowExpiry: 0, windowInvalid: 0 } } });
  const fixtures = {
    health: { status: 'ok' }, session: { user: { id: 'reader', role: 'viewer', name: 'Viewer' }, serverTime: '2026-12-11T09:00:00Z' },
    updates: busy(8), 'team-access': { teams: [] }, alerts: { alerts: [] },
  };
  await page.rules([...Object.entries(fixtures).map(([name, body]) => ({
    match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/' + name,
    fulfill: { body },
  })), { match: () => true, fulfill: { code: 403, text: 'Unavailable' } }]);
  await page.goto(dev.info.url + '/?fixture=slow#settings/updates');
  await page.wait("document.querySelector('#update-banner')?.innerText.includes('8 open')", 'initial hold', 5000);
  await page.eval(`(() => {
    const call = Vernimp.api.call;
    window.pending = [];
    Vernimp.api.call = (op, ...args) => op === 'updates'
      ? new Promise((resolve, reject) => pending.push({ resolve, reject })) : call(op, ...args);
  })()`);
  const twoTicks = () => page.eval('pollUpdates(); pollUpdates(); pending.length');
  assert.equal(await twoTicks(), 1);
  await page.eval('pending.shift().reject({ status: 502 })');
  await page.wait("document.querySelector('#stale-banner')", 'slow failure reported', 3000);
  assert.equal(await twoTicks(), 1);
  await page.eval(`pending.shift().resolve(${JSON.stringify(busy(3))})`);
  await page.wait("document.querySelector('#update-banner')?.innerText.includes('3 open')", 'slow recovery', 3000);
  assert.equal(await page.exists('#stale-banner'), false);

  assert.equal(await twoTicks(), 1);
  await page.eval('window.manual = Vernimp.app.reload(); pollUpdates()');
  assert.equal(await page.eval('pending.length'), 2);
  await page.eval('pending.shift().reject({ status: 502 })');
  assert.equal(await twoTicks(), 1, 'completion of old read must not release newer read');
  assert.equal(await page.exists('#stale-banner'), false);
  await page.eval(`pending.shift().resolve(${JSON.stringify(free)}); window.manual`);
  assert.equal(await page.exists('#update-banner, #update-local-warnings, #stale-banner'), false);
  assert.ok(page.requests.every(r => r.method === 'GET'));
  assert.deepEqual(page.problems, []);
});
