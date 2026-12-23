// Real console, API and TLS trust dialog on the loopback lab doubles only.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';

test('change a port and move one system', async () => {
  const root = fileURLToPath(new URL('../../../', import.meta.url));
  const outDir = mkdtempSync(join(tmpdir(), 'vernimp-replacements-'));
  let dev, browser;
  try {
    dev = await startDevServer({ root, outDir, go: 'go' });
    const s = dev.info;
    const client = dev.client();
    const request = async (path, body) => {
      const { status, body: result } = await client.call(body ? 'POST' : 'GET', '/api/v1/' + path, body);
      assert.ok(status < 300, `${path} returned ${status}`);
      return result;
    };
    const user = { username: 'admin', password: randomUUID() };
    await request('bootstrap', { ...user, token: s.bootstrapToken });
    await request('session', user);
    const lab = { environment: 'lab', allowLoopback: true };
    const adapter = s.adapterType;
    const { id: connectionProfileId } = await request('connection-profiles', { ...lab, adapter, name: 'Original connection',
      host: s.device.host, port: 2, pins: [s.device.pin], token: randomUUID() });
    const { id: consumer } = await request('consumers', { name: 'Move this', connectionProfileId, adapter });
    const { id: other } = await request('consumers', { name: 'Keep this', connectionProfileId, adapter });
    browser = await launch({ spki: s.tlsSpkiSha256, shots: outDir });
    const page = await browser.newPage();
    const wait = (selector) => page.wait(`document.querySelector(${JSON.stringify(selector)})`, selector, 8000);
    await page.goto(s.url);
    await wait('#signin-username');
    await page.fill('#signin-username', user.username);
    await page.fill('#signin-password', user.password);
    await page.click('#sign-in-submit');
    await wait('#shell:not([hidden]) #main h1');
    await page.eval(`location.hash = '#consumers/${consumer}'`);
    await wait('[data-action=change-management-address]');
    await page.click('[data-action=change-management-address]');
    const field = (name) => `#change-address-${name}`;
    await wait(field('host'));
    for (const key of ['token', 'pins', 'trustedRootsPem']) assert.ok(await page.eval(`document.querySelector('${field(key)}').value === ''`));
    await page.fill(field('host'), s.device.host);
    await page.check(field('allowLoopback'));
    await wait('[data-manual-trust]');
    await page.click('[data-manual-trust]');
    await page.fill(field('pins'), s.device.pin);
    await page.fill(field('token'), randomUUID());
    await page.fill(field('port'), String(s.device.port));
    for (const key of ['token', 'pins']) assert.ok(await page.eval(`document.querySelector('${field(key)}').value === ''`));
    await page.click('[data-manual-trust]');
    await wait('[data-approve-key]');
    await page.check('[data-approve-key]');
    await page.fill(field('token'), s.device.token);
    await page.click(field('submit'));
    await wait('#move-consumer');
    const next = await page.eval("document.querySelector('#move-consumer-connectionProfileId').value");
    assert.ok(next && next !== connectionProfileId);
    assert.equal((await request('consumers/' + consumer)).connectionProfileId, connectionProfileId);
    await page.click('#move-consumer-submit');
    await page.wait("!document.querySelector('#modal[open]')", 'move was saved', 8000);
    assert.equal((await request('consumers/' + consumer)).connectionProfileId, next);
    assert.equal((await request('consumers/' + other)).connectionProfileId, connectionProfileId);
    assert.deepEqual(page.external(), []);
    assert.deepEqual(page.problems, []);
  } finally {
    await browser?.close();
    await dev?.stop();
    rmSync(outDir, { recursive: true, force: true, maxRetries: 5 });
  }
});
