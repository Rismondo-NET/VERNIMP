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

test('change a port, move one consumer and correct names without an order', async () => {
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
    const { id: caProfileId } = await request('ca-profiles', { ...lab, name: 'Lab CA', ...s.ca });
    const { id: nextCA } = await request('ca-profiles', { ...lab, name: 'Second lab CA', ...s.ca });
    const { id: dnsProfileId } = await request('dns-profiles', { ...lab, name: 'Lab DNS', provider: s.dnsProviderId, zones: [s.zone],
      credential: { management_url: s.dns.managementUrl, dns_address: s.dns.dnsAddress } });
    const { id: cert } = await request('certificates', { name: 'Original names', caProfileId, dnsProfileId, names: ['before.example.test'] });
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
    await page.check(field('allowLoopback'));
    await page.click('[data-manual-trust]');
    await page.fill(field('pins'), s.device.pin);
    await page.fill(field('token'), randomUUID());
    await page.fill(field('port'), String(s.device.port));
    for (const key of ['token', 'pins']) assert.ok(await page.eval(`document.querySelector('${field(key)}').value === ''`));
    await page.click('[data-manual-trust]');
    await page.click('[data-inspect-certificate]');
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
    await page.size(390, 844);
    await page.eval(`location.hash = '#certificates/${cert}'`);
    await wait('[data-action=change-certificate-names]');
    await page.click('[data-action=change-certificate-names]');
    await wait('#change-names');
    assert.equal(await page.eval("document.querySelector('#change-names-caProfileId').value"), caProfileId);
    assert.equal(await page.eval("document.querySelector('#change-names-keyPolicy').value"), 'rsa-3072');
    assert.equal(await page.eval("document.querySelector('#change-names-names').value"), 'before.example.test');
    await page.fill('#change-names-names', 'missing-dot');
    await page.click('#change-names-submit');
    assert.match(await page.text('#change-names-names-error'), /not a DNS name/);
    assert.equal(page.requests.some(r => r.url.endsWith('/revisions/preview')), false);
    assert.equal(await page.eval("document.querySelector('#change-names-name').value"), 'Original names replacement');
    assert.ok(await page.eval("document.querySelector('#modal').scrollWidth <= document.querySelector('#modal').clientWidth"));
    await page.fill('#change-names-names', 'after.example.test');
    await page.click('#change-names-submit');
    await wait('#revision-review');
    assert.match(await page.text('#revision-review'), /before\.example\.test → after\.example\.test/);
    assert.equal(await page.eval("document.querySelector('#modal').scrollWidth <= document.querySelector('#modal').clientWidth"), true);
    assert.equal(page.requests.some(r => r.url.endsWith('/revisions')), false);
    await page.click('#revision-review-cancel');
    await wait('#change-names');
    assert.equal(await page.eval("document.querySelector('#change-names-names').value"), 'after.example.test');
    await page.fill('#change-names-caProfileId', nextCA);
    await page.wait("document.querySelector('#change-names-keyPolicy option[value=rsa-4096]')", 'destination template loaded', 5000);
    await page.fill('#change-names-keyPolicy', 'ecdsa-p256');
    await page.fill('#change-names-renewBeforeDays', '14');
    await page.click('#change-names-submit');
    await wait('#revision-review');
    assert.match(await page.text('#revision-review'), /14 days before expiry/);
    assert.match(await page.text('#revision-review'), /Second lab CA/);
    await page.click('#revision-review-submit');
    await page.wait(`location.hash.startsWith('#certificates/') && location.hash !== '#certificates/${cert}'`, 'replacement detail', 8000);
    const fresh = await request((await page.eval('location.hash')).slice(1));
    assert.equal(fresh.paused, true);
    assert.equal(fresh.renewBeforeDays, 14);
    assert.equal(fresh.caProfileId, nextCA);
    assert.equal(fresh.keyPolicy, 'ecdsa-p256');
    assert.equal(fresh.revisionLinks[0].id, cert);
    assert.equal(fresh.revisionLinks[0].original, true);
    assert.equal((await request('certificates/' + cert)).revisionLinks[0].id, fresh.id);
    assert.deepEqual(fresh.names, ['after.example.test']);
    assert.deepEqual((await request('certificates/' + cert)).names, ['before.example.test']);
    // Model promotion in the editor only. Both real profiles remain loopback lab doubles.
    await wait(`[data-action=change-certificate-names][data-id="${fresh.id}"]`);
    await page.rules([
      { match: (url, method) => method === 'GET' && url.endsWith('/ca-profiles'), fulfill: { body: { caProfiles: [
        { id: nextCA, name: fresh.caProfile, source: 'acme', environment: 'staging' },
        { id: caProfileId, name: 'Production example', source: 'acme', environment: 'production' },
      ] } } },
      { match: (url, method) => method === 'POST' && url.endsWith('/revisions/preview'), fulfill: { body: {
        issuer: 'Production example', issuerEnvironment: 'production', previousIssuerEnvironment: 'staging',
        environment: 'production', names: fresh.names, bindings: [{ id: 'example', consumer: 'Test service',
          environment: 'staging', kind: 'test', production: true, uncovered: ['missing.example.test'] }],
      } } },
    ]);
    await page.click('[data-action=change-certificate-names]');
    await wait('#change-names');
    assert.match(await page.text('#change-names'), /Moving to production/);
    await page.fill('#change-names-caProfileId', caProfileId);
    await page.wait("document.querySelector('#change-names-keyPolicy option[value=rsa-4096]')", 'promotion templates', 5000);
    assert.equal(await page.eval("document.querySelector('#change-names-environment').value"), 'production');
    await page.click('#change-names-submit');
    await wait('#revision-review');
    const review = await page.text('#revision-review');
    assert.match(review, /Moving from staging to production/);
    assert.match(review, /missing\.example\.test/);
    assert.match(review, /new pairing needs approval/);
    assert.equal(page.requests.filter(r => r.url.endsWith('/revisions')).length, 1);
    assert.ok(!page.requests.some(r => r.method === 'POST' && /\/(issue|force-renew|bindings|deploy)$/.test(r.url)));
    assert.deepEqual(page.external(), []);
    assert.deepEqual(page.problems, []);
  } finally {
    await browser?.close();
    await dev?.stop();
    rmSync(outDir, { recursive: true, force: true, maxRetries: 5 });
  }
});
