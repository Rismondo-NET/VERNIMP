// An exchanged device, from the message on the page of its system to the certificate seen live. Real console and API
// on the loopback lab doubles only. VERNIMP_REPLACE_SHOTS keeps the pictures.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { connect, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch, sleep } from './browser.mjs';
import { startDevServer } from './devserver.mjs';
import { CONTRAST, OVERFLOW } from './layout-audit.mjs';

// A name as long as people give one: it must not break a dialog.
const CONNECTION = 'Edge firewall of the northern branch office second rack';

test('an exchanged device is connected in place, and the same device gets a new address', async () => {
  const root = fileURLToPath(new URL('../../../', import.meta.url));
  const outDir = mkdtempSync(join(tmpdir(), 'vernimp-replace-device-'));
  let dev, browser, relay;
  try {
    dev = await startDevServer({ root, outDir, go: 'go' });
    const s = dev.info;
    const client = dev.client();
    const request = async (path, body) => {
      const { status, body: result } = await client.call(body ? 'POST' : 'GET', '/api/v1/' + path, body);
      assert.ok(status < 300, `${path} returned ${status}: ${JSON.stringify(result)}`);
      return result;
    };
    const until = async (what, probe, limit = 60000) => {
      for (const end = Date.now() + limit; Date.now() < end; await sleep(250)) { const got = await probe(); if (got) return got; }
      assert.fail(`waited for ${what}`);
    };
    const user = { username: 'admin', password: randomUUID() };
    await request('bootstrap', { ...user, token: s.bootstrapToken });
    await request('session', user);
    const lab = { environment: 'lab', allowLoopback: true };
    const adapter = s.adapterType;
    const { id: caProfileId } = await request('ca-profiles', { ...lab, name: 'Lab CA', ...s.ca });
    const { id: dnsProfileId } = await request('dns-profiles', { ...lab, name: 'Lab DNS', provider: s.dnsProviderId, zones: [s.zone],
      credential: { management_url: s.dns.managementUrl, dns_address: s.dns.dnsAddress } });
    const names = [`fw.${s.zone}`];
    const { id: certificateId } = await request('certificates', { name: 'Edge certificate', caProfileId, dnsProfileId, names });
    const { id: connection } = await request('connection-profiles', { ...lab, adapter, name: CONNECTION, host: s.device.host, port: s.device.port, pins: [s.device.pin], token: s.device.token });
    const { id: consumer } = await request('consumers', { name: 'Edge firewall', connectionProfileId: connection, adapter });
    const bind = async (kind, params, endpoints, firstDelivery) => {
      const objects = [{ type: 'certificate', id: certificateId }, { type: 'consumer', id: consumer }, { type: 'binding_place', id: `${kind} ${JSON.stringify(params)}` }];
      await request('approvals', { kind: 'single_use', action: 'pair', objects, reason: 'test', password: user.password });
      return request(`consumers/${consumer}/bindings`, { certificateId, kind, params, endpoints, firstDelivery });
    };
    await bind('system.global/admin-server-cert', {}, [{ host: s.device.host, port: s.device.servicePort, sni: names[0] }], 'automatic');
    await bind('user.saml/cert', { entry: 'branch-idp' }, [], 'hold');
    await request(`certificates/${certificateId}/issue`, {});
    const deliveries = async () => (await request('deployments')).deployments;
    const first = await until('the first delivery', async () => (await deliveries()).find((d) => d.state === 'succeeded'));

    // The unit is exchanged. The next contact finds the other one.
    await dev.control('POST', '/scenario/other-device');
    await client.call('POST', `/api/v1/connection-profiles/${connection}/test-connection`, {});
    const profile = async () => (await request('connection-profiles')).connectionProfiles.find((p) => p.id === connection);
    await client.call('POST', `/api/v1/consumers/${consumer}/deploy`, { bindingId: first.bindings[0].bindingId, versionNumber: 1 });
    await until('the message', async () => (await profile()).anotherDeviceAnswers);
    await bind('user.setting/auth-cert', {}, [], 'hold');
    const recorded = (await profile()).deviceIdentity.split(':').pop();

    const keep = process.env.VERNIMP_REPLACE_SHOTS;
    browser = await launch({ spki: s.tlsSpkiSha256, shots: keep || outDir });
    const page = await browser.newPage();
    const look = async (name) => {
      for (const [width, height] of [[1280, 900], [640, 450], [390, 844]]) { // 640: the wide window at 200%
        await page.size(width, height);
        for (const scheme of ['light', 'dark']) {
          await page.scheme(scheme);
          assert.deepEqual((await page.eval(CONTRAST)).bad, [], `${name}, ${scheme}, ${width}: contrast`);
          if (keep && width !== 640) await page.shot(`${name}-${width}-${scheme}`, { viewport: true });
        }
        const o = await page.eval(OVERFLOW);
        assert.ok(o.scroll <= 0, `${name} at ${width}: ${JSON.stringify(o)}`);
        assert.ok(await page.eval("(() => { const m = document.querySelector('#modal'); return !m.open || m.scrollWidth <= m.clientWidth; })()"), `${name} at ${width}: the dialog scrolls sideways`);
      }
      await page.size(1280, 900);
      await page.scheme('light');
    };
    const wait = (selector) => page.wait(`document.querySelector(${JSON.stringify(selector)})`, selector, 15000);
    const checkDevice = async () => {
      await wait('#change-device-token');
      assert.equal(await page.eval("document.querySelector('#change-device-allowLoopback').getClientRects().length"), 0, 'the lab setting is no part of this change');
      if (await page.exists('#change-device [data-approve-key]')) assert.equal(await page.eval("document.querySelector('#change-device [data-approve-key]').checked"), false);
      await wait('#change-device [data-approve-key]');
      assert.equal(await page.eval("document.querySelector('#change-device-token').value"), '', 'the stored credential is never proposed');
    };
    const confirm = async () => {
      await page.wait("document.querySelector('#action-submit') && !document.querySelector('#action-submit').disabled", 'the comparison', 15000);
      return page.text('#modal');
    };
    await page.goto(s.url);
    await wait('#signin-username');
    await page.fill('#signin-username', user.username);
    await page.fill('#signin-password', user.password);
    await page.click('#sign-in-submit');
    await wait('#shell:not([hidden]) #main h1');
    await page.eval(`location.hash = '#consumers/${consumer}'`);
    await wait('#main .primary[data-action=change-management-address]');
    await look('1-message');
    assert.equal(await page.eval("document.querySelectorAll('#main .primary[data-action=change-management-address]').length"), 1);
    assert.match(await page.text('#main .primary[data-action=change-management-address]'), /This is the replacement…/);

    await page.click('#main .primary[data-action=change-management-address]');
    await checkDevice();
    assert.equal(await page.eval("document.querySelector('#change-device-host').value"), s.device.host);
    await page.check('#change-device [data-approve-key]');
    await page.fill('#change-device-token', s.device.token);
    await look('2-new-device');
    // A device that asks to wait: the form says until when, and the check can be repeated there.
    await page.eval(`(() => { const api = Vernimp.api, call = api.call;
      api.call = async (name, ...rest) => { if (name !== 'replaceDevice') return call(name, ...rest);
        api.call = call; throw new api.ApiError('the device asked VERNIMP to wait.', { status: 409, cause: { code: 'device_rate_limited', evidence: { retryAt: '2031-05-06T10:20:00Z' } } }); }; })()`);
    await page.click('#change-device-submit');
    await page.wait("/asked VERNIMP to wait\\. Check it again after .*2031/.test(document.querySelector('#modal').textContent)", 'the time to check again', 15000);
    await page.fill('#change-device-token', s.device.token);
    await page.click('#change-device-submit');
    let words = await confirm();
    const other = await page.eval("document.querySelectorAll('.cause-compare li')[1].querySelector('code').textContent");
    assert.notEqual(other, recorded);
    for (const part of [recorded, other, 'Not on the new device', 'branch-idp', `replace with ${other}`, 'this certificate fingerprint', 'proves nothing', 'Standing approvals stay valid',
      '2 of 3 places wait for you.', 'Saved without delivery', 'The other place gets the newest certificate', 'Without one, this confirmation covers the first delivery']) assert.ok(words.includes(part), `the comparison names ${part}: ${words}`);
    assert.doesNotMatch(words, /24 hours/);
    assert.equal(await page.eval("document.querySelectorAll('#modal [data-action=copy-value]').length"), 1, 'the fingerprint can be copied');
    assert.equal((await profile()).deviceIdentity.split(':').pop(), recorded, 'the check changed nothing');
    await look('3-compare');
    await page.size(390, 844);
    assert.deepEqual(await page.eval(`[...document.querySelectorAll('#modal :is(button, summary)')].map((e) => [e.textContent.trim() || e.ariaLabel, e.getBoundingClientRect()])
      .filter(([, box]) => box.height > 0 && (box.height < 43.5 || box.width < 43.5)).map(([name, box]) => name + ' ' + box.width + 'x' + box.height)`), [], 'every control can be touched');
    await page.size(1280, 900);

    // Somebody else changed the connection after the check: nothing is approved or sent, and the check starts again.
    await page.eval(`(() => { const api = Vernimp.api, call = api.call; window.realCall = call;
      api.call = async (name, ...rest) => { const out = await call(name, ...rest);
        if (name === 'connectionProfiles') out.connectionProfiles.forEach((p) => { p.host = '192.0.2.9'; });
        return out; }; })()`);
    assert.equal(await page.exists('#approval-password'), false, 'the sign-in of a moment ago covers it');
    await page.click('#action-submit');
    await wait('#action-again');
    assert.match(await page.text('#modal'), /was changed after this check/);
    assert.equal((await request('approvals')).approvals.filter((a) => a.action === 'device_replace').length, 0, 'no approval was given');
    // The answer to the confirmation is lost. The page reads what is true instead of guessing.
    await page.eval(`(() => { const api = Vernimp.api, call = window.realCall;
      api.call = async (name, options) => { const out = await call(name, options);
        if (name === 'replaceDevice' && options.body.device) { api.call = call; throw new api.ApiError('No answer', { unreachable: true }); }
        return out; }; })()`);
    await page.click('#action-again');
    await checkDevice();
    await page.check('#change-device [data-approve-key]');
    await page.fill('#change-device-token', s.device.token);
    await page.click('#change-device-submit');
    await confirm();
    assert.equal(await page.exists('#approval-password'), false, 'the sign-in of a moment ago covers it');
    await page.click('#action-submit');
    await page.wait("!document.querySelector('#modal').open", 'the replacement', 15000);
    await page.wait(`document.body.textContent.includes(${JSON.stringify(`${CONNECTION} now uses ${other}.`)})`, 'what is true after the lost answer', 15000);
    assert.equal((await profile()).deviceIdentity.split(':').pop(), other);
    // VERNIMP delivers by itself: the page says so and has no main button for it. That lasts only a moment, so a slow
    // computer can miss it and see the delivery already done. Where it is seen, it stands still for the pictures.
    const seen = await page.wait(`(() => { const text = document.querySelector('#main').innerText;
      if (!/answers as another device/.test(text) && /Right certificate/.test(text)) return 'done';
      if (!/The delivery starts by itself in a moment/.test(text)) return false;
      const api = Vernimp.api, call = window.realCall = api.call; window.held = [];
      api.call = (...request) => new Promise((done) => window.held.push(() => done(call(...request)))); return 'soon'; })()`, 'the page with the new device', 30000);
    if (seen === 'soon') {
      assert.equal(await page.eval("document.querySelectorAll('#main .primary').length"), 0, 'nothing is asked for');
      await look('4-connected');
      await page.eval('Vernimp.api.call = window.realCall; window.held.forEach((go) => go()); Vernimp.app.reload()');
    }
    const next = await until('the delivery to the new device', async () => (await deliveries()).find((d) => d.id !== first.id && d.state === 'succeeded'));
    assert.equal(next.bindings.length, 1);
    await page.wait("!/answers as another device/.test(document.querySelector('#main').textContent) && /Right certificate/.test(document.querySelector('#main').textContent)", 'the certificate seen live, without a reload by the person', 30000);
    await look('5-seen-live');
    await page.eval(`location.hash = '#deployments/${first.id}'`);
    await page.wait("/The device was replaced/.test(document.querySelector('#main').textContent)", 'the history of the old delivery', 15000);
    await look('6-old-delivery');

    // The same device at a new address is recognised, and the lab asks for no approval.
    relay = createServer((from) => {
      const to = connect(s.device.port, s.device.host);
      for (const [a, b] of [[from, to], [to, from]]) a.on('error', () => b.destroy()).pipe(b);
    });
    await new Promise((resolve) => relay.listen(0, '127.0.0.1', resolve));
    const { port } = relay.address();
    await page.eval(`location.hash = '#consumers/${consumer}'`);
    await wait('[data-action=change-management-address]');
    await page.eval("document.querySelector('[data-action=change-management-address]').click()");
    await wait('#change-device-token');
    await page.eval("document.querySelector('#change-device-port').closest('details').open = true");
    await page.fill('#change-device-port', String(port));
    await page.eval("document.querySelector('#change-device-port').dispatchEvent(new Event('change', { bubbles: true }))");
    await page.wait("document.querySelector('#change-device [data-approve-key]')", 'the certificate at the new address', 15000);
    await page.check('#change-device [data-approve-key]');
    await page.fill('#change-device-token', s.device.token);
    await page.click('#change-device-submit');
    words = await confirm();
    assert.match(words, /This is the same device at a new address/);
    assert.doesNotMatch(words, /Approval needed|end\. Standing/);
    await look('7-same-device');
    await page.click('#action-submit');
    await page.wait("!document.querySelector('#modal').open", 'the new address', 15000);
    assert.equal((await profile()).port, port);
    assert.equal((await deliveries()).filter((d) => d.state === 'succeeded').length, 2, 'nothing is delivered again');
    assert.deepEqual(page.external(), []);
    assert.deepEqual(page.problems, []);
    assert.ok(!page.requests.some((r) => r.url.includes(s.device.token)));
  } finally {
    await browser?.close();
    relay?.close();
    await dev?.stop();
    rmSync(outDir, { recursive: true, force: true, maxRetries: 5 });
  }
});
