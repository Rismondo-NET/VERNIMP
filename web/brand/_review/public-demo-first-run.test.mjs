// Rehearse the documented first delivery against the real console and the devserver's TLS double.
// Loopback belongs to Lab. The guide recommends Staging for private networks.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { firstRun } from './public-demo-daemon.mjs';
import { CONTRAST } from './layout-audit.mjs';

test('from the setup link to a live certificate, with no second order on delivery', () => firstRun(async ({ page, url, bootstrapToken, device, capture }) => {
  const { fill, click, clickText, wait, text } = page;
  const shown = (selector) => wait(`document.querySelector('${selector}')?.checkVisibility()`, selector, 12000);
  const looks = async (name) => {
    for (const width of [390, 800, 1280]) {
      await page.size(width, 900);
      for (const scheme of ['dark', 'light']) {
        await page.scheme(scheme);
        assert.equal(await page.eval('document.documentElement.scrollWidth <= innerWidth'), true, name);
        assert.deepEqual((await page.eval(CONTRAST)).bad, [], name);
        if (capture) await page.shot(`first-live-${name}-${scheme}-${width}`);
      }
    }
  };
  await page.goto(url + '/#setup=' + bootstrapToken);
  await shown('#bootstrap-form-username');
  assert.equal(await page.eval('location.hash'), '');
  await fill('#bootstrap-form-username', 'first.admin');
  const password = crypto.randomUUID();
  for (const field of ['password', 'repeat']) await fill('#bootstrap-form-' + field, 'short');
  await click('#bootstrap-form-submit');
  assert.match(await text('#bootstrap-form-password-error'), /12/);
  assert.equal(await page.eval('document.querySelector("#bootstrap-form-username").value'), 'first.admin');
  for (const field of ['password', 'repeat']) await fill('#bootstrap-form-' + field, password);
  await click('#bootstrap-form-submit');
  await shown('[data-action=setup-backup]');
  assert.equal(await page.eval('document.activeElement.id'), 'main');
  await page.rules([{ match: (u, m) => m === 'POST' && u.endsWith('/api/v1/backups'), fulfill: { code: 503, body: { error: 'unavailable' } } }]);
  await clickText('Back up now');
  await shown('#setup-error');
  assert.match(await text('#setup-error'), /check the last archive/i);
  await page.rules([]);
  await clickText('Back up now');
  await wait(`document.querySelector('.setup-panel').innerText.includes('Verified backup') || document.querySelector('#setup-error')?.checkVisibility()`, 'backup result');
  assert.match(await text('.setup-panel'), /Verified backup/, await text('#setup-error'));
  await looks('backup');
  await clickText('Continue');
  await shown('[data-setup-pick=sources]');
  await page.key('Tab', 9);
  assert.equal(await page.eval('document.activeElement.dataset.setupPick'), 'sources');
  await page.key('ArrowRight', 39);
  await shown('#issuing-ca-form-name');
  assert.equal(await page.eval('document.querySelector("#issuing-ca-form-environment").value'), 'staging');
  await looks('source');
  await fill('#issuing-ca-form-name', 'Test CA');
  // The development server reserves its local appliance for Lab.
  await click('#issuing-ca-form details summary');
  await fill('#issuing-ca-form-environment', 'lab');
  await click('#issuing-ca-form-submit');
  await shown('#certificate-form-name');
  await fill('#certificate-form-name', 'Test firewall');
  await fill('#certificate-form-names', 'fw.example.test');
  await clickText('Create and issue');
  await wait(`document.querySelector('[data-setup-list=issuance]')?.innerText.includes('Valid until')`, 'issued version');
  const id = await page.eval('Vernimp.current.data.values.testCertificate.id');
  await looks('issued');
  await clickText('Continue');
  await shown('#secure-system-form-adapter');
  assert.equal(await page.eval('Vernimp.current.data.values.secure.certificate.id'), id);
  await looks('target');
  await click('.setup-panel a[href="#settings/server/devices"]');
  await shown('#server-group [data-action=server-settings-edit]');
  await click('#server-group [data-action=server-settings-edit]');
  await shown('[name=lab_networks]');
  await fill('[name=lab_networks]', '127.0.0.1/32');
  await click('#server-form [type=submit]');
  await shown('#server-confirm-form');
  if (await page.exists('#server-confirm-form input[type=password]')) await fill('#server-confirm-form input[type=password]', password);
  await click('#server-confirm-form [type=submit]');
  await wait(`!document.querySelector('#modal')?.open && document.querySelector('[data-setting=lab_networks] dd')?.textContent.includes('127.0.0.1/32')`, 'restart with the test address', 30000);
  // Lose the browser session between saving and approving. Only server state can restore the work.
  await page.eval('localStorage.clear(); sessionStorage.clear()');
  await page.cdp('Network.clearBrowserCookies');
  await page.goto(url + '/?resume#settings/setup');
  await shown('#signin-username');
  await fill('#signin-username', 'first.admin');
  await fill('#signin-password', password);
  await click('#sign-in-submit');
  await shown('a[href="#secure?certificate=' + id + '"]');
  await click(`a[href="#secure?certificate=${id}"]`);
  await shown('#secure-system-form-adapter');
  assert.match(await text('#main'), /Test firewall/);
  const base = '#secure-system-form';
  await fill(base + '-adapter', 'fortios');
  await shown(base + '-host');
  await page.check(base + ' [value=lab]');
  await page.eval(`for (const field of ['port','allowLoopback']) document.querySelector('#secure-system-form-' + field).closest('details').open = true`);
  await page.check(base + '-allowLoopback');
  let pin;
  await page.rules([{ match: (u) => u.endsWith('/inspect-certificate'), rewrite(reply) { pin = reply.spki; return reply; } }]);
  await fill(base + '-port', String(device.port));
  await fill(base + '-host', device.host);
  await shown('[data-approve-key]');
  assert.equal(pin, device.pin);
  await click('[data-approve-key]');
  await fill(base + '-token', device.token);
  await click(base + '-submit');
  await shown('#place-1');
  assert.equal(await page.eval('new URLSearchParams(location.hash.split("?")[1]).get("certificate")'), id);
  await page.check('#place-1');
  await click('[data-edit-address]');
  await fill('[data-address=host]', device.host);
  await fill('[data-address=port]', String(device.authPort));
  await clickText('Review');
  await wait(`document.querySelector('#main').innerText.includes('With this you approve')`, 'review');
  assert.match(await text('#main'), /fw.example.test.*private key/);
  await looks('approval');
  assert.match(await text('#main'), /already in VERNIMP/);
  await clickText('Deliver');
  await wait(`document.querySelector('#main').innerText.includes('Seen on the network')`, 'live verification');
  assert.match(await text('#main'), /Renewal.*By itself, from/);
  await shown('#main a[href="#settings/setup"]');
  await looks('verified');
  await clickText('Back to the setup guide');
  await shown('[data-setup-step=targets]');
  await looks('return');
  await click('.setup-panel a[href="#activity?show=deliveries"]');
  await shown('#main a[href^="#deployments/"]');
  await click('#main a[href^="#deployments/"]');
  await wait('Vernimp.current.data?.endpoints?.length', 'endpoint evidence');
  const result = await page.eval('Vernimp.current.data');
  const [endpoint] = result.endpoints;
  assert.equal(result.certificateId, id);
  assert.equal(result.versionNumber, 1);
  assert.equal(endpoint.configuredFingerprint, result.versionFingerprint);
  assert.equal(endpoint.servedFingerprint, result.versionFingerprint);
  assert.equal(endpoint.nameMatch, true);
  assert.equal(endpoint.chainResult, 'trusted');
  assert.equal(page.requests.filter((r) => r.method === 'POST' && r.url.endsWith('/issue')).length, 1);
  assert.ok(page.requests.every((r) => ![password, bootstrapToken, device.token].some((value) => r.url.includes(value))));
  await looks('evidence');
  await click(`#main a[href="#certificates/${id}"]`);
  await wait(`document.querySelector('#main').innerText.includes('Renews')`, 'renewal date');
  await looks('renewal');

  // Change only the browser's copy of the last observation. The server still has version 1.
  for (const [code, explanation] of [
    ['name', /does not cover the name.*DNS names/],
    ['incomplete', /chain is incomplete.*intermediate/],
    ['untrusted', /fingerprint matches.*common in staging.*Skip this step/],
    ['device_unreachable', /unreachable.*port and firewall/],
    ['unprobed', /Installed without a live check/],
  ]) {
    await page.rules([{ match: (u, m) => m === 'GET' && new URL(u).pathname === '/api/v1/certificates',
      rewrite(response) {
        const c = response.certificates.find((row) => row.id === id);
        if (code === 'unprobed') Object.assign(c, { verifiedBindings: 0, unprobedBindings: 1 });
        else if (code === 'device_unreachable') Object.assign(c, { verifiedBindings: 0, failedBindings: 1, trouble: { kind: 'delivery', code } });
        else {
          if (code === 'untrusted') c.environment = 'staging';
          c.trouble = { kind: 'not_accepted', code };
        }
        return response;
      } }]);
    await page.goto(url + '/?case=' + code + '#settings/setup');
    await shown('[data-setup-step=targets]');
    assert.match(await text('.setup-goal'), code === 'unprobed' ? /^Done A certificate is installed.*Live verification is still open/ : /^Open/);
    assert.match(await text('.setup-panel'), explanation);
    await looks(code);
  }
}));
