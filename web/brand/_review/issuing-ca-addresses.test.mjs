// Exercise both entry points against the real loopback console. Its outbound
// rules refuse loopback, including the console's own publication addresses.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { CONTRAST } from './layout-audit.mjs';

test('CA publication checks stay with the generation and leave activation optional', () =>
  runConsoleWalk('CA addresses', async ({ page, dev, capture }) => {
    const client = dev.client();
    const admin = { username: 'admin', password: randomUUID() };
    const must = async (method, path, body) => {
      const answer = await client.call(method, '/api/v1/' + path, body);
      assert.ok(answer.status < 300, `${method} ${path} returned ${answer.status}`);
      return answer.body;
    };
    await must('POST', 'bootstrap', { ...admin, token: dev.info.bootstrapToken });
    await must('POST', 'session', admin);
    const origin = dev.info.url.replace('https://', 'http://');
    const addresses = (number) => ({
      issuerUrl: origin + '/external/Building-Automation/Example-Administration-and-Access-Certificate-' + number + '.crt',
      crlUrl: origin + '/external/Building-Automation/Example-Administration-and-Access-Revocations-' + number + '.crl',
    });
    const active = await must('POST', 'issuing-cas', {
      name: 'Example Building Automation And Access Issuing CA', environment: 'lab', ...addresses(1),
    });
    const generations = capture ? 30 : 2;
    for (let n = 2; n <= generations; n++) {
      await must('POST', 'issuing-cas/' + active.id + '/renewal', { expectedGeneration: n - 1, ...addresses(n) });
    }
    const draft = await must('POST', 'issuing-cas', { name: 'Example Office CA' });
    const show = async (id) => {
      await page.eval(`location.hash = '#settings/ca/vernimp/${id}'`);
      await page.wait(`Vernimp.current.name === 'issuing-ca' && Vernimp.current.data?.ca.id === '${id}'`, 'the CA page');
    };
    const match = (url, method) => method === 'POST' && url.endsWith('/test-addresses');
    const check = async (area, first = 'Not tested', second = 'Not tested', checkBusy = false) => {
      const button = area + ' [data-action=test-issuing-addresses]';
      const box = area + ' [data-ca-test]';
      await page.wait(`document.querySelector('${button}')`, 'the address test');
      await page.eval(`document.querySelector('${button}').focus()`);
      let release;
      if (checkBusy) await page.rules([{ match, holdResponse: new Promise((done) => { release = done; }) }]);
      try {
        await page.key('Enter', 13, '\r');
        if (checkBusy) {
          await page.wait(`document.querySelector('${button}').getAttribute('aria-disabled') === 'true'`, 'waiting for the files');
          await page.wait(`Number(getComputedStyle(document.querySelector('${button}')).opacity) < 1`, 'busy button styling');
          assert.match(await page.text(box), /up to 5 seconds/);
        }
      } finally {
        release?.();
      }
      await page.wait(`document.querySelector('${box} time') && document.querySelector('${box}').innerText.includes('${first}')`, 'the result and time of the test');
      const text = await page.text(box);
      assert.match(text, /from this server.*Another network/);
      assert.match(text, new RegExp(`CA certificate.*${first}.*Revocation list.*${second}`));
      assert.ok(await page.eval(`document.activeElement.matches('${button}')`));
    };
    const looks = async (area, name) => {
      for (const width of [1920, 1280, 390]) {
        await page.size(width, 900);
        for (const scheme of ['light', 'dark']) {
          await page.scheme(scheme);
          const size = await page.eval(`(() => {
            const box = document.querySelector('${area} [data-ca-test]');
            box.scrollIntoView({ block: 'center' });
            const rect = box.getBoundingClientRect();
            const parent = box.closest('dialog') || document.documentElement;
            return { left: rect.left, right: rect.right, width: innerWidth, excess: parent.scrollWidth - parent.clientWidth,
              button: box.querySelector('button').getBoundingClientRect().height };
          })()`);
          assert.ok(size.left >= 0 && size.right <= size.width + 1 && size.excess <= 1, JSON.stringify(size));
          assert.ok(size.button >= (width === 390 ? 44 : 28));
          const contrast = await page.eval(CONTRAST);
          assert.deepEqual(contrast.bad, []);
          if (capture) await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
        }
      }
      await page.size(1280, 900);
    };
    await page.goto(dev.info.url + '/#settings/ca');
    await page.wait("document.querySelector('#signin-username')", 'sign-in');
    await page.fill('#signin-username', admin.username);
    await page.fill('#signin-password', admin.password);
    await page.click('#sign-in-submit');
    await page.wait("!document.querySelector('#shell').hidden", 'the console');
    await show(active.id);
    await check('#main', 'Not tested', 'Not tested', true);
    await page.rules([]);
    assert.match(await page.text('#main [data-ca-test]'), /No HTTP request was sent.*CA certificate/);
    assert.equal(await page.eval("document.querySelectorAll('#main [data-ca-test]').length"), generations);
    assert.equal(await page.eval("document.querySelectorAll('#main [data-ca-test] time').length"), 1);
    await looks('#main', 'addresses');
    await show(draft.id);
    await page.click('[data-action=activate-issuing-root]');
    await check('#modal');
    assert.match(await page.text('#modal [data-ca-test]'), /own address.*another computer/);
    assert.equal(await page.eval("document.querySelector('#modal [data-ca-test] a')"), null);
    assert.ok(await page.eval("!document.querySelector('#action-submit').disabled"));
    await looks('#modal', 'activation');
    await page.key('Escape', 27);
    await page.wait("!document.querySelector('#modal').open", 'the review to close');
    assert.equal((await must('GET', 'issuing-cas/' + draft.id)).status, 'pending_activation');
    await show(active.id);
    assert.equal(await page.eval("document.querySelectorAll('#main [data-ca-test] time').length"), 1, 'only the tested generation keeps its result');

    // Keep the real server's outbound rules. Substitute the file observations
    // to exercise the other display states on this same loopback console.
    const showResults = async (issuer, crl, first, second, name) => {
      await page.rules([{ match, rewrite: (report) => ({
        ...report, issuer: { ...report.issuer, ...issuer }, crl: { ...report.crl, ...crl },
      }) }]);
      await check('#main', first, second);
      if (name) await looks('#main', name);
    };
    await showResults({ state: 'current', message: 'The certificate matches this generation.' },
      { state: 'older', message: 'This CA signed an earlier list. Copy the latest list here and refresh any cached copy.' },
      'Current file', 'Older file', 'current-older');
    await showResults({ state: 'different', message: 'The server returned a Content-Encoding header. Serve the original DER file without compression or other encoding.' },
      { state: 'unanswered', message: 'The HTTP request timed out. Check the publication server and the network path, then test again.' },
      'Something else', 'No answer', 'different-timeout');
    const outside = { state: 'blocked', message: 'VERNIMP’s outbound rules blocked the request. No HTTP request was sent. An IP address is outside the lab list. Review Settings → Device addresses. Adding it also allows device connections.' };
    await showResults(outside, outside, 'Not tested', 'Not tested');
    assert.equal(await page.eval(`document.querySelectorAll('#main [data-ca-test] a[href="#settings/devices"]').length`), 1);
    const restricted = { state: 'unconfirmed', message: 'Ask the platform administrator to check the HTTP address from another computer on the network that uses the certificates.' };
    await showResults(restricted, restricted, 'Not confirmed', 'Not confirmed');
    assert.match(await page.text('#main [data-ca-test]'), /platform administrator.*another computer/);
    await page.rules([]);
  }));
