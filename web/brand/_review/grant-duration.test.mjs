// Approves a SCEP and an EST profile of a production CA for a year, in the real console on the development server:
// from the form with its end date, through the approval with the password, to the days that the profile and the list of
// approvals show. The server decides whether the approval covers the days.
// With VERNIMP_CHECK_SHOTS=<folder> every state is also a picture.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';
import { CONTRAST, OVERFLOW } from './layout-audit.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const shots = process.env.VERNIMP_CHECK_SHOTS;
const js = JSON.stringify, DAY = 864e5;

test('an administrator chooses how long devices may enroll', async () => {
  const outDir = mkdtempSync(join(tmpdir(), 'vernimp-grant-duration-'));
  let dev, browser;
  try {
    if (shots) mkdirSync(shots, { recursive: true });
    dev = await startDevServer({ root, outDir, go: 'go' });
    const client = dev.client(), admin = { username: 'admin', password: randomUUID() };
    const call = (method, path, body) => client.call(method, '/api/v1/' + path, body);
    const must = async (method, path, body) => {
      const answer = await call(method, path, body);
      assert.ok(answer.status < 300, `${path}: ${answer.status} ${js(answer.body)}`);
      return answer.body;
    };
    await must('POST', 'bootstrap', { ...admin, token: dev.info.bootstrapToken });
    await must('POST', 'session', admin);
    const ca = (await must('POST', 'issuing-cas', { name: 'Example Device CA', environment: 'production' })).id;
    const { fingerprint } = await must('POST', `issuing-cas/${ca}/prepare-activation`, {});
    const { named } = await must('POST', 'approvals/preview', { action: 'ca_activate', caProfileId: ca, caFingerprint: fingerprint });
    await must('POST', 'approvals', { kind: 'single_use', action: 'ca_activate', objects: named, password: admin.password });
    await must('POST', `issuing-cas/${ca}/activate`, { fingerprint });
    const profile = (name, protocol) => must('POST', 'scep-profiles', { name, caId: ca, protocol, authorization: 'one_time', validityDays: 30, allowRenewal: true,
      extendedKeyUsages: ['server_auth'], names: { dns: ['*.example.test'] } });
    const profiles = [await profile('Office printers', 'scep'), await profile('Access points', 'est')];

    browser = await launch({ spki: dev.info.tlsSpkiSha256, shots: shots || outDir, profileRoot: outDir });
    const page = await browser.newPage();
    const seen = (expression, what) => page.wait(expression, what, 15000);
    const at = (selector) => `document.querySelector(${js(selector)})`;
    const text = async (selector) => (await page.text(selector)).replace(/\s+/g, ' ');
    const day = (days) => page.eval(`Vernimp.ui.date(new Date(Vernimp.ui.clock.now() + ${days} * ${DAY}).toISOString())`);
    const look = async (name) => {
      const problems = [], viewport = await page.eval(`!!${at('#modal')}?.open || !!${at('.editor')}`);
      for (const scheme of ['light', 'dark']) for (const width of [1920, 1280, 390]) {
        await page.scheme(scheme);
        await page.size(width, 844);
        for (const [what, audit] of [['contrast', CONTRAST], ['overflow', OVERFLOW]]) {
          const result = await page.eval(audit), found = result.bad ?? result.over;
          if (found.length) problems.push(`${name} ${scheme} ${width} ${what}: ${js(found).slice(0, 400)}`);
        }
        if (shots) await page.shot(`${name}-${width}-${scheme}`, { viewport });
      }
      await page.scheme('light');
      await page.size(1280, 900);
      assert.deepEqual(problems, []);
    };

    await page.size(1280, 900);
    await page.goto(dev.info.url + '/');
    await seen(`${at('#gate input[type=password]')}`, 'the sign-in');
    await page.fill('#gate input[autocomplete=username]', admin.username);
    await page.fill('#gate input[type=password]', admin.password);
    await page.eval(`${at('#gate form')}.requestSubmit()`);
    await seen(at('#main h1'), 'the console');

    for (const { id, name, protocol } of profiles) {
      const input = '#scep-grant [name=grantDays]', hint = '#scep-grant-grantDays-hint';
      await page.eval(`location.hash = '#settings/scep/' + ${js(id)}`);
      await seen(`${at('#main h1')}?.textContent.includes(${js(name)}) && ${at('[data-action=grant-scep-profile]')}`, name);
      const waiting = await text('#main');
      assert.match(waiting, /Devices can enroll after you approve it\. You choose for how long, 90 days by default\./);
      assert.doesNotMatch(waiting, /up to 90 days/);
      await look(`${protocol}-1-waiting`);

      await page.click('[data-action=grant-scep-profile]');
      await seen(at(input), 'the form');
      assert.equal(await page.eval(`${at(input)}.value`), '90');
      assert.match(await text(hint), new RegExp(`^If you approve it now, it ends on ${await day(90)}\\. VERNIMP raises an alert before that\\. You can choose up to 36500 days\\.$`));
      // Nothing but whole days within the limit goes on, and the field says so.
      for (const wrong of ['0', '-5', '36501', '']) {
        await page.fill(input, wrong);
        assert.equal(await text(hint), 'Choose 1 to 36500 days.', js(wrong));
        await page.click('#scep-grant-submit');
        assert.match(await text('#scep-grant'), wrong ? /Duration must be between 1 and 36500\./ : /Duration is required\./, js(wrong));
      }
      if (protocol === 'est') await look('est-2-wrong');
      await page.fill(input, '365');
      assert.match(await text(hint), new RegExp(`^If you approve it now, it ends on ${await day(365)}\\.`));
      await look(`${protocol}-3-form`);
      await page.click('#scep-grant-submit');

      await seen(`${at('#modal-body input[type=password]')}`, 'the approval');
      const question = await text('#modal-body');
      assert.match(question, new RegExp(`Devices can enroll and renew for 365 days, until ${await day(365)}\\.`));
      assert.match(question, /Duration ?365 days/, 'the approval names the days');
      assert.equal(await page.eval(`document.querySelectorAll('#modal-body input[type=password]').length`), 1, 'one confirmation');
      await look(`${protocol}-4-approval`);
      await page.fill('#modal-body input[type=password]', admin.password);
      await page.click('#action-submit');
      await seen(`!${at('#modal')}.open && !${at('[data-action=grant-scep-profile]:not([data-extend])')}`, 'the grant');
      const granted = await must('GET', 'scep-profiles/' + id);
      const days = (Date.parse(granted.grantExpiresAt) - Date.parse((await must('GET', 'session')).serverTime)) / DAY;
      assert.equal(granted.status, 'active');
      assert.ok(days > 364.9 && days <= 365, `${days} days`);
      assert.ok((await text('#main')).includes(await day(365)), 'the profile says when its grant ends');
      assert.match(await text('#main'), /The production grant ends in 365 days\./);
      await look(`${protocol}-5-active`);
      // The approval is spent, and no other one covers a year.
      assert.equal((await call('POST', `scep-profiles/${id}/grant`, { grantDays: 365 })).status, 403);
    }

    await page.eval(`location.hash = '#approvals'`);
    await seen(`/Office printers/.test(${at('#main')}.textContent)`, 'the approvals');
    await look('6-approvals');
    assert.deepEqual(page.problems.filter((p) => !/40\d/.test(p)), [], 'no script errors');
  } finally {
    await browser?.close();
    await dev?.stop();
    rmSync(outDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
});
