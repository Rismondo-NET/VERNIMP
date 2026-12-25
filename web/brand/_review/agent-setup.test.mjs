// One dialog from "Install an agent…" to a computer that is connected, in the real console on the development server.
// The computer is a double that asks to join as the setup does. A development build has no agent to download, so the
// page adds one to the answer of the server. With VERNIMP_CHECK_SHOTS=<folder> every state is also a picture.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';
import { CONTRAST, OVERFLOW } from './layout-audit.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-agent-setup-'));
const shots = process.env.VERNIMP_CHECK_SHOTS;
let dev, browser, page;
const js = JSON.stringify;
const wait = (selector) => page.wait(`document.querySelector(${js(selector)})`, selector);
const says = (words) => page.wait(`document.querySelector('#setup-status')?.innerText.includes(${js(words)})`, words);
const text = () => page.text('#modal');
const lines = () => page.eval(`[...document.querySelectorAll('#modal pre')].map((e) => e.textContent)`);
const mains = () => page.eval(`[...document.querySelectorAll('#modal .primary')].filter((b) => b.checkVisibility()).map((b) => b.textContent)`);
const ask = async (name) => assert.deepEqual(await dev.control('POST', `/fixture/host-asks?name=${name}`), { ok: true });

/** Each state in the window sizes and colours of the console: nothing overflows and every text can be read. */
async function look(name) {
  const problems = [];
  for (const scheme of ['light', 'dark']) for (const width of shots ? [1920, 1280, 390] : [1280, 390]) {
    await page.scheme(scheme);
    await page.size(width, 900);
    for (const [what, audit] of [['contrast', CONTRAST], ['overflow', OVERFLOW]]) {
      const result = await page.eval(audit), found = result.bad ?? result.over;
      if (found.length) problems.push(`${name} ${scheme} ${width} ${what}: ${JSON.stringify(found).slice(0, 400)}`);
    }
    if (shots) {
      // The dialog scrolls inside the window. A picture shows all of it.
      const height = await page.eval(`document.querySelector('#modal').scrollHeight + 100`);
      if (height > 900) await page.size(width, Math.ceil(height * 1.15));
      await page.shot(`${name}-${width}-${scheme}`, { viewport: true });
    }
  }
  await page.scheme('light');
  await page.size(1280, 900);
  assert.deepEqual(problems, []);
}

before(async () => {
  if (shots) mkdirSync(shots, { recursive: true });
  dev = await startDevServer({ root, outDir, go: 'go' });
  const admin = { username: 'admin', password: randomUUID() };
  await dev.client().call('POST', '/api/v1/bootstrap', { ...admin, token: dev.info.bootstrapToken });
  browser = await launch({ spki: dev.info.tlsSpkiSha256, shots: shots || outDir, profileRoot: outDir });
  page = await browser.newPage();
  await page.goto(dev.info.url + '/');
  await wait('#gate input[type=password]');
  await page.fill('#gate input[autocomplete=username]', admin.username);
  await page.fill('#gate input[type=password]', admin.password);
  await page.eval(`document.querySelector('#gate form').requestSubmit()`);
  await wait('#main h1');
  await page.eval(`(() => {
    const V = window.Vernimp, call = V.api.call, now = V.ui.clock.now;
    window.offered = { worker_port: '9443', worker_names: ['agents.example.test', 'vernimp.example.test'], agent_root_sha256: 'e'.repeat(64),
      agent_linux_setup_sha256: { 'agents.example.test': '1'.repeat(64), 'vernimp.example.test': '2'.repeat(64) },
      agent_windows_setup_file: Object.fromEntries(['agents', 'vernimp'].map((n) => [n + '.example.test', 'VERNIMP-Setup_' + n + '.example.test_9443_' + 'e'.repeat(16) + '.exe'])),
      agent_packages: [{ platform: 'windows-amd64', version: '1.1.44', binary_sha256: 'a'.repeat(64), setup_sha256: 'b'.repeat(64), source: 'https://source.example.test/v0.1.44' },
        { platform: 'linux-amd64', version: '1.1.44', binary_sha256: 'c'.repeat(64) }, { platform: 'linux-arm64', version: '1.1.44', binary_sha256: 'd'.repeat(64) }] };
    const timer = window.setTimeout;
    window.setTimeout = (run, ms, ...rest) => timer(run, ms === 3000 ? 300 : ms, ...rest);
    window.held = null; window.patch = (h) => h;
    V.api.call = async (name, options) => {
      const answer = await call(name, options);
      if (name === window.hold) await new Promise((go, fail) => { window.hold = ''; window.held = { go, fail }; });
      return name === 'hosts' ? { ...answer, ...window.offered, hosts: answer.hosts.map(window.patch) } : answer;
    };
    window.later = 0;
    V.ui.clock.now = () => now() + window.later;
    location.hash = '#systems?show=agents';
  })()`);
  await wait('#main [data-action=agent-downloads]');
});
after(async () => {
  await browser?.close();
  await dev?.stop();
  rmSync(outDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
});

test('one dialog: download, compare what arrives, confirm, connected', async () => {
  await page.click('#main [data-action=agent-downloads]');
  await says('Waiting for the computer');
  assert.deepEqual(await mains(), ['Download for Windows']);
  assert.ok(await page.exists('#modal a[download][href="/api/v1/agent-packages/windows-amd64?format=setup&workerName=agents.example.test"]'));
  const start = await text();
  assert.match(start, /https:\/\/agents\.example\.test:9443/);
  assert.match(start, /e{64}/);
  assert.match(start, /VERNIMP-Setup_agents\.example\.test_9443_e{16}\.exe/);
  assert.equal(await page.eval(`document.querySelectorAll('#modal ol > li').length`), 3, 'three steps');
  assert.equal(await page.eval(`document.querySelectorAll('#modal details[open]').length`), 0);
  assert.ok((await page.eval(`document.querySelector('#modal').innerText.split(/\\s+/).length`)) < 130, 'few words');
  await look('1-windows');

  await page.click('[data-setup-platform=linux]');
  assert.deepEqual(await mains(), ['Copy']);
  assert.match((await lines())[0], /curl -fsSk https:\/\/agents\.example\.test:9443\/worker\/v1\/setup\/e{64}\).*"1{64} {2}-".*\$r sh -c "\$s" vernimp;/);
  await look('2-linux');
  await page.click('[data-setup-platform=windows]');

  await ask('app01.example.test');
  await says('app01.example.test asks to join');
  const { hosts } = (await page.eval(`Vernimp.api.call('hosts')`));
  const host = hosts.find((h) => h.hostname === 'app01.example.test');
  const code = host.fingerprint.slice(0, 16).toUpperCase().replace(/(.{4})(?=.)/g, '$1 ');
  assert.match(await text(), new RegExp(`${code}[^]*${code}`));
  assert.match(await text(), /127\.0\.1\.\d/);
  assert.deepEqual(await mains(), ['Confirm computer'], 'one main button');
  assert.ok(await page.eval(`document.querySelector('#adopt-confirm').disabled`), 'nothing is confirmed without the comparison');
  await look('3-compare');

  // The first request is withdrawn elsewhere: the dialog says so and the download is the main button again.
  await page.eval(`Vernimp.api.call('rejectHost', { params: { id: '${host.id}' } })`);
  await page.wait(`document.querySelector('#setup-compare').innerText.includes('no longer waits')`, 'the withdrawn request');
  assert.deepEqual(await mains(), ['Download for Windows']);
  await ask('app03.example.test');
  await says('app03.example.test asks to join');
  // Another request does not take the comparison away.
  await page.check('#adopt-matched');
  await ask('app02.example.test');
  await wait('[data-waits]');
  assert.ok(await page.eval(`document.querySelector('#adopt-matched').checked && !document.querySelector('#adopt-confirm').disabled`));
  await look('4-another');

  await page.click('#adopt-confirm');
  await says('app03.example.test is confirmed');
  // The list behind the dialog follows without closing it.
  const behind = (name) => `[...document.querySelectorAll('#main tr, #main li')].find((row) => row.innerText.includes('${name}'))?.innerText || ''`;
  await page.wait(`!/Compare and confirm|New computer/.test(${behind('app03.example.test')}) && ${behind('app03.example.test')}`, 'the list to follow the confirmation');
  assert.ok(await page.eval(`document.querySelector('#modal').open`));
  assert.equal((await page.eval(`Vernimp.api.call('hosts')`)).hosts.find((h) => h.hostname === 'app03.example.test').state, 'active');
  await look('5-confirmed');
});

test('the first contact of a confirmed computer ends the dialog', async () => {
  // app02 waits since the test before: it is offered, not chosen.
  await page.click('#close-modal');
  await page.wait(`!document.querySelector('#modal').open && document.querySelector('#main').innerText.includes('app02.example.test')`, 'the list has followed');
  await page.click('#main [data-action=agent-downloads]');
  await wait('[data-waits]');
  assert.deepEqual(await mains(), ['Download for Windows']);
  await page.click('[data-waits]');
  assert.equal(await page.eval(`document.activeElement.id`), 'adopt-matched');
  await page.check('#adopt-matched');
  await page.click('#adopt-confirm');
  await says('Waiting for its first contact');
  assert.deepEqual(await dev.control('POST', '/fixture/host-reports'), { ok: true });
  await says('app02.example.test is connected');
  await page.wait(`(() => { const row = [...document.querySelectorAll('#main tr, #main li')].find((r) => r.innerText.includes('app02.example.test'))?.innerText; return row && !/Compare and confirm|New computer|first contact/i.test(row); })()`, 'the list to follow the first contact');
  assert.deepEqual(await mains(), ['Open the computer']);
  assert.match(await text(), /only inspects until you allow delivery/);
  assert.doesNotMatch(await page.eval(`document.querySelector('#modal').innerText`), /Nothing arrives/);
  await look('6-connected');
  await page.click('#modal a.primary');
  await page.wait(`location.hash.startsWith('#systems/') && document.querySelector('#main h1')?.textContent.includes('app02.example.test')`, 'the page of the computer');
  await page.eval(`location.hash = '#systems?show=agents'`);
  await wait('#main [data-action=agent-downloads]');
});

test('nothing arrives: the dialog says what to check, with the real address and port', async () => {
  await page.click('#main [data-action=agent-downloads]');
  await says('Waiting for the computer');
  assert.equal(await page.eval(`document.querySelector('#setup-help').open`), false);
  await page.eval(`window.later = 4 * 60 * 1000`);
  await says('Nothing has arrived yet');
  assert.ok(await page.eval(`document.querySelector('#setup-help').open`));
  assert.match(await text(), /reach agents\.example\.test on TCP port 9443/);
  assert.match(await text(), /Test-NetConnection agents\.example\.test -Port 9443/);
  // What an administrator of Defender needs: both files of the release, and where the agent is.
  assert.match(await text(), /Access is denied[^]*b{64}[^]*a{64}[^]*C:\\Program Files\\VERNIMP Agent\\vernimp-agent\.exe/);
  await look('7-nothing');
  await page.eval(`window.later = 0; document.querySelectorAll('#setup-more details').forEach((d) => (d.open = true))`);
  await look('8-folds');
  assert.ok((await lines()).includes(`VERNIMP-Setup_agents.example.test_9443_${'e'.repeat(16)}.exe /S /ROOTSHA256=${'e'.repeat(64)}`));
  await page.fill('#setup-address', 'vernimp.example.test');
  assert.match(await text(), /https:\/\/vernimp\.example\.test:9443/);
  assert.ok(await page.exists('#modal a[href$="format=setup&workerName=vernimp.example.test"]'));
  await page.key('Escape', 27);

  // An address that is too long for a file name: both values to copy, and the same name everywhere.
  const long = `${`${'a'.repeat(60)}.`.repeat(4)}test`;
  await page.eval(`window.short = window.offered; window.offered = { ...window.offered, worker_names: ['${long}'], agent_windows_setup_file: { '${long}': 'VERNIMP-Setup-Manual.exe' } }; Vernimp.app.reload()`);
  await page.wait(`Vernimp.current.data?.workerNames?.[0] === '${long}'`, 'the long name');
  await page.click('#main [data-action=agent-downloads]');
  await says('Waiting for the computer');
  await page.eval(`document.querySelectorAll('#modal details').forEach((d) => (d.open = true))`);
  const shown = await lines();
  assert.deepEqual(shown.slice(0, 2), [`https://${long}:9443`, 'e'.repeat(64)]);
  assert.ok(shown.includes(`VERNIMP-Setup-Manual.exe /S /SERVER=https://${long}:9443 /ROOTSHA256=${'e'.repeat(64)}`));
  assert.doesNotMatch(await text(), /VERNIMP-Setup_/);
  await look('13-long-name');
  await page.key('Escape', 27);
  await page.eval(`window.offered = window.short; Vernimp.app.reload()`);
  await page.wait(`Vernimp.current.data?.workerNames?.length === 2`, 'the names as before');
});

test('an answer that comes late changes nothing in the dialog that is open then', async () => {
  const open = () => page.click('#main [data-action=agent-downloads]');
  const hold = () => page.eval(`window.held = null; window.hold = 'hosts'`);
  const held = () => page.wait('window.held', 'the answer on its way');
  const settled = () => page.eval('new Promise((done) => setTimeout(done, 50))');
  const ids = async () => (await page.eval(`Vernimp.api.call('hosts')`)).hosts.filter((h) => h.state === 'pending').map((h) => [h.hostname, h.id]);
  for (const how of ['go', 'fail']) {
    await open();
    await says('Waiting for the computer');
    await hold();
    await ask(`late-a-${how}.example.test`);
    await held();
    // Closed and opened again, where the person compares another computer.
    await page.eval(`window.first = window.held; document.querySelector('#close-modal').click()`);
    await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');
    await ask(`late-b-${how}.example.test`);
    await open();
    const [, b] = (await ids()).find(([name]) => name === `late-b-${how}.example.test`);
    await wait(`[data-waits="${b}"]`);
    await page.click(`[data-waits="${b}"]`);
    await page.eval(`window.first.${how}(new Error('late'))`);
    await settled();
    // Heading, form and what the button sends belong together.
    assert.match(await page.text('#setup-status'), new RegExp(`late-b-${how}\\.example\\.test asks to join`));
    assert.match(await page.text('#setup-compare'), new RegExp(`late-b-${how}\\.example\\.test`));
    assert.doesNotMatch(await page.text('#setup-compare'), /late-a/);
    assert.equal(await page.eval(`document.querySelector('#setup-compare [data-action=reject-host]').dataset.id`), b);
    await page.check('#adopt-matched');
    await page.click('#adopt-confirm');
    await says(`late-b-${how}.example.test is confirmed`);
    const left = await ids();
    assert.ok(!left.some(([, id]) => id === b) && left.some(([name]) => name === `late-a-${how}.example.test`), 'confirmed the one on the screen');
    await page.click('#close-modal');
    await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');
  }
  // The dialog of a code opened meanwhile.
  await open();
  await says('Waiting for the computer');
  await hold();
  await ask('late-c.example.test');
  await held();
  await page.eval(`document.querySelectorAll('#setup-more details').forEach((d) => (d.open = true))`);
  await page.click('#setup-more [data-action=add-host]');
  await wait('#host-enrollment-hostname');
  await page.eval('window.held.go()');
  await settled();
  assert.ok(await page.exists('#host-enrollment-hostname'));
  assert.doesNotMatch(await text(), /late-c/);
  await page.key('Escape', 27);
  await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');

  // Confirming takes a while: the dialog that is open when it ends stays.
  await open();
  const [, c] = (await ids()).find(([name]) => name === 'late-c.example.test');
  await wait(`[data-waits="${c}"]`);
  await page.click(`[data-waits="${c}"]`);
  await page.check('#adopt-matched');
  await page.eval(`window.held = null; window.hold = 'confirmHost'`);
  await page.click('#adopt-confirm');
  await held();
  await page.click('#close-modal');
  await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');
  await open();
  await says('Waiting for the computer');
  await page.eval('window.held.go()');
  await settled();
  assert.ok(await page.eval(`document.querySelector('#modal').open`));
  assert.doesNotMatch(await page.text('#setup-status'), /late-c/);
  await page.key('Escape', 27);
  await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');
});

test('a wrong clock after confirming: the dialog says so, and goes on when the time is right', async () => {
  await ask('app05.example.test');
  await page.click('#main [data-action=agent-downloads]');
  const { hosts } = await page.eval(`Vernimp.api.call('hosts')`);
  const { id } = hosts.find((h) => h.hostname === 'app05.example.test');
  await wait(`[data-waits="${id}"]`);
  await page.click(`[data-waits="${id}"]`);
  await page.check('#adopt-matched');
  await page.eval(`window.patch = (h) => h.id === '${id}' && h.state === 'active' ? { ...h, trouble: 'clock', clock_offset_seconds: -7200 } : h`);
  await page.click('#adopt-confirm');
  await says('its clock is wrong');
  assert.match(await page.text('#setup-compare'), /2 hours behind the clock of this server[^]*Correct the time on the computer/);
  await look('11-clock');
  await page.eval('window.patch = (h) => h');
  await says('Waiting for its first contact');
  assert.equal(await page.text('#setup-compare'), '');
  await page.key('Escape', 27);
  await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');
});

test('where every computer needs a code the dialog says so and the code goes on with it', async () => {
  await page.eval(`window.offered.adoptionDisabled = true; Vernimp.app.reload()`);
  await page.wait(`Vernimp.current.data?.adoptionDisabled`, 'the setting');
  await page.click('#main [data-action=agent-downloads]');
  await wait('#setup-steps [data-action=add-host]');
  assert.doesNotMatch(await text(), /Ask to join/);
  await look('9-code-needed');
  await page.click('[data-setup-platform=linux]');
  assert.match((await lines())[0], /vernimp --ask-code;/);
  await page.click('#setup-steps [data-action=add-host]');
  await wait('#host-enrollment-hostname');
  await page.fill('#host-enrollment-hostname', 'app04.example.test');
  await page.fill('#host-enrollment-address', '127.0.0.9');
  await page.fill('#host-enrollment-environment', 'lab');
  await page.click('#host-enrollment-submit');
  await page.wait(`document.querySelector('#enrollment-code')?.textContent.length === 43`, 'the code');
  await says('Waiting for the computer');
  await look('10-code');
  // What the dialog points to is there.
  await page.eval(`window.later = 4 * 60 * 1000`);
  await says('Check the points below');
  assert.ok(await page.eval(`document.querySelector('#setup-help').open`));
  assert.match(await text(), /reach agents\.example\.test on TCP port 9443/);
  await page.eval('window.later = 0');
  await page.key('Escape', 27);
  await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');
});
