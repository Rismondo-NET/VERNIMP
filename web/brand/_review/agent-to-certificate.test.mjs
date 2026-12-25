// From "Install an agent…" to the review of the first certificate, with the keyboard in a narrow window, in the real
// console on the development server. Every refusal on the way is solved where it appears: no port for agents, a computer
// from an unknown network, a place that is not allowed on the computer, an address that is not one of the devices.
// The computer is a double that speaks the protocol of the agent. A development build has no agent to download and no
// settings with a restart, so the page adds both. server-settings.test.mjs turns the port on at a real server.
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
const js = JSON.stringify, NAME = 'app01.example.test', OUTSIDE = '10.40.0.10';

test('from "Install an agent…" to the review of the first certificate', async () => {
  const outDir = mkdtempSync(join(tmpdir(), 'vernimp-agent-to-certificate-'));
  let dev, browser, working = false, contact = Promise.resolve(), allowed = false, harbor = false;
  try {
    if (shots) mkdirSync(shots, { recursive: true });
    dev = await startDevServer({ root, outDir, go: 'go' });
    const { info } = dev, client = dev.client(), admin = { username: 'admin', password: randomUUID() };
    const must = async (method, path, body) => {
      const answer = await client.call(method, '/api/v1/' + path, body);
      assert.ok(answer.status < 300, `${path}: ${answer.status} ${js(answer.body)}`);
      return answer.body;
    };
    const fixture = async (name) => assert.deepEqual(await dev.control('POST', '/fixture/' + name), { ok: true }, name);
    await must('POST', 'bootstrap', { ...admin, token: info.bootstrapToken });
    await must('POST', 'session', admin);
    await must('POST', 'ca-profiles', { name: 'Lab CA', directoryUrl: info.ca.directoryUrl, environment: 'lab', tlsRootsPem: info.ca.tlsRootsPem, issuerRootsPem: info.ca.issuerRootsPem, allowLoopback: true });
    await must('POST', 'dns-profiles', { name: 'Lab DNS', provider: info.dnsProviderId, environment: 'lab', zones: [info.zone], allowLoopback: true, credential: { management_url: info.dns.managementUrl, dns_address: info.dns.dnsAddress } });

    browser = await launch({ spki: info.tlsSpkiSha256, shots: shots || outDir, profileRoot: outDir });
    const page = await browser.newPage();
    const seen = (expression, what) => page.wait(expression, what);
    const says = (words, where = '#modal') => seen(`document.querySelector(${js(where)})?.innerText.includes(${js(words)})`, words);
    const mains = (where) => page.eval(`[...document.querySelectorAll('${where} .primary')].filter((b) => b.checkVisibility()).map((b) => b.textContent.trim())`);
    /** Tab until the element has the focus, as a person without a mouse gets there. */
    const reach = async (find, what) => {
      for (let i = 0; i < 120; i++) {
        if (await page.eval(`(() => { const e = ${find}; return !!e && e === document.activeElement; })()`)) return;
        await page.key('Tab', 9);
      }
      assert.fail(`${what} cannot be reached with Tab`);
    };
    const at = (selector) => `document.querySelector(${js(selector)})`;
    const named = (label, where) => `[...document.querySelectorAll('${where} :is(button, a)')].find((b) => b.checkVisibility() && b.textContent.replace(/\\s+/g, ' ').trim() === ${js(label)})`;
    const press = async (find, what) => { await seen(`!!(${find}) && !(${find}).disabled`, what); await reach(find, what); await page.key('Enter', 13, '\r'); };
    const tick = async (selector) => { await seen(`!!${at(selector)}`, selector); await reach(at(selector), selector); await page.key(' ', 32, ' '); };
    /** Nothing overflows and every text can be read, in both colours and in three sizes. */
    const look = async (name) => {
      const problems = [], dialog = await page.eval(`!!document.querySelector('#modal')?.open`);
      for (const scheme of ['light', 'dark']) for (const width of [1920, 1280, 390]) {
        await page.scheme(scheme);
        await page.size(width, 844);
        for (const [what, audit] of [['contrast', CONTRAST], ['overflow', OVERFLOW]]) {
          const result = await page.eval(audit), found = result.bad ?? result.over;
          if (found.length) problems.push(`${name} ${scheme} ${width} ${what}: ${js(found).slice(0, 400)}`);
        }
        if (shots) await page.shot(`${name}-${width}-${scheme}`, { viewport: dialog });
      }
      await page.scheme('light');
      assert.deepEqual(problems, []);
    };

    await page.size(390, 844);
    await page.goto(info.url + '/');
    await seen(`document.querySelector('#gate input[type=password]')`, 'the sign-in');
    await page.fill('#gate input[autocomplete=username]', admin.username);
    await page.fill('#gate input[type=password]', admin.password);
    await page.eval(`document.querySelector('#gate form').requestSubmit()`);
    await seen(`document.querySelector('#main h1')`, 'the console');
    await page.eval(`(() => {
      const V = window.Vernimp, call = V.api.call;
      const setting = { key: 'worker_listen', group: 'listeners', value: '', startValue: '', savedValue: '' };
      const server = { revision: 1, settings: [setting, { ...setting, key: 'listen', group: 'console', value: '192.0.2.1:8443' }], restarting: false, serverAddresses: ['172.17.0.1', '192.0.2.1'], workingJobs: 0 };
      window.saved = []; window.unknown = false;
      V.api.call = async (name, options) => {
        if (name === 'serverSettings') return structuredClone(server);
        if (name === 'reviewServerSettings') return { changes: [{ key: 'worker_listen', from: '', to: options.body.values.worker_listen }], effects: [], workingJobs: 0 };
        if (name === 'saveServerSettings') { window.saved.push(options.body.values); server.revision++; setting.value = setting.savedValue = options.body.values.worker_listen; return { workingJobs: 0 }; }
        const answer = await call(name, options);
        if (name !== 'hosts') return answer;
        const hosts = answer.hosts.map((h) => h.state === 'pending' && window.unknown ? { ...h, environment: 'staging', unassigned: true } : h);
        return { ...answer, hosts, worker_port: setting.value.split(':').pop() || undefined, worker_names: setting.value ? ['agents.example.test'] : undefined, agent_root_sha256: 'e'.repeat(64),
          agent_linux_setup_sha256: { 'agents.example.test': '1'.repeat(64) }, agent_packages: [{ platform: 'linux-amd64', version: '1.1.44', binary_sha256: 'c'.repeat(64) }] };
      };
      location.hash = '#systems?show=agents';
    })()`);

    // 1. No port for agents: said first, and turned on here.
    await press(at('#main .page-header [data-action=agent-downloads], #main [data-action=agent-downloads]'), 'Install an agent…');
    await says('no port is set');
    assert.doesNotMatch(await page.text('#modal'), /names no address|NaN/, 'the port comes before the names');
    assert.equal(await page.exists('[data-setup-platform]'), false, 'nothing to choose before it');
    assert.deepEqual(await mains('#modal'), ['Turn on the port…']);
    await look('1-no-port');
    await press(at('#modal [data-action=agent-port]'), 'Turn on the port…');
    await seen(`document.querySelector('#modal [name=worker_listen]')?.value === '192.0.2.1:8444'`, 'the proposal');
    await look('2-port');
    await press(at('#server-form [type=submit]'), 'Review change');
    await says('VERNIMP restarts.');
    assert.deepEqual(await page.eval('window.saved'), [], 'the review changes nothing');
    await look('3-port-review');
    if (await page.exists('#server-confirm-form input[type=password]')) await page.fill('#server-confirm-form input[type=password]', admin.password);
    await press(at('#server-confirm-form [type=submit]'), 'Save and restart');
    await says('Waiting for the computer');
    assert.deepEqual(await page.eval('window.saved'), [{ worker_listen: '192.0.2.1:8444' }]);
    assert.equal(await page.eval(`location.hash`), '#systems?show=agents', 'the person stayed there');
    await press(at('[data-setup-platform=linux]'), 'Linux');
    assert.match(await page.text('#modal pre'), /agents\.example\.test:8444/);
    await look('4-install');

    // 2. The network of the computer is not known yet. Once it is listed, the open form follows.
    await page.eval('window.unknown = true');
    await fixture('host-asks?name=' + NAME);
    await seen(`document.querySelector('#adopt-environment')`, 'the choice of the environment');
    await look('5-unknown-network');
    await page.eval('window.unknown = false');
    await seen(`!document.querySelector('#adopt-environment') && /Determined by/.test(document.querySelector('#setup-compare').innerText)`, 'the environment of the network');
    // Whoever closes the dialog finds the computer in the list, and its button opens the comparison itself.
    await page.key('Escape', 27);
    await press(at('#agent-rows [data-action=adopt-host]'), 'Compare and confirm… in the list');
    await says('Compare and confirm ' + NAME);
    assert.ok(await page.exists('#modal #adopt-matched'));
    assert.equal(await page.eval('location.hash'), '#systems?show=agents');
    await page.key('Escape', 27);
    await look('6-list');
    await press(at('#main [data-action=agent-downloads]'), 'Install an agent… again');
    await press(at('#modal [data-waits]'), 'Compare');
    await tick('#adopt-matched');
    await look('7-compare');
    await press(at('#adopt-confirm'), 'Confirm computer');
    await seen(`document.querySelector('#modal').innerText.includes('is confirmed') || !!document.querySelector('#modal .approval-lead, #modal [type=password]')`, 'the confirmation');
    await says(NAME + ' is confirmed');
    await fixture('host-works?allowed=false');
    await says(NAME + ' is connected');
    await look('8-connected');
    await press(named('Open the computer', '#modal'), 'Open the computer');

    // From here on the computer is in contact until the end of the test.
    working = true;
    contact = (async () => { while (working) await fixture('host-works?allowed=' + allowed + (harbor ? '&harbor=true' : '')); })();
    contact.catch(() => {});

    // 3. The only place is not allowed on the computer: the commands are there, and the page goes on by itself.
    const [host] = (await must('GET', 'hosts')).hosts;
    await seen(`location.hash.includes(${js(host.id)}) && !document.querySelector('#modal').open`, 'the computer');
    await press(named('Add a certificate…', '#main'), 'Add a certificate…');
    await seen(`document.querySelector('.secure-grant')`, 'the commands for the computer');
    assert.ok(await page.eval(`document.querySelector('[data-detail=secure-blocked]').open`), 'nothing else can be chosen, so the list is open');
    assert.deepEqual(await page.eval(`[...document.querySelectorAll('.secure-grant pre')].map((e) => e.textContent)`),
      ['sudo vernimp-agent allow --path /etc/nginx/tls', 'sudo vernimp-agent allow --service nginx --unit nginx.service']);
    await look('9-not-allowed');
    await reach(at('.secure-grant [data-action=copy-snippet]'), 'Copy');
    allowed = true;
    await seen(`document.querySelector('[data-place]')`, 'the place, without a click');
    assert.equal(await page.eval(`document.activeElement.dataset.place !== undefined`), true, 'the focus is on the place that opened');

    // 4. The address of the place is no device yet: allowed at the place, and everything chosen stays.
    if (!await page.eval(`document.querySelector('[data-place]').checked`)) await tick('[data-place]');
    await seen(`document.querySelector('[data-name]:checked')`, 'the name');
    await press(at('[data-edit-address]'), 'Change');
    await page.fill('[data-address=host]', OUTSIDE);
    await press(named('Review', '#secure-form'), 'Review');
    await seen(`document.querySelector('[data-allow-address]')`, 'the way to allow the address');
    const refused = await page.text('.secure-check .error-text');
    assert.match(refused, /10\.40\.0\.10/);
    assert.doesNotMatch(refused, /::ffff/);
    await look('10-outside');
    await press(at('[data-allow-address]'), 'Allow this address…');
    await seen(`document.querySelector('[data-allow-review] [data-review-selected] button')`, 'the review of the address');
    assert.ok(!js(await must('GET', 'device-addresses').catch(() => '')).includes(OUTSIDE), 'the review changes nothing');
    assert.deepEqual(await mains('main'), ['Allow address'], 'one main button');
    await look('11-allow');
    if (await page.exists('[data-allow-review] input[type=password]')) await page.fill('[data-allow-review] input[type=password]', admin.password);
    await press(at('[data-allow-review] [data-review-selected] button.primary, [data-allow-review] [data-review-selected] button:last-of-type'), 'Allow');
    await seen(`document.querySelector('#secure-confirm')`, 'the review of the certificate');
    const review = await page.text('main');
    assert.match(review, new RegExp(NAME.replaceAll('.', '\\.')));
    assert.match(review, /10\.40\.0\.10/);
    assert.match(review, /Nothing is ordered or delivered yet\. 10\.40\.0\.10 stays allowed, also if you discard this\./);
    assert.deepEqual((await must('GET', 'certificates')).certificates, []);
    await look('12-review');

    // 5. Harbor on the same host with a recursive grant covering its directory: Steps for the computer never rewrites or removes it.
    harbor = true;
    await page.eval(`location.hash = '#hosts/' + encodeURIComponent(${js(host.id)})`);
    await seen(`document.querySelector('[data-action=inspect-host]')`, 'the computer page');
    await page.click('[data-action=inspect-host]');
    await seen(`document.querySelector('[data-action=linux-host-steps]')`, 'Harbor steps button');
    await page.click('[data-action=linux-host-steps]');
    await says('Deliver the certificate files of Harbor');
    const harborSteps = await page.text('#modal');
    assert.doesNotMatch(harborSteps, /allow --path|allow --remove/, 'Harbor steps never emit allow or remove for a recursive grant');
    assert.match(harborSteps, /\/etc\/nginx\/tls\/harbor is already allowed on this computer/);
    assert.match(harborSteps, /sudo vernimp-agent status/);
    await look('13-harbor-recursive');
    await page.click('#host-steps-close');
    await seen(`!document.querySelector('#modal').open`, 'Harbor steps closed');

    assert.deepEqual(page.problems.filter((p) => !/40\d|not found/i.test(p)), [], 'no script errors');
    working = false;
    await contact;
  } finally {
    working = false;
    await contact.catch(() => {});
    await browser?.close();
    await dev?.stop();
    rmSync(outDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
});
