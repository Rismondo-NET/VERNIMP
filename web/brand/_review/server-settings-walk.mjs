// The Server settings page against the real vernimpd on loopback: a saved change with its restart, a refusal at
// its field, the way back to the start value, and a console address that is tried, taken back and kept.
// Everything runs in one temporary folder. Only the processes started here are ever stopped.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { connect } from 'node:tls';
import { fileURLToPath } from 'node:url';
import { launch, sleep } from './browser.mjs';
import { CONTRAST, OVERFLOW } from './layout-audit.mjs';

const freePort = () => new Promise((done, fail) => {
  const server = createServer().once('error', fail).listen(0, '127.0.0.1', () => { const { port } = server.address(); server.close(() => done(port)); });
});
/** The public-key hash of the certificate the server made for itself, once it answers. */
async function publicKeyHash(port, running) {
  for (let i = 0; i < 300; i++) {
    running();
    const raw = await new Promise((done) => {
      const socket = connect({ host: '127.0.0.1', port, rejectUnauthorized: false }, () => { done(socket.getPeerCertificate().raw); socket.destroy(); });
      socket.once('error', () => done(null));
    });
    if (raw) return createHash('sha256').update(new X509Certificate(raw).publicKey.export({ type: 'spki', format: 'der' })).digest('base64');
    await sleep(100);
  }
  throw new Error('vernimpd did not start');
}

/** shots: takes screenshots there. look: takes its own at the end instead, on the open page. */
export async function serverSettingsWalk({ shots, look } = {}) {
  const root = fileURLToPath(new URL('../../../', import.meta.url));
  const dir = mkdtempSync(join(tmpdir(), 'vernimp-console-'));
  const windows = process.platform === 'win32';
  const exe = join(dir, windows ? 'vernimpd.exe' : 'vernimpd');
  const localGo = join(root, '.tools', 'go', 'bin', windows ? 'go.exe' : 'go');
  const go = existsSync(localGo) ? localGo : 'go';
  let child, browser;
  try {
    execFileSync(go, ['build', '-o', exe, './cmd/vernimpd'], { cwd: root, stdio: 'inherit' });
    const first = await freePort();
    const config = join(dir, 'vernimpd.json');
    const token = randomBytes(32).toString('base64url');
    for (const part of ['state', 'etc']) mkdirSync(join(dir, part));
    // A certificate of its own, made by the generator that comes with Go. It is valid for this test only.
    const generator = join(execFileSync(go, ['env', 'GOROOT'], { cwd: root, encoding: 'utf8' }).trim(), 'src', 'crypto', 'tls', 'generate_cert.go');
    execFileSync(go, ['run', generator, '-host', '127.0.0.1', '-ecdsa-curve', 'P256', '-duration', '24h'], { cwd: join(dir, 'etc'), stdio: 'ignore' });
    writeFileSync(join(dir, 'etc', 'kek'), randomBytes(32), { mode: 0o600 });
    writeFileSync(join(dir, 'etc', 'bootstrap'), token, { mode: 0o600 });
    writeFileSync(config, JSON.stringify({ listen: `127.0.0.1:${first}`, database: 'state/vernimp.db', kek_file: 'etc/kek', bootstrap_token_file: 'etc/bootstrap', allowed_hosts: ['127.0.0.1'],
      tls_cert: 'etc/cert.pem', tls_key: 'etc/key.pem',
      static_dir: join(root, 'web', 'static'), brand_dir: join(root, 'web', 'brand'), lab_networks: ['10.40.0.0/24'], staging_zones: ['staging.example.test'] }), { mode: 0o600 });
    // A start makes no database, and vernimpd init answers on a terminal only.
    execFileSync(go, ['run', './cmd/vernimp-devserver', '-new-database', config], { cwd: root, stdio: 'inherit' });
    let log = '';
    child = spawn(exe, ['-config', config], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
    for (const stream of [child.stdout, child.stderr]) stream.on('data', (chunk) => { log += chunk; });
    const spki = await publicKeyHash(first, () => assert.equal(child.exitCode, null, log));
    browser = await launch({ spki, shots: shots || join(dir, 'screens') });
    const page = await browser.newPage({ height: 900 });
    await walk(page, { first, token, password: `Console-${randomBytes(12).toString('hex')}!`, capture: !!shots && !look });
    await look?.(page);
    // Requests that a restart cut off are expected. Script errors are not.
    assert.deepEqual(page.problems.filter((problem) => !/Failed to fetch|ERR_|404|503/.test(problem)), []);
  } finally {
    await browser?.close();
    if (child && child.exitCode === null) {
      const exited = new Promise((done) => child.once('exit', done));
      child.kill();
      await exited;
    }
    rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 200 });
  }
}

async function walk(page, { first, token, password, capture }) {
  const origin = (port) => `https://127.0.0.1:${port}`;
  const row = (key) => page.text(`[data-setting="${key}"]`);
  const inDialog = (text, what) => page.wait(`document.querySelector('#modal')?.innerText.includes(${JSON.stringify(text)})`, what || text);
  /** Opens a group the way people do: through the list, or the choice of a narrow window. */
  const show = async (group) => {
    await page.click(`.server-nav a[href="#settings/server/${group}"]`);
    await page.wait(`!!document.querySelector('#server-${group}')`, `the group ${group}`);
  };
  /** Several related values open a dialog, a single one is edited in its row. */
  const change = async (group) => {
    await show(group);
    await page.click(`#server-group :is([data-action="server-settings-edit"], [data-action="server-setting-edit"])`);
  };
  const review = async () => { await page.click('#server-form [type=submit]'); };
  const save = async () => {
    await page.wait(`!!document.querySelector('#server-confirm-form')`, 'the review');
    if (await page.exists('#server-confirm-form input[type=password]')) await page.fill('#server-confirm-form input[type=password]', password);
    await page.click('#server-confirm-form [type=submit]');
  };
  const shot = async (name, options) => {
    if (!capture) return;
    for (const width of [390, 1280, 1920]) for (const scheme of ['light', 'dark']) {
      await page.size(width, 900);
      await page.scheme(scheme);
      await page.shot(`${name}-${width}-${scheme}`, options);
    }
    await page.size(1280, 900);
  };
  const open = async (port) => {
    // A new installation opens its setup guide first.
    await page.goto(`${origin(port)}/#settings/server`);
    await page.wait(`!!document.querySelector('.setting-row') || location.hash !== '#settings/server'`, 'the console', 15000);
    await page.eval(`location.hash = '#settings/server'`);
    await page.wait(`!!document.querySelector('.setting-row')`, 'the server settings', 15000);
  };

  await page.goto(origin(first) + '/');
  await page.eval(`(async () => {
    const send = async (path, body) => { const r = await fetch('/api/v1/' + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); if (!r.ok) throw new Error(path + ' ' + r.status + ' ' + await r.text()); };
    await send('bootstrap', { username: 'admin', token: ${JSON.stringify(token)}, password: ${JSON.stringify(password)} });
    await send('session', { username: 'admin', password: ${JSON.stringify(password)} });
  })()`);
  await page.goto('about:blank');
  await open(first);

  // Every value is shown with its origin, in words and without a key of the file.
  assert.match(await row('listen'), new RegExp(`127\\.0\\.0\\.1:${first}`));
  for (const group of await page.eval(`[...document.querySelectorAll('.server-nav a')].map((a) => a.hash.split('/').pop())`)) {
    await show(group);
    const words = await page.eval(`[...document.querySelectorAll('#main .panel-title, #main .setting-list, #main p.hint')].map((el) => el.textContent).join(' ')`);
    assert.doesNotMatch(words, /[a-z]+_[a-z]+|\.json/, `${group} names no key of the file`);
  }
  assert.match(await page.text('[data-setting="database"]'), /Database.*vernimp\.db/);
  await show('devices');
  assert.match(await row('lab_networks'), /10\.40\.0\.0\/24/);
  await show('console');
  await shot('01-page');

  // A setting is found by a common word, and the result leads to its row.
  const search = (words) => page.eval(`(() => { const field = document.querySelector('#server-search'); field.focus(); field.value = ${JSON.stringify(words)}; field.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  await search('nothing like this');
  assert.match(await page.text('#server-results'), /No setting found/);
  await search('port');
  assert.match(await page.text('#server-results'), /EST.*Listeners/);
  assert.equal(await page.eval(`document.querySelector('#server-group').hidden`), true);
  await shot('02-search');
  await page.click('#server-results a[href$="setting=est_listen"]');
  await page.wait(`document.activeElement?.closest('[data-setting]')?.dataset.setting === 'est_listen'`, 'the row of the result');
  assert.equal(await page.eval(`document.querySelector('#server-search').value`), '');

  // A change is reviewed, confirmed with the password, and the page waits for the restart.
  await change('background');
  assert.equal(await page.exists('#modal[open]'), false, 'one value is edited in its row');
  await shot('03-edit-in-place');
  await page.click('#server-form [type=submit]');
  await page.wait(`/Nothing is changed yet/.test(document.querySelector('#server-inline')?.innerText)`, 'the refusal in the row');
  await page.clickText('Cancel', '#server-inline');
  assert.equal(await page.eval(`document.activeElement?.dataset.action`), 'server-setting-edit', 'the focus returns to the button');
  await page.click('[data-action="server-setting-edit"]');
  await page.fill('[name=tick_seconds]', '5');
  await review();
  await inDialog('VERNIMP restarts.');
  assert.match(await page.text('.server-changes'), /Now: 2 seconds.*Then: 5 seconds/);
  await shot('04-review', { viewport: true });
  await page.click('[data-server-back]');
  assert.equal(await page.eval(`document.querySelector('[name=tick_seconds]').value`), '5', 'going back keeps the entry');
  await review();
  await save();
  await page.wait(`!document.querySelector('#modal')?.open && /5 seconds/.test(document.querySelector('[data-setting=tick_seconds] dd')?.textContent)`, 'the restart with the new interval');
  assert.match(await row('tick_seconds'), /5 seconds.*Changed.*Start value: 2 seconds · Set by admin/);

  // A refusal stays at its field, and the entry with it.
  await change('listeners');
  await page.fill('[name=est_listen]', `127.0.0.1:${first}`);
  await shot('05-edit', { viewport: true });
  await review();
  await inDialog('One field needs attention. Nothing was changed.');
  assert.equal(await page.eval(`document.querySelector('[name=est_listen]').getAttribute('aria-invalid')`), 'true');
  assert.match(await page.eval(`document.querySelector('[name=est_listen]').closest('.field').innerText`), /port|address/i);
  await shot('06-refused', { viewport: true });
  await page.key('Escape', 27);

  // Names with their servers, one row each.
  await change('dns');
  await page.clickText('Add zone', '#modal');
  await page.fill('[data-pair-name]', 'lab.example.test');
  await review();
  await inDialog('Fill in both fields of the row, or remove it.');
  await page.fill('[data-pair-value]', '10.0.0.53:53, 10.0.0.54:53');
  await shot('07-pairs', { viewport: true });
  await review();
  await save();
  await page.wait(`!document.querySelector('#modal')?.open && /lab\\.example\\.test/.test(document.querySelector('[data-setting=dns_zone_servers] dd')?.textContent)`, 'the restart with the zone');
  await shot('08-changed');

  // The port for agents is turned on from "Install an agent…", which goes on after the restart.
  await page.eval(`location.hash = '#systems?show=agents'`);
  await page.wait(`!!document.querySelector('#main [data-action=agent-downloads]')`, 'the agents');
  await page.click('#main [data-action=agent-downloads]');
  await inDialog('no port is set');
  await page.click('#modal [data-action=agent-port]');
  await page.wait(`!!document.querySelector('#modal [name=worker_listen]')`, 'the address for agents');
  await page.fill('[name=worker_listen]', '203.0.113.9:8444');
  await review();
  await inDialog('Nothing was changed.', 'the refusal of an address that this server does not have');
  const agents = await freePort();
  await page.fill('[name=worker_listen]', `127.0.0.1:${agents}`);
  await review();
  await inDialog('VERNIMP restarts.');
  await save();
  await page.wait(`document.querySelector('#modal')?.open && !!document.querySelector('#setup-steps') && !document.querySelector('#modal [data-action=agent-port]')`, 'the setup of the agent after the restart');
  assert.equal(await page.eval(`Vernimp.api.call('hosts').then((h) => h.worker_port)`), String(agents));
  await page.key('Escape', 27);
  await open(first);

  // Back to the start value.
  await show('background');
  await page.click('[data-action="server-setting-start"][data-key="tick_seconds"]');
  await inDialog('Start value from the installation');
  await save();
  await page.wait(`!document.querySelector('#modal')?.open && /2 seconds/.test(document.querySelector('[data-setting=tick_seconds] dd')?.textContent)`, 'the start value');

  // A new enrollment profile. EST needs its listener and the server address, and this server has no address yet.
  const settings = async () => {
    await page.eval(`location.hash = '#settings/server'`);
    await page.wait(`!!document.querySelector('.setting-row')`, 'the server settings');
  };
  const newProfile = async () => {
    await page.eval(`location.hash = '#settings/scep/new'`);
    await page.wait(`!!document.querySelector('#scep-profile [name=protocol]')`, 'the form of a new profile');
  };
  const protocol = () => page.eval(`[...document.querySelectorAll('#scep-profile [name=protocol]')].map((o) => [o.value, o.checked, o.disabled].join(' '))`);
  const explained = () => page.eval(`document.querySelector('#scep-profile [name=protocol]').closest('[role=radiogroup]').getAttribute('aria-describedby').split(' ').map((id) => document.getElementById(id)?.innerText || '').join(' ').trim()`);
  /** Creates what the open form says, and returns the protocol that its page shows. */
  const create = async (name) => {
    await page.fill('#scep-profile [name=name]', name);
    await page.fill('#scep-profile [name=dns]', '*.printers.example.test');
    await page.eval(`(() => { const ca = document.querySelector('#scep-profile [name=caId]'); ca.value = [...ca.options].find((o) => o.text.includes('Example Lab CA')).value; ca.dispatchEvent(new Event('change', { bubbles: true })); })()`);
    await page.click('#scep-profile-submit');
    await page.wait(`/^#settings\\/scep\\/(?!new)/.test(location.hash) && document.querySelector('#main h1')?.textContent.includes(${JSON.stringify(name)})`, `the page of ${name}`);
    return page.eval(`[...document.querySelectorAll('#main dt')].find((dt) => dt.textContent === 'Protocol').nextElementSibling.textContent`);
  };
  await page.eval(`Vernimp.api.call('createIssuingRoot', { body: { name: 'Example Lab CA', environment: 'lab' } }).then(() => true)`);
  await change('listeners');
  await page.fill('[name=est_listen]', `127.0.0.1:${await freePort()}`);
  await review();
  await save();
  await page.wait(`!document.querySelector('#modal')?.open && /127/.test(document.querySelector('[data-setting=est_listen] dd')?.textContent)`, 'the restart with the listener');
  await newProfile();
  assert.deepEqual(await protocol(), ['scep true false', 'est false true']);
  assert.match(await explained(), /^The server address is not set\. SCEP and EST profiles both need it\. Set it under Settings → Server settings → Console access → Server address\./);
  await shot('12-no-server-address', { viewport: true });
  await settings();

  // A new console address is tried first. Taken back, the old one stays.
  // The port is chosen right before it is used, so nothing else takes it in between.
  const tryAddress = async (pictures) => {
    const port = await freePort();
    await change('console');
    await page.fill('[name=listen]', `127.0.0.1:${port}`);
    await page.fill('[name=public_url]', origin(port));
    await review();
    await page.wait(`!!document.querySelector('[data-server-trial], #server-form [aria-invalid=true], #server-form .form-error:not(:empty)')`, 'the notice about the trial');
    assert.ok(await page.exists('[data-server-trial]'), await page.text('#modal'));
    if (pictures) await shot('09-trial-review', { viewport: true });
    await save();
    await page.wait(`!!document.querySelector('#modal a.primary')`, 'the link to the new address');
    assert.equal(await page.eval(`document.querySelector('#modal a.primary').href`), `${origin(port)}/#settings/server`);
    if (pictures) await shot('10-open-new-address', { viewport: true });
    for (let i = 0; i < 100; i++) {
      try { await publicKeyHash(port, () => {}); break; } catch { /* still starting */ }
    }
    await open(port);
    await page.wait(`!!document.querySelector('.server-trial')`, 'the question at the new address');
    return port;
  };
  await tryAddress(true);
  await shot('11-trial');
  await page.clickText('Restore previous values', '.server-trial');
  await publicKeyHash(first, () => {});
  await open(first);
  await page.wait(`!!document.querySelector('.setting-row') && !document.querySelector('.server-trial')`, 'the previous address');
  assert.match(await row('listen'), new RegExp(`127\\.0\\.0\\.1:${first}`));
  const kept = await tryAddress();
  await page.clickText('Keep this address', '.server-trial');
  await page.wait(`!document.querySelector('.server-trial') && /Set by admin/.test(document.querySelector('[data-setting=listen]')?.textContent)`, 'the kept address');
  assert.match(await row('listen'), new RegExp(`127\\.0\\.0\\.1:${kept}.*Start value: 127\\.0\\.0\\.1:${first}`));

  // Now there is a server address too, so EST can be chosen, with the keyboard as well.
  await newProfile();
  assert.deepEqual(await protocol(), ['scep true false', 'est false false']);
  assert.match(await explained(), /^The device must support the protocol\./);
  await shot('13-est-on', { viewport: true });
  await page.eval(`document.querySelector('#scep-profile [name=protocol]').focus()`);
  await page.key('ArrowDown', 40);
  await page.wait(`!!document.querySelector('#scep-profile [name=estKeyTypes]')`, 'the fields of EST');
  assert.deepEqual(await protocol(), ['scep false false', 'est true false']);
  assert.equal(await create('Access points'), 'EST');

  // With the listener off EST stays visible. The form says what is missing and leads there.
  await settings();
  await show('listeners');
  await page.click('[data-action="server-setting-start"][data-key="est_listen"]');
  await inDialog('Start value from the installation');
  await save();
  await page.wait(`!document.querySelector('#modal')?.open && !/127/.test(document.querySelector('[data-setting=est_listen] dd')?.textContent)`, 'the restart without the listener');
  await newProfile();
  assert.deepEqual(await protocol(), ['scep true false', 'est false true']);
  assert.match(await explained(), /^EST is not available because its listener has no address\. Set it under Settings → Server settings → Listeners → EST\. The device must support/);
  for (const width of [390, 1280, 1920]) for (const scheme of ['light', 'dark']) {
    await page.size(width, 900);
    await page.scheme(scheme);
    assert.deepEqual((await page.eval(CONTRAST)).bad, [], `contrast of the form at ${width} in ${scheme}`);
    assert.deepEqual((await page.eval(OVERFLOW)).over, [], `the form at ${width} in ${scheme}`);
  }
  await page.size(1280, 900);
  await page.scheme('light');
  await shot('14-est-off', { viewport: true });
  // The arrow skips what cannot be chosen, and the next stop is the way to turn it on.
  await page.eval(`document.querySelector('#scep-profile [name=protocol]').focus()`);
  await page.key('ArrowDown', 40);
  assert.deepEqual(await protocol(), ['scep true false', 'est false true']);
  await page.key('Tab', 9);
  assert.equal(await page.eval(`document.activeElement.getAttribute('href')`), '#settings/server/listeners?setting=est_listen');
  await page.key('Enter', 13, '\r');
  await page.wait(`document.activeElement?.closest('[data-setting]')?.dataset.setting === 'est_listen'`, 'the setting of the listener');
  await newProfile();
  assert.equal(await create('Office printers'), 'SCEP', 'SCEP needs no EST listener');
  await settings();
}
