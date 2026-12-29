// Capture the public preview and the first-run console on a disposable loopback server.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { launch } from '../web/brand/_review/browser.mjs';
import { startDevServer } from '../web/brand/_review/devserver.mjs';
import { assemble, prefix, preview } from './public-demo.mjs';

const { values: { check, out, review } } = parseArgs({ options: {
  check: { type: 'boolean' }, out: { type: 'string' }, review: { type: 'string' },
} });
const root = fileURLToPath(new URL('../', import.meta.url));
const destination = resolve(out || join(root, 'docs/images'));
const narrow = resolve(review || join(root, 'dist/public-demo-review'));
assert.notEqual(destination, narrow, 'Keep narrow review images separate.');
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();
const revision = git('rev-parse', 'HEAD') + (git('status', '--porcelain', '--', 'web', 'tools') ? ' (modified)' : '');
const pages = [
  ['overview', 'overview', 'VPN gateway'],
  ['certificates', 'certificates?entry=crt_vpn', 'vpn.example.test'],
  ['certificate', 'certificates/crt_fw', 'Authentication portal'],
  ['verified-delivery', 'deployments/dep_fw3', 'fw.example.test:443', '.panel:has(#place-bnd_fw_admin)'],
  ['failed-delivery', 'deployments/dep_vpn2', 'vpn.example.test:10428'],
  ['discovery', 'discovery', 'archive.example.test'],
];
const assets = await assemble();
const server = await preview(assets, 0);
const url = `http://127.0.0.1:${server.address().port}${prefix}`;
const scratch = await mkdtemp(join(tmpdir(), 'vernimp-images-'));
let browser, dev;

async function setTheme(page, scheme) {
  await page.cdp('Emulation.setEmulatedMedia', { features: [
    { name: 'prefers-color-scheme', value: scheme }, { name: 'prefers-reduced-motion', value: 'reduce' },
  ] });
}

async function prepare(page, scheme) {
  await page.cdp('Emulation.setLocaleOverride', { locale: 'en-US' });
  await page.cdp('Emulation.setTimezoneOverride', { timezoneId: 'UTC' });
  await setTheme(page, scheme);
  await page.cdp('Page.addScriptToEvaluateOnNewDocument', { source: `{
    const now = Date.parse('2026-12-15T12:00:00Z');
    window.Date = class extends Date {
      constructor(...args) { super(...(args.length ? args : [now])); }
      static now() { return now; }
    };
  }` });
}

async function capture(page, name, width, scheme, selector) {
  const target = width === 390 ? narrow : destination;
  if (!check) await mkdir(target, { recursive: true });
  await page.eval(`(async () => {
    const root = document.documentElement;
    for (const [token, font] of [['ui', 'Liberation Sans'], ['mono', 'Liberation Mono']]) {
      await new FontFace('verify', 'local("' + font + '")').load();
      root.style.setProperty('--font-' + token, '"' + font + '"');
    }
    await document.fonts.ready;
    await Promise.all([...document.images].map(img => img.decode()));
    window.scrollTo(0, 0);
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  })()`);
  assert.equal(await page.eval('document.documentElement.dataset.theme'), scheme);
  assert.equal(await page.eval('document.documentElement.scrollWidth <= innerWidth && devicePixelRatio === 1'), true, name);
  assert.deepEqual(page.problems, []);
  const file = name + (scheme === 'dark' ? '-dark' : '') + (width === 390 ? '-390' : '') + '.png';
  const clip = selector ? await page.eval(`(() => {
    const element = document.querySelector('${selector}');
    const box = element.getBoundingClientRect();
    const pad = element.id === 'modal' ? 0 : 12;
    const x = Math.max(0, Math.floor(box.left) - pad), y = Math.max(0, Math.floor(box.top) - pad);
    // End the warning after the fingerprint check, before the separate CA trust instructions.
    const bottom = element.id === 'first-administrator'
      ? document.querySelector('#gate-ca h2:last-of-type').getBoundingClientRect().top : box.bottom + pad;
    return { x, y, width: Math.min(innerWidth, Math.ceil(box.right) + pad) - x, height: Math.ceil(bottom) - y, scale: 1 };
  })()`) : width === 390 ? { x: 0, y: 0, width, height: await page.eval('document.documentElement.scrollHeight'), scale: 1 } : undefined;
  const { data } = await page.cdp('Page.captureScreenshot', { format: 'png', captureBeyondViewport: !!clip, clip });
  const bytes = Buffer.from(data, 'base64');
  const output = join(check ? scratch : target, file);
  await writeFile(output, bytes);
  let status = '';
  if (check) {
    const old = await readFile(join(target, file)).catch((error) => {
      if (error.code !== 'ENOENT') throw error;
    });
    status = !old ? 'missing' : old.equals(bytes) ? 'identical' : 'different';
    if (status !== 'identical') process.exitCode = 1;
  }
  console.log(revision, createHash('sha256').update(bytes).digest('hex'), join(target, file), status);
}

// The public viewer cannot create an account or change settings. Use the same
// development server and agent package fixtures as the console tests.
async function setup() {
  const page = await browser.newPage({ width: 1280, height: 1080, context: await browser.newContext() });
  await prepare(page, 'light');
  const shown = (selector) => page.wait(`document.querySelector('${selector}')?.checkVisibility()`, selector);
  async function example(name, selector) {
    await page.eval('document.activeElement?.blur()');
    for (const width of [1280, 390]) {
      await page.size(width, 1080);
      if (await page.exists('#modal[open]')) {
        const height = await page.eval('document.querySelector("#modal").scrollHeight');
        await page.size(width, Math.ceil((height + 100) * 1.2));
      }
      for (const scheme of ['light', 'dark']) {
        await setTheme(page, scheme);
        await capture(page, name, width, scheme, selector);
      }
    }
    await page.size(1280, 1080);
  }

  const address = 'vernimp-worker.example.test';
  const fingerprint = (label) => createHash('sha256').update(label).digest('hex');
  const root = fingerprint('sample agent root');
  const api = (path, rewrite) => ({ match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/' + path, rewrite });
  await page.rules([
    api('health', (answer) => ({ ...answer, serverTime: '2026-12-15T12:00:00Z' })),
    api('backup-status', (answer) => ({ ...answer, manualBackup: { state: 'ready' } })),
    api('hosts', (answer) => ({
      ...answer, worker_names: [address], worker_port: '9443', agent_root_sha256: root,
      agent_windows_setup_file: { [address]: `VERNIMP-Setup_${address}_9443_${root.slice(0, 16)}.exe` },
      agent_linux_setup_sha256: { [address]: fingerprint('sample script') },
      agent_packages: ['windows-amd64', 'linux-amd64', 'linux-arm64'].map((platform) => ({
        platform, version: '0.1.57', binary_sha256: fingerprint(platform),
        ...(platform === 'windows-amd64' && { setup_sha256: fingerprint('sample setup') }),
      })),
      hosts: answer.hosts.map((host) => ({ ...host, address: '192.0.2.10', environment: 'staging',
        created: '2026-12-15T11:59:00Z', fingerprint: fingerprint(host.hostname), matchCode: undefined })),
    })),
  ]);
  await page.goto(dev.info.url + '/#setup=' + dev.info.bootstrapToken);
  await shown('#bootstrap-form-username');
  await page.fill('#bootstrap-form-username', 'first.admin');
  await page.click('#gate-ca summary');
  assert.equal(await page.visible('#bootstrap-form-token'), false);
  assert.match(await page.text('#gate-ca'), /Compare its SHA-256 fingerprint/);
  await example('administrator', '#first-administrator');

  const password = randomUUID();
  for (const field of ['password', 'repeat']) await page.fill('#bootstrap-form-' + field, password);
  await page.click('#bootstrap-form-submit');
  await shown('[data-action=setup-backup]');
  await example('setup-guide', '.setup-layout');
  await page.click('#setup-next');
  await shown('[data-setup-pick=sources]');
  await page.check('[data-setup-pick=sources][value=own]');
  await shown('#issuing-ca-form-name');
  await page.fill('#issuing-ca-form-name', 'Office test CA');
  assert.equal(await page.eval('document.querySelector("#issuing-ca-form-environment").value'), 'staging');
  await example('certificate-source', '.setup-panel');
  await page.click('#issuing-ca-form-submit');
  await shown('#certificate-form-name');
  await page.fill('#certificate-form-name', 'Test portal');
  await page.fill('#certificate-form-names', 'portal.example.test');
  await example('test-certificate', '.setup-panel');

  await page.goto(dev.info.url + '/?agents#systems?show=agents');
  await shown('#main [data-action=agent-downloads]');
  await page.click('#main [data-action=agent-downloads]');
  await shown('#setup-status');
  assert.match(await page.text('#modal'), /Download for Windows/);
  await example('install-agent', '#modal');
  assert.deepEqual(await dev.control('POST', '/fixture/host-asks?name=web01.example.test'), { ok: true });
  await shown('#adopt-confirm');
  assert.equal(await page.eval('document.querySelector("#adopt-confirm").disabled'), true);
  await example('confirm-computer', '#setup-last');
  assert.deepEqual(await page.external(), []);
}

try {
  dev = await startDevServer({ root, go: 'go', outDir: scratch });
  browser = await launch({ spki: dev.info.tlsSpkiSha256, shots: scratch, flags: ['--lang=en-US', '--force-color-profile=srgb'] });
  for (const width of [1280, 390]) {
    for (const scheme of ['light', 'dark']) {
      const page = await browser.newPage({ width, height: width === 390 ? 844 : 1080, scheme, context: await browser.newContext() });
      await prepare(page, scheme);
      for (const [name, path, evidence, selector] of pages) {
        const hash = '#' + path;
        // End the failed delivery after the next step, before the panel that follows it.
        if (width === 1280) await page.size(width, name === 'failed-delivery' ? 1045 : 1080);
        await page.cdp('Page.navigate', { url: url + hash });
        await page.wait(`window.Vernimp?.current?.hash === '${hash}' && document.querySelector('#main')?.innerText.includes('${evidence}')`, name);
        if (path.includes('entry=')) await page.wait("document.querySelector('.entry-drawer .facts') && !document.querySelector('.entry-drawer').innerText.includes('Loading details')", 'details');
        assert.equal(await page.text('#demo-source'), 'Local working tree build');
        await capture(page, name, width, scheme, selector);
        assert.ok(page.requests.every((r) => r.url.startsWith('data:') || (r.method === 'GET' && r.url.startsWith(url))));
      }
    }
  }
  await setup();
} finally {
  await browser?.close();
  await dev?.stop();
  server.close();
  await rm(scratch, { recursive: true, force: true });
}
