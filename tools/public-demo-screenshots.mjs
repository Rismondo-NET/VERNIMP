// Capture the same in-memory artifact that the public preview serves.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { launch } from '../web/brand/_review/browser.mjs';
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
  ['certificate', 'certificates/crt_fw', 'Authentication portal'],
  ['failed-delivery', 'deployments/dep_vpn2', 'vpn.example.test:10428'],
  ['discovery', 'discovery', 'archive.example.test'],
];
const assets = await assemble();
const server = await preview(assets, 0);
const url = `http://127.0.0.1:${server.address().port}${prefix}`;
const scratch = check && await mkdtemp(join(tmpdir(), 'vernimp-images-'));
let browser;
try {
  browser = await launch({ shots: scratch || destination, flags: ['--lang=en-US', '--force-color-profile=srgb'] });
  for (const width of [1280, 390]) {
    const target = width === 390 ? narrow : destination;
    if (!check) await mkdir(target, { recursive: true });
    for (const scheme of ['light', 'dark']) {
      const page = await browser.newPage({ width, height: width === 390 ? 844 : 1080, scheme, context: await browser.newContext() });
      await page.cdp('Emulation.setLocaleOverride', { locale: 'en-US' });
      await page.cdp('Emulation.setTimezoneOverride', { timezoneId: 'UTC' });
      await page.cdp('Emulation.setEmulatedMedia', { features: [
        { name: 'prefers-color-scheme', value: scheme }, { name: 'prefers-reduced-motion', value: 'reduce' },
      ] });
      await page.cdp('Page.addScriptToEvaluateOnNewDocument', { source: `{
        const now = Date.parse('2026-12-15T12:00:00Z');
        window.Date = class extends Date {
          constructor(...args) { super(...(args.length ? args : [now])); }
          static now() { return now; }
        };
      }` });
      for (const [name, path, evidence] of pages) {
        const hash = '#' + path;
        await page.cdp('Page.navigate', { url: url + hash });
        await page.wait(`window.Vernimp?.current?.hash === '${hash}' && document.querySelector('#main')?.innerText.includes('${evidence}')`, name);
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
        assert.equal(await page.text('#demo-source'), 'Local working tree build');
        assert.equal(await page.eval('document.documentElement.dataset.theme'), scheme);
        assert.equal(await page.eval('document.documentElement.scrollWidth <= innerWidth && devicePixelRatio === 1'), true, name);
        assert.ok(page.requests.every((r) => r.url.startsWith('data:') || (r.method === 'GET' && r.url.startsWith(url))));
        assert.deepEqual(page.problems, []);
        const file = name + (scheme === 'dark' ? '-dark' : '') + (width === 390 ? '-390' : '') + '.png';
        const clip = width === 390 ? { x: 0, y: 0, width, height: await page.eval('document.documentElement.scrollHeight'), scale: 1 } : undefined;
        const { data } = await page.cdp('Page.captureScreenshot', { format: 'png', captureBeyondViewport: !!clip, clip });
        const bytes = Buffer.from(data, 'base64');
        const output = join(scratch || target, file);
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
    }
  }
} finally {
  await browser?.close();
  server.close();
  if (scratch) await rm(scratch, { recursive: true, force: true });
}
