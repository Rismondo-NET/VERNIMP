// The offer of the source code and the license texts: reachable from the sign-in page without a session
// and from the sidebar, readable at both widths and in both color schemes. Loopback only.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-legal-'));
const dev = await startDevServer({ root, outDir, go: 'go' });
let browser;
test('the source code offer and the license texts in a browser', async () => {
  const admin = { username: 'admin', password: randomUUID() };
  assert.equal((await dev.client().call('POST', '/api/v1/bootstrap', { ...admin, token: dev.info.bootstrapToken })).status, 201);
  browser = await launch({ spki: dev.info.tlsSpkiSha256, shots: process.env.VERNIMP_LEGAL_SHOTS || join(outDir, 'screens') });
  const page = await browser.newPage();
  const fits = () => page.eval('document.documentElement.scrollWidth <= innerWidth');
  const link = (scope) => page.eval(`(() => { const a = document.querySelector('${scope} a[href$="/legal/"]');
    return a && { href: a.href, text: a.textContent, target: a.target, height: a.getBoundingClientRect().height }; })()`);
  await page.goto(dev.info.url + '/');
  await page.wait("document.querySelector('#signin-username')", 'the sign-in form', 8000);
  const offered = await link('#sign-in');
  assert.deepEqual([offered.href, offered.text, offered.target], [dev.info.url + '/legal/', 'License and source', '_blank']);
  await page.shot('sign-in');

  for (const [width, scheme] of [[390, 'dark'], [390, 'light'], [1280, 'dark'], [1280, 'light']]) {
    await page.scheme(scheme);
    await page.size(width, 844);
    await page.goto(dev.info.url + '/legal/');
    assert.equal(await page.eval("document.querySelector('h1').textContent"), 'License and source');
    assert.ok(await fits(), `the page is wider than ${width}`);
    // The page brings its own style; the policy must let it apply.
    assert.notEqual(await page.eval("getComputedStyle(document.querySelector('main')).borderRadius"), '0px');
    await page.shot(`legal-${width}-${scheme}`);
  }
  assert.ok((await page.eval("document.querySelector('a').href")).startsWith('https://github.com/Rismondo-NET/VERNIMP'));
  for (const [name, text] of [['LICENSE', 'GNU AFFERO GENERAL PUBLIC LICENSE'], ['NOTICE', 'the VERNIMP authors'], ['THIRD-PARTY-NOTICES', 'modernc.org/sqlite']]) {
    await page.goto(dev.info.url + '/legal/' + name);
    assert.ok((await page.eval('document.body.textContent')).includes(text), name);
  }

  await page.size(1280, 844);
  await page.goto(dev.info.url + '/#overview');
  await page.wait("document.querySelector('#signin-username')", 'the sign-in form', 8000);
  await page.fill('#signin-username', admin.username);
  await page.fill('#signin-password', admin.password);
  await page.click('#sign-in-submit');
  await page.wait("!document.querySelector('#shell').hidden", 'sign in', 8000);
  const inside = await link('.sidebar-footer');
  assert.equal(inside.href, dev.info.url + '/legal/');
  assert.ok(inside.height >= 28, `the link is ${inside.height} px high`);
  await page.shot('sidebar');
  assert.deepEqual(page.state.problems, []);
  console.log('License and source: sign-in page, legal page and sidebar passed');
});

after(async () => {
  await browser?.close();
  await dev.stop();
});
