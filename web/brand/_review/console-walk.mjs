// Each walk owns a separate loopback server and Edge profile. Timings
// use fixed labels so logs never contain form contents or page URLs.
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';

export async function runConsoleWalk(name, walk) {
  let started = performance.now();
  function phase(label) {
    const end = performance.now();
    console.log(`${name} ${label} ${Math.round(end - started)} ms`);
    started = end;
  }

  const root = fileURLToPath(new URL('../../../', import.meta.url));
  const outDir = mkdtempSync(join(tmpdir(), 'vernimp-console-'));
  const localGo = join(root, '.tools', 'go', 'bin', 'go.exe');
  const dev = await startDevServer({ root, outDir, go: existsSync(localGo) ? localGo : 'go' });
  phase('devserver');
  const shots = process.env.VERNIMP_CHECK_SHOTS || join(outDir, 'screens');
  const capture = process.argv.includes('--screens');
  if (capture) console.log(shots);

  try {
    const browser = await launch({ spki: dev.info.tlsSpkiSha256, shots });
    try {
      const page = await browser.newPage();
      phase('browser');
      await walk({ page, browser, dev, capture, phase });
      assert.deepEqual(page.problems.filter((p) => !/404|not found/i.test(p)), [], 'no script errors');
      assert.deepEqual(await page.external(), []);
    } finally {
      await browser.close();
    }
  } finally {
    await dev.stop();
    phase('cleanup');
  }
}
