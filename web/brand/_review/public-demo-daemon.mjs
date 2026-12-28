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
import { startDevServer } from './devserver.mjs';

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

// The development appliance and an independent vernimpd running from a disposable
// database. Only the daemon can persist network settings and restart after Save.
export async function firstRun(walk) {
  const root = fileURLToPath(new URL('../../../', import.meta.url));
  const dir = mkdtempSync(join(tmpdir(), 'vernimp-console-'));
  const windows = process.platform === 'win32';
  const exe = join(dir, windows ? 'vernimpd.exe' : 'vernimpd');
  const localGo = join(root, '.tools', 'go', 'bin', windows ? 'go.exe' : 'go');
  const go = existsSync(localGo) ? localGo : 'go';
  const capture = process.argv.includes('--screens');
  const shots = process.env.VERNIMP_CHECK_SHOTS;
  let child, browser, appliance;
  try {
    execFileSync(go, ['build', '-o', exe, './cmd/vernimpd'], { cwd: root, stdio: 'inherit' });
    const first = await freePort();
    const config = join(dir, 'vernimpd.json');
    const token = randomBytes(32).toString('base64url');
    for (const part of ['state', 'etc']) mkdirSync(join(dir, part), { mode: 0o700 });
    // A certificate of its own, made by the generator that comes with Go. It is valid for this test only.
    const goRoot = execFileSync(go, ['env', 'GOROOT'], { cwd: root, encoding: 'utf8' }).trim();
    const generator = join(goRoot, 'src', 'crypto', 'tls', 'generate_cert.go');
    execFileSync(join(goRoot, 'bin', windows ? 'go.exe' : 'go'), ['run', generator, '-host', '127.0.0.1', '-ecdsa-curve', 'P256', '-duration', '24h'], { cwd: join(dir, 'etc'), stdio: 'inherit' });
    writeFileSync(join(dir, 'etc', 'kek'), randomBytes(32), { mode: 0o600 });
    writeFileSync(join(dir, 'etc', 'bootstrap'), token, { mode: 0o600 });
    writeFileSync(config, JSON.stringify({ listen: `127.0.0.1:${first}`, database: 'state/vernimp.db', kek_file: 'etc/kek', bootstrap_token_file: 'etc/bootstrap', allowed_hosts: ['127.0.0.1'],
      tls_cert: 'etc/cert.pem', tls_key: 'etc/key.pem',
      static_dir: join(root, 'web', 'static'), brand_dir: join(root, 'web', 'brand'), lab_networks: [], staging_directories: [] }), { mode: 0o600 });
    // A start makes no database, and vernimpd init answers on a terminal only.
    appliance = await startDevServer({ root, go, outDir: dir });
    execFileSync(appliance.child.spawnfile, ['-new-database', config], { cwd: root, stdio: 'inherit' });
    let log = '';
    child = spawn(exe, ['-config', config], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
    for (const stream of [child.stdout, child.stderr]) stream.on('data', (chunk) => { log += chunk; });
    const spki = await publicKeyHash(first, () => assert.equal(child.exitCode, null, log));
    browser = await launch({ spki, shots: shots || join(dir, 'screens') });
    const page = await browser.newPage({ height: 900 });
    await walk({ page, url: 'https://127.0.0.1:' + first, bootstrapToken: token, device: appliance.info.device, capture });
    assert.deepEqual(await page.external(), []);
    assert.deepEqual(page.problems.filter((p) => !/Failed to fetch|ERR_CONNECTION_RESET|404|503/.test(p)), []);
  } finally {
    await appliance?.stop();
    await browser?.close();
    if (child && child.exitCode === null) {
      const exited = new Promise((done) => child.once('exit', done));
      child.kill();
      await exited;
    }
    rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 200 });
  }
}
