// Review tool: starts cmd/vernimp-devserver (the real server on in-process doubles, loopback only)
// and gives the behaviour check a small client for its control port and for the API.
// Nothing here leaves the machine. Only the process id started here is ever stopped.
import { spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { request } from 'node:https';
import { request as httpRequest } from 'node:http';
import { join } from 'node:path';
import { patience } from './browser.mjs';

const name = process.platform === 'win32' ? 'vernimp-devserver.exe' : 'vernimp-devserver';

/** The one program that check.mjs or check-console.ps1 built for all tests. Nobody writes to it or removes it here. */
const shared = () => process.env.VERNIMP_CHECK_SERVER || (process.env.VERNIMP_LOCAL_QA_FAST !== '0' && process.env.VERNIMP_TEST_SERVER);

/** Builds the development server into `outDir` and returns the file. */
export async function buildDevServer({ root, go, outDir }) {
  mkdirSync(outDir, { recursive: true });
  const exe = join(outDir, name);
  const build = spawn(go, ['build', '-trimpath', '-o', exe, './cmd/vernimp-devserver'], { cwd: root, stdio: 'inherit' });
  const code = await new Promise((done) => build.on('exit', done));
  if (code !== 0) throw new Error('go build of the development server failed');
  return exe;
}

/** Starts the development server, the shared one or one built into `outDir`. */
export async function startDevServer({ root, outDir, args = [], go }) {
  const exe = shared() || await buildDevServer({ root, go, outDir });
  const child = spawn(
    exe,
    ['-static', process.env.VERNIMP_CHECK_STATIC || join(root, 'web', 'static'), '-brand', join(root, 'web', 'brand'), ...args],
    { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] },
  );
  // The program has some 70 MB. One built for this run goes with it. Screenshots beside it stay.
  const exited = new Promise((done) => child.once('exit', done)).then(() => exe === shared() ||
    rm(exe, { force: true, maxRetries: 10, retryDelay: 200 }).catch(() => console.log('left the development server', exe)));
  let output = '';
  let errors = '';
  child.stderr.on('data', (chunk) => (errors += chunk));
  let startupTimer;
  const info = await new Promise((done, fail) => {
    child.stdout.on('data', (chunk) => {
      output += chunk;
      if (output.includes('\n')) {
        try {
          done(JSON.parse(output.split('\n')[0]));
        } catch (error) {
          fail(error);
        }
      }
    });
    child.on('exit', (exitCode) => fail(new Error(`the development server exited with ${exitCode}: ${errors}`)));
    startupTimer = setTimeout(() => fail(new Error('the development server did not start')), 60000 * patience);
  }).catch((error) => {
    if (child.exitCode === null) child.kill();
    throw error;
  }).finally(() => clearTimeout(startupTimer));
  const control = async (method, path, body) => {
    const url = new URL(info.controlUrl + path);
    return new Promise((done, fail) => {
      const req = httpRequest(url, { method, headers: body ? { 'Content-Type': 'application/json' } : {} }, (res) => {
        let text = '';
        res.on('data', (chunk) => (text += chunk));
        res.on('end', () => done(text ? JSON.parse(text) : null));
      });
      req.on('error', fail);
      req.end(body ? JSON.stringify(body) : undefined);
    });
  };
  /** An API client with its own cookie and CSRF token, trusting only the server's own certificate. */
  const client = (origin = info.url) => {
    let cookie = '';
    let csrf = '';
    const call = (method, path, body, extraHeaders = {}) =>
      new Promise((done, fail) => {
        const headers = { Accept: 'application/json', ...extraHeaders };
        if (cookie) headers.Cookie = cookie;
        if (csrf) headers['X-CSRF-Token'] = csrf;
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        const req = request(origin + path, { method, headers, ca: info.tlsCertPem }, (res) => {
          let text = '';
          res.on('data', (chunk) => (text += chunk));
          res.on('end', () => {
            const set = res.headers['set-cookie']?.[0];
            if (set) cookie = set.split(';')[0];
            let json = null;
            try {
              json = text ? JSON.parse(text) : null;
            } catch {
              /* not JSON */
            }
            if (json?.csrfToken) csrf = json.csrfToken;
            done({ status: res.statusCode, body: json, headers: res.headers });
          });
        });
        req.on('error', fail);
        req.end(body === undefined ? undefined : JSON.stringify(body));
      });
    return { call };
  };
  const stop = async () => {
    try {
      await control('POST', '/shutdown');
    } catch {
      /* already gone */
    }
    if (child.exitCode === null) {
      // Cancel the losing deadline so a clean shutdown does not keep Node alive.
      let timer;
      try {
        await Promise.race([exited, new Promise(done => { timer = setTimeout(done, 10000 * patience); })]);
      } finally {
        clearTimeout(timer);
      }
    }
    if (child.exitCode === null) child.kill(); // only the process started above
    await exited;
    return child.exitCode;
  };
  return { info, control, client, stop, child, errors: () => errors };
}
