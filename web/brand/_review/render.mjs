// Review tool, not part of the product. Renders local files with the installed Edge over the
// DevTools protocol. No packages and no network. It starts one browser process, closes it
// through the protocol, and as a fallback stops only that process id.
//
//   node render.mjs <jobs.json>
//
// A job: { url, out, width, height, scale?, transparent?, full?, theme?, wait?, eval?, clip? }
// url and out are paths relative to the jobs file. `url` may end in "#route".
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, extname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const jobsFile = resolve(process.argv[2]);
const base = dirname(jobsFile);
const jobs = JSON.parse(readFileSync(jobsFile, 'utf8'));
const edge = [
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
  '/opt/google/chrome/chrome', // Linux
].find(existsSync);
if (!edge) throw new Error('Neither Microsoft Edge nor Google Chrome found');

const profile = mkdtempSync(join(tmpdir(), 'vernimp-render-'));
const child = spawn(
  edge,
  [
    '--headless=new',
    '--remote-debugging-port=0',
    `--user-data-dir=${profile}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--disable-background-networking',
    '--disable-component-update',
    '--disable-sync',
    '--disable-lcd-antialiasing',
    '--hide-scrollbars',
    // Block every host name: only local files may load.
    '--host-resolver-rules=MAP * ~NOTFOUND',
    'about:blank',
  ],
  { stdio: 'ignore' },
);
console.log('edge pid', child.pid);
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

async function main() {
  const portFile = join(profile, 'DevToolsActivePort');
  for (let i = 0; i < 100 && !existsSync(portFile); i++) await sleep(100);
  const [port, path] = readFileSync(portFile, 'utf8').trim().split('\n');
  const socket = new WebSocket(`ws://127.0.0.1:${port}${path}`);
  await new Promise((done, fail) => {
    socket.onopen = done;
    socket.onerror = fail;
  });
  let next = 0;
  const pending = new Map();
  const problems = [];
  let requests = [];
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    if (message.id) {
      const { done, fail } = pending.get(message.id);
      pending.delete(message.id);
      return message.error ? fail(new Error(message.error.message)) : done(message.result);
    }
    const p = message.params;
    if (message.method === 'Runtime.exceptionThrown')
      problems.push(p.exceptionDetails.exception?.description || p.exceptionDetails.text);
    if (message.method === 'Runtime.consoleAPICalled' && ['error', 'warning'].includes(p.type))
      problems.push(p.args.map((a) => a.value ?? a.description).join(' '));
    if (message.method === 'Log.entryAdded' && ['error', 'warning'].includes(p.entry.level))
      problems.push(`${p.entry.text} ${p.entry.url || ''}`);
    if (message.method === 'Network.requestWillBeSent') requests.push(p.request.url);
  };
  const send = (method, params = {}, sessionId) =>
    new Promise((done, fail) => {
      pending.set(++next, { done, fail });
      socket.send(JSON.stringify({ id: next, method, params, sessionId }));
    });

  const external = new Set();
  for (const job of jobs) {
    const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
    const page = (method, params) => send(method, params, sessionId);
    problems.length = 0;
    requests = [];
    for (const domain of ['Page', 'Runtime', 'Log', 'Network']) await page(`${domain}.enable`);
    await page('Emulation.setDeviceMetricsOverride', {
      width: job.width,
      height: job.height,
      deviceScaleFactor: job.scale || 1,
      mobile: false,
    });
    if (job.theme)
      await page('Emulation.setEmulatedMedia', {
        features: [{ name: 'prefers-color-scheme', value: job.theme }],
      });
    if (job.transparent)
      await page('Emulation.setDefaultBackgroundColorOverride', {
        color: { r: 0, g: 0, b: 0, a: 0 },
      });
    const [file, hash] = job.url.split('#');
    const url = pathToFileURL(resolve(base, file)).href + (hash ? '#' + hash : '');
    await page('Page.navigate', { url });
    await sleep(job.wait ?? 400);
    let value;
    if (job.eval) {
      const result = await page('Runtime.evaluate', {
        expression: job.eval,
        returnByValue: true,
        awaitPromise: true,
      });
      value = result.exceptionDetails
        ? 'EVAL FAILED ' + result.exceptionDetails.exception?.description
        : result.result.value;
      await sleep(150);
    }
    if (job.out) {
      let clip;
      if (job.full) {
        const { cssContentSize } = await page('Page.getLayoutMetrics');
        clip = { x: 0, y: 0, width: job.width, height: Math.ceil(cssContentSize.height), scale: 1 };
        await page('Emulation.setDeviceMetricsOverride', {
          width: job.width,
          height: Math.max(job.height, clip.height),
          deviceScaleFactor: job.scale || 1,
          mobile: false,
        });
        await sleep(150);
      }
      const out = resolve(base, job.out);
      const jpeg = extname(out) === '.jpg';
      const shot = await page('Page.captureScreenshot', {
        ...(jpeg ? { format: 'jpeg', quality: 92 } : { format: 'png' }),
        ...(clip ? { clip, captureBeyondViewport: true } : {}),
      });
      mkdirSync(dirname(out), { recursive: true });
      writeFileSync(out, Buffer.from(shot.data, 'base64'));
    }
    for (const r of requests) if (!/^(file|data|about|blob):/.test(r)) external.add(r);
    const report = [job.out || job.url];
    if (value !== undefined) report.push(JSON.stringify(value));
    if (problems.length) report.push('PROBLEMS: ' + problems.join(' | '));
    console.log(report.join('  '));
    await send('Target.closeTarget', { targetId });
  }
  console.log('non-local requests:', external.size ? [...external].join(', ') : 'none');
  await send('Browser.close').catch(() => {});
}

try {
  await main();
} finally {
  await sleep(500);
  if (child.exitCode === null) {
    child.kill(); // only the process started above
    console.log('stopped edge pid', child.pid);
  }
  await sleep(300);
  try {
    rmSync(profile, { recursive: true, force: true });
  } catch {
    console.log('left temporary profile', profile);
  }
}
