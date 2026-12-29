// The review browser's start-up, without starting a browser: Edge can hold DevToolsActivePort open
// while it writes it (EBUSY on Windows) or have written half of it. Reading it again a bounded number of
// times is enough; anything else fails with words, and cleanup never reaches beyond what was started here.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { browserCommands, clickAndSettle, IDLE, pageNetwork, patience, poll, readActivePort, removeProfile, sleep, stopTree } from './browser.mjs';

const busy = () => Object.assign(new Error('EBUSY: resource busy or locked'), { code: 'EBUSY' });
const scripted = (answers) => {
  let calls = 0;
  return {
    read: () => {
      const next = answers[Math.min(calls++, answers.length - 1)];
      if (next instanceof Error) throw next;
      return next;
    },
    get calls() { return calls; },
  };
};
const fast = { wait: 0, pause: async () => {}, exists: () => true };

test('a busy or half-written DevToolsActivePort is read again until it is complete', async () => {
  const file = scripted([busy(), busy(), '9222', '9222\n/devtools/browser/abc\n']);
  assert.deepEqual(await readActivePort('port', { ...fast, read: file.read }), { port: '9222', path: '/devtools/browser/abc' });
  assert.equal(file.calls, 4);
  const crlf = scripted(['9223\r\n/devtools/browser/def\r\n']);
  assert.deepEqual(await readActivePort('port', { ...fast, read: crlf.read }), { port: '9223', path: '/devtools/browser/def' });
});

test('the wait is bounded and says why it ended', async () => {
  const file = scripted([busy()]);
  await assert.rejects(readActivePort('port', { ...fast, attempts: 5, read: file.read }), /did not report its debugging port: reading it failed with EBUSY/);
  assert.equal(file.calls, 5);
  await assert.rejects(readActivePort('port', { ...fast, attempts: 3, exists: () => false, read: () => assert.fail('not read') }), /it was not written/);
  await assert.rejects(readActivePort('port', { ...fast, attempts: 3, read: () => 'garbage' }), /it was incomplete/);
});

test('a browser that could not be started ends the wait at once, with its code', async () => {
  const file = scripted(['9222\n/devtools/browser/abc\n']);
  const busyStart = Object.assign(new Error('spawn EBUSY'), { code: 'EBUSY' });
  await assert.rejects(readActivePort('port', { ...fast, read: file.read, failed: () => busyStart }), /Edge did not start: EBUSY/);
  assert.equal(file.calls, 0, 'no port is read from a browser that never ran');
});

test('an unexpected read error is not retried', async () => {
  const strange = Object.assign(new Error('EISDIR'), { code: 'EISDIR' });
  const file = scripted([strange]);
  await assert.rejects(readActivePort('port', { ...fast, read: file.read }), /EISDIR/);
  assert.equal(file.calls, 1);
});

test('cleanup touches only the process it was given, and only while it runs', () => {
  let killed = 0;
  stopTree({ pid: 4242, exitCode: 0, kill: () => killed++ });
  stopTree(null);
  stopTree({ exitCode: null, kill: () => killed++ });
  assert.equal(killed, 0, 'an exited process, or none, is not stopped again');
});

test('the profile is removed with retries for files Edge still holds, and a failure is reported, not thrown', async () => {
  let options;
  assert.equal(await removeProfile('profile-dir', async (_path, o) => { options = o; }), true);
  assert.equal(options.recursive, true);
  assert.ok(options.maxRetries >= 5 && options.retryDelay > 0);
  assert.equal(await removeProfile('profile-dir', async () => { throw busy(); }), false);
});

test('a profile with a file that is still open is gone once the file is closed', async () => {
  const profile = mkdtempSync(join(tmpdir(), 'vernimp-held-'));
  writeFileSync(join(profile, 'lock'), '');
  // Node opens files so that others can delete them. Edge does not, and neither does this.
  const holder = spawn('powershell.exe', ['-NoProfile', '-Command', "$f = [IO.File]::Open($env:HELD, 'Open', 'ReadWrite', 'None'); 'held'; $null = [Console]::In.ReadLine(); $f.Dispose()"],
    { env: { ...process.env, HELD: join(profile, 'lock') }, stdio: ['pipe', 'pipe', 'inherit'] });
  holder.stdin.on('error', () => {}); // when it has ended already
  let removed;
  try {
    const ended = once(holder, 'exit').then(([code]) => assert.fail(`the holder ended with ${code}`));
    ended.catch(() => {}); // it also ends at the end of the test
    await Promise.race([once(holder.stdout, 'data', { signal: AbortSignal.timeout(30000 * patience) }), ended]);
    removed = removeProfile(profile);
    assert.equal(await Promise.race([removed, sleep(300).then(() => 'waits')]), 'waits');
  } finally {
    holder.stdin.end('\n');
  }
  assert.equal(await removed, true);
  assert.equal(existsSync(profile), false);
});

test('a wait asks until there is an answer, says what it waited for, and passes a fault on at once', async () => {
  let asked = 0;
  assert.equal(await poll('the third answer', async () => ++asked === 3 && 'here', 1000, 1), 'here');
  assert.equal(asked, 3);
  await assert.rejects(poll('something', () => false, 5, 1), /^Error: timed out waiting for something$/);
  await assert.rejects(poll(async () => `more, seen ${asked}`, () => false, 0, 1), /waiting for more, seen 3$/);
  asked = 0;
  await assert.rejects(poll('a fault', () => { asked++; throw busy(); }, 1000, 1), /EBUSY/);
  assert.equal(asked, 1, 'a fault is not retried');
  // The machine stood still for longer than the whole wait, and the answer is there now.
  assert.equal(await poll('a late answer', async () => { if (++asked > 2) return true; await sleep(20 * patience); }, 10, 1), true);
});

test('a stalled command fails without its arguments and a late reply is ignored', async () => {
  const socket = { send() {} };
  const send = browserCommands(socket, () => {}, 15);
  await assert.rejects(send('Runtime.evaluate', { expression: 'fixture' }),
    (error) => error.message === 'Runtime.evaluate: Edge did not respond within the deadline');
  const current = send('Page.enable');
  socket.onmessage({ data: JSON.stringify({ id: 1, result: 'late' }) });
  socket.onmessage({ data: JSON.stringify({ id: 2, result: 'expected' }) });
  assert.equal(await current, 'expected');
});

test('Edge disconnect rejects outstanding and future commands', async () => {
  const socket = { send() {} };
  const send = browserCommands(socket, () => {});
  const waiting = [send('Page.enable'), send('Network.enable')];
  socket.onclose();
  await Promise.all([...waiting, send('Runtime.enable')].map((p) => assert.rejects(p, /Edge disconnected/)));
});

// Replay only the identifiers used by the driver. Advance time solely when it polls.
function networkFixture() {
  const { observe, heldIds, release, waitForIdle } = pageNetwork();
  return {
    observe, heldIds, release,
    commit: (loaderId, id = 'main') => observe('Page.frameNavigated', { frame: { id, loaderId } }),
    start: (requestId, loaderId, frameId = 'main') => observe('Network.requestWillBeSent', { requestId, loaderId, frameId }),
    finish: (requestId) => observe('Network.loadingFinished', { requestId }),
    fail: (requestId) => observe('Network.loadingFailed', { requestId }),
    async elapsed(onPoll = () => {}) {
      let ms = 0;
      const waited = await waitForIdle(() => ms, async (step) => {
        assert.equal(step, 10);
        ms += step;
        onPoll(ms);
      });
      assert.equal(waited, ms !== 0, 'only a wait needs the extra render frame');
      return ms;
    },
  };
}

test('a late fulfillment is obsolete only when Edge cancelled that same request', async () => {
  const invalid = 'Fetch.fulfillRequest: Invalid InterceptionId.';
  for (const mode of ['cancelled', 'failed', 'other', 'missing', 'finished', 'redirect', 'unrelated', 'late', 'different error', 'duplicate']) {
    const net = pageNetwork();
    const start = () => net.observe('Network.requestWillBeSent', { requestId: 'target', frameId: 'main', loaderId: 'one' });
    const cancel = () => net.observe('Network.loadingFailed', {
      requestId: mode === 'other' ? 'other' : 'target',
      canceled: mode !== 'failed', errorText: mode === 'unrelated' ? 'net::ERR_FAILED' : 'net::ERR_ABORTED',
    });
    start();
    if (mode === 'late') cancel();
    if (mode === 'duplicate') await net.fulfill('target', async () => {});
    const failure = new Error(mode === 'different error' ? 'Fetch.fulfillRequest: Edge disconnected' : invalid);
    let calls = 0;
    const result = net.fulfill(mode === 'missing' ? undefined : 'target', async () => {
      calls++;
      if (mode === 'redirect') start();
      if (mode === 'finished') net.observe('Network.loadingFinished', { requestId: 'target' });
      else cancel();
      throw failure;
    });
    if (mode === 'cancelled') await result;
    else await assert.rejects(result, (error) => error === failure, mode);
    assert.equal(calls, 1, mode);
  }
});

test('switching fixtures waits for the response command even after the network finishes', async () => {
  const net = pageNetwork();
  const pending = Promise.withResolvers();
  net.observe('Network.requestWillBeSent', { requestId: 'old', frameId: 'main', loaderId: 'one' });
  const sending = net.fulfill('old', () => pending.promise);
  net.observe('Network.loadingFinished', { requestId: 'old' });
  let elapsed = 0;
  assert.equal(await net.waitForIdle(() => elapsed, async (ms) => {
    elapsed += ms;
    pending.resolve();
    await sending;
  }), true);
  assert.equal(elapsed, 10);
  assert.equal(await net.waitForIdle(), false);
});

test('an unmatched response failure reports a fixed reason and releases the pending command', async () => {
  const net = pageNetwork();
  const fail = async () => { throw new Error('Fetch.fulfillRequest: Invalid InterceptionId.'); };
  await assert.rejects(net.fulfill('unknown', fail), { interceptionState: 'untracked' });
  net.observe('Network.requestWillBeSent', { requestId: 'current' });
  await assert.rejects(net.fulfill('current', fail), { interceptionState: 'active' });
  await assert.rejects(net.fulfill('current', fail), { interceptionState: 'duplicate' });
  net.observe('Network.loadingFinished', { requestId: 'current' });
  assert.equal(await net.waitForIdle(), false);
});

test('a missing terminal event from a replaced document does not delay later settles', async () => {
  const page = networkFixture();
  page.commit('old');
  page.start('orphan', 'old');
  page.start('document', 'new');
  page.commit('new');
  page.finish('document');
  const delays = [await page.elapsed(), await page.elapsed(), await page.elapsed()];
  assert.deepEqual(delays, [0, 0, 0]);
});

test('commit preserves the incoming document, redirects, other frames and requests without known ownership', async () => {
  const page = networkFixture();
  page.commit('old');
  page.start('document', 'new');
  page.start('redirect', 'old');
  page.start('redirect', 'new');
  page.start('child', 'old', 'subframe');
  page.start('worker', '');
  page.observe('Network.requestWillBeSent', { requestId: 'unframed', loaderId: 'old' });
  page.start('pending', 'later');
  page.commit('new');
  page.start('api', 'new');
  const ids = ['document', 'redirect', 'child', 'worker', 'unframed', 'pending', 'api'];
  for (const id of ids) page.heldIds.add(id);
  assert.equal(await page.elapsed(), 0);
  for (const id of ids) {
    page.heldIds.delete(id);
    assert.equal(await page.elapsed(() => page.finish(id)), 10, id);
  }
});

test('a held response does not count until it is released, and then only while its document is there', async () => {
  for (const replaced of [false, true]) {
    const page = networkFixture();
    page.commit('old');
    page.start('held', 'old');
    page.heldIds.add('held');
    if (replaced) page.commit('new');
    assert.equal(await page.elapsed(), 0);
    page.release('held');
    // Edge sends no last event for a request of a document that is gone.
    assert.equal(await page.elapsed(() => page.finish('held')), replaced ? 0 : 10);
    assert.equal(await page.elapsed(), 0);
  }
});

test('a commit during a poll still waits for new work despite late events from the old document', async () => {
  const page = networkFixture();
  page.commit('old');
  page.start('orphan', 'old');
  assert.equal(await page.elapsed((ms) => {
    if (ms === 10) {
      page.commit('new');
      page.start('current', 'new');
    }
    if (ms === 20) page.fail('orphan');
    if (ms === 30) page.finish('current');
  }), 30);
});

test('same-document, failed and unrelated navigation leave active work bounded and isolated', async () => {
  const page = networkFixture();
  const other = networkFixture();
  page.commit('one');
  page.start('api', 'one');
  page.observe('Page.navigatedWithinDocument', { frameId: 'main' });
  page.start('navigation', 'two');
  page.fail('navigation');
  page.commit('one');
  page.commit('three', 'subframe');
  other.commit('one');
  other.commit('two');
  assert.equal(await other.elapsed(), 0);
  await assert.rejects(page.elapsed(), new RegExp(`after ${IDLE / 1000} s: 1 requests are open \\(api\\), 0 answers`));
  assert.equal(await page.elapsed((ms) => {
    if (ms === 30) page.fail('api');
  }), 30, 'a timeout does not forget a live request');
  assert.equal(await page.elapsed(), 0);
});

test('a final click needs an answering destination when the old page disappears', async () => {
  for (const stage of ['click', 'settle']) {
    for (const message of ['Inspected target navigated or closed', 'Execution context was destroyed']) {
      const lost = async () => { throw new Error(message); };
      const ok = async () => {};
      const run = (check) => clickAndSettle(stage === 'click' ? lost : ok, stage === 'settle' ? lost : ok, check);
      await assert.rejects(run(async () => { throw new Error('no destination'); }), /no destination/);
      let checked = 0;
      await run(async () => { checked++; });
      assert.equal(checked, 1);
    }
  }
  await assert.rejects(clickAndSettle(async () => { throw new Error('no element'); }), /no element/);
});

test('failure details keep file paths and the first exception location, then reset on navigation', () => {
  const { observe, diagnostics } = pageNetwork();
  const url = 'https://localhost/app.js?private#setup=secret';
  observe('Network.requestWillBeSent', { requestId: '1', type: 'Script', request: { method: 'GET', url } });
  observe('Network.loadingFailed', { requestId: '1' });
  observe('Network.requestWillBeSent', { requestId: '2', type: 'Stylesheet', request: { method: 'GET', url: 'https://localhost/app.css' } });
  observe('Network.responseReceived', { requestId: '2', response: { status: 503 } });
  for (const className of ['TypeError', 'ReferenceError']) {
    observe('Runtime.exceptionThrown', { exceptionDetails: { url, lineNumber: 8, exception: { className, description: 'secret' } } });
  }
  assert.equal(diagnostics(), '; failed files: /app.js, /app.css; first script error: TypeError at /app.js:9');
  observe('Page.frameNavigated', { frame: { id: 'main', loaderId: 'next' } });
  assert.equal(diagnostics(), '');
});
