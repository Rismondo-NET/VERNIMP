// The review browser's start-up, without starting a browser: Edge can hold DevToolsActivePort open
// while it writes it (EBUSY on Windows) or have written half of it. Reading it again a bounded number of
// times is enough; anything else fails with words, and cleanup never reaches beyond what was started here.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserCommands, readActivePort, removeProfile, stopTree } from './browser.mjs';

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

test('the profile is removed with retries for files Edge still holds, and a failure is reported, not thrown', () => {
  let options;
  assert.equal(removeProfile('profile-dir', (_path, o) => { options = o; }), true);
  assert.equal(options.recursive, true);
  assert.ok(options.maxRetries >= 5 && options.retryDelay > 0);
  assert.equal(removeProfile('profile-dir', () => { throw busy(); }), false);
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
