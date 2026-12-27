// F17 and F124: what the console tells an administrator to do on the computer after a
// rejection, a removal, or when the agent is stopped or was uninstalled. Synthetic hosts, no browser.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function load() {
  const V = {
    secure: { href: () => '#secure' }, views: {}, current: {}, app: { session: { user: { role: 'admin' } } }, actions: { register() {} },
    api: { isSample: () => false, keyed: () => ({}), ApiError: class ApiError extends Error {} },
    settingsFields: { environment: () => ({ options: [] }) }, connections: { nameField: () => ({ name: 'name' }), identitySummary: () => '', address: () => '' },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams, Intl, Option: class {}, clearTimeout() {} });
  for (const script of ['ui', 'parts', 'tables', 'forms', 'model', 'pieces', 'causes', 'secure-model', 'host-issuers', 'views-hosts']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  }
  V.ui.clock.now = () => Date.parse('2026-12-13T10:00:00Z');
  return V;
}
const V = load();
const plain = (x) => String(x?.text ?? x ?? '').replace(/<[^>]+>/g, '').replace(/\s+/g, ' ');
const advice = (h) => {
  const a = V.hostInspection.attention({ id: 'h', hostname: 'web01.example.test', ...h });
  return { says: plain(a?.says), next: plain(a?.next) };
};

// A rejected request never polled, so the server knows neither its Linux scope nor its Windows version.
test('a rejected request says that the computer does not ask again, and how it does on either system', () => {
  const { says, next } = advice({ state: 'revoked', fingerprint: 'ab'.repeat(32), agent_version: '' });
  assert.match(says, /rejected/);
  assert.match(says, /does not ask again by itself/);
  assert.match(next, /: on Windows, run the setup .* choose Connect again/);
  assert.match(next, /On Linux, run sudo vernimp-agent enroll --adopt --new-code on the computer/);
  assert.match(next, /confirm the new request here/);
  assert.doesNotMatch(says + next, /type yes|install the agent anew|removed/);
});

test('a removed computer is told apart from a rejected one, joins as a new one, and gets the way of its system', () => {
  for (const [known, way, not] of [[{ windows_payload_version: '1.1.56' }, /Connect again/, /Linux|type yes/],
    [{ linux: { units: [] } }, /type yes when it asks to start again with a new key/, /Windows|Connect again|enroll/],
    [{}, /: on Windows, .*Connect again\. On Linux, .*type yes/, /enroll/]]) {
    const { says, next } = advice({ state: 'revoked', not_after: '2026-11-01T00:00:00Z', ...known });
    assert.match(says, /was removed/);
    assert.doesNotMatch(says, /rejected/);
    assert.match(next, way);
    assert.doesNotMatch(next, not);
    assert.match(next, /as a new computer/);
  }
});

test('a silent agent names the step for a stopped and for an uninstalled agent, and never says it joined again', () => {
  for (const [linux, stopped] of [[undefined, /start VERNIMP Agent in Windows Services/], [{ units: [] }, /systemctl start vernimp-agent\.service/]]) {
    const { says, next } = advice({ state: 'active', trouble: 'silent', last_seen: '2026-12-01T00:00:00Z', linux });
    assert.match(next, stopped);
    assert.match(next, /uninstalled, run the setup of this server/);
    assert.match(next, /its agent run/);
    assert.doesNotMatch(says + next, /confirmed again|joined again|re-?enrolled|Connect again/i);
  }
});

test('the other texts about a removed computer name the way of each system', () => {
  for (const file of ['views-systems.js', 'causes/worker.js']) {
    const text = readFileSync(new URL(`../../static/${file}`, import.meta.url), 'utf8');
    assert.match(text, /on Windows choose Connect again, on Linux type yes when it asks to start again with a new key/, file);
    assert.doesNotMatch(text, /on it and choose Connect again/, file);
  }
});
