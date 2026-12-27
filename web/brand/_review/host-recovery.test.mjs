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

test('a rejected request says that the computer does not ask again, and how it does', () => {
  for (const linux of [undefined, { units: [] }]) {
    const { says, next } = advice({ state: 'revoked', linux });
    assert.match(says, /rejected/);
    assert.match(says, /does not ask again by itself/);
    assert.match(next, linux ? /type yes/ : /Connect again/);
    assert.match(next, /confirm the new request here/);
    assert.doesNotMatch(says + next, /install the agent anew|removed/);
  }
});

test('a removed computer is told apart from a rejected one, and joins as a new one', () => {
  const { says, next } = advice({ state: 'revoked', not_after: '2026-11-01T00:00:00Z' });
  assert.match(says, /was removed/);
  assert.doesNotMatch(says, /rejected/);
  assert.match(next, /Connect again/);
  assert.match(next, /as a new computer/);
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
