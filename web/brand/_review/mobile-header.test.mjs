// The short mobile header and the narrow Needs attention rows. Layout in a browser runs in console-ux.test.mjs;
// this checks the markup and the rendered rows without one.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const read = (name) => readFileSync(new URL(`../../static/${name}`, import.meta.url), 'utf8');

function consoleFor(role, scripts, narrow) {
  const V = {
    views: {}, current: { data: {} }, api: { isSample: () => false, keyed: () => ({}) },
    actions: { register: () => {} },
    app: { session: { user: { role } }, narrow: () => narrow }, settingsTitle: () => '',
    confirm: { note: () => '' },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test' }, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'tables', ...scripts]) vm.runInContext(read(`${script}.js`), ctx);
  V.ui.clock.now = () => Date.parse('2026-03-02T10:15:00Z');
  return V;
}

test('every id in the page is unique, and the header parts exist once', () => {
  const page = read('index.html');
  const ids = [...page.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(ids.filter((id, i) => ids.indexOf(id) !== i), []);
  for (const id of ['find-task', 'open-alerts', 'account', 'account-parts', 'operator-identity', 'menu-account', 'nav-toggle-label'])
    assert.equal(ids.filter((x) => x === id).length, 1, id);
  // The header buttons keep a text name when their label is hidden visually.
  assert.match(page, /id="find-task"[\s\S]*?<span class="header-label" id="find-label">Search<\/span>/);
  assert.match(page, /id="open-alerts"[\s\S]*?<span class="header-label">Alerts<\/span>/);
  assert.equal((page.match(/name="appearance"/g) || []).length, 3, 'one appearance group in the shell');
});

test('the menu toggle keeps its icon and moves parts instead of copying them', () => {
  const app = read('app.js');
  assert.doesNotMatch(app, /#nav-toggle'\)\.textContent/, 'setting textContent would remove the icon');
  assert.match(app, /matchMedia\('\(max-width: 700px\)'\)/);
  const place = app.slice(app.indexOf('function placeHeaderParts'), app.indexOf('\n  }\n', app.indexOf('function placeHeaderParts')));
  assert.match(place, /\.before\(\.\.\.parts\)/);
  assert.doesNotMatch(place, /cloneNode|innerHTML/);
  const css = read('app.css');
  assert.match(css, /@media \(max-width: 700px\)[\s\S]*?\.workspace > header:not\(:focus-within, :has\(#account-menu:popover-open\)\) \{\s*display: none;/);
});

const fingerprint = 'AB'.repeat(32);
const incident = { id: 'consumer:web:cert:not_serving', level: 'red', failed: false, title: 'Not serving the current certificate', summary: 'The endpoint serves another certificate.', nextStep: 'Check the listener.', page: 'consumers/web', pageName: 'system',
  cause: { code: 'test_unknown_cause', summary: 'The endpoint serves another certificate.', severity: 'error', evidence: { endpoint: 'gw.example.test:443', servedFingerprint: fingerprint } },
  object: { type: 'consumer', id: 'web', name: 'Web gateway' }, certificates: [], systems: [{ id: 'web', name: 'Web gateway' }], firstEnd: null, since: '2026-03-02T09:00:00Z', nextAttemptAt: null, alerts: [{ id: 'a1', condition: 'not_serving:cert' }], jobs: [] };
const render = (narrow) => consoleFor('admin', ['model', 'pieces', 'parts', 'causes', 'causes/generic', 'approvals', 'views-teams', 'views-ops', 'views-overview'], narrow)
  .views.overview.render({ certificates: [], alerts: [], jobs: [], silent: [], incidents: [incident] }).text;

test('a cause at every width: the thing, the problem and the button first, the evidence folded', () => {
  const page = render(false);
  const [says, more] = page.slice(page.indexOf('<li class="work-row')).split('<div class="work-more">');
  assert.match(says, /<details data-detail="consumer:web:cert:not_serving"><summary><strong>Web gateway: Not serving the current certificate<\/strong><p>The endpoint serves another certificate\.<\/p><\/summary>$/);
  assert.match(more, /Check the listener\.[^]*gw\.example\.test:443[^]*class="fingerprint"[^]*<\/details><\/div>[^]*class="work-act"><a class="button primary" href="#consumers\/web">Open system/);
  assert.equal(render(true), page, 'the overview does not draw differently by width');
});
