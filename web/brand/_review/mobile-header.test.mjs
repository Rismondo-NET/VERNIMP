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
  for (const id of ['find-task', 'open-alerts', 'operator-identity', 'menu-account', 'nav-toggle-label'])
    assert.equal(ids.filter((x) => x === id).length, 1, id);
  // The header buttons keep a text name when their label is hidden visually.
  assert.match(page, /id="find-task"[\s\S]*?<span class="header-label">Search<\/span>/);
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
  assert.match(css, /@media \(max-width: 700px\)[\s\S]*?\.workspace > header:not\(:focus-within\) \{\s*display: none;/);
});

const fingerprint = 'AB'.repeat(32);
const alert = {
  id: 'a1', objectType: 'consumer', objectId: 'web', objectName: 'Web gateway', state: 'open', severity: 'error',
  condition: 'not_serving:cert', title: 'Not serving the current certificate', message: 'The endpoint serves another certificate.',
  openedAt: '2026-03-02T09:00:00Z',
  cause: { code: 'test_unknown_cause', summary: 'The endpoint serves another certificate.', severity: 'error',
    evidence: { endpoint: 'gw.example.test:443', servedFingerprint: fingerprint } },
};
const render = (narrow) => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'causes/generic', 'approvals', 'views-teams', 'views-ops', 'views-overview'], narrow);
  const data = { caProfiles: [], dnsProfiles: [], connectionProfiles: [], deployments: [], jobs: [], approvals: [], hosts: [],
    consumers: [{ id: 'web', name: 'Web gateway' }], alerts: [alert], certificates: [] };
  return V.views.overview.render(data).text;
};

test('Needs attention at every width: service, problem and button first, evidence folded', () => {
  // The fingerprint and endpoint clutter stays behind the disclosure on a desktop as on a phone.
  for (const narrow of [false, true]) {
    const page = render(narrow);
    const row = page.slice(page.indexOf('data-alert="not_serving"'));
    const sentence = row.indexOf('<p class="worklist-context">The endpoint serves another certificate.');
    const details = row.indexOf('<details class="worklist-evidence" data-detail="attention-a1"><summary>Technical details</summary>');
    const button = row.indexOf('class="worklist-buttons"');
    assert.ok(row.indexOf('Not serving the current certificate: Web gateway') >= 0, 'service and problem');
    assert.ok(sentence > 0 && details > sentence, 'the sentence comes before the evidence');
    assert.ok(button > details, 'the button stays in the row');
    // The facts, fingerprint included, are inside the closed disclosure only.
    assert.ok(row.slice(0, details).indexOf('cause-facts') < 0);
    assert.ok(row.slice(details, button).indexOf('cause-facts') > 0);
    assert.ok(row.slice(details, button).indexOf('class="fingerprint"') > 0);
    assert.doesNotMatch(row.slice(details), /<details class="worklist-evidence"[^>]*\sopen/);
    // The opening time is labelled and relative, with the exact local time beside it.
    assert.match(row, /Opened <time datetime="2026-03-02T09:00:00Z" title="2026-03-02 09:00:00 UTC" aria-label="1 h 15 min ago, 2026-03-02 09:00:00 UTC">1 h 15 min ago<\/time><small>2 Mar 2026/);
  }
  assert.equal(render(false), render(true), 'the Overview no longer draws differently by width');
});

test('a cause without facts is shown as before at every width', () => {
  const plain = { ...alert, cause: { ...alert.cause, evidence: {} } };
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'causes/generic', 'approvals', 'views-teams', 'views-ops', 'views-overview'], true);
  const text = V.views.overview.render({ caProfiles: [], dnsProfiles: [], connectionProfiles: [], deployments: [], jobs: [], approvals: [],
    hosts: [], consumers: [], alerts: [plain], certificates: [] }).text;
  assert.doesNotMatch(text, /worklist-evidence/);
  assert.match(text, /class="cause /);
});
