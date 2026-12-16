import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function show(proposal, role = 'admin', disabled = false) {
  const handlers = new Map();
  const d = { id: 'r', hostId: 'host', hostname: 'web.lab.test', environment: 'lab', destination: 'iis', proposal };
  const data = { devices: [d], requests: [], teams: [], disabled };
  const V = { views: {}, model: { PLACE_LABELS: { iis: 'IIS website' } }, current: { data },
    app: { session: { user: { role } } }, actions: { register: (name, fn) => handlers.set(name, fn) } };
  const context = vm.createContext({ window: { Vernimp: V }, Intl });
  const load = name => vm.runInContext(readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8'), context);
  load('ui');
  let dialog = '';
  V.ui.clock.now = () => Date.parse('2026-12-15T12:00:00Z');
  V.ui.openModal = markup => {
    dialog = markup.text;
    return { querySelector: () => ({}), querySelectorAll: () => [] };
  };
  load('views-requests');
  const page = V.views.requests.render(data).text;
  handlers.get('review-device-request')({ dataset: { id: 'r' } });
  return { page, dialog };
}

const sample = { purpose: 'adoption', inventory: 'latest', observedAt: '2026-12-15T11:00:00Z',
  place: 'Site A *:443:shop.lab.test', fingerprint: 'ab'.repeat(32) };

test('requests and review identify the proposed binding and leaf without treating it as live evidence', () => {
  for (const view of Object.values(show(sample))) {
    for (const part of ['Adoption', 'IIS website', sample.place, sample.fingerprint, 'Inspection at last refresh']) assert.ok(view.includes(part));
    assert.doesNotMatch(view, /verified|data-fingerprint/i);
  }
  const { dialog } = show({ ...sample, purpose: 'renewal', place: '<img>' }, 'admin', true);
  assert.match(dialog, /Renewal/);
  assert.match(dialog, /&lt;img&gt;/);
  assert.doesNotMatch(dialog, /<img>|data-decision="approve"/);
  assert.match(dialog, /data-decision="decline"/);
});

test('older, missing, stale and unauthorized proposals stay distinct', () => {
  for (const change of [{ inventory: 'outdated' }, { observedAt: '2026-12-13T00:00:00Z' }, { observedAt: '2026-12-16T00:00:00Z' }]) {
    assert.match(show({ ...sample, ...change }).dialog, /Outdated inspection/);
  }
  for (const change of [{ inventory: 'unavailable' }, { inventory: 'other' }, { fingerprint: 'bad' }]) {
    const { page } = show({ ...sample, ...change });
    assert.match(page, /Selection unavailable/);
    assert.ok(!page.includes(sample.place));
  }
  assert.match(show(undefined).dialog, /identifies the computer only/);
  for (const view of Object.values(show(sample, 'viewer'))) assert.ok(!view.includes(sample.fingerprint));
});
