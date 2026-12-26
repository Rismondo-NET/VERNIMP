import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function show(proposal, role = 'admin', disabled = false, approved = []) {
  const handlers = new Map();
  const d = { id: 'r', hostId: 'host', hostname: 'web.lab.test', environment: 'lab', destination: 'iis', proposal };
  const data = { devices: [d], approved, requests: [], teams: [], disabled };
  const V = { api: { isSample: () => false }, views: {}, model: { PLACE_LABELS: { iis: 'IIS website' } }, current: { data },
    app: { session: { user: { role } } }, actions: { register: (name, fn) => handlers.set(name, fn) } };
  const context = vm.createContext({ window: { Vernimp: V }, Intl, URLSearchParams });
  const load = name => vm.runInContext(readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8'), context);
  load('ui');
  load('tables');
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

test('reopened requests use the saved selection and keep live and read-back results distinct', () => {
  const request = { id: 'drq_' + 'a'.repeat(24), hostId: 'host', hostname: 'web.lab.test', environment: 'lab', destination: 'iis', progress: 'approved' };
  const page = values => show(undefined, 'admin', false, [{ ...request, ...values }]).page;
  assert.ok(page({}).includes('request=' + request.id));
  const defined = { certificateId: 'cert', consumerId: 'service', progress: 'defined' };
  assert.match(page(defined), /#consumers\/service\/bind\?certificate=cert&amp;request=drq_/);
  const linked = { ...defined, bindingId: 'binding', versionId: 'version' };
  assert.match(page({ ...linked, progress: 'verified' }), /is-green"><svg(?:(?!<\/svg>)[^])*<\/svg><span>Verified live/);
  const read = page({ ...linked, progress: 'readback' });
  assert.match(read, /Read back only/);
  assert.doesNotMatch(read, /is-green"><svg(?:(?!<\/svg>)[^])*<\/svg><span>Verified live/);
  assert.match(read, /#consumers\/service\?binding=binding/);
  assert.doesNotMatch(show(undefined, 'viewer', false, [request]).page, /drq_/);
});

test('adding a prerequisite profile preserves the computer request until binding review', () => {
  const V = { views: {}, api: { on() {}, keyed: () => ({}), isSample: () => false }, actions: { register() {} } };
  const ctx = vm.createContext({ window: { Vernimp: V, matchMedia: () => ({}) }, document: { addEventListener() {} }, Intl, URLSearchParams });
  for (const script of ['ui', 'tables', 'model', 'views-certs', 'app']) {
    const js = readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8');
    vm.runInContext(js.replace('async function enter(session)', 'V.parseRoute = parseRoute; async function enter(session)'), ctx);
  }
  V.app.session = { user: { role: 'admin' } };
  const view = V.views['certificate-new'];
  const request = 'drq_' + 'b'.repeat(24);
  const query = view.setupQuery({ consumer: 'service', host: 'agent.test', requested: 'iis', request });
  for (const profile of ['ca', 'dns', 'ca/adcs', 'ca/vernimp']) {
    const editor = V.parseRoute('#settings/' + profile + '/new?' + query);
    const route = V.parseRoute(editor.resume || editor.params.resume).editorParams;
    assert.equal(route.request, request, profile);
    assert.equal(route.host, 'agent.test');
    const binding = V.parseRoute(view.destination({ id: 'cert' }, route)).params;
    assert.equal(binding.request, request);
    assert.equal(binding.requested, 'iis');
    assert.equal(binding.id, 'service');
    assert.equal(binding.certificate, 'cert');
  }
  for (const suffix of ['for=console&consumer=service&request=' + request + '&requested=iis',
    'for=certificate&consumer=service&request=invalid&requested=invalid!', 'for=certificate&request=' + request]) {
    assert.doesNotMatch(V.parseRoute('#settings/ca/new?' + suffix).resume, /request/);
  }
});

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
