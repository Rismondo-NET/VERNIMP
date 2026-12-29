import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const watch = { id: 'w1', domain: 'example.test', intervalSeconds: 3600, sourceId: 'ct' };
const finding = (sighting, fields) => ({
  sighting, names: ['same.example.test'], fingerprint: sighting.repeat(64), sourceId: 'ct',
  class: 'unknown', issuer: 'Issuer <test>', ...fields,
});
const three = ['a', 'b', 'c'].map((id) => finding(id));

// Run the Discovery view and shared form with synthetic controls and a recorded API.
function consoleFor({ role = 'admin', sample = false, items = three, answer, filter = '' } = {}) {
  const calls = [];
  const V = {
    views: {}, actions: { register() {} }, app: { session: { user: { role } }, reload() { calls.push(['reload']); } },
    api: { keyed() {}, isSample: () => sample, async call(name, options) {
      calls.push([name, structuredClone(options)]);
      return answer ? answer(name, options) : name === 'ctIssuances' ? { items } : null;
    } },
  };
  const boxes = [];
  const controls = {};
  const control = (key) => controls[key] ??= {
    addEventListener(event, callback) { this[event] = callback; },
    focus() {}, setAttribute() {}, removeAttribute() {}, classList: { toggle() {} },
    querySelector, querySelectorAll: () => [], closest: () => null, dispatchEvent() {},
  };
  function querySelector(key) {
    if (key === '[data-ct-select]:checked') return boxes.find((box) => box.checked);
    if (key === '[data-edit-review] h3') return null; // no other administrator changed anything
    if (key === 'input,textarea,select') return control('#ct-batch-note');
    if (key.includes('aria-invalid') || key.includes('input[type=radio]')) return null;
    return control(key);
  }
  const root = { querySelector, querySelectorAll: () => boxes };
  const location = { hash: '#discovery/ct-watches/w1' + (filter && '?class=' + filter) };
  const ctx = vm.createContext({ window: { Vernimp: V }, document: root, location, URLSearchParams, TextEncoder, structuredClone,
    CustomEvent, CSS: { escape: (s) => s } });
  for (const script of ['ui', 'parts', 'tables', 'model', 'picker', 'forms', 'views-discovery'])
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  const view = V.views['discovery-ct-watch'];
  const data = { watch, items };
  const markup = view.render(data).text;
  const editor = {};
  V.ui.openEditor = (title, options) => { Object.assign(editor, options); return root; };
  V.ui.activeEditor = () => editor;
  V.ui.requestModalClose = () => editor.onClose();
  for (const [, value] of markup.matchAll(/data-ct-select value="([^"]+)"/g))
    boxes.push(Object.assign(control('box-' + value), { value, checked: false, matches: () => true }));
  if (boxes.length) view.bind(root, data);
  function select(ids) {
    for (const box of boxes) {
      box.checked = ids.includes(box.value);
      control('#ct-issuance-rows').change({ target: box });
    }
  }
  function review(ids) {
    select(ids);
    control('#ct-review').onclick();
  }
  function submit(note = '  Confirmed by owner  ') {
    control('#ct-batch-note').value = note;
    return control('form').submit({ preventDefault() {} });
  }
  return { V, markup, calls, control, select, review, submit, view, editor,
    content: () => control('#form-host').innerHTML,
    writes: () => calls.filter(([name]) => name === 'acknowledgeCT').map(([, request]) => request) };
}

test('only admins can select visible, open certificates with usable evidence', () => {
  const items = [three[0], finding('b', { class: 'ours' }), finding('c', { class: 'acknowledged', acknowledgement: 'known' }),
    finding('d', { problem: 'fingerprint_mismatch' }), finding('e', { problem: 'unparseable', names: null }),
    finding('f', { fingerprint: '' })];
  const { markup } = consoleFor({ items });
  assert.deepEqual([...markup.matchAll(/data-ct-select value="(.)"/g)].map((m) => m[1]), ['a']);
  assert.match(markup, /id="ct-review" disabled/);
  assert.match(markup, /discovery-ack-ct/);
  assert.match(markup, /discovery-undo-ct/);
  for (const options of [{ role: 'viewer' }, { role: 'operator' }, { sample: true }])
    assert.doesNotMatch(consoleFor({ items, ...options }).markup, /data-ct-select|id="ct-review"/);
  for (const filter of ['acknowledged', 'ours']) assert.doesNotMatch(consoleFor({ items, filter }).markup, /data-ct-select/);
});

test('selection pauses refresh, can be cleared or cancelled, and review shows exactly the checked identities', () => {
  const h = consoleFor();
  h.select(['b']);
  assert.equal(h.view.holdRefresh(), true);
  h.control('#ct-clear').onclick();
  assert.equal(h.view.holdRefresh(), false);
  assert.equal(h.control('#ct-review').disabled, true);
  h.review(['a', 'c']);
  assert.match(h.control('#ct-selection').textContent, /2 selected/);
  assert.match(h.content(), /Acknowledge 2 selected/);
  assert.ok(h.content().includes(three[0].fingerprint) && h.content().includes(three[2].fingerprint));
  assert.ok(!h.content().includes(three[1].fingerprint));
  assert.match(h.content(), /Issuer &lt;test&gt;/);
  h.control('#ct-batch-cancel').onclick();
  assert.deepEqual(h.calls, []);
});

test('validate one shared note, freeze selection, prevent double submit and never include newly listed sightings', async () => {
  const h = consoleFor({ filter: 'unknown', answer: (name) => name === 'ctIssuances' ? { items: [finding('d'), ...three] } : null });
  h.review(['a', 'c']);
  for (const bad of ['   ', 'é'.repeat(251), 'a\u007fb']) {
    await h.submit(bad);
    assert.ok(h.control('.field-error').textContent);
  }
  assert.deepEqual(h.calls, []);
  h.select(['b']);
  await Promise.all([h.submit(), h.submit()]);
  assert.deepEqual(h.calls.map(([name]) => name), ['ctIssuances', 'acknowledgeCT', 'ctIssuances', 'acknowledgeCT']);
  assert.deepEqual(h.writes(), ['a', 'c'].map((sightingId) => ({ params: { id: watch.id, sightingId }, body: { note: 'Confirmed by owner', expectedFingerprint: sightingId.repeat(64) } })));
  assert.match(h.content(), /2 of 2 acknowledged/);
  assert.doesNotMatch(h.content(), /type="submit"/);
  assert.equal(h.view.holdRefresh(), false);
  h.editor.onClose();
  assert.deepEqual(h.calls.at(-1), ['reload']);
});

test('each read detects an intervening acknowledgement, changed evidence, removal or ambiguous sighting', async () => {
  for (const latest of [[], [three[1], three[1]], [finding('b', { class: 'ours' })],
    [finding('b', { class: 'acknowledged', acknowledgement: 'other' })], [finding('b', { fingerprint: 'd'.repeat(64) })],
    [finding('b', { sourceIds: ['ct', 'ct2'] })], [finding('d', { fingerprint: three[1].fingerprint })]]) {
    let written = false;
    const h = consoleFor({ answer(name) {
      if (name === 'ctIssuances') return { items: written ? latest : three };
      written = true;
      return null;
    } });
    h.review(['a', 'b']);
    await h.submit();
    assert.deepEqual(h.writes().map((w) => w.params.sightingId), ['a']);
    assert.match(h.content(), /1 of 2 acknowledged[\s\S]*>b<\/code>[\s\S]*Skipped/);
  }
});

test('a change to the original row cannot silently change the review snapshot', async () => {
  const items = [finding('a')];
  const h = consoleFor({ items });
  h.review(['a']);
  items[0].class = 'acknowledged';
  items[0].acknowledgement = 'Other reviewer';
  await h.submit();
  assert.equal(h.writes().length, 0);
  assert.match(h.content(), /Skipped/);
});

test('per-sighting conflicts are identified without hiding later successes or repeating a write', async () => {
  const h = consoleFor({ answer(name, { params }) {
    if (name === 'ctIssuances') return { items: three };
    if (params.sightingId !== 'c') throw { status: params.sightingId === 'a' ? 409 : 404 };
    return null;
  } });
  h.review(['a', 'b', 'c']);
  await h.submit();
  assert.deepEqual(h.writes().map((w) => w.params.sightingId), ['a', 'b', 'c']);
  assert.match(h.content(), /1 of 3 acknowledged.*>a<\/code>.*Conflict.*>b<\/code>.*Not found.*>c<\/code>.*Acknowledged/s);
});

test('uncertain writes, expired permissions, rate limits and failed reads stop the batch with no automatic retry', async () => {
  for (const [failure, expected] of [[{ unreachable: true }, /Outcome unknown/], [{ status: 503 }, /Outcome unknown/],
    [{ status: 401 }, /Access denied/], [{ status: 403 }, /Access denied/], [{ status: 429 }, /Rate limit/],
    ['read', /Not sent/], ['unexpected', /Outcome unknown/]]) {
    const h = consoleFor({ answer(name) {
      if (failure === 'read') throw new Error('offline');
      if (name === 'ctIssuances') return { items: three };
      if (failure === 'unexpected') return {};
      throw failure;
    } });
    h.review(['a', 'b']);
    await h.submit();
    assert.equal(h.writes().length, failure === 'read' ? 0 : 1);
    assert.match(h.content(), expected);
    assert.match(h.content(), />b<\/code>.*Not attempted/s);
  }
});

test('stop or session change during a read prevents even the pending write', async () => {
  for (const stop of [(h) => h.control('#ct-stop').onclick(), (h) => { h.V.app.session = { user: { role: 'admin' } }; }]) {
    const h = consoleFor({ answer() { stop(h); return { items: three }; } });
    h.review(['a', 'c']);
    await h.submit();
    assert.equal(h.calls.length, 1);
    assert.equal(h.writes().length, 0);
    assert.equal(h.content().match(/Not attempted/g).length, 2);
  }
});

test('only a 204 confirms a CT review or personal dismissal', async () => {
  const script = readFileSync(new URL('../../static/api.js', import.meta.url), 'utf8');
  for (const [status, text] of [[200, ''], [202, ''], [200, 'null'], [204, '']]) {
    const window = {};
    vm.runInNewContext(script, {
      window, AbortSignal, crypto: { getRandomValues: (bytes) => bytes }, location: { protocol: 'https:' },
      fetch: async () => ({ status, ok: true, text: async () => text, headers: { get: () => null } }),
    });
    for (const name of ['acknowledgeCT', 'undoCTAcknowledgement', 'clearAlerts']) {
      const result = window.Vernimp.api.call(name, { params: { id: 'watch', sightingId: 'finding' } });
      if (status === 204) assert.equal(await result, null);
      else await assert.rejects(result, (error) => error.status === status && /did not confirm/.test(error.message));
    }
  }
});
