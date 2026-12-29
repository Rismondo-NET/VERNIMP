// Two reads of one page can overlap: a slow poll and the reload after an action. Only the newest may answer, and none
// may change the page below a dialog that depends on it. This runs the real refresh() of app.js with invented parts around it.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const code = readFileSync(new URL('../../static/app.js', import.meta.url), 'utf8').replaceAll('\r\n', '\n').match(/async function refresh\(\{ [^}]*\} = \{\}\) \{[^]*?\n {2}\}\n/)[0];

function page() {
  const reads = [], drawn = [], marks = [], closing = [];
  const modal = { open: false, addEventListener: (_, call) => closing.push(call) };
  const current = { name: 'certificate', params: {}, token: 1, data: { n: 0 }, json: '{"n":0}', pendingRead: null };
  const view = { load: () => new Promise((resolve, reject) => reads.push({ resolve: (n) => resolve({ n }), reject })) };
  const context = vm.createContext({ current, views: { certificate: view }, app: { mode: 'live' }, api: {}, clock: { now: () => 0 }, chrome() {}, typing: () => false, waitingForSignIn: () => false,
    heldDrawer: () => false, updateBanner() {}, alertCount: async () => {}, updateRequest: 0, showUpdateStatus: () => false, expire() {}, $: (selector) => selector === '#modal' ? modal : null,
    setStale: (stale) => marks.push(stale), draw: () => drawn.push(current.data.n), V: { ui: { activeEditor: () => null, rowMenuOpen: () => false, inTenant: () => false }, tables: { asked: () => 0, menuOpen: () => false } } });
  vm.runInContext(`${code}; globalThis.refresh = refresh;`, context);
  return { refresh: context.refresh, reads, drawn, marks, modal, current, close: () => { modal.open = false; closing.splice(0).forEach((call) => call()); } };
}
const settle = () => new Promise((done) => setTimeout(done));

test('an older read that answers late does not undo the newer one', async () => {
  const p = page();
  p.refresh();
  p.refresh({ force: true });
  p.reads[1].resolve(2);
  await settle();
  p.reads[0].resolve(1);
  await settle();
  assert.deepEqual([p.drawn, p.current.data.n], [[2], 2]);
});

test('an older read that fails late does not mark the page as stale', async () => {
  const p = page();
  p.refresh();
  p.refresh({ force: true });
  p.reads[1].resolve(2);
  await settle();
  p.reads[0].reject(new Error('no answer'));
  await settle();
  assert.deepEqual(p.marks, [false]);
});

test('a dialog that was opened during a read keeps the page it was opened from, and the page is read again after it', async () => {
  const p = page();
  p.refresh({ force: true });
  p.modal.open = true;
  p.reads[0].resolve(1);
  await settle();
  assert.deepEqual([p.drawn, p.current.data.n], [[], 0]);
  p.close();
  assert.equal(p.reads.length, 2, 'the page is read again when the dialog closes');
  p.reads[1].resolve(3);
  await settle();
  assert.deepEqual(p.drawn, [3]);
});

test('a read that nothing overtakes is drawn, and its failure is told', async () => {
  const p = page();
  p.refresh();
  p.reads[0].resolve(1);
  await settle();
  p.refresh();
  p.reads[1].reject(new Error('no answer'));
  await settle();
  assert.deepEqual([p.drawn, p.marks], [[1], [false, true]]);
});
