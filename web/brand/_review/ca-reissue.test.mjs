// Settings › Certificate authorities › Reissue: the list with what prevents a certificate, the selection, what is
// confirmed and sent, the progress with its states, and the CA an older version is revoked at. No browser, no network.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const CAS = [{ id: 'old', name: 'Old CA', source: 'acme', environment: 'production' }, { id: 'new', name: 'New CA', source: 'acme', environment: 'production' },
  { id: 'hand', name: 'By hand', source: 'manual', environment: 'production' }];
const plain = (value) => JSON.parse(JSON.stringify(value));

function page(reissue, { role = 'admin', items = [], sample = false } = {}) {
  const handlers = new Map(), nodes = new Map(), calls = [], dialogs = [], modals = [], forms = [], toasts = [];
  const node = (selector) => {
    if (!nodes.has(selector)) nodes.set(selector, { focus() {}, classList: { remove() {} }, listeners: {}, addEventListener(type, fn) { this.listeners[type] = fn; }, querySelectorAll: () => [], textContent: '', disabled: false });
    return nodes.get(selector);
  };
  const V = {
    views: {}, current: { token: 1, data: { ca: CAS[0], caProfiles: CAS, reissue } }, actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { role } }, reload: () => calls.push(['reload']), redraw: () => { V.current.token++; draw(); } },
    api: { isSample: () => sample, call: async (...args) => { calls.push(plain(args)); if (V.fail) throw new Error(V.fail); return { items }; } },
    confirm: { dialog: async (spec) => { dialogs.push(spec); } },
    forms: { mount: (_, spec) => forms.push(spec), explain: (error) => error.message },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { hash: '' }, URL, URLSearchParams, Intl, localStorage: { getItem: () => null, setItem() {}, removeItem() {} } });
  const run = (file) => vm.runInContext(readFileSync(new URL(`../../static/${file}.js`, import.meta.url), 'utf8'), ctx);
  run('ui');
  Object.assign(V.ui, { $: (selector) => node(selector), closeModal: () => modals.push('closed'), openModal: (markup) => { modals.push(markup.text); return {}; },
    toast: (text) => toasts.push(text), put: (el, content) => { el.text = String(content?.text ?? content); } });
  run('tables');
  run('views-ca-reissue');
  const view = V.views['settings-ca-reissue'];
  const root = { querySelectorAll: () => [] };
  let text = '';
  function draw() {
    text = view.render(V.current.data).text.replace(/\s+/g, ' ');
    view.bind(root, V.current.data);
  }
  draw();
  return { V, view, handlers, node, calls, dialogs, modals, forms, toasts, text: () => text };
}

const item = (id, fields = {}) => ({ certificateId: id, name: id, names: [id + '.example.test'], environment: 'lab', keyPolicy: 'ecdsa-p256', notAfter: '2027-03-01T00:00:00Z',
  targets: [{ consumerId: 'c', consumerName: 'Proxy <1>', bindingIds: ['b'] }], production: false, blocker: '', notes: [], review: 'r-' + id, ...fields });
async function show(p, values) {
  const form = p.forms.at(-1);
  form.onSuccess(await form.onSubmit(values));
}

test('the list names targets and what prevents a certificate, and only the chosen ones are confirmed', async () => {
  const p = page(null, { items: [item('shop', { production: true, environment: 'production', notes: ['Its certificate template belongs to the current CA and is removed.'] }),
    item('mail'), item('printer', { blocker: 'The key is held by the device.' })] });
  assert.deepEqual(plain(p.forms[0].fields[0].options.map((o) => o.value)), ['old', 'new'], 'a CA signed by hand is no choice');
  await show(p, { target: 'new', keyPolicy: 'rsa-3072' });
  assert.deepEqual(p.calls, [['reviewCAReissue', { params: { id: 'old' }, body: { targetCaProfileId: 'new', keyPolicy: 'rsa-3072' } }]], 'the list orders nothing');
  assert.match(p.text(), /New certificates from New CA\. Key type: RSA 3072\. 1 certificate cannot be reissued here/);
  assert.match(p.text(), /shop\.example\.test[^]*Proxy &lt;1&gt;[^]*Your start approves this order and its delivery\.[^]*template belongs to the current CA/);
  assert.match(p.text(), /Not possible[^]*The key is held by the device\./);
  assert.doesNotMatch(p.text(), /value="printer"/, 'a blocked certificate cannot be chosen');
  assert.equal(p.node('#reissue-count').textContent, '2 selected');
  assert.equal(p.view.holdRefresh(), true, 'the page does not reload under a selection');

  p.node('#reissue-start').onclick();
  const [dialog] = p.dialogs;
  assert.equal(dialog.heading, 'Reissue 2 certificates?');
  assert.match(dialog.body.text, /Nothing is revoked[^]*approve the order and the delivery of this production certificate[^]*shop/);
  assert.deepEqual(plain(dialog.change), { targetCaProfileId: 'new', keyPolicy: 'rsa-3072', certificates: [{ certificateId: 'shop', review: 'r-shop' }, { certificateId: 'mail', review: 'r-mail' }] });
  await dialog.send({ ownPassword: 'secret' });
  assert.deepEqual(p.calls.at(-1), ['startCAReissue', { params: { id: 'old' }, body: { ...plain(dialog.change), ownPassword: 'secret' } }]);

  const change = p.node('#ca-reissue-choice-rows').listeners.change;
  change({ target: { matches: () => true, checked: false, value: 'shop' } });
  assert.equal(p.node('#reissue-count').textContent, '1 selected');
  p.V.fail = 'mail changed since you opened the list. Review it again';
  p.node('#reissue-start').onclick();
  assert.equal(p.dialogs.length, 1, 'no password without a production certificate');
  assert.match(p.modals.at(-1), /Reissue 1 certificate\?/);
  await p.node('#reissue-confirm').onclick();
  assert.equal(p.node('#reissue-error').text, p.V.fail);
  assert.equal(p.node('#reissue-confirm').disabled, false);
  p.node('#reissue-none').onclick();
  assert.equal(p.node('#reissue-start').disabled, true);
});

test('the start waits until the list matches the chosen CA and key type', async () => {
  const p = page(null, { items: [item('shop'), item('mail')] });
  await show(p, { target: 'new', keyPolicy: 'rsa-3072' });
  const start = p.node('#reissue-start'), edit = (values) => p.forms.at(-1).onChange(values);
  assert.equal(start.disabled, false);
  for (const other of [{ target: 'old', keyPolicy: 'rsa-3072' }, { target: 'new', keyPolicy: '' }]) {
    edit(other);
    assert.equal(start.disabled, true);
    assert.match(p.node('#reissue-count').textContent, /Update the list first/);
    p.node('#reissue-all').onclick();
    assert.equal(start.disabled, true, 'a new selection does not bring the start back');
    p.V.fail = 'The CA cannot issue.';
    await assert.rejects(p.forms.at(-1).onSubmit(other));
    assert.equal(start.disabled, true, 'nor does an update that failed');
    p.V.fail = '';
    edit({ target: 'new', keyPolicy: 'rsa-3072' });
    assert.equal(start.disabled, false);
    assert.equal(p.node('#reissue-count').textContent, '2 selected');
  }
  edit({ target: 'old', keyPolicy: '' });
  await show(p, { target: 'old', keyPolicy: '' });
  assert.equal(start.disabled, false, 'the updated list can start');
  start.onclick();
  await p.node('#reissue-confirm').onclick();
  assert.equal(p.calls.find(([name]) => name === 'startCAReissue')[1].body.targetCaProfileId, 'old');
});

const step = (id, state, fields = {}) => ({ certificateId: id, name: id, environment: 'lab', state, reason: '', jobId: '', bindings: 0, verifiedBindings: 0, ...fields });
const running = (fields = {}) => ({ id: 'rei', targetCaProfileId: 'new', targetName: 'New CA', keyPolicy: '', state: 'running', note: '', startedAt: '2026-12-23T08:00:00Z', finishedAt: null, atOnce: 3,
  items: [step('a', 'done', { jobId: 'j1', bindings: 1, verifiedBindings: 1 }), step('b', 'failed', { jobId: 'j2', reason: 'The CA refused <b>' }), step('c', 'delivering', { bindings: 2, verifiedBindings: 1 }),
    step('d', 'waiting'), step('e', 'skipped', { reason: 'Its settings changed.' })], ...fields });

test('the progress says what is done, what failed and where, and offers pause and stop', async () => {
  const p = page(running());
  assert.match(p.text(), /Running[^]*3 orders at a time[^]*1 of 5[^]*1 with a problem[^]*New CA[^]*Key type: as before/);
  assert.match(p.text(), /max="5" value="2" aria-label="2 of 5 certificates finished"/);
  assert.match(p.text(), /Order failed[^]*The CA refused &lt;b&gt;[^]*href="#jobs\/j2"/);
  assert.match(p.text(), /1 of 2 bindings verified/);
  assert.match(p.text(), /Replaced certificates stay valid[^]*under Versions on the page of each certificate/);
  assert.equal(p.view.busy(p.V.current.data), true);
  assert.equal(p.forms.length, 0, 'no second reissue while one is open');
  await p.handlers.get('ca-reissue-state')({ dataset: { state: 'paused' } });
  assert.deepEqual(p.calls[0], ['setCAReissueState', { params: { id: 'rei' }, body: { state: 'paused' } }]);
  p.handlers.get('ca-reissue-stop')();
  assert.match(p.modals.at(-1), /1 waiting certificate keeps its CA and key type\.[^]*Orders already placed go on/);
  assert.equal(p.calls.filter(([name]) => name === 'setCAReissueState').length, 1, 'the dialog alone stops nothing');
  await p.node('#reissue-confirm').onclick();
  assert.deepEqual(p.calls.at(-2)[1].body, { state: 'stopped' });
});

test('a reissue that needs a person says so, and its ended approvals are given inside it', async () => {
  const waiting = running({ items: [step('a', 'ordering', { jobId: 'j1' }), step('b', 'waiting', { needs: 'approval', reason: 'Its approval has ended.' }), step('c', 'waiting', { needs: 'approval', reason: 'Its approval has ended.' }),
    step('d', 'waiting', { needs: 'certificate', reason: 'Its renewal and delivery are paused. Resume them first.' }), step('e', 'waiting')] });
  const p = page(waiting, { items: [item('b', { production: true }), item('c', { production: true, blocker: 'It is paused.' })] });
  assert.match(p.text(), /Approve the remaining 2…[^]*>Pause<[^]*Waits for you[^]*3 of 5 certificates\. The others go on\./);
  assert.doesNotMatch(p.text(), />Running</);
  assert.match(p.text(), /Its renewal and delivery are paused\. Resume them first\.[^]*href="#certificates\/d"[^>]*>Open the certificate</);
  await p.handlers.get('ca-reissue-approve')();
  assert.deepEqual(p.calls.at(-1), ['reviewCAReissue', { params: { id: 'old' }, body: { reissueId: 'rei' } }]);
  const [dialog] = p.dialogs;
  assert.equal(dialog.heading, 'Approve the remaining certificate?');
  assert.match(dialog.body.text, /order from New CA and the delivery of this production certificate[^]*b[^]*Proxy &lt;1&gt;/);
  assert.equal(dialog.route, 'reauthCAReissue');
  await dialog.send({ ownPassword: 'secret' });
  assert.deepEqual(p.calls.at(-1), ['startCAReissue', { params: { id: 'old' }, body: { reissueId: 'rei', certificates: [{ certificateId: 'b', review: 'r-b' }], ownPassword: 'secret' } }]);
  dialog.done({ reissue: { state: 'running' } });
  dialog.done({ reissue: { state: 'paused' } }); // the server says how it stands, not the page
  assert.deepEqual(p.toasts, ['Approved. The reissue goes on.', 'Approved. Resume the reissue to continue.']);
});

test('a certificate that was replaced again since counts as settled', () => {
  const p = page(running({ items: [step('a', 'superseded', { reason: 'Issued. A later certificate has replaced it since.' }), step('d', 'waiting')] }));
  assert.match(p.text(), /1 of 2[^]*max="2" value="1"[^]*Superseded[^]*A later certificate has replaced it since\./);
});

test('a paused reissue says why and can be resumed, an ended one leaves room for the next', () => {
  let p = page(running({ state: 'paused', note: 'The last 5 orders failed.' }));
  assert.match(p.text(), /data-state="running"[^]*>Resume<[^]*The last 5 orders failed\./);
  p = page(running({ state: 'finished', items: [step('a', 'done')] }));
  assert.match(p.text(), /Last reissue[^]*All ordered/);
  assert.doesNotMatch(p.text(), /ca-reissue-stop/);
  assert.equal(p.forms.length, 1);
  assert.equal(p.view.busy(p.V.current.data), false);
});

test('only an administrator of a real installation is offered the page, and not for a CA signed by hand', () => {
  assert.match(String(page(null).V.caReissue.button(CAS[0]).text), /#settings\/ca\/reissue\/old/);
  assert.equal(page(null).V.caReissue.button(CAS[2]), false);
  assert.equal(page(null, { role: 'viewer' }).V.caReissue.button(CAS[0]), false);
  assert.equal(page(null, { sample: true }).V.caReissue.button(CAS[0]), false);
});

test('a version issued before the reissue is revoked at the CA that issued it', () => {
  const { V, handlers } = page(null);
  const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams, Intl });
  for (const file of ['model', 'views-issuingca']) vm.runInContext(readFileSync(new URL(`../../static/${file}.js`, import.meta.url), 'utf8'), ctx);
  const asked = [];
  V.approvals = { perform: (spec) => asked.push(spec) };
  V.current.data = { id: 'cert', name: 'shop', environment: 'lab', issuingCa: { id: 'new', name: 'New CA', environment: 'lab' }, priorCAs: [{ id: 'old', name: 'Old CA', environment: 'lab' }],
    versions: [{ id: 'v2', number: 2 }, { id: 'v1', number: 1, caProfileId: 'old' }, { id: 'v0', number: 0, caProfileId: 'gone' }] };
  for (const id of ['v2', 'v1', 'v0']) handlers.get('revoke-issuing-version')({ dataset: { id } });
  assert.deepEqual(plain(asked.map((a) => [a.question.caProfileId, a.question.versionId, a.request({ querySelector: () => ({ value: '1' }) })[1].params.id])),
    [['new', 'v2', 'new'], ['old', 'v1', 'old']], 'an unknown CA is never replaced by the current one');
});
