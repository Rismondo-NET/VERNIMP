// Replace certificates, for one CA or a selection: the list with what prevents a certificate, what the start means, what is
// confirmed and sent, the progress with its states. No browser, no network.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { leafKeys } from './leaf-keys.mjs';

const CAS = [{ id: 'old', name: 'Old CA', source: 'acme', environment: 'production' }, { id: 'new', name: 'New CA', source: 'acme', environment: 'production' },
  { id: 'hand', name: 'By hand', source: 'manual', environment: 'production' }];
const plain = (value) => JSON.parse(JSON.stringify(value));

/** What the server refuses, with its reason. */
const refused = (message, status = 400) => Object.assign(new Error(message), { status });

function page(reissue, { role = 'admin', items = [], sample = false, name = 'settings-ca-reissue', reissues = [], systems, limits } = {}) {
  const handlers = new Map(), nodes = new Map(), calls = [], dialogs = [], modals = [], toasts = [];
  const node = (selector) => {
    if (!nodes.has(selector)) nodes.set(selector, { focus() {}, classList: { remove() {} }, listeners: {}, addEventListener(type, fn) { this.listeners[type] = fn; }, querySelectorAll: () => [], querySelector: () => null, textContent: '', disabled: false, value: '' });
    return nodes.get(selector);
  };
  const location = { hash: '' };
  const V = {
    views: {}, current: { token: 1, data: { ca: CAS[0], caProfiles: CAS, reissue, reissues } }, actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { id: 'me', role }, leafKeys }, reload: () => calls.push(['reload']) },
    api: { isSample: () => sample, call: async (...args) => { calls.push(plain(args)); if (V.fail) throw V.fail; return { items: [...items], systems, limits, caProfiles: CAS, reissue: V.current.data.reissue || { id: 'new-one', state: 'running' }, reissues }; } },
    confirm: { dialog: async (spec) => { dialogs.push(spec); } },
    forms: { explain: (error) => error.message },
    certificateParts: { acmeOutcomes: { unknown: 'No clear answer.', rejected: 'The CA refused.', not_sent: 'It was not sent.' } },
    issuingCA: { href: (id) => `#settings/ca/vernimp/${id}` },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location, URL, URLSearchParams, Intl, localStorage: { getItem: () => null, setItem() {}, removeItem() {} } });
  const run = (file) => vm.runInContext(readFileSync(new URL(`../../static/${file}.js`, import.meta.url), 'utf8'), ctx);
  run('ui');
  Object.assign(V.ui, { $: (selector) => node(selector), closeModal: () => modals.push('closed'), openModal: (markup) => { modals.push(markup.text); return {}; },
    toast: (text) => toasts.push(text), put: (el, content) => { el.text = String(content?.text ?? content); } });
  run('tables');
  run('parts');
  run('views-ca-reissue');
  const view = V.views[name];
  const root = { querySelectorAll: () => [] };
  let text = '';
  function draw() {
    text = view.render(V.current.data).text.replace(/\s+/g, ' ');
    view.bind?.(root, V.current.data);
  }
  draw();

  /** Opens the page as the shell does. */
  async function open(params = {}) {
    V.current.token++;
    V.current.data = await view.load(params);
    draw();
  }
  /** Chooses in the two fields above the list. */
  function pick({ target, key }) {
    if (target !== undefined) node('#reissue-target').value = target;
    if (key !== undefined) node('#reissue-key').value = key;
    return node('#reissue-target').onchange();
  }
  return { V, view, location, draw, open, pick, handlers, node, calls, dialogs, modals, toasts, text: () => text, list: () => node('#reissue-list').text.replace(/\s+/g, ' ') };
}

const item = (id, fields = {}) => ({ certificateId: id, name: id, names: [id + '.example.test'], environment: 'lab', keyPolicy: 'ecdsa-p256', notAfter: '2027-03-01T00:00:00Z',
  targets: [{ consumerId: 'c', consumerName: 'Proxy <1>', bindingIds: ['b'] }], production: false, blocker: '', notes: [], revocation: '', limit: { counts: 'no', domains: [], again: false }, review: 'r-' + id, ...fields });
const noReissue = (p) => { const { call } = p.V.api; p.V.api.call = async (name, ...rest) => name === 'caReissue' ? { reissue: null } : call(name, ...rest); return p; };

test('keeping key types explains the result for each certificate and a Windows report never resets a choice', async () => {
  const p = noReissue(page(null, { items: [item('shop'), item('mail', { keyPolicy: 'rsa-4096' })] }));
  await p.open({ id: 'old' });
  p.V.current.data.caProfiles = [...CAS, { id: 'win', source: 'adcs-agent', name: 'Windows CA',
    keyHint: { readAt: '2026-06-01T10:00:00Z', keyPolicies: ['rsa-4096'] } }];
  p.draw();
  await p.pick({ target: 'win', key: '' });
  const hint = p.node('#reissue-key-hint');
  assert.match(hint.textContent, /new key of its current type.*suggests RSA 4096/);
  assert.match(p.list(), /shop.*ECDSA P-256.*mail.*RSA 4096/);
  await p.pick({ target: 'win', key: 'ecdsa-p384' });
  assert.match(hint.textContent, /suggests RSA 4096/);
  assert.equal(p.calls.at(-1)[1].body.keyPolicy, 'ecdsa-p384');
  p.node('#reissue-key').value = 'rsa-4096';
  await p.node('#reissue-key').onchange();
  assert.doesNotMatch(hint.textContent, /directory/);
});

test('the list names targets and what prevents a certificate, and every chosen one is named and confirmed', async () => {
  const p = noReissue(page(null, { items: [item('shop', { production: true, environment: 'production', notes: ['Its certificate template belongs to the current CA and is removed.'] }),
    item('mail'), item('printer', { blocker: 'The key is held by the device.' })] }));
  await p.open({ id: 'old' });
  assert.match(p.text(), /<option value="old" selected>[^]*<option value="new"/);
  const keys = p.text().split('id="reissue-key"')[1].split('</select>')[0];
  assert.deepEqual([...keys.matchAll(/<option value="([^"]+)"[^>]*>([^<]+)/g)].map(([, value, label]) => ({ value, label })), leafKeys);
  assert.doesNotMatch(p.text(), /value="hand"/, 'a CA signed by hand is no choice');
  assert.doesNotMatch(p.text(), /Update list/);
  assert.deepEqual(p.calls.at(-1), ['reviewCAReissue', { params: { id: 'old' }, body: { targetCaProfileId: 'old', keyPolicy: '' } }], 'the list orders nothing');
  assert.match(p.text(), /1 certificate cannot be replaced here\. The list says why/);
  assert.match(p.text(), /shop\.example\.test[^]*Proxy &lt;1&gt;[^]*Needs your approval[^]*template belongs to the current CA/);
  assert.match(p.text(), /Not possible[^]*The key is held by the device\./);
  assert.doesNotMatch(p.text(), /value="printer"/, 'a blocked certificate cannot be chosen');
  assert.equal(p.node('#reissue-count').textContent, '2 selected');
  assert.equal(p.view.holdRefresh(), true, 'the page does not reload under a selection');

  await p.pick({ target: 'new', key: 'rsa-3072' });
  p.node('#reissue-start').onclick();
  const [dialog] = p.dialogs;
  assert.equal(dialog.heading, 'Replace 2 certificates?');
  assert.equal(dialog.mainLast, true);
  assert.match(dialog.body.text, /three at a time for each CA profile and[^]*keeps its current certificate until it takes the new one\. VERNIMP checks the new one live where it can\. The replacement revokes nothing[^]*approve the order and the delivery of this production certificate[^]*shop[^]*This one needs no approval:[^]*mail/);
  assert.deepEqual(plain(dialog.change), { targetCaProfileId: 'new', keyPolicy: 'rsa-3072', certificates: [{ certificateId: 'shop', review: 'r-shop' }, { certificateId: 'mail', review: 'r-mail' }] });
  await dialog.send({ ownPassword: 'secret' });
  assert.deepEqual(p.calls.at(-1), ['startCAReissue', { params: { id: 'old' }, body: { ...plain(dialog.change), ownPassword: 'secret' } }]);

  const change = p.node('#ca-reissue-choice-rows').listeners.change;
  change({ target: { matches: () => true, checked: false, value: 'shop' } });
  assert.equal(p.node('#reissue-count').textContent, '1 selected');
  p.V.fail = refused('mail changed since you opened the list. Review it again', 409);
  const before = p.calls.length;
  p.node('#reissue-start').onclick();
  assert.equal(p.dialogs.length, 1, 'no password without a production certificate');
  assert.match(p.modals.at(-1), /Replace 1 certificate\?[^]*aria-label="Certificates to replace"[^]*mail/);
  await p.node('#reissue-confirm').onclick();
  assert.equal(p.node('#reissue-error').text, p.V.fail.message);
  assert.equal(p.node('#reissue-confirm').disabled, false);
  assert.deepEqual(p.calls.slice(before).map(([name]) => name), ['startCAReissue', 'reviewCAReissue'], 'what changed is read again without a button');
});

test('the list follows the CA and the key type, keeps the selection, and nothing starts in between', async () => {
  const items = [item('shop'), item('mail'), item('wiki')], p = noReissue(page(null, { items }));
  await p.open({ id: 'old' });
  p.node('#ca-reissue-choice-rows').listeners.change({ target: { matches: () => true, checked: false, value: 'wiki' } });
  // The new CA cannot replace one of the two chosen ones. It stays chosen for another CA.
  items[1] = item('mail', { blocker: 'No DNS provider covers it.' });
  const asked = p.pick({ target: 'new' });
  assert.equal(p.node('#reissue-list').inert, true);
  assert.match(p.node('#reissue-status').textContent, /Updating/);
  await asked;
  assert.equal(p.node('#reissue-list').inert, false);
  assert.match(p.list(), /No DNS provider covers it/);
  assert.equal(p.node('#reissue-count').textContent, '1 selected');
  assert.match(p.node('#reissue-status').textContent, /^2 certificates can be replaced\./);
  items[1] = item('mail');
  await p.pick({ key: 'rsa-3072' });
  assert.deepEqual(p.calls.at(-1)[1].body, { targetCaProfileId: 'new', keyPolicy: 'rsa-3072' });
  assert.equal(p.node('#reissue-count').textContent, '2 selected');

  // The answers arrive in the other order: only the last question counts.
  const answers = [], { call } = p.V.api;
  p.V.api.call = (name, options) => new Promise((done) => answers.push(() => call(name, options).then(done)));
  const first = p.pick({ target: 'old' }), second = p.pick({ target: 'new', key: '' });
  await answers[1]();
  await second;
  await answers[0]();
  await first;
  p.V.api.call = call;
  p.node('#reissue-start').onclick();
  await p.node('#reissue-confirm').onclick();
  assert.deepEqual([p.calls.at(-1)[0], p.calls.at(-1)[1].body.targetCaProfileId, p.calls.at(-1)[1].body.keyPolicy], ['startCAReissue', 'new', '']);
});

test('a CA that cannot issue leaves the choice of another one, with the reason beside it', async () => {
  const p = noReissue(page(null, { items: [item('shop')] }));
  const call = p.V.api.call;
  p.V.api.call = async (name, options) => { if (options?.body?.targetCaProfileId === 'old') throw refused('Old CA cannot issue at the moment.'); return call(name, options); };
  await p.open({ id: 'old' });
  assert.match(p.text(), /<option value="new"[^]*id="reissue-refusal" role="alert">Old CA cannot issue at the moment\./);
  assert.doesNotMatch(p.text(), /reissue-start/);
  await p.pick({ target: 'new' });
  assert.equal(p.node('#reissue-refusal').text, '');
  assert.equal(p.node('#reissue-count').textContent, '1 selected', 'all certificates of the CA, as without the refusal');
  await p.pick({ target: 'old' });
  assert.match(p.node('#reissue-refusal').text, /Old CA cannot issue/);
  assert.equal(p.list(), '', 'no list of another CA');

  p.V.fail = new Error('No answer from the server.');
  await p.pick({ target: 'new' });
  assert.match(p.node('#reissue-refusal').text, /No answer from the server\.[^]*Try again/);
  p.V.fail = null;
  await p.node('#reissue-retry').onclick();
  await p.open({ id: 'old' });
  assert.equal(p.calls.at(-1)[1].body.targetCaProfileId, 'new', 'the choice is still there after a look at another page');
  assert.equal(p.node('#reissue-count').textContent, '1 selected');
});

// As the server counts: internal/lifecycle/ca_reissue_timing.go.
const groupOf = (i) => i.needs || ['failed', 'attention'].includes(i.state) ? 'needs' : ['skipped', 'stopped'].includes(i.state) ? 'left' : i.state === 'waiting' || i.opensAt ? 'waiting' : ['ordering', 'delivering'].includes(i.state) ? 'running' : 'done';
const step = (id, state, fields = {}) => ({ certificateId: id, name: id, environment: 'lab', state, reason: '', jobId: '', bindings: 0, verifiedBindings: 0, group: groupOf({ state, ...fields }), ...fields });
const counted = (r) => ({ ...r, counts: Object.fromEntries([['total', r.items.length], ...['done', 'needs', 'left', 'running', 'waiting'].map((g) => [g, r.items.filter((i) => i.group === g).length])]) });
const running = (fields = {}) => counted({ id: 'rei', caProfileId: 'old', caName: 'Old CA', targetCaProfileId: 'new', targetName: 'New CA', keyPolicy: '', state: 'running', note: '', startedAt: '2026-12-23T08:00:00Z', finishedAt: null, atOnce: 3,
  items: [step('a', 'done', { jobId: 'j1', bindings: 1, verifiedBindings: 1 }), step('b', 'failed', { jobId: 'j2', reason: 'The CA refused <b>' }), step('c', 'delivering', { bindings: 2, verifiedBindings: 1 }),
    step('d', 'waiting'), step('e', 'skipped', { reason: 'Its settings changed.' })], ...fields });

test('the progress says what is done, what failed and where, and offers pause and stop', async () => {
  const p = page(running());
  assert.match(p.text(), /Needs you[^]*The others go on\.[^]*1 of 5 replaced, 1 needs you, 1 not replaced, 2 still open[^]*New CA[^]*Key type: as before/);
  assert.match(p.text(), /max="5" value="2" aria-label="2 of 5 certificates finished"/);
  assert.match(p.text(), /Order failed[^]*The CA refused &lt;b&gt;[^]*href="#jobs\/j2"/);
  assert.match(p.text(), /1 of 2 places verified/);
  assert.equal(p.view.busy(p.V.current.data), true);
  assert.doesNotMatch(p.text(), /reissue-target/, 'no second one while one is open');
  assert.doesNotMatch(p.text(), /Old certificate/, 'nothing about old certificates before one is known');
  await p.handlers.get('ca-reissue-state')({ dataset: { state: 'paused' } });
  assert.deepEqual(p.calls[0], ['setCAReissueState', { params: { id: 'rei' }, body: { state: 'paused' } }]);
  p.handlers.get('ca-reissue-stop')();
  assert.match(p.modals.at(-1), /1 waiting certificate stays as it is\.[^]*Orders already placed go on/);
  assert.equal(p.calls.filter(([name]) => name === 'setCAReissueState').length, 1, 'the dialog alone stops nothing');
  await p.node('#reissue-confirm').onclick();
  assert.deepEqual(p.calls.at(-2)[1].body, { state: 'stopped' });
});

const old = (state, fields = {}) => ({ versionId: `v ${state}`, state, notAfter: state === 'deleted' ? null : '2027-03-01T08:00:00Z', revocable: false, unpublishedCaId: '', ...fields });
const replaced = () => running({ items: [
  step('valid', 'done', { old: old('valid', { revocable: true }) }), step('foreign', 'done', { old: old('valid') }), step('revoked', 'done', { old: old('revoked') }),
  step('fresh', 'done', { old: old('revoked', { unpublishedCaId: 'own ca' }) }), step('unknown', 'done', { old: old('unknown') }), step('rejected', 'done', { old: old('rejected') }),
  step('unsent', 'done', { old: old('not_sent') }), step('ended', 'done', { old: old('ended') }), step('deleted', 'done', { old: old('deleted') }), step('skipped', 'skipped', { old: null })] });

test('the old certificates show what is recorded, counted only where there is something', () => {
  const p = page(replaced()), text = p.text();
  assert.match(text, /An old certificate stays valid until it ends or is revoked, and VERNIMP cannot see every system that uses it\./);
  const facts = text.slice(0, text.indexOf('The replacement revokes nothing'));
  for (const [label, n] of [['Not revoked', 2], ['Outcome unknown', 1], ['Not published yet', 1], ['Valid', 2], ['Revoked', 1], ['Ended', 1], ['Deleted', 1]]) assert.match(facts, new RegExp(`<dt>${label}</dt> ?<dd>${n}\\b`), label);
  const row = (id) => text.split('<tr').find((r) => r.includes(`#certificates/${id}"`));
  for (const [id, words] of [['valid', /Valid<[^]*Ends [^]*2027/], ['foreign', /Valid<[^]*VERNIMP cannot revoke it\. Revoke it at its CA\./], ['revoked', /Revoked</], ['fresh', /Not published yet<[^]*href="#settings\/ca\/vernimp\/own ca" aria-label="Open the CA of the old certificate of fresh"/],
    ['unknown', /Outcome unknown<[^]*No clear answer\./], ['rejected', /Not revoked<[^]*The CA refused\./], ['unsent', /Not revoked<[^]*It was not sent\./], ['ended', /Ended<[^]*On [^]*2027/], ['deleted', /Deleted</]]) assert.match(row(id), words, id);
  for (const id of ['deleted', 'revoked']) assert.doesNotMatch(row(id), /Ends|Never/, `${id}: no date that says nothing`);

  const one = page(running({ items: [step('a', 'done', { old: old('valid') })] })).text();
  assert.doesNotMatch(one, /<dt>(Revoked|Ended|Deleted|Not revoked|Outcome unknown|Not published yet)</);
});

test('only who may revoke gets the link, and it leads to exactly this version', () => {
  const links = (options) => [...page(replaced(), options).text().matchAll(/<a href="([^"]*)" aria-label="Revoke the old certificate of ([^"]*)">Revoke…</g)].map((m) => m.slice(1));
  assert.deepEqual(links(), [['#certificates/valid?version=v%20valid', 'valid']]);
  for (const options of [{ role: 'viewer' }, { role: 'operator' }, { sample: true }]) {
    assert.deepEqual(links(options), []);
    assert.match(page(replaced(), options).text(), /Outcome unknown</, 'the states are for everyone who sees the page');
  }
});

test('a reissue that needs a person says so, and its ended approvals are given inside it', async () => {
  const waiting = running({ items: [step('a', 'ordering', { jobId: 'j1' }), step('b', 'waiting', { needs: 'approval', reason: 'Its approval has ended.' }), step('c', 'waiting', { needs: 'approval', reason: 'Its approval has ended.' }),
    step('d', 'waiting', { needs: 'certificate', reason: 'Its renewal and delivery are paused. Resume them first.' }), step('e', 'waiting')] });
  const p = page(waiting, { items: [item('b', { production: true }), item('c', { production: true, blocker: 'It is paused.' })] });
  assert.match(p.text(), /Pause<[^]*Approve the remaining 2…[^]*Needs you[^]*The others go on\.[^]*0 of 5 replaced, 3 need you, 2 still open/);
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
  assert.deepEqual(p.toasts, ['Approved. The replacement goes on.', 'Approved. Resume the replacement to continue.']);
});

test('a certificate that was replaced again since counts as settled', () => {
  const p = page(running({ items: [step('a', 'superseded', { reason: 'Issued. A later certificate has replaced it since.' }), step('d', 'waiting')] }));
  assert.match(p.text(), /1 of 2 replaced[^]*max="2" value="1"[^]*Superseded[^]*A later certificate has replaced it since\./);
});

test('a paused reissue says why and can be resumed, an ended one leaves room for the next', async () => {
  let p = page(running({ state: 'paused', note: 'The last 5 orders failed.' }));
  assert.match(p.text(), /data-state="running"[^]*>Resume<[^]*The last 5 orders failed\./);
  p = page(running({ state: 'finished', items: [step('a', 'done')] }), { items: [item('shop')] });
  noReissue(p);
  const { reissue } = p.V.current.data;
  p.V.api.call = ((call) => async (name, ...rest) => name === 'caReissue' ? { reissue } : call(name, ...rest))(p.V.api.call);
  await p.open({ id: 'old' });
  assert.match(p.text(), /The last replacement started[^]*#certificates\/replace\/rei/);
  assert.doesNotMatch(p.text(), /ca-reissue-stop/);
  assert.match(p.text(), /reissue-target/);
  assert.equal(p.view.busy(p.V.current.data), false);
});

test('only an administrator of a real installation is offered the page, and not for a CA signed by hand', () => {
  assert.match(String(page(null).V.caReissue.button(CAS[0]).text), /#settings\/ca\/reissue\/old/);
  assert.equal(page(null).V.caReissue.button(CAS[2]), false);
  assert.equal(page(null, { role: 'viewer' }).V.caReissue.button(CAS[0]), false);
  assert.equal(page(null, { sample: true }).V.caReissue.button(CAS[0]), false);
});

const LIMITS = { directory: 'new', account: 'new', orders: { atOnce: 300, seconds: 36 }, domain: { atOnce: 2, seconds: 86400 }, exact: { atOnce: 1, seconds: 3 * 86400 } };
const choice = (options) => page(null, { name: 'certificates-replace', ...options });

test('an open replacement of a CA is shown instead of a list', async () => {
  const p = page(running({}));
  await p.open({ id: 'old' });
  assert.equal(p.calls.some(([name]) => name === 'reviewCAReissue'), false);
});

test('certificates that are gone since the list was shown are said to be gone', async () => {
  const p = choice({ items: [] });
  p.V.caReissue.choose(['gone']);
  await p.open();
  assert.match(p.text(), /no longer in use\.[^]*Choose from all certificates/);
});

test('a selection of all CAs starts empty, one from the certificate list starts chosen and can grow', async () => {
  const p = choice({ items: [item('shop', { caName: 'Old CA' }), item('mail', { caName: 'New CA', production: true })] });
  await p.open();
  assert.deepEqual(p.calls.at(-1), ['reviewReplacement', { params: {}, body: { targetCaProfileId: '', keyPolicy: '' } }]);
  assert.equal(p.node('#reissue-count').textContent, '0 selected');
  assert.equal(p.node('#reissue-start').disabled, true);

  p.V.caReissue.choose(['shop']);
  assert.equal(p.location.hash, '#certificates/replace');
  await p.open();
  assert.deepEqual(p.calls.at(-1)[1].body.certificateIds, ['shop']);
  assert.equal(p.node('#reissue-count').textContent, '1 selected', 'nothing that was not asked for, whatever the answer has');
  assert.doesNotMatch(p.text(), /mail\.example/);
  await p.node('#reissue-every').onclick();
  assert.equal('certificateIds' in p.calls.at(-1)[1].body, false);
  assert.match(p.list(), /mail\.example/);
  assert.equal(p.node('#reissue-count').textContent, '1 selected');
  p.node('#reissue-start').onclick();
  await p.node('#reissue-confirm').onclick();
  assert.deepEqual(p.calls.at(-1)[0], 'startReplacement');
  assert.equal(p.location.hash, '#certificates/replace/new-one', 'the progress follows the start');
});

test('an empty selection is none', async () => {
  const p = choice({ items: [item('shop'), item('mail')] });
  p.V.caReissue.choose([]);
  await p.open();
  assert.deepEqual(p.calls.at(-1)[1].body.certificateIds, []);
  assert.doesNotMatch(p.text(), /reissue-start|shop\.example/);
});

test('the list of another person is not shown', async () => {
  const p = choice({ items: [item('shop')] });
  await p.open();
  assert.equal(p.view.holdRefresh(), true);
  p.V.app.session.user.id = 'somebody else';
  assert.equal(p.view.holdRefresh(), false);
});

test('before the start the page says when each system takes it and what the limits of the new CA mean', async () => {
  // Another certificate on the same system may wait longer or at all. Only what is chosen counts.
  const at = '2041-03-04T10:00:00Z', later = '2041-05-06T10:00:00Z', to = (id) => [{ consumerId: id, consumerName: id, bindingIds: ['a', 'b'] }];
  const moved = (id, more) => item(id, { targetCaProfileId: 'new', names: [id + '.example.test'], limit: counts(), production: true, ...more });
  const p = choice({ items: [moved('a', { targets: to('open') }), moved('b', { targets: to('window') }), moved('c', { targets: to('paused') }), moved('d', { targets: [] })],
    systems: { open: { paused: false, opensAt: at, certificateOpensAt: { other: at } }, window: { paused: false, opensAt: later, certificateOpensAt: { b: at, other: later } }, paused: { paused: true, opensAt: null, certificateOpensAt: {} } }, limits: { new: LIMITS } });
  p.V.caReissue.choose(['a', 'b', 'c', 'd']);
  await p.open();
  const said = () => p.node('#reissue-summary').text.replace(/\s+/g, ' ');
  assert.match(said(), /1 at once, 1 in their maintenance window, the last on [^]*4 Mar 2041[^]*1 paused/);
  assert.doesNotMatch(said(), /May 2041/);
  assert.match(said(), /At least 2 days[^]*New CA publishes a limit for new certificates for example\.test, and 4 are for it/, 'two at once, then one a day');
  assert.match(said(), /4 certificates[^]*One decision for all of them/);
  p.node('#reissue-start').onclick();
  assert.match(p.dialogs[0].body.text.replace(/\s+/g, ' '), /a <small>on open \(2 places\)<\/small>[^]*c <small>on paused/, 'the decision names every place');
  assert.equal(p.dialogs[0].route, 'reauthReplacement');

  const change = p.node('#ca-reissue-choice-rows').listeners.change;
  for (const value of ['c', 'd']) change({ target: { matches: () => true, checked: false, value } });
  assert.match(said(), /Can take longer/, 'it follows the selection');
});

test('a system whose window never opens is not counted as at once', async () => {
  const to = (id) => [{ consumerId: id, consumerName: id, bindingIds: ['a'] }], open = { paused: false, opensAt: null, certificateOpensAt: {} };
  const moved = (id, target) => item(id, { targetCaProfileId: 'new', targets: to(target) });
  const p = choice({ items: [moved('a', 'free'), moved('b', 'broken'), moved('c', 'broken'), moved('d', 'stopped')],
    systems: { free: { ...open, certificatesBlocked: [] }, broken: { ...open, certificatesBlocked: ['b'] }, stopped: { ...open, paused: true, certificatesBlocked: ['d'] } }, limits: { new: LIMITS } });
  p.V.caReissue.choose(['a', 'b', 'c', 'd']);
  await p.open();
  const said = () => p.node('#reissue-summary').text.replace(/\s+/g, ' ');
  assert.match(said(), /1 at once, 1 only after the maintenance window is corrected, 1 paused/);
  const list = p.text();
  assert.equal(list.match(/Correct the maintenance window/g)?.length, 1, 'only the certificate that it blocks');
  assert.match(list, /broken<small><a href="#consumers\/broken">Correct the maintenance window/);
  // Another certificate gets there at once.
  p.node('#ca-reissue-choice-rows').listeners.change({ target: { matches: () => true, checked: false, value: 'b' } });
  assert.match(said(), /2 at once, 1 paused/);
});

const counts = (domains = ['example.test'], again = false) => ({ counts: 'yes', domains, again });
/** What the page says about the waiting time for these certificates. */
async function waiting(items, limits = { new: LIMITS }) {
  const p = choice({ items: items.map((i, n) => item(`c${n}`, { targetCaProfileId: 'new', ...i })), limits });
  p.V.caReissue.choose(items.map((_, n) => `c${n}`));
  await p.open();
  return p.node('#reissue-summary').text.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').match(/Waiting time at the CA (.*) Your approval/)[1];
}

test('the waiting time says only what is known', async () => {
  const none = { limit: { counts: 'no', domains: [], again: false } }, unknown = { limit: { counts: 'unknown', domains: [], again: false } };
  const names = (...list) => ({ names: list, limit: counts() });
  assert.match(await waiting([none, none]), /^Probably no wait Each order can name the certificate it replaces\. New CA does not count such orders against its limits\. Whether it accepts the name shows when/);
  assert.match(await waiting([none], { new: null }), /^No wait expected VERNIMP signs them itself\./);
  assert.match(await waiting([none, unknown], { new: null }), /^Can take longer VERNIMP does not know the limits of New CA\./);
  // Below a published limit VERNIMP cannot know what else counts.
  assert.match(await waiting([none, { limit: counts() }]), /^Can take longer Earlier orders count against the limits of New CA too\./);
  // Three times the same names in other spellings: once for the domain, three times for the names.
  assert.match(await waiting([names('a.example.test', 'b.example.test'), names('B.example.test', 'a.example.test'), names('b.example.test', 'a.example.test')]),
    /^At least 6 days New CA publishes a limit for new certificates for exactly the same names, and 3 have them\./);
  // For the domain they are one new certificate, not three.
  assert.match(await waiting([names('a.example.test'), names('A.example.test'), names('a.example.test')], { new: { ...LIMITS, exact: { atOnce: 9, seconds: 1 } } }), /^Can take longer/);
  // What the CA issued before is not new for the domain.
  assert.match(await waiting([{ limit: counts() }, { limit: counts() }, { limit: counts(undefined, true) }, { limit: counts(undefined, true) }]), /^Can take longer/);
  assert.match(await waiting(['192.0.2.1', '192.0.2.1', '192.0.2.1', '192.0.2.2'].map((ip, n) => ({ names: [ip, `d${n}.example.net`], limit: counts([ip]) }))),
    /^At least 24 h 0 min New CA publishes a limit for new certificates for 192\.0\.2\.1, and 3 are for it/);
  assert.match(await waiting([{ limit: counts(['a.test']) }, { limit: counts(['b.test']) }, { limit: counts(['c.test']) }], { new: { ...LIMITS, orders: { atOnce: 1, seconds: 86400 } } }),
    /^At least 2 days New CA publishes a limit for new orders\./);
});

test('CA profiles with the same directory or account share its limits', async () => {
  const at = (ca, ...domains) => ({ targetCaProfileId: ca, limit: counts(domains) });
  const both = (account, more) => ({ new: { ...LIMITS, ...more }, old: { ...LIMITS, account, ...more } });
  // Two at once for a domain: neither profile alone is over it.
  const domain = [at('new', 'a.test'), at('new', 'a.test'), at('old', 'a.test'), at('old', 'a.test')];
  assert.match(await waiting(domain, both('old')), /^At least 2 days New CA and Old CA share a limit for new certificates for a\.test, and 4 are for it\./);
  assert.match(await waiting(domain, { new: LIMITS, old: { ...LIMITS, directory: 'old', account: 'old' } }), /^Can take longer/, 'two CAs count on their own');
  // Exactly the same names, also with different accounts.
  const same = [{ ...at('new', 'a.test'), names: ['a.test'] }, { ...at('old', 'a.test'), names: ['A.test'] }];
  assert.match(await waiting(same, both('old')), /^At least 3 days New CA and Old CA share a limit for new certificates for exactly the same names, and 2 have them\./);
  // New orders count for the account.
  const orders = [at('new', 'a.test'), at('old', 'b.test')], one = { orders: { atOnce: 1, seconds: 86400 } };
  assert.match(await waiting(orders, both('new', one)), /^At least 24 h 0 min New CA and Old CA share a limit for new orders\./);
  assert.match(await waiting(orders, both('old', one)), /^Can take longer/);
});

test('a certificate that waits for a rate limit says until when', () => {
  const text = (fields, state = 'running') => page(running({ state, items: [step('d', 'waiting', fields)] })).text();
  assert.match(text({ opensAt: '2027-03-01T08:00:00Z' }), /Waiting<[^]*The CA accepts no new orders before [^.]*2027[^]*It goes on by itself then\./);
  assert.doesNotMatch(text({ opensAt: null }), /no new orders before/);
  // Nothing goes on in a paused replacement before somebody resumes it.
  assert.match(text({ opensAt: '2027-03-01T08:00:00Z' }, 'paused'), /Waiting<[^]*The CA accepts no new orders before [^.]*2027/);
  assert.doesNotMatch(text({ opensAt: '2027-03-01T08:00:00Z' }, 'paused'), /goes on by itself/);
});

/** The chips of a page: [tone, words]. */
const chips = (text) => [...text.matchAll(/<span class="state is-(\w+)">[^]*?<span>([^<]*)/g)].map((m) => [m[1], m[2].trim()]);

test('a certificate that was to be revoked says what the CA answered', async () => {
  const p = choice({ items: [item('a', { revocation: 'revoked' }), item('b', { revocation: 'unknown' }), item('c', { revocation: 'refused' })] });
  await p.open();
  assert.deepEqual(chips(p.text()).filter(([, words]) => /revo/i.test(words)).map(([, words]) => words), ['Revoked', 'Revocation not confirmed', 'Not revoked by the CA']);
});

test('a finished replacement is green only when every certificate is replaced', () => {
  const said = (...items) => {
    const r = running({ state: 'finished', items, finishedAt: '2026-12-23T09:00:00Z' });
    const head = page(r, { name: 'certificates-replacement' }).text(), list = choice({ reissues: [r] }).text();
    const seen = (text) => chips(text.slice(text.search(/<dt>State|Earlier replacements/)))[0].join(' ');
    const tally = (text) => text.match(/\d+ of \d+ replaced[^<]*/)[0].trim();
    assert.equal(tally(head), tally(list), 'the page and the history say the same');
    assert.equal(seen(head), seen(list));
    return `${seen(head)}: ${tally(head)}`;
  };
  assert.equal(said(step('a', 'done'), step('b', 'renewed')), 'green All replaced: 2 of 2 replaced');
  assert.equal(said(step('a', 'done'), step('b', 'skipped')), 'grey Finished: 1 of 2 replaced, 1 not replaced');
  assert.equal(said(step('a', 'done'), step('b', 'delivering')), 'running Delivering: 1 of 2 replaced, 1 still open');
  assert.equal(said(step('a', 'failed'), step('b', 'skipped'), step('c', 'delivering', { needs: 'delivery' })), 'amber Needs you: 0 of 3 replaced, 2 need you, 1 not replaced');
});

test('orders held because a CA refuses them are tried again with one button', async () => {
  const p = page(running({ items: [step('a', 'waiting', { needs: 'source', reason: 'Orders keep failing at New CA.' }), step('b', 'waiting')] }), { name: 'certificates-replacement' });
  assert.match(p.text(), /Try again[^]*Orders keep failing at New CA\./);
  await p.handlers.get('ca-reissue-state')({ dataset: { state: 'running', again: 'yes' } });
  assert.deepEqual(p.calls[0], ['setCAReissueState', { params: { id: 'rei' }, body: { state: 'running', tryAgain: true } }]);
});

test('a viewer sees how far it is and can do nothing', () => {
  for (const reissue of [running(), running({ state: 'finished' })]) {
    const p = page(reissue, { name: 'certificates-replacement', role: 'viewer' });
    assert.match(p.text(), /Certificates to replace/);
    assert.doesNotMatch(p.text(), /data-action=/);
    p.handlers.get('ca-reissue-stop')();
    p.handlers.get('ca-reissue-approve')();
    assert.deepEqual([p.calls.length, p.modals.length, p.dialogs.length], [0, 0, 0]);
  }
});

test('the certificate list says what is being replaced', () => {
  const { V } = page(null);
  const line = (r) => V.caReissue.line([{ id: 'x', caName: '', ...r }]).map((l) => l.text.replace(/\s+/g, ' ')).join('');
  const counts = { total: 3, done: 1, needs: 1, left: 0, running: 0, waiting: 1 };
  assert.match(line({ state: 'running', counts }), />1 of 3 replaced, 1 needs you, 1 still open\. <a href="#certificates\/replace\/x"/);
  assert.match(line({ state: 'paused', caName: 'Old CA', counts }), /Paused\. Certificates of Old CA: 1 of 3 replaced/);
  assert.equal(line({ state: 'finished', counts }), '');
});

test('the certificate list offers no replacement when it shows nothing', () => {
  const { V, handlers, location, toasts } = page(null);
  const source = readFileSync(new URL('../../static/views-certificates.js', import.meta.url), 'utf8');
  const action = source.match(/V\.actions\.register\('replace-certificates'[^]*?\n {2}\}\);/)[0];
  let shown = [], searched = true;
  const chosen = [], { choose } = V.caReissue;
  V.caReissue.choose = (ids) => { chosen.push(ids && plain(ids)); choose(ids); };
  vm.runInNewContext(action, { V, tables: { matching: () => shown, searched: () => searched } });
  V.current.data = { certificates: [{ id: 'a' }, { id: 'b' }] };
  handlers.get('replace-certificates')();
  assert.equal(location.hash, '');
  assert.match(toasts[0], /shows no certificate to replace\. Change the search or the filters/);
  shown = [{ id: 'a' }];
  handlers.get('replace-certificates')();
  assert.equal(location.hash, '#certificates/replace');
  // A search that every certificate matches still asked for exactly these.
  shown = [{ id: 'a' }, { id: 'b' }];
  handlers.get('replace-certificates')();
  searched = false;
  handlers.get('replace-certificates')();
  assert.deepEqual(chosen, [['a'], ['a', 'b'], null]);
});

test('the main button of the confirmation stands last where the caller asks for it', async () => {
  const source = readFileSync(new URL('../../static/confirm.js', import.meta.url), 'utf8');
  for (const [mainLast, want] of [[true, ['Cancel', 'main']], [undefined, ['main', 'Cancel']]]) {
    const row = [], main = { textContent: 'main', focus() {}, before: (el) => row.splice(row.indexOf(main), 0, el) };
    row.push(main);
    const opening = {}, dialog = { open: true }, root = { firstElementChild: opening, closest: () => dialog };
    const found = { '#confirm-host': root, '#confirm-form .form-actions button': main, '#confirm-form .form-actions': { append: (el) => row.push(el) } };
    const V = { ui: { html: () => '', put() {}, openModal: () => root, closeModal() {}, $: (selector) => found[selector] || null, clock: { now: () => 0 } }, forms: { mount() {} }, api: { call: async () => ({}) } };
    vm.runInNewContext(source, { window: { Vernimp: V }, document: { createElement: () => ({}) }, Intl });
    await V.confirm.dialog({ heading: 'Replace?', body: '', confirm: 'Start', mainLast });
    assert.deepEqual(row.map((b) => b.textContent), want);
  }
});

test('a same-CA replacement names when later renewals follow an older approval, with a link to approve again', async () => {
  const items = [
    item('shop', { production: true, environment: 'production', renewalApproval: 'Later renewals follow its older approval: server authentication, 40 days.' }),
    item('mail', { production: true, environment: 'production' }),
  ], p = noReissue(page(null, { items }));
  await p.open({ id: 'old' });
  assert.match(p.text(), /Later renewals follow its older approval: server authentication, 40 days\. <a href="#certificates\/shop" aria-label="Approve unattended renewal for shop again">Approve again<\/a>/);
  assert.doesNotMatch(p.text(), /Approve unattended renewal for mail again/, 'nothing shown when limits do not differ');

  p.node('#ca-reissue-choice-rows').listeners.change({ target: { matches: () => true, checked: false, value: 'mail' } });
  items[0] = item('shop', { production: true, environment: 'production' });
  await p.open({ id: 'old' });
  assert.doesNotMatch(p.text(), /Later renewals follow its older approval/, 'after the approval the list is asked again');
  assert.equal(p.node('#reissue-count').textContent, '1 selected', 'and the selection stays');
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
