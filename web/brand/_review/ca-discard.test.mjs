// Discarding a CA that was never active, from the list and from its page, against the real loopback server.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';

test('a draft CA is discarded from the list and from its page', () => runConsoleWalk('ca discard', async ({ page, dev, capture, phase }) => {
  const { info } = dev, client = dev.client();
  const admin = { username: 'admin', password: randomUUID() }, viewer = { username: 'kim', password: randomUUID() };
  const must = async (method, path, body) => {
    const answer = await client.call(method, '/api/v1/' + path, body);
    assert.ok(answer.status < 300, `${method} ${path}: ${answer.status} ${JSON.stringify(answer.body)}`);
    return answer.body;
  };
  const status = async (path) => (await client.call('GET', '/api/v1/' + path)).status;
  await must('POST', 'bootstrap', { ...admin, token: info.bootstrapToken });
  await must('POST', 'session', admin);
  await must('POST', 'users', { ...viewer, role: 'viewer', ownPassword: admin.password });
  const root = async (name, environment = 'production') => (await must('POST', 'issuing-cas', { name, environment })).id;
  const devices = await root('Example Devices CA'), servers = await root('Example Servers CA'), phones = await root('Example Phones CA'), active = await root('Lab CA', 'lab');
  const longName = 'Example Building Automation And Door Access Issuing CA Vienna 02';
  const below = (await must('POST', 'issuing-cas/subordinate', { name: longName })).id;
  await must('POST', `issuing-cas/${servers}/prepare-activation`, {});
  await must('POST', 'teams', { name: 'Facilities', allowedNamePatterns: ['*.example.test'], caProfileIds: [phones], dnsProfileIds: [], memberSources: [] });

  const seen = (expression, what) => page.wait(expression, what);
  const focused = () => page.eval(`document.activeElement.id || document.activeElement.textContent.trim()`);
  const dialog = () => page.text('#modal-body');
  const isOpen = `document.querySelector('#modal[open] #modal-title')`;
  const closed = `!document.querySelector('#modal').open`;
  const looks = async (name) => {
    for (const width of [1920, 1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${name} fits at ${width}`);
      assert.ok(await page.eval(`(() => { const m = document.querySelector('#modal[open]'); if (!m) return true;
        const box = m.getBoundingClientRect(); return m.scrollWidth <= m.clientWidth && box.left >= 0 && box.right <= innerWidth &&
          [...m.querySelectorAll('.dialog-footer :is(button, a)')].every((b) => { const r = b.getBoundingClientRect(); return r.left >= box.left && r.right <= box.right && r.height >= 28; }); })()`), `the dialog of ${name} fits at ${width}`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
      }
    }
    await page.size(1280, 900);
  };
  const signIn = async (who, hash) => {
    if (await page.eval(`!!window.Vernimp?.app?.session?.user`)) await page.eval(`Vernimp.api.call('signOut')`);
    await page.goto('about:blank');
    await page.goto(info.url + '/' + hash);
    await seen(`document.querySelector('#signin-username')`, 'the sign-in page');
    await page.fill('#signin-username', who.username);
    await page.fill('#signin-password', who.password);
    await page.click('#sign-in-submit');
    await seen(`!document.querySelector('#shell').hidden`, 'the shell');
  };
  const list = async () => {
    await page.eval(`location.hash = '#settings/ca'`);
    await seen(`Vernimp.current.name === 'settings-ca' && document.querySelector('[popovertarget="ca-actions-${active}"]')`, 'the list');
  };
  const show = async (id) => {
    await page.eval(`location.hash = '#settings/ca/vernimp/${id}'`);
    await seen(`Vernimp.current.name === 'issuing-ca' && Vernimp.current.data?.ca.id === '${id}'`, 'the page of the CA');
  };
  const entries = (menu) => page.eval(`[...document.querySelectorAll('[id="${menu}"] :is(button, a)')].map((e) => e.textContent.trim())`);
  const enter = () => page.key('Enter', 13, '\r');
  /** Opens the menu and chooses its last entry, with the keyboard only. */
  const byKeyboard = async (menu, label) => {
    await page.eval(`document.querySelector('[popovertarget="${menu}"]').focus()`);
    await enter();
    await seen(`document.querySelector('[id="${menu}"]:popover-open')`, 'the menu');
    for (let i = 0; i < 9 && await focused() !== label; i++) await page.key('Tab', 9);
    assert.equal(await focused(), label);
    await enter();
    await seen(isOpen, 'the question');
  };

  await signIn(admin, '#settings/ca');
  await list();
  // Only a draft offers it, and always as the last entry.
  for (const id of [devices, servers, phones, below]) assert.equal((await entries(`ca-actions-${id}`)).at(-1), 'Discard…');
  assert.doesNotMatch((await entries(`ca-actions-${active}`)).join(), /Discard/);

  // The question names the CA and what goes. Escape keeps everything.
  await byKeyboard(`ca-actions-${servers}`, 'Discard…');
  assert.match(await dialog(), /Discard the draft Example Servers CA\?.*The draft and its signing key are deleted for good\./);
  assert.doesNotMatch(await dialog(), /backup|parent CA|template/);
  assert.equal(await focused(), 'modal-title', 'no button is chosen for the person');
  await looks('question');
  await page.key('Escape', 27);
  await seen(closed, 'the question to close');
  assert.equal(await status(`issuing-cas/${servers}`), 200);

  // The same with the keyboard to the end.
  await byKeyboard(`ca-actions-${servers}`, 'Discard…');
  const order = [];
  for (let i = 0; i < 2; i++) { await page.key('Tab', 9); order.push(await focused()); }
  assert.deepEqual(order, ['action-cancel', 'action-submit']);
  assert.equal(await page.text('#action-submit'), 'Discard draft');
  await enter();
  await seen(`${closed} && !document.querySelector('[popovertarget="ca-actions-${servers}"]')`, 'the row to go');
  assert.match(await page.text('body'), /The draft Example Servers CA is discarded\./);
  assert.equal(await status(`issuing-cas/${servers}`), 404);
  phase('list');

  // What needs the draft is named, and the way on is the main button.
  await byKeyboard(`ca-actions-${phones}`, 'Discard…');
  assert.match(await dialog(), /Example Phones CA can’t be discarded now.*The team Facilities may use this CA\. Remove the CA from the team first\./);
  assert.equal(await focused(), 'discard-way-out');
  await looks('needed');
  await enter();
  await seen(`Vernimp.current.name === 'settings-teams'`, 'the teams');

  // The draft changed after the question was shown: a new look, then it goes.
  await show(devices);
  assert.equal((await entries('issuing-ca-more')).at(-1), 'Discard…');
  await byKeyboard('issuing-ca-more', 'Discard…');
  assert.match(await dialog(), /The draft is deleted for good\./);
  await must('POST', `issuing-cas/${devices}/prepare-activation`, {});
  await page.click('#action-submit');
  await seen(`document.querySelector('#action-recover')`, 'the answer');
  assert.match(await dialog(), /changed since you opened this question/i);
  await page.click('#action-recover');
  await seen(`document.querySelector('#action-submit') && /signing key/.test(document.querySelector('#modal-body').textContent)`, 'the new question');
  // Somebody else is faster.
  const found = await must('GET', `issuing-cas/${devices}/draft`);
  await page.eval(`Vernimp.api.call('discardIssuingDraft', { params: { id: '${devices}' }, body: { review: '${found.review}' } })`);
  await page.click('#action-submit');
  await seen(`document.querySelector('#action-recover')`, 'the answer');
  assert.match(await dialog(), /This draft no longer exists\./);
  await page.click('#action-recover');
  await seen(`${closed} && Vernimp.current.name === 'settings-ca'`, 'the list');

  // A CA below another one, from its page on a phone, back to the list.
  await show(below);
  await looks('page');
  await page.size(390, 900);
  await page.eval(`document.querySelector('[popovertarget="issuing-ca-more"]').click()`);
  assert.ok(await page.eval(`(() => { const r = document.querySelector('#issuing-ca-more').getBoundingClientRect(); return r.left >= 0 && r.right <= innerWidth; })()`), 'the menu fits on a phone');
  if (capture) for (const scheme of ['light', 'dark']) { await page.scheme(scheme); await page.shot(`menu-${scheme}-390`, { viewport: true }); }
  await page.eval(`[...document.querySelectorAll('#issuing-ca-more button')].at(-1).click()`);
  await seen(isOpen, 'the question');
  assert.match(await dialog(), /If a parent CA signs this request later, the certificate can’t be used, because its key is gone\..*VERNIMP cannot know whether a parent CA has already signed this request\. If it has, or if you are unsure, keep this draft\..*No parent CA has signed this request\./);
  assert.equal(await page.eval(`document.querySelector('#action-submit').disabled`), true);
  await page.click('#acknowledge');
  assert.equal(await page.eval(`document.querySelector('#action-submit').disabled`), false);
  await looks('question-parent');
  await page.click('#action-submit');
  await seen(`${closed} && Vernimp.current.name === 'settings-ca'`, 'the list');
  assert.equal(await status(`issuing-cas/${below}`), 404);
  phase('page');

  // A prepared renewal: the active CA stays.
  const prod = await root('Example Root CA');
  const prepared = await must('POST', `issuing-cas/${prod}/prepare-activation`, {});
  const need = await must('POST', 'approvals/preview', { action: 'ca_activate', caProfileId: prod, caFingerprint: prepared.fingerprint });
  await must('POST', 'approvals', { kind: 'single_use', action: 'ca_activate', objects: need.named, reason: 'activate', password: admin.password });
  await must('POST', `issuing-cas/${prod}/activate`, { fingerprint: prepared.fingerprint });
  await must('POST', `issuing-cas/${prod}/prepare-activation`, { expectedGeneration: 1 });
  await show(prod);
  assert.match(await page.text('#main .facts'), /A renewal is prepared, but not active\./);
  await byKeyboard('issuing-ca-more', 'Discard renewal…');
  assert.match(await dialog(), /Discard the renewal of Example Root CA\?.*The prepared renewal and its new signing key are deleted for good\. The active CA stays as it is\./);
  await looks('question-renewal');
  await page.click('#action-submit');
  await seen(`${closed} && Vernimp.current.data?.ca.id === '${prod}' && !Vernimp.current.data.ca.draft`, 'the CA without its renewal');
  assert.doesNotMatch((await entries('issuing-ca-more')).join(), /Discard/);
  assert.equal((await must('GET', `issuing-cas/${prod}`)).status, 'active');

  // An answer that takes a moment: the page says so, and only until then.
  let release;
  await show(phones);
  await page.rules([{ match: (url) => url.endsWith(`/issuing-cas/${phones}/draft`), holdResponse: new Promise((done) => { release = done; }) }]);
  try {
    await page.eval(`document.querySelector('#issuing-ca-more [data-action="discard-ca-draft"]').click()`);
    await seen(`!document.querySelector('#toast').hidden && document.querySelector('#toast .toast-text').textContent === 'Checking draft…'`, 'the status');
    release();
    release = null;
    await seen(isOpen, 'the answer');
    assert.equal(await page.eval(`document.querySelector('#toast').hidden`), true, 'the status goes with the answer');
    await page.key('Escape', 27);
    await seen(closed, 'the answer to close');
  } finally {
    release?.();
    await page.rules([]);
  }

  // Backups: one sentence without claiming a certain backup contains it; after a restore, full-life confirmation.
  const review = { ...found, name: 'Example Phones CA', kind: 'root', draft: 'ca', deletesKey: true, ready: true, backups: true, restored: false };
  const answer = (body) => page.rules([{ match: (url) => url.endsWith(`/issuing-cas/${phones}/draft`), fulfill: { body } }]);
  await show(phones);
  await answer(review);
  await byKeyboard('issuing-ca-more', 'Discard…');
  assert.match(await dialog(), /A backup that contains this draft can bring it back\. You can then discard it again\./);
  await looks('question-backup');
  await page.key('Escape', 27);
  await seen(closed, 'the question to close');

  await answer({ ...review, restored: true });
  await byKeyboard('issuing-ca-more', 'Discard…');
  assert.match(await dialog(), /This server was restored from a backup, or an update was undone\. VERNIMP cannot know whether this draft was activated before that\. If it was, or if you are unsure, keep it\. Certificates from it may be in use, and its key is needed to revoke them\..*This draft was never activated, not even before a restore\./);
  assert.equal(await page.eval(`document.querySelector('#action-submit').disabled`), true);
  await page.click('#acknowledge');
  assert.equal(await page.eval(`document.querySelector('#action-submit').disabled`), false);
  await looks('question-restored');
  await page.key('Escape', 27);
  await seen(closed, 'the question to close');

  // Restored subordinate draft: one statement covers activation across restores and parent signing.
  await answer({ ...review, kind: 'subordinate', restored: true });
  await byKeyboard('issuing-ca-more', 'Discard…');
  assert.match(await dialog(), /If a parent CA signs this request later, the certificate can’t be used, because its key is gone\..*This server was restored from a backup, or an update was undone\. VERNIMP cannot know whether this draft was activated before that, or whether a parent CA has signed its request\. If either happened, or if you are unsure, keep it\. Certificates from it may be in use, and its key is needed to revoke them\..*This draft was never activated and no parent CA has signed its request, not even before a restore\./);
  assert.equal(await page.eval(`document.querySelector('#action-submit').disabled`), true);
  await page.click('#acknowledge');
  assert.equal(await page.eval(`document.querySelector('#action-submit').disabled`), false);
  await looks('question-restored-parent');
  await page.key('Escape', 27);
  await seen(closed, 'the question to close');

  // Restored subordinate renewal that keeps its key: no false claim about deleting a key.
  await answer({ ...review, kind: 'subordinate', draft: 'renewal', deletesKey: false, restored: true });
  await byKeyboard('issuing-ca-more', 'Discard…');
  assert.match(await dialog(), /The prepared renewal is deleted for good\. The active CA stays as it is\..*If a parent CA signs this request later, the certificate only fits another renewal that keeps the current key\..*This renewal was never activated and no parent CA has signed its request, not even before a restore\./);
  assert.doesNotMatch(await dialog(), /key is needed to revoke/);
  assert.equal(await page.eval(`document.querySelector('#action-submit').disabled`), true);
  await page.click('#acknowledge');
  assert.equal(await page.eval(`document.querySelector('#action-submit').disabled`), false);
  await looks('question-renewal-same-key');
  await page.key('Escape', 27);
  await seen(closed, 'the question to close');
  await page.rules([]);
  phase('renewal');

  // A person who only reads isn't offered it.
  await signIn(viewer, '#settings/ca/vernimp/' + phones);
  await seen(`Vernimp.current.name === 'issuing-ca' && Vernimp.current.data?.ca.id === '${phones}'`, 'the page of the CA');
  assert.equal(await page.eval(`document.querySelectorAll('[data-action="discard-ca-draft"]').length`), 0);
}));
