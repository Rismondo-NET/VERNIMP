// Trust on computers, in a browser against the real loopback server. The walk has no agents, so what the server says
// of the computers is intercepted. The changes themselves are covered by internal/e2e/trust_roots_test.go.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';

test('trust on computers', () => runConsoleWalk('root trust', async ({ page, dev, capture, phase }) => {
  const { info } = dev;
  const admin = { username: 'admin', password: randomUUID() }, viewer = { username: 'kim', password: randomUUID() };
  const client = dev.client();
  const must = async (method, path, body) => {
    const answer = await client.call(method, '/api/v1/' + path, body);
    assert.ok(answer.status < 300, `${method} ${path}: ${answer.status} ${JSON.stringify(answer.body)}`);
    return answer.body;
  };
  await must('POST', 'bootstrap', { ...admin, token: info.bootstrapToken });
  await must('POST', 'session', admin);
  await must('POST', 'users', { ...viewer, role: 'viewer', ownPassword: admin.password });
  const ca = await must('POST', 'issuing-cas', { name: 'Example Root CA', environment: 'lab' });
  const real = await must('GET', `ca-profiles/${ca.id}/trust`);
  assert.equal(real.roots.length, 1, 'the server offers the root of a VERNIMP CA');
  assert.deepEqual(real.computers, []);
  const root = real.roots[0], old = { ...root, fingerprint: 'ab'.repeat(32), notAfter: '2027-03-01T00:00:00Z', current: false };

  const at = (minutes) => new Date(Date.now() - minutes * 60000).toISOString();
  const has = (r, state, more) => ({ fingerprint: r.fingerprint, state, requested: at(30), seen: at(25), jobId: 'job', ...more });
  const computer = (id, platform, environment, roots = [], more = {}) => ({ id, name: `${id}.example.test`, platform, environment, lastSeen: at(2), roots, ...more });
  const list = () => ({ roots: [root], computers: [
    computer('app01', 'windows', 'production'), computer('app02', 'windows', 'lab', [has(root, 'not_trusted')]),
    computer('db01', 'windows', 'lab', [has(root, 'trusted')]), computer('db02', 'windows', 'production', [has(root, 'trusted', { before: true })]),
    computer('files01', 'windows', 'production', [has(root, 'waiting', { seen: undefined })], { lastSeen: at(3000) }),
    computer('web01', 'windows', 'lab', [has(root, 'failed', { seen: undefined, cause: 'trust_root_distrusted', causeText: 'The root is in the list of untrusted certificates on this computer.' })]),
    computer('web02', 'linux', 'lab', [], { block: 'trust_permission_off', blockText: 'This computer does not allow VERNIMP to change its trusted roots.' }),
    computer('web03', 'windows', 'lab', [], { block: 'trust_agent_update', blockText: 'The agent on this computer is too old to change trusted roots.' }),
    computer('web04', 'windows', 'lab', [has(root, 'removing')]),
  ] });
  const trust = (url) => url.endsWith(`/ca-profiles/${ca.id}/trust`);
  const show = (view) => page.rules([{ match: trust, fulfill: { body: view } }]);

  const seen = (expression, what, ms = 15000) => page.wait(expression, what, ms);
  const modal = async () => (await page.text('#modal')).replace(/\s+/g, ' ');
  const says = (selector, pattern, what) => seen(`${pattern}.test(document.querySelector('${selector}')?.textContent.replace(/\\s+/g, ' '))`, what || String(pattern));
  const label = (selector) => page.eval(`document.querySelector('${selector}')?.textContent`);
  const looks = async (name, at) => {
    for (const width of [1920, 1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${name} fits at ${width}`);
      assert.ok(await page.eval(`(() => { const m = document.querySelector('#modal'); return !m.open || m.scrollWidth <= m.clientWidth; })()`), `the dialog of ${name} fits at ${width}`);
      await oneScroll(name);
      if (at) await page.eval(`document.querySelector('${at}').scrollIntoView({ block: 'center' })`);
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
    await page.goto(`${info.url}/#${hash}`);
    await seen(`document.querySelector('#signin-username')`, 'the sign-in page');
    await page.fill('#signin-username', who.username);
    await page.fill('#signin-password', who.password);
    await page.click('#sign-in-submit');
    await seen(`!document.querySelector('#shell').hidden`, 'the shell');
    await page.eval(`location.hash = '#${hash}'`);
  };
  const tick = (id) => page.click(`[data-computer][value=${id}]`);
  const openTrust = async () => {
    await page.click('#main .page-title [popovertarget]');
    await page.click('#main .page-title [data-action=trust-root]');
  };
  /** Only the dialog itself scrolls, never something in it. */
  const oneScroll = async (name) => assert.deepEqual(await page.eval(`[...document.querySelectorAll('#modal *')].filter((e) => /auto|scroll/.test(getComputedStyle(e).overflowY) && e.scrollHeight > e.clientHeight).map((e) => e.id || e.className)`), [], name + ' has one scroll area');
  const focus = () => page.eval(`document.activeElement.value || document.activeElement.id`);

  await page.size(1280, 900);
  const home = 'settings/ca/vernimp/' + ca.id;
  await signIn(admin, home);
  await seen(`document.querySelector('#main [data-action=trust-root]')`, 'the button on the page of the CA');
  assert.equal(await page.eval(`[...document.querySelectorAll('#main .page-title :is(button, .button):not([popover] *, [popovertarget])')].length`), 0, 'nothing is due, so the head has only the menu; renewing stands beside what it renews');
  assert.equal(await page.eval(`[...document.querySelectorAll('#main .page-title [popover] :is(button, .button)')].map((e) => e.textContent).join('|')`), 'Trust on computers…|Replace certificates…|Plan CA change|Retire…');
  await page.click('#main .page-title [popovertarget]');
  await looks('root-trust-head');
  await page.key('Escape', 27);
  await openTrust();
  await says('#modal', '/No computer has an agent of VERNIMP yet\\. Install the agent on the computers that should trust.*Open the agents/', 'the empty list of the real server');
  await looks('root-trust-empty');
  await page.click('#root-trust-close');

  await show(list());
  await openTrust();
  await seen(`document.querySelectorAll('.root-trust-row').length === 9`, 'the computers');
  assert.ok((await modal()).replaceAll(' ', '').includes(root.fingerprint), 'the whole SHA-256 is shown');
  assert.match(await modal(), /Firefox and Java, may not use it/);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('[data-fixed]')].map((e) => e.dataset.row)`), ['db02', 'web02', 'web03'], 'only what can be changed can be chosen');
  assert.match(await modal(), /app01.*Not checked.*app02.*Not trusted.*db02.*VERNIMP did not add it, so it does not remove it.*files01.*VERNIMP stops waiting after 7 days.*web01.*Find out who blocked it.*web02.*Linux.*Not allowed.*does not allow VERNIMP to change its trusted roots\. Run the command above on this computer\..*web03.*Update the agent/);
  assert.equal(await label('#root-trust-count'), 'Trusted on 2 of 9 computers · 2 not checked');
  assert.deepEqual(await page.eval(`['web02', 'web03'].map((id) => document.querySelector('[data-row=' + id + '] .root-trust-state > :first-child').className)`), ['state is-grey', 'state is-amber'], 'a Linux computer is not shown as a fault');
  assert.match(await modal(), /Until then it does not know whether the root is there/);
  assert.equal(await page.eval(`document.querySelector('#root-trust-add').disabled && document.querySelector('#root-trust-remove').disabled`), true, 'nothing is chosen at first');
  await looks('root-trust');
  await page.fill('#root-trust-search', 'web0');
  await seen(`document.querySelectorAll('.root-trust-row').length === 4`, 'the Linux computer among others');
  await page.fill('#root-trust-search', 'app');
  await seen(`document.querySelectorAll('[data-computer]').length === 2`, 'the search');
  await page.click('#root-trust-all');
  await page.fill('#root-trust-search', '');
  await tick('db01');
  assert.equal(await label('#root-trust-add'), 'Trust on 2 computers…');
  assert.equal(await label('#root-trust-remove'), 'Remove from 1 computer…');
  await looks('root-trust-chosen');
  phase('list');

  // The question of the approval comes from the server. Its answer needs real computers, so it is given here.
  const need = (action, ids, required, cas = [ca.id]) => ({ action, required, production: false, covered: false, productionObjects: [], limits: { singleUse: { defaultMinutes: 60 } },
    named: [...cas.map((id) => ({ type: 'ca_profile', id })), { type: 'trust_root', id: root.fingerprint }, ...ids.map((id) => ({ type: 'worker_host', id }))] });
  const answer = async (view, preview) => page.rules([{ match: trust, fulfill: { body: view } }, { match: (url) => url.endsWith('/approvals/preview'), fulfill: { body: preview } }]);
  await answer(list(), need('trust_root', ['app01', 'app02'], 'single_use'));
  await page.click('#root-trust-add');
  await seen(`document.querySelector('#approval-password')`, 'the approval with a password');
  assert.match(await modal(), /Approve: Trust Example Root CA on 2 computers.*A computer that trusts a root accepts every certificate of its CA.*Certificate authority ?Example Root CA.*Root certificate.*app01\.example\.test.*app02\.example\.test/);
  assert.ok((await modal()).replaceAll(' ', '').includes(root.fingerprint), 'the approval shows the whole SHA-256');
  // SHA-256 and ids are other ones in each run and can contain these four characters by chance.
  assert.doesNotMatch((await modal()).replace(/[0-9a-f]{8,}/g, ''), /db01|private key/);
  await looks('root-trust-approve');
  await page.click('#action-cancel');
  await seen(`document.querySelector('#root-trust-add')?.textContent === 'Trust on 2 computers…'`, 'back in the list with the same choice');

  await answer(list(), need('untrust_root', ['db01'], 'none'));
  await page.click('#root-trust-remove');
  await says('#modal', '/Remove Example Root CA from 1 computer.*can then fail on this computer.*Expires.*Certificate authorities under this root ?Example Root CA ?Computers ?db01/', 'the confirmation of a removal');
  assert.ok((await modal()).replaceAll(' ', '').includes(root.fingerprint), 'it shows the whole SHA-256 without an approval too');
  assert.equal(await page.eval(`document.querySelector('#action-submit').className`), 'danger');
  await looks('root-trust-remove');
  await page.click('#action-cancel');
  await seen(`document.querySelector('#root-trust')`, 'the list again');
  await page.click('#root-trust-close');
  assert.equal(await page.eval(`document.querySelector('#modal').open`), false);
  phase('confirm');

  // Linux: changed like the others, and a computer that does not allow it yet gets the command once, above the list.
  const block = (code, text) => ({ block: code, blockText: text });
  const off = block('trust_permission_off', 'This computer does not allow VERNIMP to change its trusted roots.');
  const source = '/usr/local/share/ca-certificates/example-organisation/Example Root.crt';
  const linux = () => ({ roots: [root], computers: [
    computer('app03', 'linux', 'production'), computer('db07', 'linux', 'lab', [has(root, 'trusted')]),
    computer('db08', 'linux', 'lab', [has(root, 'trusted', { before: true, source })]),
    computer('files02', 'linux', 'lab', [has(root, 'failed', { removal: true, cause: 'trust_root_unfinished', causeText: 'The agent could not confirm the change of the trusted roots. It tries again when it starts or before its next change, once that is allowed.' })]),
    computer('mail01', 'linux', 'lab', [], off), computer('mail02', 'linux', 'lab', [has(root, 'failed', { cause: 'trust_root_write_failed', causeText: 'The agent could not change the trusted roots of this computer.' })], off),
    computer('nas01', 'linux', 'lab', [], block('trust_unsupported', 'On Linux, VERNIMP changes trusted roots only on Debian, Ubuntu, Red Hat Enterprise Linux and systems based on them, with the package ca-certificates installed.')),
    computer('web05', 'linux', 'lab', [], block('trust_record_unclear', 'The agent cannot tell which trusted roots VERNIMP added to this computer, because its record is damaged. It changes none of them.')),
  ] });
  await show(linux());
  await openTrust();
  await seen(`document.querySelectorAll('.root-trust-row').length === 8`, 'the Linux computers');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('[data-fixed]')].map((e) => e.dataset.row)`), ['db08', 'mail01', 'mail02', 'nas01', 'web05']);
  assert.match(await modal(), /db08.*VERNIMP did not add it, so it does not remove it\. It comes from \/usr\/local\/share\/ca-certificates\/example-organisation\/Example Root\.crt\. Seen by the agent/);
  assert.match(await modal(), /files02.*Not removed.*nas01.*Not possible.*only on Debian, Ubuntu, Red Hat.*Add the root with the tools of this system\..*web05.*Not possible.*its record is damaged.*Repair the record of trusted roots/);
  // What is in the way now comes first, and what to do. The last change is a detail below it.
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('[data-row=mail02] .root-trust-state > *')].map((e) => e.textContent.trim())`), ['Not allowed',
    'This computer does not allow VERNIMP to change its trusted roots. Run the command above on this computer.',
    'The last request was to add the root. The agent could not change the trusted roots of this computer.']);
  assert.match(await page.text('#root-trust-allow'), /^\s*2 Linux computers do not allow VERNIMP to change trusted roots yet\./);
  assert.equal(await label('#root-trust-allow pre'), 'sudo vernimp-agent allow --trust-roots on');
  assert.equal(await label('#root-trust-allow button'), 'Copy the command');
  assert.deepEqual(await page.eval(`['mail01', 'nas01', 'web05'].map((id) => document.querySelector('[data-row=' + id + '] .root-trust-state > :first-child').className)`), ['state is-grey', 'state is-grey', 'state is-amber'], 'only the damaged record is a fault');
  assert.equal(await label('#root-trust-count'), 'Trusted on 2 of 8 computers · 2 not checked');
  await looks('root-trust-linux');
  await looks('root-trust-linux-blocked', '[data-row=mail02]');
  // Copy keeps the focus while the list is read again, also when the number changes. Without such a computer the command is gone.
  const fewer = linux();
  fewer.computers[0].roots = [has(root, 'waiting')];
  await page.click('#root-trust-close');
  await show(fewer);
  await openTrust();
  await seen(`document.querySelector('#root-trust-allow button')`, 'the command');
  await page.eval(`document.querySelector('#root-trust-allow button').focus()`);
  Object.assign(fewer.computers[4], { block: undefined, blockText: undefined });
  await show(fewer);
  await says('#root-trust-allow', '/1 Linux computer does not allow/', 'one is left');
  assert.equal(await page.eval(`document.activeElement.matches('#root-trust-allow button')`), true, 'the focus stays on Copy');
  Object.assign(fewer.computers[5], { block: undefined, blockText: undefined });
  await show(fewer);
  await seen(`!document.querySelector('#root-trust-allow button')`, 'the command is gone');
  assert.equal(await focus(), 'modal-title');
  await page.click('#root-trust-close');
  phase('linux');

  // What waits is read again until it is done.
  const later = list();
  await show(later);
  await openTrust();
  await says('#modal', '/Trusted on 2 of 9 computers/');
  await tick('app01');
  for (const c of later.computers) for (const r of c.roots) if (r.state === 'waiting') Object.assign(r, { state: 'trusted', seen: at(0) });
  await show(later);
  await says('#modal', '/Trusted on 3 of 9 computers · 2 not checked · 1 selected/', 'the new state, with the selection kept');
  await page.click('#root-trust-close');

  // A root that replaced another: its computers are offered, and nothing is chosen without the person.
  await page.rules([
    { match: trust, fulfill: { body: { roots: [old, root], computers: [
      computer('app01', 'windows', 'production', [has(old, 'trusted')]), computer('db01', 'windows', 'lab', [has(old, 'trusted'), has(root, 'failed', { cause: 'trust_root_write_failed', causeText: 'The agent could not write the root.' })]),
      computer('web01', 'windows', 'lab'), computer('web02', 'windows', 'lab', [has(old, 'trusted')], { block: 'trust_blocked', blockText: 'An administrator of this computer stopped all changes by VERNIMP.' }),
      computer('web03', 'windows', 'lab', [has(old, 'trusted'), has(root, 'waiting')])] } } },
    { match: (url) => url.endsWith('/issuing-cas/' + ca.id), fulfill: { body: { ...(await must('GET', 'issuing-cas/' + ca.id)), activeGeneration: 2 } } },
  ]);
  await page.eval(`Vernimp.app.reload()`);
  await says('#main', '/3 computers trust the previous root of this CA, but not the current one\\. 1 of them cannot be changed now\\./', 'the notice on the page of the CA');
  await looks('root-trust-notice');
  await page.click('#main .root-trust-offer button');
  await seen(`document.querySelector('#root-trust-add')?.textContent === 'Trust on 2 computers…'`, 'both that can be changed are chosen, also the one that failed before');
  await page.click('#root-trust-none');
  await page.click('#root-trust-close');
  await openTrust();
  await says('#modal', '/3 computers trust the previous root.*Select 2 computers/');
  assert.equal(await page.eval(`document.querySelector('#root-trust-add').disabled`), true);
  await looks('root-trust-successor');
  await page.click('#root-trust-next');
  assert.equal(await label('#root-trust-add'), 'Trust on 2 computers…');
  await page.click('#root-trust-close');
  phase('successor');

  // A removal says what it can break: also for the other CAs here under the same root.
  const shared = { ...root, cas: [{ id: 'sub', name: 'Example Sub CA' }] };
  const mixed = () => ({ roots: [shared], computers: [
    computer('db01', 'windows', 'lab', [has(root, 'trusted')], { delivered: { [ca.id]: 2, sub: 3 } }),
    computer('db02', 'windows', 'lab', [has(root, 'trusted')], { delivered: { sub: 1 } }),
    computer('db03', 'windows', 'lab', [has(root, 'trusted', { ca: { id: 'sub', name: 'Example Sub CA' } })]),
    computer('db04', 'windows', 'lab', [has(root, 'failed', { cause: 'trust_root_unfinished', causeText: 'The agent could not finish the change.', ca: { id: 'gone', name: '' } })]),
  ] });
  await answer(mixed(), need('untrust_root', ['db01', 'db02'], 'none', [ca.id, 'sub']));
  await openTrust();
  await seen(`document.querySelectorAll('.root-trust-row').length === 4`, 'the computers');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('[data-fixed]')].map((e) => e.dataset.row)`), ['db03'], 'a root of another CA is changed there');
  assert.match(await modal(), /db03.*It belongs to Example Sub CA\. Change it there\..*db04.*is deleted\. It can only be removed\./);
  await tick('db04');
  assert.equal(await page.eval(`document.querySelector('#root-trust-add').disabled`), true);
  await tick('db04');
  await tick('db01');
  await tick('db02');
  await page.click('#root-trust-remove');
  await says('#modal', '/Another CA here uses the same root.*Example Sub CA.*Example Root CA: 2.*Example Sub CA: 4.*not known to VERNIMP.*under this root ?Example Root CA ?Example Sub CA/', 'what the removal can break');
  await looks('root-trust-impact');
  await page.click('#action-cancel');
  await seen(`document.querySelector('#root-trust')`, 'the list again');
  await page.click('#root-trust-none');

  // The CA of the root is deleted. The approval still names it.
  await answer(mixed(), need('untrust_root', ['db04'], 'single_use', [ca.id, 'sub', 'gone']));
  await tick('db04');
  await page.click('#root-trust-remove');
  await says('#modal', '/Certificate authority ?Example Root CA.*Certificate authority ?Example Sub CA.*Certificate authority ?Deleted certificate authority/', 'all three');
  await page.click('#action-cancel');
  await seen(`document.querySelector('#root-trust')`, 'the list again');

  // The link to the other CA keeps the focus while the list is read again.
  const busy = mixed();
  busy.computers.push(computer('db05', 'windows', 'lab', [has(root, 'waiting')]));
  await page.click('#root-trust-close');
  await show(busy);
  await openTrust();
  await seen(`document.querySelectorAll('.root-trust-row').length === 5`, 'the computers');
  await page.eval(`document.querySelector('[data-row=db03] [data-leave]').focus()`);
  busy.computers[4].roots = [has(root, 'trusted')];
  busy.computers.push(computer('db06', 'windows', 'lab', [has(root, 'waiting')]));
  await show(busy);
  await seen(`document.querySelectorAll('.root-trust-row').length === 6`, 'the list was written again');
  assert.equal(await page.eval(`document.activeElement.matches('[data-row=db03] [data-leave]')`), true, 'the focus stays on the link');
  // Its link is gone: the control of the same computer gets the focus.
  busy.computers[2].roots = [has(root, 'trusted')];
  await show(busy);
  await seen(`!document.querySelector('[data-row=db03] [data-leave]')`, 'the root is recorded here now');
  assert.equal(await focus(), 'db03');
  await page.click('#root-trust-close');
  phase('impact');

  // The answers of two dialogs come in the wrong order: each belongs to its own dialog, or to none.
  await page.eval(`(() => { const V = window.Vernimp, call = V.api.call; window.lateTrust = [];
    V.api.call = (name, options) => name === 'rootTrust' ? new Promise((done, fail) => window.lateTrust.push({ done, fail })) : call(name, options);
    window.endLate = () => { V.api.call = call; };
    for (const name of ['First CA', 'Second CA']) V.actions.run('trust-root', { dataset: { id: 'x', name, source: '' } }); })()`);
  const give = (at, view) => page.eval(`window.lateTrust[${at}].done(${JSON.stringify(view)})`);
  await give(1, list());
  await says('#modal', '/every certificate that Second CA issues/');
  await give(0, mixed());
  await page.eval(`new Promise((done) => setTimeout(done, 200))`);
  assert.match(await modal(), /every certificate that Second CA issues/, 'the late answer of the first dialog changes nothing');
  await page.click('#root-trust-close');
  await page.eval(`(() => { const V = window.Vernimp; for (const how of ['done', 'fail']) V.actions.run('trust-root', { dataset: { id: 'x', name: 'Third CA', source: '' } });
    V.ui.closeModal(); V.ui.openModal('Loading the computers of another dialog'); })()`);
  await give(2, list());
  await page.eval(`window.lateTrust[3].fail(new Error('late'))`);
  await page.eval(`new Promise((done) => setTimeout(done, 200))`);
  assert.match(await modal(), /Loading the computers of another dialog/, 'another dialog stays');
  await page.eval(`(() => { window.Vernimp.ui.closeModal(); window.endLate(); })()`);
  phase('late');

  // The CA is renewed while the dialog is open: the choice of roots appears, and what was chosen stays with its root.
  const renewed = { ...root, fingerprint: 'cd'.repeat(32), name: 'Example Root CA 2' }, before = { ...root, current: false };
  await show({ ...list(), roots: [root] });
  await openTrust();
  await seen(`document.querySelectorAll('.root-trust-row').length === 9`, 'the computers');
  await tick('app01');
  await show({ ...list(), roots: [before, renewed] });
  await seen(`document.querySelectorAll('#root-trust-root option').length === 2`, 'the choice of roots');
  assert.equal(await page.eval(`document.querySelector('#root-trust-root').value`), root.fingerprint);
  assert.equal(await label('#root-trust-add'), 'Trust on 1 computer…');
  await show({ ...list(), roots: [renewed], computers: list().computers.map((c) => ({ ...c, roots: [has(renewed, 'waiting')].slice(c.id === 'web04' ? 0 : 1) })) });
  await says('#root-trust-facts', '/Example Root CA 2/', 'the root that is left');
  assert.equal(await page.eval(`document.querySelector('#root-trust-add').disabled && !document.querySelector('[data-computer]:checked')`), true, 'nothing stays chosen for a root that is gone');
  assert.equal(await page.eval(`document.querySelector('#root-trust-root')`), null);
  const says404 = async (what) => {
    await says('#root-trust-gone', '/does not have the root certificate with this SHA-256 any more\\. Nothing is selected now/', what);
    assert.ok((await page.text('#root-trust-gone')).replace(/\s/g, '').includes(root.fingerprint), 'it names the SHA-256 of the root that is gone');
    assert.equal(await page.eval(`document.querySelector('#root-trust-add').disabled && !document.querySelector('[data-computer]:checked')`), true, 'nothing is chosen: ' + what);
  };
  await says404('while the list is open');
  await looks('root-trust-gone');
  await page.click('#root-trust-close');

  // The same while the confirmation is open, and through an old link.
  const other = () => ({ roots: [renewed], computers: list().computers.map((c) => ({ ...c, roots: [] })) });
  await answer({ ...list(), roots: [root] }, need('trust_root', ['app01'], 'none'));
  await openTrust();
  await seen(`document.querySelectorAll('.root-trust-row').length === 9`, 'the computers');
  await tick('app01');
  await page.click('#root-trust-add');
  await seen(`document.querySelector('#action-cancel') && document.querySelector('.approval-details')`, 'the confirmation');
  await answer(other(), need('trust_root', ['app01'], 'none'));
  await page.click('#action-cancel');
  await says404('after the confirmation');
  assert.equal(await focus(), 'modal-title');
  await page.click('#root-trust-close');
  await page.eval(`window.Vernimp.actions.run('trust-root', { dataset: ${JSON.stringify({ id: ca.id, name: 'Example Root CA', source: 'vernimp', fingerprint: root.fingerprint, computer: 'app01' })} })`);
  await says404('through an old link');
  await page.click('#root-trust-close');
  await show({ roots: [], computers: [] });
  await page.eval(`window.Vernimp.actions.run('trust-root', { dataset: ${JSON.stringify({ id: ca.id, name: 'Example Root CA', source: 'vernimp', fingerprint: root.fingerprint, computer: 'app01' })} })`);
  await says('#modal', '/does not have the root certificate with this SHA-256 any more.*no root certificate yet/', 'also when the CA has none');
  await page.click('#root-trust-close');
  phase('renewal');

  // By keyboard on a phone: the search, the position and the focus are there again after the confirmation.
  const many = (state) => ({ roots: [root], computers: Array.from({ length: 30 }, (_, i) => computer(`node${String(i + 1).padStart(2, '0')}`, 'windows', 'lab', state(i + 1))) });
  await page.size(390, 800);
  await answer(many(() => []), need('trust_root', ['node15'], 'none'));
  await openTrust();
  await seen(`document.querySelectorAll('.root-trust-row').length === 30`, 'the computers');
  await page.fill('#root-trust-search', 'node1');
  await seen(`document.querySelectorAll('[data-computer]').length === 10`, 'the search');
  await page.eval(`document.querySelector('#root-trust-none').focus()`);
  await page.eval(`document.querySelector('[data-computer]').focus()`);
  for (let i = 0; i < 5; i++) await page.key('Tab', 9);
  assert.equal(await focus(), 'node15');
  assert.ok(await page.eval(`document.activeElement.closest('li').getBoundingClientRect().bottom <= document.querySelector('#modal .dialog-footer').getBoundingClientRect().top`), 'the footer does not cover the focus');
  await page.key(' ', 32, ' ');
  assert.equal(await label('#root-trust-add'), 'Trust on 1 computer…');
  await page.eval(`document.querySelector('#root-trust-add').focus()`);
  const scrolled = await page.eval(`document.querySelector('#modal').scrollTop`);
  assert.ok(scrolled > 100, 'the dialog is scrolled');
  await page.key('Enter', 13, '\r');
  await seen(`document.querySelector('#action-cancel')`, 'the confirmation');
  await page.eval(`document.querySelector('#action-cancel').focus()`);
  await page.key('Enter', 13, '\r');
  await seen(`document.querySelector('#root-trust')`, 'the list again');
  assert.deepEqual([await page.eval(`document.querySelector('#root-trust-search').value`), await label('#root-trust-add'), await focus()], ['node1', 'Trust on 1 computer…', 'root-trust-add']);
  assert.ok(Math.abs(await page.eval(`document.querySelector('#modal').scrollTop`) - scrolled) < 3, 'the same position');
  // The change is started: the focus goes to the computer that was changed.
  await page.rules([{ match: (url, method) => method === 'POST' && trust(url), fulfill: { body: {} } }, { match: trust, fulfill: { body: many((i) => i === 15 ? [has(root, 'waiting')] : []) } }, { match: (url) => url.endsWith('/approvals/preview'), fulfill: { body: need('trust_root', ['node15'], 'none') } }]);
  await page.key('Enter', 13, '\r');
  await seen(`document.querySelector('#action-submit') && !document.querySelector('#action-submit').disabled`, 'the confirmation');
  await page.click('#action-submit');
  await says('#root-trust-count', '/Trusted on 0 of 30 computers/', 'the list with the new state');
  assert.equal(await focus(), 'node15');
  // Its row can no longer be changed: the next one gets the focus.
  await show(many((i) => i === 15 ? [has(root, 'trusted', { before: true })] : []));
  await says('#root-trust-count', '/Trusted on 1 of 30 computers/');
  assert.equal(await focus(), 'node16');
  await page.click('#root-trust-close');
  await page.size(1280, 900);
  phase('keyboard');

  // A stopped change is not retried as a job. Its page opens the dialog with this computer.
  const job = { id: 'job_trust', kind: 'trust_root', subjectType: 'worker_host', subjectId: 'web01', state: 'needs_attention', attempts: 1, createdAt: at(30), updatedAt: at(20), nextRunAt: at(20), steps: [],
    error: 'The root is in the list of untrusted certificates on this computer.', cause: { code: 'trust_root_distrusted', evidence: { hostId: 'web01' } }, rootTrust: { caProfileId: ca.id, caName: 'Example Root CA', fingerprint: root.fingerprint, computer: 'web01' } };
  const showJob = (more) => page.rules([{ match: (url) => url.endsWith('/jobs/job_trust'), fulfill: { body: { ...job, ...more } } }, { match: trust, fulfill: { body: list() } }]);
  await showJob();
  await page.eval(`location.hash = '#jobs/job_trust'`);
  await seen(`document.querySelector('#main [data-action=trust-root]')`, 'the way back to the CA');
  assert.equal(await label('#main [data-action=trust-root]'), 'Try again…');
  assert.equal(await page.eval(`document.querySelectorAll('#main :is([data-action=retry-job], [data-action=run-job-now])').length`), 0, 'no retry of the job');
  assert.ok(await page.eval(`document.querySelectorAll('#main .primary').length`) <= 1, 'one main button');
  await looks('root-trust-job');
  await page.click('#main [data-action=trust-root]');
  await seen(`document.querySelector('#root-trust-add')?.textContent === 'Trust on 1 computer…'`, 'the computer is chosen');
  assert.equal(await page.eval(`document.querySelector('[data-computer]:checked').value`), 'web01');
  assert.equal(await focus(), 'web01');
  await page.click('#root-trust-close');
  // What an administrator of the computer has to run stands there too.
  await showJob({ error: '', cause: { code: 'trust_permission_off', summary: 'This computer does not allow VERNIMP to change its trusted roots.', evidence: { hostId: 'web01' } } });
  await page.eval(`Vernimp.app.reload()`);
  await says('#main', '/An administrator of the computer can allow it there\\..*Allow it on the computer.*sudo vernimp-agent allow --trust-roots on/');
  assert.equal(await page.eval(`document.querySelectorAll('.cause a').length`), 0, 'the way on is Try again');
  await looks('root-trust-job-linux');
  await showJob({ state: 'queued', error: '', cause: undefined, rootTrust: undefined, nextRunAt: new Date(Date.now() + 3600000).toISOString() });
  await page.eval(`Vernimp.app.reload()`);
  await says('#main', '/Next attempt/');
  assert.equal(await page.eval(`document.querySelectorAll('#main :is([data-action=retry-job], [data-action=run-job-now], [data-action=trust-root])').length`), 0);
  phase('job');

  // Who only reads sees the same states and nothing to press.
  await show(list());
  await signIn(viewer, home);
  await seen(`document.querySelector('#main [data-action=trust-root]')`, 'the button of a viewer');
  assert.equal(await label('#main [data-action=trust-root]'), 'Trusted on computers');
  await openTrust();
  await says('#modal', '/Trusted on 2 of 9 computers/');
  assert.equal(await page.eval(`document.querySelectorAll('#root-trust :is([data-computer], #root-trust-add, #root-trust-remove, #root-trust-all, #root-trust-allow *)').length`), 0);
  await looks('root-trust-viewer');
  await page.click('#root-trust-close');
  await page.rules([]);
  phase('viewer');
}));
