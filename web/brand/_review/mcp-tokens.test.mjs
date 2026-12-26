// The permissions of MCP tokens in a browser, with the sample data and stand-ins for the calls that change something:
// what the list says, what the two dialogs say and send, and what a tenant and a viewer get.
// VERNIMP_CHECK_SHOTS=<directory> also takes the pictures.
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, extname, join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { CONTRAST, OVERFLOW } from './layout-audit.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'static');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2' };
const shots = process.env.VERNIMP_CHECK_SHOTS;
const DAY = 24 * 3600e3;
let server, browser, origin;

before(async () => {
  server = createServer((request, response) => {
    const file = join(root, decodeURIComponent(request.url.split('?')[0]));
    if (!file.startsWith(root) || !existsSync(file)) return response.writeHead(404).end();
    response.writeHead(200, { 'Content-Type': TYPES[extname(file)] || 'text/plain', 'Cache-Control': 'no-store' }).end(readFileSync(file));
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  origin = `http://127.0.0.1:${server.address().port}`;
  browser = await launch({ spki: 'AAAA', shots: shots || join(tmpdir(), 'vernimp-mcp-tokens') });
});
after(async () => {
  await browser?.close();
  await new Promise((done) => server.close(done));
});

/**
 * The page with the sample data. window.sent holds what would have changed something, window.patch what the
 * server says about a token instead of the sample. A call named in window.hold waits until window.letGo().
 */
async function open({ role = 'admin', tenant = false, patch = {} } = {}) {
  const page = await browser.newPage({ width: 1280, height: 900, scheme: 'light' });
  await page.goto(`${origin}/index.html?sample#settings/mcp`);
  await page.wait(`document.querySelector('#mcp-enabled')`, 'Settings, MCP');
  await page.eval(`(() => {
    const V = Vernimp, call = V.api.call;
    window.sent = []; window.refuse = null; window.reloads = 0; window.hold = ''; window.patch = ${JSON.stringify(patch)};
    const patched = (tokens) => tokens.map((t) => ({ ...t, ...window.patch[t.id] }));
    V.api.call = async (name, options = {}) => {
      if (name === 'mcpTokens') return { tokens: patched((await call(name, options)).tokens) };
      if (!['createMCPToken', 'setMCPTokenScopes', 'reauthMCPTokenScopes'].includes(name)) return call(name, options);
      window.sent.push({ name, ...structuredClone(options) });
      if (name === window.hold) await new Promise((go) => { window.letGo = go; });
      if (window.refuse) throw new V.api.ApiError(window.refuse.message, window.refuse);
      return { token: 'vmcp_sample' };
    };
    const reload = V.app.reload;
    V.app.reload = (...a) => { window.reloads++; return reload(...a); };
    V.app.session.user.role = ${JSON.stringify(role)};
    ${tenant ? `V.app.session.activeTenantId = 'north';` : ''}
    V.current.data.tokens = patched(V.current.data.tokens);
    document.querySelector('#main').innerHTML = V.views['settings-mcp'].render(V.current.data).text;
  })()`);
  return page;
}
const said = (page, selector) => page.text(selector);
const boxes = (page) => page.eval(`Object.fromEntries([...document.querySelectorAll('#modal [data-choices] input')].map((b) => [b.value || 'all', b.indeterminate ? 'mixed' : b.checked]))`);
const sent = (page) => page.eval('window.sent');
const box = (value) => `#modal input[value="${value}"]`;
const ALL = ['certificates:read', 'systems:read', 'work:read'];

const permissionsOf = (id) => `[data-action="mcp-token-permissions"][data-id="mcpt_${id}"]`;
const saveOff = (page) => page.eval(`document.querySelector('#mcp-permissions-form-submit').disabled`);

test('the list says in one line what each token may do, and everybody can open the permissions', async () => {
  const page = await open({ patch: { mcpt_reads: { createdBy: 'usr_other', createdByName: 'Mia Example' }, mcpt_acts: { role: 'viewer', scopes: ['certificates:read', 'work:read', 'work:retry', 'systems:add_computer'] } } });
  const rows = await page.eval(`Object.fromEntries([...document.querySelectorAll('#main table tbody tr')].map((r) => [r.querySelector('strong').textContent, r.innerText.replace(/\\s+/g, ' ')]))`);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#main table thead th')].map((h) => h.textContent.replace('↕', '').trim()).filter(Boolean)`), ['Name', 'User', 'May do', 'Last used', 'Expires']);
  assert.match(rows['Certificate inventory'], /Made before permissions.*No end date/);
  assert.doesNotMatch(rows['Certificate inventory'], /Created by|making a new token/, 'what is the same in every row is in the dialog');
  assert.match(rows['Weekly report'], /Created by Mia Example.*Reads 3 areas/);
  assert.match(rows['Renewal assistant'], /Reads 2 areas, 1 action, 1 action not allowed/);
  const offered = (on) => on.eval(`[...document.querySelectorAll('#main [data-action$="mcp-token"], #main [data-action="mcp-token-permissions"]')].map((b) => b.dataset.action + ' ' + (b.dataset.id || '')).sort()`);
  const all = ['delete-mcp-token mcpt_revoked', ...['acts', 'reads', 'revoked', 'sample'].map((id) => `mcp-token-permissions mcpt_${id}`), 'new-mcp-token ', ...['acts', 'reads', 'sample'].map((id) => `revoke-mcp-token mcpt_${id}`)];
  assert.deepEqual(await offered(page), all);
  await page.close();
  const viewer = await open({ role: 'viewer' });
  assert.deepEqual(await offered(viewer), all);
  await viewer.close();
});

test('who cannot change a token reads its exact permissions, with the reason why an action does not work', async () => {
  const viewer = await open({ role: 'viewer', patch: { mcpt_acts: { role: 'operator' } } });
  await viewer.click(permissionsOf('acts'));
  const text = (await said(viewer, '#modal')).replace(/\s+/g, ' ');
  assert.match(text, /Only an administrator can change them\./);
  assert.match(text, /May read ?Certificates ?Names.*Jobs and alerts/);
  assert.doesNotMatch(text, /Systems and computers|Deliver a certificate|Add a computer/, 'only what the token has');
  assert.match(text, /Renew a certificate ?Orders a new certificate at once.*The role of sample-admin is Operator: this works only for what belongs to a team they manage\./);
  assert.equal(text.match(/The role of sample-admin/g).length, 1, 'an operator can retry');
  assert.equal(await viewer.exists('#modal :is(form, input)'), false);
  assert.deepEqual(await viewer.eval(`[...document.querySelectorAll('#modal .dialog-footer button')].map((b) => b.textContent)`), ['Close']);
  await viewer.click('#modal [data-close]');
  assert.equal(await viewer.eval(`document.querySelector('#modal').open`), false);
  await viewer.close();
  const page = await open();
  await page.click(permissionsOf('revoked'));
  assert.match(await said(page, '#modal'), /This token no longer works\.[\s\S]*Nothing\. It cannot change anything\./);
  await page.close();
});

test('each action says what can happen', async () => {
  const page = await open();
  await page.click('[data-action=new-mcp-token]');
  const hints = await page.eval(`Object.fromEntries([...document.querySelectorAll('#modal [data-field=acts] label.check')].map((l) => [l.querySelector('input').value, l.querySelector('small').textContent]))`);
  assert.match(hints['delivery:deliver'], /latest or a selected older version everywhere this certificate is used on the chosen system/);
  assert.match(hints['certificates:renew'], /new certificate at once, even if the current one is not due, and VERNIMP delivers it/);
  assert.match(hints['work:retry'], /failed or stopped job again, also one that removes an old certificate from a system/);
  assert.match(hints['systems:add_computer'], /one-time code with which one computer can ask to join, and an administrator still confirms/);
  assert.ok(Object.values(hints).every((hint) => hint.match(/\.( |$)/g).length === 1), 'one sentence each');
  await page.close();
});

test('an action says what the role of the chosen user allows, and one that can never work cannot be added', async () => {
  const page = await open();
  await page.eval(`Vernimp.current.data.users = [{ id: 'usr_sample', name: 'sample-admin', role: 'admin' }, { id: 'usr_op', name: 'Olga Example', role: 'operator' }]`);
  await page.click('[data-action=new-mcp-token]');
  await page.click('#modal .field-fold > summary');
  await page.click(box('certificates:renew'));
  await page.click(box('work:retry'));
  await page.fill('#mcp-token-form-name', 'Night shift');
  await page.fill('#mcp-token-form-userId', 'usr_op');
  const state = () => page.eval(`Object.fromEntries([...document.querySelectorAll('#modal [data-field=acts] input')].map((b) => [b.value, [b.checked, b.disabled, /role of Olga Example is Operator/.test(b.closest('label').innerText)]]))`);
  assert.deepEqual(await state(), { 'certificates:renew': [true, false, true], 'delivery:deliver': [false, false, false], 'work:retry': [true, false, false], 'systems:add_computer': [false, true, true] });
  assert.match(await said(page, '#mcp-token-sum'), /read 3 areas and run 2 actions\./);
  assert.equal(await page.eval(`document.querySelector('#mcp-token-form-name').value`), 'Night shift');
  assert.equal(await page.exists('#modal .form-actions.dialog-footer'), true, 'the buttons stay at the bottom');
  await page.close();
  // A viewer may manage a team. What a role no longer allows at all can be taken away.
  const demoted = await open({ patch: { mcpt_acts: { role: 'viewer', scopes: ['certificates:read', 'systems:add_computer'] }, mcpt_reads: { role: 'viewer' } } });
  await demoted.click(permissionsOf('acts'));
  const free = () => demoted.eval(`[...document.querySelectorAll('#modal [data-field=acts] input:not(:disabled)')].map((b) => b.value)`);
  assert.deepEqual(await free(), ['certificates:renew', 'delivery:deliver', 'work:retry', 'systems:add_computer']);
  await demoted.eval(`document.querySelector('#modal').close()`);
  await demoted.click(permissionsOf('reads'));
  assert.deepEqual(await free(), ['certificates:renew', 'delivery:deliver', 'work:retry']);
  await demoted.close();
});

test('a new token reads by default, ends after 90 days, and sends exactly what is shown', async () => {
  const page = await open();
  await page.click('[data-action=new-mcp-token]');
  assert.deepEqual(await boxes(page), { all: true, ...Object.fromEntries(ALL.map((s) => [s, true])), 'certificates:renew': false, 'delivery:deliver': false, 'work:retry': false, 'systems:add_computer': false });
  assert.equal(await page.eval(`document.querySelector('#modal .field-fold').open`), false, 'actions start folded');
  assert.match(await said(page, '#mcp-token-sum'), /^This token can read 3 areas and change nothing\. It ends on /);

  await page.click(box('work:read'));
  assert.equal((await boxes(page)).all, 'mixed');
  assert.match(await said(page, '#mcp-token-sum'), /read 2 areas and change nothing/);
  await page.click('#mcp-reads-all');
  assert.deepEqual((await boxes(page))['work:read'], true, 'the leading box switches all of them');
  await page.click('#mcp-reads-all');
  assert.equal(await said(page, '#mcp-token-sum'), 'This token can do nothing yet.');
  await page.fill('#mcp-token-form-name', 'Report');
  await page.fill('#mcp-token-form-ownPassword', 'invented password');
  await page.click('#mcp-token-form-submit');
  assert.match(await said(page, '#modal [data-field=reads] .field-error'), /Choose at least one permission/);
  assert.deepEqual(await sent(page), []);

  await page.click(box('certificates:read'));
  await page.click(box('certificates:renew'));
  assert.match(await said(page, '#mcp-token-sum'), /read 1 area and run 1 action\./);
  await page.click('#mcp-token-form-submit');
  await page.wait('window.sent.length === 1', 'the new token');
  const [{ body }] = await sent(page);
  const left = Date.parse(body.expiresAt) - await page.eval('Vernimp.ui.clock.now()');
  assert.ok(left > 89.9 * DAY && left <= 90 * DAY, `ends after ${left / DAY} days`);
  assert.deepEqual([body.name, body.scopes, body.ownPassword], ['Report', ['certificates:read', 'certificates:renew'], 'invented password']);
  await page.close();
});

test('no end date and a chosen date are possible', async () => {
  const page = await open();
  await page.click('[data-action=new-mcp-token]');
  assert.equal(await page.visible('#mcp-token-form-endsAt'), false);
  await page.fill('#mcp-token-form-ends', 'date');
  assert.equal(await page.visible('#mcp-token-form-endsAt'), true);
  await page.fill('#mcp-token-form-name', 'Long');
  await page.fill('#mcp-token-form-ownPassword', 'invented password');
  await page.fill('#mcp-token-form-endsAt', '2001-01-01T10:00');
  await page.click('#mcp-token-form-submit');
  assert.match(await said(page, '#modal [data-field=endsAt] .field-error'), /in the future/);
  await page.fill('#mcp-token-form-ends', 'never');
  assert.match(await said(page, '#mcp-token-sum'), /It works until somebody revokes it\.$/);
  await page.click('#mcp-token-form-submit');
  await page.wait('window.sent.length === 1', 'the new token');
  assert.equal('expiresAt' in (await sent(page))[0].body, false);
  await page.close();
});

test('changing permissions sends what was shown and what is wanted, and a stale list is refused and read again', async () => {
  const page = await open();
  await page.click(permissionsOf('acts'));
  const before = ['certificates:read', 'work:read', 'certificates:renew', 'work:retry'];
  assert.deepEqual(Object.entries(await boxes(page)).filter(([, on]) => on === true).map(([value]) => value), before);
  assert.equal((await boxes(page)).all, 'mixed');
  assert.equal(await page.eval(`document.querySelector('#modal .field-fold').open`), true, 'actions that are on are not hidden');
  assert.equal(await said(page, '#mcp-permissions-sum'), 'Nothing has changed yet.');
  assert.equal(await saveOff(page), true);
  await page.click(box('systems:read'));
  await page.click(box('work:retry'));
  assert.equal(await said(page, '#mcp-permissions-sum'), 'Adds: Systems and computers. Removes: Retry a job.');
  await page.fill('#mcp-permissions-form-ownPassword', 'invented password');
  await page.eval(`window.refuse = { status: 409, message: 'somebody changed the permissions of this token in the meantime. Open them again to see the current ones' }`);
  const reloads = await page.eval('window.reloads');
  await page.click('#mcp-permissions-form-submit');
  await page.wait(`/in the meantime/.test(document.querySelector('#mcp-permissions-form-error')?.textContent)`, 'the refusal');
  assert.equal(await page.eval('window.reloads'), reloads + 1);
  const [{ name, params, body }] = await sent(page);
  assert.deepEqual([name, params.id, body.previous.toSorted(), body.scopes.toSorted()], ['setMCPTokenScopes', 'mcpt_acts', before.toSorted(), [...ALL, 'certificates:renew'].toSorted()]);
  await page.eval('window.refuse = null');
  await page.fill('#mcp-permissions-form-ownPassword', 'invented password');
  await page.click('#mcp-permissions-form-submit');
  await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');
  await page.close();
});

test('a conflict before the Microsoft window reads the list again, and reopening shows what is true now', async () => {
  const page = await open();
  await page.eval(`(() => { Vernimp.app.session.user.source = 'entra'; Vernimp.app.mode = 'live'; window.open = () => null; })()`);
  await page.click(permissionsOf('acts'));
  await page.click(box('systems:read'));
  await page.eval(`(() => {
    window.refuse = { status: 409, message: 'somebody changed the permissions of this token in the meantime. Open them again to see the current ones' };
    window.patch = { mcpt_acts: { scopes: ['work:read'] } };
  })()`);
  await page.click('#mcp-permissions-form-submit');
  await page.wait(`/Open them again/.test(document.querySelector('#mcp-permissions-form-error')?.textContent)`, 'the refusal');
  assert.deepEqual((await sent(page)).map((call) => call.name), ['reauthMCPTokenScopes']);
  await page.wait(`Vernimp.current.data.tokens.find((t) => t.id === 'mcpt_acts').scopes.length === 1`, 'the list to be read again');
  await page.click('#mcp-permissions-form-cancel');
  await page.click(permissionsOf('acts'));
  assert.deepEqual(Object.entries(await boxes(page)).filter(([, on]) => on === true).map(([value]) => value), ['work:read']);
  await page.close();
});

test('while a change is saved Cancel is off, and a late answer leaves another dialog alone', async () => {
  const page = await open();
  await page.click(permissionsOf('acts'));
  await page.click(box('work:retry'));
  await page.fill('#mcp-permissions-form-ownPassword', 'invented password');
  await page.eval(`window.hold = 'setMCPTokenScopes'`);
  await page.click('#mcp-permissions-form-submit');
  await page.wait('!!window.letGo', 'the change to be under way');
  assert.equal(await page.eval(`document.querySelector('#mcp-permissions-form-cancel').disabled`), true);
  await page.click('#close-modal');
  await page.click('[data-action=new-mcp-token]');
  await page.fill('#mcp-token-form-name', 'Another one');
  const reloads = await page.eval('window.reloads');
  await page.eval('window.letGo()');
  await page.wait(`window.reloads === ${reloads + 1}`, 'the late answer');
  assert.equal(await page.eval(`document.querySelector('#modal').open && document.querySelector('#mcp-token-form-name')?.value`), 'Another one');
  await page.close();
});

test('an older token only says what it can do and how to replace it', async () => {
  const page = await open({ patch: { mcpt_sample: { userId: 'usr_op', userName: 'Olga Example', role: 'operator' } } });
  await page.eval(`Vernimp.current.data.users = [{ id: 'usr_sample', name: 'sample-admin', role: 'admin' }, { id: 'usr_op', name: 'Olga Example', role: 'operator' }]`);
  await page.click(permissionsOf('sample'));
  const text = (await said(page, '#modal')).replace(/\s+/g, ' ');
  assert.match(text, /This token was made before permissions and cannot be changed\. Make a new token, switch the client to it, then revoke this one\./);
  for (const label of ['Certificates', 'Systems and computers', 'Jobs and alerts', 'Renew a certificate', 'Deliver a certificate', 'Retry a job', 'Add a computer']) assert.ok(text.includes(label), label);
  assert.equal(text.match(/Only an administrator can do this\. The role of Olga Example is Operator\./g).length, 1);
  assert.equal(await page.exists('#modal :is(form, input)'), false);
  await page.click('#modal [data-action=new-mcp-token]');
  assert.equal(await page.eval(`document.querySelector('#mcp-token-form-userId').value`), 'usr_op', 'the new token is for the same user');
  await page.close();
});

test('a tenant offers reading only and says so', async () => {
  const page = await open({ tenant: true });
  await page.click('[data-action=new-mcp-token]');
  assert.deepEqual(Object.keys(await boxes(page)), ['all', ...ALL]);
  assert.match(await said(page, '#modal'), /A token in a tenant can only read\./);
  assert.doesNotMatch(await said(page, '#modal'), /computers|agents/);
  assert.equal(await page.exists('#modal .field-fold'), false);
  await page.eval('Vernimp.ui.closeModal()');
  await page.click(permissionsOf('sample'));
  const text = await said(page, '#modal');
  assert.match(text, /Certificates[\s\S]*Systems[\s\S]*Jobs and alerts[\s\S]*Nothing\. It cannot change anything\./);
  assert.doesNotMatch(text, /Renew a certificate|computers|agents/, 'no tool shows computers in a tenant');
  await page.close();
});

test('giving read access, reading a token and taking renewal away work with the keyboard alone at 390 px', async () => {
  const page = await open();
  await page.size(390, 844);
  /** Tab until the focus is there. On the way nothing with the focus is under the buttons at the bottom of a dialog. */
  const tabTo = async (selector) => {
    for (let i = 0; i < 80; i++) {
      await page.key('Tab', 9);
      const at = await page.eval(`(() => { const e = document.activeElement, foot = document.querySelector('#modal[open] .dialog-footer');
        const under = foot && foot.parentElement.closest('#modal') && !foot.contains(e) && e.closest('#modal') && e.getBoundingClientRect().bottom > foot.getBoundingClientRect().top + 1;
        return { there: e.matches(${JSON.stringify(selector)}), under: under && (e.id || e.outerHTML.slice(0, 80)) }; })()`);
      assert.ok(!at.under, `under the buttons: ${at.under}`);
      if (at.there) return;
    }
    assert.fail(`${selector} is not reached`);
  };
  const type = async (text) => { for (const c of text) await page.key(c, c.toUpperCase().charCodeAt(0), c); };
  const space = () => page.key(' ', 32, ' '), enter = () => page.key('Enter', 13, '\r');
  const gone = (what) => page.wait(`!document.querySelector('#modal').open`, what);

  await page.eval(`document.querySelector('[data-action=new-mcp-token]').focus()`);
  await enter();
  assert.equal(await page.eval('document.activeElement.id'), 'mcp-token-form-name');
  await type('report');
  await tabTo('#mcp-token-form-ownPassword');
  await type('invented');
  await enter();
  await page.wait(`document.activeElement.id === 'mcp-copy-token'`, 'the new token');
  assert.deepEqual((await sent(page))[0].body.scopes, ALL);
  await page.key('Escape', 27);
  await gone('the token to be put away');

  const menu = async (id) => {
    await page.eval(`document.querySelector('[popovertarget="mcp-token-more-mcpt_${id}"]').focus()`);
    await enter();
    await tabTo(permissionsOf(id));
    await enter();
  };
  await menu('sample');
  assert.equal(await page.eval('document.activeElement.id'), 'modal-title', 'a screen reader starts at the name of the token');
  await tabTo('#modal [data-close]');
  await enter();
  await gone('the permissions to close');

  await menu('acts');
  await tabTo(box('certificates:renew'));
  await space();
  assert.equal(await said(page, '#mcp-permissions-sum'), 'Removes: Renew a certificate.');
  await tabTo('#mcp-permissions-form-ownPassword');
  await type('invented');
  await tabTo('#mcp-permissions-form-submit');
  await enter();
  await gone('the change to be saved');
  assert.deepEqual((await sent(page))[1].body.scopes.toSorted(), ['certificates:read', 'work:read', 'work:retry']);
  await page.close();
});

test('the list and the dialogs fit every window, light and dark', async () => {
  const VIEWS = {
    list: null, new: ['[data-action=new-mcp-token]'], 'new-actions': ['[data-action=new-mcp-token]', '#modal .field-fold > summary', box('certificates:renew'), box('work:read')],
    permissions: [permissionsOf('acts'), box('systems:read'), box('work:retry')],
    older: [permissionsOf('sample')], tenant: ['[data-action=new-mcp-token]'],
  };
  await Promise.all(Object.entries(VIEWS).map(async ([view, clicks]) => {
    const page = await open({ tenant: view === 'tenant' });
    for (const click of clicks || []) await page.click(click);
    for (const [width, height] of [[1920, 1080], [1280, 900], [390, 844]]) {
      await page.size(width, height);
      for (const scheme of ['light', 'dark']) {
        await page.scheme(scheme);
        const at = `${view} ${width} ${scheme}`;
        const over = await page.eval(OVERFLOW);
        assert.ok(over.scroll <= 0 && !over.over.length, `${at}: ${JSON.stringify(over)}`);
        if (!clicks) assert.equal(await page.eval(`(() => { const e = document.querySelector('#main table').parentElement; return e.scrollWidth - e.clientWidth; })()`), 0, `${at}: the row buttons are in view`);
        if (clicks) {
          // The buttons are in view wherever the content is scrolled to, the main one last, and the fields use the width.
          const seen = await page.eval(`(() => {
            const dialog = document.querySelector('#modal'), inset = parseFloat(getComputedStyle(dialog).paddingRight), box = dialog.getBoundingClientRect();
            const buttons = [...dialog.querySelectorAll('.dialog-footer button')];
            return { words: buttons.map((b) => b.textContent), primary: buttons.map((b) => b.classList.contains('primary')).lastIndexOf(true),
              gap: [...dialog.querySelectorAll('.field input:not([type=checkbox]), .field select, .choices')].filter((e) => e.offsetWidth).map((e) => Math.round(dialog.clientWidth - inset - (e.getBoundingClientRect().right - box.left - dialog.clientLeft))),
              shown: [0, dialog.scrollHeight].map((top) => { dialog.scrollTop = top; return buttons.every((b) => { const r = b.getBoundingClientRect(); return r.top >= box.top && r.bottom <= Math.min(box.bottom, innerHeight); }); }) };
          })()`);
          await page.eval(`document.querySelector('#modal').scrollTop = 0`);
          assert.deepEqual(seen.shown, [true, true], `${at}: the buttons are in view`);
          assert.equal(seen.primary, seen.words.length - 1, `${at}: ${seen.words}`);
          assert.ok(seen.gap.every((gap) => Math.abs(gap) <= 2), `${at}: the fields end before the edge: ${seen.gap}`);
        } else if (width === 1280) {
          const lines = await page.eval(`Math.max(...[...document.querySelectorAll('#main table tbody strong')].map((e) => Math.round(e.getBoundingClientRect().height / parseFloat(getComputedStyle(e).lineHeight))))`);
          assert.ok(lines <= 2, `${at}: a name takes ${lines} lines`);
        }
        assert.deepEqual((await page.eval(CONTRAST)).bad, [], at);
        if (shots) await page.shot(`${view}-${width}-${scheme}`, { viewport: view !== 'list' });
      }
    }
    await page.close();
  }));
});
