// The window in which a person signs in again after the session ended. It shows the sign-in and nothing of the console,
// and the page that waits goes on only after the server confirmed the session to it. Real server, real browser, and the
// simulated identity provider of the development server.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { sleep } from './browser.mjs';
import { runConsoleWalk } from './console-walk.mjs';

test('sign-in window', () => runConsoleWalk('sign-in window', async ({ browser, dev, capture, phase }) => {
  const { info } = dev, admin = { username: 'admin', password: randomUUID() }, client = dev.client();
  const must = async (method, path, body) => {
    const answer = await client.call(method, '/api/v1/' + path, body);
    assert.ok(answer.status < 300, `${path}: ${answer.status} ${JSON.stringify(answer.body)}`);
    return answer.body;
  };
  await must('POST', 'bootstrap', { ...admin, token: info.bootstrapToken });
  await must('POST', 'session', admin);
  const entra = 'auth/entra/', { roleSources } = await must('GET', entra + 'config');
  await must('PUT', entra + 'config', { tenantId: info.signIn.tenantId, clientId: info.signIn.clientId, protocol: 'oidc', localSignIn: 'all', directorySessionMinutes: 60, roleSources, ownPassword: admin.password });
  await must('POST', entra + 'credential/prepare', { ownPassword: admin.password });
  assert.equal((await dev.control('POST', '/fixture/sign-in-register'))?.error, undefined);

  const atDirectory = (u) => u.startsWith('https://localhost:');
  const pick = async (p, who) => {
    const button = `[...document.querySelectorAll('button')].find((b) => b.textContent.trim() === ${JSON.stringify(who)})`;
    await p.wait(button + ' && true', `${who} at the directory`, 30000);
    // The click can close this window before the command is answered. So the click comes after the answer.
    await p.eval(`void setTimeout(() => ${button}.click(), 0)`);
  };
  const setup = await browser.newContext(), tester = await browser.newPage({ context: setup });
  await tester.goto(info.url + '/');
  await tester.wait(`document.querySelector('#signin-username')`, 'the sign-in form', 30000);
  await tester.fill('#signin-username', admin.username);
  await tester.fill('#signin-password', admin.password);
  await tester.click('#sign-in-submit');
  await tester.wait(`!document.querySelector('#shell').hidden`, 'the console', 30000);
  await tester.eval(`location.hash = '#settings/signin'`);
  await tester.wait(`document.querySelector('[data-action=signin-test]:enabled')`, 'the test sign-in', 30000);
  await tester.click('[data-action=signin-test]');
  await pick(await browser.popup(atDirectory, 'the test window', setup), 'Ada Admin');
  for (let i = 0; i < 300 && !(await must('GET', entra + 'config')).canActivate; i++) await sleep(100);
  await must('POST', entra + 'credential/activate', { ownPassword: admin.password });

  // Without a window: the tab goes to the directory and comes back as the console, as before.
  const context = await browser.newContext(), person = await browser.newPage({ context });
  await person.goto(info.url + '/');
  await person.wait(`document.querySelector('#sign-in-microsoft')`, 'the Microsoft button', 30000);
  await person.click('#sign-in-microsoft');
  await pick(person, 'Ada Admin');
  await person.wait(`location.hostname === '127.0.0.1' && document.querySelector('#shell')?.hidden === false && document.querySelector('#main h1')`, 'the console after the sign-in', 30000);
  phase('sign-in in the tab');

  /** The person writes a draft, and the session ends. */
  const endWithDraft = async (draft) => {
    await person.eval(`location.hash = '#settings/ca/new'`);
    await person.wait(`document.querySelector('#modal').open && document.querySelector('#ca-form-name')`, 'the form', 30000);
    await person.eval(`(() => { const f = document.querySelector('#ca-form-name'); f.value = ${JSON.stringify(draft)}; f.dispatchEvent(new Event('input', { bubbles: true })); f.dispatchEvent(new Event('change', { bubbles: true })); })()`);
    await person.eval(`Vernimp.api.call('signOut')`);
    await person.eval(`void Vernimp.app.reload()`);
    await person.wait(`!document.querySelector('#gate').hidden && document.querySelector('#sign-in-microsoft')`, 'the ended session', 30000);
  };
  const waits = () => person.eval(`!document.querySelector('#gate').hidden && /Your session ended/.test(document.querySelector('#gate').textContent)`);
  /** Opens the window. It notes what it draws from now on. `stuck`: the browser does not let the page close it. */
  const openWindow = async (click, { stuck = false } = {}) => {
    // The page that waits closes the window as soon as it has the session. Here the window has to manage by itself.
    await person.eval(`Vernimp.confirm.closeWindow = () => {}`);
    await click();
    const popup = await browser.popup(atDirectory, 'the window for the sign-in', context);
    await popup.cdp('Page.addScriptToEvaluateOnNewDocument', { source: `
      ${stuck ? 'window.close = () => {};' : ''}
      window.drawn = [];
      new MutationObserver(() => {
        const shell = document.querySelector('#shell'), heading = document.querySelector('#gate-body h1')?.textContent.trim();
        if (shell && !shell.hidden || document.querySelector('#main')?.childElementCount) window.drawn.push('THE CONSOLE');
        if (heading && window.drawn.at(-1) !== heading) window.drawn.push(heading);
      }).observe(document, { childList: true, subtree: true, attributes: true });` });
    return popup;
  };
  const looks = async (p, name) => {
    for (const [width, height] of [[520, 720], [390, 844], [1280, 900], [1920, 1080]]) {
      await p.size(width, height);
      assert.ok(await p.eval(`document.documentElement.scrollWidth <= innerWidth`), `${name} fits at ${width}`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await p.scheme(scheme);
        await p.shot(`${name}-${scheme}-${width}`);
      }
    }
  };
  const button = () => person.click('#sign-in-microsoft');
  const shows = (p, heading) => p.wait(`location.hostname === '127.0.0.1' && document.querySelector('#gate-body h1')?.textContent.trim() === ${JSON.stringify(heading)}`, heading, 30000);

  // Cancelled at the directory: the window says so, has the way on, and the page behind it still waits.
  await endWithDraft('Draft of Ada');
  const first = await openWindow(button, { stuck: true });
  assert.equal(await first.eval('window.opener'), null, 'the window has no handle on the console');
  await pick(first, 'Cancel');
  await shows(first, 'Not signed in');
  assert.ok((await first.text('#sign-in-problem')).length > 20, 'the reason');
  assert.deepEqual(await first.eval('window.drawn'), ['Signing in…', 'Not signed in']);
  assert.equal(await waits(), true);
  await looks(first, 'refused');
  phase('cancelled');

  // Signed in: only the outcome is drawn, also where the browser does not let the page close the window.
  await first.clickText('Try again');
  await pick(first, 'Ada Admin');
  await first.wait(`/could not close itself/.test(document.querySelector('#gate-body').textContent)`, 'the window that cannot close itself', 30000);
  assert.deepEqual(await first.eval('window.drawn'), ['Signing in…', 'You are signed in']);
  assert.equal(await first.text('[data-action=close-window]'), 'Close');
  assert.equal(await first.eval(`performance.getEntriesByType('resource').filter((r) => r.name.includes('/api/') && !/\\/(session|auth\\/options)/.test(r.name)).length`), 0, 'nothing of the console is read');
  await looks(first, 'signed-in');
  // The mark counts for one return. A window that stayed open is a console again.
  await first.eval(`void location.reload()`);
  await first.wait(`document.querySelector('#shell')?.hidden === false && document.querySelector('#main h1')`, 'the console after a reload of the window', 30000);
  await first.close();
  // The page goes on where it was, with what was typed.
  await person.wait(`document.querySelector('#gate').hidden && document.querySelector('#modal').open`, 'the page to go on', 30000);
  assert.equal(await person.eval(`document.querySelector('#ca-form-name').value`), 'Draft of Ada');
  phase('signed in');

  // The browser opens no window: the page says so. Its link opens the window later, and that one closes by itself.
  await endWithDraft('Second draft of Ada');
  await person.eval(`(window.realOpen = window.open, window.open = () => null)`);
  await button();
  await person.wait(`/did not open a window/.test(document.querySelector('#sign-in-wait').textContent)`, 'the blocked window', 30000);
  assert.match(await person.eval(`document.querySelector('#sign-in-wait a').href`), /\/api\/v1\/auth\/entra\/start$/);
  await person.eval(`(window.open = window.realOpen, true)`);
  // Another person signs in there. The page starts again for that person, without the draft.
  await pick(await openWindow(() => person.click('#sign-in-wait a')), 'Otto Operator');
  for (let i = 0; i < 300 && (await browser.pages(context)).length > 1; i++) await sleep(100);
  assert.equal((await browser.pages(context)).length, 1, 'the window closed by itself');
  await person.wait(`document.querySelector('#gate')?.hidden && /Otto/.test(document.querySelector('#operator')?.textContent)`, 'the console of the other person', 30000);
  assert.doesNotMatch(await person.eval(`document.body.textContent + [...document.querySelectorAll('input')].map((i) => i.value).join()`), /Second draft of Ada/);
  phase('another person');
}));
