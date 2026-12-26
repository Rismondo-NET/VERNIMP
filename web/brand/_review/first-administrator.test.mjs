// From the link that the installer prints to a signed-in console, against the real local server.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { CONTRAST, OVERFLOW } from './layout-audit.mjs';

const admin = { username: 'first.admin', password: 'correct-horse-battery' };
const NEW_LINK = 'sudo /opt/vernimp/current/vernimp-installer setup-link';

test('first-administrator', () => runConsoleWalk('first-administrator', async ({ page, dev, capture, phase }) => {
  const { url, bootstrapToken: token } = dev.info;
  const form = (what) => page.wait(`document.querySelector('#bootstrap-form')`, what, 5000);
  const type = async (values = admin) => {
    await page.fill('#bootstrap-form-username', values.username);
    await page.fill('#bootstrap-form-password', values.password);
    await page.fill('#bootstrap-form-repeat', values.password);
  };
  const submitted = () => page.wait(`document.querySelector('#bootstrap-form-error')?.textContent && !document.querySelector('#bootstrap-form-submit').disabled`, 'the refusal', 5000);
  const answers = (list) => page.rules(list.map(([method, path, body, code = 200]) => ({
    match: (u, m) => m === method && new URL(u).pathname === '/api/v1/' + path, fulfill: { code, body },
  })));

  // Without a link the page says where the token is, and does not promise a filled field.
  await page.goto(url + '/');
  await form('the form without a link');
  assert.match(await page.text('#bootstrap-no-link'), /after #setup=/);
  assert.equal(await page.eval(`document.activeElement.id`), 'bootstrap-form-token');

  // The link of an earlier installation: the token leaves the address bar and is refused in words.
  const stale = 'old-' + 'x'.repeat(39);
  await page.goto(`${url}/?again=1#setup=${stale}`);
  await form('the form with an old link');
  assert.deepEqual(await page.eval(`[location.hash, document.querySelector('#bootstrap-form-token').value, document.activeElement.id]`),
    ['', stale, 'bootstrap-form-username']);
  await type();
  await page.click('#bootstrap-form-submit');
  await submitted();
  assert.match(await page.text('#bootstrap-form-error'), /not valid any more.*Nothing was created.*new link/s);
  assert.ok(await page.eval(`document.querySelector('#gate-renew').open`), 'the command for a new link is shown');
  assert.equal(await page.eval(`document.querySelector('#bootstrap-form-token').checkVisibility()`), true, 'the token can be typed after a refusal');
  assert.ok((await page.text('#gate-renew')).includes(NEW_LINK));
  phase('refused link');

  // An administrator that appeared in the meantime is told apart from an expired token.
  await answers([['GET', 'health', { status: 'ok', bootstrapRequired: false }]]);
  await page.click('#bootstrap-form-submit');
  await page.wait(`document.querySelector('#sign-in-status')`, 'sign-in when an administrator exists', 5000);
  assert.match(await page.text('#sign-in-status'), /already has an administrator, so nothing was created/);
  assert.equal(await page.eval(`document.querySelector('#signin-username').value`), admin.username);

  // Preparing for tenants: the account is created and the page signs nobody in. The server says so, not the link:
  // it still holds after a reload, when the token is typed by hand.
  await answers([['GET', 'health', { status: 'ok', bootstrapRequired: true, preparingTenants: true }], ['POST', 'bootstrap', { id: 'u1' }, 201]]);
  await page.goto(`${url}/?again=2#setup=${stale}`);
  await form('the form while preparing for tenants');
  assert.equal(await page.eval(`document.querySelector('#bootstrap-form-token').value`), stale);
  await page.goto(`${url}/?again=2b`);
  await form('the form after a reload');
  await page.fill('#bootstrap-form-token', stale);
  assert.equal(await page.text('#bootstrap-form-submit'), 'Create the administrator');
  await type();
  const before = page.requests.length;
  await page.click('#bootstrap-form-submit');
  await page.wait(`document.querySelector('#tenant-preparation')`, 'the end of the tenant preparation', 5000);
  assert.match(await page.text('#tenant-preparation'), /Do not sign in yet/);
  assert.ok(!page.requests.slice(before).some((r) => r.url.endsWith('/api/v1/session')), 'nobody was signed in');

  // Created, but the sign-in after it fails: the person signs in on the usual page.
  await answers([['GET', 'health', { status: 'ok', bootstrapRequired: true }], ['POST', 'bootstrap', { id: 'u1' }, 201], ['POST', 'session', { error: 'try later' }, 503]]);
  await page.goto(`${url}/?again=3#setup=${stale}`);
  await form('the form before a failing sign-in');
  await type();
  await page.click('#bootstrap-form-submit');
  await page.wait(`document.querySelector('#sign-in-status')`, 'sign-in after a failed automatic one', 5000);
  assert.match(await page.text('#sign-in-status'), /was created\. Sign in with it now/);
  phase('special cases');

  // The real link, opened in the tab that already shows the page.
  await page.rules([]);
  await page.goto(url + '/?again=4');
  await form('the form before the real link');
  await page.eval(`location.hash = 'setup=${token}'`);
  await page.wait(`document.querySelector('#bootstrap-form-token')?.value === '${token}'`, 'the token from the link', 5000);
  assert.ok(!(await page.eval(`location.href + JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage), history.state])`)).includes(token));
  assert.doesNotMatch(await page.text('#first-administrator'), /accepted/i, 'nothing is called accepted before the server said so');
  assert.equal(await page.eval(`document.querySelector('#bootstrap-form-token').checkVisibility()`), false, 'nothing to read or type');
  for (const [width, height] of [[1920, 1080], [1280, 900], [390, 844]]) {
    await page.size(width, height);
    for (const scheme of ['light', 'dark']) {
      await page.scheme(scheme);
      for (const open of [false, true]) {
        await page.eval(`document.querySelectorAll('.gate-help').forEach((d) => { d.open = ${open}; })`);
        const layout = await page.eval(OVERFLOW);
        assert.ok(layout.scroll <= 1 && !layout.over.length, `overflow at ${width}: ${JSON.stringify(layout)}`);
        const contrast = await page.eval(CONTRAST);
        assert.ok(contrast.judged > 0 && !contrast.bad.length, `contrast in ${scheme} at ${width}: ${contrast.bad.join(', ')}`);
        if (capture) await page.shot(`first-administrator${open ? '-help' : ''}-${scheme}-${width}`);
      }
    }
  }
  const help = await page.eval(`document.querySelector('#gate-ca').textContent`);
  // The one fingerprint on the page is the CA's, in the form of the command that is named beside it.
  const { internalCaFingerprint: ca } = await page.eval(`Vernimp.api.call('health')`);
  assert.ok(help.includes(ca.toUpperCase().match(/../g).join(':')) && help.includes('sudo /opt/vernimp/current/vernimp-installer status') && help.includes('CA fingerprint'));
  assert.ok(!help.includes('vernimpd init'), 'no command that shows nothing');
  for (const words of ['Windows', 'macOS', 'Linux', 'Firefox', 'fingerprint', 'setup guide']) assert.ok(help.includes(words), words);
  assert.equal(await page.eval(`document.querySelectorAll('.trust-steps details[open]').length`), 1, 'the system of this browser is open');
  await page.eval(`document.querySelectorAll('.gate-help').forEach((d) => { d.open = false; })`);
  await page.size(1280, 900);
  phase('layout');

  await type();
  await page.click('#bootstrap-form-submit');
  await page.wait(`!document.querySelector('#shell').hidden && document.querySelector('[data-setup-step=platform]')`, 'the setup guide', 10000);
  assert.equal(await page.text('#operator'), admin.username);
  assert.equal(await page.eval(`document.activeElement.id`), 'main', 'the keyboard goes on in the page, as after every change of page');
  assert.ok(!page.requests.some((r) => r.url.includes(token) || r.url.includes(stale) || r.url.includes(admin.password)), 'no secret in a request address');

  // The guide goes on without a gap. Every step asks one thing, says when it is done, and has one main button.
  // None sends a person to a shell or a file.
  const SIZES = [390, 1280, 1920];
  // An answer is looked at once on a phone and once in dark. Its step is looked at in every size.
  const looks = async (name, views = SIZES.map((width) => [width, ['light', 'dark']])) => {
    for (const [width, schemes] of views) {
      await page.size(width, 900);
      for (const scheme of schemes) {
        await page.scheme(scheme);
        const layout = await page.eval(OVERFLOW);
        assert.ok(layout.scroll <= 1 && !layout.over.length, `${name} overflows at ${width}: ${JSON.stringify(layout)}`);
        const contrast = await page.eval(CONTRAST);
        assert.ok(contrast.judged > 0 && !contrast.bad.length, `${name} contrast in ${scheme} at ${width}: ${contrast.bad.join(', ')}`);
        if (capture) await page.shot(`guide-${name}-${scheme}-${width}`);
      }
    }
    await page.size(1280, 900);
    await page.scheme('light');
  };
  const inView = (selector) => page.eval(`[...document.querySelectorAll('.setup-panel ${selector}')].filter((e) => e.checkVisibility()).map((e) => e.textContent.trim())`);
  const pick = async (step, value) => {
    await page.click(`[data-setup-pick="${step}"][value="${value}"]`);
    assert.deepEqual(await page.eval(`[...document.querySelectorAll('.setup-panel [data-setup-branch]')].filter((e) => e.checkVisibility() && e.dataset.setupBranch !== 'now').map((e) => e.dataset.setupBranch)`), [value], 'only the chosen answer is open');
  };
  const guide = async (name) => {
    await page.wait(`document.querySelector('[data-setup-step="${name}"]')`, `the ${name} step`, 10000);
    assert.match(await page.text('.setup-goal'), /Done/, name);
    const words = await page.eval(`(() => {
      const copy = document.querySelector('.setup-panel').cloneNode(true);
      copy.querySelectorAll('details').forEach((d) => d.remove());
      return copy.textContent;
    })()`);
    assert.doesNotMatch(words, /\/etc\/|vernimpd\.json|timedatectl|df -h|systemctl/, name);
    assert.ok((await inView('.primary')).length <= 1, `${name} has one main button: ${await inView('.primary')}`);
  };
  const ANSWERS = { sources: ['public', 'own', 'adcs', 'existing'], signin: ['local', 'microsoft', 'ldap'] };
  for (const name of ['platform', 'sources', 'targets', 'notifications', 'signin', 'policies']) {
    await guide(name);
    assert.deepEqual(await page.eval(`[...document.querySelectorAll('.setup-panel button:disabled')].filter((e) => e.checkVisibility()).map((e) => e.textContent)`), [], `${name}: no button that cannot be used`);
    if (name !== 'notifications') assert.ok(await page.eval(`document.documentElement.scrollHeight <= 900`), `${name} fits a screen of 1280 by 900: ${await page.eval('document.documentElement.scrollHeight')}`);
    // Before an answer a person sees the question and nothing else to read.
    if (name === 'sources') assert.deepEqual(await inView('[data-setup-branch]'), [], name);
    await looks(name);
    for (const answer of ANSWERS[name] || []) {
      await pick(name, answer);
      if (answer === 'adcs') {
        assert.ok(await page.visible('[data-setup-branch=adcs] a[href="#agents"]'), 'an unavailable computer list still leads to Agents');
        assert.match(await page.text('[data-setup-branch=adcs]'), /Could not load/);
      }
      assert.ok((await inView('.primary')).length <= 1, `${name}, ${answer}: ${await inView('.primary')}`);
      await looks(`${name}-${answer}`, [[390, ['light']], [1280, ['dark']]]);
    }
    if (name === 'platform') {
      assert.equal(await page.exists('.setup-panel details'), false, 'nothing else is needed before the first backup');
      // An unavailable agent channel must not break the other sources or the way on.
      await answers([['GET', 'hosts', { error: 'unavailable' }, 503]]);
    }
    if (name === 'sources') await page.rules([]);
    if (name === 'sources') assert.ok(await page.exists('.setup-more a[href="#settings/address"]'), 'the console certificate is offered');
    // Nothing is set up, so the only way on is honest about it.
    const open = /^Open/.test(await page.text('.setup-goal'));
    assert.equal(await page.exists('[data-setup-action=continue]'), !open && name !== 'policies', name);
    if (name !== 'policies') await page.click(open ? '[data-setup-action=defer]' : '[data-setup-action=continue]');
  }
  assert.match(await page.text('#setup-deferred'), /Backup, Certificate source, Domain proof, First delivery, Alerts, Sign-in\./);
  phase('setup guide');

  // What the settings already show counts as done, and a clock that is wrong is said with its size.
  const back = async (name) => {
    while (!(await page.exists(`[data-setup-step="${name}"]`))) {
      const now = await page.eval(`document.querySelector('.setup-layout').dataset.setupStep`);
      await page.click('[data-setup-action=back]');
      await page.wait(`document.querySelector('.setup-layout').dataset.setupStep !== '${now}'`, 'the step before', 5000);
    }
  };
  // A CA of one's own asks for no proof of a name, so that step is passed in both directions and says why.
  await answers([['GET', 'ca-profiles', { caProfiles: [{ id: 'own', name: 'Own CA', source: 'vernimp', environment: 'lab', status: 'ok' }] }]]);
  await back('targets');
  for (const [from, press, to] of [['targets', 'back', 'sources'], ['sources', 'defer', 'targets']]) {
    await page.click(`[data-setup-action=${press}]`);
    await page.wait(`document.querySelector('.setup-layout').dataset.setupStep !== '${from}'`, `the step after ${from}`, 5000);
    assert.equal(await page.eval(`document.querySelector('.setup-layout').dataset.setupStep`), to);
    assert.match(await page.text('.setup-steps'), /Domain proof\s*Not needed/);
  }
  await looks('proof-not-needed');
  await answers([
    ['GET', 'ca-profiles', { caProfiles: [{ id: 'c1', name: 'Staging CA', source: 'acme', environment: 'staging', status: 'ok' }] }],
    ['GET', 'dns-profiles', { dnsProfiles: [{ id: 'd1', name: 'Test zone', provider: 'none', zones: ['example.test'], environment: 'lab' }] }],
    ['GET', 'health', { status: 'ok', bootstrapRequired: false, serverTime: new Date(Date.now() + 3 * 3600e3).toISOString() }],
  ]);
  await back('dns');
  assert.match(await page.text('.setup-goal'), /^Done/);
  await back('platform');
  assert.match(await page.text('.setup-panel'), /The clocks differ by [23] h.*Check again/s);
  await page.rules([]);

  // "Trust this server" shows the same steps and the fingerprint of the file that it offers.
  await page.eval(`location.hash = '#settings/trust'`);
  await page.wait(`document.querySelector('#ca-download')`, 'the page Trust this server', 5000);
  const offered = await page.eval(`(async () => {
    const pem = await (await fetch(document.querySelector('#ca-download').href)).text();
    const der = Uint8Array.from(atob(pem.replace(/-----[^-]+-----|\\s/g, '')), (c) => c.charCodeAt(0));
    return [...new Uint8Array(await crypto.subtle.digest('SHA-256', der))].map((b) => b.toString(16).padStart(2, '0')).join('');
  })()`);
  assert.equal(offered, ca);
  assert.ok((await page.text('.ca-fingerprint-line')).includes(ca.toUpperCase().match(/../g).join(':')));
  assert.match(await page.text('#ca-compare'), /on the server.*proves nothing/s);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('.trust-steps details')].map((d) => d.id.replace('trust-steps-', ''))`), ['windows', 'macos', 'linux', 'firefox']);
  assert.equal(await page.eval(`document.querySelectorAll('.trust-steps details[open]').length`), 1, 'the system of this browser is open');
  await looks('trust');

  // The same link once more: the server is set up, so it leads to sign-in.
  await page.click('#sign-out');
  await page.wait(`document.querySelector('#sign-in-form')`, 'sign-in after signing out', 5000);
  await page.goto(`${url}/?again=5#setup=${token}`);
  await page.wait(`document.querySelector('#sign-in-status')`, 'the note for a used link', 5000);
  assert.match(await page.text('#sign-in-status'), /already set up, so the link is not needed/);
  assert.equal(await page.eval(`location.hash`), '');
  phase('signed in');
}));
