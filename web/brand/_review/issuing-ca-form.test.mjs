// Creating a VERNIMP CA by its purpose, and the page of that CA, against the real loopback server.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';

test('a CA is created by its purpose, and its page says what it may issue', () => runConsoleWalk('ca form', async ({ page, dev, capture, phase }) => {
  const { info } = dev, client = dev.client();
  const admin = { username: 'admin', password: randomUUID() }, viewer = { username: 'kim', password: randomUUID() };
  const must = async (method, path, body) => {
    const answer = await client.call(method, '/api/v1/' + path, body);
    assert.ok(answer.status < 300, `${method} ${path}: ${answer.status} ${JSON.stringify(answer.body)}`);
    return answer.body;
  };
  await must('POST', 'bootstrap', { ...admin, token: info.bootstrapToken });
  await must('POST', 'session', admin);
  await must('POST', 'users', { ...viewer, role: 'viewer', ownPassword: admin.password });

  const F = '#issuing-ca-form-';
  const seen = (expression, what) => page.wait(expression, what);
  const value = (selector) => page.eval(`document.querySelector('${selector}').value`);
  const hint = (name) => page.text(`#issuing-ca-form [data-field=${name}] .hint`);
  const summary = () => page.text('#issuing-ca-form .editor-summary');
  const panel = (name) => page.text(`[aria-labelledby="panel-${name}"]`);
  const titles = () => page.eval(`[...document.querySelectorAll('#main .panel h2')].map((h) => h.firstChild.textContent.trim())`);
  const looks = async (name) => {
    for (const width of [1920, 1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${name} fits at ${width}`);
      assert.ok(await page.eval(`(() => { const e = document.querySelector('#modal[open] .editor-fields'); return !e || e.scrollWidth <= e.clientWidth; })()`), `the dialog of ${name} fits at ${width}`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        await page.shot(`${name}-${scheme}-${width}`, { viewport: name.startsWith('form') });
        if (!name.startsWith('form')) continue;
        await page.eval(`(() => { const e = document.querySelector('.editor-fields'), wrong = e.querySelector('.has-error'); if (wrong) wrong.scrollIntoView({ block: 'center' }); else e.scrollTop = e.scrollHeight; })()`);
        await page.shot(`${name}-end-${scheme}-${width}`, { viewport: true });
        await page.eval(`document.querySelector('.editor-fields').scrollTop = 0`);
      }
    }
    await page.size(1280, 900);
  };
  const signIn = async (who) => {
    if (await page.eval(`!!window.Vernimp?.app?.session?.user`)) await page.eval(`Vernimp.api.call('signOut')`);
    await page.goto('about:blank');
    await page.goto(info.url + '/#settings/ca');
    await seen(`document.querySelector('#signin-username')`, 'the sign-in page');
    await page.fill('#signin-username', who.username);
    await page.fill('#signin-password', who.password);
    await page.click('#sign-in-submit');
    await seen(`!document.querySelector('#shell').hidden`, 'the shell');
  };
  const open = async () => {
    await page.eval(`location.hash = '#settings/ca/vernimp/new'`);
    await seen(`document.querySelector('#modal[open] #issuing-ca-form')`, 'the form');
  };
  const show = async (id) => {
    await page.eval(`location.hash = '#settings/ca'`);
    await seen(`Vernimp.current.name === 'settings-ca'`, 'the list');
    await page.eval(`location.hash = '#settings/ca/vernimp/${id}'`);
    await seen(`Vernimp.current.name === 'issuing-ca' && Vernimp.current.data?.ca.id === '${id}'`, 'the page of the CA');
  };
  const submitted = async () => {
    await page.click(F + 'submit');
    await seen(`!document.querySelector('#modal').open && Vernimp.current.name === 'issuing-ca' && Vernimp.current.data`, 'the page of the new CA');
    return must('GET', 'issuing-cas/' + await page.eval(`Vernimp.current.data.ca.id`));
  };

  await signIn(admin);
  await open();
  // The purpose comes first, and each choice says what it is for.
  assert.equal(await page.eval(`document.querySelector('#issuing-ca-form .field').dataset.field`), 'ekuTemplate');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#issuing-ca-form [data-field=ekuTemplate] label')].map((l) => l.textContent)`),
    ['ServersWebsites, appliances and services', 'Devices and peopleWi-Fi, VPN and sign-in with a certificate', 'BothOne CA for everything']);
  assert.match(await summary(), /What you get.*Server certificates, valid for up to 90 days\. ?It issues no client certificates\. ?Names ?Every name\. ?Later ?You can change use, names and validity, as far as the certificate of the CA allows it\./);
  assert.doesNotMatch(await page.text('#modal'), /subordinate CA depth|path length|change later/i);
  await looks('form-root');

  // A name that the server would refuse is explained at its field, before anything is sent.
  await page.fill(F + 'name', 'Example/CA');
  await page.click(F + 'submit');
  assert.match(await page.text(F + 'name-error'), /Use 1 to 64 letters/);

  // The summary follows the answers.
  await page.click(F + 'ekuTemplate-tls_client');
  await page.fill(F + 'allowedNamePatterns', '*.devices.example.test\n\nprinter.example.test');
  await page.fill(F + 'leafValidityDays', '1');
  assert.match(await summary(), /Client certificates, valid for up to 1 day\. ?It issues no server certificates\. ?Names ?Only \*\.devices\.example\.test, printer\.example\.test\. No IP addresses, user names or device names without a domain\. ?Later/);
  await page.fill(F + 'leafValidityDays', '');
  assert.match(await summary(), /valid for up to …/);
  await page.fill(F + 'leafValidityDays', '365');
  await page.fill(F + 'environment', 'lab');
  await page.fill(F + 'caValidityDays', '4000');
  await page.fill(F + 'name', 'Example Devices CA');

  // What the parent decides stays in view, cannot be chosen, and says why.
  await page.fill(F + 'kind', 'subordinate');
  for (const [name, reason] of [['environment', /root at the top of the signed chain/], ['caValidityDays', /parent CA decides/]]) {
    assert.equal(await page.eval(`document.querySelector('${F + name}').disabled`), true, name);
    assert.match(await hint(name), reason);
    assert.match(await page.eval(`document.querySelector('${F + name}').getAttribute('aria-describedby')`), new RegExp(`${name}-hint`));
  }
  assert.equal(await page.eval(`document.querySelector('${F}environment').selectedOptions[0].textContent`), 'Set by the parent CA');
  assert.match(await summary(), /printer\.example\.test.*The parent CA can limit names further\./, 'the summary stays with the answers');
  await page.click('#issuing-ca-form .form-advanced > summary');
  await looks('form-advanced');
  await page.fill(F + 'kind', 'root');
  assert.deepEqual([await value(F + 'environment'), await value(F + 'caValidityDays')], ['lab', '4000'], 'the answers for a root come back');

  // Every limit that is set is a condition of its own. While a domain is typed, a contradiction shows at its field.
  const error = (name) => page.text(F + name + '-error');
  const type = async (name, text) => {
    await page.eval(`(() => { const e = document.querySelector('${F}${name}'); e.value = ''; e.focus(); })()`);
    for (const c of text) await page.cdp('Input.insertText', { text: c });
  };
  const allowed = await value(F + 'allowedNamePatterns');
  await page.fill(F + 'allowedNamePatterns', 'p.test');
  await type('excludedDNSDomains', 'p.tes');
  assert.equal(await error('excludedDNSDomains'), '', 'nothing is wrong yet');
  await page.cdp('Input.insertText', { text: 't' });
  assert.equal(await page.eval('document.activeElement.id'), 'issuing-ca-form-excludedDNSDomains');
  assert.match(await error('excludedDNSDomains'), /This excludes every allowed name\. The CA could not issue any certificate\./);
  assert.match(await summary(), /It issues ?Nothing\. The limits below leave no allowed name\./);
  assert.doesNotMatch(await summary(), /Client certificates/);
  await looks('form-conflict');
  await page.click(F + 'submit');
  assert.equal(await page.eval('document.activeElement.id'), 'issuing-ca-form-excludedDNSDomains', 'nothing was sent');
  await page.fill(F + 'allowedNamePatterns', 'p.test\nq.test');
  assert.equal(await error('excludedDNSDomains'), '', 'one name is left');
  assert.match(await summary(), /Client certificates.*Only p\.test, q\.test\..*DNS names never within p\.test\. ?A name must meet all of these limits\./);
  for (const [names, permitted, excluded, left] of [
    ['*.p.test', '', 'p.test', false], ['*.p.test', '', '.p.test', false], ['*.p.test', '', 'a.p.test', true], ['p.test', '', '.p.test', true],
    ['a.p.test', '', 'P.test', false], ['a.p.test', 'q.test', '', false], ['*.p.test', 'a.p.test', '', true], ['*.p.test', 'a.p.test', 'a.p.test', false],
    ['p.test', '.p.test', '', false], ['', 'p.test', 'p.test', true]]) {
    await page.fill(F + 'allowedNamePatterns', names);
    await page.fill(F + 'permittedDNSDomains', permitted);
    await page.fill(F + 'excludedDNSDomains', excluded);
    assert.equal(!/Nothing\./.test(await summary()), left, [names, permitted, excluded].join(' | '));
  }
  // Without allowed names the two limits leave everything that is not a DNS name.
  assert.match(await summary(), /Names ?DNS names only within p\.test\. ?DNS names never within p\.test\. ?No limit on IP addresses, user names and device names without a domain\./);
  // A domain that the server would refuse opens "Advanced" and gets the focus.
  for (const name of ['permittedDNSDomains', 'excludedDNSDomains']) {
    await page.fill(F + name, 'example.test\n*.example.test');
    await page.eval(`document.querySelector('#issuing-ca-form .form-advanced').open = false`);
    await page.click(F + 'submit');
    assert.deepEqual(await page.eval(`[document.querySelector('#issuing-ca-form .form-advanced').open, document.activeElement.id]`), [true, 'issuing-ca-form-' + name]);
    assert.match(await error(name), /Enter names like example\.test or \.example\.test\. “\*\.example\.test” is not one\./);
    await page.fill(F + name, '');
  }
  await page.fill(F + 'allowedNamePatterns', allowed);
  await page.fill(F + 'permittedDNSDomains', 'example.test');
  await page.fill(F + 'excludedDNSDomains', 'old.example.test');
  await page.fill(F + 'keyPolicy', 'rsa-3072');
  const root = await submitted();
  assert.deepEqual({ kind: root.kind, environment: root.environment, status: root.status }, { kind: 'root', environment: 'lab', status: 'active' });
  const { ekuTemplate, allowedNamePatterns, permittedDNSDomains, leafValidityDays, caValidityDays, pathLength, keyPolicy } = root.policy;
  assert.deepEqual({ ekuTemplate, allowedNamePatterns, permittedDNSDomains, leafValidityDays, caValidityDays, pathLength, keyPolicy }, {
    ekuTemplate: 'tls_client', allowedNamePatterns: ['*.devices.example.test', 'printer.example.test'], permittedDNSDomains: ['example.test'],
    leafValidityDays: 365, caValidityDays: 4000, pathLength: 0, keyPolicy: 'rsa-3072' });
  phase('form');

  // The page: what it may issue first, then its addresses, then what its certificate fixes.
  assert.deepEqual((await titles()).slice(0, 3), ['What it may issue', 'Addresses', 'Fixed by its certificate']);
  assert.match(await panel('what-it-may-issue'), /Devices and people ?Client authentication.*\*\.devices\.example\.test, printer\.example\.test ?No IP addresses.*365 days.*Digital signature.*Valid for 7 days/);
  assert.match(await panel('fixed-by-its-certificate'), /RSA 3072.*DNS names only within ?example\.test ?DNS names never within ?old\.example\.test ?Not limited here ?IP addresses, user names and device names without a domain ?CAs below it ?None/);
  assert.match(await panel('addresses'), new RegExp(root.generations[0].crlUrl.replace(/[.]/g, '\\.')));
  assert.equal(await page.eval(`document.querySelector('[aria-labelledby=panel-fixed-by-its-certificate] .actions a').textContent`), 'Renew CA certificate');
  assert.equal(await page.eval(`document.querySelectorAll('#main .page-title .primary').length`), 0, 'nothing has to be done');
  // Nothing that VERNIMP cannot do yet.
  assert.doesNotMatch(await page.text('#main'), /Discard|Change…|Test (addresses|again)|Not tested|parent’s list/);
  await looks('page-active');

  // The server's warning makes renewing the one thing to do. The date alone doesn't: a warning can come much earlier.
  const path = (id) => (url) => url.endsWith('/issuing-cas/' + id);
  const soon = new Date(Date.parse(root.generations[0].crlThisUpdate) + 20 * 864e5).toISOString();
  const alert = { id: 'invented', severity: 'warning', objectType: 'ca_profile', objectId: root.id, objectName: root.name, condition: 'issuing_ca_expiring', state: 'open', message: '' };
  const near = { match: path(root.id), fulfill: { body: { ...root, notAfter: soon } } };
  const warned = (alerts) => ({ match: (url) => url.endsWith('/alerts?state=open'), fulfill: { body: { alerts } } });
  for (const rules of [[near, warned([{ ...alert, objectId: 'another' }, { ...alert, condition: 'issuing_ca_expiry_check_failed' }])],
    [{ ...warned([]), fulfill: { status: 500, body: { error: 'invented' } } }]]) {
    await page.rules(rules);
    await show(root.id);
    assert.equal(await page.eval(`document.querySelectorAll('#main .page-title .primary').length`), 0);
    assert.match(await panel('fixed-by-its-certificate'), /Renew CA certificate/);
  }
  await page.rules([near, warned([alert])]);
  await show(root.id);
  assert.match(await page.text('#main .facts'), /Renewal is due\. This CA or one above it ends soon\./);
  assert.equal(await page.eval(`[...document.querySelectorAll('#main a')].filter((a) => a.textContent === 'Renew CA certificate').map((a) => !!a.closest('.page-title') && a.classList.contains('primary')).join()`), 'true');
  await looks('page-due');
  await page.rules([]);
  phase('page');

  // A CA below another one: only what the server accepts for it is sent.
  await open();
  await page.fill(F + 'name', 'Example Servers CA');
  await page.fill(F + 'kind', 'subordinate');
  await page.fill(F + 'allowedNamePatterns', '*.shop.example.test');
  const sub = await submitted();
  assert.deepEqual([sub.kind, sub.status, sub.policy.ekuTemplate, sub.policy.caValidityDays], ['subordinate', 'waiting_for_signed_certificate', 'tls_server', undefined]);
  assert.deepEqual((await titles()).slice(0, 3), ['Request for the parent CA', 'What it may issue', 'Goes into its certificate']);
  assert.match(await page.text('#main .facts'), /Set by the parent CA/);
  assert.match(await panel('goes-into-its-certificate'), /The request asks the parent CA for these limits\..*No limit requested/);
  assert.equal(await page.text('#main .page-title .primary'), 'Upload signed certificate');
  assert.doesNotMatch((await titles()).join(), /Addresses|Revocations/);
  await looks('page-draft');

  // Active below a parent, with addresses of its own that end like VERNIMP's.
  const [made] = root.generations;
  const generation = { ...made, issuerUrl: 'http://pki.example.test' + made.certificatePath, crlUrl: 'http://pki.example.test' + made.crlPath };
  await page.rules([{ match: path(sub.id), fulfill: { body: { ...sub, environment: 'production', status: 'active', activeGeneration: 1, pendingGeneration: undefined, notAfter: root.notAfter, generations: [generation] } } }]);
  await show(sub.id);
  assert.match(await panel('fixed-by-its-certificate'), /The parent can have signed narrower ones\./, 'without the signed limits it says what was asked for');
  assert.match(await panel('addresses'), /If these are addresses of your own, copy the files there yourself/);
  await looks('page-subordinate');
  await page.rules([]);
  phase('subordinate');

  // "I need a CA for my printers", with the keyboard alone on a narrow screen.
  await page.size(390, 844);
  await open();
  const press = { tab: () => page.key('Tab', 9), right: () => page.key('ArrowRight', 39), enter: () => page.key('Enter', 13, '\r'), space: () => page.key(' ', 32, ' ') };
  const at = () => page.eval(`document.activeElement.id.replace('issuing-ca-form-', '') || document.activeElement.textContent.trim()`);
  const tabTo = async (id) => {
    const passed = [];
    while (await at() !== id) {
      assert.ok(passed.length < 25, `${id} can be reached: ${passed}`);
      await press.tab();
      passed.push(await at());
      assert.ok(await page.eval(`(() => { const r = document.activeElement.getBoundingClientRect(); return r.bottom > 0 && r.top < innerHeight; })()`), `${passed.at(-1)} is in view`);
    }
    return passed;
  };
  const keys = async (text) => { for (const c of text) await page.cdp('Input.insertText', { text: c }); };
  assert.equal(await at(), 'ekuTemplate', 'the first question has the focus');
  await press.right();
  assert.match(await summary(), /Client certificates/);
  assert.deepEqual(await tabTo('name'), ['name']);
  await keys('Example Printers CA');
  assert.deepEqual(await tabTo('leafValidityDays'), ['kind', 'environment', 'allowedNamePatterns', 'leafValidityDays']);
  await page.eval(`document.querySelector('${F}environment').value = 'lab'`);
  await press.tab();
  assert.equal(await at(), 'Advanced');
  await press.enter();
  await tabTo('excludedDNSDomains');
  await keys('old.example.test');
  await tabTo('submit');
  await press.enter();
  await seen(`!document.querySelector('#modal').open && Vernimp.current.data?.ca.name === 'Example Printers CA'`, 'the page of the CA for printers');
  assert.match(await panel('what-it-may-issue'), /Devices and people/);
  await page.size(1280, 900);
  phase('keyboard');

  // Without the right to change anything the page still says everything.
  await signIn(viewer);
  await show(root.id);
  assert.deepEqual((await titles()).slice(0, 3), ['What it may issue', 'Addresses', 'Fixed by its certificate']);
  assert.doesNotMatch(await page.text('#main'), /Renew CA certificate|Manage templates/);
  await page.eval(`location.hash = '#settings/ca/vernimp/new'`);
  await seen(`document.querySelector('#modal[open]')`, 'the answer for a viewer');
  assert.equal(await page.exists('#issuing-ca-form'), false);
  phase('viewer');
}));
