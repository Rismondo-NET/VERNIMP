// "Add a certificate" on a Linux computer where a place is not allowed yet: which command the page shows, and how it
// follows what the agent reports without disturbing the person. The console is real; the computer is answered in the page,
// so that every answer can arrive at the moment the test chooses. The five seconds between two questions are shortened.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { CONTRAST, OVERFLOW } from './layout-audit.mjs';

test('secure grants', () => runConsoleWalk('secure grants', async ({ page, dev, phase }) => {
  const js = JSON.stringify, admin = { username: 'admin', password: randomUUID() };
  await dev.client().call('POST', '/api/v1/bootstrap', { ...admin, token: dev.info.bootstrapToken });
  const seen = (expression, what) => page.wait(expression, what);
  const places = () => page.text('#secure-places');
  const commands = () => page.eval(`[...document.querySelectorAll('.secure-grant pre')].map((e) => e.textContent)`);
  const shots = process.env.VERNIMP_CHECK_SHOTS;
  const look = async (name) => {
    const problems = [];
    for (const scheme of ['light', 'dark']) for (const width of [1920, 1280, 390]) {
      await page.scheme(scheme);
      await page.size(width, 844);
      for (const [what, audit] of [['contrast', CONTRAST], ['overflow', OVERFLOW]]) {
        const found = await page.eval(audit);
        if (found?.length) problems.push(`${name} ${scheme} ${width} ${what}: ${js(found).slice(0, 400)}`);
      }
      if (shots) await page.shot(`${name}-${width}-${scheme}`);
    }
    await page.scheme('light');
    await page.size(1280, 900);
    assert.deepEqual(problems, []);
  };
  await page.size(1280, 900);
  await page.goto(dev.info.url + '/#secure');
  await seen(`document.querySelector('#signin-username')`, 'the sign-in page');
  await page.fill('#signin-username', admin.username);
  await page.fill('#signin-password', admin.password);
  await page.click('#sign-in-submit');
  await seen(`!document.querySelector('#shell').hidden`, 'the shell');

  await page.eval(`(() => {
    const V = window.Vernimp, call = V.api.call.bind(V.api), later = window.setTimeout.bind(window);
    window.setTimeout = (run, ms, ...more) => later(run, ms === 5000 ? 20 : ms === 1500 ? 1 : ms, ...more);
    const print = (n) => n.repeat(64), soon = new Date(Date.now() + 6e9).toISOString();
    const root = { uid: 0, gid: 0, mode: '0644' };
    window.use = (n, dir, key, blockers, more) => ({ config: '/etc/nginx/nginx.conf', line: 7, layout: 'separate', state: 'read', kind: 'nginx', certificate: dir + '/site' + n + '.pem', key: key + '/site' + n + '.key',
      fingerprint: print(String(n)), certificate_file: root, key_file: { ...root, mode: '0600' }, names: ['app.example.test'], port: 8440 + n, blockers, ...more });
    window.computer = (linux, uses) => { Object.assign(window, { asked: 0, inspected: 0, answer: null, sent: [], problems: [] });
      window.host = { id: 'hst', hostname: 'app.example.test', state: 'active', connection_profile_id: 'linux', agent_version: '1.1.42', address: '10.0.0.9', linux: { arch: 'amd64', ...linux } };
      window.uses = uses; };
    const inspection = () => ({ observed_at: new Date().toISOString(), result: { certificates: window.uses.map((u) => ({ fingerprint: u.fingerprint, not_after: soon, details: { dns_names: u.names } })),
      linux_services: { status: 'read', services: [{ id: 'nginx', label: 'nginx', unit: 'nginx.service', state: 'running', action: 'reload', config_test: true, check: 'tls', port: 443, uses: window.uses }] }, discovery: { coverage: {}, uses: [] } } });
    const answers = {
      connectionProfiles: () => ({ connectionProfiles: [{ id: 'linux', adapter: 'hostagent', name: 'app.example.test', environment: 'lab', host: '', port: 0, status: 'ok', config: {} }] }),
      // The page keeps the answer until the test lets it go.
      host: async () => { window.asked++; if (window.answer) { const reply = await window.answer; if (reply instanceof Error) throw reply; } return structuredClone(window.host); },
      hosts: () => ({ hosts: [structuredClone(window.host)] }), hostCertificateReview: () => ({ ...structuredClone(window.host), observations: { inventory: structuredClone(inspection()) } }),
      inspectHost: () => { window.inspected++; return { jobId: 'job' }; }, job: () => ({ id: 'job', state: 'succeeded' }), consumers: () => ({ consumers: [] }),
      checkSystemSetup: () => ({ names: [], cas: [{ id: 'ca', name: 'Lab CA', environment: 'lab' }], caProfileId: 'ca', dnsProfileIds: [], problems: window.problems,
        existing: [{ id: 'crt', name: 'Wildcard', names: ['*.example.test'], issuer: 'Lab CA', issuerEnvironment: 'lab', environment: 'lab', notAfter: soon, lacks: [] }], certificateId: 'crt' }),
      checkDeviceAddress: () => ({ answers: [{ address: '10.0.0.9', status: 'available' }], environments: { lab: { installed: [], allowed: [], uses: [] } } }),
      createSystemSetup: async () => { window.sent.push('createSystemSetup'); await window.saving; throw new V.api.ApiError('Stopped by the test.'); },
    };
    V.api.call = async (name, options) => answers[name] ? answers[name](options) : call(name, options);
    /** The answer to the next question waits, and is given with this. */
    window.hold = () => { let give; window.answer = new Promise((done) => { give = done; }); window.give = (reply) => { window.answer = null; give(reply); }; window.asked = 0; };
  })()`);
  let visit = 0;
  /** Opens the page for a computer as it is now, without what an earlier step left. */
  const open = async (linux, uses) => {
    await page.eval(`location.hash = '#secure'`);
    await seen(`!document.querySelector('#secure-form')`, 'the list of systems');
    await page.eval(`(() => { Vernimp.secure.drafts.clear(); computer(${js(linux)}, ${uses}); location.hash = '#secure/host/hst?visit=${++visit}'; })()`);
    await seen(`document.querySelector('[data-detail=secure-blocked]')`, 'the place that is not allowed');
  };
  const FREE = `use(1, '/etc/tls', '/etc/tls', [])`;
  const MISSING = `use(2, '/etc/new', '/etc/new', ['path_not_allowed'])`;
  const one = { paths: ['/etc/tls'], direct_paths: ['/etc/tls'], units: ['nginx.service'] };
  const both = `(() => { host.linux = { ...host.linux, paths: ['/etc/new', '/etc/tls'] }; uses = [${FREE}, use(2, '/etc/new', '/etc/new', [])]; })()`;
  const opened = `document.querySelectorAll('[data-place]').length === 2`;
  /** The change is reported in an answer that is already on its way; give() lets it arrive. */
  const underway = async () => { await page.eval('hold()'); await seen('asked > 0', 'the question to the server'); await page.eval(`window.answer = null`); await page.eval(both); };
  const arrive = async () => { await page.eval('give()'); await seen('inspected > 0', 'the computer to be read behind the list'); };
  const settle = () => page.eval(`new Promise((done) => setTimeout(done, 600))`);

  // ---- one directory is allowed, the other is not: only the other gets a command ----
  await open({ paths: ['/srv'], units: ['nginx.service'] }, `[use(1, '/srv/tls', '/etc/new', ['path_not_allowed'])]`);
  assert.deepEqual(await commands(), ['sudo vernimp-agent allow --path /etc/new']);
  assert.match(await places(), /The whole directory \/etc\/new is then allowed, not only this file\./);
  assert.match(await places(), /Waiting until app\.example\.test reports/);
  const folds = () => page.eval(`[...document.querySelectorAll('#secure-places > details')].map((d) => d.dataset.detail)`);
  assert.deepEqual(await folds(), ['secure-blocked', 'secure-typed'], 'what the page is about comes first');
  await look('fix-mixed');
  phase('mixed');

  // ---- only the owner does not fit: nothing that replaces the permission, and no promise ----
  await open({ paths: ['/srv/tls'], direct_paths: ['/srv/tls'], units: ['nginx.service'] }, `[use(1, '/srv/tls', '/srv/tls', ['owner_not_allowed'], { key_file: { uid: 33, gid: 33, mode: '0600' } })]`);
  assert.deepEqual(await commands(), ['sudo vernimp-agent status']);
  assert.match(await places(), /\/srv\/tls is already allowed, but not for every owner of these files \(UID 0, 33; GID 0, 33\)\. A new permission replaces the present one, so look at that first:/);
  assert.match(await places(), /does not report this change by itself\. Read again/);
  assert.doesNotMatch(await places(), /Waiting until|changes by itself/);
  await look('fix-owner');
  await settle();
  assert.equal(await page.eval('asked'), 0, 'nothing is asked that would never be answered');
  await page.eval(`uses = [use(1, '/srv/tls', '/srv/tls', [])]`);
  await page.click('.secure-grant [data-action=secure-read]');
  await seen(`document.querySelector('[data-place]')`, 'the place after reading again');
  assert.match(await page.eval(`document.activeElement.outerHTML.slice(0, 300)`), /data-place/, 'the focus is not lost with the button');
  phase('owner');

  // ---- the answer arrives while an address and a path are being typed ----
  await open(one, `[${FREE}, ${MISSING}]`);
  if (!await page.eval(`document.querySelector('[data-place]').checked`)) await page.click('[data-place]');
  await seen(`document.querySelector('[data-edit-address]')`, 'the address');
  await page.click('[data-edit-address]');
  assert.deepEqual(await folds(), ['secure-typed', 'secure-blocked'], 'after places that can be chosen');
  await page.eval(`window.field = document.querySelector('[data-address=host]'); field.focus()`);
  await underway();
  await page.eval(`field.value = 'edge.example.test'`);
  await arrive();
  await seen(`/reported a change\\. The list changes when you have finished your entry/.test(document.querySelector('#secure-follow').textContent)`, 'why the list still waits');
  assert.deepEqual(await commands(), [], 'obsolete grant commands are hidden while held on an address edit');
  assert.equal(await page.eval(`document.querySelector('.secure-grant [data-action=copy-snippet]')`), null, 'Copy is removed while held');
  await look('fix-held');
  await settle();
  assert.deepEqual(await page.eval(`[field.isConnected, field.value, document.activeElement === field, document.querySelectorAll('[data-place]').length]`), [true, 'edge.example.test', true, 1]);
  await page.eval(`field.dispatchEvent(new Event('change', { bubbles: true })); field.blur()`);
  await seen(opened, 'the list, as soon as the field is left');
  assert.equal(await page.eval(`document.querySelector('[data-address=host]').value`), 'edge.example.test', 'the address stays');

  await open(one, `[${FREE}, ${MISSING}]`);
  await page.eval(`(() => { document.querySelector('[data-detail=secure-typed]').open = true; const k = document.querySelector('[data-typed-kind]'); k.value = 'nginx'; k.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  const path = '[data-typed-param=fullchain_path]';
  await seen(`document.querySelector('${path}')`, 'the fields of a place');
  await page.eval(`(() => { document.querySelector('[data-detail=secure-typed-more]')?.setAttribute('open', ''); document.querySelector('${path}').focus(); })()`);
  await underway();
  await page.eval(`document.querySelector('${path}').value = '/etc/tls/other.pem'; document.activeElement.blur()`);
  await arrive();
  await settle();
  assert.equal(await page.eval(`document.querySelectorAll('[data-place]').length`), 1, 'an entry that was not added yet holds the list too');
  assert.deepEqual(await commands(), [], 'obsolete grant commands stay hidden after blur while an unadded path holds the list');
  assert.equal(await page.eval(`document.querySelector('.secure-grant [data-action=copy-snippet]')`), null, 'Copy stays gone after blur');
  await page.click('.secure-read [data-action=secure-read]');
  await seen(opened, 'the list, read again by hand');
  assert.equal(await page.eval(`document.querySelector('${path}').value`), '/etc/tls/other.pem', 'the path is still there');
  phase('typing');

  // ---- a scope change followed by a failed reinspection hides old commands and shows one Read again ----
  await open(one, `[${FREE}, ${MISSING}]`);
  await page.eval(`(() => { const orig = window.Vernimp.api.call; window._origCall = orig; window.Vernimp.api.call = async (name, options) => name === 'job' ? { id: 'job', state: 'failed', error: 'Agent offline.' } : orig(name, options); })()`);
  await underway();
  await page.eval('give()');
  await seen(`document.querySelector('#secure-follow [data-action=secure-read]')`, 'the stopped state after failed reinspection');
  assert.deepEqual(await commands(), [], 'obsolete grant commands are hidden after a failed reinspection');
  assert.equal(await page.eval(`document.querySelector('.secure-grant [data-action=copy-snippet]')`), null, 'Copy is removed after a failed reinspection');
  assert.match(await page.text('#secure-follow'), /reported a change, but could not be read\. Agent offline\. The list no longer changes by itself\./);
  assert.doesNotMatch(await page.text('#secure-follow'), /\[object Object\]/);
  assert.equal(await page.eval(`document.querySelectorAll('#secure-places [data-action=secure-read]').length`), 1, 'Read again appears once when stopped after failed reinspection');
  await look('fix-failed-reinspection');
  await page.eval(`window.Vernimp.api.call = window._origCall`);
  phase('failed reinspection');

  // ---- a Quadlet whose unit already has another grant gets no allow command ----
  await open({ paths: ['/etc/tls'], direct_paths: ['/etc/tls'], units: ['proxy.service'], pkcs12_units: ['proxy.service'] },
    `[use(1, '/etc/tls', '/etc/tls', ['unit_not_allowed'], { container: 'proxy', unit: 'proxy.service', kind: 'generic_unit' })]`);
  assert.deepEqual(await commands(), ['sudo vernimp-agent status']);
  assert.match(await places(), /proxy\.service is already allowed, but not for this use/);
  assert.doesNotMatch(await places(), /allow --quadlet/);
  phase('quadlet');

  // ---- the answer arrives after the review of an address was opened ----
  await open(one, `[${FREE}, ${MISSING}]`);
  if (!await page.eval(`document.querySelector('[data-place]').checked`)) await page.click('[data-place]');
  await seen(`document.querySelector('[name="secure-certificate"]')`, 'the certificates');
  await page.eval(`problems = [{ step: 'place', place: 0, code: 'endpoint_not_allowed', evidence: { reason: 'outside' }, message: '10.0.0.9 is not allowed' }]`);
  await page.clickText('Review', 'main');
  await seen(`document.querySelector('[data-allow-address]')`, 'the refused address');
  await underway();
  await page.click('[data-allow-address]');
  await seen(`document.querySelector('[data-allow-review] [data-review-selected]')`, 'the review of the address');
  await page.eval(`window.box = document.querySelector('[data-allow-review]')`);
  await arrive();
  await settle();
  assert.deepEqual(await page.eval(`[box.isConnected, box.hidden, document.querySelectorAll('[data-place]').length]`), [true, false, 1], 'the review stays open');
  phase('review');

  // ---- the answer arrives after the plan was sent ----
  await open(one, `[${FREE}, ${MISSING}]`);
  if (!await page.eval(`document.querySelector('[data-place]').checked`)) await page.click('[data-place]');
  await seen(`document.querySelector('[name="secure-certificate"]')`, 'the certificates');
  await underway();
  await page.eval(`window.saving = new Promise((done) => { window.finish = done; }); true`);
  await page.clickText('Review', 'main');
  await seen(`sent.includes('createSystemSetup')`, 'the plan on its way');
  await page.eval(`window.row = document.querySelector('[data-place]')`);
  await arrive();
  await settle();
  assert.deepEqual(await page.eval(`[row.isConnected, document.querySelectorAll('[data-place]').length]`), [true, 1], 'what is sent is what the page shows');
  await page.eval('finish()');
  await seen(opened, 'the list after the answer to the plan');
  assert.match(await page.text('#secure-error'), /Stopped by the test/, 'the reason stays');
  phase('submit');

  // ---- the computer reports the change while another page is open: coming back shows no command from before ----
  await open(one, `[${FREE}, ${MISSING}]`);
  await page.eval(`location.hash = '#secure'`);
  await seen(`!document.querySelector('#secure-form')`, 'the list of systems');
  await page.eval(both);
  await page.eval(`location.hash = '#secure/host/hst?visit=${visit}'`);
  await seen(opened, 'the place that is allowed now');
  assert.deepEqual(await commands(), []);
  phase('return');

  // ---- following ends: after three failures, at once without the right, and after its time ----
  const FAIL = (status) => `Object.assign(new Vernimp.api.ApiError('The server does not answer.'), { status: ${status} })`;
  for (const [status, times] of [[500, 3], [403, 1]]) {
    await open(one, `[${FREE}, ${MISSING}]`);
    await page.eval(`asked = 0; answer = Promise.resolve(${FAIL(status)})`);
    await seen(`document.querySelector('#secure-follow [data-action=secure-read]')`, 'the reason and the way on');
    assert.equal(await page.eval('asked'), times);
    assert.match(await page.text('#secure-follow'), /The list no longer changes by itself\.\s*Read again$/);
    assert.doesNotMatch(await places(), /Waiting until/);
    assert.equal(await page.eval(`document.querySelectorAll('#secure-places [data-action=secure-read]').length`), 1, 'Read again appears once when stopped');
  }
  await look('fix-stopped');
  await open(one, `[${FREE}, ${MISSING}]`);
  await page.wait(`/has not reported a change for 10 minutes\\. The list no longer changes by itself/.test(document.querySelector('#secure-follow').textContent)`, 'the end of the waiting', 60000);
  const last = await page.eval('asked');
  await settle();
  assert.equal(await page.eval('asked'), last, 'nothing is asked any more');
  await page.eval(both);
  await page.click('#secure-follow [data-action=secure-read]');
  await seen(opened, 'the place after reading again');
  phase('gives up');
}));
