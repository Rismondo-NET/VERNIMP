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
        const result = await page.eval(audit), found = result.bad ?? result.over;
        if (found.length) problems.push(`${name} ${scheme} ${width} ${what}: ${js(found).slice(0, 400)}`);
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
    window.computer = (linux, uses) => { Object.assign(window, { asked: 0, inspected: 0, kept: null, inspecting: null, answer: null, sent: [], problems: [] });
      window.host = { id: 'hst', hostname: 'app.example.test', state: 'active', connection_profile_id: 'linux', agent_version: '1.1.42', address: '10.0.0.9', linux: { arch: 'amd64', ...linux } };
      window.uses = uses; };
    const inspection = () => ({ observed_at: new Date().toISOString(), result: { certificates: window.uses.map((u) => ({ fingerprint: u.fingerprint, not_after: soon, details: { dns_names: u.names } })),
      linux_services: { status: 'read', services: [{ id: 'nginx', label: 'nginx', unit: 'nginx.service', state: 'running', action: 'reload', config_test: true, check: 'tls', port: 443, uses: window.uses }] }, discovery: { coverage: {}, uses: [] } } });
    const answers = {
      connectionProfiles: () => ({ connectionProfiles: [{ id: 'linux', adapter: 'hostagent', name: 'app.example.test', environment: 'lab', host: '', port: 0, status: 'ok', config: {} }] }),
      // The page keeps the answer until the test lets it go.
      host: async () => { window.asked++; if (window.answer) { const reply = await window.answer; if (reply instanceof Error) throw reply; } return structuredClone(window.host); },
      hosts: () => ({ hosts: [structuredClone(window.host)] }), hostCertificateReview: () => ({ ...structuredClone(window.host), observations: { inventory: structuredClone(window.kept || inspection()) } }),
      inspectHost: () => { window.inspected++; window.kept = null; window.inspecting?.(); return { jobId: 'job' }; }, job: () => ({ id: 'job', state: 'succeeded' }), consumers: () => ({ consumers: [] }),
      checkSystemSetup: () => ({ names: [], cas: [{ id: 'ca', name: 'Lab CA', environment: 'lab' }], caProfileId: 'ca', dnsProfileIds: [], problems: window.problems,
        existing: [{ id: 'crt', name: 'Wildcard', names: ['*.example.test'], issuer: 'Lab CA', issuerEnvironment: 'lab', environment: 'lab', notAfter: soon, lacks: [] }], certificateId: 'crt' }),
      checkDeviceAddress: () => ({ answers: [{ address: '10.0.0.9', status: 'available' }], environments: { lab: { installed: [], allowed: [], uses: [] } } }),
      createSystemSetup: async () => { window.sent.push('createSystemSetup'); await window.saving; throw new V.api.ApiError('Stopped by the test.'); },
    };
    V.api.call = async (name, options) => answers[name] ? answers[name](options) : call(name, options);
    /** The server keeps what the computer reported until now, until it is asked again. */
    window.keep = () => { window.kept = structuredClone(inspection()); };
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

  // ---- only the permission changed: the computer is asked once, and nobody has to choose "Read again" ----
  const leave = async () => { await page.eval(`location.hash = '#secure'`); await seen(`!document.querySelector('#secure-form')`, 'the list of systems'); };
  const back = () => page.eval(`location.hash = '#secure/host/hst?visit=${visit}'`);
  await open(one, `[${FREE}, ${MISSING}]`);
  await leave();
  await page.eval(`keep(); ${both}`);
  await back();
  await seen(opened, 'the place that is allowed now, without a click');
  assert.deepEqual([await page.eval('inspected'), await commands()], [1, []], 'one question to the computer, and no command');
  phase('only the permission');

  // ---- the permission is taken back while the computer is read, and given again while another page is open ----
  await open(one, `[${FREE}, ${MISSING}]`);
  await page.eval(`(() => { const before = structuredClone(host.linux), blocked = uses; window.inspecting = () => { hold(); host.linux = before; uses = blocked; }; })()`);
  await page.eval(both);
  await seen('inspected > 0 && asked > 0', 'the computer read, and the next question on its way');
  assert.deepEqual(await commands(), ['sudo vernimp-agent allow --path /etc/new'], 'not allowed again');
  await leave();
  await page.eval(`(() => { inspecting = null; ${both}; give(); })()`);
  await back();
  await seen(opened, 'the place that is allowed again');
  assert.deepEqual(await commands(), [], 'no command from before');
  phase('twice');

  // ---- a place that the person cleared stays cleared, whatever else changed ----
  const ticked = () => page.eval(`[...document.querySelectorAll('[data-place]')].map((i) => i.checked)`);
  const other = (path) => page.eval(`host.linux = { ...host.linux, paths: [...host.linux.paths, '${path}'] }`);
  await open(one, `[${FREE}, ${MISSING}]`);
  assert.deepEqual(await ticked(), [true], 'the only place is offered');
  await leave();
  await other('/srv/one');
  await back();
  await seen(`document.querySelector('[data-place]')`, 'the place after another change');
  assert.deepEqual(await ticked(), [true], 'what was offered stays');
  await page.click('[data-place]');
  assert.deepEqual(await ticked(), [false]);
  await leave();
  await other('/srv/two');
  await back();
  await seen(`document.querySelector('[data-place]')`, 'the place after another change');
  assert.deepEqual(await ticked(), [false], 'the choice of the person stays');
  await look('small-50-cleared');
  await page.click('#secure-places [data-action=secure-read]');
  await seen(`inspected === 3 && document.querySelector('[data-place]')`, 'the place after reading again');
  assert.deepEqual(await ticked(), [false], 'also after reading again');
  await page.clickText('Review', 'main');
  await seen(`/Tick at least one place/.test(document.querySelector('#secure-error').textContent)`, 'what is missing');
  await page.click('[data-place]');
  await leave();
  // A tick that the computer took away was not cleared by the person, so the place is offered again.
  await page.eval(`uses = [use(1, '/etc/tls', '/etc/tls', ['path_not_allowed'])]; host.linux = { ...host.linux, paths: ['/srv'], direct_paths: [] }`);
  await back();
  await seen(`document.querySelector('.secure-grant')`, 'the place that is not allowed any more');
  await page.eval(`uses = [${FREE}]; host.linux = { ...host.linux, paths: ['/etc/tls'] }`);
  await seen(`document.querySelector('[data-place]')`, 'the place that is allowed again');
  assert.deepEqual(await ticked(), [true]);
  // The same with two places: the one that was cleared does not come back when the computer blocks the other one.
  const second = `use(3, '/etc/tls', '/etc/tls', [])`;
  await open(one, `[${FREE}, ${second}, ${MISSING}]`);
  const tick = async (n, on) => { const box = `[...document.querySelectorAll('[data-place]')].find((i) => i.dataset.place.includes('site${n}.pem'))`; if (await page.eval(`${box}.checked`) !== on) await page.eval(`${box}.click()`); assert.equal(await page.eval(`${box}.checked`), on); };
  await tick(1, true);
  await tick(3, true);
  await tick(3, false);
  await page.eval(`document.activeElement.blur(); uses = [use(1, '/etc/old', '/etc/old', ['path_not_allowed']), ${second}, ${MISSING}].map((u, i) => i ? u : { ...u, certificate: '/etc/tls/site1.pem', key: '/etc/tls/site1.key' }); host.linux = { ...host.linux, paths: ['/etc/tls/3'] }`);
  await seen(`document.querySelectorAll('[data-place]').length === 1`, 'the place that is still allowed');
  assert.deepEqual(await ticked(), [false], 'the cleared place stays cleared');
  // Places that are ticked together, like the addresses of one website: ticking one does not bring back the other.
  await page.eval(`window.alike = Vernimp.secureModel.renewedTogether; Vernimp.secureModel.renewedTogether = (places, place) => place ? places.filter((p) => p.kind && !p.reason) : []; true`);
  await open(one, `[${FREE}, ${second}, ${MISSING}]`);
  assert.deepEqual(await ticked(), [true, true]);
  await tick(3, false);
  await tick(1, false);
  await tick(1, true);
  assert.deepEqual((await ticked()).filter(Boolean).length, 1);
  await page.eval(`Vernimp.secureModel.renewedTogether = alike; true`);
  phase('cleared');

  // ---- the computer could not be read after a change: it is asked again when the person comes back ----
  await open(one, `[${FREE}, ${MISSING}]`);
  await leave();
  await page.eval(`(() => { keep(); window.old = kept; ${both}; window._call = Vernimp.api.call; Vernimp.api.call = async (name, options) => name === 'job' ? { id: 'job', state: 'failed', error: 'Agent offline.' } : _call(name, options); })()`);
  await back();
  await seen(`/Agent offline/.test(document.querySelector('#secure-places')?.textContent)`, 'the reason');
  await leave();
  await page.eval(`Vernimp.api.call = _call; kept = old; true`);
  await back();
  await seen(opened, 'the place that is allowed now, not the list from before');
  assert.equal(await page.eval('inspected'), 2);
  phase('asked again');

  // ---- following ends: after three failures, at once without the right, and after its time ----
  const FAIL = (status) => `Object.assign(new Vernimp.api.ApiError('The server does not answer.'), { status: ${status} })`;
  for (const [status, times] of [[500, 3], [403, 1]]) {
    const owner = `use(3, '/etc/tls', '/etc/tls', ['owner_not_allowed'], { key_file: { uid: 33, gid: 33, mode: '0600' } })`;
    await open(one, `[${FREE}, ${MISSING}, ${owner}]`);
    await page.click('[data-detail=secure-blocked] summary');
    assert.match(await places(), /does not report this change by itself/);
    await page.eval(`document.querySelector('.secure-grant [data-action=secure-read]').focus();
      asked = 0; answer = Promise.resolve(${FAIL(status)})`);
    await seen(`document.querySelector('#secure-follow [data-action=secure-read]')`, 'the reason and the way on');
    assert.ok(await page.eval(`document.activeElement.matches('#secure-follow [data-action=secure-read]')`), 'focus follows the remaining action');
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
