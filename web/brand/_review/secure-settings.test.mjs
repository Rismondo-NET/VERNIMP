// "Add a certificate": what is decided about one place stands in its row. The console is real; the two targets that have
// no loopback double here, a cloud account and a keystore on a Linux server, are answered in the page.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

test('secure settings', () => runConsoleWalk('secure settings', async ({ page, dev, capture, phase }) => {
  const admin = { username: 'admin', password: randomUUID() };
  const client = dev.client();
  await client.call('POST', '/api/v1/bootstrap', { ...admin, token: dev.info.bootstrapToken });
  const seen = (expression, what) => page.wait(expression, what, 10000);
  const looks = async (name) => {
    for (const [width, scheme] of [[1280, 'light'], [390, 'dark']]) {
      await page.size(width, 900);
      await page.scheme(scheme);
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${name} fits at ${width}`);
      // The certificates to choose from are the rows of one list, with a line between them.
      assert.deepEqual((await page.eval(SPACING)).tight.filter((t) => !t.startsWith('label.secure-pick')), [], `${name} at ${width}: button spacing`);
      if (capture) await page.shot(`${name}-${scheme}-${width}`);
    }
    await page.size(1280, 900);
  };
  await page.size(1280, 900);
  await page.goto(dev.info.url + '/#secure');
  await seen(`document.querySelector('#signin-username')`, 'the sign-in page');
  await page.fill('#signin-username', admin.username);
  await page.fill('#signin-password', admin.password);
  await page.click('#sign-in-submit');
  await seen(`!document.querySelector('#shell').hidden`, 'the shell');

  const secret = randomUUID();
  await page.eval(`(() => {
    const V = window.Vernimp, call = V.api.call.bind(V.api);
    const connection = (id, adapter, name) => ({ id, adapter, name, environment: 'lab', host: '', port: 0, status: 'ok', config: {} });
    window.sent = [];
    const answers = {
      adapters: async () => { const real = await call('adapters'); return { adapters: [...real.adapters.filter((a) => a.type === 'hostagent'), { type: 'cloud', display_name: 'Cloud certificates', capabilities: {}, config_schema: [],
        binding_kinds: [{ kind: 'certificate', description: 'Cloud certificate', params: ['arn', 'slot'], endpoint_optional: true, one_of: [{ param: 'slot', label: 'Import a new certificate', field: 'Name for it', hint: 'Lower-case letters, digits and hyphens.' }, { param: 'arn', label: 'Replace an imported certificate', field: 'ARN' }] }] }] }; },
      connectionProfiles: () => ({ connectionProfiles: [connection('cloud', 'cloud', 'Cloud account'), connection(host.connection_profile_id, 'hostagent', 'app.example.test')] }),
      host: () => structuredClone(host), inspectHost: () => ({ jobId: 'job' }), job: () => ({ id: 'job', state: 'succeeded' }),
      system: () => ({ id: 'windows', name: host.hostname, type: 'Windows computer', via: 'agent', environment: 'lab', hostId: host.id,
        places: [], consumers: [], incidents: [], certificates: 0, agent: { state: 'active', version: host.agent_version }, status: { level: 'grey', code: 'not_seen' } }),
      hosts: () => ({ hosts: [structuredClone(host)] }), hostCertificateReview: () => host, consumers: () => ({ consumers: [] }),
      connectionInventory: () => ({ inventory: { objects: [], bindings: {}, places: [] }, known: {} }),
      createLinuxPFXPassword: async () => { await window.saving; return { password_secret_id: 'sec_stored' }; },
      checkSystemSetup: () => ({ keyChoice: window.keyChoice, names: window.keyChoice ? [{ name: 'app.example.test', ok: true, reason: '' }] : [], cas: [{ id: 'ca', name: 'Lab CA', environment: 'lab' }], caProfileId: 'ca', dnsProfileIds: [], problems: window.problems || [],
        existing: [{ id: 'crt', name: 'Wildcard', names: ['*.example.test'], issuer: 'Lab CA', issuerEnvironment: 'lab', environment: 'lab', notAfter: new Date(Date.now() + 6e9).toISOString(), lacks: [] }] }),
      createSystemSetup: () => { throw new V.api.ApiError('Stopped by the test.'); },
    };
    const host = window.host = { id: 'hst', hostname: 'app.example.test', state: 'active', connection_profile_id: 'linux', agent_version: '1.1.42', linux: { units: ['nginx.service', 'tomcat.service'], pkcs12_units: ['tomcat.service'], paths: ['/etc/app'] },
      observations: { inventory: { observed_at: new Date().toISOString(), result: { certificates: [] } } } };
    V.api.call = async (name, options) => { if (!answers[name]) return call(name, options); window.sent.push([name, JSON.parse(JSON.stringify(options?.body || {}))]); return answers[name](); };
  })()`);
  const sent = (name) => page.eval(`window.sent.filter(([n]) => n === '${name}').map(([, body]) => body)`);
  const saved = async (id) => {
    await page.eval(`document.querySelector('[name="secure-certificate"][value="crt"]').checked || document.querySelector('[name="secure-certificate"][value="crt"]').click()`);
    await looks(id);
    await page.eval(`window.sent = []`);
    await page.clickText('Review', 'main');
    await seen(`/Stopped by the test/.test(document.querySelector('#secure-error').textContent)`, 'the plan to be sent');
    return (await sent('createSystemSetup'))[0].plan;
  };

  // ---- an empty account: the first import is a choice with one field ----
  await page.eval(`location.hash = '#secure/system/cloud'`);
  await seen(`document.querySelector('[data-typed-param=slot]')?.checkVisibility()`, 'the field for the first import');
  assert.match(await page.text('[data-detail=secure-typed]'), /Import a new certificate[\s\S]*Name for it/);
  await page.fill('[data-typed-param=slot]', 'shop');
  await page.clickText('Add this place', 'main');
  await seen(`document.querySelector('.secure-place.is-on')`, 'the new place, chosen');
  assert.deepEqual((await saved('settings-cloud')).places.map((p) => p.params), [{ slot: 'shop' }]);
  phase('cloud');

  // ---- a keystore: its password is asked in the row, sent once and never part of the plan ----
  await page.eval(`location.hash = '#secure/host/hst'`);
  await seen(`document.querySelector('[data-typed-kind]')`, 'the kinds of place');
  if (!await page.eval(`document.querySelector('[data-detail=secure-typed]').open`)) await page.click('[data-detail=secure-typed] > summary');
  await page.eval(`(() => { const e = document.querySelector('[data-typed-kind]'); e.value = 'pkcs12_unit'; e.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await seen(`document.querySelector('[data-typed-param=pkcs12_path]')`, 'the fields of a keystore');
  assert.deepEqual(await page.eval(`[...document.querySelector('[data-typed-param=unit]').options].map((o) => o.value)`), ['tomcat.service'], 'only a unit the host allows for this');
  assert.equal(await page.exists('[data-typed-param=password_secret_id]'), false, 'nobody types a reference');
  await looks('settings-keystore-kind');
  await page.fill('[data-typed-param=pkcs12_path]', '/etc/app/server.p12');
  await page.clickText('Add this place', 'main');
  await seen(`document.querySelector('.secure-place.is-on [data-secret]')`, 'the password in the row');
  assert.equal(await page.eval(`document.activeElement.matches('[data-secret]')`), true, 'the focus is where something is missing');
  await page.eval(`(() => { const e = document.querySelector('[data-edit-address]'); if (e) e.click(); })()`);
  for (const [name, value] of [['host', 'app.example.test'], ['port', '8443']]) if (await page.exists(`[data-address=${name}]`)) await page.fill(`[data-address=${name}]`, value);
  await page.eval(`document.querySelector('[name="secure-certificate"][value="crt"]').click()`);
  await page.clickText('Review', 'main');
  await seen(`/Enter the password of the file/.test(document.querySelector('#secure-places').textContent)`, 'what is missing');
  await page.fill('[data-secret]', secret);
  assert.doesNotMatch(await page.text('#secure-places'), /Enter the password/, 'the complaint ends with the first character');
  // While the password is saved nothing can be changed. The system then does not answer: the field is empty, the choice stays.
  const problem = { step: 'place', place: 0, code: 'device_unreachable', evidence: {}, message: 'the system could not be reached' };
  await page.eval(`window.saving = new Promise((done) => { window.finish = done; }); window.problems = ${JSON.stringify([problem])}; window.sent = []`);
  await page.clickText('Review', 'main');
  await seen(`window.sent.some(([n]) => n === 'createLinuxPFXPassword')`, 'the password being saved');
  assert.deepEqual(await page.eval(`['[data-secret]', '[data-place]', '[name="secure-certificate"]'].map((s) => !!document.querySelector(s).closest('[inert]'))`), [true, true, true], 'nothing can be changed meanwhile');
  await page.eval(`document.querySelector('[data-place]').dispatchEvent(new Event('change', { bubbles: true })); window.finish()`); // the row is drawn again
  await seen(`/could not be reached/.test(document.querySelector('#secure-places').textContent)`, 'why it stopped');
  assert.equal(await page.eval(`document.querySelector('[data-secret]').value`), '', 'the field that is on the page is empty');
  assert.equal(await page.eval(`!!document.querySelector('#secure-form [inert]')`), false);
  assert.equal(await page.eval(`document.querySelector('[name="secure-certificate"][value="crt"]').checked`), true);
  assert.match(await page.text('#secure-error'), /^1 place needs attention/);
  await looks('settings-unreachable');
  await page.eval(`window.problems = []`);
  await page.clickText('Try again', '#secure-places');
  await seen(`/Stopped by the test/.test(document.querySelector('#secure-error').textContent)`, 'the review asked again');
  const plan = (await sent('createSystemSetup'))[0].plan;
  assert.equal(plan.places[0].params.password_secret_id, 'sec_stored');
  assert.deepEqual(await page.eval(`window.sent.filter(([, body]) => JSON.stringify(body).includes('${secret}')).map(([n]) => n)`), ['createLinuxPFXPassword'], 'the password is sent once, to be stored');
  assert.equal(await page.eval(`document.querySelector('[data-secret]').value`), '');
  assert.equal(await page.eval(`JSON.stringify([localStorage, sessionStorage]).includes('${secret}')`), false);
  // Stored once is enough.
  await page.eval(`window.sent = []`);
  await page.clickText('Review', 'main');
  await seen(`window.sent.some(([n]) => n === 'createSystemSetup')`, 'the plan again');
  assert.deepEqual(await sent('createLinuxPFXPassword'), []);
  phase('keystore');

  // ---- where the private key is made: folded, two answers, and a reason if one is not possible ----
  await page.eval(`window.keyChoice = { possible: true, reason: '' }; window.sent = []`);
  const key = (value) => page.eval(`(() => { const e = document.querySelector('[name="secure-key"][value="${value}"]'); e.focus(); e.click(); })()`);
  await page.eval(`document.querySelector('[name="secure-certificate"][value=""]').click()`);
  await page.fill('#secure-name', 'app.example.test');
  await page.clickText('Add name', 'main');
  await seen(`/Needs no DNS validation/.test(document.querySelector('#secure-certificate').textContent)`, 'the name');
  assert.equal(await page.eval(`document.querySelector('[data-detail=secure-key]').open`), false, 'most people need no answer');
  await page.click('[data-detail=secure-key] > summary');
  await looks('settings-key');
  await key('computer');
  assert.match(await page.text('[data-detail=secure-key]'), /Private key: made on app\.example\.test[\s\S]*never leaves this computer[\s\S]*If app\.example\.test is lost, order a new certificate/);
  assert.equal(await page.eval(`document.activeElement.value`), 'computer', 'the focus stays');
  await looks('settings-key-computer');
  await page.clickText('Review', 'main');
  await seen(`window.sent.some(([n]) => n === 'createSystemSetup')`, 'the plan with the key');
  assert.equal((await sent('createSystemSetup'))[0].plan.keyOn, 'computer');
  assert.equal((await sent('checkSystemSetup')).at(-1).plan.keyOn, 'computer', 'the server checks the answer');
  // The agent was replaced by an older one in the meantime. The answer is not changed in silence.
  await page.eval(`window.keyChoice = { possible: false, reason: 'The agent on app.example.test is too old. Update it.' }; window.sent = []; document.querySelector('[data-name]').click(); document.querySelector('[data-name]').click()`);
  await seen(`document.querySelector('[name="secure-key"][value="computer"]')?.disabled`, 'the refused answer');
  await looks('settings-key-refused');
  await page.clickText('Review', 'main');
  await seen(`/cannot be made on app\\.example\\.test\\. The agent on app\\.example\\.test is too old/.test(document.querySelector('#secure-error').textContent)`, 'why it does not go on');
  assert.deepEqual(await sent('createSystemSetup'), []);
  await key('vernimp');
  await page.clickText('Review', 'main');
  await seen(`window.sent.some(([n]) => n === 'createSystemSetup')`, 'the plan without it');
  assert.equal('keyOn' in (await sent('createSystemSetup'))[0].plan, false);
  phase('key');

  // ---- a Windows computer where deliveries were stopped: the page says how, and goes on when the agent reports it ----
  await page.eval(`(() => {
    delete host.linux;
    window.keyChoice = { possible: true, reason: '' };
    window.sent = [];
    const fingerprint = 'ab'.repeat(32);
    Object.assign(host, { connection_profile_id: 'windows', windows_role_report: 'blocked' });
    host.observations.inventory.result = { certificates: [{ fingerprint, not_after: new Date(Date.now() + 6e9).toISOString(), details: { dns_names: ['app.example.test'] } }],
      discovery: { coverage: { iis: 'read' }, uses: [{ provider: 'iis', place: 'Shop *:8443:', fingerprint }] } };
  })()`);
  await page.eval(`location.hash = '#secure/system/cloud'`);
  await seen(`/Cloud account/.test(document.querySelector('main h1')?.textContent)`, 'another system');
  await page.eval(`location.hash = '#secure/host/hst'`);
  await seen(`document.querySelector('[data-action=secure-read]')`, 'the computer again');
  await page.click('[data-action=secure-read]');
  await page.wait(`document.querySelector('[data-detail=secure-blocked]')`, 'the stopped place');
  assert.match(await page.text('#secure-places'), /a local administrator runs VERNIMP-Setup\.exe there\..*Waiting until .* reports/);
  await looks('settings-stopped');
  await page.eval(`host.windows_role_report = 'local:iis'`);
  await page.wait(`!document.querySelector('[data-detail=secure-blocked]') && /Shop/.test(document.querySelector('[data-place]')?.closest('ul').innerText)`, 'the place, without a click');
  phase('stopped');

  // The key choice knows the Windows service before its address is complete.
  await page.eval(`(() => { const place = document.querySelector('[data-place]'); if (!place.checked) place.click(); })()`);
  await seen(`document.querySelector('[name="secure-certificate"][value=""]')`, 'a new IIS certificate');
  await page.eval(`document.querySelector('[name="secure-certificate"][value=""]').click()`);
  if (!await page.exists('[data-name]:checked')) {
    await page.fill('#secure-name', 'app.example.test');
    await page.clickText('Add name', 'main');
  }
  await seen(`/Needs no DNS validation/.test(document.querySelector('#secure-certificate').textContent)`, 'the Windows name');
  await seen(`document.querySelector('[name="secure-key"][value="computer"]:enabled')`, 'the Windows agent can make a key');
  assert.deepEqual((await sent('checkSystemSetup')).at(-1).placeKinds, ['iis']);
  await page.click('[data-detail=secure-key] > summary');
  await key('computer');
  const keyPictures = async (name, selector = '[data-detail=secure-key]') => {
    for (const width of [1920, 1280, 390]) for (const scheme of ['light', 'dark']) {
      await page.size(width, 900);
      await page.scheme(scheme);
      await page.eval(`document.querySelector('${selector}').scrollIntoView({ block: 'center' })`);
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${name} fits at ${width}`);
      if (capture) await page.shot(`windows-key-${name}-${scheme}-${width}`, { viewport: true });
    }
  };
  await keyPictures('computer');
  // The check at Review can be the first report of a downgrade. Never silently
  // change custody. Open the choice and focus its usable answer.
  await page.click('[data-detail=secure-key] > summary');
  await page.eval(`window.keyChoice = { possible: false, reason: 'Update the Windows agent on app.example.test to a release with Windows scripts 1.1.53 or later. Wait for it to check in.' }; window.sent = []`);
  await page.clickText('Review', 'main');
  await seen(`document.activeElement?.value === 'vernimp' && document.querySelector('[data-detail=secure-key]').open`, 'a way out after the downgrade');
  assert.equal(await page.eval(`document.activeElement.getAttribute('aria-describedby')`), 'secure-key-more');
  assert.equal(await page.eval(`!!document.querySelector('[name="secure-key"][value="computer"]:disabled:checked')`), true);
  assert.match(await page.text('#secure-key-more'), /Update the Windows agent.*1\.1\.53/);
  assert.equal((await sent('checkSystemSetup')).at(-1).plan.keyOn, 'computer');
  assert.deepEqual(await sent('createSystemSetup'), []);
  await keyPictures('refused');
  await page.eval(`window.keyChoice.hidden = true;
    document.querySelector('[data-name]').click(); document.querySelector('[data-name]').click()`);
  await seen(`document.querySelector('[data-hidden-keys]')`, 'the reason for hiding otherwise matching certificates');
  assert.match(await page.text('[data-hidden-keys]'), /matching certificates are hidden.*Update the Windows agent/);
  await keyPictures('hidden', '[data-hidden-keys]');
  await page.eval(`host.waitingKeys = [{ id: 'crt', name: 'Shop certificate', since: new Date(Date.now() - 3.6e6).toISOString() }];
    host.mode = 'deliver'; host.environment = 'lab'; host.last_seen = new Date().toISOString();
    location.hash = '#systems/windows'`);
  await seen(`document.querySelector('[data-waiting-key] time')`, 'the reported request on this computer');
  assert.doesNotMatch(await page.text('main'), /manages no certificate/);
  assert.match(await page.text('[data-waiting-key]'), /Private key waiting for Shop certificate since .*not confirmed installation/);
  assert.equal(await page.eval(`document.querySelector('[data-waiting-key] a').getAttribute('href')`), '#certificates/crt');
  await keyPictures('waiting', '[data-waiting-key]');
  phase('windows key');
}));
