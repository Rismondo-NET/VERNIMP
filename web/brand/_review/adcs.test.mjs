// Microsoft AD CS in a browser: the ordered agents, the CA and template read from Active Directory, typing when
// nothing can be read, the availability in the list, and the agents in an approval and on a certificate.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

const at = '2026-12-11T09:00:00Z';
const root = { rootsPem: '-----BEGIN CERTIFICATE-----\nZXhhbXBsZQ==\n-----END CERTIFICATE-----\n',
  roots: [{ subject: 'CN=Example Root', fingerprint: 'ab'.repeat(32), publicKey: 'cd'.repeat(32), notAfter: '2036-01-01T00:00:00Z' }] };
const template = (name, displayName, more = {}) => ({ name, displayName, problems: [], warnings: [], clientAuth: false, validityDays: 365, renewalDays: 42, minKeySize: 2048, keyPolicies: [], enroll: 'yes', ...more });
const labCA = (templates, more = {}) => ({ config: 'ca.example.test\\Lab CA', name: 'Lab CA', ...root, templates, ...more });
const directory = (...authorities) => ({ truncated: false, authorities });

test('a template fits only if it fits for every agent', () => {
  const V = {};
  const ctx = vm.createContext({ window: { Vernimp: V }, Intl, URLSearchParams });
  V.api = { isSample: () => false };
  for (const file of ['ui', 'views-adcs']) {
    vm.runInContext(readFileSync(new URL(`../../static/${file}.js`, import.meta.url), 'utf8').replace('V.views[', '(V.views ||= {})['), ctx);
  }
  const plain = (value) => JSON.parse(JSON.stringify(value));
  const merged = plain(V.adcs.merge([
    { name: 'one', directory: directory(labCA([template('Web', 'Web servers'), template('Both', 'Both uses', { warnings: ['w'] })]), labCA([], { config: 'two.example.test\\Other CA', name: 'Other CA' })) },
    { name: 'two', directory: directory(labCA([template('web', 'Web servers', { problems: ['The computer account of two has no Enroll permission.'], clientAuth: true })], { config: 'CA.example.test\\lab ca' })) },
  ]));
  assert.deepEqual(merged.map((a) => a.config), ['ca.example.test\\Lab CA', 'two.example.test\\Other CA']);
  assert.equal(merged[0].rootsPem, root.rootsPem);
  assert.deepEqual(merged[0].templates.map((t) => [t.name, t.problems, t.warnings, t.clientAuth]), [
    ['Both', [], ['w', 'two does not find this template.'], false],
    ['Web', ['The computer account of two has no Enroll permission.'], [], true]]);
  assert.deepEqual(merged[1].warnings, ['two does not find this CA.']);
  // Agents that disagree about the root leave the choice to a person.
  const split = plain(V.adcs.merge([{ name: 'one', directory: directory(labCA([])) }, { name: 'two', directory: directory(labCA([], { rootsPem: 'other', roots: [] })) }]))[0];
  assert.equal(split.rootsPem, '');
  assert.match(split.problem, /different root certificates/);
});

test('the AD CS editor in a browser', () => runConsoleWalk('adcs', async ({ page, dev, capture, phase }) => {
  const host = (id, more = {}) => ({ id, hostname: id + '.example.test', environment: 'staging', state: 'active', mode: 'deliver', agent_version: '1.0.0',
    connection_profile_id: 'c-' + id, not_after: '2027-06-01T00:00:00Z', last_seen: at, address: '192.0.2.10', fingerprint: 'f'.repeat(64), adcs_permission: 'on', ...more });
  const session = { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at };
  const base = { health: { status: 'ok', bootstrapRequired: false }, session, 'console/names': { names: [] }, 'setup-guide': { finished: true },
    updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] }, 'ca-catalogue': { entries: [] }, jobs: { jobs: [] } };
  const answer = (method, path, fulfill) => ({ match: (url, m) => m === method && new URL(url).pathname === '/api/v1/' + path, fulfill });
  let state;
  const serve = (over = {}, extra = []) => {
    state = { ...base, hosts: { hosts: [] }, 'ca-profiles': { caProfiles: [] }, ...over };
    return page.rules([...extra, ...Object.entries(state).map(([path, body]) => answer('GET', path, { body })),
      { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { body: {} } }]);
  };
  const visit = async (hash) => page.goto(dev.info.url + '/?fixture=' + Math.random().toString(36).slice(2) + hash);
  const editor = async (hash, title) => {
    await visit(hash);
    await page.wait(`document.querySelector('#modal').open && document.querySelector('#modal-title')?.textContent === ${JSON.stringify(title)} && !!document.querySelector('#adcs-form')`, title, 8000);
  };
  const seen = (text, timeout = 8000) => page.wait(`document.querySelector('#adcs-form').textContent.replace(/\\s+/g, ' ').includes(${JSON.stringify(text)})`, text, timeout);
  const sent = (method, path) => page.requests.filter((r) => r.method === method && new URL(r.url).pathname === '/api/v1/' + path);
  const order = () => page.eval(`[...document.querySelectorAll('.adcs-agents li strong')].map((e) => e.textContent.split('.')[0])`);
  const value = (name) => page.eval(`(() => { const e = document.querySelector('#adcs-form [name=${name}]'); return e.type === 'checkbox' ? e.checked : e.value; })()`);
  const pick = (label) => page.eval(`[...document.querySelectorAll('.adcs-templates label')].find((l) => l.querySelector('span').firstChild.textContent === ${JSON.stringify(label)}).querySelector('input').click()`);
  const looks = async (name) => {
    for (const width of capture ? [1920, 1280, 390] : [1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval(`(() => { const d = document.querySelector('#modal'); return document.documentElement.scrollWidth <= innerWidth && d.scrollWidth <= d.clientWidth + 1; })()`), `${name} at ${width}`);
      assert.deepEqual((await page.eval(SPACING)).tight, [], `${name} at ${width}: button spacing`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
      }
    }
    await page.size(1280, 900);
    await page.scheme('light');
  };
  await page.size(1280, 900);

  // Nothing to choose from yet.
  await serve();
  await visit('#settings/ca/adcs/new');
  await page.wait(`/domain-joined Windows computer/.test(document.querySelector('#modal').textContent)`, 'the explanation without a host', 8000);

  // A computer that only inspects is named with the page where delivery is allowed. Nothing is switched here.
  await serve({ hosts: { hosts: [host('reader', { mode: 'inspect' })] } });
  await visit('#settings/ca/adcs/new');
  await page.wait(`document.querySelector('#modal a[href="#hosts/reader"]')?.textContent === 'reader.example.test'`, 'the computer that only inspects', 8000);
  assert.match(await page.text('#modal'), /reader\.example\.test only inspects, so it cannot request certificates\. Allow delivery on its page first\./);
  await looks('only-inspects');

  // Two agents, one with an earlier reading, one that reads now.
  const web = template('WebServer2', 'Web servers');
  const slow = template('Approved', 'Approved web servers', { warnings: ['A CA manager has to approve each request, renewals included.'], clientAuth: true, renewalDays: 0 });
  const user = template('User', 'User', { problems: ['It takes the name from Active Directory. VERNIMP needs “Supply in the request”.'] });
  const first = { supported: true, permission: 'on', jobId: 'j0', readAt: at, directory: directory(labCA([web, slow, user])) };
  const hosts = { hosts: [host('one'), host('two', { adcs_permission: 'file' }), host('old', { adcs_permission: undefined }), host('prod', { environment: 'production' }), host('reader', { mode: 'inspect' })] };
  let reading = { supported: true, permission: 'file' };
  const directoryRules = () => [answer('GET', 'hosts/one/adcs-directory', { body: first }),
    { match: (url, m) => m === 'GET' && new URL(url).pathname === '/api/v1/hosts/two/adcs-directory', get fulfill() { return { body: reading }; } },
    answer('GET', 'hosts/old/adcs-directory', { body: { supported: false } }), answer('POST', 'hosts/two/adcs-directory', { code: 202, body: { jobId: 'j2' } }),
    answer('POST', 'hosts/one/adcs-directory', { code: 202, body: { jobId: 'j1' } }), answer('GET', 'jobs/j1', { body: { id: 'j1', state: 'succeeded' } })];
  let job = { id: 'j2', state: 'queued' };
  const jobRule = { match: (url, m) => m === 'GET' && new URL(url).pathname === '/api/v1/jobs/j2', get fulfill() { return { body: job }; } };
  await serve({ hosts }, [...directoryRules(), jobRule, answer('POST', 'ca-profiles/adcs', { code: 201, body: { id: 'ca1' } })]);
  await editor('#settings/ca/adcs/new', 'Add Microsoft AD CS');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('[data-adcs-add] option')].map((o) => o.value)`), ['', 'one', 'two', 'old', 'prod', 'reader']);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('[data-adcs-add] option:disabled')].map((o) => o.textContent)`), ['reader.example.test (only inspects)'], 'only agents that may deliver can be chosen');
  assert.equal(await page.eval(`document.querySelector('#' + document.querySelector('[data-adcs-add]').getAttribute('aria-describedby') + ' a').getAttribute('href')`), '#hosts/reader');
  // The trust anchors come with the CA, so nobody is asked for them before.
  const anchors = () => page.eval(`(() => { const f = document.querySelector('#adcs-form [data-field=issuerRootsPem]'); return f.hidden ? 'hidden' : f.querySelector('.field-error').textContent; })()`);
  await page.click('#adcs-form-submit');
  await seen('Add at least one agent.');
  assert.equal(await anchors(), 'hidden');
  await looks('nothing-chosen');
  await seen('Add an agent first.');
  await page.fill('[data-adcs-add]', 'one');
  await seen('Read from Active Directory');
  await page.fill('[data-adcs-ca]', 'ca.example.test\\Lab CA');
  await seen('CN=Example Root');
  assert.equal(await value('issuerRootsPem'), root.rootsPem.trimEnd() + '\n');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('.adcs-templates input')].map((i) => i.value)`), ['Approved', 'WebServer2']);
  await seen('1 template that cannot be used');
  assert.match(await page.text('.adcs-unfit'), /User.*Supply in the request/);
  assert.match(await page.text('.adcs-templates'), /CA manager has to approve/);
  await pick('Approved web servers');
  await seen('Filled in from the template');
  assert.equal(await value('allowClientAuth'), true);
  await pick('Web servers');
  assert.equal(await value('allowClientAuth'), false);
  assert.equal(await value('renewalDays'), '42');
  await looks('choose');
  phase('choose');

  // The second agent reads by itself, its result narrows the choice, and the order can be changed with the keyboard.
  await page.fill('[data-adcs-add]', 'two');
  assert.deepEqual(await order(), ['one', 'two']);
  await seen('adcs-operations.json limits');
  await page.click('[data-adcs-move="0"]');
  assert.deepEqual(await order(), ['two', 'one']);
  assert.match(await page.eval(`document.activeElement.getAttribute('aria-label')`), /two/, 'the focus stays with the agent');
  await page.click('[data-adcs-move="1"]');
  assert.deepEqual(await order(), ['one', 'two']);
  assert.equal(sent('POST', 'hosts/two/adcs-directory').length, 0, 'a choice is never replaced by an automatic reading');
  await page.click('[data-adcs=read]');
  await seen('Reading CAs and templates through');
  reading = { supported: true, permission: 'file', jobId: 'j2', readAt: at, directory: directory(labCA([template('WebServer2', 'Web servers', { problems: ['The file adcs-operations.json on two does not list this CA with this template.'] }), slow])) };
  job = { id: 'j2', state: 'succeeded' };
  await seen('2 templates that cannot be used', 12000);
  await page.click('#adcs-form-submit');
  await seen('Choose a template.');
  await pick('Approved web servers');
  await page.fill('#adcs-form [name=name]', 'Lab AD CS');
  // One of the two lists is enough, none is not. The form says so before anything is sent.
  const names = () => page.text('#adcs-form [data-field=allowedSuffixes] .field-error'), many = (n) => Array.from({ length: n }, (_, i) => `h${i}.example.test`).join('\n');
  assert.doesNotMatch(await page.text('#adcs-form .editor-field-group'), /optional/);
  await page.click('#adcs-form-submit');
  await seen('One field needs attention');
  assert.equal(await names(), 'Enter at least one DNS name or one suffix.');
  assert.equal(await page.eval('document.activeElement.name'), 'allowedSuffixes');
  await looks('no-names');
  for (const field of ['allowedSuffixes', 'allowedNames']) {
    await page.fill(`#adcs-form [name=${field}]`, 'example.test');
    assert.equal(await names(), '', `one entry in ${field} is enough`);
    await page.fill(`#adcs-form [name=${field}]`, '');
    assert.equal(await names(), 'Enter at least one DNS name or one suffix.');
  }
  await page.fill('#adcs-form [name=allowedSuffixes]', 'example.test');
  await page.fill('#adcs-form [name=allowedNames]', many(256));
  assert.equal(await names(), 'Enter at most 256 names and suffixes together. There are 257.');
  await page.click('#adcs-form-submit');
  assert.equal(sent('POST', 'ca-profiles/adcs').length, 0);
  await page.fill('#adcs-form [name=allowedNames]', many(255));
  assert.equal(await names(), '');
  await page.fill('#adcs-form [name=allowedSuffixes]', '');
  await page.fill('#adcs-form [name=allowedNames]', 'www.example.test');
  await looks('two-agents');
  // An agent of another environment is refused before anything is sent.
  await page.fill('#adcs-form [name=environment]', 'lab');
  await page.click('#adcs-form-submit');
  await seen('Use agents of the same environment as this CA.');
  assert.equal(sent('POST', 'ca-profiles/adcs').length, 0);
  await page.fill('#adcs-form [name=environment]', 'staging');
  await page.click('#adcs-form-submit');
  await page.wait(`!document.querySelector('#modal').open`, 'the editor to close', 8000);
  const body = JSON.parse(sent('POST', 'ca-profiles/adcs')[0].body);
  assert.deepEqual({ ...body, issuerRootsPem: '' }, { name: 'Lab AD CS', environment: 'staging', hostIds: ['one', 'two'], caConfig: 'ca.example.test\\Lab CA', template: 'Approved',
    allowedNames: ['www.example.test'], allowedSuffixes: [], renewalDays: 0, allowClientAuth: true, issuerRootsPem: '' });
  phase('save');

  // An agent that cannot read: the form says so and takes typed names.
  await editor('#settings/ca/adcs/new', 'Add Microsoft AD CS');
  await page.fill('[data-adcs-add]', 'old');
  await seen('runs an agent version that cannot read Active Directory');
  await page.click('#adcs-form-submit');
  await seen('Enter the server name, a backslash and the CA name.');
  await page.fill('[data-adcs-part=caConfig]', 'far.example.test\\Far CA');
  await page.fill('[data-adcs-part=template]', 'FarWeb');
  await page.click('#adcs-form-submit');
  await page.wait(`document.querySelector('#adcs-form [data-field=issuerRootsPem] .field-error').textContent === 'Enter the trust anchors.'`, 'the trust anchors of a typed CA', 8000);
  await looks('typed');
  await page.fill('#adcs-form [name=name]', 'Far AD CS');
  await page.fill('#adcs-form [name=issuerRootsPem]', root.rootsPem);
  await page.fill('#adcs-form [name=allowedSuffixes]', 'example.test');
  const before = sent('POST', 'ca-profiles/adcs').length;
  await page.click('#adcs-form-submit');
  await page.wait(`!document.querySelector('#modal').open`, 'the typed CA to be saved', 8000);
  const typed = JSON.parse(sent('POST', 'ca-profiles/adcs')[before].body);
  assert.deepEqual([typed.hostIds, typed.caConfig, typed.template], [['old'], 'far.example.test\\Far CA', 'FarWeb']);
  // A failed reading is named, and can be repeated.
  reading = { supported: true, permission: 'on' };
  job = { id: 'j2', state: 'failed', cause: { code: 'operation_failed', evidence: { hostReason: 'adcs_directory_unavailable' } } };
  await editor('#settings/ca/adcs/new', 'Add Microsoft AD CS');
  await page.fill('[data-adcs-add]', 'two');
  await seen('Reading CAs and templates through');
  await looks('reading');
  await seen('two.example.test could not read Active Directory.', 12000);
  await seen('joined to the domain and reaches a domain controller');
  assert.ok(await page.exists('[data-adcs-part=template]'));
  assert.ok(await page.exists('[data-adcs=read]'));
  await looks('failed');
  phase('typed');

  // An agent that is offline is named after a minute instead of a spinner without end, and its late answer still counts.
  reading = { supported: true, permission: 'on' };
  job = { id: 'j2', state: 'queued' };
  await editor('#settings/ca/adcs/new', 'Add Microsoft AD CS');
  await page.eval(`{ const real = setTimeout; window.setTimeout = (f, ms, ...rest) => real(f, ms === 3000 ? 50 : ms, ...rest); }`);
  await page.fill('[data-adcs-add]', 'two');
  await seen('two.example.test is not answering.');
  assert.equal(await page.exists('.adcs-choice .spinner'), false);
  assert.ok(await page.exists('[data-adcs-part=template]'));
  assert.equal(await page.exists('[data-adcs=read]'), false, 'the first reading still waits');
  await looks('silent');
  reading = { supported: true, permission: 'on', jobId: 'j2', readAt: at, directory: directory(labCA([web])) };
  job = { id: 'j2', state: 'succeeded' };
  await page.wait(`!!document.querySelector('[data-adcs-ca]')`, 'the late list', 8000);
  assert.doesNotMatch(await page.text('#modal'), /not answering/);
  await page.fill('[data-adcs-ca]', 'ca.example.test\\Lab CA');
  await seen('The CA can still refuse a request for its own reasons.');
  phase('silent');

  // The root decides the environment. An unlisted one counts as production, and the form says so before it is sent.
  const unlisted = { supported: true, permission: 'on', jobId: 'j0', readAt: at, directory: directory({ ...labCA([web]), environment: 'production',
    roots: [...root.roots, { ...root.roots[0], subject: 'CN=Second Root', publicKey: 'ef'.repeat(32) }] }) };
  const refusal = { error: 'This CA counts as production.', cause: { code: 'ca_environment_required', evidence: { environment: 'production' } } };
  await serve({ hosts }, [answer('GET', 'hosts/one/adcs-directory', { body: unlisted }), answer('POST', 'ca-profiles/adcs', { code: 400, body: refusal })]);
  await editor('#settings/ca/adcs/new', 'Add Microsoft AD CS');
  const posted = sent('POST', 'ca-profiles/adcs').length;
  const note = () => page.eval(`[...document.querySelectorAll('#adcs-form .field')].some((f) => !f.hidden && /This CA counts as production/.test(f.textContent) && f.querySelector('output'))`);
  assert.equal(await note(), false);
  await page.fill('[data-adcs-add]', 'one');
  await seen('Read from Active Directory');
  await page.fill('[data-adcs-ca]', 'ca.example.test\\Lab CA');
  await seen('CN=Example Root');
  assert.equal(await value('environment'), 'production');
  assert.equal(await note(), true);
  assert.match(await page.text('.adcs-choice'), /This is a test CA/);
  await page.click('.adcs-root ~ details:not(.adcs-unfit) summary');
  assert.match(await page.text('.adcs-choice'), new RegExp('Roots of internal CAs[^]*its own line[^]*CN=Example Root[^]*' + 'cd'.repeat(32) + '[^]*CN=Second Root[^]*' + 'ef'.repeat(32)));
  await looks('production');
  await pick('Web servers');
  await page.fill('#adcs-form [name=name]', 'Test AD CS');
  await page.fill('#adcs-form [name=allowedNames]', 'www.example.test');
  await page.fill('#adcs-form [name=environment]', 'staging');
  await page.click('#adcs-form-submit');
  await seen('Choose Production for this CA.');
  assert.equal(sent('POST', 'ca-profiles/adcs').length, posted);
  // Of another root the form knows nothing. The server's answer then belongs to the environment.
  await page.fill('#adcs-form [name=issuerRootsPem]', 'another root');
  assert.equal(await note(), false);
  await page.click('#adcs-form-submit');
  await page.wait(`document.querySelector('#adcs-form [name=environment]').closest('.field').querySelector('.field-error').textContent === 'This CA counts as production.'`, 'the refusal at the environment', 8000);
  phase('environment');

  // The server takes eight agents, so the ninth cannot be chosen.
  await serve({ hosts: { hosts: Array.from({ length: 9 }, (_, i) => host('h' + i)) } }, Array.from({ length: 9 }, (_, i) => answer('GET', `hosts/h${i}/adcs-directory`, { body: { supported: false } })));
  await editor('#settings/ca/adcs/new', 'Add Microsoft AD CS');
  for (let i = 0; i < 8; i++) await page.fill('[data-adcs-add]', 'h' + i);
  assert.equal((await order()).length, 8);
  assert.equal(await page.exists('[data-adcs-add]'), false);

  // The approval of a resubmission says when the agent it names is not there.
  const resubmit = (agent) => ({ match: (url, m) => m === 'POST' && url.endsWith('/approvals/preview'), fulfill: { body: { action: 'adcs_resubmit', required: 'single_use', production: true,
    named: [{ type: 'job', id: 'j9' }, { type: 'worker_host', id: 'one' }], enrollmentAgent: agent } } });
  const shown = (text) => page.wait(`document.querySelector('#modal').textContent.replace(/\\s+/g, ' ').includes(${JSON.stringify(text)})`, text, 8000);
  const ask = async (agent) => {
    await serve({ hosts }, [resubmit(agent)]);
    await visit('#settings/ca');
    await page.wait(`!!window.Vernimp?.pieces?.confirmAction && !!document.querySelector('main h1, main h2')`, 'the page', 8000);
    await page.eval(`void Vernimp.pieces.confirmAction({ heading: 'Resubmit', question: { action: 'adcs_resubmit', jobId: 'j9' }, confirm: 'Resubmit request', request: () => [] })`);
    await shown('What you are approving');
  };
  await ask({ id: 'one', name: 'one.example.test', cause: 'adcs_agent_offline', text: 'The Windows agent is offline.' });
  await shown('one.example.test cannot take the request now. The Windows agent is offline.');
  await looks('resubmit-offline');
  await ask({ id: 'one', name: 'one.example.test' });
  assert.doesNotMatch(await page.text('#modal'), /cannot take the request/);
  phase('resubmit');

  // An approval outside production says what it is about, and claims nothing where it does not know.
  for (const [action, words] of [['agent_update', 'This decides which program runs with administrator rights on one.example.test'], ['adcs_resubmit', 'could now issue a second one'],
    ['initialize_binding', 'VERNIMP does nothing until an administrator has named exactly this in an approval.']]) {
    const preview = { match: (url, m) => m === 'POST' && url.endsWith('/approvals/preview'), fulfill: { body: { action, required: 'single_use', production: false, named: [{ type: 'worker_host', id: 'one' }] } } };
    await serve({ hosts, certificates: { certificates: [] }, consumers: { consumers: [] }, 'dns-profiles': { dnsProfiles: [] }, 'connection-profiles': { connectionProfiles: [] } }, [preview]);
    await visit('#settings/ca');
    await page.wait(`!!window.Vernimp?.pieces?.confirmAction && !!document.querySelector('main h1, main h2')`, 'the page', 8000);
    await page.eval(`void Vernimp.pieces.confirmAction({ heading: 'Approve', question: { action: ${JSON.stringify(action)}, workerHostId: 'one' }, confirm: 'Go on', request: () => [] })`);
    await shown(words);
    assert.doesNotMatch(await page.text('.approval-lead'), /private key/i, action);
    await looks('approval-' + action);
  }

  // The list shows a missing agent while the other still works. The editor keeps an agent that is offline.
  const profile = { id: 'ca1', name: 'Lab AD CS', source: 'adcs-agent', environment: 'staging', issuerRootsPem: root.rootsPem,
    adcs: { hostId: 'one', hostIds: ['one', 'gone', 'reader'], caConfig: 'ca.example.test\\Lab CA', template: 'User', allowedNames: ['www.example.test'], allowedSuffixes: [], renewalDays: 10, allowClientAuth: false,
      agents: [{ id: 'one', name: 'one.example.test' }, { id: 'gone', name: 'gone.example.test', cause: 'adcs_agent_offline', text: 'The Windows agent is offline.' }, { id: 'reader', name: 'reader.example.test' }] } };
  await serve({ hosts: { hosts: [host('one'), host('gone', { state: 'suspended' }), host('reader', { mode: 'inspect' })] }, 'ca-profiles': { caProfiles: [profile] } }, [...directoryRules(), answer('PUT', 'ca-profiles/ca1/adcs', { code: 204, body: {} }),
    answer('GET', 'ca-profiles/ca1/templates', { body: { templates: [{ id: 'default', name: 'Default', sanTypes: ['dns'] }] } })]);
  await visit('#settings/ca');
  await page.wait(`/1 of 3 agents not available/.test(document.querySelector('#main').textContent)`, 'the availability', 8000);
  assert.match(await page.text('#main'), /gone\.example\.test: The Windows agent is offline\./);
  await page.eval(`document.querySelector('a[href="#settings/ca/adcs/ca1"]').click()`);
  await page.wait(`document.querySelector('#modal-title')?.textContent === 'Edit Microsoft AD CS' && !!document.querySelector('.adcs-templates')`, 'the editor of the profile', 8000);
  assert.deepEqual(await order(), ['one', 'gone', 'reader']);
  await seen('Not available now: The Windows agent is offline.');
  assert.equal(await page.eval(`document.querySelector('.adcs-agents a[href="#hosts/reader"]')?.textContent`), 'reader.example.test', 'a chosen computer that only inspects now leads to the page where delivery is allowed');
  assert.equal(await page.eval(`document.querySelector('.adcs-templates input:checked').value`), 'User', 'a template in use stays selected although it no longer fits');
  await looks('edit');
  await page.click('#adcs-form-submit');
  await page.wait(`!document.querySelector('#modal').open`, 'the profile to be saved', 8000);
  const saved = JSON.parse(sent('PUT', 'ca-profiles/ca1/adcs')[0].body);
  assert.deepEqual([saved.hostIds, saved.template, saved.renewalDays], [['one', 'gone', 'reader'], 'User', 10]);
  phase('edit');

  // A computer that does not allow requests: the row names the local step and leads to the computer, which repeats it and offers the setup.
  const closed = { ...profile, adcs: { ...profile.adcs, hostIds: ['shut'], agents: [{ id: 'shut', name: 'shut.example.test', cause: 'adcs_permission_off', text: 'Certificate requests are not enabled on the Windows agent.' }] } };
  const shut = host('shut', { adcs_permission: 'off' });
  const setup = { worker_port: '9443', worker_names: ['agents.example.test'], agent_root_sha256: 'e'.repeat(64), agent_windows_setup_file: { 'agents.example.test': 'VERNIMP-Setup_agents.example.test_9443_' + 'e'.repeat(16) + '.exe' },
    agent_packages: [{ platform: 'windows-amd64', version: '1.0.0', setup_sha256: 'a'.repeat(64), binary_sha256: 'b'.repeat(64), source: 'https://source.example.test' }] };
  await serve({ hosts: { hosts: [shut], ...setup }, 'ca-profiles': { caProfiles: [closed] }, 'connection-profiles': { connectionProfiles: [] }, consumers: { consumers: [] }, 'hosts/shut': shut,
    'systems/shut': { id: 'shut', name: 'shut', address: 'shut.example.test', type: 'windows', environment: 'staging', via: 'agent', hostId: 'shut', status: { level: 'unknown', label: 'No certificates' },
      agent: { state: 'active', lastSeenAt: at, version: '1.0.0' }, consumers: [], places: [], incidents: [] } }, directoryRules());
  await visit('#settings/ca');
  await page.wait(`/Agent not available/.test(document.querySelector('#main').textContent)`, 'the closed computer', 8000);
  assert.match(await page.text('#main'), /shut\.example\.test: Certificate requests are not allowed on this computer yet\. A local administrator runs VERNIMP-Setup\.exe there and chooses Allow requests\./);
  await looks('not-allowed');
  await page.click('a[href="#hosts/shut"]');
  await page.wait(`/AD CS certificate requests/.test(document.querySelector('#main').textContent)`, 'the page of the computer', 8000);
  assert.equal(await page.eval(`!!document.querySelector('.system-access [data-action=agent-downloads]').offsetParent`), true, 'the step is visible without opening the details');
  await looks('computer-not-allowed');
  await page.click('.system-access [data-action=agent-downloads]');
  await page.wait(`document.querySelector('#modal').open`, 'the setup', 8000);
  await page.wait(`/Waiting until shut/.test(document.querySelector('#modal').textContent)`, 'the wait for the computer', 8000);
  assert.match(await page.text('#modal'), /^Allow certificate requests on shut\.example\.test.*Choose Allow requests\..*Only this choice on the computer allows it\./);
  await looks('computer-setup');
  // A contact alone is no permission: a local file that cannot be used, one that limits, or no report at all.
  for (const [at, more, says] of [['01', { adcs_permission: 'invalid' }, 'cannot be used, so it refuses every request'], ['02', { adcs_permission: undefined }, 'This agent version allows only'], ['03', { adcs_permission: 'file' }, 'limits which CAs and templates']]) {
    state.hosts.hosts[0] = { ...shut, ...more, last_seen: `2026-12-11T09:00:${at}Z` };
    await page.wait(`document.querySelector('#setup-compare').textContent.includes(${JSON.stringify(says)})`, says, 9000);
    assert.match(await page.text('#setup-status'), /Waiting until shut/);
  }
  // The notice is the same at each poll, so it is drawn once.
  await page.eval(`(() => { window.drawn = window.polls = 0; const send = window.fetch; window.fetch = (url, ...more) => { if (new URL(url, location).pathname === '/api/v1/hosts') window.polls += 1; return send(url, ...more); }; new MutationObserver(() => { window.drawn += 1; }).observe(document.querySelector('#setup-compare'), { childList: true }); })()`);
  await page.wait('window.polls >= 2', 'two more polls', 15000);
  assert.equal(await page.eval('window.drawn'), 0, 'the notice was drawn again');
  // It ends when the computer itself reports the permission.
  state.hosts.hosts[0] = { ...shut, adcs_permission: 'on', last_seen: '2026-12-11T09:01:00Z' };
  await page.wait(`/shut\\.example\\.test allows certificate requests/.test(document.querySelector('#setup-status').textContent)`, 'the permission', 9000);
  assert.equal(await page.text('#setup-compare'), '');
  await page.eval(`document.querySelector('#modal').close()`);
  await serve({ hosts: { hosts: [host('one'), host('gone', { state: 'suspended' })] }, 'ca-profiles': { caProfiles: [profile] } }, [...directoryRules(),
    answer('GET', 'ca-profiles/ca1/templates', { body: { templates: [{ id: 'default', name: 'Default', sanTypes: ['dns'] }] } })]);
  await visit('#settings/ca');
  phase('not allowed');

  // The same choice in a certificate template, for the CA of the profile only.
  await page.wait(`!!document.querySelector('[data-action=certificate-templates]')`, 'the list', 8000);
  await page.click('[data-action=certificate-templates]');
  await page.wait(`!!document.querySelector('[data-add-template]')`, 'the templates', 8000);
  await page.click('[data-add-template]');
  await page.wait(`!!document.querySelector('.adcs-templates')`, 'the AD CS templates', 8000);
  assert.equal(await page.exists('[data-adcs-ca]'), false);
  await pick('Web servers');
  await looks('template');

  // The state of an order at the CA is the longest one of the list. On a phone it wraps beside the system.
  await serve({ systems: { systems: [] }, certificates: { certificates: [{ id: 'c1', name: 'app1.example.test', names: ['app1.example.test'], environment: 'production', caProfile: 'Lab AD CS', state: 'valid', notAfter: '2027-02-21T00:00:00Z',
    currentVersion: 1, totalBindings: 1, systems: [{ id: 's1', name: 'Load balancer' }], dnsProfiles: [], status: { level: 'amber', code: 'ca_decides' }, next: { kind: 'ca_decides', at: null }, actions: {} }] } });
  await visit('#certificates');
  await page.wait(`document.querySelector('.certificate-list .state')?.textContent.includes('Waits for approval at the CA')`, 'the waiting certificate', 8000);
  await page.size(390, 900);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('.certificate-list td')].filter((e) => e.scrollWidth > e.clientWidth + 1).map((e) => e.dataset.label)`), []);
  if (capture) await page.shot('certificate-list-light-390', { viewport: true });
  await page.size(1280, 900);

  // The setup guide embeds the same form.
  const steps = Object.fromEntries(['welcome', 'administrator', 'platform', 'signin', 'sources', 'dns', 'targets', 'notifications', 'policies', 'review'].map((id) => [id, 'open']));
  await serve({ hosts, certificates: { certificates: [] }, 'dns-profiles': { dnsProfiles: [] }, 'setup-guide': { step: 'sources', steps, finished: false, revision: 1 }, session: { ...session, setupGuide: true } }, directoryRules());
  await visit('#settings/setup');
  await page.wait(`!!document.querySelector('[data-setup-editor-host="adcs"]')`, 'the setup guide', 8000);
  await page.eval(`document.querySelector('[data-setup-editor-host="adcs"]').closest('details').open = true`);
  await page.fill('[data-adcs-add]', 'one');
  await seen('Read from Active Directory');
  await page.fill('[data-adcs-ca]', 'ca.example.test\\Lab CA');
  await pick('Web servers');
  assert.equal(await value('renewalDays'), '42');
  await looks('setup');
}));
