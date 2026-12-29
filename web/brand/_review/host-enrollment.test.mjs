// Computers with an agent: requests to join without a code, codes for many computers, and what is wrong with an agent.
// No browser, no network.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { systemAnswer } from './system-answer.mjs';

const FP = 'ab'.repeat(32);
const NOW = Date.parse('2026-12-13T10:00:00Z');

/** A console with the views of agents and systems, a recording API and a tiny stand-in for the dialog DOM. */
function hostsConsole(role = 'admin', { sample = false, answers = {} } = {}) {
  const handlers = new Map();
  const calls = [];
  const elements = new Map();
  const element = (key) => {
    if (!elements.has(key)) elements.set(key, { value: '', textContent: '', disabled: false, focus() {}, append() {}, setAttribute() {} });
    return elements.get(key);
  };
  const dialog = { open: true, listeners: [], addEventListener(type, fn) { this.listeners.push(fn); } };
  const root = { markup: '', closest: () => dialog, contains: () => true, querySelectorAll: () => V.copies || [] };
  const V = {
    views: {}, current: { data: {} }, handlers, calls, element, dialog, root, toasts: [], performed: [],
    api: { isSample: () => sample, keyed: () => () => '' },
    actions: { register: (key, fn) => handlers.set(key, fn), scope() {}, context: () => null },
    app: { session: { user: { role } }, reload() {} }, settingsTitle: () => '',
    approvals: { perform: (spec) => V.performed.push(spec) }, serverSettings: { allowed: () => role === 'admin' },
    settingsFields: { environment: () => ({ name: 'environment', label: 'Environment', type: 'select', value: 'staging' }) },
  };
  V.api.call = async (name, options) => {
    calls.push([name, options]);
    if (!Object.hasOwn(answers, name)) throw new Error('unexpected call ' + name);
    const answer = answers[name];
    if (answer instanceof Error) throw answer;
    return typeof answer === 'function' ? answer(options) : answer;
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test', hostname: 'console.example.test' },
    URL, URLSearchParams, Intl, document: { createElement: () => element('created') } });
  vm.runInContext(readFileSync(new URL('../../static/ui.js', import.meta.url), 'utf8'), ctx);
  vm.runInContext(readFileSync(new URL('../../static/tables.js', import.meta.url), 'utf8'), ctx);
  V.ui.clock.now = () => NOW;
  V.ui.$ = (selector) => element(selector);
  V.ui.put = (target, markup) => { target.markup = markup?.text ?? String(markup); };
  V.ui.openModal = (markup) => { root.markup = markup.text; return root; };
  V.ui.toast = (text) => V.toasts.push(text);
  V.forms = { mount: (_, spec) => { V.form = spec; } };
  vm.runInContext(readFileSync(new URL('../../static/causes.js', import.meta.url), 'utf8'), ctx);
  for (const file of ['model.js', 'parts.js', 'views-hosts.js', 'views-systems.js']) vm.runInContext(readFileSync(new URL('../../static/' + file, import.meta.url), 'utf8'), ctx);
  return V;
}

const pendingHost = (fields = {}) => ({ id: 'h1', hostname: 'app01.example.test', address: '192.0.2.10', state: 'pending',
  environment: 'staging', fingerprint: FP, created: '2026-12-13T09:00:00Z', ...fields });
const listData = (hosts, extra = {}) => ({ hosts, updates: null, alerts: [], connectionProfiles: [], ...extra });
const listOf = (V, hosts, extra) => V.views.agents.render(listData(hosts, extra)).text;
const pageOf = (V, host, alerts = []) => V.views.system.render({ host, hosts: [host], parts: { agent: { host, alerts, connectionProfiles: [], consumers: [], services: [] } },
  system: { ...systemAnswer(host), ...(host.state === 'pending' && { status: { level: 'amber', code: 'act' }, reason: { text: 'New computer', decision: true } }) } }).text;
const codesOf = (V, codes) => V.hostInspection.codes(codes).text;
const codes = [
  { id: 'c1', name: 'Vienna rollout', environment: 'production', createdAt: '2026-12-01T08:00:00Z', uses: 3 },
  { id: 'c2', name: 'Lab batch', environment: 'lab', createdAt: '2026-12-02T08:00:00Z', expiresAt: '2026-12-20T08:00:00Z', uses: 0 },
  { id: 'c3', name: 'Old batch', environment: 'staging', createdAt: '2026-11-01T08:00:00Z', expiresAt: '2026-11-05T08:00:00Z', uses: 7 },
  { id: 'c4', name: 'Withdrawn', environment: 'staging', createdAt: '2026-11-02T08:00:00Z', uses: 1, revokedAt: '2026-11-03T08:00:00Z' },
];

test('every new computer is compared and confirmed, each with its own check, and the page says what waits', () => {
  const V = hostsConsole('admin');
  const hosts = [pendingHost(), pendingHost({ id: 'h2', enrollmentMethod: 'adoption' }), pendingHost({ id: 'h3', enrollmentMethod: 'bulk', bulkCodeName: 'Vienna rollout' })];
  const list = listOf(V, hosts);
  // The row opens the check itself. Nothing is confirmed without it.
  for (const [id, action] of [['h1', 'review'], ['h2', 'adopt'], ['h3', 'review']]) assert.match(list, new RegExp(`<button[^>]*data-action="${action}-host"[^>]*data-id="${id}"[^>]*>Compare and confirm…`));
  assert.match(list, /data-table-scope="you"[^>]*>Needs you <span>3</);
  assert.equal(list.match(/<span class="state is-amber">[^]*?New computer/g).length >= 3, true);
  for (const [i, check] of [[0, /key fingerprint with the one its own screen shows/], [1, /name and match code with what its own screen shows/]]) {
    const page = pageOf(V, hosts[i]);
    assert.match(page, check);
    assert.match(page, /New computer/);
    assert.match(page, /gets no certificate and no key/);
  }
  assert.doesNotMatch(listOf(V, [pendingHost({ state: 'active' })]), /Compare and confirm|New computer/);
});

test('viewers and operators see the request without an action', () => {
  for (const role of ['viewer', 'operator']) {
    const V = hostsConsole(role);
    const host = pendingHost({ enrollmentMethod: 'adoption' });
    for (const page of [listOf(V, [host]), pageOf(V, host)]) {
      assert.match(page, /New computer/);
      assert.doesNotMatch(page, /adopt-host|reject-host/);
    }
    V.current.data = { hosts: [host] };
    V.handlers.get('adopt-host')({ dataset: { id: 'h1' } });
    assert.equal(V.root.markup, '', role + ' must not open the dialog');
  }
});

test('adopting compares the match code without typing and submits the exact observed key', async () => {
  const V = hostsConsole('admin', { answers: { approvals: { approvals: [] } } });
  V.current.data = { hosts: [pendingHost({ enrollmentMethod: 'adoption', environment: 'production', matchCode: 'ABAB ABAB ABAB ABAB' })] };
  V.handlers.get('adopt-host')({ dataset: { id: 'h1' } });
  assert.match(V.root.markup, /<h2 id="modal-title">Compare and confirm app01\.example\.test/);
  assert.doesNotMatch(V.root.markup, /<select id="adopt-environment"/);
  assert.doesNotMatch(V.root.markup, /review-fingerprint/, 'no fingerprint is typed for adoption');
  assert.match(V.root.markup, /Determined by the computer’s source address/);
  assert.match(V.root.markup, /192\.0\.2\.10/);
  assert.match(V.root.markup, /class="match-code"[^>]*>ABAB ABAB ABAB ABAB</);
  assert.match(V.root.markup, new RegExp('<summary>Full key fingerprint</summary><code class="break">' + FP), 'the full key stays available in a disclosure');
  assert.match(V.root.markup, /Inspect only/);
  assert.match(V.root.markup, /data-action="reject-host"/, 'Reject stays available');
  const box = V.element('#adopt-matched');
  const adopt = V.element('#adopt-confirm');
  const submit = () => V.element('#host-adopt').onsubmit({ preventDefault() {} });
  submit();
  assert.equal(V.performed.length, 0, 'nothing is adopted before the deliberate comparison');
  box.checked = true;
  box.onchange();
  assert.equal(adopt.disabled, false);
  submit();
  const spec = V.performed.at(-1);
  assert.equal(spec.confirm, 'Confirm computer');
  assert.deepEqual(JSON.parse(JSON.stringify(spec.question)), { action: 'confirm_worker', workerHostId: 'h1' });
  assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['confirmHost', { params: { id: 'h1' }, body: { fingerprint: FP, environment: 'production' } }]);
  assert.equal(spec.subjects.length, 1);
  assert.equal(spec.subjects[0].environment, 'production');
  assert.match(spec.body.text, /<strong>Production<\/strong>/);
  const need = await spec.fallbackNeed();
  assert.equal(need.production, true, 'adopting into production needs a production approval');
  assert.equal(need.required, 'single_use');
});

test('an unassigned request is adopted only into a chosen environment, named in the approval', () => {
  const V = hostsConsole('admin');
  V.current.data = { hosts: [pendingHost({ enrollmentMethod: 'adoption', environment: '', unassigned: true })] };
  assert.match(listOf(V, V.current.data.hosts), />Unknown network</);
  assert.match(pageOf(V, V.current.data.hosts[0]), /Asked without a code, from an unknown network/);
  V.handlers.get('adopt-host')({ dataset: { id: 'h1' } });
  assert.match(V.root.markup, /<select id="adopt-environment" required/);
  assert.match(V.root.markup, /<option value="" selected>Choose an environment/, 'no environment is preselected');
  assert.match(V.root.markup, /Your network settings do not change/);
  assert.match(V.root.markup, /ABAB ABAB ABAB ABAB/, 'the match code is derived from the key when the server sends none');
  const box = V.element('#adopt-matched');
  const select = V.element('#adopt-environment');
  const adopt = V.element('#adopt-confirm');
  box.checked = true;
  box.onchange();
  assert.equal(adopt.disabled, true, 'an environment has to be chosen');
  V.element('#host-adopt').onsubmit({ preventDefault() {} });
  assert.equal(V.performed.length, 0);
  select.value = 'lab';
  select.onchange();
  assert.equal(adopt.disabled, false);
  V.element('#host-adopt').onsubmit({ preventDefault() {} });
  const spec = V.performed.at(-1);
  assert.deepEqual(JSON.parse(JSON.stringify(spec.question)), { action: 'confirm_worker', workerHostId: 'h1', adoptionEnvironment: 'lab' });
  assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['confirmHost', { params: { id: 'h1' }, body: { fingerprint: FP, environment: 'lab' } }]);
  assert.deepEqual(JSON.parse(JSON.stringify(spec.subjects.map((s) => [s.type, s.id]))), [['worker_host', 'h1'], ['adoption_environment', 'lab']]);
});

test('a request without a recognized environment that is not unassigned cannot be adopted', () => {
  const V = hostsConsole('admin');
  V.current.data = { hosts: [pendingHost({ enrollmentMethod: 'adoption', environment: '' })] };
  V.handlers.get('adopt-host')({ dataset: { id: 'h1' } });
  assert.equal(V.root.markup, '');
  assert.match(V.toasts.at(-1), /Refresh this page/);
  assert.equal(V.performed.length, 0);
});

test('with unassigned adoption switched off, an unassigned request can only be rejected', () => {
  const V = hostsConsole('admin');
  const host = pendingHost({ enrollmentMethod: 'adoption', environment: '', unassigned: true, unassignedAdoptionDisabled: true });
  V.current.data = { hosts: [host] };
  for (const page of [listOf(V, [host]), pageOf(V, host)]) {
    assert.doesNotMatch(page, /data-action="adopt-host"|Compare and confirm/);
  }
  assert.match(pageOf(V, host), /Needs a code: requests without one are off/);
  assert.match(pageOf(V, host), /data-action="reject-host"/);
  V.handlers.get('adopt-host')({ dataset: { id: 'h1' } });
  assert.equal(V.root.markup, '');
});

test('normal and bulk confirmation send only the fingerprint and keep the stored environment', () => {
  for (const fields of [{}, { enrollmentMethod: 'bulk', bulkCodeName: 'Vienna rollout' }]) {
    const V = hostsConsole('admin');
    V.current.data = { hosts: [pendingHost(fields)] };
    V.handlers.get('adopt-host')({ dataset: { id: 'h1' } });
    assert.equal(V.root.markup, '', 'Adopt is only for adoption requests');
    V.handlers.get('review-host')({ dataset: { id: 'h1' } });
    assert.doesNotMatch(V.root.markup, /adopt-environment/);
    if (fields.bulkCodeName) assert.match(V.root.markup, /Code Vienna rollout/);
    V.element('#review-fingerprint').value = FP;
    V.element('#review-fingerprint').oninput();
    V.element('#host-review').onsubmit({ preventDefault() {} });
    const spec = V.performed.at(-1);
    assert.equal(spec.confirm, 'Confirm computer');
    assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['confirmHost', { params: { id: 'h1' }, body: { fingerprint: FP } }]);
    assert.equal(spec.subjects[0].environment, 'staging');
  }
  const V = hostsConsole('admin');
  V.current.data = { hosts: [pendingHost({ enrollmentMethod: 'adoption' })] };
  V.handlers.get('review-host')({ dataset: { id: 'h1' } });
  assert.equal(V.root.markup, '', 'an adoption request is never confirmed without choosing its environment');
});

test('a compared computer is confirmed from its own dialog, and a refusal stays in it', async () => {
  for (const [method, open, form, confirm, line, ready] of [
    ['adoption', 'adopt-host', '#host-adopt', '#adopt-confirm', '#adopt-error', (V) => { V.element('#adopt-matched').checked = true; }],
    ['', 'review-host', '#host-review', '#host-confirm', '#host-match', (V) => { V.element('#review-fingerprint').value = FP; }]]) {
    const V = hostsConsole('admin');
    V.forms.plain = (text) => text;
    let result = Promise.resolve();
    V.approvals.perform = (spec) => { V.performed.push(spec); return result; };
    V.current.data = { hosts: [pendingHost({ enrollmentMethod: method })] };
    V.handlers.get(open)({ dataset: { id: 'h1' } });
    assert.match(V.root.markup, />Confirm computer<\/button>/);
    ready(V);
    V.element(confirm).textContent = 'Confirm computer';
    const send = async () => { V.element(form).onsubmit({ preventDefault() {} }); await new Promise(setImmediate); };
    await send();
    assert.equal(V.performed.length, 1);
    assert.equal(V.performed[0].silentWhenFree && V.performed[0].fromDialog, true, 'nothing is asked twice');
    assert.equal(V.element(confirm).disabled, true, 'it is sent once');
    V.element(confirm).textContent = 'Confirm computer';
    result = Promise.reject(Object.assign(new Error('The request was replaced.'), { status: 409 }));
    await send();
    assert.match(V.element(line).textContent, /^app01\.example\.test was not confirmed\. The request was replaced\. Close this dialog and refresh Agents/);
    assert.equal(V.element(confirm).disabled, false);
    assert.equal(V.element(confirm).textContent, 'Confirm computer');
    result = Promise.reject(Object.assign(new Error('Failed to fetch'), { unreachable: true }));
    await send();
    assert.match(V.element(line).textContent, /^No answer came, so it may have worked\./);
  }
});

test('the page of a computer says how it asked to join', () => {
  const V = hostsConsole('admin');
  const page = pageOf(V, pendingHost({ enrollmentMethod: 'adoption' }));
  assert.match(page, /data-action="adopt-host" data-id="h1"/);
  assert.match(page, /Asked without a code/);
  assert.match(page, /Determined by the computer’s source address/);
  const active = pageOf(V, pendingHost({ state: 'active', mode: 'inspect', enrollmentMethod: 'adoption' }));
  assert.match(active, /Confirmed without a code/);
  assert.doesNotMatch(active, /adopt-host|Asked without a code/);
});

const ROOT = 'c'.repeat(64);
const WINDOWS = { platform: 'windows-amd64', binary_sha256: 'a'.repeat(64), setup_sha256: 'f'.repeat(64), version: '1.2.3' };
const LINUX = { platform: 'linux-amd64', binary_sha256: 'b'.repeat(64), version: '1.2.3' };
const SETUP = `VERNIMP-Setup_worker.lab.test_9443_${ROOT.slice(0, 16)}.exe`;
/** The dialog that installs an agent: its parts in one text. `computer` is the page of a computer it was opened from. */
async function setupDialog(data = {}, { computer, V = hostsConsole('admin') } = {}) {
  const offered = { hosts: [], packages: [WINDOWS, LINUX], linuxSetup: { 'worker.lab.test': 'd'.repeat(64) }, setupFiles: { 'worker.lab.test': SETUP }, workerPort: '9443', workerNames: ['worker.lab.test'], rootSha256: ROOT, ...data };
  V.current.data = computer ? { ...offered, host: computer } : offered;
  await V.handlers.get('agent-downloads')(computer && { dataset: { id: computer.id } });
  return { V, steps: V.element('#setup-steps').markup, all: [V.root.markup, ...['steps', 'trouble', 'more'].map((part) => V.element(`#setup-${part}`).markup)].join('\n') };
}

test('Windows: one download that knows the server, for each kind of address', async () => {
  for (const [name, origin, query] of [['worker.lab.test', 'https://worker.lab.test:9443', 'worker.lab.test'], ['192.0.2.10', 'https://192.0.2.10:9443', '192.0.2.10'],
    ['2001:db8::10', 'https://[2001:db8::10]:9443', '2001%3Adb8%3A%3A10']]) {
    // The name comes from the server: TestSetupNamesItsServer.
    const { steps } = await setupDialog({ workerNames: [name], setupFiles: { other: 'no.exe', [name]: 'VERNIMP-Setup_as-the-server-says.exe' } });
    assert.ok(steps.includes(`<dd>${origin}</dd>`), origin);
    assert.ok(steps.includes(`href="/api/v1/agent-packages/windows-amd64?format=setup&amp;workerName=${query}"`), steps);
    assert.equal(steps.match(/<a [^>]*download/g).length, 1, 'one file');
    assert.match(steps, /Keep the name of the file\..*>VERNIMP-Setup_as-the-server-says\.exe</s);
    assert.ok(steps.includes(ROOT));
    assert.match(steps, /proves that the computer joins this server and no other/);
    assert.match(steps, /Ask to join/);
    assert.doesNotMatch(steps.replace(/<\/?code[^>]*>|Source code/g, ''), /code/i, 'no word about codes where none is needed');
  }
  // Without an address or a port there is nothing to download, only what is missing.
  const nameless = (await setupDialog({ workerNames: [] })).all;
  assert.match(nameless, /names no address that agents can use/);
  // The server names no address either while it has no port, so the port is said first.
  const closed = await setupDialog({ workerPort: '', workerNames: [] });
  assert.match(closed.steps, /no port is set for them\.<[^]*data-action="agent-port"/);
  assert.doesNotMatch(closed.all, /names no address/);
  const operator = await setupDialog({ workerPort: '', workerNames: [] }, { V: Object.assign(hostsConsole('admin'), { serverSettings: { allowed: () => false } }) });
  assert.match(operator.steps, /Ask a platform administrator to turn it on\./);
  assert.doesNotMatch(operator.steps, /agent-port/);
  for (const all of [nameless, closed.all, operator.all]) assert.doesNotMatch(all, /<a [^>]*download/);
  assert.match((await setupDialog({ packages: [] })).all, /no agent for Windows/);
});

test('an address that is too long for a file name is typed or copied', async () => {
  const name = `${`${'a'.repeat(60)}.`.repeat(4)}test`, origin = `https://${name}:9443`;
  const { steps, all } = await setupDialog({ workerNames: [name], setupFiles: { [name]: 'VERNIMP-Setup-Manual.exe' } });
  assert.ok(steps.includes('<code class="break">VERNIMP-Setup-Manual.exe</code>'), steps);
  assert.doesNotMatch(all, /VERNIMP-Setup_|Keep the name of the file/);
  assert.match(steps, /too long for the name of a file\. Setup asks for/);
  for (const value of [origin, ROOT]) assert.ok(steps.includes(`<pre class="update-command">${value}</pre>`), `${value} to copy`);
  assert.ok(all.includes(`<pre class="update-command">VERNIMP-Setup-Manual.exe /S /SERVER=${origin} /ROOTSHA256=${ROOT}</pre>`), all);
  // Setup itself knows whether the agent runs, so only it says what to do about another root.
  assert.match(all, /trusts another root certificate, setup changes nothing and says what to do\./);
  // The same file updates the agent on a computer: it asks for the server first.
  const update = (await setupDialog({ workerNames: [name], setupFiles: { [name]: 'VERNIMP-Setup-Manual.exe' } }, { computer: pendingHost({ state: 'active' }) })).steps;
  for (const value of [origin, ROOT]) assert.ok(update.includes(`<pre class="update-command">${value}</pre>`), `${value} to copy`);
  assert.match(update, /<a [^>]*format=setup.*Setup asks for these two values\. It updates the agent\. The key of the agent stays\./s);
  assert.doesNotMatch(update, /Ask to join|class="notice"/);
});

test('a build without a setup program for Windows still leads to an agent', async () => {
  const { steps } = await setupDialog({ packages: [{ ...WINDOWS, setup_sha256: undefined }] });
  assert.match(steps, /href="\/api\/v1\/agent-packages\/windows-amd64"/);
  assert.match(steps, /windows-amd64\?format=root"/);
  assert.ok(steps.includes(`.\\Setup-Agent.ps1 -ServerUrl `), steps);
  assert.ok(steps.includes(ROOT));
  assert.match(steps, /data-action="add-host"/);
});


// The Add filter popover builds its options when opened. Inspect the same list the view supplies.
function stateOptions(hosts) {
  const V = hostsConsole();
  let options;
  V.tables.list = (key, items, spec) => {
    if (key === 'agent') options = spec.filters.find((f) => f.id === 'state').options(items);
  };
  listOf(V, hosts);
  return options;
}

test('only an agent that works is green: list, filter and page say what is wrong and what to do', () => {
  const V = hostsConsole('admin');
  const active = pendingHost({ state: 'active', mode: 'deliver', agent_version: '1.1.43', not_after: '2026-11-01T08:00:00Z', last_seen: '2026-10-20T08:00:00Z' });
  const returned = { id: 'a1', state: 'open', condition: 'host_identity_returned', objectId: 'h1', cause: { summary: 'app01.example.test came back.' } };
  const list = (host, alerts = []) => listOf(V, [host], { alerts });
  const mains = (markup) => [...markup.matchAll(/<button[^>]*class="[^"]*primary[^>]*>/g)].map(([b]) => /data-action="([^"]*)"/.exec(b)[1]);
  const answer = (page) => page.slice(page.indexOf('class="answer'), page.indexOf('system-folds'));
  assert.doesNotMatch(pageOf(V, active) + list(active), /reinstate-host/);
  assert.deepEqual([...stateOptions([active])], ['Connected']);
  assert.doesNotMatch(list(active), /is-(?:red|amber)/);
  const cases = [
    [{ trouble: 'returns', identity_ended: true }, 'red', 'Cannot connect', /gets a new identity by itself/, []],
    [{ trouble: 'reinstate', identity_ended: true }, 'red', 'Cannot connect', /compare it and resume it/, ['reinstate-host']],
    [{ trouble: 'setup', identity_ended: true }, 'red', 'Cannot connect', /Run the current setup on the computer\. It updates the agent and keeps its key/, ['agent-downloads']],
    [{ trouble: 'clock', clock_offset_seconds: -7200 }, 'amber', 'Its clock is wrong', /2 hours behind the clock of this server.*Correct the time on the computer/s, []],
    [{ trouble: 'returns', clock_offset_seconds: 259200, identity_ended: true }, 'red', 'Cannot connect', /3 days ahead of the clock of this server.*Correct the time/s, []],
    [{ trouble: 'copied' }, 'amber', 'Its key is used twice', /Two computers use the key.*cannot tell which one is the right one/s, []],
    [{ trouble: 'copied', identity_ended: true }, 'amber', 'Its key is used twice', /Two computers use the key.*cannot tell which one is the right one/s, []],
    [{ agent_version: '', last_seen: '' }, 'grey', 'No contact yet', null, []],
    [{ trouble: 'restore', state: 'suspended' }, 'amber', 'Paused after a restore', /Compare the computer before it gets certificates again/, ['reinstate-host']],
    [{ trouble: 'restore', state: 'suspended', identity_ended: true }, 'amber', 'Paused after a restore', /Compare the computer before it gets certificates again/, ['reinstate-host']],
    [{ trouble: 'silent' }, 'amber', 'Silent', /run and reach the agent address/, []],
  ];
  for (const [fields, level, words, next, main] of cases) {
    const host = { ...active, ...fields };
    const [rows, detail] = [list(host), pageOf(V, host)];
    for (const page of [rows, detail]) assert.match(page, new RegExp(`is-${level}\\b[^]*?${words}`), words);
    assert.ok(stateOptions([host, { ...active, id: 'h9' }]).includes(words), 'the filter knows ' + words);
    assert.doesNotMatch(rows + detail, />Connected</);
    if (!next) continue;
    // The first thing on the page is what is wrong, once, with the one main button.
    assert.match(answer(detail), next);
    assert.deepEqual(mains(answer(detail)), main);
    // The row starts the same step itself. The page is for what has to be read first.
    if (main[0]) assert.match(rows, new RegExp(`<button[^>]*data-action="${main[0]}"[^>]*data-id="h1"`));
    if (host.identity_ended || host.state === 'suspended') {
      assert.doesNotMatch(rows + detail, /inspect-host|data-mode="deliver"|is-green/);
      for (const page of [rows, detail]) assert.match(page, /data-action="host-mode"[^>]*data-mode="inspect"/, 'taking the permission back needs no agent');
    }
  }
  // An agent that cannot get an identity by itself is not helped by comparing it.
  assert.doesNotMatch(pageOf(V, { ...active, trouble: 'setup', identity_ended: true }) + list({ ...active, trouble: 'setup', identity_ended: true }), /reinstate-host/);
  // Somebody has to look at a computer that came back, although it works again.
  assert.match(answer(pageOf(V, active, [returned])), /app01\.example\.test came back\..*switched this computer on again, hide this notice/s);
  assert.doesNotMatch(pageOf(V, active, [{ ...returned, state: 'closed' }]), /came back/);
  for (const [trouble, dialog] of [['reinstate', /ended more than 30 days ago/], ['copied', /Switch the wrong one off first/]]) {
    V.current.data = listData([{ ...active, trouble }]);
    V.handlers.get('reinstate-host')({ dataset: { id: 'h1' } });
    assert.match(V.root.markup, dialog);
  }
});

test('the state filter finds the agents that still trust the old root', () => {
  const host = (fields) => pendingHost({ state: 'active', agent_version: '1.1.43', ...fields });
  const option = 'Not on the root of this tenant yet';
  assert.ok(stateOptions([host({ agent_root_left: 'version' }), host({ id: 'h2' })]).includes(option));
  assert.ok(stateOptions([host({}), host({ id: 'h2', agent_root_left: 'unknown', agent_version: '' })]).includes(option), 'the line of the tenant counts it too');
  assert.ok(!stateOptions([host({}), host({ id: 'h2' })]).includes(option));
});

test('the page says who starts the update that changes the root', () => {
  const V = hostsConsole('admin');
  const page = (fields) => V.views.host.render({ host: pendingHost({ state: 'active', mode: 'deliver', agent_root_left: 'version', agent_update_supported: true, ...fields }),
    alerts: [], connectionProfiles: [], consumers: [], services: [] }).text;
  assert.match(page({ agent_update_policy: 'manual' }), /Agent trusts.*The root of the server.*Manual\. An administrator can start the update under Agent updates/s);
  assert.match(page({ agent_update_policy: 'off' }), /has to change the update policy first/);
  assert.match(page({ agent_update_policy: 'automatic' }), /policy is Automatic/);
  assert.match(page({ agent_update_supported: false }), /Run the current setup on the computer/);
  assert.match(page({ agent_root_left: 'unknown', agent_version: '' }), /Agent trusts.*Not known yet.*has not asked for work yet/s);
  assert.doesNotMatch(page({ agent_root_left: undefined }), /Agent trusts/);
});

test('from the page of a computer the dialog is about this computer and its update', async () => {
  const lost = { state: 'active', trouble: 'setup', identity_ended: true, last_seen: '2026-12-01T08:00:00Z' };
  const windows = await setupDialog({}, { computer: pendingHost(lost) });
  assert.match(windows.all, /Install an agent on app01\.example\.test/);
  assert.match(windows.steps, /It updates the agent\. The key of the agent stays\./);
  assert.doesNotMatch(windows.all, /data-setup-platform|Ask to join|Many computers|Other ways/);
  const linux = await setupDialog({}, { computer: pendingHost({ ...lost, linux: { arch: 'amd64' } }) });
  assert.match(linux.steps, /curl -fsSk https:\/\/worker\.lab\.test:9443\/worker\/v1\/setup\/c{64}/);
  // That page has no list of the packages: the dialog asks the server for it.
  const V = hostsConsole('admin', { answers: { hosts: { hosts: [], worker_port: '9443', worker_names: ['worker.lab.test'], agent_root_sha256: ROOT, agent_packages: [WINDOWS], agent_windows_setup_file: { 'worker.lab.test': SETUP } } } });
  V.current.data = { host: pendingHost(lost) };
  await V.handlers.get('agent-downloads')({ dataset: { id: 'h1' } });
  assert.match(V.element('#setup-steps').markup, /format=setup/);
});

test('nobody but an administrator opens the setup of an agent', async () => {
  for (const [role, sample] of [['viewer', false], ['operator', false], ['admin', true]]) {
    const { V } = await setupDialog({}, { V: hostsConsole(role, { sample }) });
    assert.equal(V.root.markup, '', role);
  }
});


test('a removed host can be deleted for good, a host in use cannot', () => {
  const removed = pendingHost({ state: 'revoked' });
  const V = hostsConsole('admin');
  assert.match(listOf(V, [removed]), /Removed computers[^]*aria-label="More actions for app01\.example\.test"[^]*data-action="delete-host" data-id="h1">Delete permanently…/);
  assert.doesNotMatch(listOf(V, [pendingHost({ state: 'active' }), pendingHost({ id: 'h2', state: 'suspended' })]), /delete-host/);
  assert.match(pageOf(V, removed), /data-action="delete-host"/);
  assert.doesNotMatch(pageOf(V, removed), /revoke-host/);
  assert.doesNotMatch(pageOf(V, pendingHost({ state: 'active', mode: 'inspect' })), /delete-host/);
  assert.doesNotMatch(listOf(hostsConsole('operator'), [removed]), /delete-host/);
  assert.doesNotMatch(listOf(hostsConsole('admin', { sample: true }), [removed]), /delete-host/);

  V.current.data = listData([removed, pendingHost({ id: 'h2', state: 'active' })]);
  V.handlers.get('delete-host')({ dataset: { id: 'h2' } });
  assert.equal(V.performed.length, 0, 'an active computer has to be removed first');
  V.handlers.get('delete-host')({ dataset: { id: 'h1' } });
  const [spec] = V.performed;
  assert.match(spec.heading, /Delete app01\.example\.test permanently/);
  assert.match(spec.body.text, /cannot be undone/);
  assert.match(spec.body.text, /can ask to join again as a new computer/);
  assert.equal(spec.noDefault, true);
  assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['deleteHost', { params: { id: 'h1' } }]);
});

test('only administrators outside sample mode read and see bulk codes', async () => {
  const base = { hosts: { hosts: [] }, alerts: { alerts: [] }, connectionProfiles: { connectionProfiles: [] } };
  for (const [role, sample] of [['viewer', false], ['operator', false], ['scoped', false], ['admin', true]]) {
    const V = hostsConsole(role, { sample, answers: base });
    const data = await V.views.hosts.load();
    assert.ok(!V.calls.some(([name]) => name === 'hostEnrollmentCodes'), `${role}${sample ? ' sample' : ''} must not read bulk codes`);
    assert.doesNotMatch(V.views.agents.render(data).text, /Codes for many computers|agent-codes/);
    V.current.data = { ...data, enrollmentCodes: { items: codes } };
    assert.doesNotMatch(V.views.agents.render(V.current.data).text, /Codes for many computers|agent-codes/);
    V.handlers.get('agent-codes')();
    assert.equal(V.root.markup, '', 'stale data never leaks to another role');
  }
  const V = hostsConsole('admin', { answers: { ...base, hostEnrollmentCodes: { items: codes } } });
  const data = await V.views.hosts.load();
  assert.deepEqual(V.calls.find(([name]) => name === 'hostEnrollmentCodes'), ['hostEnrollmentCodes', undefined]);
  assert.equal(data.enrollmentCodes.items.length, 4);
});

test('the bulk code list shows expiry, no expiry, uses, expired and revoked codes', () => {
  const V = hostsConsole('admin');
  const page = codesOf(V, { items: codes });
  assert.match(listOf(V, [], { enrollmentCodes: { items: codes } }), /2 codes are valid\.[^]*data-action="agent-codes"/);
  assert.match(page, /Codes for many computers/);
  assert.match(page, /No expiry/);
  assert.match(page, /data-action="revoke-enrollment-code" data-id="c1">Revoke…/);
  assert.match(page, /data-action="revoke-enrollment-code" data-id="c2">Revoke…/);
  assert.doesNotMatch(page, /data-id="c3">Revoke|data-id="c4">Revoke/);
  assert.match(page, /Expired/);
  assert.match(page, /Revoked/);
  assert.match(page, /<td[^>]*>3<\/td>/);
  assert.match(page, /data-action="new-enrollment-code"/);
  assert.match(page, /still waits until you confirm its key fingerprint/);
  assert.ok(page.indexOf('Withdrawn') > page.indexOf('Old batch'), 'revoked codes come last');
  const none = codesOf(V, { items: [] });
  assert.match(none, /No codes for many computers/);
  assert.match(none, /data-action="new-enrollment-code"/);
  const failed = codesOf(V, { error: 'The server answered 500.' });
  assert.match(failed, /These codes could not be read\. The server answered 500\./);
});

test('a failed bulk code read does not block the page Agents, but a session end still does', async () => {
  const base = { hosts: { hosts: [] }, alerts: { alerts: [] }, connectionProfiles: { connectionProfiles: [] } };
  const failure = Object.assign(new Error('The server answered 500.'), { status: 500 });
  const V = hostsConsole('admin', { answers: { ...base, hostEnrollmentCodes: failure } });
  assert.deepEqual(JSON.parse(JSON.stringify((await V.views.hosts.load()).enrollmentCodes)), { error: 'The server answered 500.' });
  const ended = Object.assign(new Error('Signed out.'), { status: 401 });
  const W = hostsConsole('admin', { answers: { ...base, hostEnrollmentCodes: ended } });
  await assert.rejects(W.views.hosts.load(), /Signed out/);
});

test('a new bulk code is created with or without an expiry and shown once', async () => {
  const created = { id: 'c9', name: 'Vienna rollout', environment: 'production', createdAt: '2026-12-13T10:00:00Z', uses: 0 };
  let sent;
  const V = hostsConsole('admin', { answers: { createHostEnrollmentCode: (options) => { sent = options; return { ...created, code: 'SECRET-CODE-1' }; } } });
  V.handlers.get('new-enrollment-code')();
  const spec = V.form;
  assert.equal(spec.submit, 'Create code');
  const field = (name) => spec.fields.find((f) => f.name === name);
  assert.equal(field('name').validate('x'.repeat(64)), '');
  assert.match(field('name').validate('x'.repeat(65)), /at most 64/);
  assert.match(field('name').validate('   '), /required/);
  assert.equal(field('lifetime').value, 'expires', 'no expiry is a deliberate choice');
  assert.deepEqual(JSON.parse(JSON.stringify(field('lifetime').options.map((o) => o.value))), ['expires', 'never']);
  assert.equal(field('expiresAt').showWhen({ lifetime: 'never' }), false);
  assert.equal(field('expiresAt').showWhen({ lifetime: 'expires' }), true);
  assert.match(field('expiresAt').validate('2026-12-01T10:00'), /future/);
  assert.equal(field('expiresAt').validate('2027-01-01T10:00'), '');

  await spec.onSubmit({ name: ' Vienna rollout ', environment: 'production', lifetime: 'never' });
  assert.deepEqual(JSON.parse(JSON.stringify(sent.body)), { name: 'Vienna rollout', environment: 'production' });
  await spec.onSubmit({ name: 'Lab batch', environment: 'lab', lifetime: 'expires', expiresAt: '2027-01-01T10:00' });
  assert.equal(sent.body.name, 'Lab batch');
  assert.equal(sent.body.environment, 'lab');
  assert.ok(Number.isFinite(Date.parse(sent.body.expiresAt)) && sent.body.expiresAt.endsWith('Z'), 'RFC 3339 in UTC');

  const result = { ...created, code: 'SECRET-CODE-1' };
  spec.onSuccess(result);
  assert.equal(V.element('#bulk-code').textContent, 'SECRET-CODE-1');
  assert.equal(result.code, '', 'the answer object no longer holds the code');
  assert.doesNotMatch(V.root.markup, /SECRET-CODE-1/, 'the code is never part of the markup');
  assert.match(V.root.markup, /cannot be shown again/);
  assert.match(V.root.markup, /Do not put it in a URL, command line, script or log/);
  assert.match(V.root.markup, /No expiry<small>It works until you revoke it\./);
  assert.match(V.root.markup, /waits for your review/);
  V.dialog.listeners.forEach((fn) => fn());
  assert.equal(V.element('#bulk-code').textContent, '', 'closing discards the code');
  assert.equal(V.root.markup, '');
});

test('a bulk code that arrives after its dialog closed is revoked without revealing it', async () => {
  const V = hostsConsole('admin', { answers: { revokeHostEnrollmentCode: {} } });
  V.handlers.get('new-enrollment-code')();
  V.dialog.open = false;
  const result = { id: 'c9', name: 'Late', environment: 'lab', code: 'SECRET-CODE-2' };
  await V.form.onSuccess(result);
  assert.equal(result.code, '');
  assert.deepEqual(JSON.parse(JSON.stringify(V.calls)), [['revokeHostEnrollmentCode', { params: { id: 'c9' } }]]);
  assert.match(V.toasts.at(-1), /unused code was revoked/);
});

test('if the unused code cannot be revoked the administrator is told how to find it', async () => {
  const V = hostsConsole('admin');
  V.handlers.get('new-enrollment-code')();
  V.dialog.open = false;
  const result = { id: 'c9', name: 'Late', environment: 'lab', code: 'SECRET-CODE-2' };
  await V.form.onSuccess(result);
  assert.equal(result.code, '');
  assert.notEqual(V.element('#bulk-code').textContent, 'SECRET-CODE-2');
  assert.match(V.toasts.at(-1), /Check Codes for many computers and revoke/);
});

test('with requests without a code switched off, rejection stays and offers only code-based installation', async () => {
  const V = hostsConsole('admin', { answers: {
    hosts: { adoptionDisabled: true, hosts: [pendingHost({ enrollmentMethod: 'adoption' })] },
    alerts: { alerts: [] }, connectionProfiles: { connectionProfiles: [] }, hostEnrollmentCodes: { items: [] },
  } });
  const data = await V.views.hosts.load();
  V.current.data = data;
  const page = V.views.agents.render(data).text;
  assert.match(page, /<a class="next" href="#systems\/h1"/);
  assert.doesNotMatch(page, /data-action="adopt-host"|Compare and confirm/);
  await V.handlers.get('agent-downloads')();
  assert.doesNotMatch(V.element('#setup-steps').markup, /Ask to join/);
});

test('creating and revoking bulk codes is for administrators outside sample mode only', () => {
  for (const [role, sample] of [['viewer', false], ['operator', false], ['admin', true]]) {
    const V = hostsConsole(role, { sample });
    V.handlers.get('new-enrollment-code')();
    assert.equal(V.form, undefined, `${role}${sample ? ' sample' : ''} cannot open the form`);
    V.current.data = { enrollmentCodes: { items: codes } };
    V.handlers.get('revoke-enrollment-code')({ dataset: { id: 'c1' } });
    assert.equal(V.performed.length, 0);
  }
});

test('revoking a bulk code confirms by name and sends DELETE for that code only', () => {
  const V = hostsConsole('admin');
  V.current.data = { enrollmentCodes: { items: codes } };
  V.handlers.get('revoke-enrollment-code')({ dataset: { id: 'c4' } });
  assert.equal(V.performed.length, 0, 'a revoked code is not revoked again');
  V.handlers.get('revoke-enrollment-code')({ dataset: { id: 'c1' } });
  const spec = V.performed[0];
  assert.equal(spec.heading, 'Revoke Vienna rollout');
  assert.equal(spec.confirm, 'Revoke code');
  assert.equal(spec.tone, 'danger');
  assert.match(spec.body.text, /cannot be undone/);
  assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['revokeHostEnrollmentCode', { params: { id: 'c1' } }]);
});

test('the API knows the bulk code endpoints', () => {
  const ctx = vm.createContext({ window: {}, crypto: globalThis.crypto });
  vm.runInContext(readFileSync(new URL('../../static/api.js', import.meta.url), 'utf8'), ctx);
  const { ENDPOINTS } = ctx.window.Vernimp.api;
  assert.deepEqual([...ENDPOINTS.deleteHost], ['POST', '/api/v1/hosts/{id}/delete']);
  assert.deepEqual([...ENDPOINTS.hostEnrollmentCodes], ['GET', '/api/v1/hosts/enrollment-codes']);
  assert.deepEqual([...ENDPOINTS.deleteHostEnrollmentCode], ['DELETE', '/api/v1/hosts/enrollment-codes/{id}/record']);
  assert.deepEqual([...ENDPOINTS.createHostEnrollmentCode], ['POST', '/api/v1/hosts/enrollment-codes']);
  assert.deepEqual([...ENDPOINTS.revokeHostEnrollmentCode], ['DELETE', '/api/v1/hosts/enrollment-codes/{id}']);
  assert.deepEqual([...ENDPOINTS.confirmHost], ['POST', '/api/v1/hosts/{id}/confirm']);
});

const devices = [
  { id: 'h-a', hostname: 'app01.example.test', state: 'active' },
  { id: 'h-b', hostname: 'app01.example.test', state: 'pending' },
  { id: 'h-c', hostname: 'app02.example.test', state: 'revoked' },
  { id: 'h-d', hostname: 'app03.example.test', state: 'suspended' },
];
const withDevices = [
  { ...codes[0], devices },
  codes[1], codes[2], codes[3],
];

test('each bulk code lists its devices by host ID with state, links and confirmed or submitted stage', () => {
  const V = hostsConsole('admin');
  const page = codesOf(V, { items: withDevices });
  assert.match(page, /<details class="code-devices"><summary>4 devices<small>1 active, 1 paused, 1 waiting for review<\/small><\/summary>/);
  assert.match(page, /aria-label="Devices that used Vienna rollout"/);
  for (const id of ['h-a', 'h-b', 'h-c', 'h-d']) assert.match(page, new RegExp(`href="#hosts/${id}"`), id + ' links by its ID');
  assert.match(page, /Computer ID h-a/, 'same-named hosts are told apart by ID');
  assert.match(page, /Computer ID h-b/);
  assert.doesNotMatch(page, /Computer ID h-c/, 'a unique name needs no ID');
  assert.match(page, /Submitted · waiting for review/);
  assert.match(page, />Confirmed</);
  assert.match(page, /Confirmed · paused after restore/);
  assert.match(page, /Removed or rejected/);
  assert.match(page, /Waiting for your review/);
  assert.match(page, /<span class="muted">None<\/span>/, 'a code without devices says so');
  assert.doesNotMatch(page, /SECRET|digest/i);
});

test('expired identities and requests are neither active nor waiting for review', () => {
  const V = hostsConsole('admin');
  const code = { ...codes[0], devices: [
    { id: 'expired', hostname: 'old.example.test', state: 'expired' },
    { id: 'timed-out', hostname: 'late.example.test', state: 'request_expired' },
  ] };
  const page = codesOf(V, { items: [code] });
  assert.match(page, /2 devices<\/summary>/);
  assert.match(page, /Identity expired/);
  assert.match(page, /Request expired/);
  assert.doesNotMatch(page, /1 active|1 waiting for review/);
});

test('the page keeps no list of deleted codes, and a host names the code it used', () => {
  const V = hostsConsole('admin');
  const page = codesOf(V, { items: withDevices });
  assert.match(page, /panel-count">4</);
  assert.doesNotMatch(page, /Deleted bulk codes/);
});

test('Revoke stays for usable codes and Delete is offered for every code', () => {
  const V = hostsConsole('admin');
  const page = codesOf(V, { items: withDevices });
  for (const id of ['c1', 'c2']) assert.match(page, new RegExp(`data-action="revoke-enrollment-code" data-id="${id}">Revoke…`));
  for (const id of ['c3', 'c4']) assert.doesNotMatch(page, new RegExp(`data-action="revoke-enrollment-code" data-id="${id}"`));
  for (const id of ['c1', 'c2', 'c3', 'c4']) assert.match(page, new RegExp(`data-action="delete-enrollment-code" data-id="${id}">Delete…`));
  assert.match(page, /Expired/);
  assert.match(page, /Revoked/);
});

test('deleting explains its effects and sends the record DELETE for that code only', () => {
  const V = hostsConsole('admin');
  V.current.data = { enrollmentCodes: { items: withDevices } };
  V.handlers.get('delete-enrollment-code')({ dataset: { id: 'c1' } });
  const active = V.performed[0];
  assert.equal(active.heading, 'Delete Vienna rollout');
  assert.equal(active.confirm, 'Delete code');
  assert.equal(active.tone, 'danger');
  assert.match(active.body.text, /revokes the code now/);
  assert.match(active.body.text, /Created/);
  assert.match(active.body.text, /rejects all pending requests/);
  assert.match(active.body.text, /1 device is waiting for review/);
  assert.match(active.body.text, /Confirmed computers keep their access/);
  assert.match(active.body.text, /Each computer that used this code still shows its name\./);
  assert.match(active.body.text, /cannot be undone/);
  assert.deepEqual(JSON.parse(JSON.stringify(active.request())), ['deleteHostEnrollmentCode', { params: { id: 'c1' } }]);
  for (const id of ['c3', 'c4']) {
    V.handlers.get('delete-enrollment-code')({ dataset: { id } });
    const spec = V.performed.at(-1);
    assert.match(spec.body.text, /already inactive/);
    assert.doesNotMatch(spec.body.text, /still shows its name/, 'no host used it');
    assert.doesNotMatch(spec.body.text, /revokes the code now/);
    assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['deleteHostEnrollmentCode', { params: { id } }]);
  }
});

test('deleting is for administrators outside sample mode only', () => {
  for (const [role, sample] of [['viewer', false], ['operator', false], ['admin', true]]) {
    const V = hostsConsole(role, { sample });
    V.current.data = { enrollmentCodes: { items: withDevices } };
    V.handlers.get('delete-enrollment-code')({ dataset: { id: 'c1' } });
    assert.equal(V.performed.length, 0, `${role}${sample ? ' sample' : ''} cannot delete`);
  }
});

test('the page Agents reads the codes for many computers', async () => {
  const V = hostsConsole('admin', { answers: { hosts: { hosts: [] }, alerts: { alerts: [] }, connectionProfiles: { connectionProfiles: [] },
    hostEnrollmentCodes: { items: withDevices } } });
  const data = await V.views.hosts.load();
  assert.ok(V.calls.some(([name]) => name === 'hostEnrollmentCodes'));
  assert.equal(data.enrollmentCodes.items.length, 4);
});

test('the source of the agent is next to every download', async () => {
  const source = 'https://source.example.test/tree/v1.2.3';
  const link = `href="${source}" target="_blank" rel="noopener noreferrer">Source code of version 1.2.3</a>`;
  for (const packages of [[{ ...WINDOWS, source }], [{ ...WINDOWS, source, setup_sha256: undefined }]]) {
    assert.equal((await setupDialog({ packages })).steps.split(link).length - 1, 1);
  }
  assert.equal((await setupDialog({ packages: [{ ...LINUX, source }] }, { computer: pendingHost({ linux: {}, state: 'active' }) })).steps.split(link).length - 1, 1);
  // A build that does not name its source leads to the page that says so.
  const unnamed = (await setupDialog({ packages: [{ ...WINDOWS, source: 'javascript:alert(1)' }] })).steps;
  assert.doesNotMatch(unnamed, /javascript:|Source code of version/);
  assert.match(unnamed, /href="\.\.\/legal\/" target="_blank" rel="noopener">License and source<\/a>/);
});


test('many computers: one complete line, and a code only in a file', async () => {
  for (const adoptionDisabled of [false, true]) {
    const { all, steps } = await setupDialog({ adoptionDisabled });
    assert.ok(all.includes(`${SETUP} /S /ROOTSHA256=${ROOT}${adoptionDisabled ? ' /CODEFILE=' : '</pre>'}`), all);
    assert.equal(/a code never belongs in the line/.test(all), adoptionDisabled);
    assert.equal(/Create a code…/.test(steps), adoptionDisabled);
    assert.equal(/Ask to join/.test(steps), !adoptionDisabled);
    assert.doesNotMatch(all, /<details[^>]* open/);
  }
});


const linuxHost = (blockers, extra = {}) => ({ id: 'h7', hostname: 'web01.example.test', state: 'active', mode: 'inspect', linux: { arch: 'amd64', units: [], paths: [] },
  observations: { host_id: 'h7', bindings: [], inventory: { job_id: 'j', observed_at: '2026-12-13T08:00:00Z', result: { certificates: [], linux_services: { status: 'read', services: [
    { id: 'nginx', label: 'nginx', unit: 'nginx.service', state: 'running', action: 'reload', config_test: true, check: 'tls', port: 443, uses: [
      { config: '/etc/nginx/conf.d/www.conf', line: 7, layout: 'separate', state: 'read', certificate: '/etc/ssl/www.pem', key: '/etc/ssl/www.key', kind: 'nginx', blockers, ...extra }] }] } } } } });
const hostPage = (V, host) => V.views.host.render({ host, alerts: [], connectionProfiles: [], consumers: [], services: [], known: [] }).text;
const plan = (extra = {}) => ({ service: 'nginx', label: 'nginx', unit: 'nginx.service', certificate: '/etc/ssl/www.pem', key: '/etc/ssl/www.key', directory: '/etc/nginx-tls',
  not_after: '2027-03-01T00:00:00Z', steps: [
    { title: 'Change it', text: 'Changes <b>one</b> file.', lines: [{ file: '/etc/nginx/a b.conf', line: 7, current: '/etc/ssl/www.pem', new: '/etc/nginx-tls/www.pem', written: 'ssl_certificate /etc/nginx-tls/www.pem;' }],
      commands: [{ text: 'Save it.', command: "sudo cp -p -- '/etc/nginx/a b.conf' /root/x" }], undo: { text: 'Put it back.', commands: ['sudo cp -- /root/x /etc/x'] } },
    { title: 'Set up the delivery', text: 'In the console.' }], ...extra });
const steps = async (V, data = {}) => {
  V.root.querySelector = () => null;
  await V.handlers.get('linux-host-steps')({ dataset: { id: 'h7', service: 'nginx', certificate: '/etc/ssl/www.pem', key: '/etc/ssl/www.key', chain: '', ...data } });
  return V.root.markup;
};

test('host steps are offered only where the files have to move or need a conversion', () => {
  const V = hostsConsole('viewer');
  const button = /data-action="linux-host-steps" data-id="h7" data-service="nginx" data-certificate="\/etc\/ssl\/www\.pem" data-key="\/etc\/ssl\/www\.key" data-chain=""/;
  for (const blocker of ['symbolic_link', 'acme_client', 'shared_directory', 'java_keystore']) assert.match(hostPage(V, linuxHost([blocker])), button, blocker);
  for (const blockers of [undefined, ['path_not_allowed', 'unit_not_allowed'], ['no_live_check'], ['container']]) assert.doesNotMatch(hostPage(V, linuxHost(blockers)), /linux-host-steps/);
  assert.doesNotMatch(hostPage(V, linuxHost(['unresolved'], { certificate: undefined })), /linux-host-steps/);
  assert.doesNotMatch(hostPage(hostsConsole('viewer', { sample: true }), linuxHost(['symbolic_link'])), /linux-host-steps/);
});

test('host steps show what changes, exact lines, commands to copy and the way back', async () => {
  const V = hostsConsole('viewer', { answers: { hostServiceSteps: { serviceSteps: [plan({ key: '/etc/ssl/other.key' }), plan()] } } });
  V.copies = [{ dataset: { copy: '0' } }, { dataset: { copy: '1' } }];
  const page = await steps(V);
  assert.deepEqual(V.calls.map(([op, args]) => [op, args.params.id]), [['hostServiceSteps', 'h7']]);
  assert.match(page, /<h2 id="modal-title">Move the certificate files of nginx<\/h2>/);
  assert.match(page, /VERNIMP does not run them/);
  assert.match(page, /<h3>Change it<\/h3><p>Changes &lt;b&gt;one&lt;\/b&gt; file\.<\/p>/);
  assert.match(page, /Line 7/);
  assert.match(page, /ssl_certificate \/etc\/nginx-tls\/www\.pem;/);
  assert.match(page, /<summary>Undo this step<\/summary><p>Put it back\.<\/p>/);
  assert.equal(page.match(/<summary>Undo/g).length, 1);
  assert.equal(page.match(/data-copy=/g).length, 2);
  await V.copies[0].onclick();
  assert.match(V.toasts.at(-1), /Could not copy/);
});

test('host steps say why they are missing', async () => {
  const answer = (serviceSteps) => hostsConsole('viewer', { answers: { hostServiceSteps: serviceSteps instanceof Error ? serviceSteps : { serviceSteps } } });
  const refused = await steps(answer([plan({ steps: [], directory: undefined, unavailable: 'The owner is <unknown>.' })]));
  assert.match(refused, /The owner is &lt;unknown&gt;\./);
  assert.doesNotMatch(refused, /<ol|root administrator/);
  assert.match(await steps(answer([plan({ convert: true })])), /Convert the keystore of nginx/);
  for (const list of [undefined, [], [plan({ certificate: '/etc/ssl/new.pem' })]]) assert.match(await steps(answer(list)), /no longer lists this certificate/);
  assert.match(await steps(answer(new Error('The server is not reachable.'))), /The steps could not be loaded\. The server is not reachable\./);
});

test('a dialog opened in the meantime is not replaced by host steps', async () => {
  const V = hostsConsole('viewer', { answers: { hostServiceSteps: () => { V.dialog.open = false; return { serviceSteps: [plan()] }; } } });
  assert.match(await steps(V), /Loading the steps/);
});
