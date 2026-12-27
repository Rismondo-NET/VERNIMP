// An alert appears once, names its object and has its repair as the button. The repair of a rejected credential
// checks the credential once and continues only the deliveries that were shown.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { systemPage, SYSTEM_SCRIPTS } from './system-fixture.mjs';

const NOW = Date.parse('2026-12-13T10:00:00Z');
const read = (name) => readFileSync(new URL(`../../static/${name}`, import.meta.url), 'utf8');

function consoleFor(role = 'admin') {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {}, name: 'overview' }, api: { isSample: () => false, keyed: () => ({}) },
    actions: { register: (name, run) => handlers.set(name, run) }, handlers,
    app: { session: { user: { role } }, reload: () => {} }, settingsTitle: () => '', confirm: { note: () => '' },
  };
  const localStorage = { getItem: () => null, setItem: () => {} };
  V.secure ??= { href: (id, { place, certificate, consumer } = {}) => `#secure/system/${id}?${new URLSearchParams({ ...(place && { place }), ...(certificate && { certificate }), ...(consumer && { consumer }) })}`.replace(/\?$/, '') };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test' }, URL, URLSearchParams, Intl, localStorage, document: { querySelector: () => null } });
  for (const script of ['ui', 'tables', 'model', 'pieces', 'parts', 'causes', 'causes/generic', 'causes/dns', 'causes/binding', 'approvals', 'views-teams', 'views-settings', 'views-secret-stores',
    'views-certs', ...SYSTEM_SCRIPTS, 'views-replacements', 'views-ops', 'views-overview', 'views-resume', 'repair']) vm.runInContext(read(script + '.js'), ctx);
  V.ui.clock.now = () => NOW;
  V.api.ApiError = class extends Error {};
  return V;
}

const at = '2026-12-13T09:00:00Z';
const evidence = { connectionProfileId: 'con_1', connectionProfile: 'Lab firewall', consumerName: 'Branch gateway' };
const rejected = { code: 'credential_rejected', severity: 'error', evidence, summary: 'Branch gateway rejected the credential of the connection Lab firewall. Nothing calls it until the credential works again.' };
const connectionAlert = { id: 'a_con', state: 'open', severity: 'error', condition: 'credential_rejected', objectType: 'connection_profile', objectId: 'con_1', objectName: 'Lab firewall',
  title: 'Credential rejected', message: '', openedAt: at, updatedAt: at, page: 'consumers/connections/con_1', pageName: 'connection',
  cause: { ...rejected, evidence: { connectionProfileId: 'con_1', connectionProfile: 'Lab firewall' }, summary: 'Lab firewall rejected the stored credential. Nothing calls it until the credential works again.' } };
const deliveryAlert = (id) => ({ id: 'a_' + id, state: 'open', severity: 'error', condition: 'deploy_failed:' + id, objectType: 'consumer', objectId: 'cns_1', objectName: 'Branch gateway',
  title: 'Delivery failed', message: '', openedAt: at, updatedAt: at, page: 'consumers/cns_1', pageName: 'consumer', cause: rejected });
const certificate = (id, name) => ({ id, name, names: [`${id}.example.test`], environment: 'lab', caProfile: 'CA', caProfileId: 'ca', state: 'valid', currentVersion: 1,
  notAfter: '2027-03-01T00:00:00Z', renewalSource: 'fraction', renewalStartsAt: '2027-01-30T00:00:00Z', dnsProfiles: [], totalBindings: 1, verifiedBindings: 1, bindingIds: [] });
const base = { caProfiles: [], dnsProfiles: [], connectionProfiles: [], consumers: [], deployments: [], jobs: [], approvals: [], hosts: [],
  certificates: [certificate('crt_1', 'Branch portal'), certificate('crt_2', 'Branch sign-in')], alerts: [connectionAlert, deliveryAlert('crt_1'), deliveryAlert('crt_2')] };
const count = (text, pattern) => (text.match(pattern) || []).length;

test('expiry uses the reported version summary and date even before delivery', () => {
  const V = consoleFor();
  const summary = 'The newest certificate version was close to expiry.';
  const detail = 'The newest manual certificate version is due to expire.';
  const alert = { ...connectionAlert, condition: 'expiring', objectType: 'certificate', objectId: 'crt_1', message: detail,
    title: 'Certificate expires soon', cause: { code: 'expiring', summary, evidence: { detail, expiresAt: at } } };
  const row = V.alertList([alert]).text;
  assert.ok(row.includes(summary));
  assert.ok(row.includes(V.ui.dateTime(at)));
});

test('one rejected credential is one item on the overview, with its repair and the certificates that wait', () => {
  const certificates = [['crt_1', 'Branch portal'], ['crt_2', 'Branch sign-in']].map(([id, name]) => ({ id, name, endsAt: '2027-03-01T00:00:00Z', failed: true }));
  const row = { id: 'connection_profile:con_1:credential', level: 'red', failed: true, title: 'Credential rejected', summary: connectionAlert.cause.summary, cause: connectionAlert.cause, nextStep: connectionAlert.nextStep, page: connectionAlert.page, pageName: 'connection',
    object: { type: 'connection_profile', id: 'con_1', name: 'Lab firewall' }, certificates, systems: [{ id: 'gw', name: 'Branch gateway' }], firstEnd: '2027-03-01T00:00:00Z', since: null, nextAttemptAt: null, alerts: [{ id: 'a', condition: 'credential_rejected' }], jobs: [] };
  const page = consoleFor().views.overview.render({ certificates: certificates.map((c) => ({ ...c, currentVersion: 1, notAfter: c.endsAt, systems: [], status: { level: 'red', code: 'failed' }, next: { kind: 'repair', at: null } })), incidents: [row], alerts: [], jobs: [], silent: [], count: 1 }).text;
  assert.equal(count(page, /<li class="work-row/g), 1);
  assert.match(page, /<h2 id="panel-needs-attention"[^>]*>1 thing needs you</);
  assert.match(page, /Lab firewall rejects its credential[^]*2 certificates depend on it\./);
  assert.equal(count(page, /class="primary" data-action="open-repair"/g), 1);
});

test('the alert list explains the cause once and lets the deliveries point to it', () => {
  const list = consoleFor().views.alerts.render(base).text;
  assert.equal(count(list, /Nothing calls it until the credential works again/g), 1);
  assert.equal(count(list, /Waits for “Credential rejected: Lab firewall”\./g), 2);
  assert.equal(count(list, /data-action="open-repair"/g), 1);
  // Without the alert of the connection the delivery explains itself.
  const alone = consoleFor().views.alerts.render({ ...base, alerts: [deliveryAlert('crt_1')] }).text;
  assert.match(alone, /Branch gateway rejected the credential of the connection Lab firewall/);
  assert.match(alone, /data-action="open-repair" data-type="connection_profile" data-id="con_1" data-kind="credential" data-name="Lab firewall"/);
});

test('a removed object is named as removed and leads nowhere', () => {
  const gone = { ...deliveryAlert('crt_1'), id: 'gone', state: 'closed', closedAt: at, objectRemoved: true, page: 'consumers/cns_1' };
  const list = consoleFor().views.alerts.render({ ...base, alerts: [gone] }).text;
  assert.match(list, /Branch gateway \(removed\)/);
  assert.doesNotMatch(list, /href="#consumers\/cns_1"/);
});

const delivery = { id: 'dep_1', jobId: 'job_1', versionId: 'ver_2', versionNumber: 2, mode: 'deploy', state: 'needs_attention', stage: 'issued', certificateId: 'crt_1', certificateName: 'Branch portal',
  consumerId: 'cns_1', consumerName: 'Branch gateway', failure: rejected, error: 'step plan: unauthorized: HTTP 401', bindings: [], endpoints: [{ host: 'gw.example.test', port: 443, sni: 'portal.example.test' }], observations: [],
  objectName: '', versions: [], actions: { stop: { allowed: true } }, setupConsumer: { bindings: [] }, issuedAt: at, updatedAt: at };

test('a stopped delivery says its cause once and has the repair as its main button', () => {
  const V = consoleFor();
  const page = V.views.deployment.render(delivery).text;
  assert.equal(count(page, /rejected the credential of the connection Lab firewall/g), 1);
  assert.match(page, /class="primary" data-action="open-repair"/);
  assert.doesNotMatch(page, /data-action="(?:retry-delivery|test-connection)"|delivery-next-step|Every check made|Not checked|Certificate object on the system|No write has started/);
  // Without the right to replace it, the page names who can.
  const operator = consoleFor('operator').views.deployment.render(delivery).text;
  assert.doesNotMatch(operator, /data-action="open-repair"/);
  assert.match(operator, /Ask an administrator to replace the credential/);
});

test('the system shows the problem of its connection first and the repair once', () => {
  const V = consoleFor();
  const adapter = { type: 'sample', display_name: 'Sample', capabilities: {} };
  const profile = { id: 'con_1', adapter: 'sample', name: 'Lab firewall', host: 'gw.example.test', port: 443, environment: 'lab', pins: [], deviceIdentity: 'sample:A', status: 'credential_rejected', statusDetail: 'HTTP 401' };
  const page = systemPage(V, null, { connection: { profile, adapter } });
  assert.equal(count(page, /class="primary"/g), 1);
  assert.match(page, /class="primary" data-action="open-repair" data-type="connection_profile" data-id="con_1" data-kind="credential"/);
  assert.ok(page.indexOf('The system rejected the stored credential') < page.indexOf('How VERNIMP reaches it'));
  assert.match(page, /Technical details[^]*<p class="break">HTTP 401/);
});

// ---- check once, then continue what was shown -------------------------------------------------------------
// lost: the answer to the retry of this delivery never comes, after the server did it (done) or not. silent: nothing answers
// after that. other: another administrator resumed this delivery meanwhile. retired: somebody retired the lost one.
function repairConsole({ need = {}, change = {}, refuse = '', lost = '', done = true, silent = false, other = '', retired = false } = {}) {
  const V = consoleFor();
  const calls = [];
  const stopped = [{ ...delivery, id: 'dep_new', jobId: 'job_new', consumerName: 'Branch gateway' }, { ...delivery, id: 'dep_old', jobId: 'job_old' }];
  let tested = false;
  let down = false;
  let gone = false;
  const running = new Set();
  const unreachable = () => Object.assign(new Error('The VERNIMP server did not answer.'), { unreachable: true });
  V.approvals.need = async ({ jobId }) => ({ required: need[jobId] || 'none' });
  V.api.call = async (name, { params, body } = {}) => {
    if (down) throw unreachable();
    if (name === 'connectionProfiles') return { connectionProfiles: [{ id: 'con_1', stoppedDeliveries: tested ? stopped.filter((d) => !running.has(d.id)) : [] }] };
    if (name === 'deployments') return { deployments: [...stopped, { ...delivery, id: 'done', state: 'succeeded', failure: null }, { ...delivery, id: 'elsewhere', failure: { ...rejected, evidence: { connectionProfileId: 'con_2' } } }] };
    if (name === 'deployment') {
      const d = stopped.find((x) => x.id === params.id);
      if (gone && d.id === lost) return { ...d, state: 'needs_attention', retired: { at: '2026-01-02T03:04:05Z' } };
      if (running.has(d.id)) return { ...d, state: 'pending' };
      return tested ? { ...d, failure: { ...rejected, evidence: { ...evidence, credentialReplaced: true } } } : d;
    }
    if (name === 'consumer') return { id: 'cns_1', name: 'Branch gateway', connectionProfileId: 'con_1', bindings: [{ id: 'bnd_1', certificateId: 'crt_1', label: 'Portal', reviewToken: tested && change.token || 'token' }] };
    calls.push([name, params.id, body]);
    if (name === 'testConnection') { if (refuse) throw Object.assign(new Error(refuse), { cause: { code: 'credential_rejected' } }); tested = true; running.add(other); }
    if (name === 'retryDeployment') {
      if (params.id === lost) {
        if (done) running.add(lost);
        down = silent;
        gone = retired;
        throw unreachable();
      }
      if (running.has(params.id)) throw Object.assign(new Error('the stopped delivery changed. Review the connection again'), { status: 409 });
      running.add(params.id);
    }
    return {};
  };
  return { V, calls };
}

test('a successful check continues the shown deliveries, oldest first, with the destinations that were shown', async () => {
  const { V, calls } = repairConsole();
  const items = await V.resume.waiting('con_1');
  assert.deepEqual(Array.from(items, (i) => i.d.id), ['dep_old', 'dep_new'], 'other connections and finished deliveries are left out');
  assert.match(V.resume.choice(items).text, /id="continue-deliveries" checked[^]*Continue the 2 stopped deliveries after a successful check/);
  const text = await V.resume.checkAndContinue({ id: 'con_1', connection: 'Lab firewall', items });
  assert.equal(text, 'Lab firewall accepted the credential. 2 deliveries continue.');
  assert.deepEqual(JSON.parse(JSON.stringify(calls)), [['testConnection', 'con_1', null],
    ['retryDeployment', 'dep_old', { recoveryConnectionId: 'con_1', reviewedBindings: ['token'] }], ['retryDeployment', 'dep_new', { recoveryConnectionId: 'con_1', reviewedBindings: ['token'] }]]
    .map((c) => c[2] === null ? c.slice(0, 2).concat(null) : c));
});

test('nothing continues after a refused check, without the choice, without an approval or to a changed destination', async () => {
  const refused = repairConsole({ refuse: 'HTTP 401' });
  await assert.rejects(refused.V.resume.checkAndContinue({ id: 'con_1', connection: 'Lab firewall', items: await refused.V.resume.waiting('con_1') }), /HTTP 401/);
  assert.deepEqual(refused.calls.map((c) => c[0]), ['testConnection']);

  const off = repairConsole();
  assert.equal(await off.V.resume.checkAndContinue({ id: 'con_1', connection: 'Lab firewall', items: await off.V.resume.waiting('con_1'), proceed: false }),
    'Lab firewall accepted the credential. 2 deliveries wait for you on the connection.');
  assert.deepEqual(off.calls.map((c) => c[0]), ['testConnection']);

  const approval = repairConsole({ need: { job_new: 'single_use' } });
  const items = await approval.V.resume.waiting('con_1');
  assert.match(approval.V.resume.choice(items).text, /Continue the stopped delivery after[^]*stays stopped\. This delivery needs an approval of its own\./);
  assert.match(await approval.V.resume.checkAndContinue({ id: 'con_1', connection: 'Lab firewall', items }), /1 delivery continues\. 1 delivery waits for you/);
  assert.deepEqual(approval.calls.filter((c) => c[0] === 'retryDeployment').map((c) => c[1]), ['dep_old']);

  const moved = repairConsole({ change: { token: 'another' } });
  assert.match(await moved.V.resume.checkAndContinue({ id: 'con_1', connection: 'Lab firewall', items: await moved.V.resume.waiting('con_1') }), /2 deliveries wait/);
  assert.deepEqual(moved.calls.map((c) => c[0]), ['testConnection']);
});

test('a lost answer is read back, and only what the server lists waits', async () => {
  const run = async (options) => {
    const { V, calls } = repairConsole(options);
    const text = await V.resume.checkAndContinue({ id: 'con_1', connection: 'Lab firewall', items: await V.resume.waiting('con_1') });
    return [text.replace('Lab firewall accepted the credential. ', ''), calls.filter((c) => c[0] === 'retryDeployment').map((c) => c[1])];
  };
  // The server resumed it and only the answer was lost.
  assert.deepEqual(await run({ lost: 'dep_old' }), ['2 deliveries continue.', ['dep_old', 'dep_new']]);
  // It did not arrive: nothing further starts, and the server says that both wait.
  assert.deepEqual(await run({ lost: 'dep_old', done: false }), ['2 deliveries wait for you on the connection.', ['dep_old']]);
  // Nothing answers any more: no number is claimed.
  assert.deepEqual(await run({ lost: 'dep_old', silent: true }),
    ['No answer came for Branch portal to Branch gateway. Open the delivery before trying again. Open the connection to see which deliveries wait.', ['dep_old']]);
  // Somebody retired it meanwhile: it will not run, so it does not count as continuing.
  assert.doesNotMatch((await run({ lost: 'dep_old', done: false, retired: true }))[0], /deliver(y|ies) continue/);
  // Another administrator was faster: that delivery neither continues from here nor waits.
  assert.deepEqual((await run({ other: 'dep_old' }))[0], '1 delivery continues.');
});

test('resuming on the connection treats a lost answer in the same way', async () => {
  const run = async (options) => {
    const { V, calls } = repairConsole(options);
    const nodes = {};
    const node = (selector) => nodes[selector] ||= { focus() {}, querySelector: node };
    const markup = [];
    Object.defineProperty(node('#form-host'), 'innerHTML', { set: (value) => markup.push(value) });
    Object.assign(V.ui, { openEditor: () => ({ isConnected: true, querySelector: node }), focusEditor() {}, closeModal() {} });
    V.actions.context = () => null;
    V.current.data = { profile: { id: 'con_1', name: 'Lab firewall', stoppedDeliveries: ['old', 'new'].map((n) => ({ ...delivery, id: 'dep_' + n, jobId: 'job_' + n })) } };
    await V.api.call('testConnection', { params: { id: 'con_1' } });
    await V.actions.run('resume-credential-deliveries', { dataset: { id: 'con_1' } });
    await node('#resume-all').onclick();
    return [markup.at(-1), calls.filter((c) => c[0] === 'retryDeployment').length];
  };
  const [resumed, both] = await run({ lost: 'dep_old' });
  assert.equal(both, 2);
  assert.doesNotMatch(resumed, /No answer|Not started/);
  const [stopped, one] = await run({ lost: 'dep_old', done: false });
  assert.equal(one, 1);
  assert.match(stopped, /No answer came[^]*Not started\./);
});

test('a silent DNS provider is checked in the repair dialog, and times in sentences are local', () => {
  const V = consoleFor();
  const cause = { code: 'dns_provider_unreachable', severity: 'error', summary: 'DNS provider Branch DNS did not answer.', evidence: { dnsProfileId: 'dns_1', dnsProfile: 'Branch DNS' } };
  assert.match(V.causes.block(cause, {}).text, /DNS provider Branch DNS did not answer\.[^]*What it stopped then continues\.[^]*data-action="open-repair" data-type="dns_profile" data-id="dns_1" data-kind="silent"/);
  assert.match(V.causes.block(cause, { queued: true }).text, /The next attempt also comes by itself\./);
  // Somebody who may not check it is told who can.
  const operator = consoleFor('operator').causes.block(cause, {}).text;
  assert.match(operator, /Ask an administrator/);
  assert.doesNotMatch(operator, /open-repair/);
  assert.doesNotMatch(V.causes.sentence({ code: 'live_stale', summary: 'Last observed at 2026-12-22T23:23:32Z. Check it.', evidence: {} }), /T23:23:32Z/);
});

test('every settings page that a cause names in words exists in the settings menu', () => {
  const menu = read('ui.js') + read('app.js') + read('views-settings.js');
  const files = ['causes.js', ...readdirSync(new URL('../../static/causes/', import.meta.url)).map((f) => 'causes/' + f)];
  let named = 0;
  for (const file of files) for (const [, page] of read(file).matchAll(/Settings(?: →|,) ([A-Z][A-Za-z]+(?: [a-z]+)*)/g)) {
    named += 1;
    const words = page.split(' ');
    assert.ok(words.some((_, n) => menu.includes(`'${words.slice(0, n + 1).join(' ')}'`)), `${file}: Settings → ${page}`);
  }
  assert.ok(named > 0);
});

test('while the cause of a failed order is open, its repair is the main button of the job and the retry is not', () => {
  const V = consoleFor();
  const job = { id: 'job_1', kind: 'issue', state: 'needs_attention', subjectType: 'certificate', subjectId: 'crt_1', createdAt: at, updatedAt: at, steps: [], names: new Map(), error: '' };
  const silent = { code: 'dns_provider_unreachable', severity: 'error', summary: 'DNS provider Branch DNS did not answer.', evidence: { dnsProfile: 'Branch DNS', dnsProfileId: 'dns_1' } };
  const page = V.views.job.render({ ...job, cause: silent }).text;
  assert.equal(count(page, /data-action="open-repair"/g), 1);
  assert.match(page, /class="primary" data-action="open-repair" data-type="dns_profile" data-id="dns_1" data-kind="silent" data-name="Branch DNS" data-job="job_1"/);
  assert.doesNotMatch(page, /data-action="retry-job"/, 'the dialog continues the order');
  // Without a repair elsewhere the retry stays the main button.
  assert.match(V.views.job.render({ ...job, cause: { code: 'dns_provider_write_unknown', severity: 'error', summary: 'Not confirmed.', evidence: {} } }).text,
    /<button[^>]*primary[^>]*data-action="retry-job"|<button[^>]*data-action="retry-job"[^>]*primary/);
});

test('a delivery that runs again says at most that its earlier attempt stopped', () => {
  const { views } = consoleFor();
  const unknown = 'A step may have run or its result is unknown. Open the job and confirm the outcome before taking further action.';
  const actions = { stop: { allowed: false, reason: unknown } };
  const replaced = { ...rejected, summary: 'Branch gateway rejected the previous credential.', evidence: { ...evidence, endpoint: 'gw.example.test:443', credentialReplaced: true, retryRunning: true } };
  for (const [state, failure, words] of [['pending', replaced, 'the system rejected the credential'], ['running', { code: 'device_unreachable', severity: 'error', summary: 'x', evidence: {} }, 'the system could not be reached']]) {
    const page = views.deployment.render({ ...delivery, state, failure, actions }).text;
    assert.match(page, /In progress/);
    assert.equal(count(page, new RegExp(`<p class="muted">The earlier attempt stopped: ${words}\\.</p>`, 'g')), 1);
    assert.doesNotMatch(page, /class="cause |Credential replaced|Retry running|>true<|Next step|A step may have run/);
  }
  // Stopped, somebody can act on an unknown result. A cause that waits by itself stays while the work runs.
  assert.match(views.deployment.render({ ...delivery, actions }).text, /A step may have run/);
  // The next automatic attempt waits: the cause is still about now, and the page says that it goes on by itself.
  const unreachable = { code: 'device_unreachable', severity: 'error', summary: 'Branch gateway did not answer.', evidence: {} };
  const automatic = (job) => views.deployment.render({ ...delivery, state: 'pending', failure: unreachable, actions, job: { id: 'job_d', state: 'queued', ...job } }).text;
  assert.match(automatic({ error: 'no answer' }), /Branch gateway did not answer\..*It is tried again by itself\./s);
  assert.doesNotMatch(automatic({}), /class="cause /);
  const waiting = { code: 'verification_propagation_pending', severity: 'info', summary: 'Waiting for the endpoint.', evidence: { waitingForPropagation: true } };
  assert.match(views.deployment.render({ ...delivery, state: 'running', failure: waiting }).text, /data-cause="verification_propagation_pending"/);
});

test('no cause prints a yes or no of its evidence', () => {
  const { causes } = consoleFor();
  const flags = ['credentialReplaced', 'retryRunning', 'recoveryStopped', 'automaticRollbackHeld', 'canConfirmUploadNotApplied', 'observeOnly', 'graphMessageOmitted', 'waitingForPropagation', 'wildcardOnly', 'somethingNew'];
  for (const value of [true, false]) {
    const facts = Object.fromEntries(flags.map((key) => [key, value]));
    for (const code of [...Object.keys(causes.CODES), 'unheard_of'])
      assert.deepEqual([...causes.facts({ code, summary: '', evidence: { ...facts, deliveryEvidence: facts, readBackEvidence: facts } })], [], code);
  }
});
