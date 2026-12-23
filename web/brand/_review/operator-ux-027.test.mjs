// Operator experience 0.1.27: an LDAPS binding before its first setup, after it, and key-sending dialogs.
// Synthetic data only; nothing is sent anywhere.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const fp = (c) => c.repeat(64);
const SCRIPTS = ['model', 'pieces', 'causes', 'causes/generic', 'causes/binding', 'causes/windows_targets', 'causes/binding_initialization', 'forms', 'confirm', 'first-setup', 'views-certs'];

function consoleFor(role, { hash = '' } = {}) {
  const handlers = new Map();
  const replaced = [];
  const V = {
    views: {}, current: { data: {} },
    api: { isSample: () => false, keyed: () => Object.assign(() => 'key', { forget() {} }), ApiError: class ApiError extends Error {} },
    actions: { register: (key, fn) => handlers.set(key, fn), run: (key, el) => handlers.get(key)?.(el) },
    app: { session: { user: { role } }, reload() {} }, settingsTitle: () => '', handlers,
  };
  const location = { origin: 'https://console.example.test', hash };
  const history = { state: null, replaceState(_s, _t, url) { replaced.push(url); location.hash = url; } };
  const ctx = vm.createContext({ window: { Vernimp: V }, location, URL, URLSearchParams, Intl, history });
  for (const script of ['ui', 'tables', ...SCRIPTS]) vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  V.ui.clock.now = () => Date.parse('2026-12-14T09:00:00Z');
  V.connections = { identitySummary: () => '', panel: () => '' };
  return { V, replaced, location };
}

test('a creation is confirmed once on the destination page, never on a later page or a replay', () => {
  const toast = { hidden: true, dataset: {}, addEventListener() {}, setAttribute() {}, querySelector: () => ({}) };
  const ctx = vm.createContext({
    window: {}, document: { querySelector: (selector) => selector === '#toast' ? toast : null },
    setTimeout() {}, clearTimeout() {},
  });
  for (const script of ['ui', 'forms']) vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  const { forms, ui } = ctx.window.Vernimp;
  forms.created({}, 'Consumer added.');
  ui.routeChanged();
  assert.equal(toast.hidden, false);
  assert.match(toast.className, /toast-success/);
  assert.match(toast.innerHTML, /Consumer added\./);
  ui.routeChanged();
  assert.equal(toast.hidden, true);
  forms.created({ replayed: true }, 'Consumer added.');
  assert.equal(toast.hidden, true);
});

const host = { id: 'wrk_0123456789abcdef', hostname: 'dc01.lab.example.test', state: 'active', mode: 'deliver', connection_profile_id: 'cp', last_seen: '2026-12-14T08:59:00Z' };
const versions = [{ id: 'ver_newest000001', number: 1, fingerprint: fp('c'), notAfter: '2027-06-01T00:00:00Z' }];
const manifest = { type: 'hostagent', capabilities: { async_external_actor: true }, binding_kinds: [{ kind: 'ldaps', initialization: true }, { kind: 'windows_store', certificate_store: true }] };
const endpoints = [{ host: 'dc01.lab.example.test', port: 636 }];

function emptyNtds() {
  const failure = { code: 'binding_ldaps_store_empty' };
  return {
    id: 'bnd_ldaps0000001', kind: 'ldaps', label: 'LDAPS', certificateId: 'crt_dc0000000001', certificateName: 'DC certificate',
    params: { dc_fqdn: 'dc01.lab.example.test' }, versions, endpoints, rollback: { allowed: false, reason: 'No delivery is currently eligible for rollback.' },
    deployment: { id: 'dep_000000000001', consumerId: 'cns_dc0000000001', certificateId: 'crt_dc0000000001', mode: 'deploy', state: 'needs_attention', stage: 'staged',
      versionNumber: 1, versionFingerprint: fp('c'), jobId: 'job_000000000001', failure, error: 'NTDS Personal holds no certificate.',
      bindings: [{ bindingId: 'bnd_ldaps0000001', kind: 'ldaps', state: 'failed' }], endpoints: [] },
  };
}
function verified() {
  const observed = { bindingId: 'bnd_ldaps0000001', host: 'dc01.lab.example.test', port: 636, sni: 'dc01.lab.example.test', servedFingerprint: fp('c'), configuredFingerprint: fp('c'),
    fingerprintMatch: true, chainResult: 'trusted', nameMatch: true, checkedAt: '2026-12-14T08:58:00Z', configuredReadAt: '2026-12-14T08:57:00Z' };
  return {
    id: 'bnd_ldaps0000001', kind: 'ldaps', label: 'LDAPS', certificateId: 'crt_dc0000000001', certificateName: 'DC certificate',
    params: { dc_fqdn: 'dc01.lab.example.test' }, versions, endpoints: [observed], rollback: { allowed: false },
    deployment: { id: 'dep_000000000002', consumerId: 'cns_dc0000000001', certificateId: 'crt_dc0000000001', mode: 'deploy', state: 'succeeded', stage: 'verified',
      versionNumber: 1, versionFingerprint: fp('c'), bindings: [{ bindingId: 'bnd_ldaps0000001', kind: 'ldaps', state: 'verified', verifiable: true }],
      endpoints: [{ ...observed }] },
  };
}
const consumerOf = (b, extra = {}) => ({ id: 'cns_dc0000000001', name: 'DC01', adapter: 'Host agent', adapterType: 'hostagent', environment: 'lab', paused: false,
  capabilities: [], verificationNote: '', connection: 'agent', manifest, worker: host, jobs: [{ id: 'job_000000000001', kind: 'deploy', state: 'needs_attention' }], bindings: [b], ...extra });
const render = (V, c, route = {}) => { V.current.data = c; return V.views.consumer.render(c, route).text; };
const primaries = (text) => [...text.matchAll(/<(?:button|a)[^>]*class="primary"[^>]*>([^<]*)/g)].map((m) => m[1].trim());

test('empty NTDS before the first setup: one instruction, one primary button, no red failure and no impossible actions', () => {
  const { V } = consoleFor('admin');
  const b = emptyNtds();
  const c = consumerOf(b, { attention: 'NTDS Personal holds no certificate.', attentionCause: { code: 'binding_ldaps_store_empty' } });
  const next = V.model.nextStep(b, c, { causeShown: true });
  assert.equal(next.kind, 'setup');
  assert.equal(next.waiting, true);
  const page = render(V, c, { id: c.id, binding: b.id });
  assert.deepEqual(primaries(page), ['Check LDAPS setup…'], 'exactly one primary action');
  assert.equal((page.match(/class="next-step"/g) || []).length, 1, 'one next-step instruction');
  assert.match(page, /NTDS Personal is empty on dc01\.lab\.example\.test\. Check which certificate port 636 serves/);
  assert.doesNotMatch(page, /LDAPS is not set up/);
  assert.doesNotMatch(page, /Review the delivery before choosing rollback/);
  for (const action of ['redeploy', 'rollback', 'preview', 'retry-delivery', 'import']) assert.doesNotMatch(page, new RegExp(`data-action="${action}"`), action);
  assert.doesNotMatch(page, /class="is-failed"/, 'no red failed stage for the expected first-run state');
  assert.match(page, /Waiting for first setup/);
  // The section does not repeat the reason the next step already gave.
  assert.doesNotMatch(page, /The last delivery stopped because NTDS Personal is empty/);
});

test('a real stop on the same binding stays visible with its cause', () => {
  const { V } = consoleFor('admin');
  const b = emptyNtds();
  b.deployment.failure = { code: 'binding_ldaps_selection_uncertain' };
  b.deployment.error = 'The selection could not be read back.';
  const c = consumerOf(b);
  const next = V.model.nextStep(b, c, { causeShown: true });
  assert.equal(next.kind, 'setup');
  assert.equal(next.waiting, false);
  const page = render(V, c, { id: c.id, binding: b.id });
  assert.match(page, /class="is-failed"/, 'a real failure keeps its failed stage');
  assert.match(page, /The selection could not be read back\./);
  assert.deepEqual(primaries(page), ['Check LDAPS setup…']);
});

test('after the server verified the binding live: no setup prompt, and setup/check leave the address', async () => {
  const { V, replaced, location } = consoleFor('admin', { hash: '#consumers/cns_dc0000000001?binding=bnd_ldaps0000001&setup=1&check=job_preflight01' });
  const b = verified();
  assert.equal(V.model.bindingVerified(b), true);
  const c = consumerOf(b, { jobs: [] });
  const page = render(V, c, { id: c.id, binding: b.id, setup: '1', check: 'job_preflight01' });
  assert.doesNotMatch(page, /first-setup-check/);
  assert.doesNotMatch(page, /LDAPS first setup/);
  await Promise.resolve();
  assert.equal(replaced.at(-1), '#consumers/cns_dc0000000001?binding=bnd_ldaps0000001');
  assert.doesNotMatch(location.hash, /setup=|check=/);
});

test('progress outcome: a finished job alone is not called verified', async () => {
  const { V } = consoleFor('admin');
  const flow = { consumerId: 'cns_dc0000000001', bindingId: 'bnd_ldaps0000001', hostName: 'dc01.lab.example.test' };
  V.api.call = async () => consumerOf(emptyNtds());
  assert.equal((await V.firstSetup.liveOutcome(flow)).verified, false);
  V.api.call = async () => consumerOf(verified());
  const ok = await V.firstSetup.liveOutcome(flow);
  assert.equal(ok.verified, true);
  assert.equal(ok.version, 1);
  V.api.call = async () => { throw new Error('unreachable'); };
  assert.equal((await V.firstSetup.liveOutcome(flow)).verified, null);
});

test('unreachable after the write: Check live comes first, Retry second, the raw error is folded', () => {
  const { V } = consoleFor('admin');
  const b = verified();
  const d = b.deployment;
  Object.assign(d, { state: 'needs_attention', stage: 'bound', failure: { code: 'endpoint_not_observable' }, error: 'The endpoint could not be reached.' });
  d.bindings[0].state = 'bound';
  d.endpoints[0] = { ...d.endpoints[0], servedFingerprint: '', fingerprintMatch: null, error: 'dial tcp 192.0.2.10:636: connectex: refused' };
  b.endpoints[0] = { ...d.endpoints[0] };
  const c = consumerOf(b, { jobs: [{ id: 'job_x', kind: 'deploy' }] });
  const next = V.model.nextStep(b, c, { causeShown: true });
  assert.equal(next.kind, 'probe');
  const page = render(V, c, { id: c.id, binding: b.id });
  assert.deepEqual(primaries(page), ['Check live']);
  assert.match(page, /data-action="retry-delivery"/);
  assert.equal((page.match(/data-action="probe-binding"/g) || []).length, 1, 'Check live once');
  assert.match(page, /<details class="system-said"><summary>What the system said<\/summary><p class="error-text">dial tcp/);
});

test('Redeploy and Allow delivery have no default button; Redeploy names the installed version', () => {
  const certs = readFileSync(new URL('../../static/views-certs.js', import.meta.url), 'utf8');
  const hosts = readFileSync(new URL('../../static/views-hosts.js', import.meta.url), 'utf8');
  const approvals = readFileSync(new URL('../../static/approvals.js', import.meta.url), 'utf8');
  assert.match(certs, /confirm: 'Redeploy',\s*noDefault: true,/);
  assert.match(certs, /is already installed here\. Redeploying it installs the same version again; nothing is ordered\./);
  assert.match(hosts, /noDefault: delivering,/);
  assert.match(approvals, /\(spec\.noDefault \|\| spec\.readFirst\) && \['action-submit', 'modal-title'\]\.includes\(target\)/);
});

test('consumer admin zone: Pause is offered once', () => {
  const { V } = consoleFor('admin');
  const c = consumerOf(emptyNtds(), { bindings: [], actions: { remove: { allowed: false, reason: 'Still in use: 2 recorded deliveries. Delivery history keeps the consumer; pause it instead.' } } });
  const page = render(V, c, { id: c.id });
  assert.equal((page.match(/data-action="pause-consumer"/g) || []).length, 1);
});

test('cause facts never show a machine word: known states are said in words, unknown ones are left out', () => {
  const { V } = consoleFor('admin');
  const cause = { code: 'binding_initialize_state_changed', summary: 'A fresh read of the binding no longer shows what the approval names.', severity: 'warning',
    evidence: { approved: 'first_activation', found: 'refused', reason: 'binding_ldaps_candidates_present', other: 'some_internal_state' } };
  const text = V.causes.block(cause, { setupHref: '', inSetup: true }).text.replace(/<[^>]+>/g, ' ');
  assert.doesNotMatch(text, /\b[a-z]+_[a-z_]+\b/, 'no snake_case token is visible');
  assert.match(text, /A first activation/);
  assert.match(text, /Local Computer Personal holds certificates the domain controller could pick/);
  assert.doesNotMatch(text, /Open the binding to check its LDAPS setup/, 'inside the first-setup sheet the person is already at the check');
  // Outside the sheet, without a link to the binding, the sentence still says where to go.
  const outside = V.causes.block(cause, {}).text;
  assert.match(outside, /Open the binding to check its LDAPS setup/);
});

test('a start refused because a first setup already runs is recognised only from that 409', () => {
  const { V } = consoleFor('admin');
  const said = 'job job_0123456789ab is already setting up this binding. Open that job to follow its progress. No second setup was started.';
  assert.equal(V.firstSetup.runningJob(Object.assign(new Error(said), { status: 409 })), 'job_0123456789ab');
  assert.equal(V.firstSetup.runningJob(Object.assign(new Error('Job job_0123456789ab is already setting up this binding.'), { status: 409 })), 'job_0123456789ab');
  assert.equal(V.firstSetup.runningJob(Object.assign(new Error(said), { status: 400 })), '', 'only the conflict');
  assert.equal(V.firstSetup.runningJob(Object.assign(new Error('preflight op_x is older than 1h0m0s'), { status: 409 })), '', 'a stale check is not a running job');
  assert.equal(V.firstSetup.runningJob(null), '');
});
