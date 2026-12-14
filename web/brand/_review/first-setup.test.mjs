// The first setup of one binding (LDAPS) in the console's real page scripts, without a browser:
// where the entry appears and for whom, what each result of the read-only check allows in words,
// that a settled answer is never offered as an automatic loop, and the certificate page's store binding
// before its first delivery. The same flow runs end to end in Edge in first-setup-walk.mjs (through
// console-ux.test.mjs). Simulated: every server answer here is a fixture.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const fp = (c) => c.repeat(64);
const SCRIPTS = ['model', 'pieces', 'causes', 'causes/binding', 'causes/windows_targets', 'causes/binding_initialization', 'forms', 'confirm', 'first-setup'];

function consoleFor(role, scripts = SCRIPTS, { hash = '' } = {}) {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {} },
    api: { isSample: () => false, keyed: () => Object.assign(() => 'key', { forget() {} }), ApiError: class ApiError extends Error {} },
    actions: { register: (key, fn) => handlers.set(key, fn), run: (key, el) => handlers.get(key)?.(el) },
    app: { session: { user: { role } }, reload() {} }, settingsTitle: () => '', handlers,
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test', hash }, URL, URLSearchParams, Intl, history: { replaceState() {} } });
  for (const script of ['ui', ...scripts]) vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  V.ui.clock.now = () => Date.parse('2026-12-14T09:00:00Z');
  return V;
}

const host = { id: 'wrk_0123456789abcdef', hostname: 'dc01.lab.example.test', state: 'active', mode: 'deliver', connection_profile_id: 'cp' };
const versions = [{ id: 'ver_newest000001', number: 3, fingerprint: fp('c'), notAfter: '2027-06-01T00:00:00Z' },
  { id: 'ver_served000001', number: 2, fingerprint: fp('b'), notAfter: '2027-03-01T00:00:00Z' }];
const manifest = (initialization = true) => ({ type: 'hostagent', capabilities: { async_external_actor: true }, binding_kinds: [{ kind: 'ldaps', ...(initialization ? { initialization: true } : {}) }, { kind: 'windows_store', certificate_store: true }] });
const ldaps = (extra = {}) => ({ id: 'bnd_ldaps0000001', kind: 'ldaps', label: 'LDAPS', certificateId: 'crt_dc0000000001', certificateName: 'DC certificate',
  params: { dc_fqdn: 'dc01.lab.example.test' }, versions, endpoints: [{ host: 'dc01.lab.example.test', port: 636 }], deployment: null, ...extra });
const consumer = (b, m = manifest()) => ({ id: 'cns_dc0000000001', name: 'DC01', manifest: m, worker: host, bindings: [b] });
const IDS = /\b(?:wrk|bnd|ver|cns|crt|job|op|dep)_[A-Za-z0-9]{6,}\b/;

test('the first-setup entry appears only where the server says the binding has one, and only while it is needed', () => {
  const V = consoleFor('admin');
  const s = V.firstSetup;
  assert.equal(s.section(consumer(ldaps(), manifest(false)), ldaps()), '', 'no manifest flag: no entry, whatever the kind is called');
  const fresh = s.section(consumer(ldaps()), ldaps()).text;
  assert.match(fresh, /<h3 id="first-setup-title-bnd_ldaps0000001">LDAPS first setup<\/h3>/);
  assert.match(fresh, /data-action="first-setup-check"/);
  assert.match(fresh, /The check only reads\./);
  // A binding that renews normally is left alone: no section, no hold on ordinary delivery.
  const delivered = ldaps({ deployment: { id: 'dep', mode: 'deploy', state: 'succeeded', stage: 'verified', versionNumber: 3, bindings: [{ bindingId: 'bnd_ldaps0000001', state: 'verified', verifiable: true }], endpoints: [] } });
  assert.equal(s.section(consumer(delivered), delivered), '');
  // …unless a person followed a link here, or the last delivery stopped on an empty NTDS store.
  assert.match(s.section(consumer(delivered), delivered, { binding: delivered.id, setup: '1' }).text, /class="primary" data-action="first-setup-check"/);
  const stopped = ldaps({ deployment: { id: 'dep', mode: 'deploy', state: 'needs_attention', versionNumber: 3, bindings: [{ bindingId: 'bnd_ldaps0000001' }], failure: { code: 'binding_ldaps_store_empty' } } });
  assert.match(s.section(consumer(stopped), stopped).text, /The last delivery stopped because NTDS Personal is empty/);
  // The last check can be shown again; nothing is started from the address.
  const again = s.section(consumer(ldaps()), ldaps(), { binding: 'bnd_ldaps0000001', check: 'job_preflight01' }).text;
  assert.match(again, /data-action="first-setup-show"[^>]*data-job="job_preflight01"/);
  assert.equal(s.href('cns_dc0000000001', 'bnd_ldaps0000001'), '#consumers/cns_dc0000000001?binding=bnd_ldaps0000001&setup=1');
});

test('only a global administrator gets the buttons; a team manager or viewer reads who can', () => {
  for (const role of ['scoped', 'operator', 'viewer']) {
    const V = consoleFor(role);
    const text = V.firstSetup.section(consumer(ldaps()), ldaps()).text;
    assert.doesNotMatch(text, /data-action="first-setup/, role);
    assert.match(text, /A global administrator can check the LDAPS setup/, role);
  }
});

const observed = (assessment, facts = {}, extra = {}) => ({ jobId: 'job_preflight01', status: 'observed', observedAt: '2026-12-14T08:58:00Z', superseded: false, stale: false,
  versionId: 'ver_newest000001', assessment: { needsImport: false, localConsent: true, ...assessment },
  facts: { probe: { outcome: 'closed_without_certificate' }, ntds: { state: 'read', count: 0 }, machine: { state: 'read', count: 0 }, consent: true, ...facts }, ...extra });
const offer = (mode, baseline = '') => ({ offer: { preflight: 'op_preflight0001', mode, baseline, target: baseline || fp('c'), versionId: baseline ? 'ver_served000001' : 'ver_newest000001' } });

function decision(V, view) {
  const flow = V.firstSetup.newFlow(consumer(ldaps()), ldaps());
  const d = V.firstSetup.decide(flow, view);
  return { ...d, text: [d.title, d.body?.text || ''].join(' '), primary: d.primary?.label || '', secondary: d.secondary?.label || '' };
}

test('an empty NTDS store with a served leaf reads as adoption, a true first setup as first activation, never mixed up', () => {
  const V = consoleFor('admin');
  const adopt = decision(V, observed({ state: 'adopt_served', baseline: fp('b') },
    { probe: { outcome: 'certificate', fingerprint: fp('b') }, served: { fingerprint: fp('b'), present: true } }, { ...offer('adopt_served', fp('b')), versionId: 'ver_served000001' }));
  assert.match(adopt.text, /already serves version 2 of DC certificate/);
  assert.match(adopt.text, /This is not a first activation\./);
  assert.match(adopt.text, /pins exactly this served certificate in NTDS Personal/);
  assert.match(adopt.text, /Nothing is imported, no key changes/);
  assert.match(adopt.text, /Version 3 is newer\. Adopting does not switch to it/);
  assert.equal(adopt.primary, 'Review adoption…');

  const first = decision(V, observed({ state: 'first_activation', needsImport: true }, {}, offer('first_activation')));
  assert.match(first.text, /this needs a first activation/);
  assert.match(first.text, /There is no earlier LDAPS certificate to keep or to return to\./);
  assert.match(first.text, /imports version 3 with its private key/);
  assert.match(first.text, /LDAPS clients on port 636 see this certificate/);
  assert.doesNotMatch(first.text, /adopt/i);
  assert.equal(first.primary, 'Review first activation…');
  for (const d of [adopt, first]) assert.doesNotMatch(d.text, IDS, 'no raw ID in the primary text');
});

test('without an offer, local consent or a recent check, the result never offers a review', () => {
  const V = consoleFor('admin');
  const noConsent = decision(V, observed({ state: 'adopt_served', baseline: fp('b'), localConsent: false },
    { probe: { outcome: 'certificate', fingerprint: fp('b') }, consent: false }, offer('adopt_served', fp('b'))));
  assert.match(noConsent.text, /Local consent is missing\./);
  assert.equal(noConsent.primary, 'Check again after consent');
  const stale = decision(V, observed({ state: 'first_activation' }, {}, { stale: true }));
  assert.equal(stale.title, 'This check is out of date');
  assert.equal(stale.primary, 'Check again');
  const superseded = decision(V, observed({ state: 'first_activation' }, {}, { superseded: true }));
  assert.match(superseded.text, /Later work on dc01\.lab\.example\.test replaced what this check read/);
  const noOffer = decision(V, observed({ state: 'first_activation' }));
  assert.equal(noOffer.primary, '', 'no offer from the server: nothing to review');
  const rotation = decision(V, observed({ state: 'rotation', baseline: fp('b') }, { probe: { outcome: 'certificate', fingerprint: fp('b') }, ntds: { state: 'read', count: 1 } }));
  assert.match(rotation.text, /no first setup is needed/);
  assert.match(rotation.text, /Ordinary delivery renews this binding/);
  assert.equal(rotation.primary, '');
});

test('a settled refusal names what to change on the host and offers no loop; a transient one may be checked again', () => {
  const V = consoleFor('admin');
  const settled = decision(V, observed({ state: 'refused', reason: 'binding_ldaps_candidates_present', sentence: 'Local Computer Personal holds certificates…' }));
  assert.match(settled.text, /Next step\.<\/strong> Remove from Local Computer Personal/);
  assert.equal(settled.primary, '', 'asking again gets the same answer: no primary Check Again');
  assert.equal(settled.secondary, 'Check again after the change');
  // A timeout concludes nothing: the probe that did not finish is not read as "LDAPS off".
  const unknown = decision(V, observed({ state: 'unknown', reason: 'binding_ldaps_probe_unavailable', sentence: 'The local LDAPS listener did not present a readable certificate.' }, { probe: { outcome: 'unknown' } }));
  assert.match(unknown.text, /That does not mean LDAPS is off/);
  assert.equal(unknown.primary, 'Check again');
  // Port 636 serves another version VERNIMP holds: check with that one, never switch to the chosen one.
  const other = decision(V, observed({ state: 'refused', reason: 'binding_ldaps_served_not_target', sentence: 'The domain controller serves another certificate…' },
    { probe: { outcome: 'certificate', fingerprint: fp('b') } }));
  assert.equal(other.primary, 'Check with version 2 (served now)');
  assert.match(other.text, /Only what is served can be adopted/);
  // …and one it does not hold cannot be adopted from here.
  const foreign = decision(V, observed({ state: 'refused', reason: 'binding_ldaps_served_not_target' }, { probe: { outcome: 'certificate', fingerprint: fp('f') } }));
  assert.equal(foreign.primary, '');
  assert.match(foreign.text, /not a version VERNIMP holds/);
  // An unfinished earlier first setup: open its job, start nothing.
  const pending = decision(V, observed({ state: 'pending', reason: 'binding_ldaps_initialize_pending' }));
  assert.equal(pending.primary, '');
  assert.deepEqual([...pending.link], ['Open jobs', '#jobs']);
  const failed = decision(V, { jobId: 'job_preflight01', status: 'failed', failure: { reason: 'binding_ldaps_store_ambiguous', sentence: 'NTDS Personal contains multiple certificates.' } });
  assert.equal(failed.primary, '');
  assert.equal(failed.secondary, 'Check again after the change');
});

test('what the agent read is told as observations, with the served leaf named by version and no raw ID', () => {
  const V = consoleFor('admin');
  const flow = V.firstSetup.newFlow(consumer(ldaps()), ldaps());
  const facts = V.firstSetup.observedFacts(flow, observed({ state: 'adopt_served' }, { probe: { outcome: 'certificate', fingerprint: fp('b') }, machine: { state: 'read', count: 2, candidates: [{ fingerprint: fp('b') }] } })).text;
  assert.match(facts, /<dt>Port 636<\/dt><dd>Serves a certificate/);
  assert.match(facts, /version 2 of DC certificate/);
  assert.match(facts, /<dt>NTDS Personal<\/dt><dd>Empty<\/dd>/);
  assert.match(facts, /2 certificates, 1 of them selectable for LDAPS/);
  const unknown = V.firstSetup.observedFacts(flow, observed({ state: 'unknown' }, { probe: { outcome: 'unknown' }, ntds: { state: 'unavailable' } })).text;
  assert.match(unknown, /Not determined<small>The local handshake timed out or failed\. Nothing is concluded from that\.<\/small>/);
  assert.match(unknown, /<dt>NTDS Personal<\/dt><dd>Could not be read<\/dd>/);
  assert.doesNotMatch(facts + unknown, IDS);
  assert.equal(V.firstSetup.named(flow, 'worker host wrk_0123456789abcdef only inspects; let it deliver first'), 'Host dc01.lab.example.test only inspects; let it deliver first.');
  assert.doesNotMatch(V.firstSetup.named(flow, 'version ver_newest000001 has expired; binding bnd_ldaps0000001 on op_zzzzzzzzzz'), IDS);
  // An ID without a name is left out, never replaced by a word that reads as a guess.
  assert.equal(V.firstSetup.named(flow, 'preflight job job_zzzzzzzzzzzz of the same binding is newer; review its result instead'),
    'Preflight job of the same binding is newer; review its result instead.');
});

test('every first-setup cause has words; settled ones offer no Retry and lead to the binding’s check', () => {
  const V = consoleFor('admin');
  const codes = ['binding_ldaps_initialize_pending', 'binding_ldaps_initialize_reverted', 'binding_ldaps_initialize_recovery_unproven', 'binding_ldaps_initialize_write_failed',
    'binding_initialize_prestate_changed', 'binding_initialize_target_unusable', 'worker_initialize_consent_required', 'binding_ldaps_machine_store_unavailable',
    'binding_ldaps_served_not_local', 'binding_ldaps_served_key_unusable', 'binding_ldaps_served_not_eligible', 'binding_ldaps_candidates_present', 'binding_ldaps_served_not_target',
    'binding_initialize_kind_unsupported', 'binding_initialize_agent_unsupported', 'binding_initialize_leaf_usage', 'binding_initialize_adopt_other_leaf',
    'binding_initialize_already_selected', 'binding_initialize_state_changed', 'binding_initialize_no_rollback', 'binding_initialize_not_confirmed'];
  for (const code of codes) assert.ok(V.causes.known(code), code);
  for (const code of codes.filter((c) => c !== 'binding_ldaps_initialize_write_failed')) assert.notEqual(V.causes.retryRestriction({ code }), '', code + ' offers no Retry');
  assert.equal(V.causes.retryRestriction({ code: 'binding_ldaps_initialize_write_failed' }), '', 'an unfinished write is retried: the job reads back first');
  const setupHref = '#consumers/cns?binding=bnd&setup=1';
  for (const code of ['binding_initialize_state_changed', 'worker_initialize_consent_required', 'binding_ldaps_store_empty', 'binding_ldaps_selection_uncertain']) {
    const box = V.causes.block({ code, summary: 'Server sentence.', severity: 'warning', evidence: { binding: 'bnd_ldaps0000001', baseline: fp('b') } }, { setupHref }).text;
    assert.match(box, /href="#consumers\/cns\?binding=bnd&amp;setup=1">Check LDAPS setup</, code);
    assert.doesNotMatch(box, /bnd_ldaps0000001/, code + ': the binding ID is not shown');
    assert.doesNotMatch(box, /data-action="retry/, code);
  }
  // Without a known binding the step still says where to go, and nothing is started.
  assert.match(V.causes.CODES.binding_initialize_state_changed.step({}, {}).text, /Open the binding to check its LDAPS setup/);
  const box = V.causes.block({ code: 'binding_initialize_adopt_other_leaf', summary: 'S.', evidence: { baseline: fp('b'), target: fp('c') } }, {}).text;
  assert.match(box, /<dt>Served on port 636<\/dt>/);
  assert.match(box, /<dt>Chosen version<\/dt>/);
  assert.doesNotMatch(box, new RegExp(fp('b')+ '<'), 'fingerprints are shown as fingerprints, not as raw text');
});

test('approvals and jobs name a first setup by its intent, never by the canonical text', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'approvals', 'views-ops']);
  assert.equal(V.approvals.ACTION_WORDS.initialize_binding, 'Set up one binding for the first time');
  const objects = V.approvals.objectsOf({ named: [{ type: 'binding_initialization', id: JSON.stringify({ observation: 'op_x', mode: 'adopt_served', baseline: fp('b'), target: fp('b') }) }] }, [], new Map());
  assert.equal(objects[0].name, 'Adopt the certificate that is served');
  assert.match(V.approvals.objectList(objects).text, /First setup/);
  assert.doesNotMatch(V.approvals.objectList(objects).text, /observation|op_x/);
});

// ---- the certificate page before the first delivery (acceptance findings 1 and 2) --------------------
function certificatePage(role, bindings, { mode = 'inspect', versions: own = [] } = {}) {
  const V = consoleFor(role, ['model', 'pieces', 'causes', 'views-certs'], { hash: '#certificates/cert' });
  V.connections = { identitySummary: () => '' };
  V.monitor = { versionTrust: () => '' };
  V.approvals = { certificatePanel: () => '', awaitingRenewal: () => false, pendingRenewal: () => false };
  V.templates = { certificateTemplateDetail: () => '' };
  const worker = { id: 'h1', hostname: 'app01.unassigned.test', state: 'active', mode, connection_profile_id: 'p' };
  const c = { id: 'web', name: 'app01', adapterType: 'hostagent', capabilities: [], worker, bindings };
  const data = { id: 'cert', name: 'App certificate', names: ['app01.unassigned.test'], dnsProfiles: [], actions: { issue: { allowed: true } },
    currentVersion: own.length ? own[0].number : 0, versions: own, state: own.length ? 'valid' : 'pending', environment: 'lab',
    rows: bindings.map((binding) => ({ binding, consumer: c, next: V.model.nextStep(binding) })) };
  V.current.data = data;
  return V.views.certificate.render(data).text;
}
const store = (deployment = null) => ({ id: 'store', kind: 'windows_store', label: 'Store', certificateId: 'cert', versions: [], deployment, endpoints: [], params: {} });

test('certificate page: a store binding on an inspect-only host before any delivery offers Allow delivery in place and claims no installed key', () => {
  const admin = certificatePage('admin', [store()]);
  assert.match(admin, /<strong>Inspect-only mode\.<\/strong>/, 'the notice is on the certificate page, not only a chip');
  assert.match(admin, /data-action="host-mode" data-id="h1" data-mode="deliver">Allow delivery…<\/button>/);
  assert.doesNotMatch(admin, /Private key installed/);
  assert.match(admin, /Not installed yet · changes no service/);
  assert.match(admin, /Never delivered/);
  assert.equal((admin.match(/id="inspect-only-notice"/g) || []).length, 0, 'no duplicate page ID from the panel');
  const viewer = certificatePage('viewer', [store()]);
  assert.match(viewer, /An administrator must switch app01\.unassigned\.test to delivery mode/);
  assert.doesNotMatch(viewer, /data-action="host-mode"/);
});

test('certificate page: once delivered, the store binding says its key is installed; with the primary button there is no second notice', () => {
  const deployment = { id: 'd', mode: 'deploy', state: 'succeeded', stage: 'bound', versionNumber: 1, bindings: [{ bindingId: 'store', state: 'bound' }], endpoints: [] };
  const page = certificatePage('admin', [{ ...store(deployment), versions: [{ number: 1, fingerprint: fp('a'), notAfter: '2030-01-01T00:00:00Z' }] }],
    { mode: 'deliver', versions: [{ id: 'v1', number: 1, fingerprint: fp('a'), notAfter: '2030-01-01T00:00:00Z', issuedAt: '2026-12-01T00:00:00Z' }] });
  assert.match(page, /Private key installed · no service changed/);
  assert.doesNotMatch(page, /Inspect-only mode/);
  // Version ready, host inspect only: the page's primary action is Allow delivery, so the panel does not repeat it.
  const ready = { number: 1, fingerprint: fp('a'), notAfter: '2030-01-01T00:00:00Z' };
  const held = certificatePage('admin', [{ ...store(), versions: [ready] }], { versions: [{ id: 'v1', ...ready, issuedAt: '2026-12-01T00:00:00Z' }] });
  assert.equal((held.match(/Allow delivery…/g) || []).length, 1, 'one Allow delivery button, in the page header');
});

// ---- consumer removal follows the server's own answer (actions.remove) -------------------------------
function consumerPage(role, extra) {
  const V = consoleFor(role, ['model', 'pieces', 'causes', 'forms', 'views-certs'], { hash: '#consumers/web' });
  V.connections = { identitySummary: () => '', panel: () => '' };
  const c = { id: 'web', name: 'Web server', adapter: 'Host agent', adapterType: 'hostagent', environment: 'staging', paused: false,
    capabilities: [], verificationNote: '', connection: 'agent', bindings: [], manifest: { type: 'hostagent', binding_kinds: [] }, jobs: [], ...extra };
  V.current.data = c;
  return V.views.consumer.render(c).text;
}

test('a stopped delivery has a way out on the consumer and does not prompt for approval', () => {
  const orphan = { retireDeliveryId: 'stopped', actions: { remove: { allowed: false, reason: 'One stopped attempt.' } } };
  const page = consumerPage('admin', orphan);
  assert.match(page, /href="#deployments\/stopped">Review stopped delivery/);
  assert.match(page, /No delivery approval is needed/);
  assert.doesNotMatch(page, /data-action="remove-consumer"|Cannot remove:/);
  assert.doesNotMatch(consumerPage('operator', orphan), /#deployments\/stopped/);
});

test('consumer removal: the server’s answer decides, with its reason and the next step; no guess overrides it', () => {
  const held = consumerPage('admin', { actions: { remove: { allowed: false, reason: 'Still in use: 1 active approval.' } } });
  assert.match(held, /Retire or pause this consumer/);
  // An approval is settled in Approvals; pausing would not free the consumer, so it is not offered as the way out.
  assert.match(held, /Still in use: 1 active approval\. Revoke the approvals that name it on the Approvals page, a standing renewal approval included, or let them expire\./);
  assert.doesNotMatch(held, /Pause scheduling to stop automatic deliveries/);
  assert.match(held, /class="danger" disabled aria-describedby="reason-\d+" data-action="remove-consumer"/);
  assert.match(held, /Cannot remove: Still in use: 1 active approval\./);
  // The server's history reason already names Pause; it is not said twice.
  const history = consumerPage('admin', { actions: { remove: { allowed: false, reason: 'Still in use: 2 recorded deliveries. Delivery history keeps the consumer; pause it instead.' } } });
  assert.match(history, /<p>Still in use: 2 recorded deliveries\. Delivery history keeps the consumer; pause it instead\.<\/p>/);
  assert.doesNotMatch(history, /Pause scheduling to stop/);
  // Bindings: removing them frees it, and pausing stops automatic deliveries meanwhile.
  const bound = consumerPage('admin', { actions: { remove: { allowed: false, reason: 'Still in use: 2 bindings, 1 open job.' } } });
  assert.match(bound, /Remove its bindings first\. To stop automatic deliveries meanwhile, pause scheduling/);
  assert.match(bound, /Let its open jobs finish, or settle them on the Jobs page\./);
  // Allowed by the server: the button is offered, but nothing promises success: the removal checks again.
  const free = consumerPage('admin', { actions: { remove: { allowed: true } } });
  assert.match(free, /Nothing holds Web server now\. Removing checks again: if something holds it by then, nothing is removed/);
  assert.doesNotMatch(free, /so it can be removed/);
  // The server could not tell: removing is the check, offered with the server's words and without a promise.
  for (const reason of ['Whether this consumer can be removed could not be checked. Removing it says what still holds it.',
    'Whether a platform update holds changes could not be checked. Trying it says whether it can go ahead.', 'Still in use. Removing it says what holds it.']) {
    const unchecked = consumerPage('admin', { actions: { remove: { allowed: false, reason } } });
    assert.ok(unchecked.includes(reason + ' If anything still holds Web server, nothing is removed and the reason is shown.'), reason);
    assert.match(unchecked, /<button type="button" class="danger" data-action="remove-consumer" data-id="web">/);
  }
  // A hold of the whole server (a platform update, a restore) says when, and offers neither Pause nor Remove.
  const held2 = consumerPage('admin', { actions: { remove: { allowed: false, reason: 'A platform update holds changes for now. Remove the consumer once the update has finished.' } } });
  assert.match(held2, /<p>A platform update holds changes for now\. Remove the consumer once the update has finished\.<\/p>/);
  assert.match(held2, /class="danger" disabled[^>]*data-action="remove-consumer"/);
  // A request rule of the server configuration: the server's own way out, and no Pause.
  const rule = consumerPage('admin', { actions: { remove: { allowed: false, reason: 'Still in use: 1 preauthorized request rule in request_policy. A server administrator removes the rule from the server configuration.' } } });
  assert.match(rule, /<p>Still in use: 1 preauthorized request rule in request_policy\. A server administrator removes the rule from the server configuration\.<\/p>/);
  assert.match(free, /<button type="button" class="danger" data-action="remove-consumer" data-id="web">/);
  // A viewer still sees no removal, whatever the answer says.
  assert.doesNotMatch(consumerPage('viewer', { actions: { remove: { allowed: true } } }), /remove-consumer/);
});

test('a first setup stopped on a fact of the host keeps the way back to the check on the binding', () => {
  const V = consoleFor('admin');
  const s = V.firstSetup;
  for (const code of ['binding_ldaps_candidates_present', 'binding_ldaps_initialize_return_unproven', 'worker_initialize_consent_required', 'binding_ldaps_served_not_target']) {
    const stopped = ldaps({ deployment: { id: 'dep', mode: 'deploy', state: 'needs_attention', versionNumber: 3, bindings: [{ bindingId: 'bnd_ldaps0000001' }], failure: { code } } });
    const panel = s.section(consumer(stopped), stopped).text;
    assert.match(panel, /data-action="first-setup-check"/, code);
    assert.match(panel, /The last first setup or delivery stopped\. Check the binding again before anything else/, code);
  }
  // A delivery that stopped for another reason is not wrapped in a first setup.
  const other = ldaps({ deployment: { id: 'dep', mode: 'deploy', state: 'needs_attention', versionNumber: 3, bindings: [{ bindingId: 'bnd_ldaps0000001' }], failure: { code: 'endpoint_not_observable' } } });
  assert.equal(s.section(consumer(other), other), '');
});
