// The first setup of one binding (LDAPS) in the console's real page scripts, without a browser:
// where the entry appears and for whom, what each result of the read-only check allows in words,
// that a settled answer is never offered as an automatic loop, and the certificate page's store binding
// before its first delivery. The same flow runs end to end in Edge in first-setup-walk.mjs (through
// console-ldaps.test.mjs). Simulated: every server answer here is a fixture.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const fp = (c) => c.repeat(64);
const SCRIPTS = ['model', 'pieces', 'causes', 'causes/binding', 'causes/windows_targets', 'causes/binding_initialization', 'forms', 'confirm', 'first-setup'];

function consoleFor(role, scripts = SCRIPTS, { hash = '', dialog } = {}) {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {} },
    api: { isSample: () => false, keyed: () => Object.assign(() => 'key', { forget() {} }), ApiError: class ApiError extends Error {} },
    actions: { register: (key, fn) => handlers.set(key, fn), run: (key, el) => handlers.get(key)?.(el) },
    app: { session: { user: { role } }, reload() {} }, settingsTitle: () => '', handlers,
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, document: { querySelector: () => null }, location: { origin: 'https://console.example.test', hash }, URL, URLSearchParams, Intl, history: { replaceState() {} } });
  for (const script of ['ui', 'tables', ...scripts]) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
    if (script === 'ui' && dialog) {
      Object.assign(V.ui, dialog);
      ctx.setTimeout = done => done();
    }
  }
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
const selection = (entry = { fingerprint: fp('b'), has_key: true }) => ({
  probe: { outcome: 'certificate', fingerprint: fp('b') }, ntds: { state: 'read', count: 1, entries: [entry] },
});
const localLeaf = { present: true, fingerprint: fp('f'), has_key: true, key_usable: true, names_dc: true, valid_now: true, usage: 'server_auth', managed: false };

function pinCurrent() {
  const baseline = localLeaf.fingerprint;
  const target = versions[0].fingerprint;
  const preflight = 'op_preflight0001';
  return observed({ state: 'pin_current', baseline }, {
    probe: { outcome: 'certificate', fingerprint: baseline }, served: { ...localLeaf },
    served_names: { friendly_name: 'Directory <server>', common_name: host.hostname, dns_names: [host.hostname], issuer: 'Lab issuer' },
    machine: { state: 'read', count: 2, candidates: [{ fingerprint: fp('a') }, localLeaf] },
    ntds: { state: 'absent', count: 0 }, target: { present: false, fingerprint: target },
  }, { consumerId: consumer(ldaps()).id, bindingId: ldaps().id, hostId: host.id, preflight, target,
    offer: { mode: 'pin_current', baseline, target, versionId: versions[0].id, preflight } });
}

function decision(V, view) {
  const flow = V.firstSetup.newFlow(consumer(ldaps()), ldaps());
  const d = V.firstSetup.decide(flow, view);
  return { ...d, text: [d.title, d.body?.text || ''].join(' '), primary: d.primary?.label || '', secondary: d.secondary?.label || '' };
}

test('the LDAPS role permits selecting the served leaf from the console without local activation', () => {
  const view = pinCurrent();
  view.assessment.localConsent = false;
  view.facts.consent = false;
  view.facts.can_select_served = true;
  const d = decision(consoleFor('admin'), view);
  assert.equal(d.primary, 'Review selection…');
  assert.doesNotMatch(d.text, /INITIALIZE|VERNIMP-Setup|Local consent|Allow for 24 hours/);
  assert.equal(d.delivery, undefined);
});

test('a missing LDAPS role has priority over old setup consent', () => {
  const view = pinCurrent();
  view.facts.can_select_served = false;
  const d = decision(consoleFor('admin'), view);
  assert.match(d.text, /LDAPS delivery permission/);
  assert.doesNotMatch(d.text, /INITIALIZE|Allow for 24 hours/);
  assert.doesNotMatch(d.primary, /Review/);
});

test('preparation clearly separates the served leaf from the intended version and asks for local permission only if missing', () => {
  const V = consoleFor('admin');
  const view = pinCurrent();
  const d = decision(V, view);
  assert.equal(d.primary, 'Review selection…');
  assert.match(d.text, /In use now on port 636.*Directory &lt;server&gt;.*Lab issuer.*For delivery later.*DC certificate · Version 3/s);
  assert.match(d.text, /<details.*Certificate details and fingerprints.*f{64}.*c{64}.*<\/details>/s);
  assert.doesNotMatch(d.text, /MMC|INITIALIZE|Review delivery|adopt|activate|<server>|a{64}/i);
  assert.doesNotMatch(d.text, IDS);
  assert.equal(d.delivery, undefined);
  for (const change of [{ facts: { ...view.facts, consent: false } }, { assessment: { ...view.assessment, localConsent: false } }]) {
    const result = decision(V, { ...view, ...change });
    assert.equal(result.primary, 'Check again after consent');
    assert.match(result.text, /VERNIMP-Setup\.exe.*INITIALIZE.*Allow for 24 hours/s);
    assert.doesNotMatch(result.text, /MMC|PowerShell|Review selection/);
  }
});

test('a preparation needs the exact current check, local key, empty store and distinct offered version', () => {
  const V = consoleFor('admin');
  const view = pinCurrent();
  const bad = [
    { offer: null }, { status: 'failed' }, { stale: true }, { superseded: true }, { hostId: 'other' },
    { bindingId: 'other' }, { consumerId: 'other' }, { target: fp('a') }, { versionId: versions[1].id },
    ...[{ mode: 'first_activation' }, { baseline: fp('a') }, { preflight: 'other' }, { versionId: versions[1].id }, { target: fp('a') }]
      .map(change => ({ offer: { ...view.offer, ...change } })),
    ...[{ needsImport: true }, { baseline: fp('a') }, { state: 'adopt_served' }]
      .map(change => ({ assessment: { ...view.assessment, ...change } })),
    ...[{ ntds: { state: 'unavailable', count: 0 } }, { ntds: { state: 'read', count: 1 } }, { pending: {} },
      { machine: { state: 'unavailable' } }, { target: { fingerprint: fp('a') } }, { probe: { outcome: 'unknown' } },
      ...[{ has_key: false }, { key_usable: false }, { names_dc: false }, { usage: 'any' }, { valid_now: false },
        { present: false }, { fingerprint: fp('a') }].map(change => ({ served: { ...view.facts.served, ...change } }))]
      .map(change => ({ facts: { ...view.facts, ...change } })),
  ];
  for (const change of bad) {
    const d = decision(V, { ...view, ...change });
    assert.doesNotMatch([d.text, d.primary].join(' '), /Review selection|Review delivery|MMC|Review adoption/, JSON.stringify(change));
    assert.equal(d.delivery, undefined);
  }
  for (const role of ['operator', 'scoped', 'viewer']) assert.equal(decision(consoleFor(role), view).primary, '');
});

test('after preparation only a new read of that selection can return to the original delivery', () => {
  const V = consoleFor('admin');
  const prepared = pinCurrent();
  const target = versions[0];
  const deployment = { id: 'dep_sample', jobId: 'job_sample', mode: 'deploy', state: 'needs_attention', versionId: target.id,
    versionNumber: target.number, versionFingerprint: target.fingerprint, failure: { code: 'binding_ldaps_store_empty' } };
  const binding = ldaps({ deployment });
  const c = consumer(binding);
  const flow = { ...V.firstSetup.newFlow(c, binding), prepared: { ...prepared.offer, hostId: host.id, bindingId: binding.id, consumerId: c.id },
    refreshed: { consumer: c, binding }, jobId: 'job_fresh' };
  const baseline = prepared.assessment.baseline;
  const rotation = { ...prepared, offer: undefined, assessment: { state: 'rotation', baseline }, preflight: 'op_new', jobId: flow.jobId,
    facts: { ...prepared.facts, ntds: { state: 'read', count: 1, entries: [{ fingerprint: baseline, has_key: true }] } } };
  assert.match(V.firstSetup.decide(flow, rotation).delivery.text, /data-action="retry-delivery".*data-deployment="dep_sample"/);
  for (const change of [{ preflight: prepared.preflight }, { jobId: 'job_other' }, { hostId: 'other' }, { stale: true }, { superseded: true },
    { status: 'failed' }, { target: fp('d') }, { versionId: versions[1].id }, { facts: selection() }, { facts: { ...rotation.facts, pending: {} } },
    { facts: selection(), assessment: { state: 'rotation', baseline: fp('b') } }, prepared]) {
    const d = V.firstSetup.decide(flow, { ...rotation, ...change });
    assert.ok(!d.delivery && !/Review/.test(d.primary?.label || ''), JSON.stringify(change));
  }
  assert.ok(!V.firstSetup.decide({ ...flow, refreshed: null }, rotation).delivery);
  const newer = { id: 'newer', number: 4, fingerprint: fp('d') };
  const another = ldaps({ deployment, versions: [newer, ...versions] });
  assert.equal(V.firstSetup.newFlow(consumer(another), another).versionId, target.id, 'the waiting version is the default');
  const other = { ...prepared, versionId: versions[1].id, target: versions[1].fingerprint,
    facts: { ...prepared.facts, target: { present: false, fingerprint: versions[1].fingerprint } },
    offer: { ...prepared.offer, versionId: versions[1].id, target: versions[1].fingerprint } };
  assert.equal(V.firstSetup.decide({ ...V.firstSetup.newFlow(c, binding), versionId: other.versionId }, other).primary.label, 'Check version 3');
});

test('a selection job links to its binding, never claims delivery, and cannot be resumed after 24 hours', async () => {
  const V = consoleFor('admin', [...SCRIPTS, 'views-ops']);
  const b = ldaps(), c = consumer(b);
  const job = { id: 'job_setup01', kind: 'initialize_binding', subjectId: b.id, subjectType: 'binding', approvalId: 'apr_one', state: 'succeeded', steps: [] };
  const approval = { id: job.approvalId, action: job.kind, usedBy: job.id, usedAt: '2026-12-13T09:00:00Z',
    objects: [{ type: 'binding', id: b.id }, { type: 'consumer', id: c.id }] };
  V.teamAccess = async () => ({ teams: [] });
  V.api.call = async (name) => ({ job: { ...job }, approvals: { approvals: [approval] }, hosts: { hosts: [host] },
    consumers: { consumers: [c] }, certificates: { certificates: [] }, deployments: { deployments: [] } })[name];
  const show = async () => V.views.job.render(await V.views.job.load({ id: job.id })).text;
  const done = await show();
  assert.match(done, /Select the current LDAPS certificate/);
  assert.match(done, /Check LDAPS again before reviewing delivery/);
  assert.ok(done.includes(V.firstSetup.href(c.id, b.id).replace('&', '&amp;')));
  assert.doesNotMatch(done, /Verified|Delivered|data-action="retry-job"/);
  job.state = 'needs_attention';
  const expired = await show();
  assert.match(expired, /24-hour retry period has ended/);
  assert.doesNotMatch(expired, /data-action="retry-job"/);
  approval.usedAt = '2026-12-13T09:00:01Z';
  assert.match(await show(), /data-action="retry-job"/);
  approval.usedBy = 'different';
  assert.doesNotMatch(await show(), /#consumers\//);
});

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
  const rotation = decision(V, observed({ state: 'rotation', baseline: fp('b') }, selection(),
    { target: fp('c'), consumerId: consumer(ldaps()).id, bindingId: ldaps().id }));
  assert.match(rotation.text, /No first setup is needed/);
  assert.match(rotation.text, /private key/i);
  assert.match(rotation.delivery.text, /data-action="deliver".*data-version="3"/);
  assert.equal(rotation.primary, '');
});

test('only a current selection for this exact delivery can lead back to its review', () => {
  const V = consoleFor('admin');
  const d = { id: 'dep_sample', jobId: 'job_sample', mode: 'deploy', state: 'needs_attention', versionId: versions[0].id,
    versionNumber: 3, versionFingerprint: fp('c'), failure: { code: 'binding_ldaps_store_empty' } };
  const view = observed({ state: 'rotation', baseline: fp('b') }, selection(),
    { consumerId: consumer(ldaps()).id, bindingId: ldaps().id, target: fp('c') });
  const run = (changes, report = {}, context = {}) => {
    const b = ldaps({ deployment: { ...d, ...changes } });
    const flow = V.firstSetup.newFlow({ ...consumer(b), ...context }, b);
    return V.firstSetup.decide(flow, { ...view, ...report }).delivery?.text || '';
  };
  assert.match(run({}), /data-action="retry-delivery".*data-deployment="dep_sample"/);
  for (const change of [{ supersededBy: 'dep_replacement' }, { retired: true }, { state: 'running' }, { versionId: 'different' },
    { versionFingerprint: fp('e') }, { versionNumber: 2 }, { failure: { code: 'binding_previous_mismatch' } },
    { failure: { ...d.failure, evidence: { rollbackCode: 'held' } } }]) assert.equal(run(change), '');
  for (const change of [{ stale: true }, { superseded: true }, { bindingId: 'other' }, { target: fp('f') }, { versionId: 'different' }])
    assert.equal(run({}, change), '');
  assert.equal(run({}, {}, { worker: { ...host, mode: 'inspect' } }), '');
  for (const entry of [{ fingerprint: fp('b'), has_key: false }, { fingerprint: fp('b') },
    { fingerprint: fp('b'), has_key: 'true' }, { fingerprint: fp('a'), has_key: true }])
    assert.equal(run({}, { facts: selection(entry) }), '', 'a retry needs a matching entry and a confirmed key association');
  assert.equal(run({}, { assessment: { state: 'rotation', baseline: fp('a') } }), '');
  assert.equal(run({}, { facts: { ...selection(), ntds: { state: 'read', count: 1 } } }), '');
});

test('a matching fingerprint alone never leads to delivery, even with an older rotation assessment', () => {
  const V = consoleFor('admin');
  const b = ldaps(), flow = V.firstSetup.newFlow(consumer(b), b);
  for (const assessment of [{ state: 'refused', reason: 'binding_ldaps_ntds_key_missing' }, { state: 'rotation', baseline: fp('b') }]) {
    const view = observed(assessment, { ...selection({ fingerprint: fp('b'), has_key: false }),
      served: { ...localLeaf, fingerprint: fp('b') } }, { consumerId: consumer(b).id, bindingId: b.id, target: fp('c') });
    const d = decision(V, view);
    assert.match(d.text, /fingerprint matches/i);
    assert.match(d.text, /private key/i);
    assert.match(d.text, /MMC/);
    assert.match(V.firstSetup.observedFacts(flow, view).text, /NTDS private key<\/dt><dd>Not linked/);
    assert.equal(d.primary, 'Check NTDS selection');
    assert.ok(!d.delivery && !d.link && !d.secondary);
    assert.notEqual(d.tone, 'success');
    assert.doesNotMatch(d.text, /Review delivery|No first setup is needed|Copy only|Import-Pfx|Remove-Item|verified/i);
  }
  assert.match(V.firstSetup.observedFacts(flow, observed({ state: 'rotation' }, selection())).text, /NTDS private key<\/dt><dd>Linked/);
});

test('an unmanaged leaf with an older worker has a lookup using only the actual digest', () => {
  const V = consoleFor('admin');
  const facts = { probe: { outcome: 'certificate', fingerprint: fp('f') }, served: localLeaf,
    machine: { state: 'read', count: 2 }, consent: false };
  const a = { state: 'refused', reason: 'binding_ldaps_served_not_target' };
  const d = decision(V, observed(a, facts));
  assert.equal(d.primary, 'Check NTDS selection');
  assert.match(d.text, /Find the Windows thumbprint/);
  assert.ok(d.text.includes(fp('f')) && !d.text.includes(fp('c')));
  assert.match(d.text, /FriendlyName, Subject, DnsNameList/);
  assert.doesNotMatch(d.text, /Review adoption|Remove-Item|Import-Pfx|Local consent/);
  for (const changed of [{ probe: { outcome: 'unknown' } }, { served: { present: false } }, { ntds: { state: 'read', count: 1 } }])
    assert.doesNotMatch(decision(V, observed(a, { ...facts, ...changed })).text, /Copy only|Find the Windows thumbprint/);
});

test('a missing NTDS store allows scoped MMC guidance and a read-only recheck, an unreadable store does not', async () => {
  const V = consoleFor('admin');
  const b = ldaps(), flow = V.firstSetup.newFlow(consumer(b), b);
  const facts = { probe: { outcome: 'certificate', fingerprint: fp('f') }, served: localLeaf,
    ntds: { state: 'absent', count: 0 }, consent: false, served_names: { windows_thumbprint: 'D'.repeat(40) } };
  const a = { state: 'refused', reason: 'binding_ldaps_served_not_target' };
  const view = observed(a, facts, { versionId: versions[1].id, target: fp('b') });
  const calls = [];
  V.api.call = async (name, { params, body }) => { calls.push([name, params.id, params.bindingId, body.versionId]); return view; };
  const d = V.firstSetup.decide(flow, view);
  assert.match(d.body.text, /NTDS Personal does not exist/);
  assert.match(d.body.text, /Local Computer → Personal/);
  assert.match(d.body.text, /Active Directory Domain Services/);
  assert.match(d.body.text, /Copy only that certificate/);
  assert.match(d.body.text, /NTDS → Personal/);
  assert.match(d.body.text, /key association/);
  assert.ok(d.body.text.includes('D'.repeat(40)));
  assert.doesNotMatch(d.body.text, /Review|Import-Pfx|Remove-Item|adopt|consent|Install|retry/i);
  assert.ok(!d.delivery && !d.link && !d.secondary);
  assert.equal(d.primary.label, 'Check NTDS selection');
  assert.deepEqual(calls, [], 'reading the decision has no side effects');
  await d.primary.run();
  assert.deepEqual(calls, [['bindingPreflight', flow.consumerId, b.id, versions[1].id]]);
  const look = decision(V, observed({ state: 'adopt_served', baseline: fp('f') }, facts, { versionId: '' }));
  assert.equal(look.primary, 'Check NTDS selection');
  assert.doesNotMatch(look.text, /Review adoption|Local consent/);
  for (const change of [{ ntds: { state: 'unavailable', count: 0 } }, { ntds: { state: 'absent', count: 1 } },
    { ntds: { state: 'read', count: 0, entries: [{ fingerprint: fp('f') }] } }, { machine: { state: 'unavailable' } },
    { served: { ...localLeaf, fingerprint: fp('d') } }, { served: { ...localLeaf, has_key: false } },
    { served: { ...localLeaf, key_usable: false } }, { served: { ...localLeaf, names_dc: false } },
    { served: { ...localLeaf, valid_now: false } }, { served: { ...localLeaf, usage: 'any' } }, { pending: { phase: 'written' } }]) {
    const blocked = decision(V, observed(a, { ...facts, ...change }));
    assert.doesNotMatch(blocked.text, /Copy only|Compare fingerprints|NTDS → Personal/);
    assert.ok(!blocked.delivery);
  }
  const unavailable = decision(V, observed({ state: 'unknown', reason: 'binding_ldaps_store_unavailable' },
    { ...facts, ntds: { state: 'unavailable', count: 0 } }));
  assert.equal(unavailable.primary, 'Check again');
  assert.doesNotMatch(unavailable.text, /Copy only|Compare fingerprints|Review delivery/);
});

test('a settled refusal names what to change on the host and offers no loop; a transient one may be checked again', () => {
  const V = consoleFor('admin');
  const settled = decision(V, observed({ state: 'refused', reason: 'binding_ldaps_candidates_present', sentence: 'Local Computer Personal holds certificates…' }));
  assert.match(settled.text, /Next step\.<\/strong> Windows has a certificate it can use/);
  assert.doesNotMatch(settled.text, /Remove from Local Computer Personal/);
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
    'binding_ldaps_ntds_key_missing', 'binding_ldaps_served_not_local', 'binding_ldaps_served_key_unusable', 'binding_ldaps_served_not_eligible', 'binding_ldaps_candidates_present', 'binding_ldaps_served_not_target',
    'binding_initialize_kind_unsupported', 'binding_initialize_agent_unsupported', 'binding_initialize_leaf_usage', 'binding_initialize_adopt_other_leaf',
    'binding_initialize_already_selected', 'binding_initialize_state_changed', 'binding_initialize_no_rollback', 'binding_initialize_not_confirmed'];
  for (const code of codes) assert.ok(V.causes.known(code), code);
  for (const code of codes.filter((c) => c !== 'binding_ldaps_initialize_write_failed')) assert.notEqual(V.causes.retryRestriction({ code }), '', code + ' offers no Retry');
  assert.equal(V.causes.retryRestriction({ code: 'binding_ldaps_initialize_write_failed' }), '', 'an unfinished write is retried: the job reads back first');
  const setupHref = '#consumers/cns?binding=bnd&setup=1';
  for (const code of ['binding_initialize_state_changed', 'worker_initialize_consent_required', 'binding_ldaps_store_empty', 'binding_ldaps_selection_uncertain', 'binding_ldaps_ntds_key_missing']) {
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
  const selection = V.approvals.objectsOf({ named: [{ type: 'binding_initialization', id: JSON.stringify(pinCurrent().offer) }] }, [], new Map());
  assert.equal(selection[0].name, 'Select the current certificate before a separate delivery');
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

test('completed work can leave inventory without deleting history', () => {
  const data = { actions: { archive: { allowed: true }, remove: { allowed: false, reason: 'Recorded delivery' } } };
  const page = consumerPage('admin', data);
  assert.match(page, /data-action="archive-consumer"/);
  assert.match(page, /Delivery history and installed certificates stay in place/);
  assert.doesNotMatch(page, /data-action="remove-consumer"|Cannot remove/);
  assert.doesNotMatch(consumerPage('operator', data), /data-action="archive-consumer"/);
  assert.doesNotMatch(consumerPage('admin', { ...data, systemManaged: true }), /data-action="archive-consumer"/);
});

function setupReview(canCheck = true, mode = 'deliver') {
  const V = consoleFor('admin', [...SCRIPTS, 'views-certs', 'views-ops']);
  const b = ldaps({ reviewToken: fp('d') });
  const c = { ...consumer(b), environment: 'lab', adapterType: 'hostagent', capabilities: [],
    worker: { ...host, mode, supportsBindingInitialization: canCheck } };
  V.connections = { identitySummary: () => '', panel: () => '' };
  V.monitor = { versionTrust: () => '' };
  V.templates = { certificateTemplateDetail: () => '' };
  V.approvals = { certificatePanel: () => '' };
  V.current.data = c;
  return { V, b, c };
}

test('LDAPS offers the read first on an inspect-only host and preserves ordinary delivery on older agents', () => {
  const { V, b, c } = setupReview(true, 'inspect');
  const certificate = { id: b.certificateId, name: b.certificateName, currentVersion: 3, versions, names: [host.hostname],
    rows: [{ binding: b, consumer: c, next: V.model.nextStep(b, c) }], state: 'valid', actions: {}, dnsProfiles: [], environment: 'lab' };
  const page = V.views.certificate.render(certificate).text;
  assert.match(page, /data-action="first-setup-check"/);
  assert.doesNotMatch(page, /data-action="host-mode"/);
  c.worker = { ...host, supportsBindingInitialization: false, windows_payload_version: '1.1.30' };
  assert.equal(V.model.nextStep(b, c).kind, 'deliver');
  const older = V.views.consumer.render(c, { id: c.id, binding: b.id }).text;
  assert.match(older, /Update the Windows agent/);
  assert.match(older, /data-action="preview"/);
  assert.match(older, /data-action="deliver"/);
  assert.doesNotMatch(older, /data-action="first-setup-check"/);
});

test('a live check supplied by the target is distinct from a service without a probe', async () => {
  const { V, b, c } = setupReview();
  Object.assign(b, { verification: 'probe', endpoints: [] });
  let spec;
  V.approvals.perform = (v) => { spec = v; };
  const button = { dataset: { consumer: c.id, binding: b.id, version: '3' } };
  V.actions.run('deliver', button);
  assert.match(spec.body.text, /checks the endpoints live/);
  assert.match(spec.body.text, /dc01.lab.example.test:636/);
  assert.doesNotMatch(spec.body.text, /no live|Readback only/i);
  V.api.call = async (op) => op === 'policy' ? {} : { changes: [], notes: [], objectName: 'planned' };
  const details = await spec.details();
  assert.match(details.text, /Checked afterwards<.*dc01.lab.example.test:636/s);
  assert.doesNotMatch(details.text, /this place names no endpoint/);
  Object.assign(b, { kind: 'rds_role', label: 'Remote Desktop deployment role', verification: 'none', params: { role: 'RDPublishing' } });
  V.actions.run('deliver', button);
  assert.match(spec.body.text, /RDPublishing/);
  assert.match(spec.body.text, /no live check configured/);
  assert.doesNotMatch(spec.body.text, /LocalMachine/);
});

test('new checks use the new plan and a mixed delivery describes all services', async () => {
  const { V, b, c } = setupReview();
  c.manifest.binding_kinds.push({ kind: 'service', endpoint_from_target: true });
  Object.assign(b, { kind: 'service', label: 'Management', params: {}, verification: 'probe', endpoints: [{ host: 'old.example.test', port: 444 }] });
  let spec;
  V.approvals.perform = (v) => { spec = v; };
  V.api.call = async (op) => op === 'policy' ? {} : { changes: [], notes: [], objectName: 'planned' };
  const button = { dataset: { consumer: c.id, binding: b.id, version: '3' } };
  V.actions.run('deliver', button);
  for (const html of [spec.body.text, (await spec.details()).text]) {
    assert.match(html, /target supplies the address/);
    assert.doesNotMatch(html, /old.example.test/);
  }
  c.bindings.push(ldaps({ id: 'dc', verification: 'probe', endpoints: [] }));
  Object.assign(b, { kind: 'windows_store', label: 'Windows Certificate Store', verification: 'none', endpoints: [] });
  V.actions.run('deliver', button);
  assert.match(spec.body.text, /Windows Certificate Store/);
  assert.match(spec.body.text, /dc01.lab.example.test:636/);
  assert.doesNotMatch(spec.body.text, /No service is changed/);
});

test('resuming a stopped LDAPS delivery names every current destination before a plan exists', async () => {
  const { V, b, c } = setupReview();
  const d = b.deployment = { id: 'dep_sample', jobId: 'job_sample', mode: 'deploy', state: 'needs_attention', stage: 'issued',
    consumerId: c.id, consumerName: c.name, certificateId: b.certificateId, certificateName: b.certificateName,
    versionNumber: 3, versionId: versions[0].id, versionFingerprint: versions[0].fingerprint,
    failure: { code: 'binding_ldaps_store_empty' }, bindings: [], endpoints: [] };
  Object.assign(b, { verification: 'probe', endpoints: [] });
  const extra = { ...b, id: 'other', reviewToken: fp('e'), kind: 'iis', params: { site: 'Payroll' }, label: 'Payroll <HTTPS>', endpoints: [{ host: 'web.example.test', port: 443 }] };
  const role = (name, token) => ({ ...b, id: name, kind: 'rds_role', label: 'Remote Desktop deployment role: RDWebAccess, RDRedirector, or RDPublishing',
    params: { role: name }, verification: 'none', reviewToken: fp(token) });
  let live = { ...c, bindings: [b, extra, role('RDWebAccess', '1'), role('RDPublishing', '2'), { ...extra, id: 'unrelated', certificateId: 'other', label: 'Different certificate' }] };
  V.api.call = async (name, { params }) => { assert.equal(name, 'consumer'); assert.equal(params.id, c.id); return live; };
  let spec;
  V.approvals.perform = (request) => { spec = request; };
  const trigger = { dataset: { consumer: c.id, binding: b.id, deployment: d.id, version: '3', checked: 'rotation' } };
  await V.actions.run('retry-delivery', trigger);
  assert.match(spec.body.text, /LDAPS/);
  assert.match(spec.body.text, /dc01.lab.example.test:636/);
  assert.doesNotMatch(spec.body.text, /No live endpoint/);
  assert.match(spec.body.text, /<strong>RDWebAccess<.strong>/);
  assert.match(spec.body.text, /<strong>RDPublishing<.strong>/);
  assert.match(spec.body.text, /All 4 bindings are included/);
  assert.match(spec.body.text, /Payroll &lt;HTTPS&gt;/);
  assert.match(spec.body.text, /web.example.test:443/);
  assert.doesNotMatch(spec.body.text, /Different certificate/);
  assert.equal(spec.question.jobId, d.jobId);
  assert.equal(spec.request()[0], 'retryDeployment');
  live.bindings.push({ ...extra, id: 'after-review', reviewToken: fp('f') });
  assert.deepEqual([...spec.request()[1].body.reviewedBindings], [fp('d'), fp('e'), fp('1'), fp('2')]);
  spec = null;
  live = { ...live, bindings: [extra] };
  await V.actions.run('retry-delivery', trigger);
  assert.equal(spec, null, 'a removed binding cannot be resumed from stale data');
});

function heldReview(capable, code) {
  const { V, b, c } = setupReview(capable, capable ? 'deliver' : 'inspect');
  const d = b.deployment = { id: 'dep_sample', jobId: 'job_sample', mode: 'deploy', state: 'needs_attention', stage: 'issued',
    consumerId: c.id, consumerName: c.name, certificateId: b.certificateId, certificateName: b.certificateName,
    versionNumber: 3, versionId: versions[0].id, versionFingerprint: versions[0].fingerprint,
    failure: { code }, bindings: [], endpoints: [], observations: [], actions: {} };
  return { V, b, c, d };
}

test('unsupported agents lead to the host update from every waiting delivery entry, including Inspect only', () => {
  for (const code of ['binding_ldaps_store_empty', 'binding_review_changed']) {
    const { V, b, c, d } = heldReview(false, code);
    const next = V.model.nextStep(b, c);
    assert.equal(next.retry, false);
    const certificate = { id: b.certificateId, name: b.certificateName, currentVersion: 3, versions, names: [host.hostname],
      rows: [{ binding: b, consumer: c, next }], state: 'valid', actions: {}, dnsProfiles: [], environment: 'lab' };
    const pages = [V.views.certificate.render(certificate), V.views.consumer.render(c, { binding: b.id, setup: '1' }),
      V.views.deployment.render({ ...d, setupConsumer: c, worker: c.worker, versions })];
    for (const page of pages) {
      assert.match(page.text, /href="#hosts\/wrk_0123456789abcdef[^"]*"[^>]*>Update the Windows agent/);
      assert.doesNotMatch(page.text, /You can check LDAPS now|data-action="(?:first-setup-check|retry-delivery|redeploy|deliver|host-mode)"/);
    }
    V.actions.run('first-setup-check', { dataset: { consumer: c.id, binding: b.id } });
  }
});

test('a failed destination read keeps the check open and offers another read before any confirmation', async () => {
  const { V, b, c, d } = heldReview(true, 'binding_review_changed');
  const slot = {};
  const trigger = { dataset: { consumer: c.id, binding: b.id, deployment: d.id, version: '3', checked: 'rotation' },
    closest: () => ({ querySelector: () => slot }) };
  let spec, reads = 0;
  V.approvals.perform = request => { spec = request; };
  V.api.call = async name => {
    assert.equal(name, 'consumer');
    if (++reads === 1) throw Error('untrusted failure');
    return c;
  };
  await V.actions.run('retry-delivery', trigger);
  assert.equal(spec, undefined);
  assert.equal(trigger.disabled, false);
  assert.equal(trigger.textContent, 'Review delivery again…');
  assert.match(slot.innerHTML, /role="alert".*Delivery is still on hold/);
  assert.doesNotMatch(slot.innerHTML, /untrusted failure/);
  await V.actions.run('retry-delivery', trigger);
  assert.equal(reads, 2);
  assert.deepEqual([...spec.request()[1].body.reviewedBindings], [fp('d')]);
});

test('the first setup distinguishes a server queue from collection and a pending report', () => {
  const { checkProgress } = consoleFor('admin').firstSetup;
  assert.match(checkProgress('queued', 'dc'), /has not received/);
  assert.match(checkProgress('offered', 'dc'), /can collect/);
  assert.match(checkProgress('collected', 'dc'), /picked up/);
  assert.equal(checkProgress(undefined, 'dc'), 'Waiting for dc to report.');
});

test('a failed attempt stays on the same check, with a binding link from certificate or delivery', async () => {
  for (const [hash, final, outcome] of [
    ['#certificates/crt_dc0000000001', { status: 'failed', jobState: 'needs_attention', failure: { sentence: 'Final failure' } }, /Final failure/],
    ['#deployments/dep_example', observed({ state: 'first_activation', needsImport: true }, {},
      { ...offer('first_activation'), jobState: 'succeeded' }), /this needs a first activation/],
  ]) {
    const sheets = [], calls = [];
    const el = { open: true, addEventListener() {} };
    const dialog = {
      $: selector => selector === '#modal' ? el : null,
      openModal(markup) {
        sheets.push(markup.text);
        return { querySelector: selector => selector === '.dialog-footer button' ? el : null,
          querySelectorAll: selector => selector === '.dialog-footer button' ? [el] : [] };
      },
    };
    const V = consoleFor('admin', SCRIPTS, { hash, dialog });
    const b = ldaps({ versions: [versions[0]] }), c = consumer(b);
    const jobId = 'job_checkA';
    const replies = [
      { status: 'waiting', jobState: 'queued', waitStage: 'queued' },
      { status: 'failed', jobState: 'running', failure: { sentence: 'Temporary outage' } },
      final,
    ];
    V.api.call = async (name, { params }) => {
      calls.push([name, params.jobId]);
      assert.ok(replies.length, 'no polling after the final result');
      return { ...replies.shift(), jobId };
    };
    await V.firstSetup.openFlow(c, b);
    assert.deepEqual(calls, [['bindingPreflight', undefined], ['bindingPreflightResult', jobId], ['bindingPreflightResult', jobId]]);
    const pending = sheets.find(s => /attempt failed/.test(s));
    assert.ok(pending);
    assert.doesNotMatch(pending, /Check again|Final failure/);
    const link = pending.match(/href="(#consumers[^"]+)"/)[1].replaceAll('&amp;', '&');
    assert.equal(link, V.firstSetup.href(c.id, b.id) + '&check=' + jobId);
    const route = Object.fromEntries(new URLSearchParams(link.split('?')[1]));
    assert.match(V.firstSetup.section(c, b, route).text, /data-job="job_checkA"[^>]*>Show the last check/);
    assert.match(sheets.at(-1), outcome);
  }
});
