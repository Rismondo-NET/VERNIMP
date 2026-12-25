// Real console scripts, a fixed clock and only synthetic saved GET answers.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const at = '2026-12-15T11:50:00Z';
const old = '2026-12-14T11:00:00Z';
const fp = 'a'.repeat(64);
const other = 'b'.repeat(64);
const script = name => readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8');
const adapter = { type: 'worker', capabilities: { async_external_actor: true }, binding_kinds: [{ kind: 'ldaps', initialization: true }] };

function dc(id) {
  const hostname = `dc${id}.example.test`;
  const host = { id, hostname, environment: 'lab', state: 'active', mode: 'deliver', connection_profile_id: 'p' + id,
    windows_roles: 'iis+ldaps', windows_role_report: 'managed:iis+ldaps', supportsBindingInitialization: true };
  const b = { id: 'b' + id, kind: 'ldaps', params: { dc_fqdn: hostname }, certificateName: 'Certificate ' + id, certificateId: 'crt' + id,
    versions: [{ id: 'v1', number: 1, fingerprint: fp }], endpoints: [] };
  const consumer = { id: 'c' + id, name: 'Directory ' + id, environment: 'lab', adapterType: 'worker', connectionProfileId: 'p' + id, bindings: [b] };
  const discovery = { coverage: { ldaps: 'read' }, uses: [{ provider: 'ldaps', place: 'Local TLS ' + hostname + ':636', fingerprint: other }] };
  const observations = { host_id: id, inventory: { observed_at: at, result: { discovery,
    certificates: [{ fingerprint: other, details: { friendly_name: 'Local <' + id + '>' } }] } } };
  return { host, consumer, b, observations, discovery, jobs: [] };
}

function delivered(id) {
  const r = dc(id);
  const { host, b } = r;
  b.deployment = { id: 'd' + id, mode: 'deploy', state: 'succeeded', stage: 'verified', verifiedAt: at,
    certificateId: b.certificateId, versionNumber: 1, versionId: 'v1', versionFingerprint: fp,
    bindings: [{ bindingId: b.id, state: 'verified', verifiable: true }] };
  b.endpoints = [{ bindingId: b.id, host: host.hostname, port: 636, sni: host.hostname, checkedAt: at,
    servedFingerprint: fp, fingerprintMatch: true, chainResult: 'trusted', nameMatch: true, servedNames: { commonName: 'Live ' + id } }];
  r.discovery.uses[0].fingerprint = fp;
  return r;
}

function checked(id) {
  const r = dc(id);
  r.jobs.push({ id: 'job' + id, kind: 'preflight_binding', subjectId: id, subjectType: 'worker_host', createdAt: at });
  r.check = { status: 'observed', jobId: 'job' + id, consumerId: 'c' + id, bindingId: 'b' + id, hostId: id,
    observedAt: at, stale: false, superseded: false, versionId: 'v1', target: fp, assessment: { state: 'rotation', baseline: other },
    facts: { probe: { outcome: 'certificate', fingerprint: other }, ntds: { state: 'read', count: 1, entries: [{ fingerprint: other, has_key: true }] },
      served: { present: true, fingerprint: other }, served_names: { common_name: 'Served ' + id } } };
  return r;
}

function consoleFor(rows, role = 'admin', overrides = {}) {
  const calls = [];
  const fixtures = {
    hosts: () => ({ hosts: rows.map(r => r.host) }),
    adapters: () => ({ adapters: [adapter] }),
    connectionProfiles: () => ({ connectionProfiles: rows.map(r => ({ id: 'p' + r.host.id, adapter: 'worker', environment: 'lab' })) }),
    consumers: () => ({ consumers: rows.flatMap(r => r.consumer ? [r.consumer] : []) }),
    jobs: () => ({ jobs: rows.flatMap(r => r.jobs) }),
    consumer: ({ id }) => rows.find(r => r.consumer?.id === id).consumer,
    hostInventory: ({ id }) => rows.find(r => r.host.id === id).observations,
    bindingPreflightResult: ({ id }) => rows.find(r => r.consumer.id === id).check,
    ...overrides,
  };
  const api = { on() {}, isSample: () => false, keyed: () => ({}), call: async (name, { params } = {}) => {
    calls.push({ name, params });
    return structuredClone(await fixtures[name](params));
  } };
  const V = { views: {}, api, serverSettings: { allowed: () => false }, actions: { register() {} }, secure: { href: (id, { place }) => `#secure/system/${id}?place=${place}` } };
  const ctx = vm.createContext({ window: { Vernimp: V, matchMedia: () => ({}) }, document: { addEventListener() {} }, URLSearchParams, Intl });
  for (const name of ['ui', 'tables', 'model', 'first-setup', 'parts', 'views-hosts', 'views-systems', 'views-ldaps', 'app']) {
    vm.runInContext(script(name).replace('async function enter(session)', 'V.parseRoute = parseRoute; async function enter(session)'), ctx);
  }
  V.app.session = { user: { role } };
  V.ui.clock.now = () => Date.parse('2026-12-15T12:00:00Z');
  const view = V.views.ldaps;
  return { calls, V, view, async show(group) {
    const data = await view.load();
    assert.ok(calls.every(({ name }) => Object.hasOwn(fixtures, name)), 'only saved reads');
    return { text: view.render(data, { group }).text, groups: Object.fromEntries(data.rows.map(row => [row.host.id, row.group])) };
  } };
}

test('real routing keeps team and requester restrictions even for a hand-written deep link', async () => {
  for (const [role, destination] of [['scoped', 'team-hosts'], ['requester', 'requests']]) {
    const { V, view, calls } = consoleFor([dc('1')], role);
    assert.equal(V.parseRoute('#hosts?show=ldaps').name, destination);
    assert.equal(await view.load(), null);
    assert.doesNotMatch(view.render({ rows: [dc('1')] }).text, /dc1|Certificate 1/);
    assert.equal(calls.length, 0);
  }
  const { V } = consoleFor([]);
  assert.equal(V.parseRoute('#hosts?show=ldaps&group=setup').params.group, 'setup');
  assert.match(V.views.agents.render({ hosts: [], connectionProfiles: [], alerts: [] }).text, /href="#hosts\?show=ldaps"/);
  assert.match(readFileSync(new URL('../../static/index.html', import.meta.url), 'utf8'), /src="views-ldaps.js"/);
});

test('one host per progress count, precise routes, no automatic operations and no inference from candidates or GC', async () => {
  const a = dc('1'), b = dc('2'), c = dc('3'), d = delivered('4'), linux = dc('5'), removed = dc('6');
  a.consumer = null;
  b.consumer.bindings = [];
  b.discovery.uses = ['NTDS candidate', 'Local TLS dc2.example.test:3269'].map(place => ({ place, provider: 'ldaps', fingerprint: other }));
  linux.host.linux = {};
  removed.host.state = 'revoked';
  const { calls, show } = consoleFor([a, b, c, d, linux, removed]);
  const { text, groups } = await show();
  assert.deepEqual(groups, { 1: 'setup', 2: 'setup', 3: 'setup', 4: 'done' });
  assert.match(text, /1 of 4 LDAPS computers/);
  assert.match(text, /#secure\/system\/p1\?place=ldaps/);
  assert.match(text, /#consumers\/c2\/bind\?kind=ldaps&amp;place=ldaps/);
  assert.match(text, /#consumers\/c3\?binding=b3&amp;setup=1/);
  assert.match(text, /Live 4/);
  assert.match(text, /Local &lt;1&gt;/);
  assert.doesNotMatch(text, /Local &lt;2|Local <1>|inspect-host|probe-binding|first-setup-check|dc5|dc6/);
  assert.ok(calls.every(x => !['5','6','c5','c6'].includes(x.params?.id)));
});

test('newest check is tied to host, job, binding, target and version, and never promoted to verified', async () => {
  const a = checked('1'), b = checked('2'), c = checked('3'), d = checked('4'), e = checked('5'), f = checked('6');
  a.jobs.unshift({ ...a.jobs[0], id: 'older', createdAt: old });
  b.check.hostId = '1';
  c.check.stale = true;
  d.check.superseded = true;
  e.check.target = other;
  f.check.facts.ntds.entries[0].has_key = false;
  const { show, calls } = consoleFor([a,b,c,d,e,f]);
  const { text, groups } = await show();
  assert.deepEqual(groups, { 1: 'change', 2: 'fix', 3: 'setup', 4: 'setup', 5: 'setup', 6: 'fix' });
  assert.match(text, /#consumers\/c1\?binding=b1&amp;setup=1&amp;check=job1/);
  assert.doesNotMatch(text, /check=job[2345]|Served 2/);
  assert.match(text, /NTDS private key link/);
  assert.match(text, /0 of 6 LDAPS computers/);
  assert.ok(!calls.some(x => x.params?.jobId === 'older'));
});

test('the waiting delivery keeps its selected version when a newer one exists', async () => {
  const r = checked('1');
  r.b.versions.unshift({ id: 'newer', number: 2, fingerprint: 'c'.repeat(64) });
  r.b.deployment = { id: 'd', mode: 'deploy', jobId: 'delivery', state: 'needs_attention', versionNumber: 1,
    versionId: 'v1', versionFingerprint: fp, failure: { code: 'binding_ldaps_store_empty' } };
  const { text, groups } = await consoleFor([r]).show('change');
  assert.equal(groups[1], 'change');
  assert.match(text, /Waiting for version 1/);
  assert.match(text, /setup=1&amp;check=job1/);
  assert.match(text, /back=%23hosts%3Fshow%3Dldaps%26group%3Dchange/);
  assert.equal(r.host.windows_roles, 'iis+ldaps');
});

test('the server check must cover the current place, read-back, leaf, TLS name and chain', async () => {
  const rows = Array.from({ length: 10 }, (_, i) => delivered(String(i)));
  const e = i => rows[i].b.endpoints[0];
  e(0).checkedAt = old;
  e(1).chainResult = 'untrusted';
  e(2).nameMatch = false;
  e(3).servedFingerprint = other;
  e(4).bindingId = 'b1';
  e(5).configuredReadAt = '2026-12-15T11:59:00Z';
  e(6).checkedAt = '2026-12-16T11:59:00Z';
  rows[7].b.versions.unshift({ id: 'new', number: 2, fingerprint: other });
  rows[8].b.deployment.state = 'running';
  rows[9].b.deployment.state = 'rolled_back';
  const { groups, text } = await consoleFor(rows).show();
  assert.deepEqual(groups, { 0: 'verify', 1: 'fix', 2: 'fix', 3: 'fix', 4: 'fix', 5: 'verify', 6: 'verify', 7: 'change', 8: 'running', 9: 'fix' });
  assert.match(text, /Chain · untrusted/);
  assert.match(text, /TLS name mismatch/);
  assert.match(text, /#deployments\/d8/);
  assert.doesNotMatch(text, /Live 4/);
});

test('read failures and moved systems cannot become setup suggestions or suppress other hosts', async () => {
  const rows = ['1','2','3','4'].map(delivered);
  const { text, groups } = await consoleFor(rows, 'admin', {
    hostInventory: ({ id }) => { if (id === '1') throw Error('private error'); return rows[id-1].observations; },
    consumer: ({ id }) => { if (id === 'c2') return rows[3].consumer; return rows[id.slice(1)-1].consumer; },
  }).show();
  assert.deepEqual(groups, { 1: 'fix', 2: 'fix', 3: 'done', 4: 'done' });
  assert.doesNotMatch(text, /private error|Add LDAPS place|Add a system/);
  await assert.rejects(consoleFor(rows, 'admin', { hostInventory: () => { throw { status: 401 }; } }).show(), e => e.status === 401);
});

test('role blocks, absence, incomplete inventory and unknowns stay distinct', async () => {
  const rows = ['1','2','3','4','5','6'].map(dc);
  for (const r of rows) r.consumer = null;
  rows[0].host.windows_role_report = 'blocked';
  rows[0].consumer = dc('1').consumer;
  rows[1].observations.inventory.observed_at = old;
  rows[2].discovery.coverage.ldaps = 'partial';
  for (const r of rows.slice(3,5)) {
    r.host.windows_roles = '-';
    r.host.windows_role_report = 'managed:-';
    r.discovery.uses = [];
    r.discovery.coverage.ldaps = 'absent';
  }
  rows[3].observations.inventory = null;
  rows[5].host.state = 'suspended';
  const { groups, text } = await consoleFor(rows).show();
  assert.deepEqual(groups, { 1: 'fix', 2: 'fix', 3: 'fix', 4: 'unknown', 6: 'fix' });
  assert.match(text, /0 of 4 LDAPS computers/);
  assert.match(text, /blocked locally/);
  assert.match(text, /Out of date/);
  assert.doesNotMatch(text, /Add a system/);
});

test('viewers and operators only navigate to saved objects, even if a setup result exists', async () => {
  for (const role of ['viewer', 'operator']) {
    const unbound = dc('2');
    unbound.consumer = null;
    const { text } = await consoleFor([checked('1'), unbound], role).show();
    assert.match(text, /#consumers\/c1\?binding=b1/);
    assert.doesNotMatch(text, /setup=1|check=job1|\/bind\?|consumers\/new|data-action="first-setup/);
  }
});

test('one controller with two bindings keeps both links, a filtered empty group and the pending job', async () => {
  const a = delivered('1'), b = dc('2');
  b.b.params.dc_fqdn = a.host.hostname;
  a.consumer.bindings.push(b.b);
  a.jobs.push({ kind: 'initialize_binding', id: 'selection', state: 'running', subjectType: 'binding', subjectId: b.b.id });
  const { show } = consoleFor([a]);
  const { text, groups } = await show('running');
  assert.deepEqual(groups, { 1: 'running' });
  assert.match(text, /0 of 1 LDAPS computers/);
  assert.match(text, /#consumers\/c1\?binding=b1/);
  assert.match(text, /#consumers\/c1\?binding=b2/);
  assert.match(text, /#jobs\/selection/);
  assert.match((await show('done')).text, /No computers in this group/);
  assert.match((await show('constructor')).text, /#jobs\/selection/);
});

test('ambiguous profiles, cross-host inventory and a changed DC never offer a pairing or saved result', async () => {
  const a = dc('1'), b = dc('2'), c = dc('3'), d = checked('4');
  b.host.connection_profile_id = a.host.connection_profile_id;
  c.observations.host_id = '4';
  d.b.params.dc_fqdn = c.host.hostname;
  const { show, calls } = consoleFor([a,b,c,d]);
  const { text, groups } = await show();
  assert.deepEqual(groups, { 1: 'fix', 2: 'fix', 3: 'fix', 4: 'fix' });
  assert.doesNotMatch(text, /setup=1|Add a system|Local &lt;3|Served 4/);
  assert.ok(!calls.some(c => c.name === 'bindingPreflightResult' || ['c1', 'c2'].includes(c.params?.id)));
});

test('a late local change needs a new live check, and inspect mode still allows setup review', async () => {
  const a = delivered('1'), b = dc('2'), c = checked('3'), d = checked('4');
  a.observations.inventory.observed_at = '2026-12-15T11:55:00Z';
  a.discovery.uses[0].fingerprint = other;
  b.host.mode = 'inspect';
  c.check.status = 'waiting';
  d.check = { ...d.check, status: 'failed', failure: { sentence: 'Read <failed>' }, facts: null };
  const { groups, text } = await consoleFor([a,b,c,d]).show();
  assert.deepEqual(groups, { 1: 'verify', 2: 'setup', 3: 'running', 4: 'fix' });
  assert.match(text, /Local &lt;1&gt;/);
  assert.match(text, /#consumers\/c2\?binding=b2&amp;setup=1/);
  assert.match(text, /#jobs\/job3/);
  assert.match(text, /Read &lt;failed&gt;/);
});

test('limited concurrency, no background overlap, empty inventory and partial job failures', async () => {
  const rows = Array.from({ length: 10 }, (_, i) => dc(String(i)));
  let running = 0, peak = 0;
  const { view, show } = consoleFor(rows, 'admin', {
    hostInventory: async ({ id }) => {
      peak = Math.max(peak, ++running);
      await new Promise(resolve => setImmediate(resolve));
      running--;
      return rows[id].observations;
    },
    jobs: () => { throw Error('internal detail'); },
  });
  const pending = show();
  assert.equal(view.holdRefresh(), true);
  const { text } = await pending;
  assert.equal(view.holdRefresh(), false);
  assert.equal(peak, 4);
  assert.match(text, /Could not load recent jobs/);
  assert.doesNotMatch(text, /internal detail/);
  assert.match((await consoleFor([]).show()).text, /No LDAPS computers to show/);
});

test('a later saved read of the exact selector can contradict, but never verify, a listener', async () => {
  const a = delivered('1'), b = delivered('2');
  const read = { kind: 'read_binding', binding: { kind: 'ldaps', params: a.b.params },
    observed_at: '2026-12-15T11:57:00Z', result: { fingerprint: other } };
  a.observations.bindings = b.observations.bindings = [read];
  const { groups, text } = await consoleFor([a,b]).show();
  assert.deepEqual(groups, { 1: 'verify', 2: 'done' });
  assert.equal(text.match(/Last place read/g).length, 1);
});

test('leaving a global session during a load discards the inventory before further reads', async () => {
  const a = checked('1');
  const { V, view, calls } = consoleFor([a], 'admin', { hostInventory: () => {
    V.app.session = { user: { role: 'scoped' } };
    return a.observations;
  } });
  assert.equal(await view.load(), null);
  assert.ok(!calls.some(x => ['consumer', 'bindingPreflightResult'].includes(x.name)));
});

test('a reported failure stays in progress while the same job can still recover', async () => {
  const rows = ['queued', 'running', 'needs_attention', 'failed', 'cancelled'].map((state, index) => {
    const r = checked(String(index));
    r.check = { ...r.check, facts: null, status: 'failed', jobState: state, failure: { sentence: 'Attempt stopped' } };
    r.jobs[0].state = state;
    return r;
  });
  rows[0].b.versions = [];
  const { groups, text } = await consoleFor(rows).show('running');
  assert.deepEqual(groups, { 0: 'running', 1: 'running', 2: 'fix', 3: 'fix', 4: 'fix' });
  assert.match(text, /#jobs\/job0/);
  assert.match(text, /#jobs\/job1/);
  assert.doesNotMatch(text, /Attempt stopped|setup=1/);
});
