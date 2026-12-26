// 0.1.27 operator contracts in the console's real scripts, without a browser: a sign-in
// without extra choices, the computer's reported certificate names, retiring an orphaned delivery.
// The same paths run end to end in Edge in operator-027-walk.mjs (through console-ux.test.mjs).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { systemAnswer } from './system-answer.mjs';
import { test } from 'node:test';
import vm from 'node:vm';

function consoleFor(role, scripts) {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {} }, api: { isSample: () => false, keyed: () => Object.assign(() => 'key', { forget() {} }) },
    serverSettings: { allowed: () => false }, actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { role } }, reload() {} }, settingsTitle: () => '', confirm: { note: () => '' }, handlers,
    secure: { href: (id, { place }) => `#secure/system/${id}?place=${place}` },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test', hash: '' }, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'parts', 'tables', ...scripts]) vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  return V;
}

test('the sign-in page has no choices about approvals', () => {
  const V = consoleFor('viewer', []);
  V.ui.$ = (selector) => (selector === '#gate' ? { dataset: { taglineFirst: 'A', taglineSecond: 'B' } } : null);
  vm.runInContext(readFileSync(new URL('../../static/views-signin.js', import.meta.url), 'utf8'), vm.createContext({ window: { Vernimp: V }, URL, location: { origin: 'https://console.example.test' } }));
  const page = V.signInPage({ options: {}, username: '', message: '' }).text;
  assert.doesNotMatch(page, /type="checkbox"|approval/i);
});

test('reported certificate details: missing, empty and malformed are told apart and never trusted as markup', () => {
  const V = consoleFor('operator', ['model', 'pieces', 'causes', 'views-hosts']);
  const { reportedDetails: d } = V.hostInventory;
  assert.equal(d({ fingerprint: 'a' }), null, 'no details: an older agent or inspection');
  assert.equal(d({ details: null }), null);
  assert.equal(d({ details: {} }).empty, true, '{}: the agent found nothing it may show');
  const odd = d({ details: { name: 42, issuer: ['x'], dns_names: ['ok.example', 7, ''], more_dns_names: 'yes' } });
  assert.deepEqual(JSON.parse(JSON.stringify(odd)), { name: '', issuer: '', dns: ['ok.example'], more: false, empty: false });
  assert.equal(d({ details: { more_dns_names: true } }).more, false, 'no "+ more" without names');
});


function certificateReview(role = 'admin') {
  const V = consoleFor(role, ['model', 'pieces', 'causes', 'views-hosts']);
  const fingerprint = 'ab'.repeat(32);
  V.ui.clock.now = () => Date.parse('2026-12-13T12:00:00Z');
  const route = { id: 'host-7', inspection: 'inspect-4', fingerprint };
  const leaf = { fingerprint, details: { common_name: 'lab.example.test' } };
  const discovery = { coverage: { personal_store: 'read', iis: 'read', http_sys: 'partial', ldaps: 'unavailable' },
    uses: [{ provider: 'iis', place: '<site one>', fingerprint: fingerprint.toUpperCase() },
      { provider: 'iis', place: 'site two', fingerprint }, { provider: 'http_sys', place: 'shared address', fingerprint, shared: true },
      { provider: 'iis', place: 'another fingerprint', fingerprint: 'f'.repeat(64) }, { provider: 'iis', place: 'unidentified' }] };
  const host = { id: route.id, state: 'active', hostname: 'server.example.test', mode: 'inspect', connection_profile_id: 'p',
    certificateMatches: { [fingerprint]: ['r'] }, observations: { host_id: route.id, bindings: [], inventory: {
      job_id: route.inspection, observed_at: '2026-12-13T08:00:00Z', result: { certificates: [leaf], discovery } } } };
  const job = { id: route.inspection, kind: 'inspect_host', subjectId: host.id, subjectType: 'worker_host', state: 'succeeded' };
  const adapter = { type: 'agent', capabilities: { async_external_actor: true },
    binding_kinds: ['windows_store', 'iis', 'pkcs12_unit', 'pem_files'].map((kind, i) => ({ kind, agent_platform: i > 1 ? 'linux' : 'windows' })) };
  const service = { id: 'local', name: 'Local service', adapterType: 'agent', connectionProfileId: 'p', agentPlatform: 'windows',
    bindings: [{ id: 'b', label: 'Binding B', kind: 'iis', params: { site: 'exact', 'option.iis_ssl_mode': 'Auto', port: '443' },
      certificateId: 'different', certificateName: 'Planned replacement',
      deployment: { mode: 'deploy', state: 'succeeded', bindings: [{ bindingId: 'b', state: 'verified', verifiable: true }] },
      endpoints: [{ bindingId: 'b', host: 'server.example.test', port: 443,
        servedFingerprint: fingerprint, checkedAt: '2026-12-13T09:00:00Z' }] }] };
  const other = { ...service, id: 'remote', connectionProfileId: 'p2', name: 'Remote service',
    bindings: [{ id: 'b2', label: 'Shared record', certificateId: 'r', certificateName: 'Managed wildcard' }] };
  const record = { id: 'r', name: 'Managed wildcard', totalBindings: 1, caProfile: 'Lab issuer', currentVersion: 2,
    versions: [{ number: 1, fingerprint }, { number: 2, fingerprint: '1'.repeat(64) }], destinations: [other] };
  const replies = { hostCertificateReview: host, adapters: { adapters: [adapter] }, job,
    connectionProfiles: { connectionProfiles: [{ id: 'p', adapter: 'agent' }] }, consumers: { consumers: [service, other] },
    certificateWithDestinations: record, consumer: service };
  const calls = [];
  V.api.call = async (op, opts) => {
    calls.push([op, opts?.params?.id]);
    assert.ok(Object.hasOwn(replies, op), op);
    if (replies[op] instanceof Error) throw replies[op];
    return replies[op];
  };
  const view = V.views['host-certificate'];
  const page = async () => view.render(await view.load(route)).text;
  return { V, route, host, leaf, job, service, discovery, record, replies, calls, page };
}

test('certificate review follows an exact version across hosts, keeping service text out of setup', async () => {
  const { V, route, host, page, calls } = certificateReview();
  host.observations.bindings.push({ job_id: route.inspection, kind: 'read_binding',
    binding: { kind: 'iis', params: { port: '443', site: 'exact' } }, result: { fingerprint: route.fingerprint } });
  const html = await page();
  assert.match(html, /&lt;site one&gt;[\s\S]*site two[\s\S]*shared address[\s\S]*Shared registration/);
  assert.match(html, /Incomplete coverage[\s\S]*LDAPS \(unavailable\)/);
  assert.match(html, /References without a fingerprint · 1/);
  assert.match(html, /Version 1 · Earlier[\s\S]*Lab issuer/);
  assert.match(html, /#consumers\/remote\?binding=b2[\s\S]*Other destination/);
  assert.equal(html.match(/#consumers\/local\?binding=b"/g).length, 1);
  assert.match(html, /Planned replacement[\s\S]*Same selector and fingerprint[\s\S]*Served/);
  assert.match(html, /inspect only/);
  assert.match(html, /#consumers\/local\/bind\?kind=iis&amp;place=iis/);
  assert.match(html, /#certificates\/new\?consumer=local&amp;kind=iis/);
  assert.match(html, /#certificates\/manual\/new\?consumer=local&amp;kind=iis/);
  assert.doesNotMatch(html, /<site one>|another fingerprint|kind=http_sys|certificate=r|href="[^"]*(?:site|remote\/bind)/);
  assert.deepEqual(calls, [['hostCertificateReview', 'host-7'], ['job', 'inspect-4'], ['connectionProfiles', undefined],
    ['consumers', undefined], ['adapters', undefined], ['certificateWithDestinations', 'r'], ['consumer', 'local']]);
  const list = V.views.host.render({ host, alerts: [], connectionProfiles: [], consumers: [] }).text;
  assert.ok(list.includes(`#hosts/host-7/certificates/${route.fingerprint}?inspection=inspect-4`));
});

function reviewAfterRollback() {
  const review = certificateReview('viewer');
  const binding = review.service.bindings[0];
  const deploy = binding.endpoints[0];
  const replacement = 'cd'.repeat(32);
  deploy.servedFingerprint = replacement;
  deploy.configuredReadAt = '2026-12-13T10:00:00Z';
  const restored = { ...deploy, sni: deploy.host, checkedAt: '2026-12-13T10:01:00Z',
    servedFingerprint: review.leaf.fingerprint.toUpperCase(), fingerprintMatch: false };
  Object.assign(binding.deployment, { state: 'rolled_back', rollbackEndpoints: [restored] });
  return { ...review, binding, deploy, restored, replacement };
}

test('host review finds a leaf seen only after rollback, paired with a different certificate', async () => {
  const { page, binding, restored } = reviewAfterRollback();
  binding.deployment.rollbackEndpoints.unshift({ ...restored, sni: 'other.example.test', error: 'wrong service' });
  const html = await page();
  assert.match(html, /#consumers\/local\?binding=b"[\s\S]*Planned replacement[\s\S]*Observed after rollback/);
  assert.ok(html.includes(restored.checkedAt));
  assert.doesNotMatch(html, / · Served | · Historical check |wrong service|Verified by fingerprint/);
});

test('host review never borrows a rollback check from another endpoint or a failed attempt', async () => {
  for (const change of [
    { bindingId: 'other' }, { host: 'other.example.test' }, { port: 8443 }, { sni: 'other.example.test' },
    { checkedAt: 'bad' }, { checkedAt: '2026-12-13T13:00:00Z' }, { error: 'untrusted diagnostic' }, { chainResult: 'unreachable' },
  ]) {
    const { page, restored } = reviewAfterRollback();
    Object.assign(restored, change);
    assert.doesNotMatch(await page(), /#consumers\/local\?binding=b|untrusted diagnostic|Observed after rollback/, JSON.stringify(change));
  }
  const { page, restored, binding } = reviewAfterRollback();
  binding.deployment.rollbackEndpoints.push({ ...restored });
  assert.doesNotMatch(await page(), /#consumers\/local\?binding=b|Observed after rollback/);
});

test('host review labels pre-rollback use and stale probes as historical and keeps independent evidence', async () => {
  for (const change of [
    (f) => { f.restored.servedFingerprint = f.replacement; },
    (f) => { f.restored.error = 'untrusted diagnostic'; },
    (f) => { f.binding.deployment.rollbackEndpoints = []; },
    (f) => { f.binding.deployment.bindings[0].state = 'restoring'; f.binding.deployment.state = 'needs_attention'; },
    (f) => { f.binding.deployment.supersededBy = 'later'; },
    (f) => { f.binding.deployment.bindings[0].bindingId = 'another'; },
  ]) {
    const f = reviewAfterRollback();
    f.deploy.servedFingerprint = f.leaf.fingerprint;
    change(f);
    const html = await f.page();
    assert.match(html, /Planned replacement[\s\S]* · Historical check /);
    assert.ok(html.includes(f.deploy.checkedAt));
    assert.doesNotMatch(html, / · Served |Observed after rollback|untrusted diagnostic/);
  }
  const stale = reviewAfterRollback();
  stale.restored.checkedAt = '2026-12-13T09:59:00Z';
  delete stale.restored.configuredReadAt;
  assert.match(await stale.page(), / · Historical check [\s\S]*Check predates read-back/);
  const f = certificateReview();
  const e = f.service.bindings[0].endpoints[0];
  e.configuredReadAt = '2026-12-13T10:00:00Z';
  assert.match(await f.page(), / · Historical check [\s\S]*Check predates read-back/);
  e.configuredFingerprint = 'cd'.repeat(32);
  delete e.configuredReadAt;
  assert.match(await f.page(), / · Historical check [\s\S]*Read-back time unknown/);
  e.configuredReadAt = '2026-12-13T10:00:00Z';
  e.error = 'untrusted diagnostic';
  assert.doesNotMatch(await f.page(), /#consumers\/local\?binding=b|untrusted diagnostic/);
  e.configuredFingerprint = f.leaf.fingerprint;
  const configured = await f.page();
  assert.match(configured, /Planned replacement[\s\S]* · Configured /);
  assert.doesNotMatch(configured, / · Served | · Historical check |untrusted diagnostic/);
});

test('review does not promote stale, incomplete, duplicate, or unreadable evidence to setup', async () => {
  for (const change of [
    (f) => { f.route.inspection = 'old'; }, (f) => { f.route.fingerprint = 'c'.repeat(64); },
    (f) => { f.host.observations.inventory.result.certificates.push(f.leaf); },
  ]) {
    const f = certificateReview();
    change(f);
    assert.match(await f.page(), /Choose the certificate again/);
    assert.equal(f.calls.length, 1);
  }
  for (const change of [
    (f) => { f.job.state = 'failed'; }, (f) => { f.job.subjectId = 'wrong-host'; },
    (f) => { delete f.host.certificateMatches; }, (f) => { f.replies.consumer = new Error('inaccessible'); },
    (f) => { f.record.totalBindings = 2; }, (f) => { f.record.archived = true; },
    (f) => { f.record.versions = []; }, (f) => { f.replies.consumer = { ...f.service, connectionProfileId: 'other' }; },
  ]) {
    const f = certificateReview();
    change(f);
    const html = await f.page();
    assert.match(html, /couldn’t load all dependencies|hasn’t completed successfully/i);
    assert.doesNotMatch(html, /\/bind\?|#certificates\/new|No active certificate record|inaccessible/);
  }
});

test('host review is read only for operators and viewers and offers no lookup to team or requester roles', async () => {
  for (const role of ['viewer', 'operator', 'scoped', 'requester']) {
    const { page, calls } = certificateReview(role);
    const html = await page();
    assert.doesNotMatch(html, /Plan delivery|\/bind\?|#certificates\/new|#certificates\/manual/);
    if (['viewer', 'operator'].includes(role)) assert.match(html, /Shared record/);
    else assert.equal(calls.length, 0);
  }
  const f = certificateReview();
  f.host.certificateMatches = {};
  f.replies.consumers.consumers = [];
  const html = await f.page();
  assert.match(html, /No active certificate record/);
  assert.match(html, /#secure\/system\/p\?place=iis/);
  assert.doesNotMatch(html, /#certificates\/new/);
  assert.ok(!f.calls.some(([op]) => op === 'certificateWithDestinations'));
});

test('certificate review limits setup to supported and available service destinations', async () => {
  const f = certificateReview();
  f.host.windows_role_report = 'blocked';
  const blocked = await f.page();
  assert.match(blocked, /Blocked on this computer/);
  assert.doesNotMatch(blocked, /kind=iis/);
  assert.match(blocked, /kind=windows_store/);
  f.service.paused = true;
  assert.doesNotMatch(await f.page(), /\/bind\?|#certificates\/new/);
  f.service.paused = false;
  delete f.host.windows_role_report;
  f.replies.adapters.adapters[0].binding_kinds = [];
  assert.doesNotMatch(await f.page(), /\/bind\?|#certificates\/new/);
  f.host.state = 'suspended';
  assert.doesNotMatch(await f.page(), /\/bind\?|#certificates\/new/);
});

test('Linux review requires the same inspection, public path and fingerprint, and an allowed unit for Tomcat setup', async () => {
  const { host, leaf, discovery, route, service, page } = certificateReview();
  service.agentPlatform = 'linux';
  service.bindings = [];
  host.linux = { units: ['allowed.service'], pkcs12_units: ['other.service'] };
  leaf.paths = ['/srv/cert.pem'];
  discovery.coverage = { tomcat: 'read' };
  discovery.uses = [{ provider: 'tomcat', place: 'Tomcat snapshot', fingerprint: leaf.fingerprint }];
  host.observations.bindings = ['valid', 'older', 'wrong'].map((unit) => ({
    job_id: unit === 'older' ? 'old' : route.inspection, kind: 'read_binding', result: { fingerprint: leaf.fingerprint },
    binding: { kind: 'generic_unit', params: { unit: unit + '.service', certificate_path: unit === 'wrong' ? '/other' : '/srv/cert.pem',
      key_path: 'private-path', password_ref: 'private-reference' } },
  }));
  const html = await page();
  assert.match(html, /valid\.service/);
  assert.match(html, /Excluded readings[^<]*2/);
  assert.doesNotMatch(html, /wrong\.service|older\.service|private-path|private-reference|kind=pkcs12_unit/);
  host.linux.pkcs12_units.push('allowed.service');
  assert.match(await page(), /kind=pkcs12_unit/);
});

test('the installed-certificate filter matches words, and fingerprints typed with colons or spaces', () => {
  const V = consoleFor('operator', ['model', 'pieces', 'causes', 'views-hosts']);
  const { inventoryMatch: m } = V.hostInventory;
  const row = 'portal.lab.example Issuer: Lab CA 2 DNS: portal.lab.example ' + 'ab12'.repeat(16);
  assert.equal(m(row, ''), true);
  assert.equal(m(row, 'Portal  lab ca'), true);
  assert.equal(m(row, 'portal other'), false);
  assert.equal(m(row, 'AB:12:AB:12:AB:12'), true);
  assert.equal(m(row, 'ab12 ab12 ab12'), true);
  assert.equal(m(row, 'cd:34:cd:34'), false);
});

test('tray diagnostics resolves exactly one active host, reports partial discovery and never starts a scan', async () => {
  const V = consoleFor('operator', ['model', 'pieces', 'causes', 'parts', 'views-hosts', 'views-systems']);
  const host = { id: 'one', hostname: 'gateway.example.test', environment: 'lab', state: 'active', mode: 'inspect', agent_version: '1.2.3',
    observations: { bindings: [], inventory: { observed_at: '2026-12-13T08:00:00Z', result: {
      certificates: [{ fingerprint: 'a'.repeat(64), details: { friendly_name: 'Local HTTPS', common_name: 'gw.example.test', dns_names: ['gateway.example.test'] } }],
      discovery: { coverage: { rdgw: 'read', iis: 'partial', ldaps: 'unavailable' },
        uses: [{ provider: 'rdgw', place: 'Listener', fingerprint: 'a'.repeat(64) }] } } } } };
  const hosts = [host, { ...host, state: 'revoked' }];
  const calls = [];
  V.api.call = async (op, opts) => {
    calls.push(op);
    if (op === 'host') assert.equal(opts.params.id, host.id);
    return { hosts: { hosts }, host, system: systemAnswer(host), alerts: { alerts: [] }, consumers: { consumers: [] }, connectionProfiles: { connectionProfiles: [] } }[op];
  };
  const route = { diagnostics: host.hostname.toUpperCase() };
  const page = V.views.system.render(await V.views.system.load(route), route).text;
  assert.match(page, /Agent diagnostics[\s\S]*RD Gateway[\s\S]*Local HTTPS[\s\S]*gw\.example\.test/);
  assert.match(page, /Could not read/);
  assert.ok(page.indexOf('Installed certificates') < page.indexOf('This computer'));
  assert.ok(!calls.includes('inspectHost'));
  calls.length = 0;
  hosts.push({ ...host, id: 'two' });
  assert.equal((await V.views.system.load(route)).unresolved, route.diagnostics);
  assert.deepEqual(calls, ['hosts']);
});

test('a host renders reported names as text, separate from the VERNIMP record, and sorts by expiry', () => {
  const V = consoleFor('operator', ['model', 'pieces', 'causes', 'views-hosts']);
  V.ui.clock.now = () => Date.parse('2026-12-14T00:00:00Z');
  const fp = (c) => c.repeat(64);
  const certs = [
    { fingerprint: fp('b'), not_after: '2027-06-01T00:00:00Z', details: { name: '<script>alert(1)</script>', issuer: 'CA "one"', dns_names: ['a.example', 'b.example', 'c.example', 'd.example'], more_dns_names: true } },
    { fingerprint: fp('a'), not_after: '2026-12-11T00:00:00Z' },
    ...Array.from({ length: 4 }, (_, i) => ({ fingerprint: fp(String(i)), not_after: '2028-01-01T00:00:00Z', details: {} })),
  ];
  const host = { id: 'h1', hostname: 'web.example.test', state: 'active', mode: 'inspect', agent_version: '1.6.0',
    observations: { bindings: [], inventory: { observed_at: '2026-12-13T08:00:00Z', result: { certificates: certs } } } };
  const known = [[fp('b'), { id: 'cert', name: 'Intranet', number: 2, bindings: [{ consumerId: 'site', consumer: 'Site', bindingId: 'bind', label: 'IIS' }] }]];
  const page = V.views.host.render({ host, alerts: [], connectionProfiles: [], consumers: [], known }).text;
  assert.doesNotMatch(page, /<script>/);
  assert.match(page, /<strong class="break">&lt;script&gt;alert\(1\)&lt;\/script&gt;<\/strong>/);
  assert.match(page, /Issuer: <span class="break" title="CA &quot;one&quot;">CA &quot;one&quot;<\/span>/);
  assert.match(page, /DNS: a\.example, b\.example, c\.example, d\.example <span title="[^"]+">\+ more<\/span>/);
  assert.match(page, /VERNIMP certificate: <a href="#certificates\/cert">Intranet<\/a>, version 2/);
  assert.match(page, /Place in VERNIMP: <a href="#consumers\/site\?binding=bind">Site<\/a>/);
  assert.ok(page.indexOf(fp('a').slice(0, 8)) < page.indexOf(fp('b').slice(0, 8)), 'the expired certificate comes first');
  assert.match(page, /Name not reported/);
  assert.match(page, /No name to show/);
  assert.match(page, /id="installed-filter" type="search" placeholder="Filter by name, issuer, DNS name, or fingerprint"/);
  assert.doesNotMatch(page, /id="installed-unnamed"/);
});

test('Linux diagnostics distinguish scoped observations, downloads and live checks', () => {
  const V = consoleFor('operator', ['model', 'pieces', 'causes', 'views-hosts']);
  const path = '/etc/web-tls/chain.pem', fingerprint = 'a'.repeat(64), observed_at = '2026-12-13T08:00:00Z';
  const host = { id: 'h1', hostname: 'web.example.test', state: 'active', mode: 'inspect',
    linux: { arch: 'amd64', paths: ['/etc/web-tls'], units: ['web.service'] } };
  const render = () => V.views.host.render({ host, alerts: [], connectionProfiles: [], consumers: [] }).text;
  assert.match(render(), /sudo vernimp-agent diagnostics.*works offline/);
  const binding = (unit, fullchain_path, fp) => ({ observed_at, job_id: 'current', result: { fingerprint: fp },
    binding: { kind: 'nginx', params: { unit, fullchain_path, key_path: '/etc/web-tls/private.key' } } });
  host.observations = { inventory: { observed_at, job_id: 'current', result: { certificates: [], discovery: { coverage: { tomcat: 'unsupported' }, uses: [] } } }, bindings: [] };
  assert.match(render(), /No certificates were reported in the allowed PEM files/);
  host.observations.inventory.result.certificates.push({ fingerprint, paths: [path], not_after: '2027-07-01T00:00:00Z',
    details: { name: 'public.example.test', issuer: 'Lab CA', dns_names: ['one.example.test', '*.example.test'] } });
  host.observations.bindings.push(binding('web.service', path, fingerprint),
    { ...binding('last-month.service', path, fingerprint), job_id: 'older' },
    binding('old.service', path, 'b'.repeat(64)), binding('copy.service', '/etc/web-tls/copy.pem', fingerprint),
    { observed_at, result: { fingerprint }, binding: { kind: 'pkcs12_file', params: { pkcs12_path: '/etc/web-tls/keystore.p12', password_secret_id: 'sec_hidden' } } });
  const page = render();
  assert.match(page, /Only <strong>Check live<\/strong> in VERNIMP/);
  assert.doesNotMatch(page, /private\.key|sec_hidden|password secret|Windows agent version/);
  assert.match(page, /Files only[\s\S]*keystore\.p12/);
  const rows = page.split('id="installed-certificates"')[1].split('</table>')[0];
  for (const text of ['public.example.test', 'Lab CA', 'one.example.test, *.example.test', path, 'SHA-256', fingerprint, 'web.service', 'Read ', '2027-07-01']) {
    assert.ok(rows.includes(text), text);
  }
  assert.doesNotMatch(rows, /old\.service|copy\.service|last-month\.service|Verified|Used by/);
  assert.match(page, /Last successful readings[\s\S]*last-month\.service/);
  assert.match(page, /Linux agent 0\.1\.29 or later/);
  assert.match(page, /Tomcat snapshot is unavailable/);
  assert.doesNotMatch(page, /No service references reported|<dt>Service references<\/dt><dd>0/);
});

const delivery = (retire) => ({ id: 'dep', certificateId: 'cert', certificateName: 'Intranet', consumerId: 'site', consumerName: 'Site',
  versionNumber: 3, mode: 'deploy', state: 'needs_attention', stage: 'issued', jobId: 'job', objectName: '', bindings: [], endpoints: [],
  observations: [], updatedAt: '2026-12-14T00:00:00Z', failure: null, actions: { rollback: { allowed: false }, checkUpload: { allowed: false }, retire } });

test('a stopped delivery leads to the place that is the reason, without offering a write from the list', () => {
  const list = (role, extra) => consoleFor(role, ['model', 'pieces', 'causes', 'views-ops']).views.deployments
    .render({ deployments: [{ ...delivery(), ...extra }] }).text;
  const page = list('admin');
  assert.match(page, /href="#consumers\/site"[^>]*>See why it failed/);
  assert.match(page, /href="#deployments\/dep"/, 'its own page, where it can be stopped');
  assert.doesNotMatch(page, /data-action="(stop|retire)-delivery"/);
  for (const extra of [{ retired: true }, { consumerRemoved: true }, { state: 'rolling_back' }])
    assert.doesNotMatch(list('admin', extra), /class="next"|See why it failed/);
  assert.match(list('viewer'), /Waits for an administrator/);
  assert.doesNotMatch(list('viewer'), /See why it failed/);
});

test('a stopped wildcard delivery links only to its own LDAPS binding and never retries the wrong leaf', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'causes/binding', 'views-ops']);
  const attempt = { ...delivery({ allowed: false }), failure: { code: 'binding_ldaps_certificate_name_missing',
    evidence: { dcFqdn: 'dc01.lab.example' }, summary: 'The exact DNS name is missing.' } };
  const binding = { id: 'existing', certificateId: 'cert', kind: 'ldaps', params: { dc_fqdn: 'DC01.lab.example' }, deployment: attempt };
  const view = (bindings) => V.views.deployment.render({ ...attempt, setupConsumer: { bindings } }).text;
  assert.match(view([binding]), /#consumers\/site\?binding=existing/);
  assert.doesNotMatch(view([binding]), /retry-delivery|retire-delivery|data-action="remove-binding"/);
  assert.equal(V.model.nextStep(binding).kind, 'review');
  for (const other of [[], [binding, { ...binding, id: 'second' }], [{ ...binding, kind: 'iis' }],
    [{ ...binding, certificateId: 'other' }], [{ ...binding, deployment: { ...attempt, id: 'later' } }],
    [{ ...binding, params: { dc_fqdn: 'other.lab.example' } }]]) {
    assert.doesNotMatch(view(other), /Review LDAPS place|Remove place…|retry-delivery/);
  }
});

test('Retire is offered exactly where the server says this person may, and replaces Retry there', () => {
  const admin = consoleFor('admin', ['model', 'pieces', 'causes', 'views-ops']);
  const offered = admin.views.deployment.render(delivery({ allowed: true })).text;
  assert.match(offered, /data-action="retire-delivery"/);
  assert.doesNotMatch(offered, /data-action="retry-delivery"/);
  assert.match(offered, /Nothing is left to deliver\./);
  for (const retire of [{ allowed: false, reason: 'not now' }, undefined]) {
    const page = admin.views.deployment.render(delivery(retire)).text;
    assert.doesNotMatch(page, /retire-delivery/);
    assert.doesNotMatch(page, /Nothing is left to deliver/);
  }
  // The server computes actions.retire for the person asking (a global administrator, or a team manager it
  // admits for the delivery); the console adds no role gate of its own and never infers it from a state.
  for (const role of ['scoped', 'operator']) {
    const other = consoleFor(role, ['model', 'pieces', 'causes', 'views-ops']);
    assert.match(other.views.deployment.render(delivery({ allowed: true })).text, /data-action="retire-delivery"/, role + ': the server allowed it');
    assert.doesNotMatch(other.views.deployment.render(delivery({ allowed: false, reason: 'An administrator can retire…' })).text, /retire-delivery/, role);
  }
});

test('a delivery that ended with an open job is closed, not retired, and an unconfirmed result is named', async () => {
  const place = { bindingId: 'b', binding: 'IIS', kind: 'iis', params: {}, state: 'binding', previous: [], replaces: '', supersededBy: 'later' };
  for (const [state, words] of [['superseded', 'A later delivery replaced this one.'], ['rolled_back', 'This delivery was rolled back.']]) {
    const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-ops']);
    const ended = { ...delivery({ allowed: true }), state, supersededBy: state === 'superseded' ? 'later' : '' };
    const page = V.views.deployment.render(ended).text;
    assert.match(page, /Close delivery…/);
    assert.ok(page.includes(words));
    assert.doesNotMatch(page, /Retire delivery…|Nothing is left to deliver|data-action="retry-delivery"/);
    assert.doesNotMatch(V.views.deployment.render({ ...ended, actions: { ...ended.actions, retire: { allowed: false } } }).text, /Close delivery…|Its job is still open/);

    const why = 'This delivery cannot be closed yet: wait.';
    const blocked = V.views.deployment.render({ ...ended, actions: { ...ended.actions, retire: { allowed: false, reason: why } } }).text;
    assert.ok(blocked.includes(words) && blocked.includes('Its job is still open. ' + why));
    assert.doesNotMatch(blocked, /Close delivery|Close the delivery/);

    const nodes = {};
    const node = (id) => (nodes[id] ||= { isConnected: true, disabled: false, focus() {}, textContent: '', innerHTML: '' });
    let dialog = '', calls = 0, toast = '';
    const root = { querySelector: node };
    V.ui.openModal = (markup) => { dialog = markup.text; return root; };
    V.ui.closeModal = () => {};
    V.ui.toast = (text) => { toast = text; };
    V.ui.$ = (selector) => node(selector);
    V.app = { reload() {}, refreshAlerts() {} };
    V.current = { data: { ...ended, bindings: [place] } };
    V.api.call = async (endpoint) => { calls++; assert.equal(endpoint, 'retireDeployment'); return { deploymentId: 'dep', jobId: 'job', state, alertClosed: false }; };
    V.actions.run('retire-delivery', { dataset: { deployment: 'dep' } });
    assert.match(dialog, /Close this delivery\?/);
    assert.match(dialog, /never confirmed/);
    assert.doesNotMatch(dialog, /removed before it changed anything|The delivery alert/);
    await node('#retire-submit').onclick();
    assert.equal(calls, 1);
    assert.match(toast, /^Delivery closed\./);
  }
});

test('the job of a finished delivery mentions closing only where the server allows it, and otherwise what to do', async () => {
  const view = async (retire, { jobState = 'needs_attention', deliveryState = 'superseded', failWith } = {}) => {
    const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-ops']);
    const listed = { ...delivery(undefined), state: deliveryState, supersededBy: deliveryState === 'superseded' ? 'later' : '' };
    const calls = [];
    V.api.ApiError = class extends Error { constructor(message, extra) { super(message); Object.assign(this, extra); } };
    V.teamAccess = async () => ({ teams: [] });
    V.teamCanManageConsumer = () => false;
    V.api.call = async (name) => {
      calls.push(name);
      if (name === 'deployment') {
        if (failWith) throw new V.api.ApiError('gone', { status: failWith });
        return { ...listed, actions: { retire } };
      }
      return { certificates: { certificates: [] }, consumers: { consumers: [] }, deployments: { deployments: [listed] }, hosts: { hosts: [] },
        job: { id: 'job', kind: 'deploy', state: jobState, subjectType: 'deployment', subjectId: listed.id, steps: [], journal: [], error: 'stopped' } }[name];
    };
    const page = V.views.job.render(await V.views.job.load({ id: 'job' })).text;
    return { page, calls };
  };
  for (const deliveryState of ['superseded', 'rolled_back']) {
    const { page } = await view({ allowed: true }, { deliveryState });
    assert.match(page, /id="job-closing"[\s\S]*Open the delivery<\/a> and choose <strong>Close delivery…/);
  }
  const why = 'This delivery cannot be closed yet: wait.';
  const blocked = (await view({ allowed: false, reason: why })).page;
  assert.ok(blocked.includes(why));
  assert.doesNotMatch(blocked, /Close delivery…|can close this job/);
  assert.doesNotMatch((await view({ allowed: false })).page, /job-closing/);
  assert.doesNotMatch((await view(undefined, { failWith: 404 })).page, /job-closing/);
  // Nothing to close: the delivery itself is not even asked.
  for (const options of [{ jobState: 'cancelled' }, { deliveryState: 'needs_attention' }]) {
    const { page, calls } = await view({ allowed: true }, options);
    assert.ok(!calls.includes('deployment'));
    assert.doesNotMatch(page, /job-closing/);
  }
});

test('retirement supersedes approval guidance and preserves the original delivery after system removal', async () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-ops']);
  const attempt = { ...delivery({ allowed: true }), failure: { code: 'approval_required', summary: 'Stopped before staging.' } };
  V.causes.block = () => { throw new Error('an orphan must never ask for approval or retry'); };
  assert.match(V.views.deployment.render(attempt).text, /No approval or retry is needed/);
  const closed = { ...attempt, state: 'failed', retired: true, actions: { retire: { allowed: false } } };
  const history = V.views.deployment.render(closed).text;
  assert.match(history, /Delivery retired/);
  assert.match(history, /Open system/);
  assert.doesNotMatch(history, /Retry delivery|Retire delivery…|Open place|Needs attention/);
  assert.equal(V.model.latestDeliveries([closed]).length, 0);
  V.api.call = async (endpoint) => {
    assert.equal(endpoint, 'deployment', 'history does not require the deleted system');
    return { ...closed, consumerRemoved: true };
  };
  const removed = await V.views.deployment.load({ id: closed.id });
  const page = V.views.deployment.render(removed).text;
  assert.match(page, /Site .*\(removed\)/);
  assert.match(page, /#jobs\/job/);
  assert.doesNotMatch(page, /#consumers\/site/);
  const list = V.views.deployments.render({ deployments: [removed] }).text;
  assert.match(list, /Retired deliveries[^]{0,60}>1</);
  assert.equal((list.match(/#deployments\/dep/g) || []).length, 1);
  assert.doesNotMatch(list, /#consumers\/site/);
});

test('successful deliveries remain readable after the system leaves inventory', async () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-ops']);
  V.api.call = async (endpoint) => {
    assert.equal(endpoint, 'deployment');
    return { ...delivery(), consumerRemoved: true, state: 'succeeded', stage: 'verified',
      objectName: 'saved-object', bindings: [{ bindingId: 'old', binding: 'Previous listener', state: 'verified' }],
      actions: { rollback: { allowed: true } } };
  };
  const page = V.views.deployment.render(await V.views.deployment.load({ id: 'dep' })).text;
  assert.match(page, /Site .*\(removed\)/);
  assert.match(page, /Previous listener/);
  assert.match(page, /saved-object/);
  assert.match(page, /#jobs\/job/);
  assert.doesNotMatch(page, /Delivery retired|#consumers\/|Open place|Retry delivery|Roll back delivery|Check upload|Stop delivery/);
});

test('an undone first LDAPS setup that does not read as before offers no retry and says what to check', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes']);
  vm.runInContext(readFileSync(new URL('../../static/causes/binding_initialization.js', import.meta.url), 'utf8'),
    vm.createContext({ window: { Vernimp: V } }));
  const { CODES, retryRestriction, wants } = V.causes;
  const code = 'binding_ldaps_initialize_return_unproven';
  const cause = (hostDetail) => ({ code, evidence: hostDetail ? { hostDetail } : {}, summary: 'Server sentence.' });
  assert.ok(V.causes.known(code));
  // Never sent again on its own: the person reads the computer first.
  assert.equal(retryRestriction(cause('changed')), 'review');
  assert.equal(retryRestriction({ code: 'delivery_failed', evidence: { hostReason: code } }), 'review', 'also as the computer reason of a delivery');
  assert.notEqual(wants(cause('changed'), { retry: '<button>' }), 'retry');
  const changed = CODES[code].step(cause('changed'), { setupHref: '#consumers/c?binding=b&setup=1' });
  assert.match(changed.text, /removed its own entry from NTDS Personal, but port 636 or NTDS Personal does not show the state from before/);
  assert.match(changed.text, /Nothing else was removed\..*check LDAPS setup again\. Retrying the same first setup is not offered\./);
  assert.deepEqual([changed.want, changed.href, changed.label], ['link', '#consumers/c?binding=b&setup=1', 'Check LDAPS setup']);
  const unknown = CODES[code].step(cause('unknown'), {});
  assert.match(unknown.text, /what port 636 serves could not be read afterwards/);
  assert.match(unknown.text, /Open the place to check its LDAPS setup\.$/, 'without the binding, the way there is named');
  assert.doesNotMatch(changed.text + unknown.text, /verified|try again later|retry the job/i);
  // The earlier unfinished setup names the administrator's way out once its job has ended.
  assert.match(CODES.binding_ldaps_initialize_pending.step().commands[0].text, /^powershell .*\\agent-code\\Clear-WorkerHold\.ps1" -LdapsSetup$/);
});

test('reviewing service roles lists direct and shared bindings and keeps the editor open', () => {
  const V = consoleFor('admin', ['model', 'pieces']);
  let open = true;
  V.ui.$ = selector => open && selector.includes('#host-service-roles[open]');
  vm.runInNewContext(readFileSync(new URL('../../static/views-hosts.js', import.meta.url), 'utf8'), { window: { Vernimp: V } });
  assert.equal(V.views.host.holdRefresh(), true);
  open = false;
  assert.equal(V.views.host.holdRefresh(), false);
  V.current.data = {
    host: { id: 'one', hostname: 'gateway.example.test', mode: 'deliver', windows_role_report: 'local:iis+ldaps+rdp_listener+rds_role+sstp' },
    services: [{ name: 'Gateway <test>', bindings: [
      { kind: 'iis', label: 'Site' }, { kind: 'ldaps', label: 'Directory' },
      { kind: 'rds_role', label: 'Remote apps', params: { role: 'RDWebAccess' } },
      { kind: 'rds_role', label: 'Broker', params: { role: 'RDRedirector' } },
      { kind: 'sstp', label: 'VPN shared', params: { 'option.sstp_owner': 'IIS wildcard' } },
      { kind: 'sstp', label: 'VPN alone', params: { 'option.sstp_owner': 'SSTP only' } },
    ] }],
  };
  let text;
  V.approvals = { perform: (v) => { text = v.body.text; } };
  const review = (...items) => V.actions.run('review-host-roles', {
    dataset: { id: 'one' }, closest: () => ({ querySelectorAll: () => items.map(value => ({ value })) }),
  });
  review('ldaps', 'rds_role', 'sstp');
  for (const label of ['Gateway &lt;test&gt;', 'Site', 'Remote apps', 'Broker', 'VPN shared', 'rollbacks']) assert.ok(text.includes(label), label);
  assert.doesNotMatch(text, /Directory|VPN alone|Gateway <test>/);
  review('iis', 'ldaps', 'rdp_listener', 'rds_role', 'sstp', 'rdgw');
  assert.doesNotMatch(text, /Removing|Broker/);
});

test('Windows service changes distinguish the last report from a saved policy and require review', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-hosts']);
  const host = { id: 'one', hostname: 'gateway.example.test', state: 'active', mode: 'deliver', agent_version: '0.1.32',
    windows_role_report: 'local:iis+rdgw+rdp_listener', connection_profile_id: 'p' };
  const data = { host, alerts: [], connectionProfiles: [], consumers: [] };
  V.current.data = data;
  const render = () => V.views.host.render(data).text;
  assert.equal((render().match(/name="service-role"/g) || []).length, 7);
  assert.match(render(), /value="iis" checked/);
  assert.doesNotMatch(render(), /value="ldaps" checked/);
  let review;
  V.approvals = { perform: (v) => { review = v; } };
  V.actions.run('review-host-roles', { dataset: { id: 'one' }, closest: () => ({ querySelectorAll: () => [{ value: 'ldaps' }] }) });
  assert.equal(review.question.action, 'enable_worker_delivery');
  assert.equal(review.question.workerHostId, host.id);
  assert.equal(review.question.windowsRoles, review.request()[1].body.roles);
  assert.equal(V.windowsRoleName('sql_server_restart'), 'Restart SQL Server');
  assert.equal(review.request()[1].body.roles, 'ldaps');
  assert.equal(review.request()[1].body.report, host.windows_role_report);
  assert.match(review.body.text, /Older agents did not distinguish a local refusal/);
  host.windows_roles = 'ldaps';
  assert.match(render(), /Waiting for the agent/);
  host.windows_role_report = 'managed:ldaps';
  assert.match(render(), /Agent confirmed/);
  assert.doesNotMatch(render(), /Waiting for the agent/);
  host.windows_role_report = 'blocked';
  assert.match(render(), /Service changes blocked/);
  // A stopped agent takes nothing new. The page offers only what is saved, to remove one or all of it.
  const offered = () => [...render().matchAll(/name="service-role" value="([a-z_]+)"( checked)?/g)].map(m => m[1] + (m[2] || ''));
  const save = (...values) => V.actions.run('review-host-roles', { dataset: { id: 'one' }, closest: () => ({ querySelectorAll: () => values.map(value => ({ value })) }) });
  host.windows_roles = 'iis+ldaps';
  assert.deepEqual(offered(), ['iis checked', 'ldaps checked']);
  assert.match(render(), /You can only remove services/);
  assert.doesNotMatch(render(), /RD Redirector also needs/);
  save('iis');
  assert.equal(review.request()[1].body.roles, 'iis');
  assert.match(review.body.text, /remaining services apply again when the agent can accept/);
  save();
  assert.equal(review.request()[1].body.roles, '-');
  assert.equal(review.request()[1].body.report, 'blocked');
  assert.match(review.body.text, /No service role comes back/);
  assert.doesNotMatch(review.body.text, /Older agents|next check-in/);
  host.windows_role_report = '';
  assert.match(render(), /Roles not reported/);
  assert.deepEqual(offered(), ['iis checked', 'ldaps checked']);
  for (const none of ['-', undefined]) {
    host.windows_roles = none;
    assert.doesNotMatch(render(), /Edit service roles/);
  }
  // An older agent does not know AD FS. Removing LDAPS keeps it.
  host.windows_roles = 'adfs+iis+ldaps';
  host.windows_role_report = 'managed:iis+ldaps';
  assert.ok(offered().includes('adfs checked'));
  save('adfs', 'iis');
  assert.equal(review.request()[1].body.roles, 'adfs+iis');
  host.windows_roles = 'ldaps';
  assert.ok(!offered().includes('adfs'));
  host.windows_role_report = 'managed:ldaps';
  const viewer = consoleFor('viewer', ['model', 'pieces', 'causes', 'views-hosts']);
  assert.doesNotMatch(viewer.views.host.render(data).text, /Edit service roles/);
});

test('a discovered Windows service opens the binding editor without submitting a request', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-hosts']);
  const host = { id: 'one', hostname: 'gateway.example.test', state: 'active', mode: 'inspect', agent_version: '0.1.32',
    connection_profile_id: 'p', observations: { inventory: { result: { certificates: [],
      discovery: { coverage: { rdgw: 'read' }, uses: [{ provider: 'rdgw', place: 'Listener', fingerprint: 'a'.repeat(64) }] } } } } };
  const data = { host, alerts: [], connectionProfiles: [], consumers: [], services: [] };
  assert.match(V.views.host.render(data).text, /#secure\/system\/p\?place=rdgw/);
  data.services = [{ id: 'gateway', name: 'Gateway', bindings: [] }];
  assert.match(V.views.host.render(data).text, /#consumers.gateway.bind\?kind=rdgw&amp;place=rdgw/);
  data.services[0].bindings.push({ id: 'existing', kind: 'rdgw', label: 'Listener', versions: [{ fingerprint: 'A'.repeat(64) }] });
  const html = V.views.host.render(data).text;
  assert.match(html, /Review Gateway · Listener/);
  assert.match(html, /Set up another place/);
});

test('a name of its own keeps the name of the computer visible and only admins can edit it', () => {
  const host = { id: 'one', hostname: 'gateway.example.test', display_name: 'Branch gateway', state: 'active', mode: 'inspect', agent_version: '0.1.32' };
  const data = { host, alerts: [], connectionProfiles: [], consumers: [], services: [] };
  for (const role of ['admin', 'viewer']) {
    const V = consoleFor(role, ['model', 'pieces', 'parts', 'views-hosts', 'views-systems']);
    const page = V.views.agents.render({ hosts: [host], alerts: [], connectionProfiles: [] }).text;
    assert.match(page, /Branch gateway[^]*gateway\.example\.test, Windows/);
    assert.equal(page.includes('rename-host'), role === 'admin');
  }
});
