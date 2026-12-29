import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function discoveryViews(role, call, configure, hash = '', document) {
  const V = {
    views: {}, api: { keyed() {}, isSample: () => false, call }, actions: { register() {} }, app: { session: { user: { role } } },
    pieces: { CHAIN: {} }, causes: { block: (c) => c.code },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, URLSearchParams, location: { hash }, document });
  for (const script of ['ui', 'parts', 'tables', 'model', 'forms', 'discovery-takeover', 'views-discovery', 'views-monitor']) {
    if (script === 'views-discovery') configure?.(V);
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  }
  return V.views;
}

const service = { host: 'service.example.test', port: 443, protocol: 'tls' };
const sighting = {
  ...service, id: 's1', sourceId: 'network_scan', presentedCerts: 1, names: [service.host],
  match: { status: 'unmanaged' }, findings: [], fingerprint: 'a'.repeat(64), spkiFingerprint: 'b'.repeat(64),
};
const detail = (views, monitors = [], x = sighting) =>
  views['discovery-sighting'].render({ sighting: x, certificates: [], monitors }, {}).text;
const time = '2021-01-02T01:00:00Z';
const source = { kind: 'ct_log', id: 'ct1', name: 'Local <CT>', settings: { provider: 'cert_spotter' } };
const watch = { id: 'w1', domain: 'example.test', sourceId: source.id, intervalSeconds: 3600 };
const scan = { id: 'job', name: 'Scan', targets: [service.host], ports: [service] };

test('another page can fill in the address to monitor', () => {
  const actions = {}, forms = [];
  discoveryViews('admin', undefined, (V) => {
    V.actions.register = (name, run) => { actions[name] = run; };
    V.forms.mount = (host, spec) => forms.push(Object.fromEntries(spec.fields.map((x) => [x.name, x.value])));
    const node = { append() {}, focus() {} };
    V.ui.openModal = () => node;
    V.ui.$ = () => node;
  }, '', { createElement: () => ({}) });
  actions['monitor-add']({ dataset: { address: 'ldap.example.test:1636', protocol: 'ldaps', name: 'Directory' } });
  assert.deepEqual([forms[0].address, forms[0].protocol, forms[0].name], ['ldap.example.test:1636', 'ldaps', 'Directory']);
  actions['monitor-add']({ dataset: { id: '' } });
  assert.deepEqual([forms[1].address, forms[1].protocol, forms[1].name], ['', 'tls', undefined]);
});

for (const role of ['viewer', 'operator', 'admin']) {
  test(`${role} sees role-specific discovery, scan and monitor options`, () => {
    const views = discoveryViews(role);
    const admin = role === 'admin';
    const operator = role !== 'viewer';
    const first = views.discovery.render({ items: [], filter: {} }).text;
    // One way to begin, and it leads to the scans. The others are links below it. Who may not add one reads whom to ask.
    assert.equal(first.match(/class="button[^"]*"/g).length, 1);
    assert.match(first, admin ? /href="#discovery\/scan-jobs">Scan your networks…/ : /href="#discovery\/scan-jobs">Open scans/);
    if (admin) assert.doesNotMatch(first, /As an|read-only access/);
    else assert.match(first, operator ? /As an operator/ : /read-only access/);
    const found = detail(views);
    assert.equal(found.includes('data-action="monitor-claim"'), admin);
    assert.equal(found.includes('data-action="discovery-claim"'), admin);
    const scans = views['discovery-scan-jobs'].render({
      items: [scan], allowlist: ['127.0.0.1/32'],
    }).text;
    assert.equal(scans.includes('data-action="discovery-edit-scan"'), admin);
    assert.equal(scans.includes('data-action="discovery-delete-scan"'), admin);
    assert.equal(scans.includes('data-action="discovery-run-scan"'), operator);
    const sources = views['discovery-sources'].render({ items: [source], scanAllowlist: [], policy: { expiringDays: 14 } }).text;
    assert.equal(sources.includes('data-action="discovery-edit-source"'), admin);
    assert.equal(sources.includes('data-action="discovery-edit-policy"'), admin);
    assert.match(sources, /#discovery\/ct-watches/);
    const watches = views['discovery-ct-watches'].render({ items: [watch], sources: [source] }).text;
    assert.equal(watches.includes('data-action="discovery-edit-watch"'), admin);
    assert.equal(watches.includes('data-action="discovery-edit-source"'), admin);
    assert.equal(watches.includes('data-action="discovery-delete-watch"'), admin);
    assert.match(watches, /Certificate Transparency \(CT\).*sends the domain.*Private certificates.*Watched services/s);
    assert.equal(watches.includes('data-action="discovery-poll-ct"'), operator);
    const watchDetail = views['discovery-ct-watch'].render({ watch, source, items: [
      { class: 'unknown', problem: 'unparseable', issuanceId: 'entry', sighting: 'ct-entry' },
    ] }, {}).text;
    assert.equal(watchDetail.includes('data-action="discovery-ack-ct"'), admin);
    assert.doesNotMatch(watchDetail, /#discovery\/sightings\/ct-entry/);
    const endpoint = { ...service, name: 'Example', intervalSeconds: 21600 };
    const monitor = (paused) => views['monitored-endpoint'].render({ endpoint: { ...endpoint, paused }, history: [], findings: [] }).text;
    assert.equal(monitor(false).includes('data-action="monitor-probe"'), operator);
    assert.equal(monitor(false).includes('data-action="monitor-edit"'), admin);
    assert.doesNotMatch(monitor(true), /data-action="monitor-probe"/);
    assert.equal(monitor(false).includes('data-action="monitor-remove"'), admin);
    // An address that VERNIMP refused was never asked. Whoever may allow it does so here.
    const refused = views['monitored-endpoint'].render({ endpoint: { ...endpoint, host: '10.77.0.5', address: '10.77.0.5:443',
      latest: { status: 'not_checked', cause: 'monitor_address_refused', checkedAt: time } }, history: [], findings: [] }).text;
    assert.match(refused, /did not contact this endpoint.*was not asked/s);
    assert.doesNotMatch(refused, /could not read a certificate|Unreachable|Needs attention/);
    assert.match(refused, /Not checked.*Address not allowed/s);
    const listed = views['monitored-endpoints'].render({ endpoints: [{ ...endpoint, id: 'e', address: '10.77.0.5:443', lastStatus: 'not_checked', lastCause: 'discovery_scan_refused' }] }).text;
    assert.match(listed, /Not checked.*Checks are stopped/s);
    assert.equal(refused.includes('data-action="monitor-allow" data-address="10.77.0.5"'), admin);
    assert.equal(refused.includes('Ask an administrator to allow it'), !admin);
    // A stopped list is not a fault of the endpoint: the page leads to the list, and offers no single address.
    const stopped = views['monitored-endpoint'].render({ endpoint: { ...endpoint,
      latest: { status: 'not_checked', cause: 'discovery_scan_refused', checkedAt: time } }, history: [], findings: [] }).text;
    assert.match(stopped, /#discovery\/sources.*stops all endpoint checks.*was not asked/s);
    assert.doesNotMatch(stopped, /could not read a certificate|monitor-allow/);
    assert.equal(stopped.includes('Ask an administrator to review it'), !admin);
  });
}

test('no approved ranges replaces the next run with a readable status and preserves evidence and editing', () => {
  const scheduled = { ...scan, intervalSeconds: 3600, nextRun: time, lastRunId: 'old', lastRunState: 'succeeded' };
  for (const role of ['viewer', 'operator', 'admin']) {
    const view = discoveryViews(role)['discovery-scan-jobs'];
    const blocked = view.render({ items: [scheduled, { ...scan, id: 'manual' }, { ...scan, id: 'paused', paused: true }], allowlist: [] }).text;
    assert.match(blocked, /role="status"[^>]*>.*Scans are blocked/s);
    assert.match(blocked, role === 'admin' ? /Add approved network ranges/ : /console administrator/);
    assert.match(blocked, /record attempts.*can’t connect.*#discovery\/sources/s);
    assert.match(blocked, /data-label="Schedule"[^>]*>.*Blocked.*Scheduled.*Manual only.*Paused/s);
    assert.match(blocked, /#discovery\/scan-runs\/old/);
    assert.doesNotMatch(blocked, /Next run|<time |Run now|discovery-run-scan|scan_allow_cidrs|New scan…|class="reason"/);
    assert.equal(blocked.includes('data-action="discovery-edit-scan" data-id="job"'), role === 'admin');
    assert.equal(blocked.includes('Prepare a scan'), role === 'admin');
    const ready = view.render({ items: [scheduled], allowlist: ['127.0.0.1/32'] }).text;
    assert.match(ready, /Next run/);
    assert.ok(ready.includes(`datetime="${time}"`));
    assert.equal(ready.includes('Run now'), role !== 'viewer');
    assert.equal(ready.includes('New scan…'), role === 'admin');
  }
});

test('the empty job list and Sources explain approval before preparation without configuration jargon', () => {
  const views = discoveryViews('admin');
  const jobs = views['discovery-scan-jobs'].render({ items: [], allowlist: [] }).text;
  assert.match(jobs, /Add approved network ranges.*Prepare a scan/s);
  assert.doesNotMatch(jobs, /Run now|scan_allow_cidrs|class="primary"/);
  const sources = views['discovery-sources'].render({ items: [], scanAllowlist: [], policy: { expiringDays: 14 } }).text;
  assert.match(sources, /No approved network ranges/);
  assert.doesNotMatch(sources, /scan_allow_cidrs|data-action="edit-network-ranges"/);
  for (const role of ['viewer', 'operator', 'admin']) {
    const view = discoveryViews(role)['discovery-sources'];
    const current = view.render({ items: [], scanAllowlist: [], networkRevision: '1'.repeat(64), policy: { expiringDays: 14 } }).text;
    assert.equal(current.includes('data-action="edit-network-ranges"'), role === 'admin');
  }
  const unavailable = views['discovery-sources'].render({ items: [], scanAllowlist: null, policy: { expiringDays: 14 } }).text;
  assert.match(unavailable, /Could not check the approved network ranges/);
  assert.doesNotMatch(unavailable, /No approved network ranges/);
});

test('a failed range lookup leaves saved jobs visible without assuming approval or a known block', async () => {
  const view = discoveryViews('admin', async (name) => {
    if (name === 'discoveryScanJobs') return { items: [{ ...scan, intervalSeconds: 60, nextRun: time }] };
    throw new Error('Unavailable');
  })['discovery-scan-jobs'];
  const jobs = view.render(await view.load()).text;
  assert.match(jobs, /Could not check the approved network ranges/);
  assert.match(jobs, /data-action="discovery-edit-scan" data-id="job"/);
  assert.doesNotMatch(jobs, /Scans are blocked|Run now|Next run|<time /);
});

test('a blank inventory separates missing observations from filtered results and explains the other sources', () => {
  const { discovery } = discoveryViews('viewer');
  const blank = discovery.render({ items: [], filter: {} }).text;
  assert.match(blank, /Find certificates that VERNIMP does not manage yet/);
  assert.match(blank, /lists every certificate it sees there\. It changes nothing/);
  for (const way of ['monitored-endpoints', 'ct-watches']) assert.ok(blank.includes(`href="#discovery/${way}"`), way);
  assert.match(blank, /href="#agents"/);
  assert.match(blank, /cannot tell which certificate is in use/);
  const filtered = discoveryViews('viewer', null, null, '#discovery?match=unmanaged').discovery.render({ items: [], total: 0, all: 3 }).text;
  assert.doesNotMatch(filtered, /does not manage yet/);
  assert.match(filtered, /None of the 3 certificates match/);
});

test('the inventory asks the server for its search, filters and order, and a sighting leads back to them', async () => {
  const calls = [];
  const views = discoveryViews('viewer', async (name, { query }) => {
    calls.push([name, { ...query }]);
    return { items: Array.from({ length: 50 }, (_, i) => ({ ...sighting, id: 's' + (i + 1) })), total: 700, all: 900, next: 'more' };
  }, (V) => { V.ui.clock.now = () => Date.parse('2026-12-01T00:00:00Z'); }, '#discovery?match=unmanaged&expiry=30&q=service&sort=-findings');
  const page = views.discovery.render({ ...await views.discovery.load({}) }).text;
  assert.deepEqual(calls[0], ['discoverySightings', { q: 'service', sort: '-findings', match: 'unmanaged', expiresBy: '2026-12-31T00:00:00.000Z', limit: '50' }]);
  assert.match(page, /id="discovery-filter-count">\d+ of 700 matching, 900 in total</);
  const back = '?match=unmanaged&amp;expiry=30&amp;q=service&amp;sort=-findings';
  assert.ok(page.includes('href="#discovery/sightings/s1' + back + '"'));
  const review = views['discovery-sighting'].render({ sighting, certificates: [], monitors: [] }, { match: 'unmanaged', expiry: '30', q: 'service', sort: '-findings' }).text;
  assert.ok(review.includes('href="#discovery' + back + '"'));
});

test('CT inventory shows the source name and preserves the sighting if source names are unavailable', async () => {
  const log = { ...sighting, place: 'ct:ct1', host: undefined, sourceId: source.id, presentedCerts: 0 };
  for (const available of [true, false]) {
    const { discovery } = discoveryViews('viewer', async (name) => {
      if (name === 'discoverySightings') return { items: [log] };
      if (name === 'discoverySources' && available) return { items: [source] };
      throw new Error('Unavailable');
    });
    const content = discovery.render(await discovery.load({})).text;
    assert.match(content, available ? /Local &lt;CT&gt;/ : /ct1/);
    assert.match(content, /#discovery\/sightings\/s1/);
  }
});

test('queued and running jobs keep refreshing and cannot be submitted a second time', () => {
  const views = discoveryViews('operator');
  for (const state of ['queued', 'running']) {
    const progress = { lastRunState: state, lastRunId: 'j1' };
    for (const [view, data] of [
      [views['discovery-scan-jobs'], { items: [{ ...scan, ...progress }], allowlist: ['127.0.0.1/32'] }],
      [views['discovery-ct-watches'], { items: [{ ...watch, ...progress }], sources: [source] }],
    ]) {
      assert.equal(view.busy(data), true);
      assert.match(view.render(data).text, /disabled[^>]*data-action="discovery-(run-scan|poll-ct)"/);
    }
    const run = views['discovery-scan-run'];
    const data = { job: { state }, items: [], counts: {} };
    assert.equal(run.busy(data), true);
    assert.match(run.render(data).text, /as endpoints are checked/);
    assert.equal(views['discovery-ct-watch'].busy({ watch: progress }), true);
  }
});

test('scan results separate observations, gaps and attempts with no final outcome', () => {
  const run = discoveryViews('viewer')['discovery-scan-run'];
  const data = {
    job: { id: 'j1', state: 'succeeded', updatedAt: time },
    items: ['observed', 'no_answer', 'refused', 'unknown'].map((outcome) => ({
      ...service, outcome, attempts: 1, outcomeAt: time, sightingId: outcome === 'observed' ? 's1' : '',
    })),
    counts: { observed: 1, no_answer: 1, refused: 1, unknown: 1 },
  };
  const mixed = run.render(data).text;
  assert.match(mixed, /Gaps \(3\)/);
  assert.match(mixed, /#discovery\/sightings\/s1/);
  assert.match(mixed, /Last seen/);
  assert.match(mixed, /Job updated/);
  assert.match(mixed, /#discovery\/sources/);
  const interrupted = run.render({ job: { state: 'cancelled' },
    items: [{ ...service, outcome: 'intended', attempts: 1, intentAt: time }], counts: { intended: 1 } }).text;
  assert.doesNotMatch(interrupted, /In progress/);
  assert.match(interrupted, /No final outcome/);
  assert.doesNotMatch(run.render({ job: { state: 'failed' }, items: [], counts: {} }).text, /results yet/i);
});

test('running scans prioritise leaf expiry, keep pending checks separate and bound large tables', () => {
  const view = discoveryViews('admin')['discovery-scan-run'];
  const item = (host, outcome, certificate) => ({ ...service, host, attempts: 1, outcome, certificate,
    sightingId: certificate && 's1', intentAt: time, outcomeAt: outcome === 'intended' ? null : time });
  const leaf = { names: ['site.example.test', 'other.example.test'], fingerprint: 'abbccd',
    issuer: 'CN=<Lab>', notAfter: time };
  const data = {
    job: { state: 'running', id: 'r1' }, counts: { intended: 3, observed: 7, no_answer: 12, unavailable: 193 },
    items: [
      ...Array.from({ length: 193 }, (_, i) => item(`192.0.2.${193 - i}`, 'unavailable')),
      ...Array.from({ length: 12 }, (_, i) => item(`timeout${i}.test`, 'no_answer')),
      ...Array.from({ length: 3 }, (_, i) => item(`started${i}.test`, 'intended')),
      ...Array.from({ length: 6 }, (_, i) => item(`site${i}.test`, 'observed', { ...leaf, notAfter: '2034-01-01T00:00:00Z' })),
      item('2001:db8::1', 'observed', leaf),
    ],
  };
  const result = (params) => view.render(data, params).text;
  const rows = (params) => result(params).split('<tbody')[1].split('</tbody>')[0];
  const count = (params) => rows(params).match(/<tr /g).length;
  assert.equal(count(), 7);
  const waiting = view.render({ ...data, counts: { intended: 1 }, items: [item('waiting.test', 'intended')] }).text;
  assert.match(waiting, /value="observed" selected.*No certificate recorded yet/s);
  assert.match(result(), /value="observed" selected/);
  assert.ok(view.holdRefresh({ paused: true }));
  assert.ok(!view.holdRefresh({ paused: false }));
  assert.match(result(), /Gaps \(205\)/);
  assert.doesNotMatch(rows(), /192\.0\.2|timeout|started/);
  assert.match(rows(), /\[2001:db8::1\]:443.*CN=&lt;Lab&gt;.*Expired.*site0\.test/s);
  assert.equal(count({ outcome: 'gap' }), 50);
  assert.equal(count({ outcome: 'gap', offset: 200 }), 5);
  assert.equal(count({ outcome: 'no_answer' }), 12);
  assert.equal(count({ outcome: '', query: 'other.EXAMPLE' }), 7);
  assert.equal(count({ outcome: 'gap', query: '192.0.2.10:443' }), 1);
  assert.match(rows({ outcome: 'unavailable' }), /192\.0\.2\.2:443.*192\.0\.2\.10:443/s);
  assert.match(result({ outcome: 'intended', query: '"<script>' }), /&quot;&lt;script&gt;.*No results match/s);
});

test('CT watch editor requires an explicit fallback choice and can turn it off', async () => {
  const alternate = { ...source, name: 'Alternate', id: 'ct2', settings: { baseUrl: 'https://other.example.test/' } };
  let open, form, submitted;
  discoveryViews('admin', (name, { body }) => { submitted = { name, body }; }, (V) => {
    V.actions.register = (action, callback) => { if (action === 'discovery-edit-watch') open = callback; };
    V.ui.openModal = () => ({ querySelector: () => ({ querySelector: () => null }) });
    V.forms = { mount: (_, config) => { form = config; } };
    V.current = { data: { items: [{ ...watch, fallbackSourceId: alternate.id }], sources: [source, alternate] } };
  });
  const field = () => form.fields.find((item) => item.name === 'fallbackSourceId');
  open({ dataset: {} });
  assert.equal(field().value, '');
  assert.equal(field().options[0].label, 'Off');
  assert.match(field().options[2].label, /other\.example\.test/);
  assert.match(field().hint, /sends the domain/);
  assert.match(field().validate(source.id, watch), /different source/);
  assert.equal(field().validate(alternate.id, watch), '');
  open({ dataset: { id: watch.id } });
  assert.equal(field().value, alternate.id);
  await form.onSubmit({ ...watch, fallbackSourceId: '' });
  assert.equal(submitted.name, 'updateDiscoveryCTWatch');
  assert.equal(submitted.body.fallbackSourceId, '');
});

test('CT watch fallback distinguishes selection from results and identifies both reporting sources', () => {
  const views = discoveryViews('viewer');
  const alternate = { ...source, name: 'Alternate <CT>', id: 'ct2' };
  const sources = [source, alternate];
  const pending = { ...watch, lastRunId: 'j1', lastRunState: 'queued', fallbackSourceId: alternate.id,
    lastFallbackReason: 'rate_limit', lastFallbackSourceId: alternate.id };
  const list = views['discovery-ct-watches'].render({ items: [pending], sources }).text;
  assert.match(list, /requested a pause.*Fallback selected for retry.*Alternate &lt;CT&gt;/s);
  assert.doesNotMatch(list, /Fallback results|Alternate <CT>/);
  const current = { ...pending, lastRunState: 'succeeded', lastPollSourceId: alternate.id };
  const item = { sighting: 's1', names: [service.host], class: 'unknown', sourceId: source.id, sourceIds: sources.map((s) => s.id) };
  const details = views['discovery-ct-watch'].render({ watch: current, source, sources, items: [item] }, {}).text;
  assert.match(details, /Fallback results from Alternate &lt;CT&gt;/);
  assert.match(details, /Reported by Local &lt;CT&gt;, Alternate &lt;CT&gt;/);
  assert.doesNotMatch(details, /Alternate <CT>/);
});

test('queued CT retries and a running check have different actions and guidance', () => {
  const views = discoveryViews('admin');
  const current = { ...watch, lastRunId: 'j1', lastRunState: 'queued' };
  const data = { watch: current, items: [], source, job: { nextRunAt: time, cause: { code: 'discovery_ct_poll_failed' } } };
  const view = views['discovery-ct-watch'];
  assert.match(view.render(data, {}).text, /try again.*earlier check.*#jobs\/j1/s);
  for (const job of [null, { nextRunAt: time, error: 'waiting' }]) {
    const queued = view.render({ ...data, job }, {}).text;
    assert.match(queued, /Check queued/);
    assert.doesNotMatch(queued, /Poll in progress|try again/);
  }
  assert.match(view.render({ ...data, watch: { ...current, lastRunState: 'running' } }, {}).text,
    /disabled[^>]*data-action="discovery-delete-watch"/);
  const buttons = (state) => views['discovery-ct-watches'].render({
    items: [{ ...current, lastRunState: state }], sources: [source],
  }).text;
  assert.match(buttons('running'), /disabled[^>]*data-action="discovery-delete-watch"/);
  assert.doesNotMatch(buttons('queued'), /disabled[^>]*data-action="discovery-delete-watch"/);
});

test('CT details distinguish a partial poll, failed or pending checks, a paused watch and a class filter', () => {
  const view = discoveryViews('viewer')['discovery-ct-watch'];
  const render = (values, items = []) => view.render({ watch: { ...watch, ...values }, items, source }).text;
  const success = { lastRunId: 'j1', lastRunState: 'succeeded' };
  assert.match(render({}), /No poll yet/);
  assert.match(render({ paused: true }), /administrator.*resume/);
  assert.match(render({ ...success, lastRunState: 'running' }), /in progress/i);
  assert.match(render({ ...success, lastRunState: 'failed' }), /#jobs\/j1/);
  assert.match(render(success), /No current issuances/);
  const partial = render({ ...success, lastPollPartial: true }, [{ sighting: 's1', names: [service.host], class: 'ours' }]);
  assert.match(partial, /Partial results/);
  assert.match(partial, /id="ct-issuance-add"/);
  assert.doesNotMatch(partial, /No current issuances/);
});

test('a failed source or timing lookup cannot erase CT entries or make a failed poll look current', async () => {
  const view = discoveryViews('operator', async (name) => {
    if (name === 'discoveryCTWatches') return { items: [{ ...watch, lastRunId: 'j1', lastRunState: 'failed' }] };
    if (name === 'ctIssuances') return { items: [{ sighting: 's1', names: [service.host], class: 'unknown' }] };
    throw new Error('Unavailable');
  })['discovery-ct-watch'];
  const content = view.render(await view.load({ id: watch.id }), { class: 'invalid' }).text;
  assert.match(content, /out of date/);
  assert.match(content, /#jobs\/j1/);
  assert.match(content, /#discovery\/sightings\/s1/);
  assert.doesNotMatch(content, /Job updated|No issuances/);
});

test('a precertificate and an incomplete network record don’t imply a live certificate', () => {
  const views = discoveryViews('admin');
  const incomplete = { ...sighting, presentedCerts: 0 };
  const logged = detail(views, [], { ...incomplete, sourceId: source.id, precertificate: true,
    chainPem: 'fixture', match: { status: 'candidate', rule: 'names' } });
  assert.match(logged, /Logged precertificate/);
  assert.match(logged, /Confirm the final certificate/);
  assert.doesNotMatch(logged, /Certificates presented|monitor-claim/);
  const gap = detail(views, [], incomplete);
  assert.match(gap, /#discovery\/scan-jobs/);
  assert.doesNotMatch(gap, /Public logs show issuance|monitor-claim/);
});

test('existing monitor detection distinguishes TLS names and survives a changed leaf', () => {
  const views = discoveryViews('admin');
  const monitor = { ...service, id: 'm1', name: '<existing>', sightingId: 'old-leaf' };
  const prior = detail(views, [monitor]);
  assert.match(prior, /#discovery\/monitored-endpoints\/m1/);
  assert.match(prior, /&lt;existing&gt;/);
  assert.match(detail(views, [{ ...monitor, lastStatus: 'unreachable' }]), /Unreachable/);
  assert.match(detail(views, [{ ...monitor, lastStatus: 'not_checked' }]), /Not checked/);
  assert.doesNotMatch(prior, /data-action="monitor-claim"/);
  assert.match(detail(views, [{ ...monitor, sni: 'other.example.test' }]), /data-action="monitor-claim"/);
  assert.match(detail(views, null), /could not check for existing monitors/);
  assert.doesNotMatch(detail(views, null), /data-action="monitor-claim"/);
});

test('a saved system draft leads an administrator to review a specific binding', () => {
  const x = { ...sighting, match: { status: 'candidate' }, claim: {
    certificateId: 'crt1', draft: { ...service, consumerId: 'target1', kind: 'service' },
  } };
  const admin = detail(discoveryViews('admin'), [], x);
  assert.match(admin, /href="#consumers\/target1\/bind\?certificate=crt1&amp;sighting=s1"/);
  assert.match(admin, /This server still uses its old certificate\. Review where the new one goes\./);
  assert.doesNotMatch(detail(discoveryViews('operator'), [], x), /\/bind\?certificate=/);
});

test('a monitor draft still needs a scheduled check and a candidate is not a verified match', () => {
  const views = discoveryViews('admin');
  const candidate = { ...sighting, match: { status: 'candidate', certificates: [{ certificateId: 'crt1', name: 'Site' }] } };
  assert.match(detail(views, [], candidate), /Compare fingerprints/);
  const x = { ...candidate, claim: { certificateId: 'crt1', draft: { ...service, mode: 'monitor_only' } } };
  assert.match(detail(views, [], x), /draft does not schedule checks/);
  assert.match(detail(views, [{ ...service, id: 'm', name: 'Site', paused: true }], x), /Paused/);
  assert.doesNotMatch(detail(views, [], x), /\/bind\?/);
});

test('current managed versions list findings separately from live sightings', async () => {
  const views = discoveryViews('viewer', async (name) => {
    assert.equal(name, 'discoveryManaged');
    return { items: [
      { certificateId: 'first', names: ['valid.example.test'], notAfter: time, fingerprint: 'b'.repeat(64), findings: [] },
      { certificateId: 'second', names: ['<expired>'], issuer: '<issuer>', notAfter: time, fingerprint: 'a'.repeat(64),
        findings: [{ code: 'discovery_expired' }, { code: 'discovery_key_reused' }] },
    ] };
  });
  const screen = views['discovery-managed'];
  const page = screen.render(await screen.load()).text;
  assert.ok(page.indexOf('#certificates/second') < page.indexOf('#certificates/first'));
  assert.match(page, /&lt;expired&gt;/);
  assert.match(page, /&lt;issuer&gt;/);
  assert.match(page, /Expired/);
  assert.match(page, /Public key reused/);
  assert.doesNotMatch(page, /Verified|<issuer>/);
  assert.match(screen.render({ items: [] }).text, /No managed versions/);
});

test('IP findings explain what the scan compared even with a matching inventory entry', () => {
  const views = discoveryViews('admin');
  const x = { ...sighting, host: '192.0.2.1', findings: [{ code: 'discovery_name_mismatch' }] };
  assert.match(detail(views, [], x), /scan checked.*192.0.2.1.*DNS name or wildcard/s);
  assert.doesNotMatch(detail(views, [], { ...x, host: service.host }), /scan checked/);
});

test('retry and replaced CT settings have different next steps', () => {
  const view = discoveryViews('admin')['discovery-ct-watch'];
  const render = (lastRunState, code) => view.render({ items: [], source, watch: { ...watch, lastRunId: 'old', lastRunState },
    job: { nextRunAt: time, cause: { code, evidence: { status: 429 } } } }, {}).text;
  assert.match(render('queued', 'discovery_ct_poll_failed'), /slow down.*try again/s);
  assert.match(render('needs_attention', 'discovery_ct_poll_stopped'), /Run a new check/);
});

test('a found certificate can be left to somebody else, and the page says who chose that', () => {
  const page = (role, x, quiet = []) => discoveryViews(role)['discovery-sighting'].render({ sighting: { ...sighting, issuerName: 'Example CA', ...x }, certificates: [], monitors: [], quiet }, {}).text;
  const offered = /data-action="found-certificate-elsewhere"/;
  assert.match(page('admin'), offered);
  for (const role of ['viewer', 'operator']) assert.doesNotMatch(page(role), offered, role);
  assert.doesNotMatch(page('admin', { sourceId: 'ct_crtsh' }), offered, 'a public log does not warn');
  // VERNIMP renews it, so its own warnings stay. One in the archive is nobody's.
  const held = (archived) => ({ match: { status: 'matched', rule: 'fingerprint', certificates: [{ certificateId: 'c', name: 'Wiki', ...(archived && { archived }) }] } });
  assert.doesNotMatch(page('admin', held()), /found-certificate-elsewhere|archive/);
  assert.match(page('admin', held(true)), /In the archive[^]*Restore it first[^]*found-certificate-elsewhere/);
  const choice = { covers: 'issuer', value: 'Example CA', by: 'Alex Example', at: time };
  const quiet = page('admin', {}, [choice]);
  assert.match(quiet, /does not warn about certificates from[^]*Example CA[^]*Alex Example[^]*data-action="host-certificate-watch"/);
  assert.doesNotMatch(quiet, offered);
  assert.match(page('viewer', {}, [choice]), /Alex Example/);
  assert.doesNotMatch(page('viewer', {}, [choice]), /host-certificate-watch/);
  // Each choice that counts is there, with its own way back.
  const both = page('admin', {}, [choice, { ...choice, covers: 'certificate', value: sighting.fingerprint, by: 'Kim Example' }]);
  assert.match(both, /Alex Example[^]*Kim Example/);
  assert.equal(both.match(/<div>VERNIMP does not warn about [^]*?\.<\/div>/g).length, 2, 'one element each, so that a narrow page keeps the sentence together');
  assert.deepEqual([...both.matchAll(/data-action="host-certificate-watch"[^>]*data-covers="(\w+)"/g)].map((m) => m[1]), ['issuer', 'certificate']);
  // A choice for one computer, or about another issuer, does not count here.
  for (const other of [{ ...choice, hostId: 'h' }, { ...choice, value: 'Other CA' }, { ...choice, covers: 'service' }]) assert.match(page('admin', {}, [other]), offered);
  // Without the list the page cannot know, so it offers nothing.
  assert.doesNotMatch(page('admin', {}, null), offered);
});

test('scan and monitor edits use the reviewed settings and ignore observations', async () => {
  const handlers = {}, revisions = [];
  let form;
  const job = { ...scan, revision: '1' };
  const endpoint = { id: 'm', name: 'Old', address: 'service.example.test:443', revision: 'before' };
  discoveryViews('admin', async (name, { body }) => {
    if (name === 'discoveryScanJobs') return { items: [{ ...job, ports: [{ port: 444, protocol: 'tls' }], lastRunState: 'running', revision: '2' }] };
    if (name === 'monitorEndpoint') return { endpoint: { ...endpoint, name: 'New', lastStatus: 'observed', revision: 'after' } };
    revisions.push(body.revision);
    if (['1', 'before'].includes(body.revision)) throw Object.assign(new Error(), { code: 'settings_changed' });
  }, (V) => {
    V.actions.register = (name, fn) => { handlers[name] = fn; };
    V.actions.context = () => null;
    V.forms.mount = (_, spec) => { form = spec; };
    V.ui.openModal = V.ui.$ = () => ({ append() {}, focus() {} });
    V.current = { data: { endpoint, items: [job], allowlist: ['127.0.0.1/32'] } };
  }, '', { createElement: () => ({}) });
  for (const [action, input, changed] of [
    ['discovery-edit-scan', { ports: ['445/tls'] }, /443\/tls.*444\/tls/],
    ['monitor-edit', { name: 'Draft', expiryDays: '' }, /Old.*New/],
  ]) {
    handlers[action]({ dataset: { id: job.id } });
    await assert.rejects(form.onSubmit(input), (error) => {
      assert.equal(error.review.changes.length, 1);
      assert.match(error.review.changes[0].text, changed);
      error.review.accept();
      return true;
    });
    await form.onSubmit(input);
  }
  assert.deepEqual(revisions, ['1', '2', 'before', 'after']);
});
