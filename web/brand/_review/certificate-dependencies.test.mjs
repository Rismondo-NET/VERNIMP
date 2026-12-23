import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const read = '2026-03-01T10:00:00Z';
const checked = '2026-03-01T10:01:00Z';
const old = 'a'.repeat(64);
const current = 'b'.repeat(64);
const versions = [current, old].map((fingerprint, i) => ({
  id: 'v' + (2 - i), number: 2 - i, fingerprint, notAfter: '2099-01-01T00:00:00Z',
}));

function consoleView(role = 'viewer') {
  const handlers = new Map();
  const V = {
    views: {}, app: { session: { user: { role } } }, actions: { register: (name, fn) => handlers.set(name, fn) },
    api: { isSample: () => false }, approvals: { certificatePanel: () => '', loadPeople: () => [] },
    monitor: { versionTrust: () => '' }, templates: { certificateTemplateDetail: () => '' },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams });
  for (const script of ['ui', 'tables', 'model', 'pieces', 'causes', 'views-teams', 'views-certs']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  }
  V.ui.clock.now = () => Date.parse(checked);
  return V;
}

const endpoint = (extra = {}) => ({
  host: 'login.example.test', port: 443, configuredReadAt: read, configuredFingerprint: current,
  checkedAt: checked, servedFingerprint: current, fingerprintMatch: true, nameMatch: true, chainResult: 'trusted', ...extra,
});
function row(id, endpoints = [endpoint()], place = {}) {
  const binding = {
    id, certificateId: 'cert', kind: 'listener', label: 'Login', endpoints, versions,
    deployment: { id: 'd-' + id, mode: 'deploy', state: 'succeeded', stage: 'verified', versionNumber: 2, versionFingerprint: current,
      bindings: [{ bindingId: id, state: 'verified', verifiable: true, ...place }] },
  };
  return { consumer: { id: 'web', name: 'Web', bindings: [binding] }, binding, next: { kind: 'none' } };
}
const certificate = rows => ({
  id: 'cert', ownerTeamId: 'team', name: 'Portal', names: ['login.example.test'], environment: 'lab', state: 'valid',
  actions: {}, dnsProfiles: [], versions, currentVersion: 2, totalBindings: rows.length, rows,
});
function panel(V, data) {
  const page = V.views.certificate.render(data).text;
  const section = page.match(/<section [^>]*aria-labelledby="panel-certificate-dependencies">([\s\S]*?)<\/section>/);
  assert.ok(section, 'certificate dependency panel');
  return section[1].replace(/\s+/g, ' ');
}

test('compares consumers and endpoints, counting each binding once and separating fingerprint, chain and name', () => {
  const a = row('one', [
    endpoint({ configuredFingerprint: old.toUpperCase() }),
    endpoint({ host: 'other.example.test', sni: 'mail.example.test', servedFingerprint: old, fingerprintMatch: false }),
  ]);
  const b = row('two', [endpoint({ chainResult: 'untrusted', nameMatch: false })]);
  b.consumer.id = 'east';
  b.consumer.name = 'East <proxy>';
  const page = panel(consoleView(), certificate([a, b]));
  assert.match(page, /Compare 2 bindings across 2 consumers · 1 with older versions/);
  assert.equal((page.match(/data-label="Intended">Version 2/g) || []).length, 3);
  assert.match(page, /data-label="Configured">Version 1 <strong>· Older version/);
  assert.match(page, /data-label="Live check">Version 1 <strong>· Older version<\/strong><small>Fingerprint differs/);
  assert.match(page, /other.example.test:443 · SNI mail.example.test/);
  assert.match(page, /data-detail="certificate-dependencies"/);
  assert.match(page, /binding=one" data-id="dependency-0"/);
  assert.match(page, /binding=one" data-id="dependency-1"/);
  assert.match(page, /East &lt;proxy&gt;.*Login/);
  assert.match(page, /Verified by fingerprint<\/small><small>Chain · Not trusted · Name mismatch/);
  assert.match(page, /href="#consumers\/east\?binding=two"/);
  assert.doesNotMatch(page, /data-action=|<proxy>|missing evidence/);
});

test('unknown, empty, stale and failed checks cannot establish an older version or verification', () => {
  const a = row('one', [
    endpoint({ configuredFingerprint: null, checkedAt: null }),
    endpoint({ configuredFingerprint: '', servedFingerprint: old, checkedAt: '2026-02-28T10:00:00Z' }),
    endpoint({ servedFingerprint: null, fingerprintMatch: false, error: 'private error' }),
    endpoint({ configuredReadAt: null, configuredFingerprint: old, servedFingerprint: 'd'.repeat(64), fingerprintMatch: false }),
  ]);
  const b = row('two', []);
  b.binding.deployment = null;
  const page = panel(consoleView(), certificate([a, b]));
  for (const message of ['2 with missing evidence', 'No read-back', 'Nothing selected', 'Check predates read-back',
    'No live check recorded', 'Live check failed', 'Read-back time unknown', 'No endpoint reported', 'No delivery plan']) {
    assert.ok(page.includes(message), message);
  }
  assert.doesNotMatch(page, /with older versions|Verified by fingerprint|private error/);
});

test('read-back only, import, superseded and unrelated delivery places never imply live verification', () => {
  const a = row('api', [], { state: 'bound', verifiable: false, readBackOnly: true, configuredFingerprint: old, configuredReadAt: read });
  a.binding.verification = 'none';
  const page = panel(consoleView(), certificate([a]));
  assert.match(page, /1 with older versions/);
  assert.match(page, /Read-back only/);
  assert.doesNotMatch(page, /Verified|missing evidence/);
  for (const change of [{ mode: 'import' }, { supersededBy: 'later' }, { bindings: [{ bindingId: 'other' }] }]) {
    const b = row('api', [], { configuredFingerprint: old, configuredReadAt: read });
    Object.assign(b.binding.deployment, change, { endpoints: [endpoint({ host: 'historical.example.test', servedFingerprint: old })] });
    const output = panel(consoleView(), certificate([b]));
    assert.match(output, change.mode ? /Import only/ : /No delivery plan/);
    assert.doesNotMatch(output, /historical.example.test|with older versions|Verified by fingerprint/);
  }
});

test('an older plan alone is not a residual reference, even when history is available', () => {
  const a = row('one', [endpoint({ fingerprintMatch: false })]);
  Object.assign(a.binding.deployment, { versionNumber: 1, versionFingerprint: old });
  const page = panel(consoleView(), certificate([a]));
  assert.match(page, /data-label="Intended">Version 1/);
  assert.match(page, /Fingerprint differs/);
  assert.doesNotMatch(page, /with older versions|Verified by fingerprint/);
});

test('a live older leaf can match the delivery without proving trust or the current version', () => {
  const a = row('one', [endpoint({ configuredFingerprint: null, servedFingerprint: old, nameMatch: null, chainResult: null })]);
  Object.assign(a.binding.deployment, { versionNumber: 1, versionFingerprint: old });
  const page = panel(consoleView(), certificate([a]));
  assert.match(page, /1 with older versions · 1 with missing evidence/);
  assert.match(page, /Live check">Version 1 <strong>· Older version<\/strong><small>Verified by fingerprint/);
  assert.match(page, /Chain · Not checked · Name not checked/);
  a.binding.deployment.bindings[0].state = 'bound';
  const unverified = panel(consoleView(), certificate([a]));
  assert.match(unverified, /Fingerprint matches/);
  assert.doesNotMatch(unverified, /Verified by fingerprint/);
});

test('after rollback only the matching rollback probe can identify a residual live leaf', () => {
  const a = row('one', [endpoint()]);
  const d = a.binding.deployment;
  d.state = 'rolled_back';
  d.rollbackEndpoints = [endpoint({ bindingId: 'one', sni: 'other.example.test', servedFingerprint: old })];
  const absent = panel(consoleView(), certificate([a]));
  assert.match(absent, /No check after rollback/);
  assert.doesNotMatch(absent, /with older versions|Verified by fingerprint/);
  d.rollbackEndpoints.push(endpoint({ bindingId: 'one', servedFingerprint: old }));
  const restored = panel(consoleView(), certificate([a]));
  assert.match(restored, /1 with older versions/);
  assert.match(restored, /Observed after rollback/);
  assert.doesNotMatch(restored, /Verified by fingerprint|Fingerprint differs/);
});

test('uses only scoped destinations for this certificate and offers renewal navigation to managers', async () => {
  for (const access of ['read', 'manage']) {
    const V = consoleView('scoped');
    const a = row('site/one');
    a.consumer.bindings.push({ ...a.binding, certificateId: 'foreign', id: 'hidden', label: 'Unrelated' });
    const answers = {
      teamAccess: { teams: [{ id: 'team', access }] }, adapters: { adapters: [] }, approvals: { approvals: [] },
      certificateWithDestinations: { ...certificate([a]), destinations: [a.consumer], latestIssueJob: null },
    };
    V.api.call = async name => {
      assert.ok(Object.hasOwn(answers, name), name);
      return answers[name];
    };
    const data = await V.views.certificate.load({ id: 'cert' });
    const page = panel(V, data);
    assert.match(page, /href="#consumers\/web\?binding=site%2Fone"/);
    assert.doesNotMatch(page, /Unrelated|binding=hidden|force-renew|probe-binding|data-action="deliver"/);
    assert.equal(page.includes('data-action="show-renewal"'), access === 'manage');
  }
  const c = certificate([row('one')]);
  assert.match(panel(consoleView('admin'), c), /data-action="show-renewal" data-id="cert">Review renewal options/);
  assert.doesNotMatch(panel(consoleView('operator'), c), /Review renewal options/);
});

test('empty scope and incomplete destinations stay distinct, with no management view for external sources', () => {
  const V = consoleView();
  const c = certificate([]);
  assert.match(panel(V, c), /No managed bindings are visible/);
  const partial = panel(V, { ...c, totalBindings: 3 });
  assert.match(partial, /binding list may be incomplete/);
  assert.doesNotMatch(partial, /No managed bindings|3 bindings/);
  const changed = panel(V, { ...certificate([row('one')]), bindingIds: ['replaced'] });
  assert.match(changed, /binding list may be incomplete/);
  assert.doesNotMatch(changed, /replaced/);
  for (const source of ['csr', 'acme_server']) {
    assert.doesNotMatch(V.views.certificate.render({ ...c, source }).text, /Certificate dependencies/);
  }
});
