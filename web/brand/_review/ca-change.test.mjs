import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const now = '2026-03-01T10:00:00Z';
const checkedAt = '2026-03-01T09:59:00Z';
const configuredAt = '2026-03-01T09:58:00Z';
const validity = { notBefore: '2026-01-01T00:00:00Z', notAfter: '2027-01-01T00:00:00Z' };
const fp = 'a'.repeat(64);
const old = 'b'.repeat(64);
function fixture() {
  return {
    id: 'ca/1', name: 'Lab <CA>', environment: 'lab', asOf: now,
    generations: [{ id: 'g', profileId: 'ca/1', generation: 1, active: true, name: 'Lab <CA>', kind: 'subordinate',
      crlNextUpdate: validity.notAfter, chain: [
        { ...validity, subject: 'CN=Intermediate', fingerprint: 'c'.repeat(64) },
        { ...validity, subject: 'CN=Root', fingerprint: 'd'.repeat(64), notAfter: '2026-08-01T00:00:00Z' },
      ] }],
    certificates: [{ id: 'c/1', name: 'TLS <cert>', versions: [
      { ...validity, id: 'new', generationId: 'g', number: 2, fingerprint: fp },
      { ...validity, id: 'old', generationId: 'g', number: 1, fingerprint: old },
    ] }],
    services: [{ name: 'Mail <proxy>', host: 'mail.invalid', port: 443, sni: 'mx.invalid', bindingId: 'b&1',
      consumerId: 'd/1', certificateId: 'c/1', intendedVersionId: 'new', checkedAt, configuredAt, configuredFingerprint: fp,
      fingerprint: fp, chainResult: 'trusted', nameMatch: true }],
  };
}

function consolePlan(role = 'viewer', sample = false, browser = {}) {
  const calls = [];
  const V = { views: {}, app: { session: { user: { role } } }, actions: { register() {} },
    api: { isSample: () => sample, call: async (method, { params }) => { calls.push([method, params.id]); return fixture(); } } };
  const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams, ...browser });
  for (const script of ['ui', 'views-templates', 'views-issuingca', 'views-ca-change']) {
    vm.runInContext(readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8'), ctx);
  }
  const view = V.views['issuing-ca-change-plan'];
  return { calls, view, V, render: (plan) => view.render(plan).text };
}

test('CA detail links to a read-only plan with CA, version, chain and binding identity', async () => {
  const { calls, view, render, V } = consolePlan();
  const ca = { ...fixture(), generations: [], policy: { ekuTemplate: 'tls_server' } };
  const detail = V.views['issuing-ca'].render({ ca, revocations: [], profiles: [] }).text;
  assert.match(detail, /href="#settings\/ca\/vernimp\/ca%2F1\/change-plan">Plan CA change/);
  const page = render(await view.load({ id: ca.id }));
  assert.deepEqual(calls, [['caChangePlan', ca.id]]);
  for (const part of ['Client trust is unknown', 'Earliest expiry · CN=Root', 'CN=Intermediate', 'Inspect CA chain (2)',
    'TLS &lt;cert&gt; · version 2', 'Server chain · trusted · TLS name matches', 'Mail &lt;proxy&gt;', 'SNI mx.invalid',
    '#certificates/c%2F1', '#consumers/d%2F1?binding=b%261', 'Check remaining copies', 'Review CA publications']) {
    assert.ok(page.includes(part), part);
  }
  assert.doesNotMatch(page, /<proxy>|<CA>|<cert>|\/renew"|verified|<form|data-action="(?!reload-view)/i);
  assert.match(consolePlan('admin').render(fixture()), /ca%2F1\/renew">Review CA renewal/);
});

test('older, revoked, mismatched and unproven versions have distinct outcomes', () => {
  const { render } = consolePlan();
  const p = fixture();
  const svc = p.services[0];
  svc.configuredAt = validity.notBefore;
  assert.match(render(p), /Read-back is stale/);
  svc.configuredAt = configuredAt;
  svc.fingerprint = svc.configuredFingerprint = old;
  assert.match(render(p), /Live leaf differs from delivery plan/);
  svc.intendedVersionId = 'old';
  assert.match(render(p), /Older version observed/);
  p.certificates[0].versions[1].revoked = true;
  assert.match(render(p), /Revoked leaf observed/);
  svc.fingerprint = fp;
  assert.match(render(p), /Check certificate selection/);
  svc.configuredFingerprint = fp;
  svc.intendedVersionId = 'new';
  svc.nameMatch = false;
  assert.match(render(p), /TLS name mismatch/);
  svc.nameMatch = true;
  svc.chainResult = 'untrusted';
  assert.match(render(p), /Review server chain result/);
  p.certificates[0].versions[0].generationId = 'unrelated';
  const page = render(p);
  assert.match(page, /No matching signing generation/);
  assert.match(page, /Live leaf differs or is unknown/);
  assert.doesNotMatch(page, /TLS &lt;cert&gt; · version 2/);
});

test('only admins can download the displayed public CA paths without another request', async () => {
  for (const [role, sample] of [['viewer', false], ['operator', false], ['admin', true]]) {
    assert.doesNotMatch(consolePlan(role, sample).render(fixture()), /download-ca-plan/);
  }
  const files = [], revoked = [], errors = [];
  let click, blob;
  const { V, calls, view, render } = consolePlan('admin', false, {
    Blob, setTimeout: (callback) => callback(),
    URL: { createObjectURL(file) { blob = file; return 'blob:plan'; }, revokeObjectURL(url) { revoked.push(url); } },
    document: { createElement: () => ({ click() { files.push(this.download); } }) },
  });
  V.ui.toast = (text) => errors.push(text);
  const plan = await view.load({ id: 'ca/1' });
  plan.incomplete = true;
  plan.generations[0].incomplete = false;
  const page = render(plan);
  assert.match(page, /CA profile ID · ca\/1/);
  assert.match(page, /vernimpd compare-trust ca-plan.json client-cas.pem/);
  assert.doesNotMatch(page, /type="file"|<form|verified/i);
  assert.doesNotMatch(render({ ...plan, generations: [] }), /download-ca-plan/);
  view.bind({ querySelector: () => ({ addEventListener(event, fn) { assert.equal(event, 'click'); click = fn; } }) }, plan);
  click();
  assert.deepEqual(files, ['ca-plan.json']);
  assert.deepEqual(revoked, ['blob:plan']);
  assert.equal(blob.type, 'application/json');
  assert.deepEqual(JSON.parse(await blob.text()), {
    id: 'ca/1', asOf: now, incomplete: true,
    generations: [{ profileId: 'ca/1', generation: 1, kind: 'subordinate', active: true, incomplete: false,
      chain: [{ ...validity, fingerprint: 'c'.repeat(64) },
        { ...validity, fingerprint: 'd'.repeat(64), notAfter: '2026-08-01T00:00:00Z' }] }],
  });
  plan.generations[0].chain = Array(33).fill(plan.generations[0].chain[0]);
  click();
  assert.match(errors[0], /limits/);
  V.app.session.user.role = 'viewer';
  click();
  assert.equal(errors.length, 1);
  assert.equal(files.length, 1);
  assert.deepEqual(calls, [['caChangePlan', plan.id]]);
});

test('failed, future, stale, replaced and unordered checks never establish current service use', () => {
  const { render } = consolePlan();
  for (const [changes, reason] of [
    [{ checkedAt: null }, 'Check time missing'], [{ checkedAt: validity.notAfter }, 'in the future'],
    [{ configuredAt: null }, 'Read-back time unknown'], [{ configuredAt: now }, 'Check predates read-back'],
    [{ checkedAt: '2026-02-28T09:00:00Z', configuredAt: validity.notBefore }, 'Check is stale'],
    [{ problem: 'rollback' }, 'Review the rollback check'], [{ problem: 'failed' }, 'Latest check failed'],
    [{ problem: 'superseded' }, 'Delivery superseded'], [{ problem: 'no_endpoint' }, 'No live endpoint'],
    [{ chainResult: 'unreachable' }, 'Latest check failed'],
    [{ paused: true }, 'Service paused'], [{ fingerprint: 'not-a-fingerprint' }, 'No usable live fingerprint'],
  ]) {
    const p = fixture();
    Object.assign(p.services[0], changes);
    const page = render(p);
    assert.ok(page.includes(reason), reason);
    assert.match(page, /Collect evidence/);
    assert.doesNotMatch(page, /TLS &lt;cert&gt; · version 2|Server chain · trusted|Test the replacement with clients/);
  }
});

test('monitor intervals, ambiguous matches and earlier parent expiry stay visible', () => {
  const p = fixture();
  const { render } = consolePlan();
  p.services = [{ monitorId: 'm/1', name: 'Watch', fingerprint: old, intervalSeconds: 30, checkedAt, nameMatch: true, chainResult: 'trusted' }];
  assert.match(render(p), /Older version observed/);
  assert.match(render(p), /#discovery\/monitored-endpoints\/m%2F1/);
  p.services[0].intervalSeconds = 29;
  assert.match(render(p), /Check is stale/);
  p.services[0].intervalSeconds = 30;
  p.certificates.push({ ...p.certificates[0], id: 'different' });
  assert.match(render(p), /Live leaf differs or is unknown/);
  p.generations[0].chain[1].notAfter = now;
  const page = render(p);
  assert.match(page, /Resolve before switching/);
  assert.match(page, /Expired/);
  assert.match(page, /Review CA chain validity/);
});

test('restricted, missing and incomplete data do not create an all-clear', async () => {
  for (const [role, sample] of [['scoped', false], ['requester', false], ['admin', true]]) {
    const { calls, view } = consolePlan(role, sample);
    assert.equal(await view.load({ id: 'ca/1' }), null);
    assert.deepEqual(calls, []);
  }
  const { view, render, V } = consolePlan();
  await assert.rejects(view.load({ id: 'other' }), /Reload the CA/);
  V.api.call = async () => { throw new Error('unavailable'); };
  await assert.rejects(view.load({ id: 'ca/1' }), /unavailable/);
  const p = fixture();
  p.incomplete = true;
  p.generations = p.services = [];
  p.certificates[0].versions = [];
  const page = render(p);
  for (const message of ['No signing generation', 'No issued version', 'Some dependencies may be missing', 'No linked services']) {
    assert.ok(page.includes(message), message);
  }
});
