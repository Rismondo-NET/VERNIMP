import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function jobViews(role = 'admin') {
  const V = { app: { session: { user: { role } } }, actions: { register() {} }, api: { isSample: () => false, keyed() {} } };
  const ctx = vm.createContext({ window: { Vernimp: V }, URLSearchParams });
  for (const script of ['ui', 'parts', 'tables', 'model', 'pieces', 'causes', 'causes/discovery', 'views-ops']) {
    vm.runInContext(readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8'), ctx);
  }
  return V.views;
}

const oldSummary = 'The CT source returned a response VERNIMP could not read or that exceeded its limits.';
const poll = (code, evidence) => ({
  id: 'check', kind: 'discovery_ct_poll', state: 'needs_attention', subjectType: 'discovery_ct_watch',
  subjectId: 'old-watch', names: new Map(), steps: [], createdAt: '2026-01-02T00:00:00Z',
  cause: { code, evidence, summary: code === 'discovery_ct_invalid_response' ? oldSummary : 'CT request failed.' },
});

for (const code of ['discovery_ct_invalid_response', 'discovery_ct_http_error']) {
  test(code + ' explains HTTP 404 in job history without guessing fallback settings', () => {
    const views = jobViews();
    const job = poll(code, { host: 'crt.sh', status: 404 });
    const list = views.jobs.render({ jobs: [job], names: job.names }).text;
    const detail = views.job.render(job).text;
    for (const page of [list, detail]) {
      assert.match(page, /crt\.sh returned HTTP 404.*not found/i);
      assert.doesNotMatch(page, /could not read|exceeded its limits|fallback (?:is|was|selected)/i);
    }
    assert.match(detail, /HTTP status<\/dt><dd>404/);
    assert.match(detail, /HTTPS endpoint.*404 does not trigger/s);
    assert.match(detail, /timeouts or HTTP 429, 500, 502, 503 or 504.*Public logs.*Fallback log source.*Cert Spotter.*authorized.*domain/s);
    assert.match(detail, /href="#discovery\/sources"/);
    assert.doesNotMatch(list, /Next step|Cert Spotter/);
  });
}

test('other CT status codes preserve escaping and direct viewers to an administrator', () => {
  const page = jobViews('viewer').job.render(poll('discovery_ct_http_error', { status: 400, host: '<provider>' })).text;
  assert.match(page, /&lt;provider&gt; returned HTTP 400/);
  assert.match(page, /Ask an administrator.*HTTPS endpoint/);
  assert.doesNotMatch(page, /<provider>|404|data-action="discovery-edit/);
});

test('a missing host does not imply a provider and restricted roles get no Sources link', () => {
  const page = jobViews('scoped').job.render(poll('discovery_ct_http_error', { status: 404 })).text;
  assert.match(page, /The log source returned HTTP 404/);
  assert.doesNotMatch(page, /href="#discovery\/sources"|undefined returned|crt\.sh returned/);
});

test('a malformed or missing HTTP status never turns a read error into an endpoint diagnosis', () => {
  const views = jobViews();
  for (const status of [undefined, 200, [404], '404 extra', 404.5, 999]) {
    const page = views.job.render(poll('discovery_ct_invalid_response', { status })).text;
    assert.ok(page.includes(oldSummary));
    assert.doesNotMatch(page, /returned HTTP|Fallback log source/);
  }
});

test('a scheduled retry keeps its automatic next attempt and does not promise a provider switch', () => {
  const job = poll('discovery_ct_poll_failed', { host: 'logs.example.test', status: 429 });
  const page = jobViews().job.render({ ...job, state: 'queued', nextRunAt: job.createdAt }).text;
  assert.match(page, /slow down.*try again automatically/s);
  assert.doesNotMatch(page, /Fallback log source|returned HTTP 404|HTTPS endpoint/);
});
