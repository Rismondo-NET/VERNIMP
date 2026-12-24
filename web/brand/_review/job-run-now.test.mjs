// "Try now" on the page of a waiting job. Invented data, no browser.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const soon = new Date(Date.now() + 3600e3).toISOString();
function page(job, role = 'admin') {
  const V = { app: { session: { user: { role } } }, actions: { register() {} }, api: { isSample: () => false, keyed() {} } };
  const ctx = vm.createContext({ window: { Vernimp: V }, URLSearchParams });
  for (const script of ['ui', 'parts', 'tables', 'model', 'pieces', 'causes', 'views-ops'])
    vm.runInContext(readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8'), ctx);
  return V.views.job.render({ id: 'job_1', kind: 'issue', state: 'queued', subjectType: 'certificate', subjectId: 'cert_1', names: new Map(), steps: [],
    createdAt: '2026-01-02T00:00:00Z', nextRunAt: soon, ...job }).text;
}
const button = (text) => /<button[^>]*data-action="run-job-now"[^>]*>[^<]*<\/button\s*>/.exec(text)?.[0] || '';

test('a waiting job offers the next attempt now, once', () => {
  const text = page({});
  assert.match(button(text), /data-job="job_1".*>Try now</);
  assert.equal(text.match(/run-job-now/g).length, 1);
  assert.match(text, /Next attempt/);
});

test('a job that is due, running or stopped does not', () => {
  for (const job of [{ nextRunAt: '2026-01-02T00:00:00Z' }, { nextRunAt: undefined }, { state: 'running' }, { state: 'needs_attention' }, { state: 'succeeded' }])
    assert.equal(button(page(job)), '', JSON.stringify(job));
});

test('a requested pause and a missing role say why', () => {
  assert.match(page({ cause: { code: 'device_rate_limited', summary: 'x', evidence: {} } }), /asked for a pause/);
  assert.match(button(page({}, 'viewer')), /disabled/);
});
