import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function jobPages(state, phase, attempts, kind = 'issue') {
  const V = { app: { session: { user: { role: 'admin' } } }, actions: { register() {} }, api: { isSample: () => false, keyed() {} } };
  const ctx = vm.createContext({ window: { Vernimp: V }, URLSearchParams });
  for (const script of ['ui', 'tables', 'model', 'pieces', 'causes', 'causes/generic', 'views-ops']) {
    vm.runInContext(readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8'), ctx);
  }
  const job = {
    id: 'job', kind, state, names: new Map(), subjectType: kind === 'issue' ? 'certificate' : 'deployment', subjectId: 'item',
    createdAt: '2026-01-02T00:00:00Z', nextRunAt: state === 'queued' ? '2026-01-02T00:05:00Z' : null,
    steps: [{ name: 'read', state: 'retry', outcome: 'failed_retryable', attempts }],
    cause: { code: 'device_rate_limited', summary: 'The service asked us to wait.', evidence: { stepRetry: { attempts, limit: 8, phase } } },
  };
  return [V.views.jobs.render({ jobs: [job], names: job.names }).text, V.views.job.render(job).text];
}

test('Jobs shows both the step budget and the scheduled retry without asking for manual action', () => {
  for (const kind of ['issue', 'deploy']) {
    for (const page of jobPages('queued', 'slow', 4, kind)) {
      assert.match(page, /Automatic attempt 5 of 8 for this step.*waiting longer/);
      assert.match(page, /datetime="2026-01-02T00:05:00Z"/);
      assert.match(page, /The service asked us to wait/);
      assert.doesNotMatch(page, /retry-job|before retrying|Next step|reached its limit/);
    }
  }
  const [, early] = jobPages('queued', 'quick', 1);
  assert.match(early, /Automatic attempt 2 of 8/);
  assert.doesNotMatch(early, /waiting longer/);
});

test('step exhaustion preserves the cause and never promises another step attempt', () => {
  const pages = jobPages('needs_attention', 'exhausted', 8);
  for (const page of pages) {
    assert.match(page, /This step reached its limit of 8 attempts/);
    assert.match(page, /The service asked us to wait/);
    assert.doesNotMatch(page, /will be retried|Retry scheduled|Automatic attempt|waiting longer/);
  }
  assert.match(pages[1], /Attempt failed/);
  assert.match(pages[1], /data-action="retry-job"/);
});

test('stale or malformed retry evidence cannot announce a new attempt or a false stop', () => {
  for (const args of [['queued', 'exhausted', 8], ['cancelled', 'slow', 4], ['needs_attention', 'slow', 4], ['queued', 'slow', 10]]) {
    for (const page of jobPages(...args)) {
      assert.doesNotMatch(page, /Automatic attempt|waiting longer|reached its limit/);
    }
  }
});
