import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const STOPS = { appeared: 'the secret was created by someone else meanwhile', replaced: 'the secret was deleted and created again', deleted: 'the secret was deleted' };

test('a Kubernetes stop shows its reason, also after a rollback, and offers no retry of the old plan', () => {
  const V = { app: { session: { user: { role: 'admin' } } } };
  const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'causes', 'causes/generic', 'causes/adapter_kubernetes', 'model'])
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  const codes = Object.entries(STOPS).map(([name, short]) => [`kubernetes_secret_${name}`, short]);
  codes.push(['kubernetes_certificate_changed', 'the certificate, chain or key in the secret was changed']);
  for (const [code, short] of codes) {
    const cause = { code, severity: 'error', summary: `Server sentence for ${code}.`, evidence: { namespace: 'shop', secret: 'shop-tls', rollback: false } };
    assert.match(V.causes.block(cause).text, new RegExp(`Server sentence for ${code}`));
    assert.equal(V.causes.retryable(cause), false, code);
    const delivery = { state: 'failed', mode: 'deploy', failure: cause };
    assert.equal(V.model.canRetryJob({ kind: 'deploy', state: 'failed', subjectType: 'deployment', cause }, delivery), false, code);
    const rollback = { code: 'rollback_failed', severity: 'error', summary: 'The rollback failed.', evidence: { rollbackCode: code } };
    assert.ok(V.causes.block(rollback).text.includes(short), code);
    assert.equal(V.causes.retryable(rollback), false, code);
  }
  // Another attempt reads the secret again, so this one may be retried.
  assert.equal(V.causes.retryable({ code: 'kubernetes_secret_changed' }), true);
});
