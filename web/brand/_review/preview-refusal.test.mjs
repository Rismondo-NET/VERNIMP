import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');

/** The real API client with one answer for every request. */
function client(status, body) {
  const V = { app: { session: { user: { role: 'admin' }, csrfToken: 'synthetic' } } };
  const context = vm.createContext({ window: { Vernimp: V }, crypto, AbortSignal, URL, location: { protocol: 'https:' }, document: {},
    fetch: async (path) => (path.endsWith('/session') ? Response.json(V.app.session) : Response.json(body, { status })) });
  vm.runInContext(read('../../static/api.js'), context, { filename: 'api.js' });
  return V.api;
}
const refusal = (body) => client(502, body).call('preview', { params: { id: 'consumer' }, body: {} }).then(() => assert.fail('not refused'), (error) => error);

test('a refused preview speaks in the sentence of its cause', async () => {
  const summary = 'The credential does not allow the action. Create a new one.';
  const error = await refusal({ error: 'the credential cannot replace the certificate', cause: { code: 'flytimp_action_missing', severity: 'warning', summary } });
  assert.equal(error.message, summary);
  assert.equal(error.cause.code, 'flytimp_action_missing');
  assert.equal(error.status, 502);
});

test('a refused preview without a cause keeps the message of the server', async () => {
  assert.equal((await refusal({ error: 'the device returned an incomplete profile list' })).message, 'the device returned an incomplete profile list');
});
