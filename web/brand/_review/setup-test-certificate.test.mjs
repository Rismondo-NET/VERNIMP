// The line of the test certificate in the setup guide: what the server knows decides it, and it says what is true now.
// How it follows an order by itself in a browser is part of setup-guide-walk.mjs.
process.env.TZ = 'Europe/Vienna';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const NOW = Date.parse('2026-12-13T10:00:00Z');
const read = (name) => readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8');
const ca = (fields = {}) => ({ id: 'ca', name: 'Test CA', source: 'acme', environment: 'staging', status: 'ok', ...fields });
const certificate = (id, fields = {}) => ({ id, name: `${id}.example.test`, environment: 'staging', caProfileId: 'ca', caProfile: 'Test CA', totalBindings: 0, currentVersion: 0, notAfter: null,
  createdAt: '2026-12-13T09:00:00Z', status: { level: 'grey', code: 'not_issued' }, actions: { retryOrder: { allowed: true } }, ...fields });

function guide({ certificates = [], details = {}, cas = [ca()], step = 'dns', made } = {}) {
  const V = {
    views: {}, current: made ? { name: 'settings-setup', data: { made: { certificate: made } } } : {}, app: { session: { user: { role: 'admin' } } }, actions: { register() {} },
    approvals: {}, forms: {},
    api: { isSample: () => false, keyed() {}, ApiError: Error, ENDPOINTS: {}, async call(name, options) {
      const answers = { setupGuide: { step, steps: {} }, caProfiles: { caProfiles: cas }, dnsProfiles: { dnsProfiles: [{ id: 'dns', name: 'Zone', zones: ['example.test'], environment: 'staging', status: 'ok' }] },
        dnsProviders: { providers: [] }, certificates: { certificates }, certificateWithDestinations: details[options?.params?.id] || certificates.find((c) => c.id === options?.params?.id), caCatalogue: { cas: [] }, hosts: { hosts: [] } };
      if (!answers[name] || answers[name] instanceof Error) throw answers[name] || new Error(name);
      return answers[name];
    } },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, document: { querySelector: () => null, addEventListener() {} }, location: { hash: '' }, URL, URLSearchParams, Intl });
  for (const name of ['ui', 'model', 'parts', 'pieces', 'causes', 'causes/generic', 'repair', 'views-setup']) vm.runInContext(read(name), ctx);
  V.ui.clock.now = () => NOW;
  V.settingsTitle = () => '';
  return V;
}
const line = async (options) => {
  const V = guide(options), view = V.views['settings-setup'];
  const page = view.render(await view.load()).text;
  const markup = page.match(/<div data-setup-list="issuance"[^>]*>([^]*?)<\/ul><\/div>/)?.[1] || '';
  return { page, markup, text: markup.replace(/<[^>]+>/g, ' ').replace(/[\s\u00a0]+/g, ' ').trim() };
};
const failure = (status) => Object.assign(new Error('no answer'), { status });
const job = (fields) => ({ id: 'job', kind: 'issue', state: 'running', cause: null, updatedAt: '2026-12-13T09:59:00Z', ...fields });
const cause = { code: 'dns_not_visible', summary: 'The record for the name did not become visible.', severity: 'error', evidence: {} };

test('on a fresh visit the guide names the newest certificate without a system, and orders nothing for it', async () => {
  const shown = await line({ certificates: [certificate('early'), certificate('late', { createdAt: '2026-12-13T09:30:00Z' }),
    certificate('placed', { createdAt: '2026-12-13T09:40:00Z', totalBindings: 1 }),
    certificate('client', { createdAt: '2026-12-13T09:41:00Z', source: 'acme_server' }),
    certificate('real', { createdAt: '2026-12-13T09:42:00Z', environment: 'production' }),
    certificate('other', { createdAt: '2026-12-13T09:43:00Z', caProfileId: 'gone' }),
    certificate('ended', { createdAt: '2026-12-13T09:44:00Z', currentVersion: 1, notAfter: '2026-12-13T09:50:00Z' })] });
  assert.match(shown.text, /^Last certificate without a system: late\.example\.test .*Open certificate$/);
  assert.match(shown.markup, /href="#certificates\/late"/);
  assert.doesNotMatch(shown.markup, /data-action/);
  assert.doesNotMatch(shown.text, /early|placed|client|real|other|ended/);
  assert.match(shown.page, /Make a test certificate/);
  const none = await line({ certificates: [certificate('real', { environment: 'production' })] });
  assert.equal(none.text, '');
  assert.match(none.page, /Make a test certificate/);
  const production = await line({ certificates: [certificate('late')], cas: [ca({ environment: 'production' })] });
  assert.equal(production.text, '');
});

test('the line says how far the test certificate is, and never that a running order needs attention', async () => {
  const of = (fields) => line({ made: certificate('leaf'), details: { leaf: certificate('leaf', fields) } });
  for (const state of ['queued', 'running']) {
    const running = await of({ latestIssueJob: job({ state, nextRunAt: '2026-12-13T09:59:00Z' }), status: { level: 'running', code: 'running' } });
    assert.match(running.text, /Being issued…/);
    assert.match(running.markup, /is-running/);
    assert.doesNotMatch(running.text, /Needs attention|Issue…|Retry/);
  }
  const issued = await of({ currentVersion: 1, notAfter: '2027-03-01T00:00:00Z', latestIssueJob: job({ state: 'succeeded' }), status: { level: 'grey', code: 'unused' } });
  assert.match(issued.text, /Issued Valid until 1 Mar 2027\. It stays in VERNIMP until you deliver it\. Open certificate$/);
  assert.match(issued.markup, /is-green/);
  assert.doesNotMatch(issued.page, /Needs attention|Refresh/);
});

test('an order that failed says why and has the way on', async () => {
  const of = (fields) => line({ made: certificate('leaf'), details: { leaf: certificate('leaf', fields) } });
  const waits = await of({ latestIssueJob: job({ state: 'queued', error: 'no answer', cause, nextRunAt: '2026-12-13T10:05:00Z' }) });
  assert.match(waits.text, /Not issued yet .*did not become visible\. VERNIMP tries again .*11:05/);
  const failed = await of({ latestIssueJob: job({ state: 'needs_attention', error: 'no answer', cause }) });
  assert.match(failed.text, /Not issued .*did not become visible/);
  assert.match(failed.markup, /is-red/);
  assert.match(failed.markup, /data-action="retry-job"[^>]*data-job="job"/);
  const approval = await of({ latestIssueJob: job({ state: 'needs_attention', approvalQuestion: { action: 'retry', jobId: 'job' }, cause: { code: 'approval_missing', summary: 'x', severity: 'warning', evidence: {} } }) });
  assert.match(approval.text, /Waits for approval Approve the order on the page of the certificate/);
  assert.doesNotMatch(approval.markup, /retry-job/);
  const atCA = await of({ latestIssueJob: job({ state: 'queued' }), adcsRequest: { jobId: 'job', state: 'pending' } });
  assert.match(atCA.text, /Waits for approval at the CA/);
  const cancelled = await of({ latestIssueJob: job({ state: 'cancelled', error: 'Cancelled by an administrator.' }) });
  assert.match(cancelled.text, /Not issued Cancelled by an administrator\. Issue…/);
  const defined = await of({});
  assert.match(defined.text, /Not ordered .*Issue… Open certificate$/);
});

test('the guide stays with the certificate it made, also when a newer one appears', async () => {
  const other = certificate('other', { createdAt: '2026-12-13T09:59:00Z' });
  const shown = await line({ made: certificate('leaf'), certificates: [other, certificate('leaf')] });
  assert.match(shown.text, /^leaf\.example\.test .*Issue… Open certificate$/);
  assert.doesNotMatch(shown.text, /other|Last certificate/);
  assert.match(shown.page, /Make another test certificate/);
});

test('a version that must not be used is no success', async () => {
  const of = (fields) => line({ made: certificate('leaf'), details: { leaf: certificate('leaf', { currentVersion: 1, notAfter: '2027-03-01T00:00:00Z', state: 'valid', latestIssueJob: job({ state: 'succeeded' }), ...fields }) } });
  assert.match((await of({})).markup, /is-green/);
  for (const [fields, word] of [[{ state: 'revoked' }, 'Revoked'], [{ leakedKeyValid: true }, 'Key leaked'], [{ state: 'expired', notAfter: '2026-12-13T09:50:00Z' }, 'Expired']]) {
    const shown = await of(fields);
    assert.match(shown.text, new RegExp(`${word} It was issued, but must not be used\\. Open it to see why\\. Open certificate$`));
    assert.match(shown.markup, /is-red/);
    assert.doesNotMatch(shown.markup, /is-green|Valid until/);
  }
});

test('a read that failed says so, keeps what was confirmed and offers no order', async () => {
  for (const made of [undefined, certificate('leaf')]) {
    const shown = await line({ made, certificates: [certificate('leaf')], details: { leaf: failure(503) } });
    assert.match(shown.text, /Status unavailable Couldn’t check the order\. Trying again\. Open certificate$/);
    assert.doesNotMatch(shown.text, /Not ordered|Nothing was asked|Issue…/);
  }
  const running = await line({ made: certificate('leaf', { latestIssueJob: job() }), details: { leaf: failure(503) } });
  assert.match(running.text, /Being issued… Couldn’t check the order\. Trying again\. Open certificate$/);
  const valid = { currentVersion: 1, notAfter: '2027-03-01T00:00:00Z', state: 'valid', latestIssueJob: job({ state: 'succeeded' }) };
  const cached = await line({ made: certificate('leaf', valid), details: { leaf: failure(503) } });
  assert.match(cached.text, /Issued Couldn’t check the certificate\. Trying again\. Open certificate$/);
  assert.doesNotMatch(cached.markup, /is-green|Valid until/);
  const revoked = await line({ made: certificate('leaf', valid), certificates: [certificate('leaf', { ...valid, state: 'revoked' })], details: { leaf: failure(503) } });
  assert.match(revoked.text, /Revoked Couldn’t check the certificate/);
  assert.match(revoked.markup, /is-red/);
  const gone = await line({ made: certificate('leaf'), details: { leaf: failure(404) } });
  assert.equal(gone.text, '');
});
