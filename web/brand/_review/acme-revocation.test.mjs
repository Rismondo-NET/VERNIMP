import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function review(role = 'admin') {
  const V = {
    views: {}, app: { session: { user: { role } } },
    api: { isSample: () => false }, approvals: { certificatePanel: () => '', perform: (spec) => spec },
    monitor: { versionTrust: () => '' }, templates: { certificateTemplateDetail: () => '' },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams, document: {
    querySelector(selector) { assert.equal(selector, '#acme-reason-2'); return { value: '4' }; },
  } });
  for (const script of ['ui', 'tables', 'model', 'pieces', 'causes', 'views-teams', 'views-certs']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  }
  V.ui.clock.now = () => Date.parse('2026-03-01T10:00:00Z');
  const v = { id: 'v2', number: 2, serial: 'abcdef', fingerprint: 'b'.repeat(64), notAfter: '2099-01-01T00:00:00Z', ownedAcme: true };
  const data = { id: 'cert', name: 'Portal', names: ['login.example.test'], environment: 'lab', state: 'valid',
    actions: {}, dnsProfiles: [], versions: [v], currentVersion: 2, totalBindings: 0, rows: [], caProfileId: 'ca', caProfile: 'Lab CA' };
  V.current = { data };
  return { v, data, page: () => V.views.certificate.render(data).text,
    start: () => V.actions.run('revoke-acme-version', { dataset: { id: 'v2' } }) };
}

test('ACME revocation reviews a single version with its reason and consequences', () => {
  const { v, data, page, start } = review();
  assert.match(page(), /Review revocation/);
  data.rows.push({ consumer: { name: 'Portal gateway' } });
  const spec = start();
  assert.equal(spec.typedTarget, 'Portal');
  assert.equal(spec.question.action, 'acme_revoke_version');
  assert.equal(spec.question.reasonCode, 4);
  assert.match(spec.body.text, /Portal gateway/);
  assert.match(spec.body.text, /Superseded/);
  assert.match(spec.body.text, /No replacement is ordered/);
  assert.doesNotMatch(spec.body.text, /enrolled this certificate/);
  data.scepProfileId = 'est_1';
  assert.match(start().body.text, /cannot renew again unless you choose “Superseded”/, 'the certificates of a device that follow this one');
  assert.match(spec.body.text, /renewal schedule stays unchanged/);
  const [name, { params, body }] = spec.request();
  assert.equal(name, 'revokeACMEVersion');
  assert.equal(params.versionId, v.id);
  assert.equal(body.caProfileId, 'ca');
  assert.equal(body.fingerprint, v.fingerprint);
  assert.equal(body.reasonCode, 4);
});

test('unowned, expired and withdrawn versions offer no revocation and an unknown outcome is not called revoked', () => {
  const { v, page, start } = review();
  assert.doesNotMatch(review('operator').page(), /Review revocation/);
  v.ownedAcme = false;
  assert.doesNotMatch(page(), /Review revocation/);
  v.ownedAcme = true;
  v.acmeRevocation = { state: 'unknown', reasonCode: 4, requestedAt: '2026-03-01T09:00:00Z' };
  assert.match(page(), /Revocation unconfirmed/);
  assert.doesNotMatch(page(), /Review revocation|Revoked by the CA|Delivery bundle/);
  assert.equal(start(), undefined);
  v.acmeRevocation.state = 'revoked';
  assert.match(page(), /Revoked by the CA/);
  delete v.acmeRevocation;
  v.notAfter = '2025-01-01T00:00:00Z';
  assert.doesNotMatch(page(), /Review revocation/);
});
