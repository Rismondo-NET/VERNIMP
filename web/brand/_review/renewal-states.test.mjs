// What the console says and offers for each state of a stopped order, a rolled back delivery and a leaked key.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const NOW = Date.parse('2026-03-01T10:00:00Z');
const AT = '2026-03-01T09:00:00Z';
const plain = (value) => JSON.parse(JSON.stringify(value ?? null));

function consoleFor(role = 'admin', answers = {}, more = []) {
  const calls = [];
  const V = {
    views: {}, app: { session: { user: { role } }, reload() {} }, current: { name: '', data: {} },
    api: { isSample: () => false, keyed: () => ({}), call: async (name) => { calls.push(name); return answers[name]; } },
    approvals: { certificatePanel: () => '', perform: (spec) => spec, renewalButton: () => '' },
    monitor: { versionTrust: () => '' }, templates: { certificateTemplateDetail: () => '' },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams, Intl, location: { origin: 'https://console.example.test' },
    document: { querySelector: () => ({ addEventListener() {} }) } });
  for (const script of ['ui', 'tables', 'model', 'pieces', 'causes', 'causes/generic', 'causes/dns', 'causes/renewal', 'causes/binding', 'views-teams', 'views-certs', 'views-replace', 'repair', ...more])
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  V.ui.clock.now = () => NOW;
  V.calls = calls;
  return V;
}

const order = (code, evidence = {}, more = {}) => ({ id: 'order', kind: 'issue', subjectType: 'certificate', subjectId: 'cert', state: 'needs_attention', createdAt: AT, updatedAt: AT,
  error: 'raw text', cause: { code, summary: 'DNS provider Lab DNS stopped it.', severity: 'error', evidence }, ...more });
const certificate = (issueJob, more = {}) => ({ id: 'cert', name: 'Portal', names: ['portal.example.test'], environment: 'lab', state: 'valid', actions: { forceRenew: { allowed: true }, retryOrder: { allowed: true }, issue: { allowed: true } },
  dnsProfiles: [], versions: [], currentVersion: 0, totalBindings: 0, rows: [], caProfileId: 'ca', caProfile: 'Lab CA', issueJob, ...more });
const page = (V, c) => V.views.certificate.render(c).text;
const primaries = (text) => [...text.matchAll(/<(?:button|a)[^>]*class="[^"]*\bprimary\b[^"]*"[^>]*>([^<]*)/g)].map((m) => m[1].trim());

test('the main button of a stopped order repairs its cause, and the retry comes after the repair', () => {
  const V = consoleFor();
  for (const [code, evidence, label, retry] of [
    ['credential_rejected', { dnsProfileId: 'dns' }, 'Replace credential…', false],
    ['dns_tsig_key_rejected', { dnsProfileId: 'dns' }, 'Replace credential…', false],
    ['ca_eab_rejected', { caProfileId: 'ca' }, 'Replace credential…', false],
    ['ca_eab_required', { caProfileId: 'ca' }, 'Enter EAB credential…', false],
    ['device_unreachable', { dnsProfileId: 'dns', endpoint: 'ns1.example.test:53' }, 'Check DNS provider…', false],
    ['device_unreachable', { caProfileId: 'ca' }, 'Check CA…', false],
    ['credential_rejected', { caProfileId: 'ca' }, 'Open CA profile', false],
  ]) {
    const text = page(V, certificate(order(code, evidence)));
    assert.deepEqual(primaries(text), [label], `${code} ${JSON.stringify(evidence)}`);
    assert.equal(/data-action="retry-job"/.test(text), retry, `${code}: a retry beside the repair`);
    assert.match(text, /DNS provider Lab DNS stopped it\./);
  }
  const replaced = order('credential_rejected', { dnsProfileId: 'dns', credentialReplaced: true });
  const repaired = page(V, certificate(replaced));
  assert.deepEqual(primaries(repaired), ['Continue order…']);
  assert.deepEqual(primaries(page(consoleFor('operator'), certificate(replaced))), ['Retry issuing']);
  assert.doesNotMatch(repaired, /<dt>Credential replaced|>true</);
});

test('an order stopped by a leaked key names the next step, and the retry is not the main button', () => {
  for (const role of ['admin', 'operator']) {
    const text = page(consoleFor(role), certificate(order('key_leaked')));
    assert.deepEqual(primaries(text), []);
    assert.match(text, /Ask the holder of the key to create a new one and to send a new request\./);
    assert.match(text, /data-action="retry-job"/);
  }
});

test('a retried order keeps its old cause and is no stopped order any more', () => {
  const { repair } = consoleFor();
  const soon = '2026-03-01T10:05:00Z';
  const waits = (more) => repair.waits({ state: 'queued', error: 'no answer', cause: { code: 'x', severity: 'error' }, updatedAt: AT, nextRunAt: soon, ...more });
  assert.equal(waits(), true);
  assert.equal(waits({ error: '' }), false, 'retried: due now, the error is cleared, the cause is the old one');
  assert.equal(waits({ updatedAt: soon }), false, 'started now, with a server clock that is ahead of the browser');
  assert.equal(waits({ nextRunAt: AT }), false, 'due');
  assert.equal(waits({ cause: null }), false, 'the CA is still working');
  assert.equal(waits({ cause: { code: 'x', severity: 'info' } }), false);
  assert.equal(waits({ state: 'running' }), false);
});

test('an order between two attempts offers the test and says when it continues', () => {
  const V = consoleFor();
  const waits = order('device_unreachable', { dnsProfileId: 'dns' }, { state: 'queued', nextRunAt: '2026-03-01T10:05:00Z' });
  const text = page(V, certificate(waits));
  assert.deepEqual(primaries(text), ['Check DNS provider…']);
  assert.match(text, /Next automatic attempt: 1 Mar 2026/);
  assert.doesNotMatch(text, /data-action="retry-job"/);
  assert.match(page(V, certificate({ ...waits, nextRunAt: AT })), /The order is being processed/);
});

test('without the permission the page says who can repair it, and an approval is still asked first', () => {
  const operator = page(consoleFor('operator'), certificate(order('credential_rejected', { dnsProfileId: 'dns' })));
  assert.deepEqual(primaries(operator), []);
  assert.match(operator, /Ask an administrator to replace the credential of the DNS provider/);
  const V = consoleFor();
  assert.equal(V.repair.order(order('approval_missing', {}, { approvalQuestion: { action: 'retry' } })), null);
  assert.equal(V.repair.order(order('failed')), null, 'nothing is known: the retry stays');
  assert.deepEqual(primaries(page(V, certificate(order('failed')))), ['Retry issuing']);
});

test('one place says which repair belongs to a cause', () => {
  const { repair } = consoleFor();
  const of = (code, evidence, object) => { const r = repair.of({ code, evidence }, object); return r && [r.kind, r.type, r.id].join(' '); };
  for (const code of ['credential_rejected', 'dns_provider_authentication_failed', 'dns_tsig_key_rejected']) assert.equal(of(code, { dnsProfileId: 'd' }), 'credential dns_profile d', code);
  for (const code of ['device_unreachable', 'dns_provider_unreachable', 'dns_provider_unavailable']) assert.equal(of(code, { dnsProfileId: 'd' }), 'silent dns_profile d', code);
  for (const code of ['ca_eab_rejected', 'ca_eab_required']) assert.equal(of(code, { caProfileId: 'c' }), 'eab ca_profile c', code);
  assert.equal(of('credential_rejected', { connectionProfileId: 'p' }), 'credential connection_profile p');
  assert.equal(of('device_unreachable', {}, { type: 'connection_profile', id: 'p' }), 'silent connection_profile p', 'the cause does not name the connection');
  assert.equal(of('device_unreachable', {}, { type: 'certificate', id: 'x' }), null);
  assert.equal(of('device_unreachable', {}), null);
  assert.equal(repair.of(null, { type: 'connection_profile', id: 'p' }), null, 'solved meanwhile: there is no cause');
  assert.equal(of('credential_rejected', { caProfileId: 'c' }), null, 'no input repairs an ACME account');
  assert.equal(of('key_leaked', { dnsProfileId: 'd' }), null);
  // The step for the lists: the dialog for an administrator, also to continue after the credential was replaced.
  const cause = { code: 'credential_rejected', evidence: { dnsProfileId: 'd', dnsProfile: 'Lab DNS' } };
  assert.deepEqual(plain(repair.step(cause).data), { type: 'dns_profile', id: 'd', kind: 'credential', name: 'Lab DNS' });
  assert.equal(repair.step({ ...cause, evidence: { ...cause.evidence, credentialReplaced: true } }).label, 'Continue order…');
  assert.equal(repair.step({ ...cause, evidence: { ...cause.evidence, credentialReplaced: true, retryRunning: true } }), null, 'it already goes on');
  for (const role of ['viewer', 'operator', 'requester', 'scoped']) assert.equal(consoleFor(role).repair.step(cause), null, role);
  // Without a name the sentence still names the kind of thing.
  assert.match(repair.of({ code: 'credential_rejected', evidence: { dnsProfileId: 'd' } }).name, /^the DNS provider$/);
});

test('a delivery that the connection stopped is repaired at the connection', () => {
  const V = consoleFor();
  const consumer = { profile: { id: 'p', name: 'Example firewall', host: 'fw.example.test', port: 443, status: 'credential_rejected' }, manifest: { capabilities: {} } };
  const stopped = (code, evidence = {}) => ({ id: 'dep', state: 'needs_attention', failure: { code, evidence } });
  const fix = V.repair.delivery(stopped('credential_rejected'), consumer);
  assert.equal(fix.action, 'open-repair');
  assert.deepEqual(plain(fix.data), { type: 'connection_profile', id: 'p', kind: 'credential', name: 'Example firewall', delivery: 'dep' });
  assert.match(fix.note, /^Example firewall rejected the stored credential/);
  assert.equal(V.repair.delivery(stopped('credential_rejected', { credentialReplaced: true }), consumer).label, 'Continue delivery…');
  assert.equal(V.repair.delivery({ ...stopped('credential_rejected'), state: 'succeeded' }, consumer), null);
  const own = V.repair.delivery(stopped('credential_rejected'), { ...consumer, manifest: { connection: { credential_kind: 'certificate_assertion' } } });
  assert.equal(own.href, '#consumers/connections/p', 'a sign-in with a certificate is renewed on the connection');
  const silent = V.repair.delivery(stopped('device_unreachable'), { ...consumer, profile: { ...consumer.profile, status: 'ok' } });
  assert.equal(silent.label, 'Check connection…');
  assert.match(silent.note, /Example firewall \(fw\.example\.test:443\) did not answer/);
  assert.deepEqual(Object.keys(plain(consoleFor('viewer').repair.delivery(stopped('credential_rejected'), consumer))), ['note'], 'a viewer gets a sentence, no action');
});

test('a rolled back delivery says what is served, until when, and what happens next', () => {
  const V = consoleFor();
  const say = (more) => V.model.redeliveryText({ restored: true, servedVersion: 2, servedUntil: '2026-04-01T10:00:00Z', attempts: 2, limit: 10, ...more });
  assert.match(say({ state: 'scheduled', nextAttemptAt: '2026-03-01T16:00:00Z' }), /^Version 2 is still served and expires on 1 Apr 2026.*Next automatic attempt: 1 Mar 2026.*\(3 of 10\)\.$/);
  assert.match(say({ state: 'scheduled', nextAttemptAt: AT }), /now due/);
  assert.match(say({ state: 'exhausted', note: 'All 10 attempts were used.' }), /All 10 attempts were used\.$/);
  assert.equal(say({ state: 'stopped', restored: false, note: 'Choose Deliver again.' }), 'Choose Deliver again.');
  assert.equal(V.model.redeliveryText(null), '');
  assert.match(say({ servedVersion: undefined, servedDiffers: true, state: 'scheduled', nextAttemptAt: AT }), /^The previous certificates are still served\. The first expires on 1 Apr 2026/);
  const binding = (redelivery) => ({ id: 'b', endpoints: [], versions: [{ number: 3 }], redelivery,
    deployment: { state: 'rolled_back', versionNumber: 3, bindings: [{ bindingId: 'b' }], failure: { code: 'served_other_certificate' } } });
  for (const [state, primary] of [['scheduled', false], ['exhausted', true], ['off', true], ['stopped', true]]) {
    const next = V.model.nextStep(binding({ state, note: 'x', restored: true }));
    assert.deepEqual([next.kind, next.label, next.primary], ['deliver', 'Deliver again', primary], state);
  }
});

test('the overview counts a renewal once, by its issuance, and every binding decides', () => {
  const V = consoleFor();
  const d = (more) => ({ certificateId: 'a', consumerId: 'x', versionNumber: 2, mode: 'deploy', state: 'succeeded', stage: 'verified', issuedAt: AT, updatedAt: AT, verifiedAt: AT, bindings: [], ...more });
  const none = { total: 0, delivered: 0, verified: 0, failed: 0, replaced: 0, undelivered: 0 };
  const count = (list, certificates = []) => plain(V.model.renewals(list, certificates, NOW));
  const is = (list, want, why, certificates) => assert.deepEqual(count(list, certificates), { ...none, ...want }, why);
  const back = { state: 'rolled_back', verifiedAt: null };
  is([d({}), d(back)], { total: 1, delivered: 1, verified: 1 });
  is([d(back), d({})], { total: 1, failed: 1 });
  is([d({ state: 'pending', verifiedAt: null })], { total: 1 }, 'still in progress');
  is([d({ versionNumber: 3 }), d(back)], { total: 2, delivered: 1, verified: 1, replaced: 1 }, 'a newer version took its place');
  is([d({}), d({ consumerId: 'y', state: 'needs_attention', verifiedAt: null })], { total: 1, failed: 1 }, 'one place is still open');
  // Two bindings of one consumer: the second delivery repeats only one of them.
  const at = (id, state = 'verified') => ({ bindingId: id, state, verifiable: true });
  is([d({ bindings: [at('b1')] }), d({ ...back, bindings: [at('b1', 'restored'), at('b2', 'restored')] })], { total: 1, failed: 1 }, 'the other binding did not get it');
  is([d({ bindings: [at('b1')] }), d({ bindings: [at('b2')] })], { total: 1, delivered: 1, verified: 1 });
  is([d({ bindings: [at('b1'), at('b2', 'bound')] })], { total: 1, delivered: 1 }, 'one binding without a live check');
  is([d({ versionNumber: 3, bindings: [at('b1')] }), d({ ...back, bindings: [at('b1', 'restored'), at('b2', 'restored')] })], { total: 2, delivered: 1, verified: 1, failed: 1 }, 'the newer version went elsewhere');
  // The date of issuance decides, not that of a later change.
  is([d({ issuedAt: '2026-01-01T00:00:00Z' })], {}, 'issued before, delivered again now');
  is([d({ versionNumber: 1 }), d({ mode: 'import' }), d({ retired: true })], {});
  is([d({}), d({ certificateId: 'b' })], { total: 2, delivered: 2, verified: 2 });
  // A renewal that no delivery carried is counted and named.
  const c = (more) => ({ id: 'a', currentVersion: 2, issuedAt: AT, ...more });
  is([], { total: 1, undelivered: 1 }, '', [c()]);
  is([d({})], { total: 1, delivered: 1, verified: 1 }, 'not twice', [c()]);
  is([], {}, '', [c({ currentVersion: 1 }), c({ issuedAt: '2026-01-01T00:00:00Z' }), c({ source: 'scep' }), c({ currentVersion: 0, issuedAt: null })]);
});

test('a certificate in use says where, since when, how that is known and when it renews', () => {
  const place = (more = {}, consumer = {}, binding = {}) => {
    const id = consumer.id || 'x';
    return { consumer: { id, name: 'Example firewall', bindings: [], ...consumer }, next: { kind: 'none' }, binding: { id: 'b' + id, label: 'Admin', certificateId: 'cert', versions: [{ number: 2 }], endpoints: [{ host: 'fw.example.test', port: 443, fingerprintMatch: true, nameMatch: true, chainResult: 'trusted', servedFingerprint: 'aa', checkedAt: AT }],
      deployment: { id: 'd', mode: 'deploy', state: 'succeeded', stage: 'verified', versionNumber: 2, verifiedAt: AT, boundAt: AT, endpoints: [], bindings: [{ bindingId: 'b' + id, state: 'verified', verifiable: true }], ...more }, ...binding } };
  };
  const said = (rows, more = {}, role) => {
    const c = certificate(null, { currentVersion: 2, versions: [{ id: 'v2', number: 2, notAfter: '2026-05-01T00:00:00Z' }], notAfter: '2026-05-01T00:00:00Z', renewalStartsAt: '2026-04-01T00:00:00Z', totalBindings: rows.length, rows, ...more });
    return /<p class="next-step ?([^"]*)" role="status" data-in-use>(.*?)<\/p>/s.exec(page(consoleFor(role), c))?.slice(1).map((x) => x.replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim());
  };
  const [tone, text] = said([place()]);
  assert.equal(tone, 'is-fine');
  assert.match(text, /^In use on Example firewall since 1 Mar 2026, \d\d:00 \S+, seen live\. Renews by itself on 1 Apr 2026\.$/);
  assert.match(said([place(), place({}, { id: 'y', name: 'Mail gateway' })])[1], /^In use on Example firewall and Mail gateway since .*, seen live\./);
  assert.match(said([place(), place({}, { id: 'y' }), place({}, { id: 'z' })])[1], /^In use on 3 systems since/);
  // Without a live check it never claims one, and says no time.
  const unseen = place({ stage: 'bound', verifiedAt: null, bindings: [{ bindingId: 'bx', state: 'bound', verifiable: false }] }, {}, { verification: 'none', endpoints: [] });
  assert.doesNotMatch(said([unseen])[1], /seen live|since/);
  assert.doesNotMatch(said([place({}, { id: 'y' }), unseen])[1], /since/);
  assert.match(said([unseen])[1], /No live check is available/);
  assert.match(said([place({}, { id: 'y' }), unseen])[1], /1 of 2 bindings seen live\. The others have no live check/);
  // It promises no renewal by itself when something stands in its way.
  for (const [more, consumer, next] of [
    [{ paused: true }, {}, /Renewal is paused\.$/], [{ renewalSource: 'held' }, {}, /Renewal is on hold\.$/],
    [{ approvalNeededBy: '2026-04-01T00:00:00Z' }, {}, /The next renewal needs an approval by 1 Apr 2026\.$/],
    [{ approvalNeededBy: '2026-04-01T00:00:00Z', approvalGap: 'deliver' }, {}, /The next delivery needs an approval by 1 Apr 2026\.$/],
    [{}, { paused: true }, /The next delivery waits: Example firewall is paused\.$/],
  ]) {
    const [t, words] = said([place({}, consumer)], more);
    assert.equal(t, '');
    assert.match(words, next);
    assert.doesNotMatch(words, /by itself/);
  }
  // Until the newest version arrives, the page says what is served and when the next attempt runs, once.
  const V = consoleFor();
  const back = place({ state: 'rolled_back', stage: 'bound', bindings: [{ bindingId: 'bx', verifiable: true }], failure: { code: 'served_other_certificate' } }, {},
    { redelivery: { state: 'scheduled', restored: true, servedVersion: 1, servedUntil: '2026-04-01T10:00:00Z', attempts: 0, limit: 10, nextAttemptAt: '2026-03-01T12:00:00Z' } });
  back.next = V.model.nextStep(back.binding);
  const waiting = page(V, certificate(null, { currentVersion: 2, versions: [{ id: 'v2', number: 2, notAfter: '2026-05-01T00:00:00Z' }], renewalStartsAt: '2026-04-01T00:00:00Z', totalBindings: 1, rows: [back] }));
  assert.match(waiting, /<strong>Not in use yet\.<\/strong>[\s\S]*Version 1 is still served[\s\S]*Next automatic attempt/);
  assert.equal(waiting.match(/Next automatic attempt/g).length, 1);
  assert.deepEqual(primaries(waiting), []);
  // Each binding names its own revoked version, when it was seen and how.
  const use = (version, more = {}) => ({ version, seenAt: AT, live: true, ...more });
  const revokedAt = (number) => ({ id: 'v' + number, number, notAfter: '2026-05-01T00:00:00Z', acmeRevocation: { state: 'revoked', reasonCode: 1, requestedAt: AT } });
  const revoked = [place({}, {}, { revokedInUse: [use(2)] }), place({ versionNumber: 1 }, { id: 'y', name: 'Mail gateway' }, { revokedInUse: [use(1, { live: false })] })];
  const bad = page(V, certificate(null, { state: 'revoked', currentVersion: 2, versions: [revokedAt(2), revokedAt(1)], totalBindings: 2, rows: revoked }));
  const words = bad.replace(/<[^>]+>/g, '').replace(/\s+/g, ' ');
  assert.match(words, /Example firewall · fw\.example\.test:443 still uses the revoked version 2\. Seen live 1 Mar 2026/);
  assert.match(words, /Mail gateway · fw\.example\.test:443 still uses the revoked version 1\. Read back 1 Mar 2026/);
  assert.deepEqual(primaries(bad), ['Renew now…']);
  // An older revoked version at one binding is told too, although the newest version is fine.
  assert.equal(said([place(), place({ versionNumber: 1 }, { id: 'y' }, { revokedInUse: [use(1)] })]), undefined);
  // An older version, another certificate on the endpoint or a missing check is not the good end.
  assert.equal(said([place({ versionNumber: 1 })]), undefined);
  assert.equal(said([place({ state: 'rolled_back' })]), undefined);
  assert.equal(said([place(), place({ state: 'needs_attention' }, { id: 'y' })]), undefined);
});

test('the steps for a leaked key follow the mark and what is observed, for everybody who opens the page', () => {
  const V = consoleFor();
  const keyLeaked = { at: AT, by: 'j.doe' };
  const v = (number, more = {}) => ({ id: 'v' + number, number, notAfter: '2027-01-01T00:00:00Z', keyFingerprint: 'k' + number, ownedAcme: true, serial: 'ab', ...more });
  const old = (number, more = {}) => v(number, { keyLeaked, ...more });
  const place = (versionNumber, state = 'succeeded', more = {}, id = 'b') => ({ next: { kind: 'none' }, consumer: { id: 'x', name: 'Example firewall', bindings: [] }, binding: { id, label: 'Admin', certificateId: 'cert', versions: [],
    endpoints: [{ host: 'fw.example.test', port: 443, fingerprintMatch: true, nameMatch: true, chainResult: 'trusted', servedFingerprint: 'aa', checkedAt: AT }], ...more,
    deployment: { id: 'd', mode: 'deploy', state, stage: state === 'succeeded' ? 'verified' : 'bound', versionNumber, verifiedAt: AT, bindings: [{ bindingId: id, state: 'verified', verifiable: true }], endpoints: [] } } });
  const c = (versions, rows, more = {}) => certificate(null, { versions, currentVersion: versions[0].number, rows, totalBindings: rows.length, ...more });
  const progress = (...args) => V.leakedKey.progress(c(...args));
  const text = (...args) => { const [W, data, route] = args; return W.views.certificate.render(data, route).text; };
  const words = (html) => html.replace(/<[^>]+>/g, '').replace(/\s+/g, ' ');

  assert.equal(progress([v(2), v(1)], []), null, 'no report, no steps');
  assert.equal(progress([old(1)], []).replacement, null);
  assert.equal(progress([old(2), old(1)], []).left.length, 2, 'every version with the mark is revoked');
  const open = progress([v(2), old(1)], [place(2, 'rolled_back')]);
  assert.deepEqual([open.replaced, open.open.length], [false, 1]);
  const unconfirmed = progress([v(2), old(1, { acmeRevocation: { state: 'unknown' } })], []);
  assert.deepEqual([unconfirmed.left.length, unconfirmed.unconfirmed.length, unconfirmed.done], [0, 1, false], 'an unconfirmed revocation is neither done nor sent again');
  assert.equal(progress([v(2), old(1, { notAfter: '2026-02-01T00:00:00Z' })], []).done, true, 'an expired version needs no step');

  // The mark alone brings the steps, without anything in the address, with one main button at a time.
  const first = text(V, c([old(1)], [place(1)]));
  assert.match(words(first), /Replace the leaked key.*Reported by j\.doe on 1 Mar 2026.*Renew with a new private key Next/);
  assert.deepEqual(primaries(first), ['Renew now…']);
  assert.doesNotMatch(first, /data-in-use|data-action="key-leaked"/);
  assert.match(first, /Remove leaked mark…/);
  assert.match(words(first), /1NewestKey leaked/);
  assert.match(words(first), /Delivery blocked/);
  const second = text(V, c([v(2), old(1)], [place(2)]));
  assert.match(words(second), /The binding uses version 2, seen live\./);
  assert.deepEqual(primaries(second), ['Revoke version 1…']);
  // The head, the list, the overview row and the reports share one state. It is never green while the key is valid.
  const state = (more) => plain(V.ui.certificateState({ state: 'valid', leakedKeyValid: true, ...more }));
  for (const s of ['valid', 'renewal_due', 'paused']) assert.deepEqual(state({ state: s }), ['error', 'Key leaked'], s);
  assert.deepEqual(state({ state: 'revoked' }), ['error', 'Revoked']);
  assert.deepEqual(state({ state: 'expired' }), ['error', 'Expired']);
  assert.deepEqual(state({ leakedKeyValid: undefined }), ['success', 'Valid']);
  assert.match(words(text(V, c([old(1)], [place(1)], { state: 'valid', leakedKeyValid: true }))), /Status Key leaked/);
  // A viewer and an operator see the same steps, without the buttons of an administrator.
  for (const role of ['viewer', 'operator']) {
    const seen = text(consoleFor(role), c([old(1)], [place(1)]));
    assert.match(words(seen), /Replace the leaked key.*Renew with a new private key Next/, role);
    assert.deepEqual(primaries(seen), [], role);
    assert.doesNotMatch(seen, /key-not-leaked|revoke-leaked/, role);
  }
  // What VERNIMP did not see live, it says before the revocation.
  const store = place(2, 'succeeded', { verification: 'none', endpoints: [] }, 'b2');
  store.binding.deployment.bindings[0].state = 'bound';
  assert.match(words(text(V, c([v(2), old(1)], [place(2), store]))), /1 of 2 bindings have no live check\. Make sure there that the new version is used\./);
  // A rollback went back to the version with the leaked key: the service runs, the step stays open.
  const back = place(2, 'rolled_back', { redelivery: { state: 'scheduled', restored: true, servedVersion: 1, attempts: 0, limit: 10, nextAttemptAt: '2026-03-01T12:00:00Z' } });
  assert.match(words(text(V, c([v(2), old(1)], [back]))), /Still to do: Example firewall · fw\.example\.test:443\..*rolled back to the version with the leaked key, so that the service keeps running/);
  assert.match(words(text(V, c([v(2), old(1, { ownedAcme: false })], []))), /VERNIMP cannot revoke at Lab CA\. Revoke version 1 there, serial ab, then remove the mark/);
  // After the last revocation the steps stay until they are closed, and end only when the key is replaced everywhere.
  const revoked = { acmeRevocation: { state: 'revoked', reasonCode: 1, requestedAt: AT } };
  const done = c([v(2), old(1, revoked)], [place(2)]);
  assert.match(words(text(V, done, { leaked: '1' })), /Leaked key replaced.*No version with the leaked key is valid any more/);
  assert.match(text(V, done), /data-in-use/);
  assert.doesNotMatch(text(V, done), /id="leaked-key"/);
  const early = words(text(V, c([old(1, revoked)], [place(1)]), { leaked: '1' }));
  assert.match(early, /Replace the leaked key.*Renew with a new private key Next/);
  assert.doesNotMatch(early, /Leaked key replaced/);
  // The requester holds the key: nothing is reissued here, and no version is called its replacement.
  const refusal = 'This private key was reported as leaked. A new certificate needs a new key and a new request.';
  const requester = { requesterKey: true, renewalSource: 'held', renewalProblem: 'leaked_key', renewalStartsAt: null, actions: { forceRenew: { allowed: false, reason: refusal }, retryOrder: { allowed: false, reason: refusal } } };
  const held = text(V, c([old(2), old(1)], [], requester));
  assert.match(words(held), /Get a certificate with a new private key Next The requester holds the private key\. They create a new key, send a new request and install the new certificate\./);
  assert.match(words(held), /Revoke versions 1, 2 To do Services that still use the old version can fail/);
  assert.match(words(held), /Renewal starts On hold\s?A renewal would use the leaked key again/);
  assert.deepEqual(primaries(held), []);
  assert.doesNotMatch(words(held), /Next step\./);
  assert.doesNotMatch(words(held), /different key|Renew with a new private key|repairing this account/);
  const withdrawn = words(text(V, c([old(1, revoked)], [], requester), { leaked: '1' }));
  assert.match(withdrawn, /Leaked key no longer valid.*No version with the leaked key is valid any more/);
  assert.doesNotMatch(withdrawn, /Leaked key replaced/, 'nobody saw the new certificate');
  // An archived certificate has nothing to replace. Its version is still revoked.
  const archived = words(text(V, c([old(1)], [], { archived: true })));
  assert.match(archived, /Replace the leaked key.*Revoke version 1 Next/);
  assert.doesNotMatch(archived, /Renew with a new private key/);
});
