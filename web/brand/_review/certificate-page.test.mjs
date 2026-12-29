// The list of certificates and the page of one (views-certificates.js), with every script of the console and invented
// answers of the server. No server, no browser and no account.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';
import { leafKeys } from './leaf-keys.mjs';

const web = new URL('../../static/', import.meta.url);
const read = (name) => readFileSync(new URL(name, web), 'utf8');
const NOW = Date.parse('2026-12-23T08:00:00Z'), DAY = 864e5;
const at = (days) => new Date(NOW + days * DAY).toISOString();

export function consoleOf(role = 'admin') {
  const node = () => ({ addEventListener() {}, classList: { toggle() {}, add() {}, remove() {}, contains: () => false }, dataset: {}, style: {}, setAttribute() {}, append() {}, querySelector: () => null, querySelectorAll: () => [] });
  const V = { app: { session: { user: { id: 'u1', role } } }, current: { params: {} } };
  const location = { hash: '', search: '', protocol: 'https:', origin: 'https://vernimp.example.test' };
  const window = { Vernimp: V, addEventListener() {}, matchMedia: () => ({ matches: false, addEventListener() {} }) };
  const context = vm.createContext({ window, document: { ...node(), documentElement: node(), body: node(), head: node(), createElement: node }, URL, URLSearchParams, Intl, crypto: webcrypto, structuredClone, TextEncoder, console, setTimeout, clearTimeout,
    setInterval: () => 0, clearInterval() {}, AbortSignal, Blob, location, history: { replaceState() {} },
    localStorage: { getItem: () => null, setItem() {} }, sessionStorage: { getItem: () => null, setItem() {} }, navigator: {}, fetch: async () => { throw new Error('no server'); } });
  const names = [...read('index.html').matchAll(/<script src="([^"]+)"/g)].map((m) => m[1]).filter((n) => !['theme.js', 'app.js'].includes(n))
    .flatMap((n) => (n === 'cause-labels.js' ? readdirSync(new URL('causes/', web)).map((f) => 'causes/' + f) : n));
  for (const name of names) vm.runInContext(read(name), context, { filename: name });
  V.app.session = { user: { id: 'u1', role }, leafKeys };
  V.ui.clock.now = () => NOW;
  V.open = (hash) => { location.hash = hash; };
  return V;
}

const V = consoleOf();
const FP = (n) => String(n).repeat(64);
const version = (number, from, to, more) => ({ id: `v${number}`, number, issuedAt: at(from), notBefore: at(from), notAfter: at(to), fingerprint: FP(number), serial: `0${number}`, ...more });
const KIND = { kind: 'listener', description: 'Certificate of the listener', affects_control_channel: false, params: [], endpoint_optional: false };
const place = (o = {}) => ({ bindingId: 'b1', label: KIND.description, endpoint: 'shop.example.test:443', serverName: 'shop.example.test', certificate: { id: 'c1', name: 'shop.example.test' }, system: { id: 's1', name: 'Load balancer' }, consumerId: 's1',
  seen: 'right', currentVersion: 2, servedVersion: 2, servedFingerprint: FP(2), servedNotAfter: at(60), checkedAt: at(-0.05), attemptedAt: at(-0.05), installedVersion: 2, installedAt: at(-30), ...o });
function row({ binding = {}, consumer = {}, delivery = {} } = {}) {
  const deployment = { id: 'd2', certificateId: 'c1', consumerId: 's1', versionId: 'v2', versionNumber: 2, versionFingerprint: FP(2), jobId: 'jd', stage: 'verified', state: 'succeeded', mode: 'deploy', issuedAt: at(-30), updatedAt: at(-30), failure: null, rollbackEndpoints: [],
    bindings: [{ bindingId: 'b1', binding: 'b1', kind: 'listener', params: {}, state: 'verified', verifiable: true, previous: [] }], endpoints: [], ...delivery };
  const b = { id: 'b1', label: KIND.description, kind: 'listener', params: { name: 'shop' }, certificateId: 'c1', verification: 'probe', deployment, versions: [version(2, -30, 60)], forceRenew: { allowed: true }, retryOrder: { allowed: true }, rollback: { allowed: false },
    endpoints: [{ bindingId: 'b1', host: 'shop.example.test', port: 443, sni: 'shop.example.test', servedFingerprint: FP(2), configuredFingerprint: FP(2), servedNotAfter: at(60), checkedAt: at(-0.05), fingerprintMatch: true, chainResult: 'trusted', nameMatch: true }], ...binding };
  const x = { id: 's1', name: 'Load balancer', adapterType: 'sample', environment: 'production', connection: '192.0.2.9:443', connectionProfileId: 's1', paused: false, bindings: [b], actions: {}, manifest: { type: 'sample', display_name: 'Sample', binding_kinds: [KIND], config_schema: [], capabilities: {} },
    profile: { id: 's1', name: 'Load balancer', adapter: 'sample', host: '192.0.2.9', port: 443, environment: 'production', pins: [], status: 'ok' }, ...consumer };
  return { consumer: x, binding: b, next: V.model.nextStep(b, x) };
}
/** What the page of a certificate gets: healthy, on one system, seen there. */
const certificate = (o = {}) => ({ id: 'c1', name: 'shop.example.test', names: ['shop.example.test'], environment: 'production', caProfile: 'Public CA', caProfileId: 'ca', dnsProfiles: [], keyPolicy: 'ecdsa-p256', renewBeforeDays: 0, paused: false, state: 'valid',
  notAfter: at(60), issuedAt: at(-30), renewalStartsAt: at(30), renewalSource: 'fraction', approvalNeededBy: null, currentVersion: 2, totalBindings: 1, servedNotAfter: at(60), lastCheckedAt: at(-0.05), systems: [{ id: 's1', name: 'Load balancer' }],
  status: { level: 'green', code: 'ok' }, next: { kind: 'renew', at: at(30) }, versions: [{ ...version(2, -30, 60), use: { live: 1 } }, version(1, -90, 0)], deployments: [], destinations: [], places: [place()], rows: [row()], approvals: [], issueJob: null,
  actions: { forceRenew: { allowed: true }, retryOrder: { allowed: true }, issue: { allowed: false } }, ...o });
const failed = { status: { level: 'red', code: 'failed' }, next: { kind: 'repair', at: null } };
const order = (o = {}) => ({ id: 'j1', kind: 'issue', subjectType: 'certificate', subjectId: 'c1', state: 'needs_attention', error: 'The order stopped.', createdAt: at(-1), updatedAt: at(-1), nextRunAt: null, approvalQuestion: null, ...o });
const cause = (code, evidence = {}) => ({ code, summary: `Summary of ${code}.`, severity: 'error', evidence });
const SPARE = { places: [], rows: [], systems: [], totalBindings: 0, servedNotAfter: null };
const clientHeld = (source, o = {}) => certificate({ ...SPARE, source, paused: true, versions: [version(1, -30, 60)], currentVersion: 1, status: { level: 'grey', code: 'unused' }, next: { kind: 'by_client', at: null }, actions: { forceRenew: { allowed: false }, retryOrder: { allowed: false }, issue: { allowed: false } }, ...o });

const plain = (markup) => String(markup?.text ?? markup).replace(/<span class="visually-hidden">.*?<\/span>/gs, '').replace(/<wbr>/g, '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').replace(/ ([.,])/g, '$1').trim();
function pageOf(c, route = {}, console_ = V) {
  console_.current = { params: route, data: c };
  const text = console_.views.certificate.render(c, route).text;
  const controls = [...text.matchAll(/<(?:button|a)\b([^>]*)>(.*?)<\/(?:button|a)>/gs)].map(([, a, words]) => ({ action: /data-action="([^"]+)"/.exec(a)?.[1], href: /href="([^"]+)"/.exec(a)?.[1], primary: /class="[^"]*\bprimary\b/.test(a), words: plain(words) }));
  return { text, words: plain(text), controls, primary: controls.filter((x) => x.primary), says: plain(/class="answer-says">(.*?)<\/p>/s.exec(text)?.[1] || ''), next: plain(/class="certificate-next">(.*?)<\/section>/s.exec(text)?.[1] || '') };
}
const has = (page, name) => page.controls.some((x) => x.action === name || x.href === name || x.href?.split('?back=')[0] === name);
const manual = (o = {}, m = {}) => certificate({ renewalSource: 'manual', next: { kind: 'by_hand', at: null }, status: { level: 'amber', code: 'act' }, trouble: { kind: 'manual_csr_ready', code: 'manual_csr_ready', title: 'CSR ready' }, manual: { environment: 'production', pending: { id: 'r1', createdAt: at(-2) }, ...m }, ...o });
const adcs = (state, code, request, o = {}) => certificate({ ...failed, trouble: { kind: 'renewal', code }, issueJob: order({ cause: code ? cause(code) : null }), adcsRequest: { jobId: 'j1', state, hostId: 'h1', hostName: 'ca01.example.test', ...request }, ...o });

test('device issuance does not prove installation, and renewal happens on the device', () => {
  for (const source of ['scep', 'est']) {
    const data = clientHeld(source, { scepProfileId: 'p1', status: { level: 'amber', code: 'act' }, trouble: { kind: 'expiring' } });
    const out = pageOf(data);
    assert.match(out.words, /Check installation on the device/);
    assert.doesNotMatch(out.words, /device holds it|held by its device|Renew now/);
    assert.match(V.ui.certificateStatus({ source, state: 'client_renewed' }).text, /Device handles renewal/);
  }
});

test('a device warning shows its diagnosis and the permitted next step above Technical details', () => {
  const cause = { summary: 'The report to Intune is pending.', nextStep: 'Check Enrollments.', page: 'settings/scep/p1', evidence: { expiresAt: at(-1) } };
  const c = clientHeld('scep', { scepProfileId: 'p1', status: { level: 'amber', code: 'act' }, trouble: { kind: 'expiring', cause } });
  const body = pageOf(c).text.split('Technical details')[0];
  assert.match(body, /report to Intune is pending/);
  assert.match(body, /last certificate available to the device ended/);
  assert.match(body, /Check Enrollments\.[\s\S]*href="#settings\/scep\/p1">Open enrollment profile/);
  cause.page = 'certificates/c1';
  cause.nextStep = 'Ask an administrator to do this.';
  const team = pageOf(c, {}, consoleOf('scoped'));
  assert.match(team.words, /Ask an administrator/);
  assert.doesNotMatch(team.text, /#settings\/scep/);
});

test('a withheld device version stays visible for revocation without becoming the current certificate', () => {
  for (const source of ['scep', 'est']) {
    const withheld = version(1, -2, 88, { deviceCheck: 'withheld', ownedAcme: true });
    const first = pageOf(clientHeld(source, { versions: [withheld], currentVersion: 0, notAfter: null, issuedAt: null }));
    assert.match(first.says, /withheld/i);
    assert.doesNotMatch(first.words, /No certificate has been issued|in use until|not issued yet/i);
    assert.match(first.text, /<strong>1<\/strong><small><span class="state is-amber"><svg[^]*?Withheld/);
    const renewal = pageOf(clientHeld(source, { versions: [{ ...withheld, number: 2, id: 'v2' }, version(1, -30, 60)] }));
    assert.match(renewal.words, /2 Withheld/);
    assert.match(renewal.words, /1 Newest/);
    assert.doesNotMatch(renewal.words, /2 Newest/);
    const pending = pageOf(clientHeld(source, { versions: [{ ...withheld, deviceCheck: 'pending' }], currentVersion: 0, notAfter: null }));
    assert.match(pending.says, /checking/i);
    assert.doesNotMatch(pending.words, /Withheld|No certificate has been issued/);
  }
});

test('a healthy certificate says what is served and has no loud button', () => {
  const p = pageOf(certificate());
  assert.match(p.says, /^Load balancer serves the right certificate, until 21 Feb 2027\.$/);
  assert.equal(p.primary.length, 0);
  assert.equal(p.next, '');
  assert.ok(has(p, 'reissue-deliver'), 'renewing stays one click away');
  assert.match(p.text, /Edit automatic renewal…/);
  assert.match(p.text, /Renew now</);
});

// The same attempt again helps only against a cause that can pass by itself. This list is read by a person: a new cause
// is not in it, and its page then leads to what has to change first.
// What names a connection or a DNS provider has the repair dialog instead.
const CAN_PASS = `parked acm_unavailable aws_secrets_unavailable adcs_lease_not_used adcs_rpc_not_dispatched application_graph_unavailable application_read_unavailable application_token_unavailable
  binding_chain_unconfirmed binding_upload_read_back_pending delivery_outcome_unknown device_rate_limited dns_provider_throttled dns_provider_write_unknown
  dns_record_set_changed flytimp_busy flytimp_deployment_running flytimp_installing keyvault_unavailable lease_expired panos_commit_busy styrimp_busy styrimp_deployment_running styrimp_installing transport_not_connected transport_timeout verification_propagation_pending`.split(/\s+/);
for (const [what, retry, more, page] of [
  ['order', 'retry-job', ['', 'device_unreachable', 'dns_provider_unavailable'], (code, evidence) => certificate({ ...failed, trouble: { kind: 'renewal', code }, issueJob: order({ cause: code ? cause(code, evidence) : null }) })],
  ['delivery', 'retry-delivery', [''], (code, evidence) => certificate({ ...failed, trouble: { kind: 'delivery', code }, rows: [row({ delivery: { state: 'needs_attention', stage: 'staged', error: 'It stopped.', failure: code ? cause(code, evidence) : null } })] })],
]) test(`every cause of a stopped ${what} has one main button, and it is Retry only where that can help`, () => {
  const codes = Object.keys(V.causes.CODES);
  assert.ok(codes.length > 400);
  const loud = [];
  for (const code of ['', ...codes]) {
    const p = pageOf(page(code));
    assert.equal(p.primary.length, 1, `${code}: ${p.primary.map((x) => x.words)}`);
    assert.ok(p.primary[0].href || V.actions.has(p.primary[0].action), `${code}: ${p.primary[0].action} does nothing`);
    assert.ok(p.next.length > p.primary[0].words.length, `${code}: nothing says why`);
    if (p.primary[0].action === retry) loud.push(code);
  }
  assert.deepEqual(loud.sort(), [...CAN_PASS, ...more].sort());
  // A credential that was replaced since is no cause any more: the work goes on.
  assert.match(pageOf(page('dns_provider_authentication_failed', { credentialReplaced: true, dnsProfileId: 'd' })).primary[0].words, /^(Continue|Retry) (order|delivery)…?$/);
});

const atCA = { status: { level: 'amber', code: 'ca_decides' }, trouble: undefined, next: { kind: 'ca_decides', at: at(0.2) } };

const CASES = {
  'paused': [certificate({ paused: true, status: { level: 'grey', code: 'paused' }, next: { kind: 'paused', at: null } }), 'Renewal is paused. The certificate ends on 21 Feb 2027.', 'pause-certificate'],
  'on no system': [certificate({ ...SPARE, status: { level: 'grey', code: 'unused' } }), 'It is valid until 21 Feb 2027, but on no system.', '#secure?certificate=c1'],
  'needs an approval': [certificate({ status: { level: 'amber', code: 'act' }, trouble: { kind: 'approval_due', code: 'approval_due', title: 'x' }, approvalNeededBy: at(9), next: { kind: 'approve', at: at(9) } }), 'The next renewal needs your approval by 1 Jan 2027.', 'standing-approval'],
  'manual, CSR ready': [manual(), 'The renewal waits for your CA.', 'manual-csr-upload'],
  'manual, CSR cancelled': [manual({ status: { level: 'green', code: 'ok' }, trouble: undefined }, { pending: null, renewalCSRCancelled: true }), 'Load balancer serves the right certificate, until 21 Feb 2027.', 'manual-csr-generate'],
  'AD CS, result unknown': [adcs('parked', 'adcs_request_unknown', { canRecover: true }), 'The renewal fails. The certificate ends on 21 Feb 2027.', 'adcs-read-back'],
  'AD CS, waits for its administrator': [adcs('pending', '', { requestId: 4711 }, { ...atCA, issueJob: order({ state: 'queued', nextRunAt: at(0.2) }) }), 'The renewal waits for the administrator of the CA.', null],
  'AD CS, waits longer than a day': [adcs('pending', 'adcs_request_pending', { requestId: 4711 }, { ...atCA, next: { kind: 'ca_decides', at: null } }), 'The renewal waits for the administrator of the CA.', 'retry-job'],
  'AD CS, denied': [adcs('denied', 'adcs_request_denied', { requestId: 4711 }), 'The renewal fails. The certificate ends on 21 Feb 2027.', 'reissue-deliver'],
  'AD CS, request of a device': [clientHeld('scep', { adcsRequest: { jobId: 'j9', device: true, state: 'unknown', closeCase: 'outcome_unknown', canRecover: true } }), 'It is valid until 21 Feb 2027.', 'adcs-read-back'],
  'chain incomplete': [certificate({ status: { level: 'amber', code: 'not_accepted' }, trouble: { kind: 'not_accepted', code: 'incomplete' }, places: [place({ chainResult: 'incomplete', nameMatch: true })] }), 'Clients can refuse the certificate on Load balancer.', 'redeploy'],
  'own root unknown': [certificate({ status: { level: 'amber', code: 'not_accepted' }, trouble: { kind: 'not_accepted', code: 'untrusted' }, places: [place({ chainResult: 'untrusted', nameMatch: true })] }), 'Clients can refuse the certificate on Load balancer.', '#settings/ca'],
  'leaked key in use': [certificate({ status: { level: 'red', code: 'leaked' }, leakedKeyValid: true, trouble: { kind: 'leaked_key', code: 'leaked_key', title: 'x' }, versions: [version(2, -30, 60, { keyLeaked: { at: at(-1), by: 'admin' } }), version(1, -90, 0)] }), 'The private key of version 2 leaked.', 'reissue-deliver'],
  'ended tablet': [clientHeld('scep', { notAfter: at(-3), status: { level: 'grey', code: 'ended' }, trouble: { kind: 'expiring', title: 'x' }, versions: [version(1, -90, -3)] }), 'It ended on 20 Dec 2026.', null],
  'revoked tablet': [clientHeld('scep', { status: { level: 'grey', code: 'revoked' } }), 'Version 1 is revoked.', null],
};
for (const [name, [data, says, action]] of Object.entries(CASES)) test(`the head of the page names the problem and has its button: ${name}`, () => {
  const p = pageOf(data);
  assert.equal(p.says, says);
  assert.deepEqual(p.primary.map((x) => x.action || x.href), action ? [action] : []);
});

test('what is folded away does not contradict the head', () => {
  const words = pageOf(CASES.paused[0]).words;
  assert.match(words, /Unattended renewal paused/);
  assert.doesNotMatch(words, /renews by itself/);
  assert.doesNotMatch(pageOf(CASES['AD CS, result unknown'][0]).words, /AD CS request panel/);
});

test('an order that waits at the CA says who acts and what comes next', () => {
  const waits = pageOf(CASES['AD CS, waits for its administrator'][0]);
  assert.match(waits.next, /The administrator of the CA has to approve request 4711\. VERNIMP asks again/);
  assert.match(pageOf(CASES['AD CS, waits longer than a day'][0]).next, /Once it is approved, retry the order to get the certificate\./);
});

test('the certificate offers the outstanding order selected by the server', () => {
  const pending = adcs('pending', 'adcs_request_pending', { jobId: 'older', requestId: 93 },
    { issueJob: order({ id: 'older', cause: cause('adcs_request_pending') }) });
  assert.match(pageOf(pending).text, /data-action="retry-job" data-job="older"/);
  const refused = adcs('refused', 'adcs_pair_not_allowed', {});
  assert.equal(has(pageOf(refused), 'retry-job'), true);
  refused.issueJob.issueRecovery = 'closed';
  assert.equal(has(pageOf(refused), 'retry-job'), false);
});

// ---- the list ---------------------------------------------------------------------------------
let n = 0;
const listed = (data) => { const { rows, versions, places, ...c } = data; n += 1; return { ...c, id: `c${n}`, name: `n${n}.example.test`, names: [`n${n}.example.test`] }; };
const SEEDS = { ...Object.fromEntries(Object.entries(CASES).map(([k, [data]]) => [k, data])), healthy: certificate(), soon: certificate({ next: { kind: 'renew', at: at(3) } }),
  'ACME client, ended': clientHeld('acme_server', { notAfter: at(-1), status: { level: 'grey', code: 'ended' } }), 'signed CSR, ended': clientHeld('csr', { notAfter: at(-1), status: { level: 'grey', code: 'ended' } }), 'EST device': clientHeld('est'),
  ended: certificate({ notAfter: at(-1), servedNotAfter: at(-1), status: { level: 'red', code: 'ended' } }), 'not issued': certificate({ ...SPARE, currentVersion: 0, notAfter: null, status: { level: 'grey', code: 'not_issued' }, next: { kind: 'approve', at: null } }),
  'leaked key replaced': certificate({ status: { level: 'amber', code: 'act' }, leakedKeyValid: true, trouble: { kind: 'leaked_key', code: 'leaked_key', title: 'x' } }) };
const rowsOf = (text) => [...(/<tbody[^>]*>(.*?)<\/tbody>/s.exec(text)?.[1] || '').matchAll(/<tr\b.*?<\/tr>/gs)].map(([tr]) => [...tr.matchAll(/<td\b[^>]*>(.*?)<\/td>/gs)].map((m) => plain(m[1])));
function listOf(certificates, params = {}, console_ = V, data = {}) {
  console_.open(`#certificates?${new URLSearchParams(params)}`);
  console_.current = { params, token: {}, data: { certificates } };
  const { text } = console_.views.certificates.render({ certificates, ...data });
  return { text, rows: rowsOf(text) };
}
const ALL = Object.entries(SEEDS).map(([seed, data]) => ({ ...listed(data), seed }));
const byName = new Map(ALL.map((c) => [c.name, c]));

test('a row says what is wrong and what helps', () => {
  const words = Object.fromEntries(listOf(ALL).rows.map((cells) => [byName.get(cells[0].split(' ')[0]).seed, `${cells[2]} > ${cells[4]}`]));
  assert.deepEqual(words, {
    paused: 'Paused > Does not renew', 'on no system': 'On no system > Renews 22 Jan 2027', 'needs an approval': 'Waits for approval > Approve by 1 Jan 2027', 'manual, CSR ready': 'Waits for the CA > Upload signed certificate…',
    'manual, CSR cancelled': 'Right certificate > Renew by hand', 'AD CS, result unknown': 'Cannot renew > Enter CA request ID…', 'AD CS, waits for its administrator': 'Waits for approval at the CA > Ask the CA to approve it', 'AD CS, waits longer than a day': 'Waits for approval at the CA > Ask the CA to approve it', 'AD CS, denied': 'Cannot renew > Renew now',
    'AD CS, request of a device': 'Valid > Its device renews it', 'chain incomplete': 'Clients can refuse it > Deliver again…', 'own root unknown': 'Clients can refuse it > Open the CA settings', 'leaked key in use': 'Key leaked > Renew now',
    'ended tablet': 'Ended > Not renewed by its device', 'revoked tablet': 'Revoked > Needs a new request', healthy: 'Right certificate > Renews 22 Jan 2027', soon: 'Right certificate > Renews 26 Dec 2026',
    'ACME client, ended': 'Ended > Not renewed by its ACME client', 'signed CSR, ended': 'Ended > Not renewed by its requester', 'EST device': 'Valid > Its device renews it', ended: 'Ended > Renew now', 'not issued': 'Not issued > Approve renewal…', 'leaked key replaced': 'Leaked key still valid > Revoke the old version…',
  });
});

test('each filter shows the rows that belong to it', () => {
  const show = (state) => listOf(ALL, { state }).rows.map((cells) => byName.get(cells[0].split(' ')[0]).seed).sort();
  const want = {
    open: ['AD CS, denied', 'AD CS, result unknown', 'AD CS, waits for its administrator', 'AD CS, waits longer than a day', 'chain incomplete', 'ended', 'leaked key in use', 'leaked key replaced', 'manual, CSR cancelled', 'manual, CSR ready', 'needs an approval', 'not issued', 'own root unknown'],
    soon: ['healthy', 'on no system', 'soon'], unused: ['not issued', 'on no system'], paused: ['paused'],
    ended: ['ACME client, ended', 'ended', 'ended tablet', 'signed CSR, ended'],
  };
  for (const [state, seeds] of Object.entries(want)) assert.deepEqual(show(state), seeds, state);
  const { rows, text } = listOf(ALL);
  assert.equal(rows.length, ALL.length);
  // The number beside each choice is that of its rows.
  const counts = Object.fromEntries([...text.matchAll(/data-table-scope="([^"]*)"[^>]*>[^<]*<span>(\d+)</g)].map(([, id, count]) => [id, Number(count)]));
  assert.deepEqual(counts, { '': ALL.length, ...Object.fromEntries(Object.entries(want).map(([id, seeds]) => [id, seeds.length])) });
  // "Needs you" holds the rows whose next step is one of a person, and those only. Such a step is a link to the page and starts nothing.
  const steps = [...text.matchAll(/<tr\b.*?<\/tr>/gs)].map(([tr]) => /<a class="next" href="([^"]+)"([^>]*)>/.exec(tr)).filter(Boolean);
  assert.equal(steps.length, want.open.length);
  for (const [, href, more] of steps) { assert.match(href, /^#certificates\/c\d+$/); assert.equal(more.trim(), ''); }
});
test('a step that the reader may not take is no link', () => {
  const next = (role) => Object.fromEntries(listOf(ALL, {}, consoleOf(role)).rows.map((cells) => [byName.get(cells[0].split(' ')[0]).seed, cells[4]]));
  assert.deepEqual([next('viewer')['AD CS, denied'], next('viewer').healthy], ['Waits for an administrator', 'Renews 22 Jan 2027']);
  assert.doesNotMatch(listOf(ALL, {}, consoleOf('viewer')).text, /class="next"/);
  const old = listed(certificate({ status: { level: 'amber', code: 'not_right' }, trouble: { kind: 'old_served', code: 'old_served', title: 'x' }, next: { kind: 'repair', at: null } }));
  assert.match(listOf([old], {}, consoleOf('operator')).text, /class="next"[^>]*>Deliver it</, 'an operator may deliver');
});

test('what needs a person comes first, and what its client let end comes last', () => {
  const order_ = listOf(ALL).rows.map((cells) => byName.get(cells[0].split(' ')[0]));
  const level = (c) => (c.status.level === 'red' ? 0 : c.status.level === 'amber' ? 1 : 2);
  assert.deepEqual(order_.map(level).filter((x) => x < 2), order_.map(level).filter((x) => x < 2).sort(), 'red before amber');
  assert.deepEqual(order_.slice(-3).map((c) => c.seed).sort(), ['ACME client, ended', 'ended tablet', 'signed CSR, ended']);
});

test('old addresses lead to the same filter, version and dialog', () => {
  const other = { ...listed(certificate()), caProfile: 'Internal CA' };
  assert.deepEqual(listOf([...ALL, other], { ca: 'Internal CA' }).rows.map((r) => r[0].split(' ')[0]), [other.name]);
  // The overview asks for the server's own words, and a bookmark for one of the earlier list.
  const asked = [...ALL, { ...listed(certificate({ state: 'renewal_due' })), seed: 'due' }].map((c) => ({ ...c, renewal: c.next?.kind }));
  for (const [word, fits, shown] of [['approve', (c) => c.next?.kind === 'approve', 'Wait for an approval'], ['by_client', (c) => c.next?.kind === 'by_client', 'Renewed by their client'], ['by_hand', (c) => c.next?.kind === 'by_hand', 'Renewed by hand'],
    ['not_issued', (c) => c.status?.code === 'not_issued', 'Not issued'], ['Renewal due', (c) => c.state === 'renewal_due', 'Renewal due']]) {
    const { rows, text } = listOf(asked, { state: word }), wanted = asked.filter(fits);
    assert.ok(wanted.length > 0, word);
    assert.deepEqual(rows.map((r) => r[0].split(' ')[0]).sort(), wanted.map((c) => c.name).sort(), word);
    assert.match(text, new RegExp(`data-table-scope="${word}" aria-pressed="true"[^>]*>\\s*${shown} <span>${wanted.length}<`));
  }
  const dates = listOf(ALL, { sort: 'expires' }).text;
  assert.ok(dates.indexOf('20 Dec 2026') < dates.indexOf('22 Dec 2026') && dates.indexOf('22 Dec 2026') < dates.indexOf('21 Feb 2027'));
  for (const [route, id] of [[{ version: FP(1) }, 'versions'], [{ version: 'v1' }, 'versions']]) assert.match(pageOf(certificate(), route).text, new RegExp(`data-detail="${id}"[^>]* open`));
  assert.match(pageOf(certificate(), { remove: '1' }).words, /Remove/);
  assert.match(pageOf(manual(), { consoleName: 'console.example.test' }).words, /continue setting up HTTPS for console\.example\.test/);
  assert.match(pageOf(manual({}, { pending: null }), { consumer: 's1' }).words, /Return to place review/);
});

test('a date is said once, and a team member hears of the systems of their own teams only', () => {
  const ended = certificate({ ...SPARE, notAfter: at(-3), servedNotAfter: null, status: { level: 'red', code: 'ended' }, trouble: { kind: 'expiring', code: 'expiring', title: 'x' } });
  assert.match(pageOf(ended).words, /The certificate ended on \d+ \w+ \d{4}\. It is on no system\./);
  const held = pageOf(certificate({ ...SPARE, requesterKey: true, status: { level: 'grey', code: 'unused' } })).words;
  assert.match(held, /The requester holds its private key and installs it/);
  assert.doesNotMatch(held, /on no system\b|Choose where it is used/);
  const member = pageOf(certificate(SPARE), {}, consoleOf('scoped')).words;
  assert.match(member, /on no system of your teams/);
  assert.doesNotMatch(member, /on no system(?! of your teams)|Choose where it is used/);
  assert.match(pageOf(certificate(SPARE)).words, /Choose where it is used/);
});

test('a certificate whose key a computer made says where it is, and offers no key and no other system', () => {
  const c = certificate({ keyDeliveryRestricted: true, keyComputer: { id: 'con1', name: 'web01.example.test' } });
  const page = pageOf(c);
  assert.match(page.words, /Made on web01\.example\.test\. VERNIMP does not have it\./);
  assert.match(page.words, /Public certificate…/);
  assert.doesNotMatch(page.words, /Delivery bundle…/);
  assert.ok(has(page, '#secure/system/con1?certificate=c1'), 'another place on the same computer');
  assert.equal(page.controls.some((x) => x.href?.startsWith('#secure?')), false);
  assert.match(pageOf({ ...c, keyComputer: { id: '', name: '' } }).words, /Made on the computer that uses it\./, 'a team that may not see the system');
});

test('an empty list says how to begin', () => {
  const { text } = listOf([]);
  assert.match(plain(text), /No certificates yet/);
  assert.doesNotMatch(text, /page-title-actions/, 'the card has the buttons');
  assert.match(text, /class="button primary" href="#secure"/);
  assert.match(text, /href="#certificates\/new"/);
});

// ---- nothing of the earlier page got lost -----------------------------------------------------
const agent = (mode) => ({ consumer: { worker: { id: 'h1', hostname: 'web-01.example.test', mode } } });
const leakedVersion = version(1, -90, 20, { keyLeaked: { at: at(-1), by: 'admin' } });
const STOPPED = { jobId: 'j1', state: 'needs_attention', names: ['new.example.test'], caProfileId: 'ca', dnsProfileIds: [], keyPolicy: 'ecdsa-p256' };
const OLD_PAGE = {
  'issue the first version': [certificate({ ...SPARE, currentVersion: 0, versions: [], notAfter: null, status: { level: 'grey', code: 'not_issued' }, actions: { forceRenew: { allowed: true }, retryOrder: { allowed: true }, issue: { allowed: true } } }), 'issue'],
  'renew now': [certificate(), 'reissue-deliver'],
  'approve and retry an order': [certificate({ ...failed, issueJob: order({ approvalQuestion: { action: 'retry' } }) }), 'retry-job'],
  'retry an order': [certificate({ ...failed, issueJob: order() }), 'retry-job'],
  'retry a delivery': [certificate({ ...failed, rows: [row({ delivery: { state: 'needs_attention', error: 'It stopped.' } })] }), 'retry-delivery'],
  'deliver a version': [certificate({ currentVersion: 3, versions: [version(3, 0, 90), version(2, -30, 60)], rows: [row({ binding: { versions: [version(3, 0, 90), version(2, -30, 60)] } })] }), 'deliver'],
  'deliver a version again': [certificate(), 'redeploy'],
  'close an order': [certificate({ ...failed, issueJob: order({ canClose: true }) }), 'close-order'],
  'renewal options, pause and timing': [certificate(), 'show-renewal'],
  'resume': [CASES.paused[0], 'pause-certificate'],
  'change the names': [certificate(), 'change-certificate'],
  'correct the names that the CA refused': [certificate({ ...failed, pendingChange: STOPPED, issueJob: order({ canClose: true, cause: { code: 'ca_name_refused', summary: 'The CA refused the name.' } }) }), 'change-certificate'],
  'give a change up': [certificate({ ...failed, pendingChange: STOPPED, issueJob: order({ canClose: true }) }), 'close-order'],
  'rename': [certificate(), 'rename-certificate'],
  'remove, still used': [certificate(), '#certificates/c1?remove=1'],
  'remove, not used': [certificate(SPARE), 'archive-certificate'],
  'restore': [certificate({ ...SPARE, archived: true }), 'archive-certificate'],
  'delete permanently': [certificate({ ...SPARE, archived: true }), 'delete-certificate'],
  'report a leaked key': [certificate(), 'key-leaked'],
  'take the leaked mark back': [CASES['leaked key in use'][0], 'key-not-leaked'],
  'revoke the leaked version': [certificate({ status: { level: 'amber', code: 'act' }, leakedKeyValid: true, trouble: { kind: 'leaked_key', title: 'x' }, versions: [version(2, -30, 60), { ...leakedVersion, ownedAcme: true }] }), 'revoke-leaked'],
  'enter the CA request ID': [CASES['AD CS, result unknown'][0], 'adcs-read-back'],
  'resubmit the saved request': [CASES['AD CS, result unknown'][0], 'adcs-resubmit'],
  'close the request of a device': [CASES['AD CS, request of a device'][0], 'adcs-close'],
  'the agent of the AD CS request': [CASES['AD CS, result unknown'][0], '#hosts/h1'],
  'download the CSR': [manual(), 'manual-csr-download'],
  'upload the certificate': [manual(), 'manual-csr-upload'],
  'cancel the CSR': [manual(), 'manual-csr-cancel'],
  'generate a CSR early': [manual({ next: { kind: 'by_hand', at: at(20) }, trouble: undefined, status: { level: 'green', code: 'ok' } }, { pending: null }), 'manual-csr-generate'],
  'approve unattended renewal': [certificate(), 'standing-approval'],
  'plan a change of version': [certificate(), 'plan-version-change'],
  'check live': [certificate(), 'check-certificate'],
  'check one place live': [certificate(), 'probe-binding'],
  'the last delivery': [certificate(), '#deployments/d2'],
  'the order': [certificate({ ...failed, issueJob: order() }), '#jobs/j1'],
  'the last order that worked': [certificate({ issueJob: order({ state: 'succeeded' }) }), '#jobs/j1'],
  'the system': [certificate(), '#consumers/s1?binding=b1'],
  'the host': [certificate({ rows: [row(agent('deliver'))] }), '#hosts/h1'],
  'allow delivery on a host': [certificate({ rows: [row(agent('inspect'))] }), 'host-mode'],
  'add to a system': [certificate(), '#secure?certificate=c1'],
  'download a bundle': [certificate(), 'certificate-bundle'],
  'revoke a version': [certificate({ versions: [version(2, -30, 60, { ownedAcme: true })] }), 'revoke-acme-version'],
  'the other revision': [certificate({ revisionLinks: [{ id: 'c0', name: 'before.example.test', original: true }] }), '#certificates/c0'],
  'the CA of VERNIMP': [certificate({ issuingCa: { id: 'ca' } }), V.issuingCA.href('ca')],
  'the ACME server': [clientHeld('acme_server', { acmeProfileId: 'p1', acmeAccountId: 'a1' }), '#settings/acme/p1'],
  'the SCEP profile': [clientHeld('scep', { scepProfileId: 'p1' }), '#settings/scep/p1'],
  'the signed CSR': [clientHeld('csr'), '#certificates/sign-csr/c1'],
  'the default renewal time': [certificate({ renewalSource: 'default', renewalSharePercent: 33 }), '#settings/policy'],
};
for (const [what, [data, target]] of Object.entries(OLD_PAGE)) test(`the page still has: ${what}`, () => {
  const p = pageOf(data);
  assert.ok(has(p, target), `${target} is missing among ${p.controls.map((x) => x.action || x.href).join(' ')}`);
  for (const x of p.controls) assert.ok(x.href || !x.action || V.actions.has(x.action), `${x.action} does nothing`);
  assert.ok(p.primary.length <= 1, `${p.primary.map((x) => x.words)} compete`);
});

test('a change that was ordered is told until it is there', () => {
  assert.match(pageOf(certificate({ pendingChange: { ...STOPPED, state: 'running' } })).words, /A change of this certificate is being issued\. New names: new\.example\.test\. The present certificate stays in use until the new one is delivered\./);
  const stopped = pageOf(certificate({ ...failed, trouble: { kind: 'change', title: 'x' }, next: { kind: 'renew', at: at(30) }, pendingChange: STOPPED, issueJob: order() })).words;
  assert.match(stopped, /Names of the stopped change: new\.example\.test\. The present certificate stays in use and renews as before\./);
  assert.match(stopped, /The change of this certificate was not issued\./);
  assert.doesNotMatch(stopped, /renewal fails|If nobody acts/);
  const paused = pageOf(CASES.paused[0]).controls.find((x) => x.action === 'change-certificate');
  assert.match(JSON.stringify(paused), /Resume renewal first/);
});

const FACTS = {
  'names, key, CA, ID': [certificate({ names: ['shop.example.test', 'kasse.example.test'] }), [/kasse\.example\.test/, /ECDSA P-256/, /Public CA/, /Certificate ID c1/]],
  'fingerprints and versions': [certificate(), [/2222/, /1111/]],
  // The certificate has its own window there: the one of the system says nothing about it.
  'own delivery window': [certificate({ rows: [row({ consumer: { deliveryWindow: { state: 'outside_window', opensAt: at(2) } }, binding: { deliveryWindow: { days: 'daily', startUtc: '01:00', endUtc: '02:00', state: 'open', closesAt: '2041-03-04T10:00:00Z' } } })] }), [/Window open until 2041-03-04 10:00 UTC/]],
  'delivery window and pause': [certificate({ rows: [row({ consumer: { paused: true, deliveryWindow: { state: 'outside_window', opensAt: at(2) } } })] }), [/Deliveries are paused/, /Outside maintenance window/]],
  'delivery on hold': [certificate({ reissueDelivery: 'scope_changed', currentVersion: 3, versions: [version(3, 0, 90), version(2, -30, 60)] }), [/places changed after the renewal was approved/]],
  'console of all tenants': [certificate({ platformAdminNeeded: true }), [/console of all tenants uses this certificate/]],
  'removable later': [clientHeld('scep', { removableAfter: at(60) }), [/After it ends on 21 Feb 2027, or after you revoke it/]],
  'next CA': [certificate({ versions: [version(2, -30, 60, { caProfile: 'Former CA' })] }), [/Issued by Former CA/, /the next version comes from Public CA/]],
  'why it renews when': [certificate({ renewalSource: 'override', renewBeforeDays: 20 }), [/Set to 20 days before expiry/]],
  'deleted': [certificate({ ...SPARE, archived: true, deleted: true }), [/Deleted permanently\./, /did not revoke issued copies/]],
};
for (const [what, [data, words]] of Object.entries(FACTS)) test(`the page still says: ${what}`, () => { const p = pageOf(data); for (const w of words) assert.match(p.words, w); });

test('the list still leads to everything', () => {
  const archived = [listed(certificate({ ...SPARE, archived: true }))];
  const { text } = listOf([certificate(), { ...listed(certificate(SPARE)), id: 'c9' }], {}, V, { archived });
  for (const target of ['#secure', '#certificates/new', V.monitor.manualHref(), '#certificates/sign-csr', '#secure?certificate=c1', '#certificates/c1?remove=1']) assert.ok(text.includes(`href="${target}"`), target);
  for (const action of ['replace-certificates', 'archive-certificate', 'delete-certificate']) assert.ok(text.includes(`data-action="${action}"`), action);
  assert.match(text, /id="certificate-columns" aria-haspopup="dialog"/);
  assert.doesNotMatch(text, /id="certificate-columns-menu"/); // The browser test checks the choices after opening.
});

// ---- who may do what --------------------------------------------------------------------------
const READS = /^(copy-value|probe-binding|check-certificate)$/;
test('a viewer sees the state and nothing that changes it', () => {
  const viewer = consoleOf('viewer');
  for (const [name, [data, says]] of Object.entries(CASES)) {
    const p = pageOf({ ...structuredClone(data), actions: { forceRenew: { allowed: false, reason: 'Only an administrator can force a renewal.' }, retryOrder: { allowed: false, reason: 'Only an administrator can force a renewal.' }, issue: { allowed: false } } }, {}, viewer);
    assert.equal(p.says, says.replace('your approval', 'an approval'), name);
    const live = [...p.text.matchAll(/<button\b([^>]*)>/g)].filter(([, a]) => /data-action/.test(a) && !/disabled/.test(a)).map(([, a]) => /data-action="([^"]+)"/.exec(a)[1]);
    assert.deepEqual(live.filter((x) => !READS.test(x)), [], name);
  }
  const { text } = listOf(ALL, {}, viewer);
  assert.doesNotMatch(text, /certificates\/new|data-action=(?!"copy-value")|\?remove=1/);
});
test('a team member renews the certificates of the team', () => {
  const member = consoleOf('scoped');
  const own = pageOf(certificate({ teamManaged: true, rows: [row({ consumer: { teamManaged: true } })] }), {}, member);
  assert.ok(has(own, 'reissue-deliver') && has(own, 'show-renewal') && has(own, 'rename-certificate'));
  const other = pageOf(certificate({ actions: { forceRenew: { allowed: false }, retryOrder: { allowed: false }, issue: { allowed: false } } }), {}, member);
  assert.ok(!has(other, 'reissue-deliver') && !has(other, 'show-renewal'));
  assert.match(listOf(ALL, {}, member, { teams: [{ id: 't', access: 'manage', canCreateCertificate: true }] }).text, /data-action="team-certificate-new"/);
});
test('the read-only directory of a tenant has no control at all', () => {
  const tenant = consoleOf('viewer');
  tenant.app.session.tenantDirectoryReadOnly = true;
  // The directory gives the certificate without its deliveries, approvals and orders.
  const { rows, approvals, issueJob, actions, destinations, deployments, ...bare } = certificate();
  const p = pageOf(bare, {}, tenant);
  assert.match(p.says, /serves the right certificate/);
  assert.deepEqual(p.controls.filter((x) => x.action && x.action !== 'copy-value'), []);
});

// ---- what the page may claim ------------------------------------------------------------------
// The server says of each version where it is live, was last seen or is installed, and whether it is on its way now.
const used = (number, use, from = -30, to = 60) => version(number, from, to, { use });
const lanes = (page) => [...page.text.matchAll(/class="life-row is-(\w+)"><div class="life-name"><b>(.*?)<\/b><span>(.*?)<\/span>.*?<div class="life-ends"><b>(.*?)<\/b>/gs)].map(([, , name, note, end]) => `${plain(name)}: ${plain(note)} (${plain(end)})`);
const second = (o) => place({ bindingId: 'b2', system: { id: 's2', name: 'Branch firewall' }, consumerId: 's2', endpoint: 'branch.example.test:443', ...o });
const grey = { status: { level: 'grey', code: 'not_seen' } };
const stale = { seen: 'stale', checkedAt: at(-5), attemptedAt: at(-1) };
const unseen = { servedVersion: 0, servedFingerprint: undefined, servedNotAfter: null, checkedAt: null, attemptedAt: null };

test('several addresses that nobody has seen lately are told without breaking the page', () => {
  const two = pageOf(certificate({ ...grey, places: [place(stale), place({ ...stale, endpoint: 'shop.example.test:8443' })] }));
  assert.equal(two.says, 'What Load balancer serves now is not known.');
  assert.match(two.text, /class="answer-says">What <a href="#consumers\/s1\?binding=b1">Load balancer<\/a>/);
  // Two systems can have the same name, and then one link would name the wrong one.
  const twins = pageOf(certificate({ ...grey, places: [place(stale), second({ ...stale, system: { id: 's2', name: 'Load balancer' } })] }));
  assert.equal(twins.says, 'What all 2 places serve now is not known.');
});

test('the time line has a lane for each version that is in service', () => {
  const partial = pageOf(certificate({ status: { level: 'amber', code: 'not_right' }, trouble: { kind: 'old_served' }, currentVersion: 3,
    versions: [used(3, { live: 1 }, -1, 89), used(2, { live: 1 }), used(1, { live: 1 }, -90, 9)], places: [place({ seen: 'old', servedVersion: 1, servedNotAfter: at(9) }), second({ seen: 'old' }), second({ bindingId: 'b3', servedVersion: 3, servedNotAfter: at(89) })] }));
  assert.deepEqual(lanes(partial).slice(0, 3), ['Version 1: in service at 1 of 3 places (Ends 1 Jan 2027)', 'Version 2: in service at 1 of 3 places (Ends 21 Feb 2027)', 'Version 3: in service at 1 of 3 places (Ends 22 Mar 2027)']);
  const mixed = pageOf(certificate({ ...grey, versions: [used(2, { live: 1 }), used(1, { lastSeen: 1 }, -90, 9)], places: [place({ ...stale, servedVersion: 1, servedNotAfter: at(9) }), second()] }));
  assert.deepEqual(lanes(mixed).slice(0, 2), ['Version 1: last seen in service at 1 of 2 places (Ends 1 Jan 2027)', 'Version 2: in service at 1 of 2 places (Ends 21 Feb 2027)']);
  assert.doesNotMatch(mixed.words, /not in service|replaced/i);
});

test('a version is called replaced only when all places have the newer one', () => {
  assert.deepEqual(lanes(pageOf(certificate()))[0], 'Version 1: replaced (Ended 23 Dec 2026)');
  const waiting = lanes(pageOf(certificate({ status: { level: 'red', code: 'failed' }, trouble: { kind: 'old_served' }, versions: [used(2, {}), used(1, { live: 1 }, -90, 9)], places: [place({ seen: 'old', servedVersion: 1, servedNotAfter: at(9) })] })));
  assert.deepEqual(waiting, ['Version 1: in service (Ends 1 Jan 2027)', 'Version 2: not in service (Ends 21 Feb 2027)']);
  const unknown = lanes(pageOf(certificate({ ...grey, servedNotAfter: null, versions: [used(2, {}), used(1, {}, -90, 9)], places: [place({ ...unseen, seen: 'never', installedVersion: 0, installedAt: null, installed: 'unknown' })] })));
  assert.ok(!unknown.some((x) => /replaced|not in service|: in service/.test(x)), unknown.join());
});

test('a date is called served only when somebody saw it', () => {
  const blind = { ...grey, servedNotAfter: null, versions: [used(2, {}), used(1, {}, -90, 9)], places: [place({ ...unseen, seen: 'never', installedVersion: 0, installedAt: null, installed: 'unknown' })] };
  const [cells] = listOf([listed(certificate(blind))]).rows;
  assert.equal(cells[3], 'Newest ends 21 Feb 2027');
  assert.equal(listOf([listed(certificate())]).rows[0][3], '21 Feb 2027');
  assert.equal(listOf([listed(certificate(SPARE))]).rows[0][3], '21 Feb 2027');
  const p = pageOf(certificate({ ...blind, paused: true, status: { level: 'grey', code: 'paused' }, next: { kind: 'paused', at: null } }));
  assert.equal(p.says, 'Renewal is paused. Version 2 ends on 21 Feb 2027.');
  const over = pageOf(certificate({ ...blind, notAfter: at(-2), status: { level: 'red', code: 'ended' }, versions: [used(2, {}, -90, -2)] }));
  assert.doesNotMatch(over.words, /Clients do not trust it any more/);
});

test('what a target reported is not mixed up with what it did not say', () => {
  const says = (...places) => pageOf(certificate({ ...grey, servedNotAfter: null, places })).words;
  const never = (o) => place({ ...unseen, seen: 'never', ...o }), hidden = (o, make = place) => make({ ...unseen, seen: 'cannot', endpoint: undefined, ...o });
  const other = { installed: 'other', installedVersion: 0, installedAt: at(-1) }, none = { installed: 'none', installedVersion: 0, installedAt: null }, nobody = { installed: 'unknown', installedVersion: 0, installedAt: null };
  assert.match(says(never({ installed: 'version' })), /Load balancer has not been seen yet\. Version 2 was installed/);
  assert.match(says(never(other)), /has not been seen yet\. It reported another certificate/);
  assert.doesNotMatch(says(never(other)) + says(never(none)) + says(never(nobody)), /Version 2 was installed/);
  assert.match(says(hidden(other)), /Another certificate is installed on Load balancer\./);
  assert.match(says(hidden(none)), /No certificate is installed on Load balancer\./);
  assert.match(says(hidden(nobody)), /What is installed on Load balancer is not known\./);
  assert.match(says(hidden({ installed: 'version' })), /The right certificate is installed on Load balancer/);
  // Two older versions are not one, whichever place comes first, and one reading is not that of both.
  const v1 = hidden({ installed: 'version', installedVersion: 1, currentVersion: 3, installedAt: at(-1) }), v2 = hidden({ installed: 'version', installedVersion: 2, currentVersion: 3, installedAt: at(-2) }, second);
  for (const places of [[v1, v2], [v2, v1]]) {
    assert.match(says(...places), /Older versions are installed on all 2 places\./);
    assert.doesNotMatch(says(...places), /Version [12] is installed|Read there/);
  }
  assert.match(says(v1), /Version 1 is installed on Load balancer\..*Read there/);
  assert.match(says(v1, hidden({ installed: 'version', installedVersion: 1, currentVersion: 3, installedAt: at(-2) }, second)), /Version 1 is installed on all 2 places\./);
  // The place that differs is told, not the first one.
  assert.match(says(hidden({ installed: 'version' }), hidden(other, second)), /Another certificate is installed on Branch firewall\./);
  assert.match(says(hidden({ installed: 'version' }), hidden({ installed: 'version', installedVersion: 1 }, second)), /Version 1 is installed on Branch firewall\./);
});

test('a place that nothing was delivered to says so, and what comes next', () => {
  const blind = (o = {}, make = place) => make({ ...unseen, seen: 'cannot', endpoint: undefined, installed: 'undelivered', nextBy: 'person', installedVersion: 0, installedAt: null, ...o });
  const next = { kind: 'renew', at: at(30), deliver: true };
  const data = (first, level, more = {}) => certificate({ servedNotAfter: null, status: { level, code: 'undelivered' }, next: level === 'grey' ? { kind: 'renew', at: at(30) } : next, versions: [used(1, {}, -1, 89)], currentVersion: 1, places: [blind(level === 'grey' ? { nextBy: 'vernimp' } : {})],
    rows: [row({ binding: { deployment: null, firstDelivery: first, endpoints: [], versions: [version(1, -1, 89)] } })], ...more });
  const held = pageOf(data('hold', 'amber'));
  assert.equal(held.says, 'Nothing was delivered to Load balancer yet.');
  assert.deepEqual(held.primary.map((x) => x.action), ['deliver']);
  assert.doesNotMatch(held.words, /is installed|right certificate/i);
  assert.match(pageOf(data('automatic', 'grey')).words, /Version 1 is ready\. VERNIMP delivers it by itself when no pause/);
  // Paused is grey too, and says nothing about who starts the delivery.
  const paused = data('hold', 'grey', { paused: true, status: { level: 'grey', code: 'paused' }, next: { kind: 'paused', at: null, deliver: true }, places: [blind()] });
  assert.match(pageOf(paused).words, /Nothing was delivered to Load balancer yet\./);
  assert.doesNotMatch(pageOf(paused).words, /by itself/);
  assert.equal(listOf([listed(paused)]).rows[0][4], 'Deliver it');
  assert.match(pageOf(data('automatic', 'grey', { paused: true, status: { level: 'grey', code: 'paused' }, next: { kind: 'paused', at: null }, places: [blind({ nextBy: 'vernimp' })] })).words, /delivers it by itself when no pause/);
  assert.doesNotMatch(pageOf(data('', 'grey', { places: [blind({ nextBy: undefined })] })).words, /by itself when no pause/);
  assert.doesNotMatch(pageOf(data('hold', 'amber', { places: [blind({ nextBy: 'vernimp' }), blind({}, second)] })).words, /by itself when no pause/);
  // Beside a place that is right, and beside one that VERNIMP lost sight of.
  assert.match(pageOf(data('hold', 'amber', { places: [place(), blind({}, second)] })).words, /Nothing was delivered to Branch firewall yet\..* The other place serves the right one/);
  assert.equal(pageOf(data('hold', 'amber', { places: [place(stale), blind({}, second)] })).says, 'Nothing was delivered to Branch firewall yet.');
  assert.equal(pageOf(data('hold', 'amber', { places: [blind(), blind({}, second)] })).says, 'Nothing was delivered to all 2 places yet.');
  const { text, rows } = listOf([listed(data('hold', 'amber'))]);
  assert.deepEqual([rows[0][2], rows[0][4]], ['Nothing was delivered here yet', 'Deliver it']);
  assert.match(text, /data-table-scope="open"(?![^>]*hidden)[^>]*>Needs you <span>1</);
});

test('an approval that is needed only later is told without an alarm', () => {
  const early = (o = {}, more = {}) => certificate({ next: { kind: 'approve', about: 'order', at: at(60), early: true }, approvalNeededBy: at(60), approvalGap: 'renew', renewalStartsAt: at(60), notAfter: at(90), versions: [used(2, { live: 1 }, -1, 90)], ...o, ...more });
  const alone = early({ next: { kind: 'approve', about: 'delivery', at: at(60), early: true }, approvalGap: 'deliver' });
  const { text, rows } = listOf([listed(early()), listed(alone)]);
  assert.deepEqual(rows.map((r) => [r[2], r[4]]).sort(), [['Right certificate', 'Renews 21 Feb 2027, its delivery needs your approval by then'], ['Right certificate', 'Renews 21 Feb 2027, needs your approval by then']]);
  assert.equal(listOf([listed(early())], { state: 'open' }).rows.length, 0);
  assert.match(text, /data-action="standing-approval"/, 'the menu of the row gives it');
  const page = pageOf(early());
  assert.match(page.says, /serves the right certificate/);
  assert.match(page.next, /VERNIMP renews it on 21 Feb 2027 and needs your approval by then\./);
  assert.deepEqual([page.primary.length, has(page, 'standing-approval')], [0, true]);
  assert.equal(lanes(page).at(-1), 'Version 3: planned, needs an approval (Renews 21 Feb 2027)');
  assert.match(pageOf(alone).next, /VERNIMP renews it on 21 Feb 2027\. The delivery needs your approval by then\./);
  const viewer = pageOf(early(), {}, consoleOf('viewer'));
  assert.match(viewer.next, /needs an approval by then/);
  assert.ok(!viewer.next.includes('Approve'));
  // A renewal within 30 days is in that group, whether or not it needs an approval.
  assert.match(listOf([listed(early({ next: { kind: 'approve', about: 'order', at: at(20), early: true } }))]).text, /Renews in 30 days <span>1</);
});

test('a delivery is not shown as an order, and an order not as a delivery', () => {
  const hold = 'Version 2 is being delivered. Renew when that has ended, or stop the delivery first.';
  const open = (o) => certificate({ status: { level: 'running', code: 'running' }, actions: { forceRenew: { allowed: false, reason: hold }, retryOrder: { allowed: true }, issue: { allowed: false } }, ...o });
  const old_ = { places: [place({ seen: 'old', servedVersion: 1, servedNotAfter: at(9) })] };
  const now_ = pageOf(open({ ...old_, next: { kind: 'running', about: 'delivery', at: null }, versions: [used(2, { work: 'delivering' }), used(1, { live: 1 }, -90, 9)] }));
  assert.deepEqual(lanes(now_), ['Version 1: in service (Ends 1 Jan 2027)', 'Version 2: being delivered (Ends 21 Feb 2027)']);
  assert.match(now_.text, /<button[^>]*disabled[^>]*data-action="reissue-deliver"/);
  assert.ok(now_.text.includes(hold), 'the button says why');
  const back = lanes(pageOf(open({ next: { kind: 'running', about: 'delivery', at: null }, versions: [used(2, { live: 1, work: 'rolling_back' }), used(1, {}, -90, 9)] })));
  assert.ok(back.includes('Version 2: being rolled back (Ends 21 Feb 2027)') && !back.some((x) => /Version 3/.test(x)), back.join());
  const again = lanes(pageOf(open({ next: { kind: 'attempt', about: 'delivery', at: at(0.1) } })));
  assert.ok(!again.some((x) => /Version 3/.test(x)), again.join());
  const repair = lanes(pageOf(certificate({ ...failed, next: { kind: 'repair', about: 'delivery', at: null }, trouble: { kind: 'delivery' } })));
  assert.ok(!repair.some((x) => /Version 3/.test(x)), repair.join());
  const ordered = lanes(pageOf(open({ next: { kind: 'running', about: 'order', at: null } })));
  assert.match(ordered.at(-1), /^Version 3: being ordered/);
  // An approval for the delivery alone does not stop the order.
  const half = (about) => lanes(pageOf(certificate({ status: { level: 'amber', code: 'act' }, next: { kind: 'approve', about, at: at(30) }, approvalNeededBy: at(30), approvalGap: about === 'delivery' ? 'deliver' : 'renew' }))).at(-1);
  assert.equal(half('delivery'), 'Version 3: planned, its delivery needs an approval (Renews 22 Jan 2027)');
  assert.match(half('order'), /^Version 3: waits for approval/);
});

test('both controls that renew obey the same answer of the server, and ask again before they confirm', async () => {
  const console_ = consoleOf(), reason = 'An order is already in progress.', confirmed = [];
  const c = certificate({ actions: { forceRenew: { allowed: false, reason }, retryOrder: { allowed: true }, issue: { allowed: false } } });
  console_.current = { params: {}, data: c };
  console_.api.call = async (name) => { assert.equal(name, 'certificate'); return c; };
  await assert.rejects(console_.certificateActions.reissueSpec(certificate()), (error) => error.message === reason);
  assert.doesNotMatch(read('views-certs.js'), /reissueHold/, 'the dialog has no rule of its own');
  // Repeating an order that waits for its result is something else.
  const p = pageOf(certificate({ ...failed, issueJob: order({ issueRecovery: 'collect' }), actions: c.actions }));
  assert.match(p.text, /<button(?![^>]*disabled)[^>]*data-action="retry-job"/);
  // Both buttons, pressed on a page that was read before the order began.
  const stale = certificate(), free = { ...c, actions: stale.actions };
  console_.current = { params: {}, data: stale };
  console_.pieces.confirmAction = (spec) => { confirmed.push(spec.done); };
  console_.approvals.need = async () => null;
  const dialog = { open: true, addEventListener: (_, closed) => { dialog.closed = closed; }, querySelector: () => null };
  console_.ui.requestModalClose = () => { dialog.open = false; dialog.closed(); };
  const press = (action) => console_.actions.run(action, { dataset: { id: 'c1' }, isConnected: true, focus() {}, closest: () => dialog });
  for (const action of ['reissue-deliver', 'force-renew']) await press(action);
  assert.deepEqual(confirmed, [], 'nothing is confirmed that the server refuses');
  assert.ok(dialog.open, 'the options stay open');
  console_.api.call = async () => free;
  for (const action of ['reissue-deliver', 'force-renew']) await press(action);
  assert.deepEqual(confirmed, ['Renewal started.', 'Renewal started.']);
});

test('renewing says which computer makes the new private key, and the approval names it', async () => {
  const console_ = consoleOf(), keyComputer = { id: 'con1', name: 'web01.example.test' };
  const dialogOf = async (c) => {
    console_.api.call = async () => c;
    console_.approvals.need = async () => ({ production: true, reissue: { mode: 'after_reissue', targets: [{ consumerName: 'web01', bindingIds: ['b1'] }] } });
    const spec = await console_.certificateActions.reissueSpec(c);
    return [spec, plain(spec.body), plain(spec.alternative.body)];
  };
  const [spec, both, later] = await dialogOf(certificate({ keyComputer }));
  for (const words of [both, later]) assert.match(words, /web01\.example\.test makes the new private key and never sends it\./);
  assert.deepEqual(JSON.parse(JSON.stringify(spec.subjects.filter((x) => x.type === 'key_computer'))), [{ type: 'key_computer', ...keyComputer }]);
  const [, hidden] = await dialogOf(certificate({ keyComputer: { id: '', name: '' } }));
  assert.match(hidden, /The computer that uses it makes the new private key/, 'a team that may not see the system');
  const [ours, words] = await dialogOf(certificate());
  assert.doesNotMatch(words, /private key/);
  assert.equal(ours.subjects.some((x) => x.type === 'key_computer'), false);
});

test('a link to one environment stays true when the list has only another', () => {
  const only = Array.from({ length: 3 }, () => listed(certificate()));
  const { rows, text } = listOf(only, { environment: 'staging' });
  assert.equal(rows.length, 0);
  assert.match(text, /data-remove-filter="environment"[^>]*>Environment: Staging/);
  assert.match(plain(text), /Nothing matches/);
  assert.doesNotMatch(listOf(only).text, /id="certificate-(environment|ca)"/, 'a choice of one is not offered');
  // From two environments to one: the filter that is on stays on.
  const lab = { ...listed(certificate()), environment: 'staging' };
  assert.equal(listOf([...only, lab], { environment: 'staging' }).rows.length, 1);
  assert.equal(rowsOf(V.views.certificates.render({ certificates: only }).text).length, 0);
});

test('a CSR that nobody signed is signed, not renewed by its requester', () => {
  const unsigned = clientHeld('csr', { currentVersion: 0, versions: [], notAfter: null, issuedAt: null, status: { level: 'grey', code: 'not_issued' } });
  const [cells] = listOf([listed(unsigned)]).rows;
  assert.equal(`${cells[2]} > ${cells[4]}`, 'Not issued > Sign the CSR…');
  const p = pageOf(unsigned);
  assert.deepEqual(p.primary.map((x) => x.href), ['#certificates/sign-csr/c1']);
  assert.doesNotMatch(p.words, /renews it/);
  assert.deepEqual(pageOf(unsigned, {}, consoleOf('viewer')).primary, []);
});

test('a paused certificate that a person orders by hand does not promise to renew itself', () => {
  const p = pageOf(manual({ paused: true, trouble: undefined, status: { level: 'grey', code: 'paused' }, next: { kind: 'paused', at: null } }, { pending: null }));
  assert.match(p.next, /VERNIMP prepares the next CSR once you resume\. Your CA signs it, and you upload the certificate\./);
  assert.doesNotMatch(p.words, /renews and delivers it again/);
});

test('a system that serves the version delivered last is not said to be changed by somebody while another order runs', () => {
  const versions = [version(3, 0, 90), version(2, -30, 60)];
  const c = (more, deliveriesHeld) => certificate({ currentVersion: 3, versions, trouble: { kind: 'old_served', code: 'old_served', title: 'x' }, status: { level: 'amber', code: 'not_right' },
    next: { kind: 'running', about: 'order', at: null }, issueJob: { id: 'j1', kind: 'issue', state: 'running', createdAt: at(0) }, places: [place({ seen: 'old', currentVersion: 3, ...more })],
    rows: [row({ binding: { versions }, consumer: { deliveriesHeld } })] });
  assert.match(pageOf(c({ installedVersion: 3 })).next, /Somebody changed it on the system/);
  for (const held of [undefined, { until: at(5), blackout: { name: 'Year end' } }]) {
    for (const installedVersion of [2, 0]) {
      const waits = pageOf(c({ installedVersion }, held));
      assert.doesNotMatch(waits.words, /Somebody changed it|Deliver the right one/);
      assert.match(waits.next, /The order is being processed/);
    }
  }
});

test('several places open in their own rows, and one button looks at all of them', () => {
  const both = certificate({ status: { level: 'amber', code: 'not_right' }, trouble: { kind: 'wrong_served', code: 'wrong_served', title: 'x' }, next: { kind: 'repair', about: 'delivery', at: null }, places: [place({ seen: 'other', servedVersion: 0 }), second()], rows: [row(), row({ binding: { id: 'b2', deployment: { ...row().binding.deployment, bindings: [{ bindingId: 'b2' }] } }, consumer: { id: 's2', name: 'Branch firewall' } })] });
  const p = pageOf(both);
  assert.equal(p.controls.filter((x) => x.action === 'check-certificate').length, 1);
  assert.deepEqual(p.primary.map((x) => x.words), ['Deliver the right one…']);
  const rows = p.text.slice(p.text.indexOf('<ul class="place-rows"'), p.text.indexOf('panel panel-flush folds'));
  assert.equal((rows.match(/<details class="fold" id="place-/g) || []).length, 2);
  assert.match(plain(rows), /Another certificate served.*Is served A certificate that VERNIMP does not know, until 21 Feb 2027.*Should be served Version 2/);
  assert.doesNotMatch(/<summary.*?<\/summary>/s.exec(rows)[0], /<a |<button/, 'nothing to press inside what opens the row');
  const lost = pageOf(certificate({ status: { level: 'amber', code: 'not_seen' }, trouble: { kind: 'live_stale', code: 'live_stale', title: 'x' }, places: [place(stale)] }));
  assert.deepEqual(lost.primary.map((x) => x.action), ['check-certificate']);
  assert.equal(lost.controls.filter((x) => x.action === 'check-certificate').length, 1, 'once on the page');
});

test('the check asks for every place and tells how many passed', async () => {
  const c = consoleOf(), asked = [], told = [];
  c.current = { params: {}, token: {}, data: certificate({ rows: [row(), row({ binding: { id: 'b2', deployment: { ...row().binding.deployment, bindings: [{ bindingId: 'b2' }] } } })] }) };
  c.api.call = async (name, { params }) => { asked.push([name, params.bindingId]); return { verified: params.bindingId === 'b1' }; };
  c.ui.toast = (text, { tone }) => told.push([text, tone]);
  c.app.reload = () => told.push('reload');
  await c.actions.run('check-certificate', {});
  assert.deepEqual(asked, [['probeBinding', 'b1'], ['probeBinding', 'b2']]);
  assert.deepEqual(told, [['1 of 2 places passed the check.', 'error'], 'reload']);
});

test('a version that was just renewed is on its way: no page asks for a delivery that starts by itself', () => {
  const issued = (minutes) => version(3, -minutes / 1440, 90);
  const renewed = (minutes, binding = {}, consumer = {}, o = {}) => certificate({ currentVersion: 3, versions: [issued(minutes), version(2, -30, 60)], issueJob: order({ state: 'succeeded', error: '' }),
    rows: [row({ binding: { versions: [issued(minutes), version(2, -30, 60)], ...binding }, consumer })], ...o });
  const p = pageOf(renewed(0.1));
  assert.deepEqual(p.primary.map((x) => x.words), []);
  assert.match(p.next, /Version 3 is on its way\. Its delivery starts by itself in a moment\./);
  assert.doesNotMatch(p.words, /is available/);
  assert.ok(V.views.certificate.busy(renewed(0.1)), 'the page follows it');
  // What does not start by itself still asks for a person.
  for (const [what, c] of Object.entries({
    'an approval is missing': renewed(0.1, { approvalNeeded: true, startedByPerson: true }), 'a person has to start it': renewed(0.1, { startedByPerson: true }), 'the certificate is paused': renewed(0.1, {}, {}, { paused: true }), 'it was issued for later': renewed(0.1, {}, {}, { reissueDelivery: 'later' }),
    'deliveries are paused': renewed(0.1, {}, { paused: true }), 'nothing came of it for two minutes': renewed(3), 'another certificate waits for its first delivery': renewed(0.1, { switchPending: true }) }))
    assert.doesNotMatch(pageOf(c).words, /is on its way/, what);
  assert.deepEqual(pageOf(renewed(3)).primary.map((x) => x.words), ['Deliver']);
  assert.match(pageOf(renewed(3, { approvalNeeded: true, startedByPerson: true })).words, /Version 3 is available\. Its delivery needs an approval\./, 'why nothing came of it');
  // Two systems: the second one says the same once, and not that it waits for somebody.
  const two = renewed(0.1);
  two.rows.push(row({ binding: { id: 'b2', versions: [issued(0.1), version(2, -30, 60)], deployment: { ...row().binding.deployment, bindings: [{ bindingId: 'b2' }] } }, consumer: { id: 's2', name: 'Branch firewall' } }));
  assert.doesNotMatch(pageOf(two).words, /is available/);
});

test('a delivery that stopped at another device can go on when the right one is back, beside the repair', () => {
  const stopped = (o = {}) => ({ ...row().binding.deployment, state: 'needs_attention', stage: 'staged', certificateName: 'shop.example.test', consumerName: 'Load balancer', teamManaged: false, versions: [version(2, -30, 60)], observations: [], actions: {}, successorNames: {},
    failure: cause('device_identity_changed', { endpoint: '192.0.2.9:443', device: 'SN-2', recordedDevice: 'SN-1', connectionProfileId: 's1' }), ...o });
  const look = (console_, d) => {
    const { text } = console_.views.deployment.render(d);
    return [plain(text), [...text.matchAll(/<(?:button|a)\b([^>]*)>(.*?)<\/(?:button|a)>/gs)].filter(([, a]) => /data-action="(change-management-address|retry-delivery)"/.test(a) && !/ disabled/.test(a)).map(([, a, words]) => (/\bprimary\b/.test(a) ? '*' : '') + plain(words))];
  };
  const [words, buttons] = look(V, stopped());
  assert.deepEqual(buttons, ['*This is the replacement…', 'Check again']);
  assert.match(words, /If the expected device answers there again, choose Check again\. VERNIMP reads the device first, then continues this delivery\./);
  assert.ok(!look(V, stopped({ state: 'binding' }))[1].includes('Check again'), 'nothing to repeat while it runs');
  const [seen, none] = look(consoleOf('viewer'), stopped({ failure: cause('device_identity_changed', {}) }));
  assert.deepEqual(none, [], 'who only reads cannot start it');
  assert.match(seen, /Only an operator or an administrator can do this/);
});
