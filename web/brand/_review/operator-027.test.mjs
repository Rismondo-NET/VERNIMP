// 0.1.27 operator contracts in the console's real scripts, without a browser: the separate host
// adoption sign-in choice, the host's reported certificate names, retiring an orphaned delivery.
// The same paths run end to end in Edge in operator-027-walk.mjs (through console-ux.test.mjs).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function consoleFor(role, scripts) {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {} }, api: { isSample: () => false, keyed: () => Object.assign(() => 'key', { forget() {} }) },
    actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { role } }, reload() {} }, settingsTitle: () => '', confirm: { note: () => '' }, handlers,
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test', hash: '' }, URL, URLSearchParams, Intl });
  for (const script of ['ui', ...scripts]) vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  return V;
}

test('sign-in offers host adoption as its own unchecked choice, and orders no longer mention hosts', () => {
  const V = consoleFor('viewer', []);
  V.ui.$ = (selector) => (selector === '#gate' ? { dataset: { taglineFirst: 'A', taglineSecond: 'B' } } : null);
  vm.runInContext(readFileSync(new URL('../../static/views-signin.js', import.meta.url), 'utf8'), vm.createContext({ window: { Vernimp: V }, URL, location: { origin: 'https://console.example.test' } }));
  const page = V.signInPage({ options: {}, username: '', message: '' }).text;
  const inputs = [...page.matchAll(/<input type="checkbox" name="(\w+)"[^>]*>/g)];
  assert.deepEqual(inputs.map((m) => m[1]), ['orderInstallConfirm', 'hostAdoptionConfirm', 'renewalConfirm']);
  for (const [input] of inputs) assert.doesNotMatch(input, /\bchecked\b/);
  assert.match(page, /<span>Certificate orders and platform updates<\/span>/);
  assert.doesNotMatch(page, /orders, platform updates and host adoption/);
  assert.match(page, /Host adoption and confirmation<small id="signin-host-adoption-hint">One named host at a time\. Never allows delivery or pairing\.<\/small>/);
});

test('each session choice confirms only its own approvals; nothing confirms delivery, pairing or binding initialization', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'approvals']);
  const flag = (action) => V.approvals.sessionChoiceFor(action)?.flag || null;
  assert.equal(flag('confirm_worker'), 'hostAdoptionConfirm');
  for (const action of ['issue', 'renew', 'force_renew', 'reissue_deliver']) assert.equal(flag(action), 'orderInstallConfirm', action);
  for (const action of ['enable_worker_delivery', 'initialize_binding', 'pair', 'deliver', 'retry', 'rollback', 'retire_import', 'standing', undefined])
    assert.equal(flag(action), null, String(action));
  assert.equal(V.approvals.sessionChoiceFor('confirm_worker').label, 'Host adoption and confirmation');
});

test('reported certificate details: missing, empty and malformed are told apart and never trusted as markup', () => {
  const V = consoleFor('operator', ['model', 'pieces', 'causes', 'views-hosts']);
  const { reportedDetails: d } = V.hostInventory;
  assert.equal(d({ fingerprint: 'a' }), null, 'no details: an older agent or inspection');
  assert.equal(d({ details: null }), null);
  assert.equal(d({ details: {} }).empty, true, '{}: the agent found nothing it may show');
  const odd = d({ details: { name: 42, issuer: ['x'], dns_names: ['ok.example', 7, ''], more_dns_names: 'yes' } });
  assert.deepEqual(JSON.parse(JSON.stringify(odd)), { name: '', issuer: '', dns: ['ok.example'], more: false, empty: false });
  assert.equal(d({ details: { more_dns_names: true } }).more, false, 'no "+ more" without names');
});

test('the installed-certificate filter matches words, and fingerprints typed with colons or spaces', () => {
  const V = consoleFor('operator', ['model', 'pieces', 'causes', 'views-hosts']);
  const { inventoryMatch: m } = V.hostInventory;
  const row = 'portal.lab.example Issuer: Lab CA 2 DNS: portal.lab.example ' + 'ab12'.repeat(16);
  assert.equal(m(row, ''), true);
  assert.equal(m(row, 'Portal  lab ca'), true);
  assert.equal(m(row, 'portal other'), false);
  assert.equal(m(row, 'AB:12:AB:12:AB:12'), true);
  assert.equal(m(row, 'ab12 ab12 ab12'), true);
  assert.equal(m(row, 'cd:34:cd:34'), false);
});

test('tray diagnostics resolves exactly one active host, reports partial discovery and never starts a scan', async () => {
  const V = consoleFor('operator', ['model', 'pieces', 'causes', 'views-hosts']);
  const host = { id: 'one', hostname: 'gateway.example.test', state: 'active', mode: 'inspect', agent_version: '1.2.3',
    observations: { bindings: [], inventory: { observed_at: '2026-12-13T08:00:00Z', result: {
      certificates: [{ fingerprint: 'a'.repeat(64), details: { friendly_name: 'Local HTTPS', common_name: 'gw.example.test', dns_names: ['gateway.example.test'] } }],
      discovery: { coverage: { rdgw: 'read', iis: 'partial', ldaps: 'unavailable' },
        uses: [{ provider: 'rdgw', place: 'Listener', fingerprint: 'a'.repeat(64) }] } } } } };
  const hosts = [host, { ...host, state: 'revoked' }];
  const calls = [];
  V.api.call = async (op, opts) => {
    calls.push(op);
    if (op === 'host') assert.equal(opts.params.id, host.id);
    return { hosts: { hosts }, host, alerts: { alerts: [] }, consumers: { consumers: [] }, connectionProfiles: { connectionProfiles: [] } }[op];
  };
  const route = { diagnostics: host.hostname.toUpperCase() };
  const page = V.views.host.render(await V.views.host.load(route), route).text;
  assert.match(page, /Agent diagnostics[\s\S]*RD Gateway[\s\S]*Local HTTPS[\s\S]*gw\.example\.test/);
  assert.match(page, /Could not read/);
  assert.ok(page.indexOf('Installed certificates') < page.indexOf('This host'));
  assert.ok(!calls.includes('inspectHost'));
  calls.length = 0;
  hosts.push({ ...host, id: 'two' });
  assert.equal((await V.views.host.load(route)).unresolved, route.diagnostics);
  assert.deepEqual(calls, ['hosts']);
});

test('a host renders reported names as text, separate from the VERNIMP record, and sorts by expiry', () => {
  const V = consoleFor('operator', ['model', 'pieces', 'causes', 'views-hosts']);
  V.ui.clock.now = () => Date.parse('2026-12-14T00:00:00Z');
  const fp = (c) => c.repeat(64);
  const certs = [
    { fingerprint: fp('b'), not_after: '2027-06-01T00:00:00Z', details: { name: '<script>alert(1)</script>', issuer: 'CA "one"', dns_names: ['a.example', 'b.example', 'c.example', 'd.example'], more_dns_names: true } },
    { fingerprint: fp('a'), not_after: '2026-12-11T00:00:00Z' },
    ...Array.from({ length: 4 }, (_, i) => ({ fingerprint: fp(String(i)), not_after: '2028-01-01T00:00:00Z', details: {} })),
  ];
  const host = { id: 'h1', hostname: 'web.example.test', state: 'active', mode: 'inspect', agent_version: '1.6.0',
    observations: { bindings: [], inventory: { observed_at: '2026-12-13T08:00:00Z', result: { certificates: certs } } } };
  const known = [[fp('b'), { id: 'cert', name: 'Intranet', number: 2, bindings: [{ consumerId: 'site', consumer: 'Site', bindingId: 'bind', label: 'IIS' }] }]];
  const page = V.views.host.render({ host, alerts: [], connectionProfiles: [], consumers: [], known }).text;
  assert.doesNotMatch(page, /<script>/);
  assert.match(page, /<strong class="break">&lt;script&gt;alert\(1\)&lt;\/script&gt;<\/strong>/);
  assert.match(page, /Issuer: CA &quot;one&quot;/);
  assert.match(page, /DNS: a\.example, b\.example, c\.example, d\.example <span title="[^"]+">\+ more<\/span>/);
  assert.match(page, /VERNIMP certificate: <a href="#certificates\/cert">Intranet<\/a>, version 2/);
  assert.match(page, /VERNIMP binding: <a href="#consumers\/site\?binding=bind">Site<\/a>/);
  assert.ok(page.indexOf(fp('a').slice(0, 8)) < page.indexOf(fp('b').slice(0, 8)), 'the expired certificate comes first');
  assert.match(page, /Name not reported/);
  assert.match(page, /No name to show/);
  assert.match(page, /id="installed-filter" type="search" placeholder="Filter by name, issuer, DNS name, or fingerprint"/);
  assert.doesNotMatch(page, /id="installed-unnamed"/);
});

test('Linux diagnostics distinguish scoped observations, downloads and live checks', () => {
  const V = consoleFor('operator', ['model', 'pieces', 'causes', 'views-hosts']);
  const path = '/etc/web-tls/chain.pem', fingerprint = 'a'.repeat(64), observed_at = '2026-12-13T08:00:00Z';
  const host = { id: 'h1', hostname: 'web.example.test', state: 'active', mode: 'inspect',
    linux: { arch: 'amd64', paths: ['/etc/web-tls'], units: ['web.service'] } };
  const render = () => V.views.host.render({ host, alerts: [], connectionProfiles: [], consumers: [] }).text;
  assert.match(render(), /sudo vernimp-agent diagnostics.*works offline/);
  const binding = (unit, fullchain_path, fp) => ({ observed_at, job_id: 'current', result: { fingerprint: fp },
    binding: { kind: 'nginx', params: { unit, fullchain_path, key_path: '/etc/web-tls/private.key' } } });
  host.observations = { inventory: { observed_at, job_id: 'current', result: { certificates: [], discovery: { coverage: { tomcat: 'unsupported' }, uses: [] } } }, bindings: [] };
  assert.match(render(), /No certificates were reported in the allowed PEM files/);
  host.observations.inventory.result.certificates.push({ fingerprint, paths: [path], not_after: '2027-07-01T00:00:00Z',
    details: { name: 'public.example.test', issuer: 'Lab CA', dns_names: ['one.example.test', '*.example.test'] } });
  host.observations.bindings.push(binding('web.service', path, fingerprint),
    { ...binding('last-month.service', path, fingerprint), job_id: 'older' },
    binding('old.service', path, 'b'.repeat(64)), binding('copy.service', '/etc/web-tls/copy.pem', fingerprint),
    { observed_at, result: { fingerprint }, binding: { kind: 'pkcs12_file', params: { pkcs12_path: '/etc/web-tls/keystore.p12', password_secret_id: 'sec_hidden' } } });
  const page = render();
  assert.match(page, /Only <strong>Check live<\/strong> in VERNIMP/);
  assert.doesNotMatch(page, /private\.key|sec_hidden|password secret|Windows agent version/);
  assert.match(page, /Files only[\s\S]*keystore\.p12/);
  const rows = page.split('id="installed-certificates"')[1].split('</table>')[0];
  for (const text of ['public.example.test', 'Lab CA', 'one.example.test, *.example.test', path, 'SHA-256', fingerprint, 'web.service', 'Binding read', '2027-07-01']) {
    assert.ok(rows.includes(text), text);
  }
  assert.doesNotMatch(rows, /old\.service|copy\.service|last-month\.service|Verified|Used by/);
  assert.match(page, /Last successful binding reads[\s\S]*last-month\.service/);
  assert.match(page, /Linux agent 0\.1\.29 or later/);
  assert.match(page, /Tomcat snapshot is unavailable/);
  assert.doesNotMatch(page, /No service references reported|<dt>Service references<\/dt><dd>0/);
});

const delivery = (retire) => ({ id: 'dep', certificateId: 'cert', certificateName: 'Intranet', consumerId: 'site', consumerName: 'Site',
  versionNumber: 3, mode: 'deploy', state: 'needs_attention', stage: 'issued', jobId: 'job', objectName: '', bindings: [], endpoints: [],
  observations: [], updatedAt: '2026-12-14T00:00:00Z', failure: null, actions: { rollback: { allowed: false }, checkUpload: { allowed: false }, retire } });

test('reviewing stop options links to the current decision without offering a write from the list', () => {
  const list = (role, extra) => consoleFor(role, ['model', 'pieces', 'causes', 'views-ops']).views.deployments
    .render({ deployments: [{ ...delivery(), ...extra }] }).text;
  const page = list('admin');
  assert.match(page, /href="#deployments\/dep">Review stop options/);
  assert.doesNotMatch(page, /data-action="(stop|retire)-delivery"/);
  for (const extra of [{ retired: true }, { consumerRemoved: true }, { state: 'succeeded' }, { state: 'rolling_back' }])
    assert.doesNotMatch(list('admin', extra), /Review stop options/);
  assert.doesNotMatch(list('viewer'), /Review stop options/);
});

test('a stopped wildcard delivery links only to its own LDAPS binding and never retries the wrong leaf', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'causes/binding', 'views-ops']);
  const attempt = { ...delivery({ allowed: false }), failure: { code: 'binding_ldaps_certificate_name_missing',
    evidence: { dcFqdn: 'dc01.lab.example' }, summary: 'The exact DNS name is missing.' } };
  const binding = { id: 'existing', certificateId: 'cert', kind: 'ldaps', params: { dc_fqdn: 'DC01.lab.example' }, deployment: attempt };
  const view = (bindings) => V.views.deployment.render({ ...attempt, setupConsumer: { bindings } }).text;
  assert.match(view([binding]), /#consumers\/site\?binding=existing/);
  assert.doesNotMatch(view([binding]), /retry-delivery|retire-delivery|data-action="remove-binding"/);
  assert.equal(V.model.nextStep(binding).kind, 'review');
  for (const other of [[], [binding, { ...binding, id: 'second' }], [{ ...binding, kind: 'iis' }],
    [{ ...binding, certificateId: 'other' }], [{ ...binding, deployment: { ...attempt, id: 'later' } }],
    [{ ...binding, params: { dc_fqdn: 'other.lab.example' } }]]) {
    assert.doesNotMatch(view(other), /Review LDAPS binding|Remove binding…|retry-delivery/);
  }
});

test('Retire is offered exactly where the server says this person may, and replaces Retry there', () => {
  const admin = consoleFor('admin', ['model', 'pieces', 'causes', 'views-ops']);
  const offered = admin.views.deployment.render(delivery({ allowed: true })).text;
  assert.match(offered, /data-action="retire-delivery"/);
  assert.doesNotMatch(offered, /data-action="retry-delivery"/);
  assert.match(offered, /Nothing is left to deliver\./);
  for (const retire of [{ allowed: false, reason: 'not now' }, undefined]) {
    const page = admin.views.deployment.render(delivery(retire)).text;
    assert.doesNotMatch(page, /retire-delivery/);
    assert.doesNotMatch(page, /Nothing is left to deliver/);
  }
  // The server computes actions.retire for the person asking (a global administrator, or a team manager it
  // admits for the delivery); the console adds no role gate of its own and never infers it from a state.
  for (const role of ['scoped', 'operator']) {
    const other = consoleFor(role, ['model', 'pieces', 'causes', 'views-ops']);
    assert.match(other.views.deployment.render(delivery({ allowed: true })).text, /data-action="retire-delivery"/, role + ': the server allowed it');
    assert.doesNotMatch(other.views.deployment.render(delivery({ allowed: false, reason: 'An administrator can retire…' })).text, /retire-delivery/, role);
  }
});

test('retirement supersedes approval guidance and preserves the original delivery after consumer removal', async () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-ops']);
  const attempt = { ...delivery({ allowed: true }), failure: { code: 'approval_required', summary: 'Stopped before staging.' } };
  V.causes.block = () => { throw new Error('an orphan must never ask for approval or retry'); };
  assert.match(V.views.deployment.render(attempt).text, /No approval or retry is needed/);
  const closed = { ...attempt, state: 'failed', retired: true, actions: { retire: { allowed: false } } };
  const history = V.views.deployment.render(closed).text;
  assert.match(history, /Delivery retired/);
  assert.match(history, /Review consumer/);
  assert.doesNotMatch(history, /Retry delivery|Retire delivery…|Open binding|Needs attention/);
  assert.equal(V.model.latestDeliveries([closed]).length, 0);
  V.api.call = async (endpoint) => {
    assert.equal(endpoint, 'deployment', 'history does not require the deleted consumer');
    return { ...closed, consumerRemoved: true };
  };
  const removed = await V.views.deployment.load({ id: closed.id });
  const page = V.views.deployment.render(removed).text;
  assert.match(page, /Site .*\(removed\)/);
  assert.match(page, /#jobs\/job/);
  assert.doesNotMatch(page, /#consumers\/site/);
  const list = V.views.deployments.render({ deployments: [removed] }).text;
  assert.match(list, /<summary>Retired deliveries \(1\)<\/summary>/);
  assert.equal((list.match(/#deployments\/dep/g) || []).length, 1);
  assert.doesNotMatch(list, /#consumers\/site/);
});

test('successful deliveries remain readable after the consumer leaves inventory', async () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-ops']);
  V.api.call = async (endpoint) => {
    assert.equal(endpoint, 'deployment');
    return { ...delivery(), consumerRemoved: true, state: 'succeeded', stage: 'verified',
      objectName: 'saved-object', bindings: [{ bindingId: 'old', binding: 'Previous listener', state: 'verified' }],
      actions: { rollback: { allowed: true } } };
  };
  const page = V.views.deployment.render(await V.views.deployment.load({ id: 'dep' })).text;
  assert.match(page, /Site .*\(removed\)/);
  assert.match(page, /Previous listener/);
  assert.match(page, /saved-object/);
  assert.match(page, /#jobs\/job/);
  assert.doesNotMatch(page, /Delivery retired|#consumers\/|Open binding|Retry delivery|Roll back delivery|Check upload|Stop delivery/);
});

test('an undone first LDAPS setup that does not read as before offers no retry and says what to check', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes']);
  vm.runInContext(readFileSync(new URL('../../static/causes/binding_initialization.js', import.meta.url), 'utf8'),
    vm.createContext({ window: { Vernimp: V } }));
  const { CODES, retryRestriction, wants } = V.causes;
  const code = 'binding_ldaps_initialize_return_unproven';
  const cause = (hostDetail) => ({ code, evidence: hostDetail ? { hostDetail } : {}, summary: 'Server sentence.' });
  assert.ok(V.causes.known(code));
  // Never sent again on its own: the person reads the host first.
  assert.equal(retryRestriction(cause('changed')), 'review');
  assert.equal(retryRestriction({ code: 'delivery_failed', evidence: { hostReason: code } }), 'review', 'also as the host reason of a delivery');
  assert.notEqual(wants(cause('changed'), { retry: '<button>' }), 'retry');
  const changed = CODES[code].step(cause('changed'), { setupHref: '#consumers/c?binding=b&setup=1' });
  assert.match(changed.text, /removed its own entry from NTDS Personal, but port 636 or NTDS Personal does not show the state from before/);
  assert.match(changed.text, /Nothing else was removed\..*check LDAPS setup again\. Retrying the same first setup is not offered\./);
  assert.deepEqual([changed.want, changed.href, changed.label], ['link', '#consumers/c?binding=b&setup=1', 'Check LDAPS setup']);
  const unknown = CODES[code].step(cause('unknown'), {});
  assert.match(unknown.text, /what port 636 serves could not be read afterwards/);
  assert.match(unknown.text, /Open the binding to check its LDAPS setup\.$/, 'without the binding, the way there is named');
  assert.doesNotMatch(changed.text + unknown.text, /verified|try again later|retry the job/i);
  // The earlier unfinished setup names the administrator's way out once its job has ended.
  assert.match(CODES.binding_ldaps_initialize_pending.step().text, /Clear-WorkerHold\.ps1 -LdapsSetup/);
});

test('Windows service changes distinguish the last report from a saved policy and require review', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'views-hosts']);
  const host = { id: 'one', hostname: 'gateway.example.test', state: 'active', mode: 'deliver', agent_version: '0.1.32',
    windows_role_report: 'local:iis+rdgw+rdp_listener', connection_profile_id: 'p' };
  const data = { host, alerts: [], connectionProfiles: [], consumers: [] };
  V.current.data = data;
  const render = () => V.views.host.render(data).text;
  assert.equal((render().match(/name="service-role"/g) || []).length, 7);
  assert.match(render(), /value="iis" checked/);
  assert.doesNotMatch(render(), /value="ldaps" checked/);
  let review;
  V.approvals = { perform: (v) => { review = v; } };
  V.actions.run('review-host-roles', { dataset: { id: 'one' }, closest: () => ({ querySelectorAll: () => [{ value: 'ldaps' }] }) });
  assert.equal(review.question.action, 'enable_worker_delivery');
  assert.equal(review.question.workerHostId, host.id);
  assert.equal(review.request()[1].body.roles, 'ldaps');
  assert.equal(review.request()[1].body.report, host.windows_role_report);
  host.windows_roles = 'ldaps';
  assert.match(render(), /Waiting for the agent/);
  host.windows_role_report = 'managed:ldaps';
  assert.match(render(), /Agent confirmed/);
  assert.doesNotMatch(render(), /Waiting for the agent/);
  host.windows_role_report = 'blocked';
  assert.match(render(), /Service changes blocked/);
  assert.match(render(), /Revoke saved roles/);
  V.actions.run('review-host-roles', { dataset: { id: 'one', revoke: 'all' } });
  assert.equal(review.request()[1].body.roles, '-');
  assert.equal(review.request()[1].body.report, 'blocked');
  assert.doesNotMatch(render(), /Edit service roles/);
  host.windows_role_report = '';
  assert.match(render(), /Roles not reported/);
  assert.doesNotMatch(render(), /Edit service roles/);
  host.windows_role_report = 'managed:ldaps';
  const viewer = consoleFor('viewer', ['model', 'pieces', 'views-hosts']);
  assert.doesNotMatch(viewer.views.host.render(data).text, /Edit service roles/);
});

test('a discovered Windows service opens the binding editor without submitting a request', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'views-hosts']);
  const host = { id: 'one', hostname: 'gateway.example.test', state: 'active', mode: 'inspect', agent_version: '0.1.32',
    connection_profile_id: 'p', observations: { inventory: { result: { certificates: [],
      discovery: { coverage: { rdgw: 'read' }, uses: [{ provider: 'rdgw', place: 'Listener', fingerprint: 'a'.repeat(64) }] } } } } };
  const data = { host, alerts: [], connectionProfiles: [], consumers: [], services: [] };
  assert.match(V.views.host.render(data).text, /#consumers.new\?connection=p&amp;kind=rdgw&amp;place=rdgw/);
  data.services = [{ id: 'gateway', name: 'Gateway', bindings: [] }];
  assert.match(V.views.host.render(data).text, /#consumers.gateway.bind\?kind=rdgw&amp;place=rdgw/);
  data.services[0].bindings.push({ id: 'existing', kind: 'rdgw', label: 'Listener', versions: [{ fingerprint: 'A'.repeat(64) }] });
  const html = V.views.host.render(data).text;
  assert.match(html, /Review Gateway · Listener/);
  assert.match(html, /Set up another binding/);
});

test('a host label keeps the enrolled name visible and only admins can edit it', () => {
  const host = { id: 'one', hostname: 'gateway.example.test', display_name: 'Branch gateway', state: 'active', mode: 'inspect', agent_version: '0.1.32' };
  const data = { host, alerts: [], connectionProfiles: [], consumers: [], services: [] };
  for (const role of ['admin', 'viewer']) {
    const V = consoleFor(role, ['model', 'pieces', 'views-hosts']);
    const page = V.views.host.render(data).text;
    assert.match(page, /Branch gateway .gateway.example.test./);
    assert.equal(page.includes('rename-host'), role === 'admin');
  }
});
