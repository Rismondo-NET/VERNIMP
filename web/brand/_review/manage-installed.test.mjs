// Synthetic host review and actual editor callbacks, without a browser or server.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const fingerprint = 'ab'.repeat(32);
const plain = x => JSON.parse(JSON.stringify(x));
const use = (provider, place, extra = {}) => ({ provider, place, fingerprint, ...extra });

function fixture(role = 'admin') {
  const V = {
    views: {}, current: {}, app: { session: { user: { role } } }, actions: { register() {} },
    api: { isSample: () => false, keyed: () => ({}), ApiError: class ApiError extends Error {} },
    settingsFields: { environment: () => ({ options: [] }) }, connections: { nameField: () => ({ name: 'name' }) },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams, Intl, Option: class {}, clearTimeout() {} });
  for (const script of ['ui', 'forms', 'model', 'pieces', 'causes', 'host-issuers', 'views-hosts', 'views-certs', 'views-monitor', 'views-templates']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  }
  V.ui.clock.now = () => Date.parse('2026-12-13T10:00:00Z');
  const route = V.current.params = { id: 'h', inspection: 'j', fingerprint };
  const leaf = { fingerprint, details: { dns_names: ['one.example.test', '*.example.test', '<invalid>'] } };
  const discovery = {
    coverage: { iis: 'read', winrm_https: 'read', rds_role: 'read', ldaps: 'partial', rdgw: 'read', http_sys: 'read' },
    uses: [use('iis', 'One Web *:443:one.example.test'), use('iis', 'Two *:8443:', { shared: true })],
  };
  const host = { id: 'h', hostname: 'server.example.test', connection_profile_id: 'p', state: 'active', mode: 'inspect',
    certificateMatches: {}, observations: { host_id: 'h', bindings: [], inventory: {
      job_id: 'j', observed_at: '2026-12-13T08:00:00Z', result: { certificates: [leaf], discovery } } } };
  const adapter = { type: 'agent', capabilities: { async_external_actor: true },
    binding_kinds: Object.entries({ iis: ['site', 'ip', 'port', 'hostname'], winrm_https: ['address'],
      rdgw: [], rds_role: ['role'], ldaps: ['dc_fqdn'] }).map(([kind, params]) => ({ kind, params, agent_platform: 'windows' })) };
  const consumer = { id: 'local', name: 'Local', agentPlatform: 'windows', adapterType: 'agent', connectionProfileId: 'p', bindings: [] };
  const cert = { id: 'c', name: 'Wildcard', environment: 'lab', currentVersion: 1, names: ['*.example.test'] };
  const replies = {
    hostCertificateReview: host, host, hosts: { hosts: [host] }, adapters: { adapters: [adapter] },
    connectionProfiles: { connectionProfiles: [{ id: 'p', adapter: 'agent' }] },
    job: { id: 'j', kind: 'inspect_host', state: 'succeeded', subjectType: 'worker_host', subjectId: 'h' },
    consumers: { consumers: [consumer] }, consumer, certificates: { certificates: [cert] }, approvals: { approvals: [] },
    caProfiles: { caProfiles: [{ id: 'ca', name: 'Issuer', source: 'adcs-agent', environment: 'lab',
      adcs: { template: 'Server', allowedNames: ['*.example.test'], allowedSuffixes: ['example.test'], renewalDays: 15 } }] },
    dnsProfiles: { dnsProfiles: [] },
    certificateTemplates: { templates: [{ id: 'default', name: 'CA defaults', keyPolicies: ['rsa-3072'], sanTypes: ['dns'], allowWildcard: true }] },
  };
  const calls = [];
  V.api.call = async (op, args) => {
    calls.push([op, args]);
    assert.ok(Object.hasOwn(replies, op), op);
    if (replies[op] instanceof Error) throw replies[op];
    return replies[op];
  };
  const view = V.views['host-certificate'];
  const f = { V, host, discovery, leaf, consumer, cert, adapter, replies, route, calls, view };
  V.forms.mount = (_, spec) => {
    f.form = spec;
    return { values: () => ({}), redraw() {} };
  };
  V.forms.created = () => {};
  V.approvals = { standingOf: () => [], perform: async options => {
    const [op, args] = options.request();
    assert.equal(options.question.action, 'pair');
    assert.equal(op, 'createBinding');
    assert.equal(args.params.id, 'local');
    f.pair = args.body;
    const binding = { id: 'b' + consumer.bindings.length, ...args.body };
    consumer.bindings.push(binding);
    return binding;
  } };
  f.render = async () => {
    if (f.step) f.step.isConnected = false;
    const data = await view.load(route);
    const page = view.render(data, route).text;
    const elements = {};
    const node = selector => elements[selector] ||= {
      value: '', isConnected: true, focus() {}, addEventListener() {}, replaceChildren() {},
      querySelector: sel => sel === '#linux-binding-values' ? null : node(sel), querySelectorAll: () => f.boxes,
    };
    f.boxes = [...page.matchAll(/name="adopt-service" value="(\d+)"/g)].map(m => ({ value: m[1] }));
    f.page = page;
    f.data = data;
    if (!page.includes('id="adoption-next"')) return;
    f.list = node('#adoption-list');
    f.source = node('#adoption-source');
    f.step = node('#adoption-step');
    f.next = node('#adoption-next');
    f.count = node('#adoption-count');
    f.plan = node('#adoption-names');
    f.choose = i => {
      assert.ok(f.step.innerHTML.includes('id="adoption-issuer-' + i + '"'), f.step.innerHTML);
      node('#adoption-issuer-' + i).onclick();
    };
    if (page.includes('id="adoption-consumer"')) node('#adoption-consumer').value = 'local';
    const main = { querySelector: sel => sel === '#adoption-consumer' ? elements[sel] : node(sel) };
    view.bind(main, data, route);
  };
  V.app.reload = f.render;
  f.start = async (source = 'cert:c') => {
    await f.render();
    for (const box of f.boxes) box.checked = true;
    f.source.value = source;
    f.list.onchange();
    assert.equal(f.next.disabled, false);
    await f.next.onclick();
  };
  return f;
}

test('one host and fingerprint, separate selectors, exact managed matches and unsupported references', async () => {
  const f = fixture();
  f.discovery.uses.push(use('iis', 'One Web *:443:one.example.test', { fingerprint: fingerprint.toUpperCase() }),
    use('iis', 'Hostile <script>'), use('http_sys', 'ip 0.0.0.0:443'), use('ldaps', 'NTDS candidate'),
    use('ldaps', 'Local TLS server.example.test:636'), use('winrm_https', '*:5986'),
    use('rds_role', 'RDS RDPublishing deployment'), use('rdgw', 'RD Gateway HTTPS 443 RPC 3391'),
    use('iis', 'Hidden *:444:', { fingerprint: 'cd'.repeat(32) }), use('iis', 'Unknown', { fingerprint: '' }));
  f.consumer.bindings.push({ id: 'b', kind: 'iis', certificateId: 'other', params: {
    hostname: 'ONE.example.test', port: '443', site: 'One Web', ip: '*', 'option.iis_ssl_mode': 'SNI' } });
  f.replies.certificates.certificates.push(...[{ source: 'csr' }, { archived: true }, { paused: true }, { keyDeliveryRestricted: true },
    { state: 'revoked' }, { notAfter: '2026-12-01T00:00:00Z' }].map((x, i) => ({ ...f.cert, id: 'excluded' + i, ...x })));
  await f.render();
  assert.equal(f.boxes.length, 5);
  assert.match(f.page, /Manage with VERNIMP/);
  assert.match(f.page, /Already managed · Local · other/);
  assert.match(f.page, /Only an identified local listener/);
  assert.match(f.page, /no supported binding/);
  assert.match(f.page, /Shared registration/);
  assert.match(f.page, /References without a fingerprint · 1/);
  assert.doesNotMatch(f.page, /<script>|Hidden|cert:excluded/);
  assert.equal(f.next.disabled, true);
  assert.deepEqual(plain(f.data.rows.filter(r => !r.paired && !r.reason).map(r => r.params)), [
    { site: 'Two', ip: '*', port: '8443', hostname: '' }, { dc_fqdn: f.host.hostname }, { address: '*' }, { role: 'RDPublishing' }, {},
  ]);
});

test('each approved pairing returns to remaining checked services and reuses the chosen certificate', async () => {
  const f = fixture();
  await f.start();
  for (const [site, port, hostname] of [['One Web', 443, 'one.example.test'], ['Two', 8443, '']]) {
    assert.equal(f.form?.id, 'binding-form', f.step.innerHTML);
    const fields = f.form.fields({});
    const values = Object.fromEntries(fields.map(field => [field.name, field.value]));
    assert.equal(values['param.site'], site);
    assert.equal(values.certificateId, 'c');
    assert.equal(fields[0].options.length, 1);
    assert.equal(fields[1].options.length, 1);
    assert.deepEqual(plain(values.endpoints), [{ host: f.host.hostname, port, sni: hostname }]);
    const saved = await f.form.onSubmit(values);
    assert.equal(f.pair.params.hostname, hostname);
    await f.form.onSuccess(saved, values);
    if (site === 'One Web') {
      assert.equal(f.source.value, 'cert:c');
      assert.match(f.count.textContent, /1 selected · 1 open/);
      await f.next.onclick();
    }
  }
  assert.match(f.page, /No open services/);
  assert.match(f.page, /Binding saved for Two[\s\S]*#certificates\/c/);
  assert.match(f.page, /#consumers\/local\?binding=b1">Review saved binding/);
  assert.match(f.page, /standing approval[\s\S]*Check live/);
  assert.equal(f.consumer.bindings.length, 2);
  assert.ok(f.calls.every(([, args]) => !args?.body));
});

test('cancel keeps the selection and stale, changed or concurrently managed selectors fail before pairing', async () => {
  for (const change of ['inspection', 'service', 'paired', 'certificate', 'role']) {
    const f = fixture();
    await f.start();
    f.form.onCancel();
    assert.equal(f.list.hidden, false);
    assert.match(f.count.textContent, /2 selected/);
    await f.next.onclick();
    const values = Object.fromEntries(f.form.fields({}).map(field => [field.name, field.value]));
    if (change === 'inspection') f.host.observations.inventory.job_id = 'new';
    if (change === 'service') values['param.site'] = 'Another site';
    if (change === 'paired') f.consumer.bindings.push({ id: 'b', kind: 'iis', params: f.data.rows[0].params });
    if (change === 'certificate') f.cert.keyDeliveryRestricted = true;
    if (change === 'role') f.V.app.session.user.role = 'viewer';
    await assert.rejects(() => f.form.onSubmit(values), /selection changed/);
    assert.equal(f.pair, undefined);
  }
});

test('failure to load choices, future inspection, local block and read-only users have no checklist', async () => {
  for (const change of ['load', 'future', 'blocked', 'operator', 'viewer']) {
    const f = fixture(['operator', 'viewer'].includes(change) ? change : 'admin');
    if (change === 'load') f.replies.certificates = new Error('inaccessible diagnostic');
    if (change === 'future') f.host.observations.inventory.observed_at = '2027-01-01T00:00:00Z';
    if (change === 'blocked') f.host.windows_role_report = 'blocked';
    await f.render();
    assert.equal(f.boxes.length, 0);
    assert.doesNotMatch(f.page, /inaccessible diagnostic|id="adoption-next"/);
    if (change !== 'load') assert.ok(!f.calls.some(([op]) => op === 'certificates'));
  }
});

test('Linux reads require allowed units, current job and exact public path, excluding private fields', async () => {
  const f = fixture();
  f.host.linux = { units: ['web.service'] };
  f.consumer.agentPlatform = 'linux';
  f.leaf.paths = ['/srv/web.pem'];
  f.discovery.uses = [];
  f.adapter.binding_kinds.push({ kind: 'generic_unit', agent_platform: 'linux', params: ['unit', 'certificate_path', 'key_path'] });
  f.host.observations.bindings = ['web', 'old', 'blocked', 'wrong'].map(name => ({
    job_id: name === 'old' ? 'old' : 'j', kind: 'read_binding', result: { fingerprint },
    binding: { kind: 'generic_unit', params: { unit: name + '.service', certificate_path: name === 'wrong' ? '/other' : '/srv/web.pem',
      key_path: 'private-path', password_secret_id: 'private-reference' } },
  }));
  await f.start();
  assert.equal(f.boxes.length, 1);
  assert.match(f.page, /outside the host/);
  assert.doesNotMatch(f.page, /private-path|private-reference|old\.service|wrong\.service/);
  const fields = f.form.fields({});
  assert.equal(fields.find(k => k.name === 'param.unit').value, 'web.service');
  assert.equal(fields.find(k => k.name === 'param.certificate_path').value, '/srv/web.pem');
  assert.doesNotMatch(JSON.stringify(fields), /private-path|private-reference/);
});

test('issuer and manual CSR editors receive the reported DNS names and return with the new definition selected', async () => {
  for (const [source, op] of [['certificate-new', 'createCertificate'], ['manual-certificate-new', 'createManualCertificate']]) {
    const f = fixture();
    f.replies.certificates.certificates = [];
    await f.start(source);
    if (source === 'certificate-new') {
      assert.match(f.step.innerHTML, /Choose a replacement issuer/);
      assert.equal(f.form, undefined);
      f.choose(0);
    }
    assert.ok(f.form, f.step.innerHTML);
    const fields = typeof f.form.fields === 'function' ? f.form.fields({}) : f.form.fields;
    const values = Object.fromEntries(fields.map(field => [field.name, field.value]));
    assert.equal(values.name, 'one.example.test');
    assert.deepEqual(plain(values.names), ['one.example.test', '*.example.test']);
    const result = f.replies[op] = { id: 'new', name: values.name, currentVersion: 0 };
    const saved = await f.form.onSubmit(values, { keyFor: () => 'synthetic' });
    assert.equal(saved.id, 'new');
    f.replies.certificates.certificates.push(result);
    await f.form.onSuccess(saved, values);
    assert.equal(f.source.value, 'cert:new');
    assert.match(f.page, source === 'certificate-new' ? /Certificate defined\./ : /Request saved\./);
    assert.match(f.page, source === 'certificate-new' ? /Review the first issue separately/ : /Download the CSR and return the signed chain/);
    assert.equal(f.boxes.filter(b => b.checked).length, 2);
    assert.deepEqual(f.calls.filter(([, args]) => args?.body).map(([name]) => name), [op]);
    await f.next.onclick();
    assert.equal(f.form.id, 'binding-form', f.step.innerHTML);
    assert.equal(f.form.fields({})[0].value, 'new');
  }
});

test('missing consumer opens only this enrolled host and returns to the selected services', async () => {
  const f = fixture();
  f.replies.consumers.consumers = [];
  f.replies.createConsumer = { id: 'local' };
  await f.start();
  assert.equal(f.form?.id, 'consumer-form', f.step.innerHTML);
  const fields = f.form.fields({});
  const connection = fields.find(x => x.name === 'connectionProfileId');
  assert.equal(connection.value, 'p');
  assert.equal(connection.options.length, 1);
  const saved = await f.form.onSubmit({ name: 'Local', adapter: 'agent', connectionProfileId: 'p' }, { keyFor: () => 'synthetic' });
  f.replies.consumers.consumers.push(f.consumer);
  await f.form.onSuccess(saved);
  assert.match(f.count.textContent, /2 selected/);
  assert.equal(f.source.value, 'cert:c');
  await f.next.onclick();
  assert.equal(f.form.id, 'binding-form');
  assert.deepEqual(f.calls.filter(([, args]) => args?.body).map(([name]) => name), ['createConsumer']);
});

test('host entry uses the inspection and highlights only an available current fingerprint match', async () => {
  const f = fixture();
  f.host.certificateMatches[fingerprint] = ['c'];
  const version = { number: 1, fingerprint };
  f.replies.certificateWithDestinations = { ...f.cert, totalBindings: 0, destinations: [], versions: [version] };
  await f.render();
  assert.match(f.page, /Wildcard · lab · Matches this fingerprint/);
  version.number = 0;
  await f.render();
  assert.doesNotMatch(f.page, /Matches this fingerprint/);
  const html = f.V.views.host.render({ host: f.host, alerts: [], connectionProfiles: [], consumers: [] }).text;
  assert.equal(html.split('#hosts/h/certificates/' + fingerprint + '?inspection=j').length - 1, 3);
  assert.match(html, /Manage with VERNIMP/);
});

test('a replaced inspection in the editor lookup blocks even when the observation times coincide', async () => {
  const f = fixture();
  f.replies.host = plain(f.host);
  f.replies.host.observations.inventory.job_id = 'replacement';
  await f.start();
  assert.match(f.step.innerHTML, /no longer available/);
  assert.equal(f.form, undefined);
  assert.ok(f.calls.every(([, args]) => !args?.body));
});

const acme = { id: 'public', name: 'External <issuer>', environment: 'lab', source: 'acme' };
const local = { id: 'signer', name: 'Lab issuer', environment: 'lab', source: 'vernimp' };
const zone = (id, name, environment = 'lab') => ({ id, name: id, environment, zones: [name] });
const valuesOf = f => Object.fromEntries(f.form.fields({}).map(field => [field.name, field.value]));
const save = (f, values) => f.form.onSubmit(values, { keyFor: () => 'synthetic' });
const writes = f => f.calls.filter(([, args]) => args?.body);

test('known and unknown fingerprints distinguish reuse, earlier versions and replacements before pairing', async () => {
  for (const match of [0, 1, 2]) {
    const f = fixture();
    Object.assign(f.cert, { currentVersion: 2, caProfileId: 'ca', caProfile: 'Lab issuer', renewalSource: 'override',
      renewBeforeDays: 12, renewalStartsAt: '2027-01-02T00:00:00Z', approvalGap: 'both', approvalNeededBy: '2027-01-02T00:00:00Z' });
    f.leaf.details.issuer = f.cert.caProfile;
    if (match) {
      f.host.certificateMatches[fingerprint] = ['c'];
      f.replies.certificateWithDestinations = { ...f.cert, totalBindings: 0, destinations: [], versions: [{ number: match, fingerprint }] };
    }
    await f.start();
    assert.match(f.page, match ? /Known fingerprint/ : /Unknown fingerprint/);
    assert.match(f.plan.innerHTML, match === 2 ? /Reuse this record without a new order/ :
      match === 1 ? /Earlier version 1 matches.*version 2/ : /Replacement.*key stay on the host/);
    assert.match(f.plan.innerHTML, /Lab issuer[\s\S]*2027-01-02[\s\S]*12 days before expiry[\s\S]*approval needed for renewal and delivery/);
    assert.match(f.step.innerHTML, /12 days before expiry/);
    assert.ok(!f.calls.some(([op]) => op === 'caProfiles'));
    f.cert.currentVersion++;
    await assert.rejects(() => save(f, valuesOf(f)), /selection changed/);
    assert.equal(f.pair, undefined);
  }
});

test('inspect the issuer options, cancel and choose ACME explicitly with the closest DNS zones', async () => {
  const f = fixture();
  f.leaf.details.issuer = acme.name;
  f.leaf.details.dns_names.push('ONE.EXAMPLE.TEST.', '192.0.2.10', 'an.other.test');
  f.leaf.details.more_dns_names = true;
  f.replies.caProfiles.caProfiles.push({ id: 'm', name: 'Upload only', source: 'manual' }, acme, local);
  f.replies.issuingCa = { ...local, status: 'active', policy: { allowedNamePatterns: ['*.example.test'] } };
  f.replies.dnsProfiles.dnsProfiles = [zone('wide', 'test'), zone('first', 'example.test'), zone('second', 'other.test')];
  await f.start('certificate-new');
  assert.match(f.step.innerHTML, /Microsoft AD CS · Server[\s\S]*Template period · 15 days/);
  assert.match(f.step.innerHTML, /External &lt;issuer&gt;[\s\S]*Closest DNS zones · first \(lab\), second \(lab\)/);
  assert.match(f.step.innerHTML, /VERNIMP CA[\s\S]*Outside the profile rules · an.other.test/);
  assert.doesNotMatch(f.step.innerHTML, /<issuer>|Upload only|<invalid>|192\.0\.2\.10/);
  assert.equal(f.form, undefined);
  f.step.querySelector('[data-return]').onclick();
  assert.equal(f.list.hidden, false);
  assert.ok(f.boxes.every(b => b.checked));
  await f.next.onclick();
  f.choose(1);
  assert.match(f.step.innerHTML, /One Web[\s\S]*Two[\s\S]*Some names were omitted/);
  const values = valuesOf(f);
  assert.equal(values.caProfileId, acme.id);
  assert.deepEqual(plain(values.dnsProfileIds), ['first', 'second']);
  assert.deepEqual(plain(values.names), ['one.example.test', '*.example.test', 'an.other.test']);
  assert.equal(values.acmePreauthorizedOnly, false);
  assert.equal(values.renewalMode, 'auto');
  f.replies.createCertificate = { id: 'new' };
  await save(f, { ...values, renewalMode: 'override', renewBeforeDays: 20 });
  assert.equal(writes(f).length, 1);
  const [[op, { body }]] = writes(f);
  assert.equal(op, 'createCertificate');
  assert.equal(body.caProfileId, acme.id);
  assert.equal(body.renewBeforeDays, 20);
  assert.deepEqual(plain(body.dnsProfileIds), ['first', 'second']);
  assert.doesNotMatch(JSON.stringify(body), /fingerprint|issuer|privateKey|consumer/);
});

test('ACME cannot silently choose an ambiguous, missing or production DNS provider', async () => {
  for (const providers of [[], [zone('other', 'other.test')], [zone('a', 'example.test'), zone('b', 'example.test')],
    [zone('prod', 'example.test', 'production')]]) {
    const f = fixture();
    f.replies.caProfiles.caProfiles = [acme];
    f.replies.dnsProfiles.dnsProfiles = providers;
    await f.start('certificate-new');
    assert.match(f.step.innerHTML, /Add a DNS provider|Check DNS delegation|production DNS/);
    f.choose(0);
    assert.deepEqual(plain(valuesOf(f).dnsProfileIds), []);
    assert.equal(valuesOf(f).acmePreauthorizedOnly, false);
    assert.equal(writes(f).length, 0);
  }
});

test('AD CS suffixes exclude apex and wildcards, local CA checks single labels and wildcard exclusions', async () => {
  const f = fixture();
  f.leaf.details.dns_names = ['example.test', 'two.one.example.test', '*.example.test', 'one.example.test'];
  f.replies.caProfiles.caProfiles[0].adcs.allowedNames = [];
  f.replies.caProfiles.caProfiles.push(local);
  f.replies.issuingCa = { ...local, status: 'active', policy: { allowedNamePatterns: ['*.example.test'], excludedDNSDomains: ['admin.example.test'] } };
  await f.start('certificate-new');
  assert.match(f.step.innerHTML, /Outside the profile rules · example.test, \*\.example.test\./);
  assert.match(f.step.innerHTML, /Outside the profile rules · example.test, two.one.example.test, \*\.example.test\./);
  f.choose(1);
  const values = valuesOf(f);
  assert.equal(values.caProfileId, local.id);
  f.replies.issuingCa = { ...local, status: 'active', policy: { permittedDNSDomains: ['.example.test'] } };
  await assert.rejects(() => save(f, values), /policy changed/);
  assert.equal(writes(f).length, 0);
});

test('inaccessible, inactive, expired or rejected issuers stay unavailable while other choices remain', async () => {
  for (const result of [new Error('private diagnostic'), { status: 'pending_activation' },
    { status: 'active', notAfter: '2026-01-01T00:00:00Z' }, { status: 'active', id: 'other' }]) {
    const f = fixture();
    f.replies.caProfiles.caProfiles.push(local, { ...acme, eabRejected: true });
    f.replies.issuingCa = result instanceof Error ? result : { ...local, policy: {}, ...result };
    await f.start('certificate-new');
    assert.match(f.step.innerHTML, /Unavailable/);
    assert.doesNotMatch(f.step.innerHTML, /private diagnostic|adoption-issuer-[12]/);
    f.choose(0);
    assert.equal(valuesOf(f).caProfileId, 'ca');
    assert.equal(writes(f).length, 0);
  }
});

test('changed issuer, DNS scope, second service, role or inspection blocks saving a replacement', async () => {
  for (const change of ['issuer', 'dns', 'second', 'role', 'inspection', 'substitution']) {
    const f = fixture();
    f.replies.caProfiles.caProfiles.push(acme);
    f.replies.dnsProfiles.dnsProfiles = [zone('dns', 'example.test')];
    await f.start('certificate-new');
    f.choose(1);
    const v = valuesOf(f);
    if (change === 'issuer') f.replies.caProfiles.caProfiles = [{ ...acme, environment: 'production' }];
    if (change === 'dns') f.replies.dnsProfiles.dnsProfiles = [zone('dns', 'other.test')];
    if (change === 'second') f.discovery.uses.pop();
    if (change === 'role') f.V.app.session.user.role = 'operator';
    if (change === 'inspection') f.host.observations.inventory.job_id = 'next';
    if (change === 'substitution') v.caProfileId = 'ca';
    await assert.rejects(() => save(f, v), /changed|review the selection/);
    assert.equal(writes(f).length, 0);
    f.form.onCancel();
    assert.equal(f.list.hidden, false);
  }
});

test('missing issuers and a comparison read failure offer a safe return to manual signing', async () => {
  const failure = Object.assign(new Error('diagnostic payload'), { unreachable: true });
  for (const result of [{ caProfiles: [] }, failure]) {
    const f = fixture();
    f.replies.caProfiles = result;
    await f.start('certificate-new');
    assert.match(f.step.innerHTML, result instanceof Error ? /role="alert"/ : /No configured issuer/);
    assert.doesNotMatch(f.step.innerHTML, /adoption-issuer-|diagnostic payload/);
    f.step.querySelector('[data-return]').onclick();
    f.source.value = 'manual-certificate-new';
    f.list.onchange();
    assert.match(f.plan.innerHTML, /upload the chain each time/);
    await f.next.onclick();
    assert.equal(f.form.id, 'manual-csr-form');
    assert.equal(writes(f).length, 0);
  }
});

test('renewal on hold, manual CSR and preauthorized-only proof remain distinct', async () => {
  for (const [extra, expected] of [
    [{ renewalSource: 'held' }, /On hold/],
    [{ renewalSource: 'manual', renewBeforeDays: 21 }, /CSR preparation[\s\S]*21 days before expiry[\s\S]*upload the signed chain/],
    [{ acmePreauthorizedOnly: true }, /recognize every name at renewal/],
  ]) {
    const f = fixture();
    Object.assign(f.cert, extra);
    await f.start();
    assert.match(f.plan.innerHTML, expected);
    assert.equal(writes(f).length, 0);
  }
});
