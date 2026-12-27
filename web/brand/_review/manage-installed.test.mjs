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
    secure: { href: (id, { place } = {}) => `#secure/system/${id}` + (place ? `?${new URLSearchParams({ place })}` : '') }, views: {}, current: {}, app: { session: { user: { role } } }, actions: { register() {} },
    api: { isSample: () => false, keyed: () => ({}), ApiError: class ApiError extends Error {} },
    settingsFields: { environment: () => ({ options: [] }) }, connections: { nameField: () => ({ name: 'name' }), identitySummary: () => '', address: () => 'Host asks for work' },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams, Intl, Option: class {}, clearTimeout() {} });
  for (const script of ['ui', 'parts', 'tables', 'forms', 'model', 'pieces', 'causes', 'secure-model', 'host-issuers', 'views-hosts', 'views-certs', 'views-monitor', 'views-templates']) {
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
    if (page.includes('id="adoption-consumer"')) (f.consumerField = node('#adoption-consumer')).value = 'local';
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
    use('iis', 'Hostile <script>'), use('http_sys', 'ip 0.0.0.0:8444'), use('ldaps', 'NTDS candidate'),
    use('ldaps', 'Local TLS server.example.test:636'), use('winrm_https', '*:5986'),
    use('rds_role', 'RDS RDPublishing deployment'), use('rdgw', 'RD Gateway HTTPS 443 RPC 3391'),
    use('iis', 'Hidden *:444:', { fingerprint: 'cd'.repeat(32) }), use('iis', 'Unknown', { fingerprint: '' }));
  f.consumer.bindings.push({ id: 'b', kind: 'iis', certificateId: 'other', params: {
    hostname: 'ONE.example.test', port: '443', site: 'One Web', ip: '*', 'option.iis_ssl_mode': 'SNI' } });
  f.replies.certificates.certificates.push(...[{ source: 'csr' }, { archived: true }, { paused: true }, { keyDeliveryRestricted: true },
    { state: 'revoked' }, { notAfter: '2026-12-01T00:00:00Z' }].map((x, i) => ({ ...f.cert, id: 'excluded' + i, ...x })));
  await f.render();
  assert.equal(f.boxes.length, 5);
  assert.match(f.page, /Already managed · Local · other/);
  assert.match(f.page, /Only an identified local listener/);
  assert.match(f.page, /cannot deliver to this service on this computer/);
  assert.match(f.page, /Shared registration/);
  assert.match(f.page, /References without a fingerprint · 1/);
  assert.doesNotMatch(f.page, /<script>|Hidden|cert:excluded/);
  assert.equal(f.next.disabled, true);
  assert.deepEqual(plain(f.data.rows.filter(r => !r.paired && !r.reason).map(r => r.params)), [
    { site: 'Two', ip: '*', port: '8443', hostname: '' }, { dc_fqdn: f.host.hostname }, { address: '*' }, { role: 'RDPublishing' }, {},
  ]);
});

test('a service that the host holds does not stop the management of another certificate', async () => {
  const f = fixture();
  const read = [{ name: 'inventory', state: 'succeeded' }, { name: 'read_binding_1', state: 'succeeded' }, { name: 'read_services', state: 'waiting' }];
  Object.assign(f.replies.job, { state: 'needs_attention', steps: read });
  f.host.observations.held = [{ binding: { kind: 'wmsvc', params: {} }, held: { reason: 'binding_service_changed' } }];
  await f.render();
  assert.match(f.page, /Set up certificate management/);
  assert.match(f.page, /Could not read [^<]*\(.+\)\. The other services are not affected\./);
  assert.doesNotMatch(f.page, /completed successfully/);
  // Another read that failed can be about this certificate.
  read[1].state = 'waiting';
  await f.render();
  assert.match(f.page, /hasn’t completed successfully/);
  assert.doesNotMatch(f.page, /Set up certificate management|Could not read/);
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
  assert.match(f.page, /Place saved for Two[\s\S]*#certificates\/c/);
  assert.match(f.page, /#consumers\/local\?binding=b1">Open the saved place/);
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
  assert.match(f.page, /outside the computer/);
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

test('missing system opens only this enrolled host and returns to the selected services', async () => {
  const f = fixture();
  f.replies.consumers.consumers = [];
  f.replies.createConsumer = { id: 'local' };
  await f.start();
  assert.equal(f.form?.id, 'consumer-form', f.step.innerHTML);
  assert.deepEqual(plain(f.form.fields.map(x => x.name)), ['name']);
  const saved = await f.form.onSubmit({ name: 'Local' }, { keyFor: () => 'synthetic' });
  const { adapter, connectionProfileId } = f.calls.find(([name]) => name === 'createConsumer')[1].body;
  assert.deepEqual([adapter, connectionProfileId], ['agent', 'p']);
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
  assert.equal(html.split('#hosts/h/certificates/' + fingerprint + '?inspection=j').length - 1, 1, 'its dependencies');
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
      match === 1 ? /Earlier version 1 matches.*version 2/ : /Replacement.*key stay on the computer/);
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

// ---- services in the configuration of a Linux host ---------------------------------------------
const root = { uid: 0, gid: 0, mode: '0644' };
const rootKey = { uid: 0, gid: 0, mode: '0600' };
const site = (extra = {}) => ({ config: '/etc/nginx/conf.d/site.conf', line: 7, layout: 'separate', state: 'read', certificate: '/srv/tls/site.pem', key: '/srv/tls/site.key',
  fingerprint, certificate_file: root, key_file: rootKey, names: ['*.example.test', 'one.example.test'], port: 8443, kind: 'nginx', ...extra });
const nginx = (uses = [site()], extra = {}) => ({ id: 'nginx', label: 'nginx', unit: 'nginx.service', state: 'running', action: 'reload', config_test: true, check: 'tls', port: 443, uses, ...extra });
const database = (extra = {}, more = {}) => ({ id: 'postgresql', label: 'PostgreSQL', unit: 'postgresql@17-main.service', state: 'running', action: 'reload', check: 'postgresql_starttls', port: 5432,
  uses: [site({ config: '/etc/postgresql/17/main/postgresql.conf', certificate: '/srv/tls/db.pem', key: '/srv/tls/db.key', key_file: { uid: 114, gid: 120, mode: '0600' }, names: [], port: undefined, kind: 'generic_unit', ...extra })], ...more });
const mail = (extra = {}, more = {}) => ({ id: 'postfix', label: 'Postfix', unit: 'postfix.service', state: 'running', action: 'reload', config_test: true, check: 'smtp_starttls', port: 25,
  uses: [site({ config: '/etc/postfix/main.cf', certificate: '/srv/tls/mail.pem', key: '/srv/tls/mail.key', key_file: { ...rootKey, mode: '0640' }, port: 587, kind: 'generic_unit', ...extra })], ...more });

function linuxFixture(services, status = 'read', role, scope) {
  const f = fixture(role);
  f.host.linux = { arch: 'amd64', units: ['nginx.service'], paths: ['/srv/tls'], ...scope };
  f.host.mode = 'deliver';
  f.consumer.agentPlatform = 'linux';
  f.leaf.paths = ['/srv/tls/site.pem'];
  f.discovery.uses = [];
  f.discovery.coverage = { tomcat: 'read' };
  const files = ['certificate', 'fullchain', 'combined', 'chain', 'key'].flatMap(r => ['path', 'uid', 'gid', 'mode'].map(x => r + '_' + x));
  f.adapter.binding_kinds.push(
    { kind: 'nginx', agent_platform: 'linux', params: ['unit', ...files], optional_params: files },
    { kind: 'generic_unit', agent_platform: 'linux', params: ['unit', ...files], optional_params: files, options: [
      { name: 'option.probe_protocol', label: 'Live check protocol', default: 'tls', values: ['tls', 'smtp_starttls', 'postgresql_starttls', 'ftp_starttls', 'zabbix_tls'] }] },
    { kind: 'pkcs12_unit', agent_platform: 'linux', params: ['unit', 'password_secret_id', 'pkcs12_path', 'pkcs12_uid', 'pkcs12_gid', 'pkcs12_mode'], optional_params: ['pkcs12_uid', 'pkcs12_gid', 'pkcs12_mode'] });
  if (services) f.host.observations.inventory.result.linux_services = { status, services };
  f.hostPage = () => f.V.views.host.render({ host: f.host, alerts: [], connectionProfiles: [], consumers: [], services: [], known: [] }).text;
  return f;
}
const filled = f => Object.fromEntries(f.form.fields({}).filter(x => x.name.startsWith('param.') && x.value).map(x => [x.name.slice(6), x.value]));

test('the host page lists service certificates, what blocks a delivery and the exact host commands', () => {
  const f = linuxFixture([
    nginx([site(), site({ certificate: '/srv/other/site.pem', key: '/srv/other/site.key', key_file: { uid: 33, gid: 33, mode: '0600' }, blockers: ['path_not_allowed', 'unit_not_allowed'] })]),
    { id: 'tomcat', label: 'Apache Tomcat', unit: 'tomcat10.service', state: 'stopped', action: 'restart', check: 'tls', port: 8443, uses: [
      site({ layout: 'pkcs12', kind: 'pkcs12_unit', certificate: '/srv/tls/app.p12', key: undefined, fingerprint: undefined, state: 'password_required', blockers: ['unit_not_allowed'] })] },
    { id: 'containers', label: 'Containers', state: 'running', uses: [site({ container: 'web-1', kind: undefined, blockers: ['container'] })] },
    { id: 'redis', label: 'Redis or Valkey', unit: 'redis.service', state: 'running', reasons: ['include_missing', 'variable'], uses: [] },
  ], 'partial', undefined, { units: [] });
  const page = f.hostPage();
  assert.match(page, /Services with certificates/);
  assert.match(page, /Set in \/etc\/nginx\/conf\.d\/site\.conf, line 7/);
  assert.match(page, /Allowed on this computer/);
  assert.match(page, /sudo vernimp-agent allow --path \/srv\/other --uids 0,33 --gids 0,33</);
  assert.match(page, /sudo vernimp-agent allow --service nginx --unit nginx\.service</);
  assert.match(page, /sudo vernimp-agent allow --service tomcat --unit tomcat10\.service --profile pkcs12_unit</);
  assert.match(page, /The file needs a password/);
  assert.match(page, /Container web-1/);
  assert.match(page, /does not restart containers/);
  assert.match(page, /Some configurations were not read completely/);
  assert.match(page, /Services without a certificate · 1/);
  assert.match(page, /Partly read · an included file is missing; a value uses a variable/);
  assert.match(page, /<h3>Certificates in files<\/h3>/);
  assert.doesNotMatch(page, /undefined|\[object/);
});

test('an older agent, a switched-off inspection and a failed report each say what to do', () => {
  assert.match(linuxFixture().hostPage(), /no service list\. Update the agent, then choose Inspect now/);
  assert.match(linuxFixture().hostPage(), /Certificates in allowed PEM files/);
  assert.match(linuxFixture([], 'off').hostPage(), /allow --service-inspection on/);
  assert.match(linuxFixture([], 'unavailable').hostPage(), /sudo vernimp-agent services/);
  assert.match(linuxFixture([], 'truncated').hostPage(), /the list is incomplete/);
  assert.match(linuxFixture([]).hostPage(), /No service configuration with a certificate was found/);
  const windows = fixture();
  windows.host.observations.inventory.result.linux_services = { status: 'read', services: [nginx()] };
  assert.doesNotMatch(windows.V.views.host.render({ host: windows.host, alerts: [], connectionProfiles: [], consumers: [] }).text, /Services with certificates/);
});

test('reported text stays text and an unusual path never becomes a command', () => {
  const f = linuxFixture([nginx([site({ certificate: '/srv/a b;$(id)/<img src=x>.pem', key: '/srv/tls/`id`/k.key', container: '<b>x</b>', blockers: ['path_not_allowed'] })], { label: '<script>x</script>' })]);
  const page = f.hostPage();
  assert.doesNotMatch(page, /<script>x|<img src=x|<b>x/);
  assert.match(page, /&lt;script&gt;x/);
  assert.doesNotMatch(page, /allow --path[^<]*(;|\$\(|`)/);
});

test('a service without blockers fills the binding, and the key path stays out of the route', async () => {
  const f = linuxFixture([nginx([site(), site({ line: 30 })])]);
  await f.start();
  assert.equal(f.boxes.length, 1);
  assert.match(f.page, /<strong>nginx<\/strong> · nginx\.service · \/srv\/tls\/site\.pem/);
  assert.match(f.page, /A delivery reloads nginx\.service\./);
  assert.deepEqual(filled(f), { unit: 'nginx.service', fullchain_path: '/srv/tls/site.pem', key_path: '/srv/tls/site.key' });
  assert.deepEqual(plain(f.form.fields({}).find(x => x.name === 'endpoints').value), [{ host: 'server.example.test', port: 8443, sni: 'one.example.test' }]);
  assert.doesNotMatch(JSON.stringify(f.V.current.params), /site\.key/);
  const values = Object.fromEntries(f.form.fields({}).map(x => [x.name, x.value]));
  await f.form.onSubmit({ ...values, firstDelivery: 'hold' }, { keyFor: () => 'synthetic' });
  assert.deepEqual(plain(f.pair.params), { unit: 'nginx.service', fullchain_path: '/srv/tls/site.pem', key_path: '/srv/tls/site.key' });
  await f.render();
  assert.equal(f.boxes.length, 0);
  assert.match(f.page, /Already managed · Local/);
});

test('owner, separate chain and the PostgreSQL check reach the saved binding', async () => {
  const f = linuxFixture([database({ chain: '/srv/tls/chain.pem' })]);
  await f.start();
  assert.match(f.step.innerHTML, /The agent cannot test this configuration first\. The live check uses PostgreSQL\./);
  const values = Object.fromEntries(f.form.fields({}).map(x => [x.name, x.value]));
  await f.form.onSubmit({ ...values, firstDelivery: 'hold' }, { keyFor: () => 'synthetic' });
  assert.deepEqual(plain(f.pair.params), { unit: 'postgresql@17-main.service', certificate_path: '/srv/tls/db.pem', chain_path: '/srv/tls/chain.pem',
    key_path: '/srv/tls/db.key', key_uid: '114', key_gid: '120', 'option.probe_protocol': 'postgresql_starttls' });
  assert.equal(f.pair.endpoints[0].port, 5432);
});

test('a Zabbix service uses its own check, or says why there is none', async () => {
  const agent = (extra = {}) => database({ config: '/etc/zabbix/zabbix_agent2.conf', ...extra },
    { id: 'zabbix-agent2', label: 'Zabbix agent 2', unit: 'zabbix-agent2.service', action: 'restart', check: 'zabbix_tls', port: 10050 });
  const f = linuxFixture([agent()]);
  await f.start();
  assert.match(f.step.innerHTML, /The live check uses Zabbix TLS\./);
  const values = Object.fromEntries(f.form.fields({}).map(x => [x.name, x.value]));
  await f.form.onSubmit({ ...values, firstDelivery: 'hold' }, { keyFor: () => 'synthetic' });
  assert.equal(f.pair.params['option.probe_protocol'], 'zabbix_tls');
  assert.equal(f.pair.endpoints[0].port, 10050);
  const page = linuxFixture([agent({ kind: undefined, blockers: ['no_live_check'] })]).hostPage();
  assert.match(page, /needs an address in Server and cert in TLSAccept\./);
  assert.doesNotMatch(page, /allow --service zabbix/);
});

const openvpn = (...uses) => ({ id: 'openvpn', label: 'OpenVPN', state: 'running', action: 'restart', check: 'none', uses });
const instance = (name, extra = {}) => site({ config: `/etc/openvpn/server/${name}.conf`, line: 4, unit: `openvpn-server@${name}.service`, port: undefined, names: [], kind: 'unchecked_unit', ...extra });
function vpnFixture(...uses) {
  const f = linuxFixture([openvpn(...uses)]);
  const files = f.adapter.binding_kinds.find(k => k.kind === 'nginx').optional_params;
  f.adapter.binding_kinds.push({ kind: 'unchecked_unit', agent_platform: 'linux', read_back_only: true, params: ['unit', ...files], optional_params: files });
  f.host.linux.units = f.host.linux.unchecked_units = ['openvpn-server@tcp.service'];
  return f;
}

test('OpenVPN names the restart in the command and says that nothing is verified', () => {
  const page = vpnFixture(instance('tcp'), instance('udp', { blockers: ['unit_not_allowed'] })).hostPage();
  assert.match(page, /A delivery restarts openvpn-server@tcp\.service, which ends the connections of all users\. openvpn-server@udp\.service reads the same file and must be restarted by hand\./);
  assert.match(page, /cannot see over the network which certificate this service uses, so a delivery is never verified/);
  assert.match(page, /sudo vernimp-agent allow --service openvpn --unit openvpn-server@udp\.service --action restart</);
  assert.match(page, /Delivery without a live check allowed/);
  assert.doesNotMatch(page, /No single unit|undefined/);
});

test('a restart that nobody can check names the way back, and a file without a unit names none', () => {
  assert.match(vpnFixture(instance('tcp')).hostPage(), /If the service does not keep running for 8 seconds after that, the agent restores the previous files\./);
  const f = vpnFixture(instance('my site', { unit: undefined, kind: undefined, blockers: ['unit_missing'] }));
  f.host.observations.inventory.result.linux_services.services[0].unit = 'openvpn-server@other.service';
  const page = f.hostPage();
  assert.match(page, /No single unit/);
  assert.doesNotMatch(page, /openvpn-server@other|allow --service openvpn/);
});

test('a binding for OpenVPN has no endpoint and only an approved unit', async () => {
  const f = vpnFixture(instance('tcp'), instance('udp', { blockers: ['unit_not_allowed'] }));
  await f.start();
  assert.equal(f.boxes.length, 1);
  assert.match(f.page, /ends the connections of all users/);
  assert.deepEqual(filled(f), { unit: 'openvpn-server@tcp.service', fullchain_path: '/srv/tls/site.pem', key_path: '/srv/tls/site.key' });
  const fields = f.form.fields({});
  assert.ok(!fields.some(x => x.name === 'endpoints'));
  assert.deepEqual(plain(fields.find(x => x.name === 'param.unit').options.map(o => o.value)), ['openvpn-server@tcp.service']);
  assert.match(String(fields.find(x => x.name === 'kind').hint), /so a delivery is never verified\. To restart the service yourself, choose PEM certificate and key files instead/);
  const values = Object.fromEntries(fields.map(x => [x.name, x.value]));
  await f.form.onSubmit({ ...values, firstDelivery: 'hold' }, { keyFor: () => 'synthetic' });
  assert.equal(f.pair.kind, 'unchecked_unit');
  assert.deepEqual(plain(f.pair.endpoints), []);
  const none = vpnFixture(instance('tcp'));
  none.host.linux.unchecked_units = [];
  await none.start();
  assert.ok(!none.form?.fields({}).find(x => x.name === 'kind')?.options.some(o => o.value === 'unchecked_unit'));
});

test('389 Directory Server is watched on its LDAPS port, because its database is not read', () => {
  const directory = (extra = {}) => ({ id: '389ds', label: '389 Directory Server', state: 'running', uses: [site({ config: '/etc/dirsrv/slapd-example/dse.ldif', line: 3, unit: 'dirsrv@example.service',
    layout: 'nss', state: 'unsupported', certificate: '/etc/dirsrv/slapd-example/cert9.db', key: undefined, kind: undefined, fingerprint: undefined, names: ['ldap.example.test'], port: 1636, blockers: ['nss_database'], ...extra })] });
  const page = linuxFixture([directory()]).hostPage();
  assert.match(page, /neither reads nor changes\. Monitor the LDAPS port/);
  assert.match(page, /data-action="monitor-add" data-address="ldap\.example\.test:1636" data-protocol="ldaps" data-name="389 Directory Server dirsrv@example\.service"/);
  assert.doesNotMatch(page, /vernimp-agent allow --service 389ds|Steps for the computer/);
  assert.doesNotMatch(linuxFixture([directory({ port: undefined })]).hostPage(), /monitor-add/);
  assert.doesNotMatch(linuxFixture([directory()], 'read', 'viewer').hostPage(), /monitor-add/);
});

test('FreeRADIUS names the restart and what a wrong certificate does', () => {
  const radius = (extra = {}) => ({ id: 'freeradius', label: 'FreeRADIUS', state: 'running', unit: 'freeradius.service', action: 'restart', check: 'none', config_test: true,
    uses: [site({ config: '/etc/freeradius/3.0/mods-enabled/eap', port: undefined, names: [], kind: 'unchecked_unit', ...extra })] });
  const page = linuxFixture([radius()]).hostPage();
  assert.match(page, /A delivery restarts freeradius\.service, which stops sign-ins to the network for a moment\. Devices check the issuer/);
  assert.match(page, /never verified/);
  assert.doesNotMatch(page, /cannot test this configuration/);
  assert.match(linuxFixture([radius({ blockers: ['unit_not_allowed'] })]).hostPage(), /sudo vernimp-agent allow --service freeradius --unit freeradius\.service --action restart</);
});

test('strongSwan is reloaded, and an unknown key is explained', () => {
  const swan = (extra = {}, row = {}) => ({ id: 'strongswan', label: 'strongSwan', state: 'running', unit: 'strongswan.service', action: 'reload', check: 'none',
    uses: [site({ config: '/etc/swanctl/swanctl.conf', certificate: '/etc/swanctl/x509/vpn.pem', key: '/etc/swanctl/private/vpn.pem', port: undefined, names: [], kind: 'unchecked_unit', ...extra })], ...row });
  const page = linuxFixture([swan()]).hostPage();
  assert.match(page, /A delivery reloads strongswan\.service\. Existing tunnels keep running with the previous certificate until they authenticate again\./);
  assert.match(page, /also succeeds if strongSwan cannot use the certificate or key\./);
  assert.doesNotMatch(page, /keep running, the agent restores/);
  assert.match(page, /never verified/);
  assert.match(linuxFixture([swan({ blockers: ['unit_not_allowed'] })]).hostPage(), /sudo vernimp-agent allow --service strongswan --unit strongswan\.service</);
  const unknown = linuxFixture([swan({ key: undefined, blockers: ['key_unknown'] })]).hostPage();
  assert.match(unknown, /strongSwan finds the private key by its content/);
  assert.doesNotMatch(unknown, /The configuration does not name a private key file/);
});

test('MySQL and MariaDB load the files while they run, and the agent checks on the computer', () => {
  const mysql = (extra = {}) => database({ config: '/etc/mysql/my.cnf', kind: 'unchecked_unit', ...extra }, { id: 'mysql', label: 'MySQL or MariaDB', unit: 'mariadb.service', action: 'reload', config_test: true, check: 'none', port: 0 });
  const page = linuxFixture([mysql()]).hostPage();
  assert.match(page, /<small>A delivery loads the new files into mariadb\.service while it runs\. Existing connections stay\. The agent checks on the computer that the server presents the new certificate\.<\/small>/);
  assert.match(page, /<summary>How a delivery ends<\/summary>[^]*rejects the first reload[^]*restart already loaded[^]*no second reload[^]*reply is lost[^]*new files stay in place[^]*retries[^]*sudo journalctl -u vernimp-agent\.service -n 20</);
  assert.doesNotMatch(page, /recover-files/);
  assert.match(page, /never verified/);
  assert.doesNotMatch(page, /cannot test this configuration|restarts mariadb|reloads mariadb/);
  assert.match(linuxFixture([mysql({ blockers: ['unit_not_allowed'] })]).hostPage(), /sudo vernimp-agent allow --service mysql --unit mariadb\.service</);
});

test('MySQL keeps group read on a key or combined file from the service report', async () => {
  for (const combined of [false, true]) {
    const f = vpnFixture();
    const file = { uid: 0, gid: 120, mode: '0440' };
    const use = combined ? { layout: 'combined', certificate_file: file, key: undefined, key_file: undefined } : { key_file: file };
    const service = database({ ...use, config: '/etc/mysql/my.cnf', kind: 'unchecked_unit' },
      { id: 'mysql', label: 'MySQL or MariaDB', unit: 'mariadb.service', action: 'reload', check: 'none', port: 0 });
    f.host.observations.inventory.result.linux_services.services = [service];
    f.host.linux.units = f.host.linux.unchecked_units = [service.unit];
    await f.start();
    const role = combined ? 'combined' : 'key';
    assert.equal(filled(f)[role + '_gid'], '120');
    assert.equal(filled(f)[role + '_mode'], '0640');
  }
});

test('a delivery without a live check is never called verified', () => {
  const { model } = vpnFixture(instance('tcp')).V;
  const place = { bindingId: 'b', kind: 'unchecked_unit', state: 'bound', readBackOnly: true };
  const d = { state: 'succeeded', stage: 'bound', bindings: [place], endpoints: [] };
  assert.deepEqual(plain(model.deliveryLabel(d, place)), ['neutral', 'Delivered, cannot be seen live']);
  assert.ok(model.noLiveCheck({ kind: 'unchecked_unit' }, { kind: 'unchecked_unit', read_back_only: true }));
});

test('GitLab says that only its nginx is reloaded', () => {
  const gitlab = (extra = {}) => nginx([site({ config: '/var/opt/gitlab/nginx/conf/gitlab-http.conf', certificate: '/etc/gitlab/ssl/git.example.test.crt', key: '/etc/gitlab/ssl/git.example.test.key', kind: 'generic_unit', ...extra })],
    { id: 'gitlab', label: 'GitLab (Linux package)', unit: 'gitlab-runsvdir.service' });
  const page = linuxFixture([gitlab()]).hostPage();
  assert.match(page, /A delivery reloads the nginx of GitLab\. The other parts of GitLab keep running\./);
  assert.doesNotMatch(page, /reloads gitlab-runsvdir/);
  assert.match(linuxFixture([gitlab({ blockers: ['unit_not_allowed'] })]).hostPage(), /sudo vernimp-agent allow --service gitlab --unit gitlab-runsvdir\.service</);
});

test('Postfix gets exactly the settings of its live check, or an explanation', async () => {
  const f = linuxFixture([mail()]);
  await f.start();
  const values = Object.fromEntries(f.form.fields({}).map(x => [x.name, x.value]));
  await f.form.onSubmit({ ...values, firstDelivery: 'hold' }, { keyFor: () => 'synthetic' });
  assert.deepEqual(plain(f.pair.params), { unit: 'postfix.service', fullchain_path: '/srv/tls/mail.pem', key_path: '/srv/tls/mail.key', 'option.probe_protocol': 'smtp_starttls' });
  assert.equal(f.pair.endpoints[0].port, 25);
  for (const service of [mail({ layout: 'combined', key: undefined }), mail({ key_file: { uid: 5, gid: 0, mode: '0600' } }), mail({}, { unit: 'postfix@-.service' })]) {
    const g = linuxFixture([service]);
    await g.render();
    assert.equal(g.boxes.length, 0);
    assert.match(g.page, /needs postfix\.service with a separate full chain and key/);
  }
});

test('host commands name every distinct owner and nothing for a service without a live check', () => {
  const owned = nginx([site({ certificate_file: { uid: 0, gid: 115, mode: '0640' }, key_file: { uid: 112, gid: 118, mode: '0600' }, blockers: ['path_not_allowed'] })]);
  assert.match(linuxFixture([owned], 'read', undefined, { paths: [] }).hostPage(), /sudo vernimp-agent allow --path \/srv\/tls --uids 0,112 --gids 0,115,118</);
  const blocked = ['path_not_allowed', 'unit_not_allowed'];
  for (const service of [
    database({ blockers: ['no_live_check'] }, { id: 'mysql', label: 'MySQL or MariaDB', unit: 'mariadb.service', check: 'unsupported', port: 0 }),
    database({ blockers: blocked }, { id: 'mysql', label: 'MySQL or MariaDB', unit: 'mariadb.service', check: 'unsupported', port: 0 }), // an older agent
    nginx([site({ blockers: ['unit_not_supported'] })], { id: 'haproxy', label: 'HAProxy', unit: 'haproxy@web.service' }),
  ]) {
    const page = linuxFixture([service]).hostPage();
    assert.doesNotMatch(page, /allow --path \/|allow --service [a-z0-9]|Commands for the computer/);
  }
  assert.match(linuxFixture([database({ blockers: ['no_live_check'] })]).hostPage(), /cannot check this certificate over the network/);
  assert.match(linuxFixture([nginx([site({ blockers: ['unit_not_supported'] })])]).hostPage(), /no verified test and activation for this unit/);
});

test('no command replaces a permission that is there already', () => {
  const shown = (use, scope) => linuxFixture([nginx([site(use)])], 'read', undefined, scope).hostPage();
  const mixed = { certificate: '/srv/tls/a/site.pem', key: '/srv/new/site.key', blockers: ['path_not_allowed'] };
  // Everything below /srv/tls is allowed, so only the directory of the key is missing.
  let page = shown(mixed);
  assert.match(page, /allow --path \/srv\/new</);
  assert.doesNotMatch(page, /allow --path \/srv\/tls/);
  assert.match(page, /The whole directory \/srv\/new is then allowed, not only this file\./);
  assert.doesNotMatch(page, /look at that first/);
  // A rule for the directory itself does not reach further down. The closest rule counts.
  page = shown(mixed, { direct_paths: ['/srv/tls'] });
  assert.match(page, /allow --path \/srv\/tls\/a</);
  assert.match(page, /The whole directories \/srv\/tls\/a and \/srv\/new are then allowed/);
  page = shown({ ...mixed, certificate: '/srv/tls/a/b/site.pem' }, { paths: ['/srv/tls', '/srv/tls/a'], direct_paths: ['/srv/tls/a'] });
  assert.match(page, /allow --path \/srv\/tls\/a\/b</);
  // Only the owner, a permission of the service for another use, and a refusal that the reported rules do not explain.
  for (const [use, scope, words] of [
    [{ blockers: ['owner_not_allowed'], key_file: { uid: 33, gid: 34, mode: '0600' } }, {}, /\/srv\/tls is already allowed, but not for every owner of these files \(UID 0, 33; GID 0, 34\)\./],
    [{ blockers: ['path_not_allowed'] }, {}, /\/srv\/tls is already allowed, but not for this use/],
    [{ blockers: ['unit_not_allowed'] }, {}, /nginx\.service is already allowed, but not for this use/],
  ]) {
    page = shown(use, scope);
    assert.match(page, words);
    assert.match(page, /first:<\/p><div><code class="break">sudo vernimp-agent status</);
    assert.doesNotMatch(page, /allow --(path|service) [/a-z]/);
  }
});

test('the link to manage a service certificate needs the inspection that lists it', () => {
  const link = /Manage with VERNIMP<span class="visually-hidden"> for nginx, /;
  const f = linuxFixture([nginx()]);
  assert.match(f.hostPage(), link);
  f.host.observations.inventory.result.certificates = [];
  assert.doesNotMatch(f.hostPage(), link);
  const g = linuxFixture([nginx()]);
  g.host.observations.inventory.job_id = '';
  assert.doesNotMatch(g.hostPage(), link);
});

// Every link leads to the same flow, and that flow finds the place the link means among those of the same inspection.
const manageLinks = (page) => [...page.matchAll(/<a[^>]*href="([^"]+)"[^>]*>Manage with VERNIMP/g)].map((m) => {
  const [path, query] = m[1].replaceAll('&amp;', '&').split('?');
  return { path, place: new URLSearchParams(query).get('place') };
});
const meant = (f, place) => {
  const { parseKey, hostPlaces, linkedPlace } = f.V.secureModel;
  const places = hostPlaces({ host: f.host, adapter: f.adapter });
  const { kind, params } = parseKey(place);
  return places.find((p) => p.key === linkedPlace(places, kind, params));
};
test('Manage with VERNIMP leads to Add a certificate, at the service it stands beside', () => {
  const f = fixture();
  const links = manageLinks(f.V.views.host.render({ host: f.host, alerts: [], connectionProfiles: [], consumers: [] }).text);
  assert.deepEqual([...new Set(links.map((l) => l.path))], ['#secure/system/p']);
  assert.deepEqual(links.filter((l) => l.place).map((l) => meant(f, l.place).detail), ['One Web, one.example.test, port 443', 'Two, port 8443']);
  assert.equal(links.filter((l) => !l.place).length, 1, 'a certificate of two services leaves the choice to the person');
  f.host.connection_profile_id = '';
  assert.equal(manageLinks(f.V.views.host.render({ host: f.host, alerts: [], connectionProfiles: [], consumers: [] }).text)[0].path, '#secure/host/h');

  const owned = site({ key_file: { uid: 0, gid: 33, mode: '0640' } });
  const g = linuxFixture([nginx([owned])]);
  const [service] = manageLinks(g.hostPage());
  assert.doesNotMatch(service.place, /site\.key/, 'the path of the key stays out of the address');
  const place = meant(g, service.place);
  assert.equal(place.params.key_path, owned.key);
  assert.equal(place.params.key_gid, '33');
  assert.doesNotMatch(linuxFixture([nginx()], 'read', 'viewer').hostPage(), /Manage with VERNIMP/);
});

test('blocked, uncheckable and container services are explained and cannot be selected', async () => {
  const f = linuxFixture([nginx([site({ blockers: ['acme_client'] })]),
    database({ certificate: '/srv/tls/radius.pem' }, { id: 'freeradius', label: 'FreeRADIUS', unit: 'freeradius.service', check: 'unsupported', port: 0 }),
    { id: 'containers', label: 'Containers', state: 'running', uses: [site({ container: 'web-1', kind: undefined, blockers: ['container'] })] }]);
  await f.render();
  assert.equal(f.boxes.length, 0);
  assert.match(f.page, /An ACME client on this computer manages these files/);
  assert.match(f.page, /cannot check this certificate over the network/);
  assert.match(f.page, /does not restart containers/);
  assert.match(f.page, /Not ready for delivery/);
});

test('a PKCS#12 service asks only for the password reference', async () => {
  const f = linuxFixture([{ id: 'tomcat', label: 'Apache Tomcat', unit: 'tomcat10.service', state: 'running', action: 'restart', check: 'tls', port: 8443,
    uses: [site({ layout: 'pkcs12', certificate: '/srv/tls/app.p12', key: undefined, certificate_file: { uid: 0, gid: 998, mode: '0640' }, kind: 'pkcs12_unit' })] }]);
  f.host.linux.units = f.host.linux.pkcs12_units = ['tomcat10.service'];
  f.discovery.uses = [use('tomcat', 'Connector 8443')];
  await f.start();
  assert.equal(f.boxes.length, 1);
  assert.deepEqual(filled(f), { unit: 'tomcat10.service', pkcs12_path: '/srv/tls/app.p12', pkcs12_gid: '998', pkcs12_mode: '0640' });
  assert.ok(f.form.fields({}).some(x => x.name === 'param.password_secret_id' && x.required && !x.value));
  assert.doesNotMatch(f.page, /exact destination is unknown/);
});

const containers = uses => ({ id: 'containers', label: 'Containers', unit: 'docker.service', state: 'running', action: 'restart', check: 'tls', port: 443, uses });
const inContainer = (over = {}) => site({ container: 'web', unit: 'vernimp-container@web.service', kind: 'generic_unit', config: '/var/lib/docker/containers/ab/config.v2.json', line: undefined, port: 9443, ...over });

test('a container is allowed by its name and never through the engine', () => {
  const page = linuxFixture([containers([
    inContainer({ blockers: ['path_not_allowed', 'unit_not_allowed'] }),
    inContainer({ container: 'proxy', unit: 'proxy.service', certificate: '/srv/tls/p.pem', blockers: ['unit_not_allowed'] }),
    inContainer({ container: 'moved', unit: 'vernimp-container@moved.service', certificate: '/srv/tls/m.pem', blockers: ['container_changed'] }),
    inContainer({ container: 'off', unit: 'vernimp-container@off.service', certificate: '/srv/tls/o.pem', kind: undefined, blockers: ['container_stopped'] }),
    inContainer({ container: 'odd', unit: 'vernimp-container@$(id).service', certificate: '/srv/tls/x.pem', blockers: ['unit_not_allowed'] }),
  ])]).hostPage();
  assert.match(page, /sudo vernimp-agent allow --container web</);
  assert.match(page, /sudo vernimp-agent allow --quadlet proxy\.service</);
  assert.match(page, /sudo vernimp-agent allow --container moved</);
  assert.match(page, /Another container has this name now/);
  assert.match(page, /a delivery does not start it/);
  assert.doesNotMatch(page, /allow --container off|allow [^<]*(docker\.service|--service containers|\$\()/);
});

test('a Quadlet whose unit already has another grant never gets an allow command', () => {
  const quadlet = inContainer({ container: 'proxy', unit: 'proxy.service', certificate: '/srv/tls/p.pem', blockers: ['unit_not_allowed'] });
  const page = linuxFixture([containers([quadlet])], 'read', undefined, { units: ['proxy.service'], pkcs12_units: ['proxy.service'] }).hostPage();
  assert.doesNotMatch(page, /allow --quadlet proxy\.service/);
  assert.match(page, /proxy\.service is already allowed, but not for this use/);
  assert.match(page, /sudo vernimp-agent status/);
  // Renewing a Quadlet whose container identity changed still offers the command.
  const changed = inContainer({ container: 'proxy', unit: 'proxy.service', certificate: '/srv/tls/p.pem', blockers: ['container_changed'] });
  const renewed = linuxFixture([containers([changed])], 'read', undefined, { units: ['proxy.service'] }).hostPage();
  assert.match(renewed, /sudo vernimp-agent allow --quadlet proxy\.service</);
});

test('the console says before a delivery that the container is unavailable', async () => {
  const f = linuxFixture([containers([inContainer(), inContainer({ container: 'mail', unit: 'vernimp-container@mail.service', blockers: ['unit_not_allowed'] })])]);
  assert.match(f.hostPage(), /A delivery restarts the container web\. It is unavailable for a short time\. mail reads the same file and must be restarted by hand/);
  await f.start();
  assert.equal(f.boxes.length, 1);
  assert.match(f.page, /It is unavailable for a short time/);
  assert.deepEqual(filled(f), { unit: 'vernimp-container@web.service', fullchain_path: '/srv/tls/site.pem', key_path: '/srv/tls/site.key' });
  assert.equal(plain(f.form.fields({}).find(x => x.name === 'endpoints').value)[0].port, 9443);
});

test('Harbor gets steps for a person and no delivery that restarts it', () => {
  const page = linuxFixture([{ id: 'harbor', label: 'Harbor', state: 'absent', uses: [site({ kind: undefined, blockers: ['container', 'path_not_allowed'] })] }], 'read', undefined, { paths: [] }).hostPage();
  assert.match(page, /Harbor copies this certificate with its own script/);
  assert.match(page, /Steps for the computer…/);
  assert.match(page, /sudo vernimp-agent allow --path \/srv\/tls</);
  assert.doesNotMatch(page, /allow --service harbor|allow --container/);
  // When a recursive grant already covers Harbor's directory, the host page emits no allow --path for it.
  const covered = linuxFixture([{ id: 'harbor', label: 'Harbor', state: 'absent', uses: [site({ certificate: '/data/cert/hub.crt', key: '/data/cert/hub.key', kind: undefined, blockers: ['container', 'path_not_allowed'] })] }],
    'read', undefined, { paths: ['/data'] }).hostPage();
  assert.doesNotMatch(covered, /allow --path \/data\/cert/);
  assert.match(covered, /Steps for the computer…/);
});

test('SQL Server is set up in another system when this one has bindings', async () => {
  const f = fixture();
  f.adapter.binding_kinds.push({ kind: 'sql_server', params: ['instance'], agent_platform: 'windows', own_consumer: true });
  f.discovery.uses = [];
  f.discovery.services = [{ service: 'sql_server', state: 'read', uses: [{ place: 'Instance PROD01', fingerprint }] }];
  f.consumer.bindings.push({ id: 'b', kind: 'rdgw', certificateId: 'other', params: {} });
  await f.render();
  assert.match(f.page, /New group…/);
  f.boxes[0].checked = true;
  f.source.value = 'cert:c';
  f.list.onchange();
  assert.equal(f.next.disabled, true);
  assert.match(f.count.textContent, /SQL Server needs a system of its own/);
  f.V.views['consumer-new'].bind = (step, input, params, options) => { f.added = { params, options }; };
  f.consumerField.value = '+new';
  f.list.onchange();
  assert.equal(f.next.disabled, false);
  assert.equal(f.next.textContent, 'New group…');
  await f.next.onclick();
  assert.equal(f.added?.params.kind, 'sql_server', f.step.innerHTML);
  await f.added.options.beforeSave();

  // The other way round: a consumer with SQL Server takes nothing else.
  const g = fixture();
  g.consumer.bindings.push({ id: 'b', kind: 'sql_server', certificateId: 'other', params: { instance: 'PROD01' } });
  await g.render();
  g.boxes[0].checked = true;
  g.source.value = 'cert:c';
  g.list.onchange();
  assert.equal(g.next.disabled, true);
  assert.match(g.count.textContent, /reserved for SQL Server/);
});

test('the TLS listeners of an AD FS server become one binding, its token certificates none', async () => {
  const f = fixture();
  f.adapter.binding_kinds.push({ kind: 'adfs', params: ['nodes'], agent_platform: 'windows', own_consumer: true });
  f.discovery.coverage.adfs = 'read';
  f.discovery.uses = ['TLS sts.example.test:443', 'TLS sts.example.test:49443', 'Token-Signing primary'].map((place) => ({ provider: 'adfs', place, fingerprint }));
  await f.render();
  const open = f.data.rows.filter((r) => !r.reason);
  assert.deepEqual(plain(open.map(({ kind, params, port, sni }) => ({ kind, params, port, sni }))), [{ kind: 'adfs', params: {}, port: '443', sni: 'sts.example.test' }]);
  assert.match(f.page, /AD FS manages its token certificates itself/);
  await f.start();
  const fields = Object.fromEntries(f.form.fields({}).map((x) => [x.name, x]));
  assert.equal(fields['param.nodes'].value, 'server.example.test');
  assert.deepEqual(plain(fields.endpoints.value), [{ host: 'server.example.test', port: 443, sni: 'sts.example.test' }]);
});

test('an HTTP.sys application from the service catalogue becomes one exact binding', async () => {
  const f = fixture();
  const app = '7f3c1a52-0b6e-4d18-9c47-2a5d8e6b9f10';
  f.adapter.binding_kinds.push({ kind: 'http_sys_app', params: ['address', 'port', 'app_id'], agent_platform: 'windows' });
  f.discovery.uses = [];
  const row = (place, extra = {}) => ({ place, fingerprint, ...extra });
  f.discovery.services = [{ service: 'http_sys_app', state: 'read', uses: [
    row(`ip 0.0.0.0:8443 app ${app}`), row(`ip [::]:8443 app ${app}`), row(`sni app.example.test:443 app ${app}`),
    row(`ip 999.0.0.1:8443 app ${app}`), row(`ip 0.0.0.0:99999 app ${app}`), row('ip 0.0.0.0:8443 app <script>'),
    row(`ip 192.0.2.4:9443 app ${app}`, { fingerprint: 'cd'.repeat(32) })] },
  { service: 'sql_server', state: 'read', uses: [row('Instance MSSQLSERVER')] }];
  f.consumer.bindings.push({ id: 'b', kind: 'http_sys_app', certificateId: 'other', params: { address: '::', port: '8443', app_id: app } });
  await f.render();
  assert.deepEqual(plain(f.data.rows.filter(r => !r.paired && !r.reason).map(r => r.params)), [
    { address: '0.0.0.0', port: '8443', app_id: app }, { address: 'app.example.test', port: '443', app_id: app }]);
  assert.match(f.page, /Already managed · Local · other/);
  assert.match(f.page, /The exact destination is unknown/);
  assert.doesNotMatch(f.page, /<script>|192\.0\.2\.4|http_sys_app \(not reported\)|HTTP\.sys application \(not reported\)/);
  await f.start();
  const fields = Object.fromEntries(f.form.fields({}).map(x => [x.name, x]));
  assert.equal(fields['param.address'].value, '0.0.0.0');
  assert.equal(fields['param.app_id'].label, 'Application ID');
  await f.form.onSubmit({ certificateId: 'c', kind: 'http_sys_app', 'param.address': '0.0.0.0', 'param.port': '8443',
    'param.app_id': ` {${app.toUpperCase()}} `, endpoints: [{ host: 'server.example.test', port: 8443 }] });
  assert.deepEqual(plain(f.pair.params), { address: '0.0.0.0', port: '8443', app_id: app });
});
