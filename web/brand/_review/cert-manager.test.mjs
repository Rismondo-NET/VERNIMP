import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { leafKeys } from './leaf-keys.mjs';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');
const example = (name) => JSON.parse(read('../../../docs/operations/cert-manager/' + name + '.json'));
const manifests = () => ({ issuer: example('issuer'), certificate: example('certificate') });
const action = 'preview-cert-manager';
const pem = '-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n';

// Exercise the real profile view, action, field definitions, API client and download
// handlers. Stand in for the modal, browser file system and HTTP transport.
function setup(role = 'admin', environment = 'lab') {
  const handlers = {}, events = {}, nodes = {}, calls = [], downloads = [], urls = new Map();
  const data = {
    profile: { id: 'acp_example', name: 'Enrollment', caId: 'ca', environment, validityDays: 14,
      directory: example('issuer').spec.acme.server, identifiers: ['10.0.0.1', '*.example.test', 'portal.example.test'],
      challenges: ['http-01', 'dns-01', 'tls-alpn-01'], keyTypes: ['rsa-3072', 'ecdsa-p256'], validationNetworks: ['10.20.30.0/24'] },
    ca: { id: 'ca', name: 'CA', source: 'vernimp', environment },
    keys: [{ id: 'bound', accountId: 'acct' }, { id: 'old', revoked: true }, { id: 'eab_example', label: 'Portal', revoked: false }],
    accounts: [], orders: [],
  };
  const V = { current: { data }, app: { session: { user: { role }, leafKeys, csrfToken: 'synthetic' } },
    views: {}, settingsTitle: (_, description) => description, actions: { register: (name, fn) => { handlers[name] = fn; } } };
  const node = (selector) => nodes[selector] ||= {
    querySelector: node, isConnected: true, innerHTML: '', focus() { this.focused = true; },
    addEventListener(name, fn) { events[name] = fn; }, replaceChildren() { this.innerHTML = ''; },
    removeEventListener(name, fn) { if (events[name] === fn) delete events[name]; },
  };
  const state = { V, data, calls, nodes, node, events, downloads, urls, response: manifests(),
    render: () => V.views['settings-acme-profile'].render(data).text,
    list: () => V.views['settings-acme'].render({ profiles: [data.profile] }).text,
    createEAB() { handlers['new-acme-eab'](); return state.spec; },
    open() { handlers[action](); return state.spec; } };
  class LocalURL extends URL {
    static createObjectURL(blob) { urls.set('blob:test', blob); return 'blob:test'; }
    static revokeObjectURL(url) { urls.delete(url); }
  }
  const context = vm.createContext({ window: { Vernimp: V }, crypto, AbortSignal, URL: LocalURL, Blob, btoa,
    location: { protocol: 'https:' }, document: { createElement(tag) {
      assert.equal(tag, 'a');
      return { click() {
        if (state.blocked) throw new Error('blocked');
        downloads.push({ name: this.download, file: urls.get(this.href) });
      } };
    } },
    async fetch(path, options) {
      calls.push({ path, ...options });
      if (state.offline) throw new Error('offline');
      return Response.json(path.endsWith('/session') ? V.app.session : await state.response, { status: state.status || 200 });
    } });
  for (const file of ['api.js', 'ui.js', 'tables.js', 'forms.js', 'views-acmes.js', 'views-cert-manager.js']) {
    vm.runInContext(read('../../static/' + file), context, { filename: file });
    if (file === 'ui.js') {
      node('root').closest = () => node('dialog');
      V.ui.openModal = (markup) => { state.modal = markup.text; node('dialog').open = true; return node('root'); };
      V.ui.closeModal = () => { node('dialog').open = false; state.events.close?.(); };
    }
  }
  V.forms.mount = (_, spec) => {
    state.spec = spec;
    state.fields = Object.fromEntries(spec.fields.map((f) => [f.name, f]));
    state.values = Object.fromEntries(spec.fields.map((f) => [f.name, f.value]));
  };
  state.result = node('#cert-manager-result');
  state.http = () => ({ ...state.values, namespace: 'edge-lab', ingressClass: 'internal', addresses: ['10.20.30.40'], trust: 'system' });
  return state;
}

test('an ACME profile offers the server keys and keeps the two original defaults', () => {
  const s = setup();
  s.V.views['settings-acme-new'].bind({}, { caProfiles: [s.data.ca] }, {}, {});
  assert.deepEqual([...s.fields.keyTypes.options], leafKeys);
  assert.deepEqual([...s.fields.keyTypes.value], ['ecdsa-p256', 'rsa-3072']);
});

test('profile entry and action require global admin and matching lab or staging CA', () => {
  assert.match(read('../../static/index.html'), /src="views-cert-manager.js" defer/);
  for (const role of ['viewer', 'operator', 'scoped', 'requester']) {
    const s = setup(role);
    assert.doesNotMatch(s.list(), /cert-manager/);
    assert.doesNotMatch(s.render(), /cert-manager/);
    assert.equal(s.open(), undefined);
  }
  for (const env of ['production', '', 'other']) {
    const s = setup('admin', env);
    assert.doesNotMatch(s.list(), /cert-manager/);
    assert.doesNotMatch(s.render(), /cert-manager/);
    assert.equal(s.open(), undefined);
  }
  const s = setup('admin', 'staging');
  assert.match(s.list(), /Open a lab or staging profile to preview cert-manager resources/);
  assert.match(s.render(), /data-action="preview-cert-manager"/);
  s.data.ca.environment = 'production';
  assert.equal(s.open(), undefined);
  s.data.ca.environment = 'staging';
  s.V.api.useSample(() => ({}));
  assert.doesNotMatch(s.render(), /cert-manager/);
  assert.equal(s.open(), undefined);
});

test('missing prerequisites have specific remedies and cannot open the preview', () => {
  for (const [changes, reason] of [[{ activationPending: true }, /HTTPS directory/], [{ directory: '' }, /HTTPS directory/],
    [{ identifiers: ['10.0.0.1'] }, /DNS name/], [{ challenges: ['tls-alpn-01'] }, /HTTP-01 or DNS-01/],
    [{ keyTypes: ['other'] }, /ECDSA/]]) {
    const s = setup();
    Object.assign(s.data.profile, changes);
    assert.match(s.render(), reason);
    assert.equal(s.open(), undefined);
  }
  const s = setup();
  s.data.keys.pop();
  assert.match(s.render(), /Prepare an unused EAB/);
  assert.equal(s.open(), undefined);
});

test('closing the one-time EAB display clears the value before refreshing the preview', () => {
  for (const env of ['lab', 'production']) {
    const s = setup('admin', env);
    const credential = s.data.keys.pop();
    if (env === 'lab') assert.match(s.render(), /Prepare an unused EAB/);
    let refreshed = 0;
    s.V.app.reload = () => {
      assert.equal(s.node('#acme-eab-value').textContent, '');
      s.data.keys.push(credential);
      refreshed++;
    };
    const result = { id: credential.id, hmacKey: 'synthetic' };
    const form = s.createEAB();
    if (env === 'production') {
      s.V.approvals = { perform: (approval) => { assert.equal(approval.question.grantDays, 365); approval.after(result); } };
      form.onSubmit({ label: 'Portal', grantDays: 365 });
      s.events.close(); // Queued event from closing the previous approval.
    } else form.onSuccess(result);
    assert.equal(result.hmacKey, '');
    assert.equal(s.node('#acme-eab-value').textContent, 'synthetic');
    assert.equal(refreshed, 0);
    s.node('#close-acme-eab').onclick();
    assert.equal(refreshed, 1);
    assert.equal(s.events.close, undefined);
    if (env === 'lab') assert.match(s.render(), /data-action="preview-cert-manager"/);
  }
});

test('a late EAB response cannot display a key or reload a different profile or session', () => {
  for (const change of [(s) => { s.V.current.data = {}; }, (s) => { s.V.app.session = {}; }, (s) => { s.V.app.expired = true; }]) {
    const s = setup();
    const form = s.createEAB();
    const result = { id: 'one', hmacKey: 'synthetic' };
    change(s);
    form.onSuccess(result);
    assert.equal(result.hmacKey, '');
    assert.equal(s.nodes['#acme-eab-value'], undefined);
  }
});

test('profile values prefill names and filter choices without assuming directory trust', () => {
  const s = setup();
  const form = s.open();
  assert.match(s.modal, /id="modal-title"/);
  assert.equal(form.labelledBy, 'modal-title');
  assert.equal(form.previewOnly, true);
  assert.ok(s.node('#cert-manager-preview-dnsName').focused);
  assert.equal(s.values.dnsName, 'portal.example.test');
  assert.equal(s.values.eabId, 'eab_example');
  assert.equal(s.fields.eabId.options.length, 1);
  assert.deepEqual([...s.fields.keyType.options], leafKeys.filter((o) => s.data.profile.keyTypes.includes(o.value)));
  assert.equal(s.values.keyType, 'ecdsa-p256');
  assert.equal(s.fields.solver.options.length, 2);
  assert.equal(s.values.trust, undefined);
  assert.ok(s.fields.trust.required);
  assert.equal(s.fields.directoryCA.inputType, 'file');
  assert.ok(!form.fields.some((f) => /secret/i.test(f.type) || f.name === 'hmacKey'));
  s.data.profile.identifiers = ['*.example.test'];
  s.data.profile.challenges = ['dns-01'];
  s.data.keys.push({ id: 'second', label: 'Second' });
  s.open();
  assert.equal(s.values.solver, 'dns-01');
  assert.equal(s.values.dnsName, 'app.example.test');
  assert.equal(s.values.eabId, '');
});

test('HTTP preview uses the existing session and downloads just the two reviewed JSON objects', async () => {
  const s = setup();
  const form = s.open();
  await s.V.api.call('session');
  const result = await form.onSubmit(s.http());
  assert.equal(s.calls.length, 2);
  const request = s.calls[1];
  assert.equal(request.path, '/api/v1/acme-profiles/acp_example/cert-manager');
  assert.equal(request.method, 'POST');
  assert.equal(request.headers['X-CSRF-Token'], 'synthetic');
  assert.deepEqual(JSON.parse(request.body), example('http01'));
  form.onSuccess(result);
  assert.ok(s.node('h3').focused);
  assert.match(s.result.innerHTML, /Review Issuer JSON/);
  assert.match(s.result.innerHTML, /Download Certificate/);
  for (const kind of ['Issuer', 'Certificate']) {
    s.node('[data-resource="' + kind + '"]').onclick();
    const { name, file } = s.downloads.at(-1);
    assert.equal(name, kind.toLowerCase() + '.json');
    assert.equal(file.type, 'application/json');
    assert.deepEqual(JSON.parse(await file.text()), example(kind.toLowerCase()));
    assert.equal(s.urls.size, 0);
  }
  s.events.input();
  assert.equal(s.result.innerHTML, '');
  s.node('[data-resource="Issuer"]').onclick();
  assert.equal(s.downloads.length, 2);
});

test('a failed download frees the URL and can be retried without another preview', async () => {
  const s = setup();
  const form = s.open();
  form.onSuccess(await form.onSubmit(s.http()));
  const issuer = s.node('[data-resource="Issuer"]');
  s.blocked = true;
  issuer.onclick();
  assert.match(s.node('.form-error').textContent, /download permissions/);
  assert.equal(s.urls.size, 0);
  s.blocked = false;
  issuer.onclick();
  assert.equal(s.downloads.length, 1);
  assert.equal(s.calls.length, 1);
  assert.equal(s.node('.form-error').textContent, '');
});

test('RFC 2136 matches canonical IPv6 and mapped IPv4 without accepting a changed server or port', async () => {
  for (const [serverIp, host] of [['::ffff:10.20.30.53', '[::ffff:10.20.30.53]'],
    ['::ffff:a14:1e35', '[::ffff:10.20.30.53]'], ['fd00:0::1', '[fd00::1]']]) {
    const s = setup();
    const form = s.open();
    const v = { ...s.http(), solver: 'dns-01', serverIp, keyName: 'update.example.test', tsigSecretName: 'portal-tsig' };
    assert.equal(s.fields.serverIp.validate(serverIp), '');
    const rfc2136 = { nameserver: host + ':53', tsigKeyName: v.keyName,
      tsigAlgorithm: 'HMACSHA256', tsigSecretSecretRef: { name: v.tsigSecretName, key: 'tsig' } };
    s.response.issuer.spec.acme.solvers = [{ dns01: { rfc2136 } }];
    form.onSuccess(await form.onSubmit(v));
    assert.match(s.result.innerHTML, /Download Certificate/);
    for (const other of [host + ':54', '[::ffff:10.20.30.54]:53']) {
      rfc2136.nameserver = other;
      await assert.rejects(form.onSubmit(v), /do not match/);
    }
  }
});

test('changing solver and trust excludes hidden values and clears previous downloads', async () => {
  const s = setup();
  const form = s.open();
  const v = { ...s.http(), solver: 'dns-01', dnsName: '*.example.test', keyType: 'rsa-3072',
    serverIp: '10.20.30.53', keyName: 'update.example.test', tsigSecretName: 'portal-tsig' };
  const acme = s.response.issuer.spec.acme;
  acme.solvers = [{ dns01: { rfc2136: { nameserver: '10.20.30.53:53', tsigKeyName: v.keyName,
    tsigAlgorithm: 'HMACSHA256', tsigSecretSecretRef: { name: v.tsigSecretName, key: 'tsig' } } } }];
  Object.assign(s.response.certificate.spec, { dnsNames: [v.dnsName], privateKey: { algorithm: 'RSA', size: 3072, rotationPolicy: 'Always' } });
  assert.equal(s.fields.addresses.showWhen(v), false);
  assert.equal(s.fields.tsigSecretName.showWhen(v), true);
  assert.equal(s.fields.directoryCA.showWhen(v), false);
  form.onSuccess(await form.onSubmit(v));
  assert.deepEqual(JSON.parse(s.calls[0].body), example('dns01'));
  s.events.change();
  assert.equal(s.result.innerHTML, '');
  v.trust = 'pem';
  assert.equal(s.fields.directoryCA.showWhen(v), true);
  v.directoryCA = new File([pem], 'ca.pem');
  acme.caBundle = btoa(pem);
  form.onSuccess(await form.onSubmit(v));
  const body = JSON.parse(s.calls[1].body);
  assert.equal(body.directoryCaPem, pem.trim());
  assert.equal('systemTrust' in body, false);
  s.response = manifests();
  const back = { ...v, ...s.http() };
  assert.equal(s.fields.tsigSecretName.showWhen(back), false);
  assert.equal(s.fields.ingressClass.showWhen(back), true);
  form.onSuccess(await form.onSubmit(back));
  assert.deepEqual(JSON.parse(s.calls[2].body), example('http01'));
});

test('field errors identify invalid names, duplicate references, wildcards and private IP requirements', () => {
  const s = setup();
  s.open();
  const f = s.fields;
  assert.match(f.dnsName.validate('*.example.test', s.http()), /DNS-01/);
  assert.match(f.dnsName.validate('a.b.example.test', s.http()), /one label/);
  assert.match(f.dnsName.validate('10.0.0.1', s.http()), /lowercase DNS/);
  assert.match(f.name.validate('bad.name'), /1–63/);
  assert.match(f.tlsSecret.validate('portal-account', { ...s.http(), tlsSecret: 'portal-account' }), /different/);
  assert.match(f.addresses.validate(['10.0.0.1', '10.0.0.0/8']), /line 2/);
  assert.match(f.addresses.validate(Array(101).fill('10.0.0.1')), /100/);
  assert.match(f.serverIp.validate('192.0.2.10'), /private IP/);
  assert.match(f.keyName.validate('key.example.test.'), /trailing dot/);
  assert.equal(f.serverIp.validate('fd00::53'), '');
});

test('PEM input rejects mixed files, oversized files and unreadable selections before transport', async () => {
  const s = setup();
  const form = s.open();
  assert.match(s.fields.directoryCA.validate({ size: 32769 }), /32 KiB/);
  for (const file of [new File([pem + 'EXTRA'], 'mixed.pem'), new File([pem + pem], 'chain.pem'),
    new File(['-----BEGIN PRIVATE KEY-----'], 'wrong.pem'), { text() { throw new Error('unreadable'); } }]) {
    await assert.rejects(form.onSubmit({ ...s.http(), trust: 'pem', directoryCA: file }), (e) =>
      e.field === 'directoryCA' && !/EXTRA|PRIVATE KEY|unreadable/.test(e.message));
  }
  assert.equal(s.calls.length, 0);
});

test('refusals are actionable, avoid echoes and leave no old preview', async () => {
  const s = setup();
  const form = s.open();
  form.onSuccess(await form.onSubmit(s.http()));
  s.status = 400;
  s.response = { error: 'invalid request: choose an unused, unrevoked EAB ID from this profile' };
  await assert.rejects(form.onSubmit(s.http()), (e) => e.field === 'eabId' && /Reload/.test(e.message));
  assert.equal(s.result.innerHTML, '');
  s.response = { error: 'untrusted response text' };
  await assert.rejects(form.onSubmit(s.http()), /No preview available/);
  s.status = 403;
  await assert.rejects(form.onSubmit(s.http()), /administrator/);
  s.offline = true;
  await assert.rejects(form.onSubmit(s.http()), /connection/);
});

test('unexpected resources and embedded credential fields never reach review', async () => {
  const s = setup();
  const form = s.open();
  s.response.certificate.kind = 'Secret';
  await assert.rejects(form.onSubmit(s.http()), /do not match/);
  s.response = manifests();
  s.response.issuer.spec.acme.externalAccountBinding.hmacKey = 'unexpected';
  await assert.rejects(form.onSubmit(s.http()), /do not match/);
  assert.equal(s.result.innerHTML, '');
});

test('an edit or role change while waiting discards the response', async () => {
  const s = setup();
  const form = s.open();
  const pending = Promise.withResolvers();
  s.response = pending.promise;
  const submitted = form.onSubmit(s.http());
  await Promise.resolve();
  assert.equal(s.calls.length, 1);
  s.events.change();
  pending.resolve(manifests());
  assert.equal(await submitted, s.V.forms.CANCELLED);
  s.V.app.session.user.role = 'operator';
  const count = s.calls.length;
  assert.equal(await form.onSubmit(s.http()), s.V.forms.CANCELLED);
  assert.equal(s.calls.length, count);
  assert.equal(s.result.innerHTML, '');
});
