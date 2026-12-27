// Taking over a certificate that a server already uses: which names are ticked, what a refusal says,
// where the next step leads, and the way back when a CA or a DNS provider is missing.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { leafKeys } from './leaf-keys.mjs';

const plain = (value) => JSON.parse(JSON.stringify(value));
const found = { id: 's1', host: 'shop.example.test', port: 8443, protocol: 'tls', sni: 'www.example.test', notAfter: '2027-01-02T00:00:00Z',
  names: ['shop.example.test', '*.example.test', 'shop.other.test', 'intranet', '192.0.2.7'], match: { status: 'unmanaged' } };
const acme = { id: 'acme', name: 'Public CA', source: 'acme', environment: 'production' };
const internal = { id: 'own', name: 'Internal CA', source: 'vernimp', environment: 'lab' };
const main = { id: 'dns_a', name: 'Main DNS', zones: ['example.test'], environment: 'lab' };
const other = { id: 'dns_b', name: 'Other DNS', zones: ['other.test'], environment: 'staging' };
const lists = { caProfiles: [acme], dnsProfiles: [main], consumers: [], adapters: [], connectionProfiles: [] };

function setup(answers = lists, { role = 'admin' } = {}) {
  const handlers = {}, calls = [], nodes = {};
  const V = {
    app: { session: { user: { role }, leafKeys }, reloads: 0, reload() { this.reloads++; } }, views: {}, current: { data: {} },
    api: { isSample: () => false, keyed() {}, ApiError: class extends Error {},
      async call(name, options) {
        calls.push([name, options]);
        if (answers[name] instanceof Error) throw answers[name];
        return name in lists ? { [name]: answers[name] } : answers[name];
      } },
    actions: { register: (name, fn) => { handlers[name] = fn; } },
    settingsFields: { environment: (value) => ({ name: 'environment', label: 'Environment', type: 'select', value }) },
    forms: { explain: (e) => e.message, mount: (_host, spec) => { V.form = spec; } },
    pieces: { CHAIN: {}, confirmAction: (spec) => { V.confirm = spec; } }, causes: { block: (c) => c.code },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, URLSearchParams, location: { hash: '' }, Intl });
  const run = (name) => vm.runInContext(readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8'), ctx);
  for (const name of ['ui', 'parts', 'tables', 'model']) run(name);
  const editor = { root: { isConnected: true }, dirty: true };
  V.ui.openEditor = (_heading, { onClose }) => { V.closed = onClose; return editor.root; };
  V.ui.activeEditor = () => editor;
  V.ui.focusEditor = () => {};
  V.ui.$ = (selector) => (nodes[selector] ??= { focus() { V.focused = selector; } });
  V.ui.put = (_host, markup) => { V.shown = markup.text ?? String(markup); };
  for (const name of ['discovery-takeover', 'views-discovery', 'views-monitor']) run(name);
  return { V, handlers, calls, editor };
}
const field = (spec, values, name) => spec.fields(values).find((f) => f.name === name);

test('a manual request offers the server keys and keeps the RSA 3072 default', () => {
  const { V } = setup();
  V.views['manual-certificate-new'].bind({}, {});
  const key = V.form.fields.find((f) => f.name === 'keyPolicy');
  assert.deepEqual(plain(key.options), leafKeys);
  assert.equal(key.value, 'rsa-3072');
});

test('only the names the chosen provider covers are ticked, and a hand-made choice stays', () => {
  const { V } = setup();
  const one = V.takeover.spec(found, lists);
  const names = field(one, {}, 'names');
  assert.deepEqual(plain(names.value), ['shop.example.test', '*.example.test']);
  const option = (name) => names.options.find((o) => o.value === name);
  assert.match(option('shop.other.test').hint, /No chosen DNS provider covers this name/);
  assert.equal(option('shop.other.test').disabled, undefined, 'the server decides; the person may still tick it');
  for (const name of ['intranet', '192.0.2.7']) assert.equal(option(name).disabled, true, name);
  assert.match(field(one, {}, 'extra').validate([`${'a'.repeat(64)}.example.test`]), /is not a DNS name/);
  assert.match(names.validate([], {}), /Tick at least one name/);
  assert.equal(names.validate([], { extra: ['new.example.test'] }), '');

  assert.equal(field(one, {}, 'name').value, 'shop.example.test');
  const again = V.takeover.spec(found, { ...lists, certificates: [{ name: 'shop.example.test' }, { name: 'shop.example.test 2', archived: true }] });
  assert.equal(field(again, {}, 'name').value, 'shop.example.test 3', 'a name that is taken, also by an archived certificate, is not suggested');

  const two = V.takeover.spec(found, { ...lists, dnsProfiles: [main, other] });
  assert.deepEqual(plain(field(two, {}, 'dnsProfileIds').value), ['dns_a', 'dns_b'], 'each name gets the provider that covers it');
  assert.equal(field(two, {}, 'names').value.length, 3);
  two.onChange({ dnsProfileIds: ['dns_a', 'dns_b'], names: ['*.example.test', 'shop.other.test'] }, 'names');
  assert.deepEqual(plain(field(two, { dnsProfileIds: ['dns_a'] }, 'names').value), ['*.example.test'], 'the unticked name stays unticked, the uncovered one goes');
  assert.deepEqual(plain(field(two, { dnsProfileIds: ['dns_a', 'dns_b'] }, 'names').value), ['*.example.test', 'shop.other.test']);
});

test('an internal CA needs no DNS provider, and the environment follows what is chosen', () => {
  const { V } = setup();
  const spec = V.takeover.spec(found, { ...lists, caProfiles: [acme, internal] });
  assert.equal(field(spec, {}, 'caProfileId').value, '', 'two authorities: the person chooses');
  const own = { caProfileId: 'own' };
  assert.equal(field(spec, own, 'dnsProfileIds'), undefined);
  assert.equal(field(spec, own, 'names').value.length, 3);
  assert.equal(field(spec, own, 'environment').value, 'lab');
  assert.equal(field(spec, { caProfileId: 'acme' }, 'environment').value, 'production');
  const body = spec.body({ ...own, name: 'Shop', names: ['shop.example.test'], extra: ['new.example.test', 'shop.example.test'], environment: 'lab', keyPolicy: 'rsa-3072', dnsProfileIds: ['dns_a'] });
  assert.deepEqual(plain(body), { name: 'Shop', names: ['shop.example.test', 'new.example.test'], caProfileId: 'own', environment: 'lab', keyPolicy: 'rsa-3072' });
});

test('a Windows template suggestion keeps the chosen take-over key available', () => {
  const { V } = setup();
  const ca = { ...internal, source: 'adcs-agent', keyHint: { readAt: '2026-06-01T10:00:00Z', keyPolicies: ['rsa-4096'] } };
  const spec = V.takeover.spec(found, { ...lists, caProfiles: [ca] });
  const key = field(spec, { keyPolicy: 'rsa-3072' }, 'keyPolicy');
  assert.equal(key.advanced, false);
  assert.equal(key.derivedValue, false);
  assert.equal(key.value, 'rsa-3072');
  assert.equal(key.validate('rsa-3072'), '');
  assert.match(key.hint, /suggests RSA 4096/);
  assert.ok(key.options.every((o) => !o.disabled));
});

test('a system at the same address is offered and planned; one at another address is not', () => {
  const { V } = setup();
  const adapters = [{ type: 'gate', capabilities: {}, binding_kinds: [{ kind: 'admin_gui', description: 'Administration page', params: [] }] }];
  const consumers = [{ id: 'gw1', name: 'Gateway one', adapterType: 'gate', connectionProfileId: 'c1', environment: 'staging', bindings: [] },
    { id: 'gw2', name: 'Gateway two', adapterType: 'gate', connectionProfileId: 'c2', environment: 'lab', bindings: [] }];
  const connectionProfiles = [{ id: 'c1', host: found.host, port: found.port }, { id: 'c2', host: 'elsewhere.example.test', port: 8443 }];
  const spec = V.takeover.spec(found, { ...lists, adapters, consumers, connectionProfiles });
  assert.deepEqual(plain(field(spec, {}, 'keyPolicy').options), leafKeys);
  const reason = 'PacketFence requires an RSA key.';
  adapters[0].binding_kinds[0].keyRefusals = { 'ecdsa-p256': reason, 'ecdsa-p384': reason };
  const key = field(spec, {}, 'keyPolicy');
  assert.equal(key.value, 'rsa-3072');
  assert.equal(key.hint, reason);
  assert.equal(key.validate('ecdsa-p384'), reason);
  assert.deepEqual(plain(key.options.map((o) => !!o.disabled)), [false, false, true, true]);
  assert.deepEqual(plain(field(spec, { systemId: '' }, 'keyPolicy').options), leafKeys);
  assert.deepEqual(plain(field(spec, {}, 'systemId').options.map((o) => o.value)), ['gw1']);
  const body = spec.body({ name: 'Shop', names: ['shop.example.test'], caProfileId: 'acme', dnsProfileIds: ['dns_a'], systemId: 'gw1', kind: 'admin_gui' });
  assert.deepEqual(plain(body.draft), { consumerId: 'gw1', kind: 'admin_gui', params: {} });
});

test('a refusal stays in the dialog at the names; success leads on without leaving it', async () => {
  const refused = Object.assign(new Error('No DNS provider covers shop.other.test. Untick it or choose another provider.'),
    { status: 400, cause: { code: 'discovery_claim_dns', evidence: { names: ['shop.other.test'] } } });
  const answers = { ...lists, claimDiscovery: refused };
  const { V, handlers, calls, editor } = setup(answers);
  V.current.data = { sighting: found };
  await handlers['discovery-claim']();
  const values = { name: 'Shop', names: ['shop.other.test'], caProfileId: 'acme', dnsProfileIds: ['dns_a'], environment: 'lab', keyPolicy: 'rsa-3072' };
  await assert.rejects(V.form.onSubmit(values), (e) => e.field === 'names' && e.fieldMessage === 'Not covered: shop.other.test' && /Untick it/.test(e.message));
  refused.cause.evidence.names = ['new.other.test'];
  await assert.rejects(V.form.onSubmit(values), (e) => e.field === 'extra', 'a name that was added is marked where it was added');
  answers.claimDiscovery = Object.assign(new Error('x'), { unreachable: true });
  await assert.rejects(V.form.onSubmit(values), /check whether the certificate was set up before you try again/);
  answers.claimDiscovery = { certificateId: 'crt 1', certificateName: '<Shop>' };
  const made = await V.form.onSubmit(values);
  assert.deepEqual(plain(calls.at(-1)[1].params), { id: 's1' });
  V.form.onSuccess(made);
  assert.equal(editor.dirty, false, 'closing the dialog asks nothing any more');
  assert.equal(V.ui.$('#modal-title').textContent, '<Shop> is set up');
  V.closed();
  assert.equal(V.app.reloads, 1, 'the page behind shows the result');
  assert.match(V.shown, /shop\.example\.test:8443<\/strong> still uses its old certificate/);
  const way = V.shown.match(/<a class="button primary[^>]*href="([^"]*)">([^<]*)</);
  assert.deepEqual([way[2], way[1]], ['Choose the system', '#secure?certificate=crt+1&amp;at=shop.example.test%3A8443&amp;sni=www.example.test']);
  assert.equal(V.focused, '#modal-title');
});

test('without a CA or a DNS provider the dialog leads there and names the way back', async () => {
  for (const [answers, label, target] of [
    [{ ...lists, caProfiles: [] }, 'Add a certificate authority', '#settings/ca/new'],
    [{ ...lists, dnsProfiles: [] }, 'Add a DNS provider', '#settings/dns/new'],
    [{ ...lists, dnsProfiles: [{ ...main, zones: ['unrelated.test'] }] }, 'Add a DNS provider', '#settings/dns/new'],
  ]) {
    const { V, handlers } = setup(answers);
    V.current.data = { sighting: found };
    await handlers['discovery-claim']();
    assert.equal(V.form, undefined);
    assert.match(V.shown, /After saving you come back to this certificate/);
    const way = V.shown.match(/<a class="button primary[^>]*href="([^"]*)">([^<]*)</);
    assert.deepEqual([way[2], way[1]], [label, `${target}?for=takeover&amp;sighting=s1`]);
  }
  const { V, handlers } = setup({ ...lists, caProfiles: new Error('The server did not answer.') });
  V.current.data = { sighting: found };
  await handlers['discovery-claim']();
  assert.match(V.shown, /role="alert">The server did not answer\..*Close/s);
});

test('a draft can be dropped, and the page says what stays', () => {
  const { V, handlers } = setup();
  const planned = { id: 'gw1', name: 'Gateway one' };
  const x = { ...found, findings: [], match: { status: 'candidate', certificates: [] }, claim: { certificateId: 'crt1', certificateName: 'Shop', draft: { consumerId: 'gw1', kind: 'admin_gui' } } };
  V.current.data = { sighting: x, planned };
  const page = V.views['discovery-sighting'].render({ sighting: x, certificates: [], monitors: [], planned }, {}).text;
  assert.match(page, /data-action="discovery-remove-draft"[^>]*>Remove draft…/);
  assert.match(page, /Draft: deliver to <a href="#consumers\/gw1">Gateway one<\/a>/);
  handlers['discovery-remove-draft']({ dataset: { id: 'another' } });
  assert.equal(V.confirm, undefined);
  handlers['discovery-remove-draft']({ dataset: { id: 's1' } });
  assert.match(V.confirm.body.text, /<strong>Shop<\/strong> stays, and nothing changes on any server\..*Gateway one/s);
  assert.deepEqual(plain(V.confirm.request()), ['removeDiscoveryDraft', { params: { id: 's1' } }]);
  V.confirm.after();
  assert.equal(V.app.reloads, 1);
});

test('a monitored endpoint leads to the takeover, then to the system, then to the certificate', () => {
  const { V } = setup();
  const latest = { checkedAt: '2026-12-01T00:00:00Z', fingerprint: 'a'.repeat(64), chainCompleteness: 'complete', chainPem: '',
    facts: { names: found.names, notAfter: found.notAfter, issuer: 'CN=Test', keyType: 'RSA', keyBits: 2048, chainResult: 'ok', presentedCerts: 1 } };
  const endpoint = { id: 'm1', name: 'Shop', host: found.host, port: found.port, protocol: 'tls', address: 'shop.example.test:8443', lastStatus: 'observed', latest, intervalSeconds: 3600 };
  const page = (sighting, view = V, e = endpoint) => view.views['monitored-endpoint'].render({ endpoint: e, history: [], findings: [], sighting }).text;
  const claim = { certificateId: 'crt1', certificateName: 'Shop portal' };
  assert.match(page({ ...found, claim: null }), /class="primary"[^>]*data-action="discovery-claim"[^>]*>Let VERNIMP manage it…/);
  assert.match(page({ ...found, claim }), /class="button primary" href="#secure\?certificate=crt1&amp;at=/);
  assert.match(page({ ...found, claim: { ...claim, archived: true } }), /data-action="discovery-claim"/, 'an archived certificate no longer holds the claim');
  assert.match(page({ ...found, match: { status: 'matched', certificates: [{ certificateId: 'crt2', name: 'Known' }] } }), /#certificates\/crt2">Known<\/a>, which VERNIMP manages/);
  assert.match(page(null, V, { ...endpoint, latest: null }), /After the first successful check, VERNIMP can take over/);
  assert.match(page(null), /disabled[^>]*data-action="discovery-claim"[\s\S]*Choose Probe now first/);
  assert.doesNotMatch(page({ ...found }, setup(lists, { role: 'viewer' }).V), /data-action="discovery-claim"/);
});
