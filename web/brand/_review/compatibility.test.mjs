import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function mount(view, data) {
  let spec;
  const V = {
    views: {}, app: { session: { user: { role: 'admin' } } },
    forms: { mount: (_, form) => { spec = form; } },
    actions: { register() {} }, api: { isSample: () => false, keyed: () => ({}) },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'compatibility', 'model', 'pieces', 'views-settings', 'views-certs']) {
    vm.runInContext(readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8'), ctx);
  }
  const host = { addEventListener() {}, querySelector: () => null };
  V.views[view].bind({}, data, {}, { host, onCancel() {} });
  return (name, value) => {
    const field = spec.fields({ [name]: value }).find(f => f.name === name);
    return field.hint?.text ?? field.hint ?? '';
  };
}

test('device evidence follows the selection in both editors and never asserts a live result', () => {
  const adapters = ['fortios', 'truenas', 'hostagent', 'constructor'].map(type => ({
    type, capabilities: { async_external_actor: type === 'hostagent' }, config_schema: [], binding_kinds: [],
  }));
  for (const view of ['consumer-new', 'connection-new']) {
    const hint = mount(view, { adapters, connectionProfiles: [] });
    assert.match(hint('adapter', 'truenas'), /Simulated/);
    assert.match(hint('adapter', 'fortios'), /FortiOS 8.0.3/);
    assert.doesNotMatch(hint('adapter', 'constructor'), /FortiOS|function|Simulated/);
    assert.equal(hint('adapter', ''), '');
  }
});

test('operator reports distinguish delivery from edition-specific test coverage', () => {
  const V = {};
  vm.runInNewContext(readFileSync(new URL('../../static/compatibility.js', import.meta.url), 'utf8'), { window: { Vernimp: V } });
  for (const id of ['fortios', 'entra-appproxy', 'truenas', 'truenas-core'])
    assert.match(V.evidence.device.get(id), /Production delivery reported/);
  for (const id of ['truenas', 'truenas-core'])
    assert.match(V.evidence.device.get(id), /Edition unconfirmed.*Simulated/);
  assert.match(V.evidence.service.get('rdgw'), /Production delivery reported.*Lab tested/);
  assert.match(V.evidence.service.get('ldaps'), /Production delivery reported.*recovery.*simulations/);
  assert.doesNotMatch(V.evidence.device.get('opnsense'), /Production delivery/);
});

test('nginx rollback evidence is limited to a failed configuration check before reload', () => {
  const V = {};
  vm.runInNewContext(readFileSync(new URL('../../static/compatibility.js', import.meta.url), 'utf8'), { window: { Vernimp: V } });
  assert.match(V.evidence.service.get('nginx'), /failed configuration test.*before reload/);
});

test('DNS provider help and test notes come from the server catalogue, not from the provider id', () => {
  const providers = [
    { id: 'example-update', displayName: 'Example update', fields: [],
      help: 'Checks propagation at the example name servers.', tested: 'Lab tested with Example DNS 1.0.' },
    { id: 'rfc2136', displayName: 'Without metadata', fields: [] },
    { id: 'example-lab', displayName: 'Example lab', labOnly: true, fields: [], help: 'Not shown for a lab provider.', tested: 'Lab tested with Example lab 2.' },
    { id: 'example-help-only', displayName: 'Help only', fields: [], help: 'Removes only the TXT value it wrote.' },
  ];
  const dns = mount('settings-dns-new', { providers });
  assert.equal(dns('provider', 'example-update'), 'Checks propagation at the example name servers. Lab tested with Example DNS 1.0.');
  // A known id without metadata gets the generic sentence: the console holds no provider knowledge.
  assert.equal(dns('provider', 'rfc2136'), 'What VERNIMP asks for below depends on the provider.');
  assert.match(dns('provider', 'example-lab'), /^This provider works only against a server in the lab.*Lab tested with Example lab 2\.$/);
  assert.doesNotMatch(dns('provider', 'example-lab'), /Not shown/);
  assert.equal(dns('provider', 'example-help-only'), 'Removes only the TXT value it wrote.');
  assert.equal(dns('provider', ''), 'What VERNIMP asks for below depends on the provider.');
});

test('the console keeps no per-provider DNS evidence', () => {
  const V = {};
  vm.runInNewContext(readFileSync(new URL('../../static/compatibility.js', import.meta.url), 'utf8'), { window: { Vernimp: V } });
  assert.equal(V.evidence.dns, undefined);
  for (const script of ['compatibility', 'views-settings']) {
    const source = readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8');
    assert.doesNotMatch(source, /id === '(rfc2136|cloudflare)'|evidence\??\.dns/);
  }
});
