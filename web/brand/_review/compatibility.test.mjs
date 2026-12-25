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
  for (const script of ['ui', 'compatibility', 'model', 'pieces', 'views-settings', 'views-secret-stores', 'views-certs']) {
    vm.runInContext(readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8'), ctx);
  }
  const host = { addEventListener() {}, querySelector: () => null };
  V.views[view].bind({}, data, {}, { host, onCancel() {} });
  return (name, value) => {
    const field = spec.fields({ [name]: value }).find(f => f.name === name);
    return field.hint?.text ?? field.hint ?? '';
  };
}

test('test evidence stays out of the forms, and the reports about services stay exact', () => {
  const adapters = ['fortios', 'truenas'].map(type => ({ type, display_name: type, capabilities: {}, config_schema: [], binding_kinds: [] }));
  const hint = mount('connection-new', { adapters, connectionProfiles: [] });
  for (const { type } of adapters) assert.equal(hint('adapter', type), '');
  const V = {};
  vm.runInNewContext(readFileSync(new URL('../../static/compatibility.js', import.meta.url), 'utf8'), { window: { Vernimp: V } });
  assert.match(V.evidence.service.get('rdgw'), /Production delivery reported.*Lab tested/);
  assert.match(V.evidence.service.get('ldaps'), /Production delivery reported.*recovery.*simulations/);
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
  for (const script of ['compatibility', 'views-settings', 'views-secret-stores']) {
    const source = readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8');
    assert.doesNotMatch(source, /id === '(rfc2136|cloudflare)'|evidence\??\.dns/);
  }
});
