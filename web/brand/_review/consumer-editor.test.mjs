// The guidance beside the Add consumer form, without a browser or server.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function guidance({ dialog, values }) {
  const V = {
    views: {}, current: {}, app: { session: { user: { role: 'admin' } } }, actions: { register() {} },
    api: { isSample: () => false, ApiError: class ApiError extends Error {} },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams, Intl, Option: class {} });
  for (const script of ['ui', 'tables', 'forms', 'model', 'pieces', 'causes', 'views-certs']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  }
  V.connections = { setupHelp: () => V.ui.html`<p>Access for the device.</p>`, identitySummary: () => '', address: () => 'fw.example.test:443' };
  let form;
  V.forms.mount = (_, spec) => { form = spec; return { values: () => ({}), redraw() {} }; };
  const adapter = { type: 'device', display_name: 'Example device', capabilities: {}, config_schema: [],
    binding_kinds: [{ kind: 'listener', params: [], description: 'Certificate of the listener' }] };
  const connection = { id: 'con', name: 'Firewall', adapter: 'device', host: 'fw.example.test', port: 443, environment: 'lab' };
  V.views['consumer-new'].bind({}, { adapters: [adapter], connectionProfiles: [connection], hosts: [] }, {},
    { host: {}, ...(dialog && { onCancel() {} }) });
  return String(form.summary({ adapter: 'device', ...values }).text);
}

test('the services to consider are folded beside a new connection only', () => {
  const folded = guidance({ dialog: true, values: { connectionMode: 'new' } });
  assert.match(folded, /<details data-access-help><summary>Required access<\/summary>/);
  assert.match(folded, /<details data-service-help><summary>Services to consider<\/summary>[\s\S]*Saving this consumer adds no bindings\.[\s\S]*<\/details>/);
  assert.doesNotMatch(folded, /<h3>Services to consider/);

  for (const open of [guidance({ dialog: true, values: { connectionMode: 'existing', connectionProfileId: 'con' } }),
    guidance({ dialog: false, values: { connectionMode: 'new' } })]) {
    assert.match(open, /<h3>Services to consider<\/h3>[\s\S]*Saving this consumer adds no bindings\./);
    assert.doesNotMatch(open, /data-service-help/);
  }
});
