import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = (name) => readFileSync(new URL(`../../../static/${name}`, import.meta.url), 'utf8');
const html = (strings, ...values) => strings.reduce((out, part, i) => out + part + [values[i] ?? ''].flat().filter((v) => v !== false).join(''), '');

/** The dialog reads the inventory and shows the token's expiry with the certificate. */
export function checkExpiryDialog() {
  const handlers = new Map();
  let dialog;
  const ui = new Proxy({ html, when: (t) => `on ${t}`, durationWords: (t) => t }, { get: (known, name) => known[name] ?? (() => '') });
  const V = {
    ui, api: { isSample: () => false }, views: {}, actions: { register: (name, handler) => handlers.set(name, handler) },
    approvals: { perform: (spec) => { dialog = spec; } }, causes: { block: (cause) => `cause:${cause.code}` },
  };
  const text = source('views-settings.js');
  const start = text.indexOf("V.actions.register('read-connection-expiry'");
  const end = text.indexOf('// ---- renewal policy ----', start);
  assert.ok(start > 0 && end > start, 'the expiry dialog is registered');
  vm.runInNewContext(text.slice(start, end), { V, html });
  handlers.get('read-connection-expiry')({ dataset: { id: 'console', name: 'Package console' } });
  assert.match(dialog.heading, /certificate and token expiry of Package console/);
  assert.equal(JSON.stringify(dialog.request()), '["connectionInventory",{"params":{"id":"console"}}]');
  const fingerprint = 'ab'.repeat(32);
  const inventory = {
    credential_expires_at: '2031-01-02T00:00:00Z',
    objects: [{ name: fingerprint, fingerprint, dns_names: ['packages.example.test'] }],
    places: [{ name: 'Console HTTPS', thumbprint: fingerprint, not_after: '2030-05-06T00:00:00Z', cause: { code: 'flytimp_hostname_not_set' } }],
  };
  const shown = dialog.showResult({ inventory });
  for (const part of ['on 2031-01-02', 'packages.example.test', 'on 2030-05-06', fingerprint, 'cause:flytimp_hostname_not_set']) assert.ok(shown.includes(part), part);
  assert.match(dialog.showResult({ inventory: { places: [] } }), /Not reported/);
}

export async function liveRoutes({ get }) {
  const { adapters } = await get('/api/v1/adapters');
  const adapter = adapters.find(({ type }) => type === 'flytimp');
  const binding = adapter?.binding_kinds?.[0];
  if (adapter?.display_name !== 'FLYTIMP console' || adapter.connection || adapter.binding_kinds.length !== 1
    || binding.kind !== 'console-https' || binding.params?.length || !binding.endpoint_from_target || !binding.affects_control_channel
    || !adapter.capabilities?.reports_credential_expiry || !adapter.capabilities.lossy_rollback_notice) {
    throw new Error('The FLYTIMP manifest does not describe the console certificate target form.');
  }
  checkExpiryDialog();
  return [['flytimp-target-form', 'consumers/connections/new']];
}
