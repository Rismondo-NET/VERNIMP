import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

// The console's words for a management host the device address policy refused,
// rendered in a VM without a browser. The browser walk first-connection-walk.mjs
// drives the same form against the development server.
function consoleWithCauses() {
  const V = {
    views: {}, current: { data: {} }, api: { isSample: () => false, keyed: () => ({}) },
    actions: { register: () => {} }, app: { session: { user: { role: 'admin' } } },
    settingsTitle: () => '', confirm: { note: () => '' }, consoleTLS: { panel: () => '' },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test' }, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'causes', 'causes/connection_address', 'model', 'views-settings', 'views-secret-stores', 'views-devices'])
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  return V;
}

// The refusals of a management host, as the console expects them. Once the server declares its list
// (cause.DeviceAddressCodes), both must be the same set; until then the console's list is the contract.
const EXPECTED = ['device_name_unresolved', 'device_addresses_not_configured', 'device_address_outside_environment',
  'device_address_partly_outside', 'device_address_not_private', 'device_address_loopback', 'device_address_blocked'];
const serverCodes = () => {
  const source = readFileSync(new URL('../../../internal/cause/connection.go', import.meta.url), 'utf8');
  const declared = /var DeviceAddressCodes = \[\]string\{([^}]*)\}/.exec(source);
  if (!declared) return EXPECTED;
  const list = declared[1].split(',').map((s) => s.trim()).filter(Boolean);
  const codes = list.map((name) => new RegExp(`\\b${name}\\s*=\\s*"([a-z_]+)"`).exec(source)[1]);
  assert.deepEqual([...codes].sort(), [...EXPECTED].sort(), 'the server and the console know the same refusals');
  return codes;
};

const cause = (code, environment = 'production') => ({ code, severity: 'warning', summary: `Server sentence for ${code}.`, evidence: { environment } });

test('every refusal the server can send has words, a field and a next step, and none shows an address or a made-up link', () => {
  const V = consoleWithCauses();
  const codes = serverCodes();
  assert.equal(codes.length, 7);
  for (const code of codes) {
    assert.ok(V.causes.known(code), `${code} has a console label`);
    for (const environment of ['lab', 'staging', 'production']) {
      const r = V.connections.addressRefusal({ cause: cause(code, environment) });
      assert.ok(r, `${code} is recognised`);
      assert.ok(['host', 'environment'].includes(r.field), `${code} names a form field`);
      assert.match(r.words, /\.$/);
      assert.ok(r.step.length > 20, `${code} has a next step`);
      assert.doesNotMatch(r.words + r.step, /\d+\.\d+\.\d+|::|#settings|href|Retry/i, `${code}: ${r.words} ${r.step}`);
    }
  }
  assert.equal(V.connections.addressRefusal({ cause: cause('device_addresses_not_configured') }).field, 'environment');
  assert.equal(V.connections.addressRefusal({ cause: cause('device_name_unresolved') }).field, 'host');
});

test('the next step names the exact environment and device address settings', () => {
  const V = consoleWithCauses();
  const step = (environment) => V.connections.addressRefusal({ cause: cause('device_address_outside_environment', environment) }).step;
  for (const env of ['Production', 'Lab', 'Staging']) {
    assert.ok(step(env.toLowerCase()).includes(env));
    assert.match(step(env.toLowerCase()), /Settings → Device addresses/);
  }
  assert.match(V.connections.addressRefusal({ cause: cause('device_addresses_not_configured', 'production') }).words, /Production/);
  assert.match(V.connections.addressRefusal({ cause: cause('device_address_loopback', 'lab') }).step, /Allow a loopback address/);
  assert.doesNotMatch(V.connections.addressRefusal({ cause: cause('device_address_loopback', 'production') }).step, /turn on/i);
});

test('device addresses show installation, console, paused and reserved entries and their uses for global admins', () => {
  const V = consoleWithCauses();
  const agent = { kind: 'agent', name: '<test>', host: '10.22.1.1', environment: 'production' };
  const entry = (address, source, state, uses = []) => ({ address, environment: 'production', source, state, uses });
  const view = { limit: 256, environments: {}, entries: [entry('10.0.10.0/24', 'installation', 'allowed'), entry('10.22.0.0/16', 'console', 'allowed', [agent]),
    entry('10.33.1.1', 'console', 'held'), entry('10.44.1.1', 'console', 'removed')],
  other: [{ kind: 'connection', name: 'By name', host: 'fw.example.test', environment: 'production', problem: 'no_address' },
    { kind: 'connection', name: 'Itself', host: 'edge.example.test', address: '127.0.0.1', environment: 'production', problem: 'loopback' }] };
  const { text: markup } = V.views['settings-devices'].render(view);
  const offered = (address) => [...markup.matchAll(/data-device-change="(\w+)" data-address="([^"]+)"/g)].filter((m) => m[2] === address).map((m) => m[1]);
  assert.deepEqual(offered('10.0.10.0/24'), [], 'the installation is changed in its configuration');
  assert.deepEqual(offered('10.22.0.0/16'), ['move', 'remove']);
  assert.deepEqual(offered('10.33.1.1'), ['allow', 'remove']);
  assert.deepEqual(offered('10.44.1.1'), ['allow', 'move', 'release']);
  assert.deepEqual([...markup.matchAll(/data-device-pick value="([^"]+)"/g)].map((m) => m[1]), ['10.22.0.0/16']);
  assert.match(markup, /1 entry is paused/);
  assert.match(markup, /&lt;test&gt;/);
  assert.match(markup, /Not reachable[\s\S]*No address found for[^.]*fw\.example\.test/);
  assert.match(markup.replace(/<[^>]+>/g, ''), /edge\.example\.test leads to 127\.0\.0\.1, this server itself\. Correct the address, or allow a loopback address/);
  assert.match(markup, /Reserved addresses[\s\S]*10\.44\.1\.1/);
  const none = V.views['settings-devices'].render({ ...view, entries: [], other: [] }).text;
  assert.equal((none.match(/data-add-devices/g) || []).length, 1, 'one way to start');
  assert.ok(V.views.settings.render().text.includes('href="#settings/devices"'));
  V.app.session.user.role = 'operator';
  assert.ok(!V.views.settings.render().text.includes('href="#settings/devices"'));
  assert.ok(!V.views['settings-devices'].render(view).text.includes('data-device-change'));
});

test('a refused save puts the short words at the field and the sentence with its next step above the form', () => {
  const V = consoleWithCauses();
  const refused = Object.assign(new Error('environment refused: the management host is outside the configured production device addresses'),
    { status: 403, cause: cause('device_address_outside_environment') });
  const explained = V.connections.explainAddressRefusal(refused);
  assert.equal(explained.field, 'host');
  assert.match(explained.fieldMessage, /outside the device addresses for Production/);
  assert.match(explained.message, /^Server sentence for device_address_outside_environment\. If the device belongs/);
  // The edit dialog has no host field: the environment carries it.
  const edit = V.connections.explainAddressRefusal(Object.assign(new Error('x'), { cause: cause('device_address_partly_outside') }), ['environment']);
  assert.equal(edit.field, 'environment');
  // Anything else stays as the server said it.
  const other = Object.assign(new Error('the server refused'), { status: 409, cause: { code: 'connection_changed', evidence: {} } });
  assert.equal(V.connections.explainAddressRefusal(other), other);
  assert.equal(other.field, undefined);
  assert.equal(other.message, 'the server refused');
  assert.equal(V.connections.addressRefusal(new Error('no cause')), null);
});

test('each next step ends with the control that repeats the check: read or save', () => {
  const V = consoleWithCauses();
  for (const code of serverCodes()) {
    const read = V.connections.addressRefusal({ cause: cause(code) }).step;
    assert.match(read, /Then read the certificate again\.$/, code);
    assert.doesNotMatch(read, /Then try again/, code);
    const saved = V.connections.explainAddressRefusal(Object.assign(new Error('x'), { cause: cause(code) }));
    assert.match(saved.message, /Then save again\.$/, code);
    // A refused save was sent to the server: nothing may claim that the server got nothing.
    assert.doesNotMatch(saved.message, /Nothing was sent\.|token stayed in this form/, code);
  }
});

test('a lab loopback address needs the switch and the lab network, and only the lab is offered loopback', () => {
  const V = consoleWithCauses();
  const lab = V.connections.addressRefusal({ cause: cause('device_address_loopback', 'lab') }).step;
  assert.match(lab, /turn on Allow a loopback address/);
  assert.match(lab, /must also be in the lab networks under Settings → Server settings/);
  for (const environment of ['staging', 'production']) {
    const step = V.connections.addressRefusal({ cause: cause('device_address_loopback', environment) }).step;
    assert.match(step, /Only a lab connection may use a loopback address/);
    assert.doesNotMatch(step, /Allow a loopback address|the lab networks/);
  }
});
