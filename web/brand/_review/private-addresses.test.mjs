import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function consoleForms() {
  let mounted;
  let actionData;
  const handlers = new Map();
  const V = {
    api: {},
    ui: { html: () => '', openModal: () => ({}), $: () => ({ append() {} }) },
    actions: { register: (name, handler) => handlers.set(name, handler), context: () => ({ data: actionData }) },
    views: {},
  };
  const context = vm.createContext({ window: { Vernimp: V }, URL, document: { createElement: () => ({}) } });
  const load = (name) => {
    const file = new URL(`../../static/${name}`, import.meta.url);
    vm.runInContext(readFileSync(file, 'utf8'), context);
  };
  load('forms.js');
  V.forms.mount = (_, spec) => { mounted = spec; };
  load('views-notifications.js');
  return {
    V, mounted: () => mounted,
    editChannel(channel, kind) {
      actionData = { kinds: [kind], channels: [channel] };
      handlers.get('edit-notification')({ dataset: { id: channel.id } });
      return mounted.fields({});
    },
  };
}

test('private address validation names the line and accepts CIDRs with host bits', () => {
  const { V } = consoleForms();
  const validate = V.forms.validatePrivateAddresses;
  assert.equal(validate(['10.2.3.4/8', '172.27.203.28', 'fd00::1/8', '::ffff:192.168.218.1']), '');
  for (const address of ['10.0.0.0/7', '10.1.2.3/08', 'fd00::1%test', 'fd00:ec2::254', '127.0.0.1', '192.168.203.28/33', 'mail.example.test']) {
    assert.match(validate(['10.2.3.4', address]), /line 2/);
  }
});

test('a channel asks for its server only, never for a list of allowed addresses', () => {
  const { editChannel } = consoleForms();
  const kind = { id: 'smtp', fields: [{ id: 'host', type: 'string', required: true }, { id: 'port', type: 'integer', required: true }] };
  const fields = editChannel({ id: 'example', name: 'Mail', kind: 'smtp', settings: { host: '10.20.0.6', port: 25 }, secret_set: {} }, kind);
  assert.deepEqual([...fields].map((f) => f.name), ['name', 'smtp_host', 'smtp_port']);
});

test('a stored URL stays unless a new one is entered', () => {
  const { editChannel } = consoleForms();
  const kind = { id: 'webhook', fields: [{ id: 'url', type: 'string', required: true, secret: true }] };
  const saved = editChannel({ id: 'example', name: 'Webhook', kind: 'webhook', settings: {}, secret_set: { url: true } }, kind).find((f) => f.name === 'webhook_url');
  assert.equal(saved.required, false);
  assert.match(saved.hint, /keep the stored value/);
});
