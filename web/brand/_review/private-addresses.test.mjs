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

test('Slack and Teams hide the private address input', () => {
  const { V, mounted } = consoleForms();
  for (const kind of ['smtp', 'teams', 'slack']) {
    V.views['settings-notifications'].bindChannel({}, {
      kinds: [{ id: kind, fields: [{ id: 'private_addresses', type: 'strings' }] }],
    }, {});
    const field = mounted().fields({}).find((f) => f.name.endsWith('private_addresses'));
    assert.equal(Boolean(field), kind === 'smtp');
    if (field) assert.equal(field.validate, V.forms.validatePrivateAddresses);
  }
});

test('editing an unusable channel requires a replacement URL', () => {
  const { editChannel } = consoleForms();
  const kind = { id: 'webhook', fields: [{ id: 'url', type: 'string', required: true, secret: true }] };
  const channel = { id: 'example', name: 'Webhook', kind: 'webhook', settings: {}, secret_set: { url: true } };
  const saved = editChannel(channel, kind).find((f) => f.name === 'webhook_url');
  assert.equal(saved.required, false);
  assert.match(saved.hint, /keep the stored value/);
  const unusable = editChannel({ ...channel, private_addresses_unusable: true }, kind).find((f) => f.name === 'webhook_url');
  assert.equal(unusable.required, true);
  assert.match(unusable.hint, /replacement HTTPS URL/);
});
