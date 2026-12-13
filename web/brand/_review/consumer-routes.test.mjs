import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const window = { Vernimp: { ui: {} } };
vm.runInNewContext(readFileSync(new URL('../../static/model.js', import.meta.url), 'utf8'), { window });
const model = window.Vernimp.model;

test('old connection bookmarks preserve the destination and query', () => {
  assert.equal(model.canonicalHash('#settings/connections'), '#consumers/connections');
  assert.equal(model.canonicalHash('#settings/connections/con_42'), '#consumers/connections/con_42');
  assert.equal(model.canonicalHash('#settings/connections/new'), '#consumers/connections/new');
  assert.equal(model.canonicalHash('#/settings/connections/con_42/pins?tab=trust'), '#consumers/connections/con_42/pins?tab=trust');
  assert.equal(model.canonicalHash('#settings/connections-extra'), '#settings/connections-extra');
});

test('the setup step offers consumer creation before any connection exists', () => {
  const { steps } = model.setupSteps({ caProfiles: [], dnsProfiles: [], connectionProfiles: [], certificates: [], consumers: [], deployments: [] });
  assert.equal(steps.find((s) => s.key === 'connection').href, '#consumers/connections/new');
  assert.equal(steps.find((s) => s.key === 'consumer').href, '#consumers/new');
  assert.equal(steps.find((s) => s.key === 'consumer').needs, '');
});

test('consumer detail resolves the right profile for addresses and adapter-operated connections', () => {
  const profiles = [
    { id: 'public', adapter: 'device', host: '2001:db8::1', port: 443 },
    { id: 'another', adapter: 'other', host: '2001:db8::1', port: 443 },
    { id: 'fixed', adapter: 'fixed-address', host: '', port: 0 },
    { id: 'local', adapter: 'console', host: '', port: 0 },
  ];
  assert.equal(model.connectionFor({ adapterType: 'device', connection: '[2001:db8::1]:443' }, undefined, profiles).id, 'public');
  assert.equal(model.connectionFor({ adapterType: 'fixed-address', connection: 'fixed:0' }, { connection: {} }, profiles).id, 'fixed');
  assert.equal(model.connectionFor({ adapterType: 'console', connection: 'this server' }, { capabilities: { in_process: true } }, profiles).id, 'local');
});
