// Session labels, including values supplied by older servers. Layout runs in console-ux.test.mjs.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const window = { Vernimp: {} };
const script = readFileSync(new URL('../../static/ui.js', import.meta.url), 'utf8');
vm.runInNewContext(script, { window, document: {}, location: { hash: '' }, setTimeout, clearTimeout });
// Copy the result into this realm for strict equality.
const accessWords = (user) => ({ ...window.Vernimp.ui.accessWords(user) });

test('role and sign-in source are named as the server reported them', () => {
  assert.deepEqual(accessWords({ role: 'admin', source: 'entra' }), { roleName: 'Administrator', source: 'Microsoft Entra' });
  assert.deepEqual(accessWords({ role: 'operator', source: 'ldap' }), { roleName: 'Operator', source: 'LDAP' });
  assert.deepEqual(accessWords({ role: 'viewer', source: 'local' }), { roleName: 'Viewer', source: 'Local account' });
  assert.deepEqual(accessWords({ role: 'scoped', source: 'entra' }), { roleName: 'Team access only', source: 'Microsoft Entra' });
  assert.deepEqual(accessWords({ role: 'requester', source: 'entra' }), { roleName: 'Requester', source: 'Microsoft Entra' });
});

test('nothing is guessed: no source from an older server, unknown values shown as sent', () => {
  assert.deepEqual(accessWords({ role: 'admin' }), { roleName: 'Administrator', source: '' });
  assert.deepEqual(accessWords({ role: 'auditor', source: 'radius' }), { roleName: 'auditor', source: 'radius' });
  assert.deepEqual(accessWords({}), { roleName: 'Unknown role', source: '' });
  // The words never mention an Entra protocol: the session does not say which one was used.
  assert.doesNotMatch(JSON.stringify(accessWords({ role: 'admin', source: 'entra' })), /OpenID|OIDC|SAML/i);
});
