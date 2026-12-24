// The setup guide in a browser with simulated answers: goal and way on of the first delivery always belong
// together, its list is the one of "Add a certificate", and a change on the last step is saved without a progress action.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';

const certificate = (seen) => ({ id: 'one', name: 'one.example.test', environment: 'staging', state: 'active', currentVersion: 1, totalBindings: 1, verifiedBindings: seen, renewalSource: 'acme' });

test('the way on follows the evidence, and the last step saves settings only', () => runConsoleWalk('setup-delivery', async ({ page, dev, capture, phase }) => {
  const steps = (changed) => ({ platform: 'saved', sources: 'saved', dns: 'saved', targets: 'untouched', notifications: 'untouched', signin: 'untouched', policies: 'untouched', ...changed });
  const guide = { step: 'targets', steps: steps(), version: 1, finished: false, autoOpen: false };
  let seen = 0, systems = [];
  const answers = {
    health: () => ({ status: 'ok', bootstrapRequired: false }),
    session: () => ({ user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: new Date().toISOString() }),
    'setup-guide': () => guide, 'console/names': () => ({ names: [] }), updates: () => ({ hold: { active: false }, installedVersion: 'test' }), 'team-access': () => ({ teams: [] }), alerts: () => ({ alerts: [] }),
    'ca-profiles': () => ({ caProfiles: [{ id: 'c', name: 'Staging CA', source: 'acme', environment: 'staging', status: 'ok' }] }),
    adapters: () => ({ adapters: [{ type: 'pkcs12_unit', display_name: 'Test appliance', capabilities: {}, connection_params: [], binding_kinds: [] }] }), 'system-setups': () => ({ systemSetups: [] }), hosts: () => ({ hosts: [] }), 'discovery/scan-jobs': () => ({ items: [] }),
    'connection-profiles': () => ({ connectionProfiles: systems }),
    certificates: () => ({ certificates: [certificate(seen)] }),
    policy: () => ({ renewalSharePercent: 0, autoRollback: true, expiryAlertDays: 14, approvalNoticeDays: 7, backupMaxAgeDays: 7, renewalAttempts: 3, renewalSpacingMinutes: 360, dnsFixedDelaySeconds: 60 }),
    cleanup: () => ({ certificates: { policy: Object.fromEntries(['lab', 'staging', 'production'].map((env) => [env, { keyDays: null, recordDays: null }])), counts: {}, items: [], keptWithoutLimit: Object.fromEntries(['lab', 'staging', 'production'].map((env) => [env, { keys: 0, records: 0 }])) } }), approvals: () => ({ approvals: [] }),
  };
  const path = (url) => new URL(url).pathname.replace('/api/v1/', '');
  const reply = (method, name, body) => ({ match: (url, m) => m === method && path(url) === name, get fulfill() { return { body: body() }; } });
  await page.rules([
    reply('PUT', 'policy', () => answers.policy()),
    ...Object.entries(answers).map(([name, body]) => reply('GET', name, body)),
    { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { code: 404, body: { error: 'not found' } } },
  ]);
  const open = async (part = '') => {
    await page.goto(`${dev.info.url}/?fixture=${part}#settings/setup`);
    await page.wait(`document.querySelector('.setup-layout')`, 'the guide', 8000);
  };
  // What the step says and where its button leads.
  const now = () => page.eval(`(() => { const next = document.querySelector('#setup-next'); return [
    document.querySelector('.setup-goal').textContent.trim().split(' ')[0], next.textContent, next.dataset.setupAction, next.classList.contains('primary')]; })()`);
  const DONE = ['Done', 'Continue', 'continue', true], OPEN = ['Open', 'Skip this step', 'defer', false];
  const leaveAndReturn = async () => {
    await page.eval(`location.hash = '#settings'`);
    await page.wait(`!document.querySelector('.setup-layout')`, 'another page', 5000);
    await page.eval(`location.hash = '#settings/setup'`);
    await page.wait(`document.querySelector('.setup-layout')`, 'the guide again', 5000);
  };

  await page.size(1280, 900);
  await open('first');
  assert.ok(await page.exists('#secure-system-form'), 'without a system the step is the form for the first one');
  assert.equal(await page.exists('#secure-system-form-cancel'), false, 'the way out is the button of the guide');
  assert.deepEqual(await now(), OPEN);
  if (capture) await page.shot('guide-delivery-first');
  systems = [{ id: 'p', name: 'Web server', adapter: 'pkcs12_unit', host: 'web.example.test', port: 443, environment: 'staging' }];
  await open('systems');
  assert.match(await page.text('#secure-systems'), /Web server/);
  assert.equal(await page.eval(`document.querySelector('#secure-systems a').getAttribute('href')`), '#secure/system/p');
  assert.equal(await page.eval(`document.querySelectorAll('.setup-panel h1').length`), 0);
  assert.deepEqual(await now(), OPEN);
  for (const [count, want] of [[1, DONE], [0, OPEN], [1, DONE]]) {
    seen = count;
    await leaveAndReturn();
    assert.deepEqual(await now(), want, `back in the guide, seen ${count}`);
  }
  if (capture) await page.shot('guide-delivery-done');
  phase('first delivery and return');

  // The answer decides whether the sign-in step is done, because nothing is switched on here.
  Object.assign(guide, { step: 'signin' });
  await open('signin');
  const goal = () => page.text('.setup-goal');
  assert.match(await goal(), /^Could not load the sign-in settings/, 'unknown settings are not called done');

  // The last step: the setting is saved, the guide stays, and no progress is sent.
  Object.assign(guide, { step: 'policies', steps: steps({ targets: 'saved', notifications: 'saved', signin: 'saved' }) });
  await open('policies');
  assert.match(await goal(), /^Done These rules are in effect/);
  await page.eval(`document.querySelector('#setup-policy-title').closest('.setup-more').open = true`);
  await page.wait(`document.querySelector('#policy-form')`, 'the policy form', 5000);
  await page.eval(`document.querySelector('#setup-policy-title').parentElement.open = true`);
  await page.fill('#policy-form-expiryAlertDays', '21');
  const before = page.requests.length;
  await page.click('#policy-form-submit');
  await page.wait(`document.querySelector('#setup-status').textContent === 'Settings saved.'`, 'the saved setting', 5000);
  const sent = page.requests.slice(before).filter((r) => r.method !== 'GET').map((r) => `${r.method} ${path(r.url)}`);
  assert.deepEqual(sent, ['PUT policy'], 'no progress action');
  assert.equal(await page.eval(`document.querySelector('.setup-layout').dataset.setupStep`), 'policies');
  assert.equal(await page.eval(`document.querySelector('#setup-error').hidden`), true);
  phase('last step');
}));
