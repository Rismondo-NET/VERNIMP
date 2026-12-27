// A real local session in an isolated Edge profile. No credentials in fixtures,
// snapshots, logs or URLs. The loopback server and accounts die with the test.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-account-'));
const dev = await startDevServer({ root, outDir, go: 'go' });
let browser;
test('accounts, sign-in and paused requests in a browser', async () => {
  const admin = { username: 'admin', password: randomUUID() };
  const client = dev.client();
  const post = async (path, body, status) => {
    const res = await client.call('POST', '/api/v1/' + path, body);
    assert.equal(res.status, status);
    return res.body;
  };
  await post('bootstrap', { ...admin, token: dev.info.bootstrapToken }, 201);
  await post('session', admin, 200);
  await post('users', { username: 'guest', role: 'viewer', password: randomUUID(), ownPassword: admin.password }, 201);
  browser = await launch({ spki: dev.info.tlsSpkiSha256, shots: join(outDir, 'screens') });
  const page = await browser.newPage();
  const wait = (selector) => page.wait('document.querySelector(' + JSON.stringify(selector) + ')', selector, 8000);
  // Changes of who gets in, and removing a person, always ask again.
  const asked = async () => {
    await wait('#confirm-form-ownPassword');
    assert.match(await page.text('#modal'), /VERNIMP always asks again for this\./);
    assert.equal(await page.exists('#modal [data-confirmed]'), false);
  };
  const confirm = async () => {
    await page.fill('#confirm-form-ownPassword', admin.password);
    await page.click('#confirm-form-submit');
  };
  const closed = () => page.wait("!document.querySelector('#modal').open", 'confirmation complete', 8000);
  const login = async (username, password) => {
    await wait('#signin-username');
    await page.fill('#signin-username', username);
    await page.fill('#signin-password', password);
    await page.click('#sign-in-submit');
    await page.wait("!document.querySelector('#shell').hidden", 'sign in', 8000);
  };
  await page.goto(dev.info.url + '/#settings/users');
  await login(admin.username, admin.password);
  await page.eval("location.hash='#settings/users'");
  await wait('[data-action=change-role]');
  assert.equal(await page.exists('[data-action=reset-password][data-name=admin]'), false);
  for (const [width, scheme] of [[390, 'dark'], [1280, 'light']]) {
    await page.scheme(scheme);
    await page.size(width, 844);
    assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'));
    await page.click('[data-action=reset-password]');
    assert.equal(await page.eval("document.querySelectorAll('#account-form input[type=password]').length"), 3);
    assert.ok(await page.eval("document.querySelector('#modal').scrollWidth <= document.querySelector('#modal').clientWidth"));
    await page.click('#account-form-cancel');
  }
  await page.click('[data-action=change-role]');
  await page.fill('#account-form-role', 'requester');
  await page.fill('#account-form-ownPassword', randomUUID());
  await page.click('#account-form-submit');
  await page.wait("document.activeElement.id === 'account-form-ownPassword' && document.activeElement.value === ''", 'focus after refused confirmation', 5000);
  assert.equal(await page.eval("document.querySelector('#account-form-role').value"), 'requester');
  await page.fill('#account-form-ownPassword', admin.password);
  await page.click('#account-form-submit');
  await closed();
  await wait('[data-action=reset-password][data-role=requester]');
  const reset = randomUUID();
  await page.click('[data-action=reset-password]');
  await page.fill('#account-form-password', reset);
  await page.fill('#account-form-repeat', reset);
  await page.fill('#account-form-ownPassword', admin.password);
  await page.click('#account-form-submit');
  await closed();
  // Suggestions start on (migration 0094), so the first change turns them off.
  await page.click('[data-feature=windowsDestinations][data-enabled=false]');
  await asked();
  await confirm();
  await closed();
  await wait('[data-feature=windowsDestinations][data-enabled=true]');
  await page.click('[data-feature=requests]');
  await asked();
  await confirm();
  await closed();
  await wait('[data-feature=requests][data-enabled=true]');
  assert.equal(await page.exists('[data-feature=windowsDestinations]'), false);
  await page.click('#sign-out');
  await login('guest', reset);
  await page.click('#change-password');
  const next = randomUUID();
  await page.fill('#account-form-ownPassword', reset);
  await page.fill('#account-form-password', next);
  await page.fill('#account-form-repeat', next);
  await page.click('#account-form-submit');
  await wait('#signin-username');
  assert.match(await page.text('#gate'), /Password changed/);
  await login('guest', next);
  assert.equal(await page.exists('[data-action=change-role]'), false);
  await page.click('#sign-out');
  await login(admin.username, admin.password);
  await page.eval("location.hash='#settings/users'");
  await wait('[data-action=retire-user]');
  const fixture = (method, path, body, code = 200) => ({
    match: (url, verb) => verb === method && new URL(url).pathname === '/api/v1/' + path,
    fulfill: { code, body },
  });
  const guestId = await page.eval("document.querySelector('[data-action=retire-user]').dataset.id");
  const grant = { kind: 'standing', state: 'active', createdBy: guestId, createdAt: '2026-12-01T10:00:00Z',
    approverDisabled: true, bindingIds: [], actions: ['renew'], objects: [] };
  const standing = [
    { ...grant, id: 'renewal', certificateId: 'site', caProfileId: 'lab' },
    { ...grant, id: 'enrollment', certificateId: '', action: 'acme_enroll', actions: ['acme_enroll'],
      objects: [{ type: 'acme_profile', id: 'clients' }], expiresAt: '2027-01-01T10:00:00Z' },
  ];
  await page.rules([
    fixture('GET', 'users/' + guestId + '/approvals', { standing, singleUse: [] }),
    fixture('GET', 'certificates', { certificates: [{ id: 'site', name: 'Lab site' }] }),
    fixture('GET', 'acme-profiles', { profiles: [{ id: 'clients', name: 'Lab clients' }] }),
    fixture('GET', 'approvals', { approvals: standing }),
  ]);
  const start = page.requests.length;
  await page.click('[data-action=retire-user]');
  await asked();
  assert.match(await page.text('#disable-standing li:first-child'), /Lab site[\s\S]*Re-confirm/);
  assert.match(await page.text('#disable-standing li:last-child'), /Clients may fetch and renew certificates by ACME[\s\S]*Lab clients[\s\S]*Ends[\s\S]*Replace or revoke/);
  assert.doesNotMatch(await page.text('#disable-standing li:last-child'), /Re-confirm|Unattended renewal/);
  assert.ok(await page.exists('#disable-standing a[href="#settings/acme/clients"]'));
  assert.ok(await page.exists('#disable-standing a[href="#certificates/site"]'));
  assert.equal(await page.exists('#disable-standing a[href="#certificates/"]'), false);
  for (const [width, scheme] of [[390, 'dark'], [1280, 'light']]) {
    await page.scheme(scheme);
    await page.size(width, 844);
    assert.ok(await page.eval("document.querySelector('#modal').scrollWidth <= document.querySelector('#modal').clientWidth"));
  }
  await page.clickText('Cancel', '#confirm-form');
  await closed();
  await page.eval("location.hash='#approvals'");
  await wait('[data-action=confirm-standing-approval][data-id=renewal]');
  assert.equal(await page.exists('[data-action=confirm-standing-approval][data-id=enrollment]'), false);
  assert.ok(page.requests.slice(start).every(r => r.method === 'GET'), 'preview and cancel must leave both grants unchanged');
  await page.rules([]);
  await page.eval("location.hash='#settings/users'");
  await wait('[data-action=retire-user]');
  await page.click('[data-action=retire-user]');
  await asked();
  assert.match(await page.text('#modal'), /cannot sign in again/);
  await confirm();
  await closed();
  await page.wait("document.querySelector('#main').textContent.includes('Retired')", 'retired state', 5000);
  assert.equal(await page.exists('[data-action=enable-user][data-name=guest]'), false);
  await reviewPausedRequests(page, fixture, wait, closed);
  assert.deepEqual(await page.external(), []);
});

after(async () => {
  if (browser) await browser.close();
  await dev.stop();
});

async function reviewPausedRequests(page, fixture, wait, closed) {
  const options = { disabled: true, teams: [], productionReview: true };
  const common = { createdAt: '2026-12-01T10:00:00Z', environment: 'lab' };
  const request = { ...common, id: 'review', type: 'renew', name: 'Lab site', names: ['site.lab.test'],
    state: 'submitted', requesterName: 'Requester', teamId: 'Lab', canReview: true };
  const device = { ...common, id: 'device', hostId: 'host', hostname: 'host.lab.test', destination: 'auto' };
  const devices = { items: [device] };
  const conflict = { error: 'conflict: Certificate requests are paused. You can still decline this request.' };
  const decision = fixture('POST', 'device-requests/device/decision', conflict, 409);
  const approval = fixture('POST', 'requests/review/approve', { error: 'forbidden' }, 403);
  await page.rules([
    fixture('GET', 'requests/options', options), fixture('GET', 'requests', { requests: [request] }),
    fixture('GET', 'requests/review', request), fixture('GET', 'device-requests', devices),
    approval,
    fixture('POST', 'requests/review/reject', { ...request, state: 'rejected' }), decision,
  ]);
  await page.eval("location.hash='#requests'");
  const agent = '[data-action=review-device-request]';
  const portal = '[data-action=open-request]';
  const approve = '#review-request button.primary';
  const reject = '#review-request [name=reject]';
  const decline = '[data-decision=decline]';
  await wait(agent);
  assert.match(await page.text('#main'), /Certificate requests are paused/);
  await page.click(agent);
  assert.equal(await page.exists('[data-decision=approve]'), false);
  assert.ok(await page.exists(decline + ':enabled'));
  await page.click('[data-cancel]');
  await page.click(portal);
  await wait(reject);
  assert.equal(await page.exists(approve), false);
  assert.match(await page.text('#review-request'), /paused.*still reject/);
  await page.click('[data-close-request]');

  const resume = async () => {
    options.disabled = false;
    await page.eval('window.Vernimp.app.reload()');
    await wait(agent);
  };
  await resume();
  await page.click(agent);
  options.disabled = true;
  await page.click('[data-decision=approve]');
  await wait('#decision-error:not([hidden])');
  assert.match(await page.text('#decision-error'), /paused/);
  assert.equal(await page.exists('[data-decision=approve]'), false);
  assert.ok(await page.exists(decline + ':enabled'));
  decision.fulfill = { code: 204, text: '' };
  await page.click(decline);
  await closed();
  assert.equal(JSON.parse(page.requests.findLast(r => r.url.endsWith('/device/decision')).body).decision, 'decline');

  await resume();
  await page.click(agent);
  decision.fulfill = { code: 409, body: { error: 'conflict: This host is inactive. Check its status under Agents.' } };
  await page.click('[data-decision=approve]');
  await wait('#decision-error:not([hidden])');
  assert.match(await page.text('#decision-error'), /host is inactive/);
  assert.ok(await page.exists(decline + ':enabled'));
  devices.items = [];
  await page.click(decline);
  await wait('[data-refresh-requests]');
  assert.match(await page.text('#decision-error'), /no longer waiting/);
  assert.equal(await page.exists(decline), false);
  await page.click('[data-refresh-requests]');
  await closed();
  devices.items = [device];

  for (const stage of ['review', 'before confirmation', 'during confirmation']) {
    request.production = stage !== 'review';
    await resume();
    await page.click(portal);
    await wait(approve);
    const reason = 'Already covered by another request.';
    await page.fill('#request-reason', reason);
    const before = page.requests.length;
    if (stage === 'during confirmation') {
      await page.click(approve);
      await wait('#confirm-form-submit');
      options.disabled = true;
      await page.click('#confirm-form-submit');
    } else {
      options.disabled = true;
      await page.click(approve);
    }
    await wait('#review-request .notice');
    assert.match(await page.text('#review-request .notice'), /paused/);
    assert.equal(await page.eval("document.querySelector('#request-reason').value"), reason);
    assert.equal(await page.exists(approve), false);
    assert.equal(page.requests.slice(before).filter(r => r.url.endsWith('/review/approve')).length, stage === 'before confirmation' ? 0 : 1);
    await page.click(reject);
    await closed();
    assert.equal(JSON.parse(page.requests.findLast(r => r.url.endsWith('/review/reject')).body).reason, reason);
  }

  request.production = false;
  await resume();
  await page.click(portal);
  await wait(approve);
  approval.fulfill = { code: 409, body: { error: 'conflict: this request already has a decision' } };
  options.disabled = true;
  request.canReview = false;
  request.state = 'rejected';
  await page.click(approve);
  await page.wait("document.querySelector('#modal-body').textContent.includes('Rejected')", 'current portal decision', 5000);
  assert.equal(await page.exists(reject), false);
  await page.click('[data-close-request]');
  await closed();
  await page.rules([]);
}
