import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';

test('reviewing a stale edit keeps the draft and never submits it automatically', () => runConsoleWalk('edit-revision', async ({ page, dev }) => {
  const session = { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: '2026-12-11T09:00:00Z' };
  const answers = {
    health: { status: 'ok', bootstrapRequired: false }, session, 'console/names': { names: [] }, 'setup-guide': { finished: true },
    updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] }, jobs: { jobs: [] },
    users: { users: [] }, 'dns-profiles': { dnsProfiles: [] }, 'ca-profiles': { caProfiles: [] }, 'connection-profiles': { connectionProfiles: [] },
  };
  let team = { id: 'team_1', name: 'Original', revision: 'r1', caProfileIds: [], dnsProfileIds: [], connectionProfileIds: [], memberSources: [], allowedNamePatterns: ['*.example.test'] };
  let owner = { id: 'crt_1', name: 'Site', ownerRevision: 'unassigned' };
  const path = (u) => new URL(u).pathname.replace('/api/v1/', '');
  const conflict = { code: 409, body: { code: 'settings_changed', error: 'Someone else changed these settings.' } };
  await page.rules([
    { match: (u, m) => m === 'GET' && path(u) === 'certificates', get fulfill() { return { body: { certificates: [owner] } }; } },
    { match: (u, m) => m === 'GET' && path(u) === 'consumers', fulfill: { body: { consumers: [] } } },
    { match: (u, m) => m === 'PUT' && path(u) === 'certificates/crt_1/owner-team', fulfill: conflict },
    { match: (u, m) => m === 'PUT' && path(u) === 'teams/team_1', get fulfill() { return team.revision === 'r3' ? { body: { id: team.id } } : conflict; } },
    { match: (u, m) => m === 'GET' && path(u) === 'teams', get fulfill() { return { body: { teams: [team] } }; } },
    { match: (u, m) => m === 'PUT' && path(u) === 'notification-channels/ch', fulfill: conflict },
    { match: (u, m) => m === 'GET' && path(u) === 'notification-channels', fulfill: { body: { channels: [
      { id: 'ch', name: 'Hook', revision: 'new', secretRevision: 's2', settings: {} },
    ] } } },
    ...Object.keys(answers).map((n) => ({ match: (u, m) => m === 'GET' && path(u) === n, fulfill: { body: answers[n] } })),
    { match: (u, m) => m === 'GET' && new URL(u).pathname.startsWith('/api/v1/'), fulfill: { body: {} } },
  ]);
  await page.goto(dev.info.url + '/#settings/teams');
  const edit = '[data-action=edit-team][data-id]';
  await page.wait(`!!document.querySelector('${edit}')`, 'team');
  await page.eval(`(() => {
    const send = window.fetch;
    window.revisions = [];
    window.fetch = (url, opts = {}) => {
      if (opts.method === 'PUT') revisions.push(JSON.parse(opts.body).revision);
      return send(url, opts);
    };
  })()`);
  await page.click(edit);
  await page.fill('#team-policy-name', 'My draft');
  team = { ...team, revision: 'r2', name: 'East' };
  await page.click('#team-policy-submit');
  const review = '[data-edit-review]';
  await page.wait(`document.activeElement?.matches('${review} h3')`, 'review');
  assert.match(await page.text(review), /Original.*East/);
  assert.equal(await page.eval("document.querySelector('#team-policy-name').value"), 'My draft');
  for (const width of [390, 1280]) {
    await page.size(width, 844);
    for (const theme of ['light', 'dark']) {
      await page.scheme(theme);
      assert.ok(await page.eval(`(() => { const el = document.querySelector('${review}'); return el.scrollWidth <= el.clientWidth + 1; })()`));
    }
  }
  await page.click('#team-policy-submit');
  assert.deepEqual(await page.eval('revisions'), ['r1']);
  await page.key('Tab', 9);
  await page.key('Enter', 13, '\r');
  assert.deepEqual(await page.eval('revisions'), ['r1']);
  assert.equal(await page.eval('document.activeElement.id'), 'team-policy-submit');
  team = { ...team, revision: 'r3' };
  await page.click('#team-policy-submit');
  await page.wait("!document.querySelector('#modal').open", 'saved');
  assert.deepEqual(await page.eval('revisions'), ['r1', 'r2']);

  await page.wait("!!document.querySelector('[data-action=assign-owner-team]')", 'ownership action');
  await page.click('[data-action=assign-owner-team]');
  await page.wait("!!document.querySelector('#owner-team-certificate')", 'ownership form');
  await page.fill('#owner-team-certificate', owner.id);
  owner = { ...owner, ownerRevision: 'assigned', ownerTeamName: 'West' };
  await page.click('#owner-team-submit');
  await page.wait(`!!document.querySelector('${review}')`, 'ownership review');
  assert.match(await page.text(review), /No owner team.*West/);
  await page.click('#owner-team-cancel');

  await page.eval(`(() => {
    const { channelForm, editForm } = Vernimp.notificationPieces;
    const kinds = [{ id: 'webhook', fields: [{ id: 'url', label: 'URL', secret: true }] }];
    const current = { id: 'ch', kind: 'webhook', name: 'Hook', settings: {}, secret_set: { url: true }, revision: 'old', secretRevision: 's1' };
    editForm('Edit channel', channelForm(kinds, current, {}));
  })()`);
  await page.fill('#notification-channel-form-webhook_url', 'https://private.example.test/path');
  await page.click('#notification-channel-form-submit');
  await page.wait(`!!document.querySelector('${review}')`, 'secret review');
  assert.match(await page.text(review), /A secret was replaced/);
  assert.doesNotMatch(await page.text(review), /private|s1|s2|URL/);
  assert.ok(await page.eval("!!document.querySelector('#notification-channel-form-webhook_url').value"));
  assert.deepEqual(await page.eval('revisions'), ['r1', 'r2', 'unassigned', 'old']);
}));
