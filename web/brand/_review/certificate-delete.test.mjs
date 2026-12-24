// Deleting an archived certificate permanently, in a browser: who is offered it, what holds it, what the dialog says
// is lost, the approval in production, and what is sent.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

const at = '2026-12-11T09:00:00Z';

test('certificate-delete', () => runConsoleWalk('certificate-delete', async ({ page, dev, capture, phase }) => {
  const version = (number, notAfter) => ({ id: `v${number}`, number, issuedAt: '2026-09-01T08:00:00Z', notAfter, fingerprint: String(number).repeat(64), serial: `0${number}` });
  const archived = { id: 'cert', name: 'Old portal', names: ['portal.example.test'], environment: 'lab', state: 'valid', archived: true, paused: true,
    versions: [{ ...version(2, '2027-02-20T08:00:00Z'), ownedAcme: true }, version(1, '2026-11-20T08:00:00Z')], currentVersion: 2, notAfter: '2027-02-20T08:00:00Z',
    actions: {}, destinations: [], dnsProfiles: [], caProfile: 'Public CA', caProfileId: 'ca', keyPolicy: 'ecdsa-p256', totalBindings: 0, renewalSource: 'none' };
  const plan = { certificateId: 'cert', name: 'Old portal', keys: 2, monitoredEndpoints: 1, holds: [], review: 'r1', versions: [
    { id: 'v2', number: 2, fingerprint: '2'.repeat(64), serial: '02', notAfter: '2027-02-20T08:00:00Z', valid: true },
    { id: 'v1', number: 1, fingerprint: '1'.repeat(64), serial: '01', notAfter: '2026-11-20T08:00:00Z', valid: false }] };
  const session = { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at,
    confirmationRules: { certificate_delete: { typedName: true, fresh: true } } };
  const answers = { health: { status: 'ok', bootstrapRequired: false }, session, 'console/names': { names: [] }, 'setup-guide': { finished: true },
    updates: { hold: { active: false }, installedVersion: 'test' }, adapters: { adapters: [] }, 'team-access': { teams: [] },
    approvals: { approvals: [] }, users: { users: [] }, alerts: { alerts: [] }, jobs: { jobs: [] }, 'ca-profiles': { caProfiles: [] },
    'connection-profiles': { connectionProfiles: [] }, 'dns-profiles': { dnsProfiles: [] }, hosts: { hosts: [] }, consumers: { consumers: [] }, deployments: { deployments: [] } };
  const api = (method, path, fulfill) => ({ match: (url, m) => m === method && new URL(url).pathname === '/api/v1/' + path, fulfill });
  const deletion = 'certificates/cert/deletion';
  const serve = (cert, extra = [], who = session) => page.rules([...extra,
    ...Object.entries({ [deletion]: plan, ...answers, session: who, 'certificates/cert': cert, certificates: { certificates: [cert] } }).map(([path, body]) => api('GET', path, { body })),
    { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { body: {} } }]);
  const open = async (hash, heading) => {
    await page.goto(dev.info.url + '/?fixture=' + Math.random().toString(36).slice(2) + hash);
    await page.wait(`document.querySelector('#main h1')?.textContent === ${JSON.stringify(heading)}`, heading, 8000);
  };
  const sent = (method, path) => page.requests.filter((r) => r.method === method && new URL(r.url).pathname === '/api/v1/' + path);
  const remove = '#main [data-action=delete-certificate]';
  const opened = (title) => page.wait(`document.querySelector('#modal').open && document.querySelector('#modal-title')?.textContent === ${JSON.stringify(title)}`, title, 5000);
  const closed = () => page.wait(`!document.querySelector('#modal').open`, 'the dialog to close', 5000);
  const looks = async (name) => {
    for (const width of [1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval(`(() => { const d = document.querySelector('#modal'); return document.documentElement.scrollWidth <= innerWidth && d.scrollWidth <= d.clientWidth + 1; })()`), `${name} at ${width}`);
      assert.deepEqual((await page.eval(SPACING)).tight, [], `${name} at ${width}: button spacing`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
      }
    }
    await page.size(1280, 900);
    await page.scheme('light');
  };
  const heading = 'Delete Old portal permanently?';

  // Only a global administrator, only on an archived certificate.
  await page.size(1280, 900);
  await serve(archived);
  await open('#certificates', 'Certificates');
  await page.eval(`document.querySelector('#archive-history').open = true`);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#archive-history .row-actions button, #archive-history td button')].map((b) => b.firstChild.textContent.trim())`), ['Restore paused…', 'Delete permanently…']);
  assert.deepEqual((await page.eval(SPACING)).tight, [], 'button spacing in the list');
  if (capture) await page.shot('archived-list', { viewport: true });
  for (const [cert, who] of [[{ ...archived, archived: false, paused: false }, session], [archived, { ...session, user: { ...session.user, role: 'viewer' } }],
    [archived, { ...session, user: { ...session.user, role: 'scoped' } }]]) {
    await serve(cert, [], who);
    await open('#certificates/cert', 'Old portal');
    assert.equal(await page.exists(remove), false, `${who.user.role}, archived ${cert.archived}`);
  }
  phase('offered');

  // What holds it is named with the way there, and nothing can be confirmed.
  await serve(archived, [api('GET', deletion, { body: { ...plan, holds: [
    { kind: 'approval', message: 'An active approval names it. Revoke it under Approvals or let it expire.' },
    { kind: 'enrollment_profile', message: 'The SCEP profile “Notebooks” uses it as its registration certificate.' },
    { kind: 'notification_rule', message: 'Notification rules select it: “Portal team”. Change them under Settings, Notifications.' }] } })]);
  await open('#certificates/cert', 'Old portal');
  if (capture) await page.shot('archived-page', { viewport: true });
  await page.click(remove);
  await opened(heading);
  await page.wait(`document.querySelector('#modal a[href="#approvals"]')`, 'what holds it', 5000);
  assert.match(await page.text('#modal'), /Something still uses this certificate[\s\S]*An active approval names it[\s\S]*Open approvals[\s\S]*Notebooks[\s\S]*Open SCEP and EST[\s\S]*Portal team[\s\S]*Open notifications/);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#modal-body button')].map((b) => b.textContent)`), ['Close']);
  await looks('delete-held');
  await page.click('#action-cancel');
  await closed();
  phase('held');

  // A refused read leaves one way out.
  await serve(archived, [api('GET', deletion, { code: 409, body: { error: 'this certificate was deleted permanently. Only its history is left' } })]);
  await page.click(remove);
  await opened(heading);
  await page.wait(`/deleted permanently/.test(document.querySelector('#modal .error-text')?.textContent)`, 'the refusal', 5000);
  await page.key('Escape', 27);
  await closed();

  // Without production in it, the form itself is the confirmation.
  const free = api('POST', 'approvals/preview', { body: { required: 'none', production: false } });
  await serve(archived, [free, api('POST', deletion, { code: 409, body: { error: 'the certificate changed since you opened this. Review the deletion again' } })]);
  await page.click(remove);
  await opened(heading);
  await page.wait(`document.querySelector('#delete-certificate-typedName')`, 'the confirmation', 5000);
  const text = await page.text('#modal');
  assert.match(text, /deletes 2 private keys[\s\S]*cannot undo this[\s\S]*rollback to its versions becomes impossible/);
  assert.match(text, /Version 2 is still valid[\s\S]*stay valid at the CA until they expire[\s\S]*stay on their devices[\s\S]*Revoke…[\s\S]*under Versions first/);
  assert.match(text, /Backups made before now still contain the keys, encrypted[\s\S]*Restoring one brings the certificate back/);
  assert.match(text, /The name becomes free[\s\S]*One monitored endpoint stays/);
  assert.equal(await page.eval('document.activeElement.id'), 'modal-title', 'what is lost is read first');
  assert.equal(await page.eval(`document.querySelector('#delete-certificate-submit').className`), 'danger');
  await looks('delete-confirm');
  await page.fill('#delete-certificate-typedName', 'Other portal');
  await page.fill('#delete-certificate-ownPassword', 'local-test-password');
  await page.click('#delete-certificate-submit');
  await page.wait(`/as shown: Old portal/.test(document.querySelector('#modal').textContent)`, 'the wrong name', 5000);
  assert.equal(sent('POST', deletion).length, 0, 'a wrong name sends nothing');
  await page.fill('#delete-certificate-typedName', 'Old portal');
  await page.fill('#delete-certificate-ownPassword', 'local-test-password');
  await page.click('#delete-certificate-submit');
  await page.wait(`/changed since you opened this/.test(document.querySelector('#delete-certificate-error').textContent)`, 'the stale view', 5000);
  assert.equal(await page.eval(`document.querySelector('#delete-certificate-ownPassword').value`), '', 'the password is cleared');
  await looks('delete-refused');
  await serve(archived, [free, api('POST', deletion, { code: 204, text: '' })]);
  await page.fill('#delete-certificate-ownPassword', 'local-test-password');
  await page.click('#delete-certificate-submit');
  await closed();
  await page.wait(`location.hash === '#certificates' && document.querySelector('#toast')?.textContent.includes('Old portal was deleted permanently.')`, 'the list', 5000);
  assert.deepEqual(JSON.parse(sent('POST', deletion).at(-1).body), { review: 'r1', typedName: 'Old portal', password: 'local-test-password' });
  phase('confirmed');

  // In production the approval comes first, with the same review in front of it. It deletes nothing by itself.
  const production = { ...archived, environment: 'production' };
  let given = 0;
  await serve(production, [
    api('POST', 'approvals/preview', { body: { required: 'single_use', production: true, action: 'certificate_delete', named: [{ type: 'certificate', id: 'cert' }], productionObjects: ['certificate cert'] } }),
    api('POST', 'approvals', { code: 201, body: { id: 'apr', state: 'active' } })]);
  await open('#certificates/cert', 'Old portal');
  const before = sent('POST', deletion).length;
  await page.click(remove);
  await opened('Approve: Delete Old portal permanently');
  assert.match(await page.text('#modal'), /Version 2 is still valid[\s\S]*Delete the certificate and its private keys permanently[\s\S]*Single-use approval/);
  assert.equal(await page.eval('document.activeElement.id'), 'modal-title');
  await looks('delete-approve');
  await page.fill('#approval-password', 'local-test-password');
  await serve(production, [api('POST', 'approvals', { code: 201, body: { id: 'apr', state: 'active' } }),
    { match: (url, m) => m === 'POST' && url.endsWith('/approvals/preview') && ++given > 0, fulfill: { body: { required: 'single_use', production: true, action: 'certificate_delete', coveredBy: 'apr', coveredByKind: 'single_use', named: [{ type: 'certificate', id: 'cert' }] } } }]);
  await page.click('#action-submit');
  await opened(heading);
  await page.wait(`document.querySelector('#delete-certificate-typedName')`, 'the confirmation after the approval', 5000);
  const approved = JSON.parse(sent('POST', 'approvals').at(-1).body);
  assert.deepEqual([approved.kind, approved.action, approved.objects], ['single_use', 'certificate_delete', [{ type: 'certificate', id: 'cert' }]]);
  assert.equal(sent('POST', deletion).length, before, 'the approval deletes nothing');
  await page.click('#delete-certificate-cancel');
  await closed();
  phase('production');

  // What is left of a deleted certificate offers nothing that would bring it back.
  await serve({ ...archived, deleted: true, name: 'Old portal (deleted)', versions: archived.versions.map((v) => ({ ...v, ownedAcme: false })) });
  await open('#certificates/cert', 'Old portal (deleted)');
  assert.match(await page.text('#main'), /Deleted permanently[\s\S]*the name is free again/);
  assert.equal(await page.exists('#main button[data-action]:not([data-action=copy-value])'), false);
  if (capture) await page.shot('deleted-page', { viewport: true });
  phase('deleted');
}));
