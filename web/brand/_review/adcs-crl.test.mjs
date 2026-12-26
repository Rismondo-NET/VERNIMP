import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';

test('reviewing the Windows CA revocation list', () => runConsoleWalk('adcs-list', async ({ page, dev, capture }) => {
  const at = '2026-12-11T09:00:00Z';
  const profiles = Array.from({ length: 32 }, (_, i) => ({
    id: 'ca_' + i, name: 'Branch office ' + String(i).padStart(2, '0') + ' · Device enrollment',
    environment: 'lab', source: 'adcs-agent',
    adcs: { caConfig: 'ca.example.test\\Branch CA', template: 'Devices', agents: [{ name: 'Office' }] },
  }));
  const path = '/api/v1/ca-profiles/ca_0/adcs/revocation-list';
  const source = { enabled: false, key: '12'.repeat(32), review: 'base-only', total: 21, listed: 0, signer: '5c'.repeat(32),
    base: 'http://ca.example.test/publications/Branch%20office%20certificate%20authority.crl',
    unread: ['ldap:///CN=Branch%20office,CN=CDP?certificateRevocationList'] };
  const last = { ...source, enabled: true, review: 'both', listed: 1, number: '407', baseNumber: '407',
    delta: 'http://ca.example.test/publications/Branch%20office%20certificate%20authority+.crl', read: at, published: '2026-12-11T08:30:00Z',
    nextRead: '2026-12-11T10:00:00Z', nextUpdate: '2026-12-12T08:30:00Z' };
  const state = {
    health: { status: 'ok', bootstrapRequired: false }, 'console/names': { names: [] }, 'setup-guide': { finished: true },
    session: { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at },
    updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] },
    'ca-catalogue': { entries: [] }, 'ca-profiles': { caProfiles: profiles }, jobs: { jobs: [] },
  };
  const answer = { body: source };
  await page.rules([
    { match: (url, m) => m === 'GET' && new URL(url).pathname === path, fulfill: answer },
    { match: (url, m) => m === 'PUT' && new URL(url).pathname === path, fulfill: { code: 204, text: '' } },
    ...Object.entries(state).map(([route, body]) => ({ match: (url, m) => m === 'GET' && new URL(url).pathname === '/api/v1/' + route, fulfill: { body } })),
    { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { body: {} } },
  ]);
  const seen = async (s) => {
    await page.wait(`document.querySelector('[data-list-view]')?.innerText.includes(${JSON.stringify(s)}) || !!document.querySelector('[data-list-view] [role=alert]')`, s);
    assert.ok((await page.text('[data-list-view]')).includes(s), await page.text('[data-list-view]'));
  };
  const pictures = async (name) => {
    for (const width of capture ? [1920, 1280, 390] : [1280, 390]) {
      await page.size(width, width === 390 ? 844 : 900);
      if (name === 'lower') await page.eval('document.querySelector("[data-lower]").scrollIntoView({ block: "center" })');
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth && document.querySelector("#modal").scrollWidth <= document.querySelector("#modal").clientWidth + 1'), name + width);
      if (capture) for (const scheme of ['light', 'dark']) {
        await page.scheme(scheme);
        await page.shot(`SPRINT-CA-CRL-${name}-${scheme}-${width}`, { viewport: true });
      }
    }
  };
  await page.goto(dev.info.url + '/#settings/ca');
  const menu = '[popovertarget="ca-actions-ca_0"]';
  await page.wait(`!!document.querySelector('${menu}')`, 'the first CA');
  await page.click(menu);
  await page.click('#ca-actions-ca_0 [data-action="adcs-list"]');
  await seen('Not read yet');
  const first = await page.text('[data-list-view]');
  for (const value of [source.signer, source.base, source.unread[0]]) assert.ok(first.includes(value));
  assert.ok(!first.includes(last.delta));
  await pictures('review');
  answer.body = { ...source, enabled: true, nextRead: at, unknownSince: at };
  await page.eval('document.querySelector("[data-on]").focus()');
  await page.key('Enter', 13, '\r');
  await seen('Waiting for the first read');
  const certificates = Array.from({ length: 20 }, (_, i) => ({
    name: i === 1 ? 'distribution-centre-long-name-for-the-certificate-of-a-shared-device.example.test' : 'Computer ' + (i + 1),
    serial: 'ab'.repeat(14) + i, state: i ? 'not_listed' : 'proven', held: !i, since: last.published,
  }));
  answer.body = { ...last, certificates, more: true, delta: undefined, review: source.review, deltaMissing: true };
  await page.click('[data-list-view] [data-refresh]');
  await seen('Only the full list counts.');
  await seen('delta list that is not read yet.');
  await seen('Read now');
  assert.doesNotMatch(await page.text('[data-list-view]'), /Use these addresses|could not be read|Last read failed/);
  await pictures('ldap');
  answer.body = { ...last, certificates, more: true, needsReview: true, deltaMissing: true };
  await page.click('[data-list-view] [data-refresh]');
  await seen(last.delta);
  await seen('delta list that is not read yet.');
  assert.doesNotMatch(await page.text('[data-list-view]'), /could not be read|Last read failed/);
  await seen('Use these addresses');
  assert.ok(await page.eval('document.activeElement.hasAttribute("data-refresh")'));
  await pictures('delta');
  answer.body = { ...last, listed: 4, certificates: certificates.map((c, i) => i < 4 ? { ...c, state: 'proven' } : c), more: true };
  await page.click('[data-list-view] [data-on]');
  await seen('Read now');
  await seen('4 of 21 on the list');
  await seen('Computer 4');
  const results = await page.text('[data-list-view]');
  assert.ok(results.indexOf('Computer 4') < results.indexOf('List 407'));
  assert.ok(results.indexOf('List 407') < results.indexOf('Computer 5'));
  await seen('List valid until');
  assert.ok(await page.eval('!document.querySelector("[data-list-view]").hasAttribute("aria-live") && !document.querySelector("[data-announcement]").textContent.includes("Computer")'));
  await seen('On hold');
  await seen('Not on the list of');
  await pictures('read');
  answer.body = { ...last, certificates: [{ name: 'Computer 21', serial: 'ab22', state: 'unknown' }] };
  await page.click('[data-list-view] [data-page="20"]');
  await seen('Computer 21');
  assert.ok(await page.eval('document.activeElement.hasAttribute("data-count")'));
  assert.ok(page.requests.some((r) => r.url.includes(path + '?offset=20')));
  answer.body = { ...last, problem: 'Full list: HTTP 404. Check the file path and read permissions on the publication server.', failedSince: at, certificates, more: true };
  await page.click('[data-list-view] [data-page="0"]');
  await seen('HTTP 404');
  await seen('Last read failed since');
  await seen('On hold');
  await seen(last.base);
  await pictures('failed');
  answer.body = { ...last, problem: 'The full list number went backwards.', failedSince: at,
    lower: { previous: '407', number: '405', kind: 'base', digest: '43'.repeat(32), review: 'exact-publication' }, certificates: certificates.slice(0, 1) };
  await page.click('[data-read]');
  await seen('Accept the lower number…');
  await seen('The full list number went backwards.');
  assert.ok(await page.eval('document.activeElement.hasAttribute("data-read")'));
  await page.click('[data-lower] summary');
  await seen('Accept list 405');
  await pictures('lower');
  await page.click('[data-cancel]');
  assert.ok(await page.eval('!document.querySelector("[data-lower]").open && document.activeElement.matches("[data-lower] summary")'));
  await page.click('[data-lower] summary');
  answer.body = { ...last, number: '405', baseNumber: '405', total: 2, unknown: 1, certificates: [{ ...certificates[0], key: last.key },
    { name: 'Computer 2', state: 'unknown', serial: 'a22' }], otherSources: [{ ...source, key: '22'.repeat(32) }] };
  await page.click('[data-accept]');
  await seen('List 405');
  await seen('CA key 222222222222');
  await seen('1 of 2 on the list · 1 unknown');
  await pictures('keys');
  answer.body = source;
  await page.click('[data-list-view] [data-off]');
  await seen('Turn on checks');
  await page.wait('!document.querySelector("[data-off]")', 'switched off');
  assert.deepEqual(page.requests.filter((r) => r.method === 'PUT' && new URL(r.url).pathname === path).map((r) => JSON.parse(r.body)),
    [{ enabled: true, key: source.key, review: source.review },
      { enabled: true, key: last.key, review: last.review },
      { enabled: true, key: last.key, review: last.review, readNow: true },
      { enabled: true, key: last.key, review: last.review, acceptLower: 'exact-publication' },
      { enabled: false, key: last.key }]);
  await page.key('Escape', 27);
  await page.wait('!document.querySelector("#modal").open', 'back to the CA page');
}));
