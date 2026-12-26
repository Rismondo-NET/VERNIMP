import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';

test('the Windows CA revocation list', () => runConsoleWalk('adcs-list', async ({ page, dev, capture }) => {
  const at = '2026-12-11T09:00:00Z';
  const states = ['expired', 'never_read', 'failing', 'no_address', 'waiting', 'current', 'off', 'no_certificate'];
  const profiles = states.map((state, i) => ({
    id: 'ca_' + i, name: 'Branch office ' + i, environment: 'lab', source: 'adcs-agent',
    adcs: { caConfig: 'ca.example.test\\Branch CA', template: 'Devices', agents: [{ name: 'Office' }], revocationList: { state } },
  }));
  const path = '/api/v1/ca-profiles/ca_0/adcs/revocation-list';
  const key = '12'.repeat(32);
  const base = 'http://ca.example.test/publications/Branch%20office%20certificate%20authority.crl';
  const source = { automatic: true, enabled: true, state: 'waiting', key, total: 21, listed: 0, unknown: 21, signer: '5c'.repeat(32),
    base, certificateAddress: base, nextRead: at, unknownSince: at, unread: ['ldap:///CN=Branch%20office,CN=CDP?certificateRevocationList'] };
  const certificates = Array.from({ length: 20 }, (_, i) => ({
    name: i === 1 ? 'distribution-centre-long-name-for-the-certificate-of-a-shared-device.example.test' : 'Computer ' + (i + 1),
    serial: 'ab'.repeat(14) + i, state: i ? 'not_listed' : 'proven', held: !i, since: '2026-12-11T08:30:00Z',
  }));
  const last = { ...source, state: 'current', unknownSince: undefined, listed: 1, unknown: 0, number: '407', baseNumber: '407', digest: '77'.repeat(32), read: at, published: '2026-12-11T08:30:00Z',
    delta: base.replace('.crl', '+.crl'), nextRead: '2026-12-11T10:00:00Z', nextUpdate: '2026-12-12T08:30:00Z', certificates, more: true };
  const state = {
    health: { status: 'ok', bootstrapRequired: false }, 'console/names': { names: [] }, 'setup-guide': { finished: true },
    session: { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at },
    updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] },
    'ca-catalogue': { entries: [] }, 'ca-profiles': { caProfiles: profiles }, jobs: { jobs: [] },
  };
  const answer = { body: source };
  const saved = { code: 204, text: '' };
  const uploaded = { body: { key, number: '408', nextUpdate: last.nextUpdate } };
  await page.rules([
    { match: (url, m) => m === 'GET' && new URL(url).pathname === path, fulfill: answer },
    { match: (url, m) => m === 'PUT' && new URL(url).pathname === path, fulfill: saved },
    { match: (url, m) => m === 'POST' && new URL(url).pathname === path + '/file', fulfill: uploaded },
    ...Object.entries(state).map(([route, body]) => ({ match: (url, m) => m === 'GET' && new URL(url).pathname === '/api/v1/' + route, fulfill: { body } })),
    { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { body: {} } },
  ]);
  const view = () => page.text('[data-list-view]');
  const seen = async (s) => {
    await page.wait(`document.querySelector('[data-list-view]')?.innerText.includes(${JSON.stringify(s)}) || !!document.querySelector('[data-list-view] .notice[role=alert]')`, s);
    assert.ok((await view()).includes(s), s + '\n' + await view());
  };
  const reload = async (body, words) => {
    answer.body = body;
    await page.click('[data-list-view] [data-refresh]');
    await seen(words);
  };
  const pictures = async (name, target = '') => {
    for (const width of capture ? [1920, 1280, 390] : [1280, 390]) {
      await page.size(width, width === 390 ? 844 : 900);
      await page.eval(target ? `document.querySelector(${JSON.stringify(target)}).scrollIntoView({ block: "center" })` : 'document.querySelector("#modal").scrollTop = 0');
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth && (!document.querySelector("#modal").open || document.querySelector("#modal").scrollWidth <= document.querySelector("#modal").clientWidth + 1)'), name + width);
      if (capture) for (const scheme of ['light', 'dark']) {
        await page.scheme(scheme);
        await page.shot(`CRL-OBSERVE-${name}-${scheme}-${width}`, { viewport: true });
      }
    }
  };
  const focused = (selector) => page.wait(`document.activeElement?.matches(${JSON.stringify(selector)})`, 'focus on ' + selector);
  const bodies = (method, end = '') => page.requests.filter((r) => r.method === method && new URL(r.url).pathname === path + end).map((r) => JSON.parse(r.body));
  const files = (selector, ...contents) => page.eval(`(() => { const t = new DataTransfer(); for (const [name, text] of ${JSON.stringify(contents)}) t.items.add(new File([text], name));
    const input = document.querySelector(${JSON.stringify(selector)}); input.files = t.files; input.dispatchEvent(new Event('change', { bubbles: true })); })()`);

  await page.goto(dev.info.url + '/#settings/ca');
  const menu = '[popovertarget="ca-actions-ca_0"]';
  await page.wait(`!!document.querySelector('${menu}')`, 'the first CA');
  const rows = await page.text('main');
  for (const words of ['Revocation list expired', 'Revocation list never read', 'Revocation list check failed', 'Revocation list has no address', 'Revocation list not checked yet', 'Revocation list current', 'Revocation list checks are off'])
    assert.equal(rows.split(words).length, 2, words);
  await pictures('row', '#ca-actions-ca_0');
  await page.click(menu);
  await page.click('#ca-actions-ca_0 [data-action="adcs-list"]');
  await seen('Waiting for the first check');
  assert.ok((await view()).includes(base) && (await view()).includes('Address in the certificate'));
  await pictures('waiting');

  // Healthy: state, source, last check, validity and count without opening anything.
  await reload(last, 'Current');
  for (const words of ['Address in the certificate', base, 'Last successful check', 'Valid until', '1 of 21 certificates on the list', 'On hold', 'Not on the list of', 'Check now', 'Use own address…', 'Upload a list…', 'Turn off checks'])
    assert.ok((await view()).includes(words), words);
  assert.ok(await page.eval('!document.querySelector("[data-addresses]").open'), 'details stay closed');
  assert.ok(await page.eval('!document.querySelector("[data-list-view]").hasAttribute("aria-live") && !document.querySelector("[data-announcement]").textContent.includes("Computer")'));
  await focused('[data-refresh]');
  await pictures('current');
  await page.click('[data-addresses] summary');
  for (const words of [source.signer, source.unread[0], last.delta, last.digest]) assert.ok((await view()).includes(words), words);
  await page.click('[data-addresses] summary');

  answer.body = { ...last, more: undefined, certificates: [{ name: 'Computer 21', serial: 'ab22', state: 'unknown' }] };
  await page.click('[data-list-view] [data-page="20"]');
  await seen('Computer 21');
  await focused('[data-count]');
  assert.ok(page.requests.some((r) => r.url.includes(path + '?offset=20')));
  answer.body = last;
  await page.click('[data-list-view] [data-page="0"]');
  await seen('Computer 5');

  // The states that must not look alike.
  const fault = 'Full list: HTTP 404. Check the file path and read permissions on the publication server.';
  await reload({ ...last, state: 'failing', problem: fault, failedSince: at }, 'Last check failed');
  await seen('The last list still counts until');
  await seen('HTTP 404');
  await pictures('failing');
  await reload({ ...last, state: 'expired', unknownSince: '2026-12-10T08:30:00Z', nextUpdate: '2026-12-10T08:30:00Z', listed: 0, unknown: 21, certificates: [{ name: 'Computer 1', serial: 'ab1', state: 'unknown' }], more: false }, 'Expired');
  await seen('Was valid until');
  await seen('Ask the CA administrator to publish a current list');
  await pictures('expired');
  await reload({ ...source, state: 'never_read', problem: 'Full list: this server may not connect to it. Allow its network under Settings, Device addresses.', nextRead: last.nextRead }, 'Never read');
  await seen('Device addresses');
  await pictures('never-read');
  await reload({ ...source, state: 'no_address', base: undefined, certificateAddress: undefined, nextRead: undefined }, 'No address to read');
  await seen('Enter your own address, or upload the list as a file.');
  assert.ok(!(await view()).includes('Check now'));
  await pictures('no-address');
  await reload({ automatic: true, enabled: true, state: 'no_certificate', total: 0, listed: 0, unknown: 0, problem: 'Issue a certificate with this CA to see where it publishes its lists.' }, 'Waiting for a certificate');
  assert.ok(!(await view()).includes('Upload a list…'));
  await pictures('no-certificate');

  // A delta on another server waits for a decision. The full list counts.
  await reload({ ...last, delta: 'http://other.example.test/changes.crl', needsReview: true, review: 'both', deltaMissing: true }, 'on another server');
  await pictures('delta', '[data-review]');
  answer.body = last;
  await page.click('[data-review]');
  await seen('Current');
  await page.wait('!document.querySelector("[data-review]")', 'the delta address is used');
  await focused('[data-read]');

  // Own address: refused beside the field, then saved.
  await page.click('[data-open="address"]');
  await focused('#adcs-list-address');
  assert.equal(await page.eval('document.querySelector("#adcs-list-address").value'), base);
  await page.key('Escape', 27);
  await focused('[data-open="address"]');
  assert.ok(await page.eval('document.querySelector("#modal").open'), 'Escape closes only the form');
  await page.click('[data-open="address"]');
  await page.eval('document.querySelector("#adcs-list-address").value = "http://192.0.2.7/ca.crl"');
  Object.assign(saved, { code: 400, text: undefined, body: { error: 'invalid request: This server may not connect to 192.0.2.7. Allow its network under Settings, Device addresses, then save again.' } });
  await page.click('[data-form="address"] [type="submit"]');
  await page.wait('document.querySelector("#adcs-list-address-error")?.textContent.startsWith("This server may not connect")', 'the refusal');
  await focused('#adcs-list-address');
  assert.equal(await page.eval('document.querySelector("#adcs-list-address").value'), 'http://192.0.2.7/ca.crl');
  await pictures('address', '[data-form]');
  Object.assign(saved, { code: 204, text: '', body: undefined });
  const own = 'http://mirror.example.test/ca.crl';
  await page.eval(`document.querySelector("#adcs-list-address").value = ${JSON.stringify(own)}`);
  answer.body = { ...last, address: own, base: own };
  await page.click('[data-form="address"] [type="submit"]');
  await seen('Own address');
  await seen(own);
  await pictures('own');
  answer.body = last;
  await page.click('[data-certificate-address]');
  await page.wait('!document.querySelector("[data-certificate-address]")', 'back to the certificate');
  await focused('[data-open="address"]');

  // Upload: nothing chosen, a wrong delta, an older list, then done.
  await page.click('[data-open="upload"]');
  await page.click('[data-form="upload"] [type="submit"]');
  await page.wait('document.querySelector("#adcs-list-full-error")?.textContent === "Choose the full list of the CA."', 'the missing file');
  await files('#adcs-list-full', ['ca.crl', 'full']);
  await files('#adcs-list-delta', ['ca+.crl', 'delta']);
  Object.assign(uploaded, { code: 400, body: { error: 'the delta list needs a newer full list', file: 'delta' } });
  await page.click('[data-form="upload"] [type="submit"]');
  await page.wait('document.querySelector("#adcs-list-delta-error")?.textContent === "The delta list needs a newer full list."', 'the wrong delta');
  await focused('#adcs-list-delta');
  await pictures('upload', '[data-form]');
  Object.assign(uploaded, { code: 409, body: { error: 'the list is older than the saved one', review: 'exact', lower: [{ kind: 'base', number: '405', digest: '43'.repeat(32) }] } });
  await page.click('[data-form="upload"] [type="submit"]');
  await page.wait('!!document.querySelector("[data-use-lower]")', 'the older list');
  await focused('[data-use-lower]');
  await pictures('upload-older', '[data-form]');
  Object.assign(uploaded, { code: 200, body: { key, number: '405', nextUpdate: last.nextUpdate } });
  answer.body = { ...last, uploaded: true, number: '405', problem: 'The address still has full list 404. The uploaded full list 405 is newer. Copy the current file from the CA to the address.', failedSince: at };
  await page.click('[data-use-lower]');
  await seen('Uploaded file');
  await seen('The uploaded full list 405 is newer.');
  assert.match(await page.eval('document.querySelector("[data-announcement]").textContent'), /^List uploaded\./);
  await pictures('uploaded');
  const sent = { full: Buffer.from('full').toString('base64'), delta: Buffer.from('delta').toString('base64') };
  assert.deepEqual(bodies('POST', '/file'), [sent, sent, { ...sent, acceptLower: 'exact' }]);

  await reload({ ...last, state: 'failing', problem: 'The full list number went backwards.', failedSince: at,
    lower: { previous: '407', number: '405', kind: 'base', digest: '43'.repeat(32), review: 'exact-publication' } }, 'Accept the lower number…');
  await page.click('[data-lower] summary');
  await seen('Accept list 405');
  await pictures('lower', '[data-lower]');
  await page.click('[data-cancel]');
  assert.ok(await page.eval('!document.querySelector("[data-lower]").open && document.activeElement.matches("[data-lower] summary")'));
  await page.click('[data-lower] summary');
  answer.body = { ...last, number: '405', baseNumber: '405', total: 2, unknown: 1, more: false, certificates: [{ ...certificates[0], key }, { name: 'Computer 2', state: 'unknown', serial: 'a22' }],
    otherSources: [{ ...source, key: '22'.repeat(32), state: 'off', enabled: false, keyOff: true, nextRead: undefined }] };
  await page.click('[data-accept]');
  await seen('CA key 222222222222');
  await seen('1 of 2 certificates on the list · 1 unknown');
  await pictures('keys');
  await page.click('[data-key-on]');
  await page.wait('!document.querySelector("[data-list-view]").hasAttribute("aria-busy")', 'the key is on');
  answer.body = { ...last, automatic: false, enabled: false, state: 'off', nextRead: undefined };
  await page.click('[data-switch]');
  await seen('Turn on checks');
  await seen('The last results count until the list expires.');
  assert.ok((await view()).includes('Upload a list…'));
  await focused('[data-switch]');
  await pictures('off');
  assert.deepEqual(bodies('PUT'), [{ key, review: 'both' }, { key, address: 'http://192.0.2.7/ca.crl' }, { key, address: own }, { key, address: '' },
    { key, acceptLower: 'exact-publication' }, { key: '22'.repeat(32), enabled: true }, { enabled: false }]);
  await page.key('Escape', 27);
  await page.wait('!document.querySelector("#modal").open', 'back to the CA page');
}));
