// Ways that used to end nowhere, in a browser against the real loopback server: the names of a team, two DNS providers
// for one zone, a setup that waits for an administrator, a place without a delivery, and a CA reissue without approvals.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

test('dead ends', () => runConsoleWalk('dead ends', async ({ page, dev, capture, phase }) => {
  const { info } = dev;
  const admin = { username: 'admin', password: randomUUID() }, member = { username: 'kim', password: randomUUID() };
  const client = dev.client();
  const must = async (method, path, body) => {
    const answer = await client.call(method, '/api/v1/' + path, body);
    assert.ok(answer.status < 300, `${method} ${path}: ${answer.status} ${JSON.stringify(answer.body)}`);
    return answer.body;
  };
  await must('POST', 'bootstrap', { ...admin, token: info.bootstrapToken });
  await must('POST', 'session', admin);
  const ca = await must('POST', 'ca-profiles', { name: 'Lab CA', directoryUrl: info.ca.directoryUrl, environment: 'lab', tlsRootsPem: info.ca.tlsRootsPem, issuerRootsPem: info.ca.issuerRootsPem, allowLoopback: true });
  const sub = 'sub.' + info.zone;
  const dns = (name, ...zones) => must('POST', 'dns-profiles', { name, provider: info.dnsProviderId, environment: 'lab', zones, allowLoopback: true,
    credential: { management_url: info.dns.managementUrl, dns_address: info.dns.dnsAddress } });
  const first = await dns('Lab DNS', info.zone);
  const second = await dns('Second DNS', info.zone, sub), child = await dns('Child DNS', sub);
  const system = await must('POST', 'connection-profiles', { name: 'Branch firewall', adapter: info.adapterType, host: info.device.host, port: info.device.port, environment: 'lab',
    pins: [info.device.pin], token: info.device.token, allowLoopback: true });
  const kim = await must('POST', 'users', { ...member, role: 'scoped', ownPassword: admin.password });

  const seen = (expression, what, ms = 15000) => page.wait(expression, what, ms);
  const main = () => page.text('main');
  const says = (selector, pattern, what, ms) => seen(`${pattern}.test(document.querySelector('${selector}')?.textContent.replace(/\\s+/g, ' '))`, what || String(pattern), ms);
  const looks = async (name, show) => {
    for (const width of [1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${name} fits at ${width}`);
      assert.deepEqual((await page.eval(SPACING)).tight, [], `${name} at ${width}: button spacing`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        if (show) await page.eval(`document.querySelector('${show}').scrollIntoView({ block: 'center' })`);
        await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
      }
    }
    await page.size(1280, 900);
  };
  const go = async (hash) => { await page.goto('about:blank'); await page.goto(`${info.url}/#${hash}`); };
  const signIn = async (who, hash) => {
    if (await page.eval(`!!window.Vernimp?.app?.session?.user`)) await page.eval(`Vernimp.api.call('signOut')`);
    await go(hash);
    await seen(`document.querySelector('#signin-username')`, 'the sign-in page');
    await page.fill('#signin-username', who.username);
    await page.fill('#signin-password', who.password);
    await page.click('#sign-in-submit');
    await seen(`!document.querySelector('#shell').hidden`, 'the shell');
    await page.eval(`location.hash = '#${hash}'`);
  };

  // ---- a team says which names it may use ----
  await page.size(1280, 900);
  await signIn(admin, 'settings/teams');
  await seen(`document.querySelector('[data-action=edit-team]')`, 'the teams');
  await page.click('[data-action=edit-team]');
  await page.fill('#team-policy-name', 'Engineering');
  await page.click(`input[name=caProfileIds][value="${ca.id}"]`);
  await page.click(`input[name=connectionProfileIds][value="${system.id}"]`);
  await page.click('#team-policy-submit');
  await says('#modal', '/Enter at least one, or tick that it gets no certificates/', 'the refusal of an empty list');
  await looks('team-empty', '#team-policy-allowedNamePatterns');
  await page.click('input[name=noNames]');
  await seen(`!document.querySelector('#team-policy-allowedNamePatterns').getClientRects().length`, 'no list for a team without names');
  await page.click('input[name=noNames]');
  await page.click(`input[name=dnsProfileIds][value="${first.id}"]`);
  await page.clickText(`Allow ${info.zone} and *.${info.zone}`, '#modal');
  assert.equal(await page.eval(`document.querySelector('#team-policy-allowedNamePatterns').value`), `${info.zone}\n*.${info.zone}`);
  await looks('team-names', '#team-policy-allowedNamePatterns');
  await page.click('#team-policy-submit');
  await says('main', '/Engineering/', 'the team');
  const [team] = (await must('GET', 'teams')).teams;
  assert.deepEqual(team.allowedNamePatterns, [`*.${info.zone}`, info.zone]);
  // A team that is meant to have no names is said to have none.
  await page.click('[data-action=edit-team]');
  await page.fill('#team-policy-name', 'Auditors');
  await page.click('input[name=noNames]');
  await page.click('#team-policy-submit');
  await says('main', '/None\\. It gets no certificates\\./', 'the team without names');
  await must('PUT', 'teams/' + team.id, { name: team.name, allowedNamePatterns: team.allowedNamePatterns, caProfileIds: team.caProfileIds, dnsProfileIds: team.dnsProfileIds, connectionProfileIds: team.connectionProfileIds,
    memberSources: [{ source: 'local', principal: kim.id || kim.user.id, access: 'manage' }] });
  phase('team');

  // ---- two DNS providers for one zone: one choice, and the review names it ----
  await go(`secure/system/${system.id}`);
  await seen(`document.querySelectorAll('[data-place]').length > 2`, 'the places');
  await page.click('[data-place]');
  await page.fill('#secure-name', 'fw.' + info.zone);
  await page.clickText('Add name', 'main');
  await seen(`document.querySelector('[data-dns]')`, 'the choice of a provider');
  assert.doesNotMatch(await main(), /[Aa]dd a DNS provider/);
  await looks('dns-choice', '[data-dns]');
  await page.clickText('Review', 'main');
  await says('main', '/Choose the DNS provider for the names\\./', 'the refusal without a choice');
  // A second zone keeps its own choice. Two that cannot be together say so, and both can still be changed.
  const choose = (zone, id) => page.eval(`(() => { const e = document.querySelector('[data-dns="${zone}"]'); e.value = '${id}'; e.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await page.fill('#secure-name', 'shop.' + sub);
  await page.clickText('Add name', 'main');
  await seen(`document.querySelectorAll('[data-dns]').length === 2`, 'a choice for each zone');
  await choose(sub, child.id);
  await seen(`document.querySelector('[data-dns="${sub}"]')?.value === '${child.id}' && !/Checking/.test(document.querySelector('#secure-certificate').textContent)`, 'the choice for the second zone');
  await choose(info.zone, second.id);
  await says('#secure-certificate', `/Cannot be validated: a certificate can use only one of .* for ${sub.replaceAll('.', '\\.')}\\./`, 'the conflict at the name');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('[data-dns]')].map((e) => e.value)`), [second.id, child.id], 'both choices stay');
  await looks('dns-conflict', '[data-dns]');
  await choose(info.zone, first.id);
  await says('#secure-certificate', '/Validated through Lab DNS.*Validated through Child DNS/', 'two that fit');
  await page.click(`[data-name="shop.${sub}"]`);
  await says('#secure-certificate', '/Validated through Lab DNS/');
  await page.clickText('Review', 'main');
  await seen(`document.querySelector('#secure-confirm')`, 'the review');
  assert.match(await main(), /Names validated through Lab DNS/);
  await looks('dns-review', '#secure-confirm');
  phase('dns providers');

  // ---- an authority that checks no DNS refuses a name: no advice to add a DNS provider ----
  const inner = { id: 'ca_inner', name: 'Company CA', environment: 'lab', needsDns: false };
  const refusal = 'Company CA does not allow this name. Choose another name or certificate authority';
  const real = await must('POST', 'system-setups/check', { connectionProfileId: system.id, plan: { places: [], names: ['fw.example.org'], caProfileId: ca.id, unattended: true } });
  await page.rules([{ match: (url, m) => m === 'POST' && new URL(url).pathname === '/api/v1/system-setups/check',
    fulfill: { body: { ...real, cas: [inner], caProfileId: inner.id, names: [{ name: 'fw.example.org', ok: false, reason: refusal }] } } }]);
  await go(`secure/system/${system.id}`);
  await seen(`document.querySelectorAll('[data-place]').length > 2`, 'the places');
  await page.click('[data-place]');
  await page.fill('#secure-name', 'fw.example.org');
  await page.clickText('Add name', 'main');
  await says('#secure-certificate', `/${refusal}\\./`, 'the refusal of the authority');
  await looks('ca-refuses-name', '#secure-name');
  await page.clickText('Review', 'main');
  await says('main', `/fw\\.example\\.org cannot be used\\. ${refusal}\\./`, 'the refusal at the review');
  assert.doesNotMatch(await main(), /DNS provider|validated/);
  await page.rules([]);
  phase('authority without DNS');

  // ---- a member hears at once which name is refused, and the wait reaches the administrator ----
  await signIn(member, `secure/system/${system.id}`);
  await seen(`document.querySelectorAll('[data-place]').length === 2`, 'the places for the member');
  await page.click('[data-place]');
  await page.fill('#secure-name', 'fw.example.org');
  await page.clickText('Add name', 'main');
  await says('#secure-certificate', '/Engineering may not use this name\\. An administrator can allow it in the settings of the team\\./', 'the refusal under the name');
  await looks('name-refused', '#secure-name');
  await page.click('[data-name="fw.example.org"]');
  await page.fill('#secure-name', 'branch.' + info.zone);
  await page.clickText('Add name', 'main');
  await says('#secure-certificate', '/Validated through Lab DNS/');
  await page.clickText('Review', 'main');
  await seen(`document.querySelector('#secure-confirm')`, 'the review of the member');
  await page.clickText('Start and wait for approval', 'main');
  await says('main', '/[Ww]ait/', 'the wait');
  const setup = (await must('GET', 'system-setups')).systemSetups.find((s) => s.needs === 'approval');
  assert.ok(setup, 'the setup waits');
  await signIn(admin, 'approvals');
  await says('main', new RegExp(`Needs you.*Branch firewall.*kim waits for an approval to install branch\\.${info.zone.replaceAll('.', '\\.')}.*Review and approve`), 'the wait on the page of the approvals');
  await looks('approvals-wait');
  phase('waiting setup');

  // ---- nothing was delivered: the place says so and leads back to its setup ----
  await fetch(info.controlUrl + '/faults', { method: 'PUT', body: JSON.stringify({ BindFails: true }) });
  await page.eval(`document.querySelector('a[href="#secure/${setup.id}"]').click()`);
  await seen(`document.querySelector('#secure-confirm button[type=submit]')`, 'the review for the administrator');
  if (await page.exists('#secure-password')) await page.fill('#secure-password', admin.password);
  await page.click('#secure-confirm button[type=submit]');
  await seen(`!document.querySelector('#secure-confirm')`, 'the approval');
  for (let n = 0; n < 60 && !(await must('GET', 'deployments')).deployments.length; n++) await new Promise((r) => setTimeout(r, 500));
  // The delivery under way can still hold the connection. The page then offers to read it again.
  for (let n = 0; n < 20; n++) {
    await go(`secure/system/${system.id}`);
    await seen(`/Not finished|could not be read/.test(document.querySelector('main')?.textContent)`, 'the places or a busy connection');
    if (/Not finished/.test(await main())) break;
    await new Promise((r) => setTimeout(r, 1000));
  }
  await says('main', '/Not finished.*branch.*was not delivered here yet.*Continue/', 'the place without a delivery');
  assert.doesNotMatch(await main(), /already renews/i);
  await looks('not-finished');
  assert.equal(await page.eval(`document.querySelector('main a.secure-row[href="#secure/${setup.id}"]') !== null`), true, 'it leads to the setup that stopped');
  await fetch(info.controlUrl + '/faults', { method: 'PUT', body: '{}' });
  phase('place without delivery');

  // ---- a CA reissue whose approvals ended ----
  const target = await must('POST', 'ca-profiles', { name: 'Next CA', directoryUrl: info.ca.directoryUrl, environment: 'lab', tlsRootsPem: info.ca.tlsRootsPem, issuerRootsPem: info.ca.issuerRootsPem, allowLoopback: true });
  const old = await must('POST', 'ca-profiles', { name: 'Old CA', directoryUrl: info.ca.directoryUrl, environment: 'lab', tlsRootsPem: info.ca.tlsRootsPem, issuerRootsPem: info.ca.issuerRootsPem, allowLoopback: true });
  const certs = [], names = new Map();
  for (const name of ['shop', 'mail', 'intranet', 'wiki', 'portal', 'files', 'print']) {
    const { id } = await must('POST', 'certificates', { name: `${name}.${info.zone}`, names: [`${name}.${info.zone}`], caProfileId: old.id, dnsProfileId: first.id, environment: 'production', keyPolicy: 'ecdsa-p256' });
    await must('POST', 'approvals', { kind: 'single_use', action: 'issue', objects: [{ type: 'certificate', id }], password: admin.password });
    await must('POST', `certificates/${id}/issue`);
    certs.push(id);
    names.set(id, `${name}.${info.zone}`);
  }
  for (let n = 0; n < 240 && (await must('GET', 'certificates')).certificates.filter((c) => certs.includes(c.id) && c.notAfter).length < certs.length; n++) await new Promise((r) => setTimeout(r, 500));
  phase('certificates of the old CA');
  const path = `ca-profiles/${old.id}/reissue`;
  // The last order can still be finishing. VERNIMP then refuses the older review, so this reads it again.
  let reissue;
  for (let n = 0; !reissue; n++) {
    const review = await must('POST', path + '/review', { targetCaProfileId: target.id });
    const answer = await client.call('POST', '/api/v1/' + path, { targetCaProfileId: target.id, certificates: review.items.map((i) => ({ certificateId: i.certificateId, review: i.review })), ownPassword: admin.password });
    if (answer.status === 409 && n < 60) { await new Promise((r) => setTimeout(r, 500)); continue; }
    assert.ok(answer.status < 300, `reissue: ${answer.status} ${JSON.stringify(answer.body)}`);
    reissue = answer.body.reissue;
  }
  await must('POST', `ca-reissues/${reissue.id}/state`, { state: 'paused' });
  const left = (await must('GET', path)).reissue.items.filter((i) => i.state === 'waiting');
  assert.ok(left.length >= 3, `${left.length} still wait`);
  for (const a of (await must('GET', 'approvals')).approvals.filter((a) => a.action === 'reissue_deliver' && a.state === 'active' && a.certificateId !== left[0].certificateId)) {
    assert.equal(a.expiresAt, null, 'it holds until its order');
    await must('POST', `approvals/${a.id}/revoke`, { typedName: names.get(a.certificateId) });
  }
  await must('PUT', `certificates/${left[0].certificateId}/paused`, { paused: true });
  await must('POST', `ca-reissues/${reissue.id}/state`, { state: 'running' });
  await go(`settings/ca/reissue/${old.id}`);
  await says('main', `/Needs you.*${left.length} need you/`, 'the reissue that waits');
  await says('main', '/are paused\\. Resume them first\\..*Open the certificate/', 'the paused certificate', 20000);
  const n = left.length - 1;
  await looks('reissue-waits');
  await page.clickText(`Approve the remaining ${n}…`, 'main');
  await says('#modal', `/Approve the remaining ${n} certificates\\?.*order from Next CA/`, 'the confirmation');
  await looks('reissue-approve');
  assert.equal(await page.exists('#modal input[type=password]'), false, 'the sign-in counts');
  await page.clickText('Approve', '#modal');
  await seen(`!document.querySelector('#modal').open`, 'the approval');
  await says('main', `/${7 - 1} of 7/`, 'the others are replaced', 60000);
  await go('alerts');
  await says('main', '/The replacement of the certificates of Old CA waits for an administrator\\. 1 certificate cannot be ordered at the moment/', 'its one alert');
  await page.clickText('Open replacement', 'main');
  await says('main', '/Replacement of the certificates of Old CA|Replace certificates of Old CA/', 'the page of the reissue');
  await go('alerts');
  await looks('reissue-alert');
  await must('PUT', `certificates/${left[0].certificateId}/paused`, { paused: false });
  await go(`settings/ca/reissue/${old.id}`);
  await says('main', '/The last replacement started/', 'the end', 30000);
  await page.clickText('Open the last replacement', 'main');
  await says('main', '/All replaced.*7 of 7 replaced/', 'its result');
  assert.deepEqual((await must('GET', 'alerts')).alerts.filter((a) => a.condition === 'ca_reissue_waits' && a.state === 'open'), []);
}));
