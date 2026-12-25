// Changes the names of a certificate in a browser against the real loopback server, its CA, its DNS and its device
// double: one confirmation, delivered to the same systems, renewing as before. It counts what a person has to do.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { poll } from './browser.mjs';
import { runConsoleWalk } from './console-walk.mjs';

test('change a certificate', () => runConsoleWalk('change a certificate', async ({ page, dev, capture, phase }) => {
  const { info } = dev;
  const admin = { username: 'admin', password: randomUUID() };
  const client = dev.client();
  const must = async (method, path, body) => {
    const answer = await client.call(method, '/api/v1/' + path, body);
    assert.ok(answer.status < 300, `${path}: ${answer.status} ${answer.body?.error}`);
    return answer.body;
  };
  const approve = (body) => must('POST', 'approvals', { reason: 'test', password: admin.password, ...body });
  const name = (host) => `${host}.${info.zone}`;
  await must('POST', 'bootstrap', { ...admin, token: info.bootstrapToken });
  await must('POST', 'session', admin);
  const lab = { environment: 'lab', allowLoopback: true };
  const { id: caProfileId } = await must('POST', 'ca-profiles', { ...lab, name: 'Lab CA', ...info.ca });
  const { id: nextCA } = await must('POST', 'ca-profiles', { ...lab, name: 'Second lab CA', ...info.ca });
  const { id: dnsProfileId } = await must('POST', 'dns-profiles', { ...lab, name: 'Lab DNS', provider: info.dnsProviderId, zones: [info.zone],
    credential: { management_url: info.dns.managementUrl, dns_address: info.dns.dnsAddress } });
  const { id: cert } = await must('POST', 'certificates', { name: 'Customer portal', caProfileId, dnsProfileId, environment: 'production', names: [name('portal'), name('old')] });
  const { id: connectionProfileId } = await must('POST', 'connection-profiles', { ...lab, adapter: info.adapterType, name: 'Firewall', host: info.device.host,
    port: info.device.port, pins: [info.device.pin], token: info.device.token });
  const bindingIds = [];
  for (const [system, kind, port, sni] of [['Firewall Vienna', 'system.global/admin-server-cert', info.device.port, name('portal')],
    ['Sign-in portal', 'user.setting/auth-cert', info.device.authPort, name('old')]]) {
    const { id } = await must('POST', 'consumers', { environment: 'lab', name: system, adapter: info.adapterType, connectionProfileId });
    await approve({ kind: 'single_use', action: 'pair', objects: [{ type: 'certificate', id: cert }, { type: 'consumer', id }, { type: 'binding_place', id: `${kind} {}` }] });
    bindingIds.push((await must('POST', `consumers/${id}/bindings`, { certificateId: cert, kind, endpoints: [{ host: info.device.host, port, sni }] })).id);
  }
  await approve({ kind: 'single_use', action: 'issue', objects: [{ type: 'certificate', id: cert }] });
  const { scopeHash } = await must('POST', 'approvals/preview', { action: 'standing', certificateId: cert });
  await approve({ kind: 'standing', scopeHash, certificateId: cert, bindingIds, actions: ['renew', 'deliver'], expiresInMinutes: 0 });
  await must('POST', `certificates/${cert}/issue`);
  const until = (what, done) => poll(what, async () => {
    const c = await must('GET', 'certificates/' + cert);
    return done(c) && c;
  }, 60000);
  await until('first delivery', (c) => c.currentVersion === 1 && c.verifiedBindings === 2);
  phase('certificate in service');

  const seen = (expression, what, ms = 10000) => page.wait(expression, what, ms);
  let counts = { clicks: 0, typed: 0 };
  const click = async (selector) => { counts.clicks++; await page.click(selector); };
  const type = async (selector, value) => { counts.typed++; await page.fill(selector, value); };
  const looks = async (what) => {
    for (const width of [1920, 1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval(`document.documentElement.scrollWidth <= innerWidth && document.querySelector('#modal').scrollWidth <= Math.max(1, document.querySelector('#modal').clientWidth)`), `${what} fits at ${width}`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        await page.shot(`${what}-${scheme}-${width}`, { viewport: true });
      }
    }
    await page.size(1280, 900);
  };
  await page.size(1280, 900);
  await page.goto(info.url);
  await seen(`document.querySelector('#signin-username')`, 'the sign-in page');
  await page.fill('#signin-username', admin.username);
  await page.fill('#signin-password', admin.password);
  await page.click('#sign-in-submit');
  await seen(`!document.querySelector('#shell').hidden`, 'the shell');
  await page.eval(`location.hash = '#certificates/${cert}'`);
  const more = '[aria-label="More actions for Customer portal"]';
  await seen(`document.querySelector('[data-action=change-certificate]')`, 'the certificate');

  await click(more);
  await click('[data-action=change-certificate]');
  await seen(`document.querySelector('#change-certificate-names')`, 'the names');
  const form = '#change-certificate';
  const second = '[data-dns-name-row]:nth-of-type(3) [data-dns-name]';
  assert.equal(await page.eval(`document.querySelector('${second}').value`), name('old'));
  await page.fill(second, 'missing-dot');
  await page.click(`${form}-submit`);
  assert.match(await page.text(`${form}-names-error`), /not a DNS name/);
  assert.equal(page.requests.some((r) => r.url.endsWith('/change/review')), false);
  await looks('change-fields');
  await type(second, name('new'));
  await click(`${form}-submit`);
  const review = '#change-review';
  await seen(`document.querySelector('${review}')`, 'the review');
  const words = await page.text(review);
  assert.match(words, /Sign-in portal[^]*Firewall Vienna/);
  assert.match(words, new RegExp(`Still checked as ${name('old')}`));
  assert.match(words, /Later renewals use the new settings\. With your confirmation you approve this order and its delivery\. You also approve later renewals and their delivery to all these systems, without an end date\./);
  assert.equal(await page.text(`${review}-submit`), 'Issue and deliver to the same 2 systems');
  await looks('change-review');
  // Back keeps what was typed.
  await page.click(`${review}-cancel`);
  assert.match(await page.eval(`document.querySelector('${second}').value`), /new\./);
  await page.click(`${form}-submit`);
  await seen(`document.querySelector('${review}')`, 'the review again');
  // The sign-in confirms it: nothing is asked again.
  assert.match(await page.text(review), /Confirmed (\d+ \w+ \d{4}, \d\d:\d\d [^ ]+|\d\d:\d\d) when you signed in\./); // with the day and the zone once midnight has passed
  assert.equal(await page.exists(`${review}-ownPassword`), false);
  await click(`${review}-submit`);
  await seen(`!document.querySelector('#modal[open]')`, 'the order');
  assert.deepEqual(counts, { clicks: 4, typed: 1 }, 'the menu, the action, the review and the order; the names');
  phase('confirmed');
  const changed = await until('the changed certificate in service', (c) => c.currentVersion === 2 && c.places.every((p) => p.seen === 'right') && c.actions.forceRenew.allowed);
  phase('delivered');
  assert.deepEqual([changed.names, changed.pendingChange], [[name('portal'), name('new')], undefined]);
  const active = async () => (await must('GET', 'approvals')).approvals.filter((a) => a.kind === 'standing' && a.state === 'active').length;
  await poll('the approval that goes on', active, 60000);
  assert.equal(await active(), 1);
  phase('approval kept');
  assert.equal((await must('GET', 'certificates')).certificates.length, 1);

  // ---- another CA and key, the same dialog ----
  await page.goto(`${info.url}/?again#certificates/${cert}`);
  await seen(`document.querySelector('${more.replaceAll('"', '\\"')}')`, 'the certificate again');
  await page.click(more);
  await page.click('[data-action=change-certificate]');
  await seen(`document.querySelector('${form}-caProfileId')`, 'the dialog again');
  await page.answers();
  await page.fill(`${form}-caProfileId`, nextCA);
  await seen('window.answers.certificateTemplates', 'the templates of the other CA'); // they draw the fields again
  await page.fill(`${form}-keyPolicy`, 'ecdsa-p256');
  await page.click(`${form}-submit`);
  await seen(`document.querySelector('${review}')`, 'its review');
  assert.match(await page.text(review), /ECDSA P-256Now RSA 3072[^]*Second lab CANow Lab CA/);
  assert.doesNotMatch(await page.text(review), /names|Still checked|DNS providers|Template/);
  await looks('change-ca-review');
  await page.click('#close-modal');

  // ---- an approval that ends and covers one place, and one that is not back yet ----
  const said = async (extra, expected, what) => {
    const plan = { review: 'ab'.repeat(32), names: changed.names, issuer: 'Second lab CA', environment: 'production', production: true, renews: !!extra.approval, ...extra, places: [
      { bindingId: bindingIds[0], consumerId: 'one', consumer: 'Firewall Vienna', kind: 'system.global/admin-server-cert' },
      { bindingId: bindingIds[1], consumerId: 'two', consumer: 'Sign-in portal', kind: 'user.setting/auth-cert' }] };
    await page.rules([{ match: (url, method) => method === 'POST' && url.endsWith('/change/review'), fulfill: { body: plan } }]);
    await page.goto(`${info.url}/?${what}#certificates/${cert}`);
    await seen(`document.querySelector('${more.replaceAll('"', '\\"')}')`, 'the certificate');
    await page.click(more);
    await page.click('[data-action=change-certificate]');
    await seen(`document.querySelector('${second}')`, 'the dialog');
    await page.fill(second, name('other'));
    await page.click(`${form}-submit`);
    await seen(`document.querySelector('${review}')`, 'the review');
    assert.match(await page.text(review), expected);
    await looks(what);
  };
  await said({ approval: { actions: ['deliver', 'renew', 'retry'], bindingIds: [bindingIds[0]], expiresAt: '2027-01-22T09:00:00Z' } },
    /You also approve later renewals, retries and their delivery to Firewall Vienna \([^)]+\), until [^.]*2027[^.]*\./, 'change-approval-ends');
  await said({ approvalDue: true }, /still being carried over from the last change\. To keep it, go back and review again in a minute\./, 'change-approval-due');

  // ---- a change that stopped ----
  const names = [name('refused')];
  const job = { ...changed.latestIssueJob, state: 'needs_attention', canClose: true,
    cause: { code: 'ca_name_refused', severity: 'warning', summary: 'The CA refused a name of this certificate.', evidence: {} }, error: 'The CA refused a name.' };
  // The approval of later renewals is carried over after the delivery. Until then the next step is not the renewal.
  const { next } = await until('the next renewal', (c) => c.next?.kind === 'renew');
  const whole = await must('GET', `certificates/${cert}?include=destinations`);
  await page.rules([{ match: (url, method) => method === 'GET' && new URL(url).pathname.endsWith('/certificates/' + cert), fulfill: { body: { ...whole, latestIssueJob: job,
    status: { level: 'amber', code: 'act' }, trouble: { kind: 'change', code: 'ca_name_refused', title: 'The CA refused a name of this certificate' }, next,
    pendingChange: { jobId: job.id, state: job.state, names, caProfileId, dnsProfileIds: [dnsProfileId], keyPolicy: 'rsa-3072' } } } }]);
  await page.goto(`${info.url}/?stopped#certificates/${cert}`);
  await seen(`document.querySelector('#pending-change')`, 'the change that stopped');
  assert.match(await page.text('#pending-change'), new RegExp(`Names of the stopped change: ${names[0]}\\. The present certificate stays in use and renews as before\\.`));
  assert.ok(await page.exists('#pending-change [data-action=close-order]'));
  await looks('change-stopped');
  await page.click('.certificate-next [data-action=change-certificate]');
  await seen(`document.querySelector('${form}-names')?.value === ${JSON.stringify(names[0])}`, 'the names to correct');
  phase('stopped');
}));
