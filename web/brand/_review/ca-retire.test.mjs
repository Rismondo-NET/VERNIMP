// Retiring a VERNIMP CA: what still needs it, the question, and what the retired CA shows, against the real loopback server.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';

// Requests for example.test names. Their keys were never kept.
const requests = {
  door: 'MIIBBzCBrQIBADAcMRowGAYDVQQDExFkb29yLmV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNQG70jJNUlpGpHCcM5ivJGu/vh5tYeglRTjhnj3B7ofChy1tIQtpdi4uoavB2EenAUcdWHTs4lwnKWku+a8W3OgLzAtBgkqhkiG9w0BCQ4xIDAeMBwGA1UdEQQVMBOCEWRvb3IuZXhhbXBsZS50ZXN0MAoGCCqGSM49BAMCA0kAMEYCIQDmL1CXFADtfsBgVX9qLJs+o0hncNRdwDWhy2Yo6crJKgIhAO2QYoBiDDQmo9L4D6kvhjGTi/1FEaO9lEzkztZF5U9s',
  gate: 'MIIBBzCBrQIBADAcMRowGAYDVQQDExFnYXRlLmV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABGyCvmKJ+2dR5COUNDcD8OI6oRDqlaAH50cjlfhcP630fRgOe2CCl9E6ouU9j2/qiOPu2aoH86OQPoptdU/aO/+gLzAtBgkqhkiG9w0BCQ4xIDAeMBwGA1UdEQQVMBOCEWdhdGUuZXhhbXBsZS50ZXN0MAoGCCqGSM49BAMCA0kAMEYCIQDCDSMvyN7FQXOWEjY2+H9qrCn3SdpA5Oah+JCj6F7vJwIhAKSY9NuWNhUfK9oF7Y+49dxxNgO3Tir3YcA4QseZJJtH',
};
const pem = (body) => `-----BEGIN CERTIFICATE REQUEST-----\n${body.match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE REQUEST-----\n`;

test('a VERNIMP CA is retired', () => runConsoleWalk('ca retire', async ({ page, dev, capture, phase }) => {
  const { info } = dev, client = dev.client();
  const admin = { username: 'admin', password: randomUUID() }, viewer = { username: 'kim', password: randomUUID() };
  const must = async (method, path, body) => {
    const answer = await client.call(method, '/api/v1/' + path, body);
    assert.ok(answer.status < 300, `${method} ${path}: ${answer.status} ${JSON.stringify(answer.body)}`);
    return answer.body;
  };
  await must('POST', 'bootstrap', { ...admin, token: info.bootstrapToken });
  await must('POST', 'session', admin);
  await must('POST', 'users', { ...viewer, role: 'viewer', ownPassword: admin.password });
  const root = async (name, environment) => (await must('POST', 'issuing-cas', { name, environment })).id;
  const approve = (action, objects) => must('POST', 'approvals', { kind: 'single_use', action, objects, password: admin.password });

  // A lab CA that is still in use, and a production CA that only has certificates on devices.
  const devices = await root('Example Devices CA', 'lab'), servers = await root('Example Servers CA', 'production');
  await must('POST', `issuing-cas/${devices}/activate`);
  const { fingerprint } = await must('POST', `issuing-cas/${servers}/prepare-activation`, {});
  const { named } = await must('POST', 'approvals/preview', { action: 'ca_activate', caProfileId: servers, caFingerprint: fingerprint });
  await approve('ca_activate', named);
  await must('POST', `issuing-cas/${servers}/activate`, { fingerprint });
  const onDevice = {};
  for (const [name, request] of Object.entries(requests)) {
    const { certificateId } = await must('POST', 'csr-requests', { caId: servers, pem: pem(request), validityDays: 30 });
    await approve('issue', [{ type: 'certificate', id: certificateId }]);
    await must('POST', `csr-requests/${certificateId}/sign`);
    onDevice[name] = certificateId;
  }
  // One more that nobody signs.
  const draft = (await must('POST', 'csr-requests', { caId: servers, pem: pem(requests.door), validityDays: 30 })).certificateId;
  for (const name of ['Intranet', 'Wiki']) {
    await must('POST', 'certificates', { name, names: [`${name.toLowerCase()}.example.test`], environment: 'lab', keyPolicy: 'ecdsa-p256', caProfileId: devices });
  }
  const acme = await must('POST', 'acme-profiles', { name: 'Linux servers', caId: devices, identifiers: ['web.example.test'], keyTypes: ['ecdsa-p256'], challenges: ['dns-01'],
    validityDays: 30, accountOrdersPerHour: 10, profileOrdersPerHour: 20, accountFailuresPerHour: 5, profileFailuresPerHour: 10 });
  await must('POST', `acme-profiles/${acme.id}/eab`, { label: 'web01' });
  await must('POST', 'teams', { name: 'Facilities', allowedNamePatterns: ['*.example.test'], caProfileIds: [devices], dnsProfileIds: [], memberSources: [] });
  await must('POST', `issuing-cas/${servers}/prepare-activation`, { expectedGeneration: 1 });

  const seen = (expression, what) => page.wait(expression, what);
  const focused = () => page.eval(`document.activeElement.id || document.activeElement.textContent.trim()`);
  const dialog = () => page.text('#modal-body');
  const isOpen = `document.querySelector('#modal[open] #modal-title')`;
  const closed = `!document.querySelector('#modal').open`;
  const looks = async (name, viewport = true) => {
    for (const width of [1920, 1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${name} fits at ${width}`);
      assert.ok(await page.eval(`(() => { const m = document.querySelector('#modal[open]'); if (!m) return true;
        const box = m.getBoundingClientRect(); return m.scrollWidth <= m.clientWidth && box.left >= 0 && box.right <= innerWidth &&
          [...m.querySelectorAll('.dialog-footer :is(button, a)')].every((b) => { const r = b.getBoundingClientRect(); return r.left >= box.left && r.right <= box.right && r.height >= 28; }); })()`), `the dialog of ${name} fits at ${width}`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        await page.shot(`${name}-${scheme}-${width}`, { viewport });
      }
    }
    await page.size(1280, 900);
  };
  const signIn = async (who, hash) => {
    if (await page.eval(`!!window.Vernimp?.app?.session?.user`)) await page.eval(`Vernimp.api.call('signOut')`);
    await page.goto('about:blank');
    await page.goto(info.url + '/' + hash);
    await seen(`document.querySelector('#signin-username')`, 'the sign-in page');
    await page.fill('#signin-username', who.username);
    await page.fill('#signin-password', who.password);
    await page.click('#sign-in-submit');
    await seen(`!document.querySelector('#shell').hidden`, 'the shell');
  };
  const show = async (id) => {
    await page.eval(`location.hash = '#settings/ca/vernimp/${id}'`);
    await seen(`Vernimp.current.name === 'issuing-ca' && Vernimp.current.data?.ca.id === '${id}'`, 'the page of the CA');
  };
  const entries = (menu) => page.eval(`[...document.querySelectorAll('[id="${menu}"] :is(button, a)')].map((e) => e.textContent.trim())`);
  const enter = () => page.key('Enter', 13, '\r');
  /** Opens the menu and chooses an entry, with the keyboard only. */
  const byKeyboard = async (menu, label) => {
    await page.eval(`document.querySelector('[popovertarget="${menu}"]').focus()`);
    await enter();
    await seen(`document.querySelector('[id="${menu}"]:popover-open')`, 'the menu');
    for (let i = 0; i < 9 && await focused() !== label; i++) await page.key('Tab', 9);
    assert.equal(await focused(), label);
    await enter();
    await seen(isOpen, 'the dialog');
  };
  /** The password is asked only when the last confirmation is too old. */
  const confirm = async () => {
    if (await page.eval(`!!document.querySelector('#approval-password')`)) await page.fill('#approval-password', admin.password);
    await page.click('#action-submit');
  };
  phase('seed');

  // Everything that holds the CA is there at once, each with its link and what to do.
  const work = [{ need: 'job', id: 'job_1', name: 'Mail' }, { need: 'job', id: 'job_2', name: 'Shop' }, { need: 'request', id: 'req_0123456789abcdef01234567', name: 'Kiosk' }, { need: 'rule', name: 'kiosk.example.test' }];
  const request = { id: work[2].id, name: 'Kiosk', names: ['kiosk.example.test'], type: 'new_certificate', state: 'submitted', environment: 'lab', production: false, teamId: 'team', requesterName: 'kim', reason: '', caProfileId: devices, createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z' };
  await page.rules([{ match: (url) => url.endsWith(`/ca-profiles/${devices}/retirement`), rewrite: (found) => ({ ...found, issuing: { ...found.issuing, holds: [...found.issuing.holds, ...work] } }) },
    { match: (url) => url.endsWith('/requests/' + request.id), fulfill: { body: request } }]);
  await signIn(admin, '#settings/ca');
  await page.eval(`location.hash = '#settings/ca'`);
  await seen(`document.querySelector('[popovertarget="ca-actions-${devices}"]')`, 'the list');
  assert.equal((await entries(`ca-actions-${devices}`)).at(-1), 'Retire…');
  await byKeyboard(`ca-actions-${devices}`, 'Retire…');
  assert.match(await dialog(), /Example Devices CA is still in use\s*Move or end these first\. Then you can retire the CA\..*Intranet.*Change certificate….*Wiki.*Linux servers.*revoke its credentials.*Facilities.*Remove the CA from it/s);
  assert.equal(await focused(), 'modal-title');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#modal .retire-needs a')].slice(2).map((a) => a.getAttribute('href'))`), [`#settings/acme/${acme.id}`, '#settings/teams', '#jobs/job_1', '#jobs/job_2', `#requests?request=${request.id}`]);
  assert.match(await dialog(), /kiosk\.example\.test\s*Rule in the configuration of the server/, 'a rule has no page to open');
  assert.equal(await page.eval(`document.querySelector('#modal .button.primary').getAttribute('href')`), `#settings/ca/reissue/${devices}`);
  await looks('in-use');
  // The link of a request opens that request, once.
  await page.click(`#modal a[href="#requests?request=${request.id}"]`);
  await seen(`Vernimp.current.name === 'requests' && /Kiosk/.test(document.querySelector('#modal[open] #modal-title')?.textContent)`, 'the request');
  await page.key('Escape', 27);
  await seen(closed, 'the request to close');
  await page.rules([]);
  phase('in use');

  // Production: what stays is said, and one dialog approves and retires.
  await show(servers);
  assert.equal((await entries('issuing-ca-more')).at(-1), 'Retire…');
  // The prepared renewal goes from here.
  await byKeyboard('issuing-ca-more', 'Retire…');
  assert.match(await dialog(), /still in use\s*Move or end this first\..*Prepared renewal/s);
  await page.click('#modal [data-action="discard-ca-draft"]');
  await seen(`/Discard the renewal of/.test(document.querySelector('#modal-title')?.textContent)`, 'the question about the renewal');
  await page.click('#action-submit');
  await seen(`${closed} && !Vernimp.current.data?.ca.draft`, 'the renewal to go');
  await byKeyboard('issuing-ca-more', 'Retire…');
  await seen(`document.querySelector('.approval-needed')`, 'the approval');
  assert.match(await dialog(), /Retire Example Servers CA.*stops issuing now and can’t be made active again\..*2 on devices stay valid\. The last one VERNIMP knows of ends on .*1 request waits for a signature.*door\.example\.test.*until .*Stays in VERNIMP, encrypted.*Retire a VERNIMP CA for good/s);
  assert.ok(['approval-password', 'modal-title'].includes(await focused()), 'no button is chosen for the person');
  assert.equal(await page.eval(`document.querySelector('#modal a[href^="#certificates/sign-csr/"]').getAttribute('href')`), `#certificates/sign-csr/${draft}`);
  await looks('question');
  await page.key('Escape', 27);
  await seen(closed, 'the question to close');
  assert.equal((await must('GET', `issuing-cas/${servers}`)).status, 'active', 'Escape changes nothing');

  // Something new needs it after the question was shown.
  await byKeyboard('issuing-ca-more', 'Retire…');
  await seen(`document.querySelector('.approval-needed')`, 'the approval');
  const team = await must('POST', 'teams', { name: 'Shop', allowedNamePatterns: ['*.example.test'], caProfileIds: [servers], dnsProfileIds: [], memberSources: [] });
  await confirm();
  await seen(`document.querySelector('#action-recover')`, 'the refusal');
  assert.match(await dialog(), /Example Servers CA is still in use by the team Shop/);
  await page.click('#action-recover');
  await seen(`/still in use/.test(document.querySelector('#modal-title')?.textContent)`, 'the new answer');
  await page.key('Escape', 27);
  await seen(closed, 'the dialog to close');
  await must('PUT', `teams/${team.id}`, { name: 'Shop', allowedNamePatterns: ['*.example.test'], caProfileIds: [], dnsProfileIds: [], memberSources: [] });

  await byKeyboard('issuing-ca-more', 'Retire…');
  await seen(`document.querySelector('#action-submit:not([disabled])')`, 'the question');
  await confirm();
  await seen(`${closed} && Vernimp.current.data?.ca.status === 'retired'`, 'the retired CA');
  phase('retire');

  // It says what it still does, offers nothing that it can't do, and keeps its history.
  const main = await page.text('#main');
  assert.match(main, /Retired.*The last one VERNIMP knows of ends on.*What it still does.*VERNIMP signs and publishes it until.*Addresses.*Last.*What it could issue.*Revocations/s);
  assert.match(main, /Trusted on computers/, 'its root can still be removed there');
  assert.doesNotMatch(main, /Trust on computers…|Before you issue|Renew CA certificate|Machine TLS|Manage templates|Plan CA change|Activate CA|Replace certificates/);
  assert.doesNotMatch((await entries('issuing-ca-more')).join(), /Retire|Discard/);
  await looks('retired');

  // A certificate on a device can still be revoked.
  await page.eval(`location.hash = '#certificates/${onDevice.door}'`);
  await seen(`document.querySelector('[data-action="revoke-issuing-version"]')`, 'Revoke…');
  await page.click('[data-action="revoke-issuing-version"]');
  await seen(`document.querySelector('#ca-revocation-reason')`, 'the question');
  await seen(`!document.querySelector('#modal-body').innerText.includes('Checking whether this needs an approval')`, 'the answer about the approval');
  assert.match(await dialog(), /Example Servers CA/, 'the CA is named, not its identifier');
  await page.key('Escape', 27);

  await page.eval(`location.hash = '#settings/ca'`);
  await seen(`document.querySelector('#retired-profiles')`, 'the retired ones');
  await page.eval(`document.querySelector('#retired-profiles').open = true`);
  assert.match(await page.text('#retired-profiles'), /Retired \(1\).*Example Servers CA.*VERNIMP CA.*Publishes its revocation list until/s);
  assert.equal(await page.eval(`document.querySelector('#retired-profiles tbody a').getAttribute('href')`), `#settings/ca/vernimp/${servers}`);
  await looks('list');

  // A subordinate CA: what is left for its parent, with the serial number.
  const longName = 'Example Building Automation And Door Access Issuing CA Vienna 02';
  const shown = (change) => page.rules([{ match: (url, method) => method === 'GET' && url.endsWith(`/issuing-cas/${servers}`), rewrite: (ca) => {
    const [last] = ca.generations;
    const earlier = { ...last, generation: 1, serialNumber: '3b22', notAfter: new Date(Date.parse(last.notAfter) + 864e5).toISOString() };
    return change({ ...ca, name: longName, kind: 'subordinate', notAfter: earlier.notAfter, generations: [earlier, { ...last, generation: 2, serialNumber: '4a910c7e22b85d13f0a7719c3e5d8b26' }] });
  } }]);
  const parent = () => page.eval(`document.querySelector('#panel-before-the-parent-ca-revokes-it').closest('section').innerText`);
  await shown((ca) => ca);
  await show(servers);
  const advice = await parent();
  assert.match(advice, /The last certificate VERNIMP knows of ends on .*Check on your systems that none uses a certificate whose chain contains one of these serial numbers\. Only then.*If you aren’t sure, don’t revoke it\. Waiting until these CA certificates have ended is always safe\..*Generation 2.*4a910c7e22b85d13f0a7719c3e5d8b26.*Generation 1.*3b22/s);
  assert.ok(await page.eval(`!!document.querySelector('[aria-label="Copy the serial number of generation 2"]')`));
  await looks('retired-subordinate', false);

  // After a restore no date stands for the last certificate, and nothing says that none is left.
  await shown((ca) => ({ ...ca, restored: true, notAfter: ca.generations[1].notAfter, generations: ca.generations.slice(1).map(({ lastLeafExpiresAt, ...g }) => g),
    unpublished: [{ generation: 1, serialNumber: '3b22', notAfter: ca.notAfter, issuerUrl: 'http://pki.example.test/ca.crt', crlUrl: 'http://pki.example.test/ca.crl' }] }));
  await page.eval(`location.hash = '#settings/ca'`);
  await seen(`Vernimp.current.name !== 'issuing-ca'`, 'another page');
  await show(servers);
  assert.match(await parent(), /Certificates that this CA issued after the backup may be missing here\..*always safe\..*4a910c7e22b85d13f0a7719c3e5d8b26.*3b22/s);
  assert.match(await page.text('#main'), /Not published.*doesn’t publish generation 1 again\. Another CA certificate uses at least one of its addresses now:\s*CA certificate http:\/\/pki\.example\.test\/ca\.crt\s*Revocation list http:\/\/pki\.example\.test\/ca\.crl/s);
  assert.doesNotMatch(await page.text('#main'), /knows of|last known|no longer valid|none of its certificates|No certificate known/i);
  await looks('retired-restored');
  await page.rules([]);
  phase('retired');

  // After a restore the question reminds of what the backup doesn't know.
  await page.rules([{ match: (url) => url.endsWith('/backups/status'), rewrite: (body) => ({ ...body, revocationReconciliationRequired: true }) },
    { match: (url) => url.endsWith('/restore/review'), rewrite: (body) => ({ ...body, open: true }) }]);
  await page.eval(`location.hash = '#settings/backup'`);
  await seen(`Vernimp.current.name === 'settings-backup' && Vernimp.current.data?.status`, 'the backup page');
  await page.eval(`Vernimp.current.data.status.revocationReconciliationRequired = true; void Vernimp.actions.run('acknowledge-restore', document.body)`);
  await seen(isOpen, 'the acknowledgement');
  assert.match(await dialog(), /CAs are as they were on the day of the backup\. Retire a CA again, and check its policy, if you changed it since\./);
  await looks('restore');
  await page.key('Escape', 27);
  await seen(closed, 'the dialog to close');
  await page.rules([]);

  // Who only reads sees the retired CA and is offered nothing.
  await signIn(viewer, '#settings/ca/vernimp/' + devices);
  await seen(`Vernimp.current.name === 'issuing-ca' && Vernimp.current.data?.ca.id === '${devices}'`, 'the page of the CA');
  assert.equal(await page.eval(`document.querySelectorAll('[data-action="retire-profile"]').length`), 0);
  await show(servers);
  assert.match(await page.text('#main'), /What it still does/);
}));
