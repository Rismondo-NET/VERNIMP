// The renewal options and the rename dialog of the certificate page, in a browser: what opens, where the focus
// goes, how a refusal is shown, and what is sent.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

const at = '2026-12-11T09:00:00Z';
const expires = '2027-02-20T08:00:00Z';

test('renewal-rename', () => runConsoleWalk('renewal-rename', async ({ page, dev, capture, phase }) => {
  const binding = { id: 'b1', label: 'Public site', kind: 'service', certificateId: 'cert', certificateName: 'Corp wildcard',
    endpoints: [{ host: 'shop.example.test', port: 443 }], versions: [{ id: 'v1', number: 1 }],
    deployment: { id: 'd1', versionNumber: 1, state: 'succeeded', stage: 'bound', bindings: [{ bindingId: 'b1' }] } };
  const certificate = { id: 'cert', name: 'Corp wildcard', names: ['*.example.test'], environment: 'lab', state: 'valid',
    versions: [{ id: 'v1', number: 1, issuedAt: at, notAfter: expires, fingerprint: 'a'.repeat(64) }], currentVersion: 1, notAfter: expires,
    actions: { forceRenew: { allowed: true }, retryOrder: { allowed: true } }, dnsProfiles: [], caProfile: 'CA', caProfileId: 'ca', keyPolicy: 'ecdsa-p256', totalBindings: 1,
    renewalSource: 'ari', renewalStartsAt: '2027-01-21T09:00:00Z', renewalTimingRange: { min: 15, max: 81, automaticOnly: false },
    destinations: [{ id: 'gw', name: 'Gateway', adapterType: 'test', adapter: 'Test server', environment: 'lab', bindings: [binding] }] };
  const session = { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at };
  const answers = { health: { status: 'ok', bootstrapRequired: false }, session, 'console/names': { names: [] }, 'setup-guide': { finished: true },
    updates: { hold: { active: false }, installedVersion: 'test' }, adapters: { adapters: [] }, 'team-access': { teams: [] },
    approvals: { approvals: [] }, users: { users: [] }, alerts: { alerts: [] }, jobs: { jobs: [] }, 'ca-profiles': { caProfiles: [] },
    'connection-profiles': { connectionProfiles: [] }, 'dns-profiles': { dnsProfiles: [] }, hosts: { hosts: [] }, consumers: { consumers: [] }, deployments: { deployments: [] } };
  const api = (method, path, fulfill) => ({ match: (url, m) => m === method && new URL(url).pathname === '/api/v1/' + path, fulfill });
  const serve = (cert, extra = []) => page.rules([...extra,
    ...Object.entries({ ...answers, 'certificates/cert': cert, certificates: { certificates: [cert] } }).map(([path, body]) => api('GET', path, { body })),
    // Anything else the page reads on the side. The fixture session does not exist on the server.
    { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { body: {} } }]);
  const show = async (cert, extra) => {
    await serve(cert, extra);
    await page.goto(dev.info.url + '/?fixture=' + Math.random().toString(36).slice(2) + '#certificates/cert');
    await page.wait(`document.querySelector('#main h1')?.textContent === ${JSON.stringify(cert.name)}`, 'the certificate', 8000);
  };
  const sent = (method, path) => page.requests.filter((r) => r.method === method && new URL(r.url).pathname === '/api/v1/' + path);
  // A real pointer: element.click() neither focuses nor needs the button to be on screen and uncovered.
  const press = async (selector) => {
    const point = await page.eval(`(() => {
      const e = document.querySelector(${JSON.stringify(selector)});
      e.scrollIntoView({ block: 'center' });
      const r = e.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`);
    for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) {
      await page.cdp('Input.dispatchMouseEvent', { type, ...point, button: type === 'mouseMoved' ? 'none' : 'left', clickCount: type === 'mouseMoved' ? 0 : 1 });
    }
  };
  // Both are in the More menu of the page.
  const fromMenu = async (action) => {
    await press('[popovertarget=certificate-more]');
    await page.wait(`document.querySelector('#certificate-more').matches(':popover-open')`, 'the menu', 3000);
    await press(`#certificate-more [data-action=${action}]`);
  };
  const opened = (title) => page.wait(`document.querySelector('#modal').open && document.querySelector('#modal-title')?.textContent === ${JSON.stringify(title)}`, title, 5000);
  const closed = () => page.wait(`!document.querySelector('#modal').open`, 'the dialog to close', 5000);
  const focused = () => page.eval(`(() => { const e = document.activeElement; return e.matches('[popovertarget=certificate-more]') ? 'More' : e.id || [e.closest('.panel') ? 'panel' : e.closest('.facts') ? 'facts' : e.closest('.page-title') ? 'title' : '', e.dataset.action].join(' '); })()`);
  const fits = () => page.eval(`(() => { const d = document.querySelector('#modal'); return document.documentElement.scrollWidth <= innerWidth && d.scrollWidth <= d.clientWidth + 1; })()`);
  const looks = async (name) => {
    for (const width of [1280, 390]) {
      await page.size(width, 900);
      assert.ok(await fits(), `${name} at ${width}`);
      assert.deepEqual(await page.eval(`(() => {
        const close = document.querySelector('#close-modal').getBoundingClientRect();
        const text = document.createRange();
        return [...document.querySelectorAll('#modal-body *')].filter((e) => {
          if (![...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim())) return false;
          text.selectNodeContents(e);
          return [...text.getClientRects()].some((r) => r.right > close.left && r.left < close.right && r.bottom > close.top && r.top < close.bottom);
        }).map((e) => e.textContent.trim());
      })()`), [], `${name} at ${width}: nothing under the close button`);
      assert.deepEqual((await page.eval(SPACING)).tight, [], `${name} at ${width}: button spacing`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
      }
    }
    await page.size(1280, 900);
    await page.scheme('light');
  };

  await page.size(1280, 900);
  await show(certificate);
  if (capture) await page.shot('certificate-page', { viewport: true });
  assert.equal(await page.eval(`document.querySelectorAll('#main [data-action=show-renewal]').length`), 1, 'one way to the renewal options');
  {
    const before = page.requests.length;
    await fromMenu('show-renewal');
    await opened('Edit automatic renewal');
    assert.equal(await focused(), 'modal-title');
    assert.equal(page.requests.length, before, 'opening the dialog asks and changes nothing');
    assert.match(await page.text('#modal'), /Corp wildcard[\s\S]*Admin only[\s\S]*Renewal starts[\s\S]*Renew now creates a new certificate version[\s\S]*Renew now[\s\S]*Pause renewal/);
    await page.key('Escape', 27);
    await closed();
    assert.equal(await focused(), 'More', 'closing returns to the menu that opened it');
  }
  assert.equal(await page.exists('#main .admin-zone, #main [data-action=force-renew], #main [data-action=pause-certificate]'), false);
  await page.key('Enter', 13, '\r');
  await page.click('#certificate-more:popover-open [data-action=show-renewal]');
  await opened('Edit automatic renewal');
  await looks('renewal-options');
  phase('renewal options');

  // Renew now hands over to its own confirmation: one dialog at a time, and Cancel ends at the opener.
  await serve(certificate, [api('POST', 'approvals/preview', { body: { required: 'none', production: false } })]);
  await press('#modal [data-action=force-renew]');
  await opened('Renew Corp wildcard now');
  assert.equal(await page.exists('#modal [data-action=pause-certificate]'), false);
  await page.wait(`document.querySelector('#action-cancel')`, 'the confirmation', 5000);
  if (capture) await page.shot('reissue-confirmation', { viewport: true });
  await page.click('#action-cancel');
  await closed();
  assert.equal(await focused(), 'More');
  assert.equal(sent('POST', 'certificates/cert/force-renew').length, 0, 'nothing is ordered before the confirmation');
  phase('reissue');

  // What fails is said in the dialog, which covers the page and its messages.
  await serve(certificate, [api('POST', 'approvals/preview', { code: 409, body: { error: 'The restored server is on hold.' } }),
    api('PUT', 'certificates/cert/paused', { code: 409, body: { error: 'Another change is in progress.' } })]);
  await fromMenu('show-renewal');
  await opened('Edit automatic renewal');
  for (const [action, message] of [['force-renew', /restored server is on hold/], ['pause-certificate', /Another change is in progress/]]) {
    await press(`#modal [data-action=${action}]`);
    await page.wait(`${message}.test(document.querySelector('#renewal-options-error').textContent)`, 'the refusal of ' + action, 5000);
    assert.equal(await page.eval(`document.activeElement.dataset.action`), action);
    assert.ok(await page.eval(`document.querySelector('#modal').open && !document.querySelector('#modal [data-action=${action}]').disabled`));
  }
  await looks('renewal-options-refused');
  await serve({ ...certificate, paused: true }, [api('PUT', 'certificates/cert/paused', { code: 204, text: '' })]);
  await press('#modal [data-action=pause-certificate]');
  await closed();
  await page.wait(`document.querySelector('#toast')?.textContent.includes('Renewal paused.') && /Renewal is paused/.test(document.querySelector('#main').textContent)`, 'the paused page', 5000);
  assert.deepEqual(JSON.parse(sent('PUT', 'certificates/cert/paused').at(-1).body), { paused: true });
  await fromMenu('show-renewal');
  await opened('Edit automatic renewal');
  assert.match(await page.text('#modal'), /Paused[\s\S]*Automatic renewal and delivery are paused[\s\S]*Resume renewal/);
  assert.equal(await page.exists('#modal [data-paused=true]'), false);
  await looks('renewal-options-paused');
  await page.key('Escape', 27);
  await closed();
  phase('pause');

  await show({ ...certificate, actions: { forceRenew: { allowed: false, reason: 'The order limit of the CA is reached. Try again after 12 December.' }, retryOrder: { allowed: false, reason: 'The order limit of the CA is reached. Try again after 12 December.' } } });
  await fromMenu('show-renewal');
  await opened('Edit automatic renewal');
  assert.ok(await page.eval(`(() => {
    const b = document.querySelector('#modal [data-action=force-renew]'), reason = document.getElementById(b.getAttribute('aria-describedby'));
    return b.disabled && reason.getClientRects().length > 0 && reason.textContent.includes('order limit of the CA');
  })()`), 'a disabled action shows its reason');
  await looks('renewal-options-disabled');
  await page.key('Escape', 27);
  await closed();

  // The days before expiry: what is set now, the server's range when it refuses, then the schedule on the page.
  const timing = 'certificates/cert/renewal-timing';
  await show(certificate, [api('PUT', timing, { code: 400, body: { error: 'choose 15 to 80 days before expiry. This certificate is valid for 90 days' } })]);
  await fromMenu('show-renewal');
  await opened('Edit automatic renewal');
  await press('#modal [data-action=renewal-timing]');
  await opened('Change renewal timing');
  assert.equal(await focused(), 'renewal-timing-renewalMode');
  assert.equal(await page.eval(`document.querySelector('#renewal-timing-renewalMode').value`), 'auto');
  await page.fill('#renewal-timing-renewalMode', 'override');
  await page.wait(`document.querySelector('#renewal-timing-renewBeforeDays')?.getClientRects().length > 0`, 'the days', 5000);
  assert.match(await page.text('#renewal-timing-renewBeforeDays-hint'), /15 to 81 days before expiry/);
  await page.fill('#renewal-timing-renewBeforeDays', '75');
  await looks('renewal-timing');
  for (const days of ['14', '82']) {
    await page.fill('#renewal-timing-renewBeforeDays', days);
    await press('#renewal-timing-submit');
    assert.match(await page.text('#renewal-timing-renewBeforeDays-error'), /between 15 and 81/);
    assert.equal(sent('PUT', timing).length, 0);
  }
  // The current version can change after the form opens. The server rechecks the range.
  await page.fill('#renewal-timing-renewBeforeDays', '81');
  await press('#renewal-timing-submit');
  await page.wait(`/^Choose 15 to 80 days before expiry/.test(document.querySelector('#renewal-timing-error').textContent)`, 'the refused days', 5000);
  assert.match(await page.text('#renewal-timing-renewBeforeDays-hint'), /Reload the certificate/);
  await looks('renewal-timing-refused');
  await serve({ ...certificate, renewBeforeDays: 75, renewalSource: 'override', renewalStartsAt: '2026-12-07T08:00:00Z' }, [api('PUT', timing, { code: 204, text: '' })]);
  await page.fill('#renewal-timing-renewBeforeDays', '75');
  await page.click('#renewal-timing-submit');
  await closed();
  await page.wait(`document.querySelector('#toast')?.textContent.includes('Renewal timing saved.')`, 'the saved timing', 5000);
  assert.deepEqual(JSON.parse(sent('PUT', timing).at(-1).body), { renewBeforeDays: 75, currentRenewBeforeDays: 0 });
  await fromMenu('show-renewal');
  await opened('Edit automatic renewal');
  assert.match(await page.text('#modal'), /Set to 75 days before expiry\./);
  await press('#modal [data-action=renewal-timing]');
  await opened('Change renewal timing');
  assert.deepEqual(await page.eval(`['renewalMode', 'renewBeforeDays'].map((name) => document.querySelector('#renewal-timing-' + name).value)`), ['override', '75']);
  // Back to automatic timing.
  await page.fill('#renewal-timing-renewalMode', 'auto');
  await page.click('#renewal-timing-submit');
  await closed();
  assert.deepEqual(JSON.parse(sent('PUT', timing).at(-1).body), { renewBeforeDays: 0, currentRenewBeforeDays: 75 });

  const fallback = { ...certificate, renewBeforeDays: 365, renewalOverrideDoesNotFit: true, renewalSource: 'fraction',
    renewalTimingRange: { min: 0, max: 0, automaticOnly: true, reason: 'The renewal window is too short for a whole number of days. Use automatic timing.' } };
  await show({ ...fallback, paused: true });
  assert.match(await page.text('#main'), /chosen renewal time does not fit/);
  await show(fallback, [api('PUT', timing, { code: 204, text: '' })]);
  assert.match(await page.text('#main'), /chosen renewal time does not fit/);
  if (capture) await page.shot('renewal-fallback', { viewport: true });
  await fromMenu('show-renewal');
  await opened('Edit automatic renewal');
  await press('#modal [data-action=renewal-timing]');
  await opened('Change renewal timing');
  assert.match(await page.text('#modal'), /too short.*Use automatic timing/);
  assert.equal(await page.exists('input#renewal-timing-renewBeforeDays, #renewal-timing-renewalMode'), false);
  assert.equal(await focused(), 'modal-title');
  await looks('renewal-timing-automatic');
  await page.click('#renewal-timing-submit');
  await closed();
  assert.deepEqual(JSON.parse(sent('PUT', timing).at(-1).body), { renewBeforeDays: 0, currentRenewBeforeDays: 365 });
  phase('timing');

  const open = async (title = 'Rename Corp wildcard') => {
    await fromMenu('rename-certificate');
    await opened(title);
    await page.wait(`!/Checking for a standing approval/.test(document.querySelector('#modal').textContent)`, 'the approval check', 5000);
  };
  // Rename: one prefilled field. The server's refusal stays with it, and the page follows the new name.
  const rename = 'certificates/cert/name';
  const refusal = 'another certificate is already named "Taken". Choose a different name';
  await show(certificate, [api('PUT', rename, { code: 409, body: { error: refusal } })]);
  await open();
  assert.equal(await page.eval(`document.activeElement.value`), 'Corp wildcard');
  assert.match(await page.text('#modal'), /Only the name shown in VERNIMP changes[\s\S]*Up to 64 letters, digits, spaces, dots, hyphens or underscores\. Start with a letter or digit\./);
  await looks('rename');
  await page.click('#rename-certificate-submit');
  await page.wait(`/Enter a different name/.test(document.querySelector('#modal').textContent)`, 'the unchanged name', 5000);
  assert.equal(sent('PUT', rename).length, 0);
  await page.fill('#rename-certificate-name', 'Taken');
  await page.click('#rename-certificate-submit');
  await page.wait(`/already named "Taken"/.test(document.querySelector('#rename-certificate-error').textContent)`, 'the refusal', 5000);
  assert.equal(await page.eval(`document.querySelector('#rename-certificate-name').value`), 'Taken', 'the entry stays');
  await looks('rename-refused');
  await serve({ ...certificate, name: 'Shop 2027' }, [api('PUT', rename, { code: 204, text: '' })]);
  await page.fill('#rename-certificate-name', ' Shop 2027 ');
  await page.click('#rename-certificate-submit');
  await closed();
  await page.wait(`document.querySelector('#main h1').textContent === 'Shop 2027'`, 'the new name', 5000);
  assert.deepEqual(JSON.parse(sent('PUT', rename).at(-1).body), { name: 'Shop 2027', currentName: 'Corp wildcard' });
  assert.match(await page.eval('document.title'), /Shop 2027/);
  assert.equal(await page.eval(`[...document.querySelectorAll('header, nav')].some((e) => e.textContent.includes('Corp wildcard'))`), false, 'no old name is left in the frame');
  assert.match(await page.text('#toast'), /Renamed to Shop 2027\./);
  await open('Rename Shop 2027');
  await page.key('Escape', 27);
  await closed();
  assert.equal(await focused(), 'More');
  phase('rename');

  // A standing approval names the certificate. An administrator sees what is given again and confirms it here.
  const grant = { id: 'apv', kind: 'standing', state: 'active', action: '', certificateId: 'cert', caProfileId: 'ca', objects: [], bindingIds: ['b1'],
    actions: ['deliver', 'renew'], createdAt: at, createdBy: 'u2', expiresAt: '2028-12-11T09:00:00Z' };
  const standing = [api('GET', 'approvals', { body: { approvals: [grant], objectLabels: { 'binding:b1': 'Gateway · Public site' } } }),
    api('POST', 'approvals/preview', { body: { action: 'standing', scopeHash: 'reviewed', bindings: [], actions: ['renew', 'deliver', 'retry'],
      previous: { id: 'apv', bindingIds: ['b1'], actions: ['deliver', 'renew'], expiresAt: grant.expiresAt, scopeChanged: false } } })];
  const wrong = 'the password is wrong';
  await show(certificate, [...standing, api('PUT', rename, { code: 403, body: { error: wrong } })]);
  await open();
  assert.match(await page.text('#modal'), /standing approval is given again under the new name[\s\S]*identical one replaces it in the same step[\s\S]*Deliver each new version[\s\S]*Renew the certificate when it is due[\s\S]*Gateway · Public site[\s\S]*unchanged[\s\S]*Your password, to approve it[\s\S]*Rename and approve/);
  assert.doesNotMatch(await page.text('#modal'), /Only the name shown/);
  assert.equal(await page.eval(`document.activeElement.value`), 'Corp wildcard');
  await looks('rename-approval');
  const before = sent('PUT', rename).length;
  await page.fill('#rename-certificate-name', 'Shop 2027');
  await page.click('#rename-certificate-submit');
  await page.wait(`document.querySelector('#rename-certificate-ownPassword').getAttribute('aria-invalid') === 'true'`, 'the missing password', 5000);
  assert.equal(sent('PUT', rename).length, before, 'nothing is sent without a confirmation');
  await page.fill('#rename-certificate-ownPassword', 'typed-in-the-test');
  await page.click('#rename-certificate-submit');
  await page.wait(`/password is wrong/i.test(document.querySelector('#modal').textContent)`, 'the refused confirmation', 5000);
  assert.deepEqual(await page.eval(`['name', 'ownPassword'].map((name) => document.querySelector('#rename-certificate-' + name).value)`), ['Shop 2027', ''], 'the password does not stay');
  await looks('rename-approval-refused');
  await serve({ ...certificate, name: 'Shop 2027' }, [...standing, api('PUT', rename, { code: 204, text: '' })]);
  await page.fill('#rename-certificate-ownPassword', 'typed-in-the-test');
  await page.click('#rename-certificate-submit');
  await closed();
  assert.deepEqual(JSON.parse(sent('PUT', rename).at(-1).body), { name: 'Shop 2027', currentName: 'Corp wildcard', approvalScopeHash: 'reviewed', password: 'typed-in-the-test' });
  await page.wait(`document.querySelector('#main h1').textContent === 'Shop 2027'`, 'the new name', 5000);
  assert.match(await page.text('#toast'), /standing approval covers the new name/);

  // The sign-in confirms it, so no password is asked for. The button still says what it does.
  await show(certificate, [api('GET', 'session', { body: { ...session, recentConfirmation: { method: 'password', signIn: true, confirmedAt: '2026-12-11T08:50:00Z', expiresAt: '2026-12-11T09:50:00Z' } } }), ...standing, api('PUT', rename, { code: 204, text: '' })]);
  await open();
  assert.match(await page.text('#modal'), /Confirmed [^.]*when you signed in\./);
  assert.equal(await page.exists('#rename-certificate-ownPassword'), false);
  await page.fill('#rename-certificate-name', 'Shop 2027');
  await page.click('#rename-certificate-submit');
  await closed();
  assert.deepEqual(JSON.parse(sent('PUT', rename).at(-1).body), { name: 'Shop 2027', currentName: 'Corp wildcard', approvalScopeHash: 'reviewed' });

  // An approval that covers nothing any more is not given again.
  await show(certificate, [api('GET', 'approvals', { body: { approvals: [{ ...grant, state: 'scope_changed' }], objectLabels: {} } })]);
  await open();
  assert.match(await page.text('#modal'), /Only the name shown in VERNIMP changes/);
  assert.equal(await page.exists('#rename-certificate-ownPassword'), false);
  await page.key('Escape', 27);
  await closed();

  // Someone who manages the certificate for a team learns who can do it before typing anything.
  await show({ ...certificate, ownerTeamId: 'team' }, [api('GET', 'session', { body: { ...session, user: { ...session.user, role: 'scoped' } } }),
    api('GET', 'team-access', { body: { teams: [{ id: 'team', name: 'Operations', access: 'manage' }] } }), ...standing]);
  const asked = sent('POST', 'approvals/preview').length;
  await open();
  assert.match(await page.text('#modal'), /has to be given again with a new name[\s\S]*Only a global administrator can do this/);
  assert.equal(await page.exists('#modal input'), false);
  assert.equal(await focused(), 'action-cancel');
  assert.equal(sent('POST', 'approvals/preview').length, asked);
  await looks('rename-approval-not-allowed');
  await page.click('#action-cancel');
  await closed();
  assert.equal(await focused(), 'More');

  await show(certificate);
  await serve(certificate, [api('GET', 'approvals', { code: 500, body: { error: 'internal error' } })]);
  await open();
  assert.match(await page.text('#modal'), /Nothing was changed\. Close this dialog and try again/);
  await page.click('#action-cancel');
  await closed();
  phase('rename with a standing approval');
}));
