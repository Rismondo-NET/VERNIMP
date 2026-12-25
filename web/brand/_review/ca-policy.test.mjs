// Changing what an active VERNIMP CA may issue: from the list to the saved change, and the way on when its certificate forbids it, against the real loopback server.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';

test('what a VERNIMP CA may issue is changed', () => runConsoleWalk('ca policy', async ({ page, dev, capture, phase }) => {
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

  /** A production CA that a parent outside VERNIMP signed. */
  const signed = async (name, serversOnly) => {
    const { id } = await must('POST', 'issuing-cas/subordinate', { name, allowedNamePatterns: ['*.example.test'], leafValidityDays: 90 });
    const bundle = await dev.control('POST', `/fixture/ca-signed?ca=${id}&serversOnly=${serversOnly}`);
    const { named } = await must('POST', 'approvals/preview', { action: 'ca_activate', caProfileId: id, signedCa: bundle });
    await must('POST', 'approvals', { kind: 'single_use', action: 'ca_activate', objects: named, password: admin.password });
    await must('PUT', `issuing-cas/${id}/signed-certificate`, bundle);
    return id;
  };
  const servers = await signed('Example Servers CA', false), shop = await signed('Example Shop CA', true);
  for (const name of ['Intranet', 'Wiki']) {
    await must('POST', 'certificates', { name, names: [`${name.toLowerCase()}.example.test`], environment: 'production', keyPolicy: 'ecdsa-p256', caProfileId: servers });
  }
  await must('POST', 'acme-profiles', { name: 'Linux servers', caId: servers, identifiers: ['web.example.test'], keyTypes: ['ecdsa-p256'], challenges: ['dns-01'],
    validityDays: 60, accountOrdersPerHour: 10, profileOrdersPerHour: 20, accountFailuresPerHour: 5, profileFailuresPerHour: 10 });

  const F = '#ca-policy-form-';
  const seen = (expression, what) => page.wait(expression, what);
  const dialog = () => page.text('#modal-body');
  const closed = `!document.querySelector('#modal').open`;
  const looks = async (name, viewport = false) => {
    for (const width of [1920, 1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${name} fits at ${width}`);
      assert.ok(await page.eval(`(() => { const m = document.querySelector('#modal[open]'); return !m || m.scrollWidth <= m.clientWidth; })()`), `the dialog of ${name} fits at ${width}`);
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
  const show = async (id, more = '') => {
    await page.eval(`location.hash = '#settings/ca/vernimp/${id}${more}'`);
    await seen(`Vernimp.current.name === 'issuing-ca${more.replace('/', '-')}' && Vernimp.current.data?.ca.id === '${id}'`, 'the page');
  };
  const panel = () => page.text('[aria-labelledby="panel-what-it-may-issue"]');
  const confirm = async () => {
    await seen(`document.querySelector('#action-submit:not([disabled])')`, 'the question');
    if (await page.eval(`!!document.querySelector('#approval-password')`)) await page.fill('#approval-password', admin.password);
    await page.click('#action-submit');
  };
  phase('seed');

  // From the list, with the present answers and the same questions as for a new CA.
  await signIn(admin, '#settings/ca');
  await page.eval(`location.hash = '#settings/ca'`); // the setup guide opened by itself
  await seen(`document.querySelector('[popovertarget="ca-actions-${servers}"]')`, 'the list');
  await page.click(`[popovertarget="ca-actions-${servers}"]`);
  await page.click(`[id="ca-actions-${servers}"] a[href="#settings/ca/vernimp/${servers}/policy"]`);
  await seen(`document.querySelector('${F}submit')`, 'the form');
  assert.equal(await page.eval(`document.querySelector('#ca-policy-form [name=ekuTemplate]:checked').value`), 'tls_server');
  assert.equal(await page.eval(`document.querySelector('${F}allowedNamePatterns').value`), '*.example.test');
  assert.equal(await page.eval(`document.querySelector('${F}leafValidityDays').value`), '90');
  assert.ok(await page.eval(`!document.querySelector('#ca-policy-form [name=ekuTemplate]:disabled')`), 'its certificate allows every use');
  assert.match(await page.text('#ca-policy-form'), /Set now: 90 days\. Possible today: up to 1824 days\. The certificate of this CA ends on/);
  assert.doesNotMatch(await page.text('#main'), /These limits stay|create another CA/i);
  await page.click(`${F}ekuTemplate-tls_both`);
  await seen(`/Server and client certificates/.test(document.querySelector('[data-ca-effects]').textContent)`, 'the summary');
  await looks('form');

  // The review says what it means, by name, before anything changes.
  await page.click(`${F}submit`);
  await seen(`document.querySelector('.approval-needed')`, 'the review');
  assert.match(await dialog(), /Change what Example Servers CA may issue.*Use.*Both.*Before: Servers.*Different from the next certificate on \(3\)\s*The next certificate is for server authentication and client authentication\.\s*Linux servers.*Intranet.*Wiki.*Issued certificates and the certificate of the CA stay as they are.*Change what a VERNIMP CA may issue\./s);
  assert.match(await page.text('.approval-objects'), /^New limits\s*as reviewed \([0-9a-f]{8}\)\s*Certificate authority\s*Example Servers CA/, 'no internal value stands in for the change');
  assert.ok(await page.eval(`!!document.querySelector('#ca-policy-review a[href^="#settings/acme/"]') && document.querySelectorAll('#ca-policy-review a[href^="#certificates/"]').length === 2`), 'every name is a link');
  await looks('review', true);
  assert.equal((await must('GET', `issuing-cas/${servers}`)).policy.ekuTemplate, 'tls_server');
  await confirm();
  await seen(`${closed} && Vernimp.current.name === 'issuing-ca' && Vernimp.current.data?.ca.policy.ekuTemplate === 'tls_both'`, 'the changed CA');
  assert.match(await panel(), /Use\s*Both\s*Server and client authentication/);
  assert.ok(await page.eval(`!!document.querySelector('[aria-labelledby="panel-what-it-may-issue"] a[href$="/policy"]')`), 'the change starts beside the limits too');
  const label = () => page.eval(`document.querySelector('[data-detail="ca-policy-history"] summary').innerText.trim()`);
  assert.equal(await label(), 'Show the earlier limits');
  await page.click('[data-detail="ca-policy-history"] summary');
  assert.equal(await label(), 'Hide the earlier limits');
  assert.ok(await page.eval(`(() => { const size = (s) => parseFloat(getComputedStyle(document.querySelector('[data-detail="ca-policy-history"] ' + s)).fontSize); return size('h3') <= size('summary'); })()`), 'an entry is no larger than the label above it');
  assert.match(await panel(), /by admin.*Use.*Both.*Before: Servers/s);
  await looks('changed');
  phase('change');

  // Narrower: what no longer fits is named, and a list that moved on is reviewed again.
  await show(servers, '/policy');
  await seen(`document.querySelector('${F}submit')`, 'the form');
  await page.fill(`${F}allowedNamePatterns`, 'not a name');
  await page.click(`${F}submit`);
  assert.match(await page.text(`#ca-policy-form [data-field=allowedNamePatterns] .field-error`), /“not a name” is not one/);
  await must('POST', 'acme-profiles', { name: 'Office servers', caId: servers, identifiers: ['intranet.example.test', 'office.example.test'], keyTypes: ['ecdsa-p256'], challenges: ['dns-01'],
    validityDays: 20, accountOrdersPerHour: 10, profileOrdersPerHour: 20, accountFailuresPerHour: 5, profileFailuresPerHour: 10 });
  await page.fill(`${F}allowedNamePatterns`, 'intranet.example.test');
  await page.fill(`${F}leafValidityDays`, '30');
  await page.click(`${F}submit`);
  await seen(`document.querySelector('.approval-needed')`, 'the review');
  assert.match(await dialog(), /Refused from now on \(2\).*Linux servers.*The CA would not allow web\.example\.test\..*Wiki.*The CA would not allow wiki\.example\.test\..*Partly refused from now on \(1\).*Office servers.*The CA would not allow office\.example\.test\..*Different from the next certificate on \(3\).*valid for 30 days.*Intranet/s);
  assert.ok(await page.eval(`document.querySelectorAll('#ca-policy-review a[href^="#settings/acme/"]').length === 2`), 'both profiles are links');
  await looks('refused', true);
  await must('POST', 'certificates', { name: 'Mail', names: ['mail.example.test'], environment: 'production', keyPolicy: 'ecdsa-p256', caProfileId: servers });
  await confirm();
  await seen(`document.querySelector('#action-recover')`, 'the refusal');
  assert.match(await dialog(), /no longer what you reviewed/);
  await page.click('#action-recover');
  await seen(`/Refused from now on \\(3\\)/.test(document.querySelector('#ca-policy-review')?.textContent)`, 'the new review');
  await seen(`document.querySelector('.approval-needed, .approval-covered')`, 'the approval');
  await page.key('Escape', 27);
  await seen(closed, 'the review to close');
  assert.equal(await page.eval(`document.querySelector('${F}leafValidityDays').value`), '30', 'what was entered stays');
  // What is on its way is named too, each with the place where it is, and matching waiting orders group with a count.
  const effect = (kind, id, name, itemId = '') => ({ kind, id, ...(itemId && { itemId }), name, effect: 'refused', text: `The CA would not allow ${name}.` });
  await page.rules([{ match: (url) => url.endsWith(`/issuing-cas/${servers}/policy/review`), fulfill: { body: { name: 'Example Servers CA', production: true, reviewed: 'x', changes: [{ field: 'leafValidityDays', before: 90, after: 30 }],
    effects: [effect('order', 'crt_1', 'Door', 'job_1'), effect('acme_order', 'acp_1', 'new.example.test', 'aco_1'), effect('acme_order', 'acp_1', 'new.example.test', 'aco_2'), effect('scep_request', 'scp_1', 'printer.example.test', 'scr_1')] } } }]);
  await page.click(`${F}submit`);
  await seen(`document.querySelector('#ca-policy-review a[href="#settings/scep/scp_1"]')`, 'the review');
  assert.match(await dialog(), /Refused from now on \(4\)/);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#ca-policy-review li')].map((li) => li.querySelector('a').getAttribute('href') + ' ' + li.querySelector('a').textContent + ' | ' + li.querySelector('small').textContent.split('.')[0])`),
    ['#certificates/crt_1 Door | Unfinished order', '#settings/acme/acp_1 new.example.test, 2 orders | Open ACME orders', '#settings/scep/scp_1 printer.example.test | Open SCEP or EST request']);
  await looks('grouped', true);
  await page.key('Escape', 27);
  await seen(closed, 'the review to close');
  await page.rules([]);

  // Same-CA replacement shows when later renewals follow an older approval, with a link to approve again.
  const reissueItem = (id, name, renewalApproval = '') => ({
    certificateId: id, name, names: [`${name.toLowerCase()}.example.test`], environment: 'production', keyPolicy: 'ecdsa-p256',
    caName: 'Example Servers CA', targetCaProfileId: servers, notAfter: new Date(Date.now() + 30 * 86400000).toISOString(),
    revocation: '', limit: { counts: 'no', domains: [], again: false }, targets: [], production: true, blocker: '', notes: [],
    ...(renewalApproval && { renewalApproval }), review: `rev-${id}`,
  });
  await page.rules([{ match: (url) => url.endsWith(`/ca-profiles/${servers}/reissue/review`), fulfill: { body: {
    items: [reissueItem('crt_1', 'Intranet', 'Later renewals follow its older approval: server authentication, 40 days.'), reissueItem('crt_2', 'Wiki')],
    systems: {}, limits: {},
  } } }]);
  await page.eval(`location.hash = '#settings/ca/reissue/${servers}'`);
  await seen(`document.querySelector('#reissue-list a[href="#certificates/crt_1"]')`, 'the replacement review');
  assert.match(await page.text('#reissue-list'), /Later renewals follow its older approval: server authentication, 40 days\.\s*Approve again/);
  assert.ok(await page.eval(`!document.querySelector('#reissue-list a[href="#certificates/crt_2"]')`), 'no link when limits match');
  await looks('reissue');
  await page.rules([]);
  phase('narrower');

  // Nothing leads around the certificate of a parent. It is named, and so is the way on.
  // Its certificate says less than VERNIMP asked for. The page and the form say what was signed.
  await show(shop);
  const fixed = await page.text('[aria-labelledby="panel-fixed-by-its-certificate"]');
  assert.match(fixed, /DNS names only within ?example\.test ?Not limited here.*CAs below it ?None/);
  assert.doesNotMatch(fixed, /asked/);
  await looks('signed');
  // Near its end the CA can do less than what is set.
  const near = await must('GET', `issuing-cas/${shop}/policy`);
  Object.assign(near.limits, { days: 19, endsAt: new Date(Date.now() + 19.5 * 86400000).toISOString() });
  await page.rules([{ match: (url) => url.endsWith(`/issuing-cas/${shop}/policy`), fulfill: { body: near } }]);
  await show(shop, '/policy');
  await seen(`document.querySelector('#ca-policy-way-on')`, 'the way on');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#ca-policy-form [name=ekuTemplate]')].map((r) => r.disabled)`), [false, true, true]);
  assert.match(await page.text('#ca-policy-form [data-field=ekuTemplate]'), /Not possible\. The certificate of the parent CA “Example Offline Root” is for servers only\..*Certificates for devices and people need another CA/s);
  assert.match(await page.text('#ca-policy-form'), /The certificate of this CA allows DNS names only within example\.test\..*Set now: 90 days\. Possible today: up to 19 days\. The certificate of this CA ends on/);
  assert.match(await page.text('#ca-policy-form [data-ca-effects]'), /Server certificates, valid for up to 19 days\..*DNS names only within example\.test\./);
  await looks('forbidden');
  await page.rules([]);
  await page.click('#ca-policy-way-on a[href^="#settings/ca/vernimp/new"]');
  await seen(`document.querySelector('#modal[open] #issuing-ca-form')`, 'the form of a new CA');
  assert.deepEqual(await page.eval(`['input[name=ekuTemplate]:checked', '#issuing-ca-form-kind', '#issuing-ca-form-allowedNamePatterns', '#issuing-ca-form-leafValidityDays', '#issuing-ca-form-name'].map((s) => document.querySelector('#issuing-ca-form ' + s).value)`),
    ['tls_client', 'subordinate', '*.example.test', '90', '']);
  assert.match(await page.text('#issuing-ca-form .editor-summary'), /Later\s*You can change use, names and validity/);
  assert.equal(await page.eval(`document.activeElement.value`), 'tls_client', 'the form starts at the chosen answer');
  await looks('new-ca', true);
  await page.key('Escape', 27);
  phase('forbidden');

  // A viewer reads the limits and their history, and is offered no change.
  await signIn(viewer, `#settings/ca/vernimp/${servers}`);
  await seen(`document.querySelector('[data-detail="ca-policy-history"]')`, 'the CA');
  assert.doesNotMatch(await page.text('#main'), /Change what it may issue/);
  await show(servers, '/policy');
  assert.match(await page.text('#main'), /Administrator access required/);
}));
