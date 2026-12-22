// Real console in headless Edge, synthetic API answers only (loopback fixtures, no device, no CA).
// Walks the 0.1.27 operator contracts end to end: the separate host-adoption sign-in choice and the
// approvals it may confirm, the host's reported certificate names, retiring an orphaned stopped
// delivery, and the answers to an agent code. Every host and name here is a fixture.
import assert from 'node:assert/strict';

const SERVER_TIME = '2026-12-14T09:00:00Z';
const fp = (c) => c.repeat(64);

export async function operator027Walk(page, url, capture) {
  const session = { user: { id: 'one', name: 'Lab administrator', role: 'admin', source: 'local' },
    version: 'test', csrfToken: 'fixture-only', serverTime: SERVER_TIME };
  const unexpected = [];
  const rule = (method, path, body, code = 200) => ({
    match: (target, verb) => verb === method && new URL(target).pathname === '/api/v1/' + path,
    fulfill: code === 0 ? undefined : { code, body },
    ...(code === 0 ? { fail: true } : {}),
  });
  const base = (loggedIn) => [
    rule('GET', 'health', { status: 'ok', bootstrapRequired: false }),
    rule('GET', 'session', loggedIn || {}, loggedIn ? 200 : 401),
    rule('GET', 'console/names', { names: [] }), rule('GET', 'setup-guide', { finished: true }),
    rule('GET', 'alerts', { alerts: [] }), rule('GET', 'backup-status', { lastBackup: null }),
    rule('GET', 'notification-channels', { channels: [] }), rule('GET', 'discovery/summary', { total: 0, byFinding: {} }),
    rule('GET', 'updates', { hold: { active: false }, installedVersion: 'test' }), rule('GET', 'team-access', { teams: [] }),
    rule('GET', 'approvals', { approvals: [] }), rule('GET', 'hosts/enrollment-codes', { items: [] }),
    rule('GET', 'certificates', { certificates: [] }), rule('GET', 'hosts', { hosts: [], worker_names: [], worker_port: '9443', agent_packages: [] }),
    rule('GET', 'connection-profiles', { connectionProfiles: [] }), rule('GET', 'ca-profiles', { caProfiles: [] }),
    rule('GET', 'dns-profiles', { dnsProfiles: [] }), rule('GET', 'jobs', { jobs: [] }), rule('GET', 'consumers', { consumers: [] }), rule('GET', 'users', { users: [] }), rule('GET', 'acme-profiles', { profiles: [] }), rule('GET', 'scep-profiles', { profiles: [] }),
  ];
  // Anything not answered above is recorded and refused, so a forgotten call shows up as a finding.
  const catchAll = { match: (target, verb) => {
    const path = new URL(target).pathname;
    if (!path.startsWith('/api/v1/')) return false;
    unexpected.push(verb + ' ' + path);
    return true;
  }, fulfill: { code: 404, body: { error: 'not found' } } };
  const given = (loggedIn, extra = [], options = {}) => page.rules([...extra, rule('GET', 'auth/options', options), ...base(loggedIn), catchAll]);
  const posts = (endpoint) => page.requests.filter((r) => r.method === 'POST' && new URL(r.url).pathname === '/api/v1/' + endpoint);
  const latest = (endpoint) => JSON.parse(posts(endpoint).at(-1)?.body || 'null');
  const wait = (selector, timeout = 6000) => page.wait(`document.querySelector(${JSON.stringify(selector)})`, selector, timeout);
  const closed = () => page.wait("!document.querySelector('#modal').open", 'closed dialog', 4000);
  const fits = () => page.eval('document.documentElement.scrollWidth <= innerWidth');

  // ---- 1. Sign-in: host adoption is its own choice, unchecked, sent only when ticked -------------
  await page.size(1280, 900);
  await given(null, [rule('POST', 'session', { ...session, hostAdoptionConfirm: true })]);
  await page.goto(url + '/?fixture=adoption-choice#hosts');
  await wait('#signin-admin-options');
  await page.click('#signin-admin-options > summary');
  for (const id of ['#signin-order-install', '#signin-host-adoption', '#signin-renewal'])
    assert.equal(await page.eval(`document.querySelector('${id}').checked`), false, id + ' starts unchecked');
  const labels = await page.eval("[...document.querySelectorAll('#signin-admin-options label.check')].map(l => l.textContent.replace(/\\s+/g, ' ').trim())");
  assert.match(labels[0], /^Certificate orders and platform updates/);
  assert.match(labels[0], /reissue with delivery/);
  assert.doesNotMatch(labels[0], /host/i);
  assert.match(labels[1], /^Host adoption and confirmation/);
  assert.match(labels[1], /Never allows delivery or pairing/);
  assert.equal(await page.eval("getComputedStyle(document.querySelector('.login-admin-state')).display"), 'none', 'no On chip while nothing is ticked');
  await page.check('#signin-host-adoption');
  assert.notEqual(await page.eval("getComputedStyle(document.querySelector('.login-admin-state')).display"), 'none');
  if (capture) await page.shot('signin-host-adoption', { viewport: true });
  await page.fill('#signin-username', 'fixture');
  await page.eval("document.querySelector('#signin-password').value = crypto.randomUUID()");
  await given(session, [rule('POST', 'session', { ...session, hostAdoptionConfirm: true })]);
  await page.click('#sign-in-submit');
  await page.wait("!document.querySelector('#shell').hidden", 'signed in', 6000);
  const signedIn = latest('session');
  assert.equal(signedIn.hostAdoptionConfirm, true);
  assert.equal('orderInstallConfirm' in signedIn, false, 'host adoption never brings the orders choice along');
  assert.equal('renewalConfirm' in signedIn, false);

  // Nothing ticked: no choice is sent at all.
  await given(null, [rule('POST', 'session', session)]);
  await page.goto(url + '/?fixture=no-choice#hosts');
  await wait('#sign-in-form');
  await page.fill('#signin-username', 'fixture');
  await page.eval("document.querySelector('#signin-password').value = crypto.randomUUID()");
  await given(session, [rule('POST', 'session', session)]);
  await page.click('#sign-in-submit');
  await page.wait("!document.querySelector('#shell').hidden", 'signed in without choices', 6000);
  assert.deepEqual(Object.keys(latest('session')).sort(), ['password', 'username']);

  // A server from before the choice refuses the unknown field: said once, cleared, never resent by itself.
  await given(null, [rule('POST', 'session', { error: 'invalid request: not the expected JSON object' }, 400)]);
  await page.goto(url + '/?fixture=old-server#hosts');
  await wait('#sign-in-form');
  await page.click('#signin-admin-options > summary');
  await page.check('#signin-host-adoption');
  await page.fill('#signin-username', 'fixture');
  await page.eval("document.querySelector('#signin-password').value = crypto.randomUUID()");
  const beforeOld = posts('session').length;
  await page.click('#sign-in-submit');
  await page.wait("document.querySelector('#sign-in-error').textContent.includes('host adoption')", 'old server answer', 4000);
  assert.match(await page.text('#sign-in-error'), /does not offer host adoption and confirmation at sign-in yet, so you were not signed in/);
  assert.equal(await page.eval("document.querySelector('#signin-host-adoption').checked"), false);
  assert.equal(await page.eval("document.querySelector('#signin-password').value"), '');
  assert.equal(posts('session').length, beforeOld + 1, 'no automatic second attempt');

  // Changing the account type clears every choice.
  await given(null, [], { ldap: true });
  await page.goto(url + '/?fixture=ldap-source#hosts');
  await wait('#signin-source');
  assert.ok(await page.visible('#signin-ldap-confirm'));
  assert.equal(await page.visible('#signin-admin-options'), false);
  await page.fill('#signin-source', 'local');
  assert.equal(await page.visible('#signin-ldap-confirm'), false);
  await page.click('#signin-admin-options > summary');
  await page.check('#signin-host-adoption');
  await page.check('#signin-order-install');
  await page.fill('#signin-source', 'ldap');
  assert.equal(await page.visible('#signin-admin-options'), false);
  assert.deepEqual(await page.eval("['#signin-order-install','#signin-host-adoption','#signin-renewal'].map(id => document.querySelector(id).checked)"), [false, false, false]);

  // ---- 1b. Approvals: only hostAdoptionConfirm confirms adopting a host ------------------------
  const pending = { id: 'pending', hostname: 'adopt.lab.example', state: 'pending', enrollmentMethod: 'adoption', environment: 'lab',
    address: '192.0.2.17', fingerprint: fp('c'), created: SERVER_TIME };
  const hostRules = (extra = []) => [
    ...extra,
    rule('GET', 'hosts', { hosts: [pending], worker_names: ['worker.lab.example'], worker_port: '9443', agent_packages: [] }),
    rule('GET', 'connection-profiles', { connectionProfiles: [] }),
    rule('POST', 'approvals/preview', { action: 'confirm_worker', required: 'single_use', production: false,
      named: [{ type: 'worker_host', id: pending.id }], productionObjects: [], covered: false, places: [] }),
    rule('POST', 'approvals', { id: 'apr_fixture', kind: 'single_use', action: 'confirm_worker' }, 201),
    rule('POST', 'hosts/pending/confirm', { ...pending, state: 'active', mode: 'inspect' }),
  ];
  const openAdoption = async (label, sessionAnswer) => {
    await given(sessionAnswer, hostRules());
    await page.goto(url + '/?fixture=' + label + '#hosts');
    await wait('[data-action=adopt-host]');
    await page.click('[data-action=adopt-host]');
    await wait('#adopt-matched');
    await page.check('#adopt-matched');
    await page.click('#adopt-confirm');
    await wait('#approval-reason');
  };
  // Orders and updates were chosen, host adoption was not: the password is asked, and the hint names the right choice.
  await openAdoption('orders-only', { ...session, orderInstallConfirm: true });
  assert.ok(await page.visible('#approval-password'), 'the orders choice never confirms a host');
  assert.match(await page.text('#approval-password-hint'), /“Host adoption and confirmation”/);
  await page.key('Escape', 27);
  await closed();
  // A session from before the upgrade has no such field: the password is asked.
  await openAdoption('pre-upgrade', session);
  assert.ok(await page.visible('#approval-password'));
  await page.key('Escape', 27);
  await closed();
  // A stale LDAP session must still ask for a password and omit the local-only tip.
  await openAdoption('ldap-adoption', { ...session, user: { ...session.user, source: 'ldap' }, hostAdoptionConfirm: true });
  assert.ok(await page.visible('#approval-password'));
  assert.match(await page.text('#approval-password-hint'), /LDAP password/);
  assert.doesNotMatch(await page.text('#approval-password-hint'), /at sign-in/);
  await page.key('Escape', 27);
  await closed();
  // The choice was made at sign-in: confirmed with the sign-in, nothing else carried along.
  await openAdoption('adoption-choice', { ...session, hostAdoptionConfirm: true });
  assert.equal(await page.exists('#approval-password'), false);
  assert.match(await page.text('#modal-body'), /confirm with this sign-in/);
  await page.click('#action-submit');
  await closed();
  const adoptApproval = latest('approvals');
  assert.equal(adoptApproval.action, 'confirm_worker');
  assert.equal(adoptApproval.kind, 'single_use');
  assert.equal(adoptApproval.confirmWithSession, true);
  assert.equal('password' in adoptApproval, false);
  assert.deepEqual(adoptApproval.objects, [{ type: 'worker_host', id: pending.id }]);
  assert.ok(posts('hosts/pending/confirm').length >= 1);

  // ---- 2. A host's installed certificates: reported names, VERNIMP's match, and a filter ---------
  const many = Array.from({ length: 7 }, (_, i) => ({ fingerprint: fp(String(i + 1)), not_after: `2027-0${i + 1}-01T00:00:00Z`,
    details: { name: `svc${i + 1}.lab.example`, issuer: 'Lab Issuing CA 2', dns_names: [`svc${i + 1}.lab.example`] } }));
  const inventoryHost = { id: 'web', hostname: 'web01.lab.example', state: 'active', mode: 'inspect', environment: 'lab', address: '198.51.100.35',
    fingerprint: fp('d'), agent_version: '1.6.0', connection_profile_id: 'p', created: SERVER_TIME, last_seen: SERVER_TIME,
    observations: { host_id: 'web', bindings: [], inventory: { observed_at: SERVER_TIME, result: { certificates: [
      { fingerprint: fp('a'), not_after: '2026-12-11T00:00:00Z',
        details: { name: 'Intranet <img src=x onerror="window.__injected=1">', issuer: 'Lab Issuing CA 1',
          dns_names: ['intranet.lab.example', 'www.intranet.lab.example', 'portal.lab.example', 'old.lab.example'], more_dns_names: true } },
      { fingerprint: fp('b'), not_after: '2027-06-01T00:00:00Z', details: {} },
      { fingerprint: fp('e'), not_after: '2027-03-01T00:00:00Z' },
      ...many,
    ], bindings: [], discovery: { coverage: { iis: 'read' }, uses: [{ provider: 'iis', place: 'IIS Default Web Site *:443:', fingerprint: fp('a') }] } } } } };
  const service = { id: 'site', name: 'Intranet site', connectionProfileId: 'p', adapterType: 'hostagent', environment: 'lab', capabilities: [], bindings: [
    { id: 'bind', label: 'IIS site', kind: 'iis', certificateId: 'cert', certificateName: 'Intranet', endpoints: [], versions: [{ number: 3, fingerprint: fp('a'), notAfter: '2026-12-11T00:00:00Z' }] }] };
  await given(session, [
    rule('GET', 'hosts', { hosts: [inventoryHost] }), rule('GET', 'hosts/web', inventoryHost), rule('GET', 'consumers/site', service),
    rule('GET', 'consumers', { consumers: [service] }),
    rule('GET', 'connection-profiles', { connectionProfiles: [{ id: 'p', adapter: 'hostagent', host: 'web01.lab.example', port: 443, name: 'web01' }] }),
  ]);
  const beforeDiagnostics = page.requests.length;
  await page.goto(url + '/?fixture=inventory#hosts?diagnostics=web01.lab.example');
  await wait('#installed-certificates');
  assert.match(await page.text('section[aria-labelledby="agent-diagnostics"]'), /IIS Default Web Site/);
  assert.equal(page.requests.slice(beforeDiagnostics).some(r => r.method === 'POST'), false, 'the tray link cannot start an inspection');
  assert.equal(await page.eval('window.__injected === undefined && !document.querySelector("#installed-certificates img")'), true, 'reported text never becomes markup');
  const first = await page.text('#installed-certificates tbody tr:first-child');
  assert.match(first, /Intranet <img src=x onerror="window.__injected=1">/, 'the reported name is shown as text');
  assert.match(first, /Issuer: Lab Issuing CA 1/);
  assert.match(first, /DNS: intranet\.lab\.example, www\.intranet\.lab\.example, portal\.lab\.example, old\.lab\.example \+ more/);
  assert.match(first, /VERNIMP certificate: Intranet, version 3/);
  assert.match(first, /Expired/);
  assert.match(first, /IIS · IIS Default Web Site \*:443/);
  assert.match(first, /VERNIMP binding: Intranet site/);
  assert.match(await page.text('#installed-certificates'), /No name to show/, 'details {} is told apart');
  assert.match(await page.text('#installed-certificates'), /Name not reported/, 'missing details is told apart');
  assert.equal(await page.exists('#installed-unnamed'), false, 'some certificates have names, so no general note');
  const visibleRows = () => page.eval("[...document.querySelectorAll('#installed-certificates tbody tr')].filter(r => !r.hidden).length");
  assert.equal(await visibleRows(), 10);
  await page.fill('#installed-filter', 'portal.lab');
  assert.equal(await visibleRows(), 1);
  assert.equal(await page.text('#installed-filter-count'), '1 of 10');
  await page.fill('#installed-filter', fp('7').match(/.{2}/g).slice(0, 8).join(':').toUpperCase());
  assert.equal(await visibleRows(), 1, 'a fingerprint typed with colons finds its row');
  await page.fill('#installed-filter', 'issuing svc');
  assert.equal(await visibleRows(), 7);
  await page.fill('#installed-filter', 'nothing-like-this');
  assert.equal(await visibleRows(), 0);
  assert.ok(await page.visible('#installed-filter-empty'));
  await page.click('#installed-filter-clear');
  assert.equal(await visibleRows(), 10);
  if (capture) await page.shot('host-installed-certificates', { viewport: false });
  for (const width of [1024, 390]) {
    await page.size(width, 900);
    assert.ok(await fits(), 'no horizontal scrolling at ' + width);
  }
  await page.size(1280, 900);
  // An inspection from before names: one note, fingerprints still identify each certificate.
  const unnamed = { ...inventoryHost, observations: { ...inventoryHost.observations, inventory: { observed_at: SERVER_TIME, result: {
    certificates: [{ fingerprint: fp('a'), not_after: '2027-01-01T00:00:00Z' }], bindings: [] } } } };
  await given(session, [rule('GET', 'hosts/web', unnamed), rule('GET', 'consumers', { consumers: [] }), rule('GET', 'connection-profiles', { connectionProfiles: [] })]);
  await page.goto(url + '/?fixture=unnamed#hosts/web');
  await wait('#installed-unnamed');
  assert.match(await page.text('#installed-unnamed'), /Names were not part of this inspection/);
  assert.equal(await page.exists('#installed-filter'), false, 'a short list needs no filter');

  // Role edits use the review dialog. Opening it or cancelling must never send a policy.
  const roleHost = { ...unnamed, mode: 'deliver', windows_role_report: 'local:iis+rdgw+rdp_listener' };
  const rolePath = 'hosts/web/windows-roles';
  const savedHost = { ...roleHost, windows_roles: 'iis+ldaps+rdgw+rdp_listener' };
  const roleRead = rule('GET', 'hosts/web', roleHost);
  await given(session, [
    roleRead,
    rule('POST', 'approvals/preview', { action: 'enable_worker_delivery', required: 'none', production: false,
      named: [{ type: 'worker_host', id: 'web' }], productionObjects: [], covered: false, places: [] }),
    { match: (target, verb) => verb === 'POST' && new URL(target).pathname === '/api/v1/' + rolePath,
      fulfill: { get body() { roleRead.fulfill.body = savedHost; return savedHost; } } },
  ]);
  await page.goto(url + '/?fixture=windows-roles#hosts/web');
  await wait('[data-action=review-host-roles]');
  await page.click('section[aria-labelledby="windows-service-roles"] summary');
  await page.check('[name=service-role][value=ldaps]');
  const reviewRoles = async () => {
    await page.click('[data-action=review-host-roles]');
    await wait('#action-submit:not([disabled])');
    assert.match(await page.text('#modal-body'), /Allow changes to.*LDAPS/s);
    assert.equal(latest('approvals/preview').workerHostId, 'web');
  };
  await reviewRoles();
  await page.click('#action-cancel');
  await closed();
  assert.equal(posts(rolePath).length, 0);
  await reviewRoles();
  await page.click('#action-submit');
  await closed();
  assert.deepEqual(latest(rolePath), {
    roles: 'iis+ldaps+rdgw+rdp_listener', previous: '', report: roleHost.windows_role_report,
  });
  // The dialog closes before the host reload. Keep its fixtures until the saved policy is rendered.
  const pendingRoles = 'section[aria-labelledby="windows-service-roles"] [role=status]';
  await wait(pendingRoles);
  assert.match(await page.text(pendingRoles), /Saved in the console.*LDAPS.*Waiting for the agent to confirm/);
  const saves = posts(rolePath);
  assert.equal(saves.length, 1);
  const afterSave = page.requests.slice(page.requests.indexOf(saves[0]) + 1);
  assert.ok(afterSave.some(r => roleRead.match(r.url, r.method)), 'saving roles reloads the host');

  // ---- 3. Retiring an orphaned stopped delivery ----------------------------------------------
  const delivery = (retire) => ({ id: 'dep', certificateId: 'cert', certificateName: 'Intranet', consumerId: 'site', consumerName: 'Intranet site',
    versionNumber: 3, mode: 'deploy', state: 'needs_attention', stage: 'issued', jobId: 'job', objectName: '', bindings: [], endpoints: [],
    updatedAt: SERVER_TIME, observations: [], failure: { code: 'deploy_failed', message: 'The place was removed.' },
    actions: { rollback: { allowed: false }, checkUpload: { allowed: false }, retire } });
  const deliveryRules = (retire, extra = []) => [
    ...extra,
    rule('GET', 'deployments/dep', delivery(retire)),
    rule('GET', 'certificates/cert', { id: 'cert', name: 'Intranet', versions: [], actions: {} }),
    rule('GET', 'consumers/site', { ...service, bindings: [], adapterType: 'local' }),
    rule('GET', 'adapters', { adapters: [{ type: 'local', capabilities: {}, binding_kinds: [] }] }),
  ];
  const selectRetire = async () => {
    await wait('[data-action=retire-delivery]');
    assert.equal(await page.exists('[data-action=retry-delivery]'), false, 'nothing is left to retry');
    assert.match(await page.text('#delivery-next-step'), /Nothing is left to deliver/);
    await page.click('[data-action=retire-delivery]');
    await wait('#retire-submit');
    assert.equal(await page.eval('document.activeElement.id'), 'retire-cancel');
  };
  const openRetire = async (label, extra) => {
    await given(session, deliveryRules({ allowed: true }, extra));
    await page.goto(url + '/?fixture=' + label + '#deployments/dep');
    await selectRetire();
  };
  // Start at the blocked consumer. Retiring the attempt and removing the
  // consumer each require a separate, deliberate action.
  const site = { ...service, bindings: [], adapterType: 'local' };
  const start = page.requests.length;
  await given(session, deliveryRules({ allowed: true }, [
    rule('GET', 'consumers', { consumers: [site] }),
    rule('GET', 'consumers/site', { ...site, retireDeliveryId: 'dep', actions: { remove: { allowed: false } } }),
  ]));
  await page.goto(url + '/?fixture=retire-ok#consumers');
  const more = '[popovertarget="consumer-actions-site"]';
  const removal = '#consumer-actions-site a[href="#consumers/site?review=removal"]';
  await wait(more);
  await page.click(more);
  assert.ok(await page.visible(removal));
  await page.click(removal);
  const review = '#remove-consumer-heading ~ a[href="#deployments/dep"]';
  await wait(review);
  assert.equal(await page.eval('document.activeElement.id'), 'remove-consumer-heading');
  assert.equal(page.requests.slice(start).some(r => r.method !== 'GET'), false, 'review only reads current data');
  assert.equal(await page.exists('[data-action=remove-consumer]'), false);
  await page.click(review);
  await selectRetire();
  const dialog = await page.text('#modal-body');
  assert.match(dialog, /Its record, plan and history stay/);
  assert.match(dialog, /It is not retried/);
  assert.match(dialog, /Nothing is sent to Intranet site and nothing on it changes/);
  if (capture) await page.shot('retire-delivery', { viewport: true });
  await given(session, [
    rule('POST', 'deployments/dep/retire', { deploymentId: 'dep', jobId: 'job', state: 'failed', alertClosed: true }),
    rule('GET', 'deployments/dep', { ...delivery({ allowed: false }), retired: true, state: 'failed' }),
    rule('GET', 'consumers/site', { ...site, actions: { remove: { allowed: true } } }),
    rule('GET', 'adapters', { adapters: [{ type: 'local', capabilities: {}, binding_kinds: [] }] }),
    rule('DELETE', 'consumers/site', null, 204),
  ]);
  const beforeRetire = posts('deployments/dep/retire').length;
  await page.eval("document.querySelector('#retire-submit').click(); document.querySelector('#retire-submit')?.click()");
  await closed();
  assert.equal(posts('deployments/dep/retire').length, beforeRetire + 1, 'sent once');
  assert.ok(posts('deployments/dep/retire').at(-1).headers['Idempotency-Key'], 'sent with an idempotency key');
  await page.wait("document.querySelector('#toast')?.textContent.includes('Delivery retired')", 'retired toast', 4000);
  assert.match(await page.text('#toast'), /alert was closed/);
  await page.wait("document.querySelector('main')?.innerText.includes('Delivery retired.')", 'retired history');
  const back = await page.eval(`[...document.querySelectorAll('main a')].find(a => a.textContent.trim() === 'Review consumer')?.hash`);
  assert.equal(back, '#consumers/site');
  await page.click('main a[href="#consumers/site"]');
  await wait('[data-action=remove-consumer]');
  await page.click('[data-action=remove-consumer]');
  await wait('#remove-consumer-submit');
  assert.equal(await page.eval('document.querySelector("#remove-consumer-submit").disabled'), true);
  await page.fill('#remove-consumer-name', site.name);
  await page.click('#remove-consumer-submit');
  await closed();
  await page.wait("location.hash === '#consumers'", 'back in inventory');
  assert.deepEqual(page.requests.slice(start).filter(r => r.method !== 'GET').map(r => r.method + ' ' + new URL(r.url).pathname),
    ['POST /api/v1/deployments/dep/retire', 'DELETE /api/v1/consumers/site']);

  await openRetire('retire-refused', [rule('POST', 'deployments/dep/retire',
    { error: 'conflict: delivery dep was not retired: a place it planned is still paired; retry it, or remove that binding first' }, 409)]);
  await page.click('#retire-submit');
  await wait('#retire-reload');
  const refused = await page.text('#retire-outcome');
  assert.match(refused, /The delivery was not retired\. A place it planned is still paired/);
  assert.doesNotMatch(refused, /conflict:|dep was/);
  assert.equal(await page.exists('#retire-submit'), false, 'a refusal is not offered again');
  await page.click('#retire-reload');
  await closed();

  await openRetire('retire-unknown', [rule('POST', 'deployments/dep/retire', null, 0)]);
  await page.click('#retire-submit');
  await wait('#retire-reload');
  assert.match(await page.text('#retire-outcome'), /The outcome is unknown\. No answer came from the server\. The delivery may or may not have been retired/);
  assert.equal(await page.exists('#retire-submit'), false, 'read back before trying again');
  await page.click('#retire-reload');
  await closed();

  // Not offered by the server: no action, and the ordinary parked words stay.
  await given(session, deliveryRules({ allowed: false, reason: 'An administrator can retire a stopped delivery whose places were all removed before it changed anything.' }));
  await page.goto(url + '/?fixture=retire-not-offered#deployments/dep');
  await wait('#delivery-next-step');
  assert.equal(await page.exists('[data-action=retire-delivery]'), false);
  assert.doesNotMatch(await page.text('#delivery-next-step'), /Nothing is left to deliver/);

  // ---- 4. Agent codes: what the person can do after each answer --------------------------------
  const hostname = 'dc.lab.example';
  const guest = async (label, submitAnswer) => {
    await page.rules([rule('GET', 'health', { status: 'ok', bootstrapRequired: false }), rule('GET', 'session', {}, 401), rule('GET', 'auth/options', {}),
      ...submitAnswer, catchAll]);
    await page.size(390, 844);
    await page.goto(url + '/?fixture=' + label + '#requests?host=' + hostname);
    await wait('#device-code');
    await page.fill('#device-code', 'ABCDE FGHJK');
    await page.click('#device-form button[type=submit]');
  };
  // 403: the code may have just been used; the agent shows a new one after its next check-in.
  await guest('code-403', [rule('POST', 'device-requests/options', { error: 'forbidden' }, 403)]);
  await page.wait("!document.querySelector('#device-error').hidden", 'refused code', 4000);
  const wrong = await page.text('#device-error');
  assert.match(wrong, /agent shows a new code after its next check-in/);
  assert.match(wrong, /Wait for the new code in the agent tray/);
  assert.ok(await page.visible('#device-code'));
  // 409 while a request is waiting: say so, ask an administrator, and do not ask for another code.
  await guest('code-409', [rule('POST', 'device-requests/options', { destinations: ['auto', 'windows_store'] }),
    rule('POST', 'device-requests', { error: 'conflict: a certificate request for this host is already waiting for review; ask again once an administrator has decided it' }, 409)]);
  await wait('#device-destination');
  await page.fill('#device-destination', 'windows_store');
  await page.click('#device-form button[type=submit]');
  await page.wait("document.querySelector('#device-error').textContent.includes('already waiting')", 'waiting request', 4000);
  const waiting = await page.text('#device-error');
  assert.match(waiting, /Ask an administrator to review it/);
  assert.match(waiting, /You don’t need another code/);
  assert.doesNotMatch(waiting, /fresh code|try again|new code/i);
  assert.equal(await page.visible('#device-code'), false, 'no prompt for another code');
  assert.equal(await page.visible('#device-form button[type=submit]'), false);
  assert.ok(await fits());
  if (capture) await page.shot('device-code-waiting', { viewport: true });
  // 409 for a destination no longer offered: the code still works, the choices are read again.
  await guest('code-destination', [rule('POST', 'device-requests/options', { destinations: ['auto', 'windows_store', 'windows_ldaps'] }),
    rule('POST', 'device-requests', { error: 'conflict: this destination is not offered for this host now; choose one of the destinations listed for it' }, 409)]);
  await wait('#device-destination');
  await page.fill('#device-destination', 'windows_ldaps');
  const optionsBefore = posts('device-requests/options').length;
  await page.click('#device-form button[type=submit]');
  await page.wait("document.querySelector('#device-error').textContent.includes('no longer offered')", 'destination refused', 4000);
  assert.equal(posts('device-requests/options').length, optionsBefore + 1, 'the choices are read again with the same code');
  assert.equal(JSON.parse(posts('device-requests/options').at(-1).body).code, 'ABCDEFGHJK');
  assert.match(await page.text('#device-error'), /the code you entered still works/);
  assert.ok(await page.visible('#device-destination'));
  // 202: waiting for review; the same request may simply have been kept.
  await guest('code-202', [rule('POST', 'device-requests/options', { destinations: ['auto', 'windows_store'] }), rule('POST', 'device-requests', null, 202)]);
  await wait('#device-destination');
  await page.click('#device-form button[type=submit]');
  await page.wait("document.querySelector('#gate').innerText.includes('Request sent')", 'receipt', 4000);
  const receipt = await page.text('#gate');
  assert.match(receipt, /waiting for an administrator’s review/);
  assert.match(receipt, /that request was kept and no second one was made/);
  assert.match(receipt, /the agent shows a new one after its next check-in/);
  await page.size(1280, 900);

  assert.deepEqual(unexpected, [], 'every call of these walks was answered by a fixture');
  assert.deepEqual(page.external(), []);
}
