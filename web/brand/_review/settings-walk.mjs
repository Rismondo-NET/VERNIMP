// Real console, synthetic API answers only. A server proposal must cause no
// write, even on a failed verification. All hosts here are fixture names.
import assert from 'node:assert/strict';

export async function settingsWalk(page, url, capture) {
  const firstRequest = page.requests.length;
  const agent = 'https://console.lab.example';
  const address = { defaultUrl: '', serverUrl: '', publicUrl: '', agentUrl: '', selectedUrl: '', options: [agent], revision: '1'.repeat(64) };
  const session = { user: { id: 'one', name: 'Lab administrator', role: 'admin', source: 'local' },
    confirmationRules: { revoke: { typedName: true } },
    version: 'test', csrfToken: 'fixture-only', orderInstallConfirm: true, serverTime: '2026-12-11T09:00:00Z' };
  const updates = { hold: { active: false }, installedVersion: '1.0.0', state: 'Ready to install', repository: 'example/repo',
    actions: ['install', 'cancel'], candidate: { version: '2.0.0', releaseId: 2, size: 4000, commit: 'a'.repeat(40) } };
  const cert = { id: 'cert', name: 'Test certificate', names: ['shop.lab.example'], environment: 'production',
    versions: [], currentVersion: 0, state: 'not_issued', actions: { issue: { allowed: true } }, destinations: [], dnsProfiles: [], caProfile: 'Lab' };
  const named = [{ type: 'certificate', id: cert.id }];
  const savedLink = { ...address, agentUrl: agent, selectedUrl: agent };
  const targets = ['files', 'portal', 'portal'].map((host, i) => ({
    id: 'target' + i, label: 'Published application', kind: 'app_proxy_custom_domain', certificateName: cert.name, certificateId: cert.id,
    endpoints: [{ host: host + '.lab.example', port: 443 }], versions: [], params: { application_object_id: 'application-' + i },
  }));
  const version = { id: 'leaf', number: 2, notAfter: '2027-02-01T10:00:00Z', fingerprint: 'a'.repeat(64) };
  const proxy = { id: 'proxy', name: 'Published apps', environment: 'production', adapterType: 'cloud', capabilities: [], bindings: targets };
  const bindings = targets.map((b, i) => {
    const endpoints = [{ ...b.endpoints[0], bindingId: b.id, checkedAt: session.serverTime,
      ...(i ? { servedFingerprint: version.fingerprint, fingerprintMatch: true, nameMatch: true, chainResult: 'trusted' } : { error: 'timeout' }) }];
    return { ...b, endpoints, versions: [version], deployment: { id: 'deployment', jobId: 'live', mode: 'deploy', state: 'succeeded',
      stage: 'verified', versionNumber: 2, versionFingerprint: version.fingerprint, bindings: [{ bindingId: b.id, state: 'verified', verifiable: true }], endpoints } };
  });
  const issued = { ...cert, currentVersion: 2, state: 'valid', versions: [version], notAfter: version.notAfter, renewalSource: 'ari',
    renewalStartsAt: '2027-01-03T10:00:00Z', destinations: [{ ...proxy, bindings }], totalBindings: bindings.length };
  let inspectCertificate = false;
  const agentKinds = ['iis', 'rdgw', 'nginx', 'apache'].map((kind, i) => ({
    kind, description: kind, agent_platform: i < 2 ? 'windows' : 'linux',
  }));
  const worker = { id: 'active', hostname: 'gateway.lab.example', state: 'active', environment: 'production',
    address: '10.0.1.11', mode: 'deliver', fingerprint: 'a'.repeat(64), agent_version: '1.2.3', agent_update_supported: true,
    agent_update_policy: 'automatic', agent_updates: { available_version: '1.2.3', available_sha256: 'b'.repeat(64) } };
  const windowsPolicy = { revision: 3, requests: { enabled: true }, windowsDestinations: { enabled: true },
    windowsGroups: [{ id: 'existing', name: 'Existing group', choice: 'admin', hostIds: ['existing'] }],
    windowsHosts: ['existing', 'active', 'exception'].map(id => ({
      id, hostname: id + '.lab.example', environment: 'lab', choice: id === 'exception' ? 'host' : 'inherit', eligible: true,
    })) };
  let renewal = false, standing = false;
  const grant = { certificateId: cert.id, certificateName: cert.name, certificateNames: cert.names, caProfileName: cert.caProfile,
    environment: cert.environment, scopeHash: 'a'.repeat(64), bindings: [], actions: ['renew'] };
  const parked = { id: 'renewal', state: 'needs_attention', kind: 'issue', subjectType: 'certificate', subjectId: cert.id,
    approvalQuestion: { action: 'standing', certificateId: cert.id }, cause: { code: 'approval_missing' } };
  const given = async (loggedIn, ranges = [], saved = savedLink, config = address, inventory = [cert]) => {
    const rule = (method, path, body, code = 200) => ({
      match: (target, verb) => verb === method && new URL(target).pathname === '/api/v1/' + path,
      fulfill: { code, body },
    });
    await page.rules([
      rule('GET', 'health', { status: 'ok', bootstrapRequired: false }),
      rule('GET', 'hosts/active', worker),
      rule('GET', 'hosts/enrollment-codes', { items: [] }),
      rule('GET', 'hosts', { hosts: [worker, { ...worker, id: 'old', state: 'revoked' }],
        worker_names: ['worker.example.test'], worker_port: '9443',
        agent_packages: [{ platform: 'windows-amd64', version: '1.2.3', setup_sha256: 'd'.repeat(64) }] }),
      rule('GET', 'console/names', { names: [{ name: 'console.lab.example', certificate: 'internal_ca' }] }),
      rule('GET', 'session', loggedIn || {}, loggedIn ? 200 : 401),
      rule('GET', 'auth/options', {}), rule('POST', 'session', session),
      rule('GET', 'setup-guide', { finished: true }), rule('GET', 'alerts', { alerts: [] }),
      rule('GET', 'deployments', { deployments: [] }), rule('GET', 'discovery/summary', { total: 0, byFinding: {} }),
      rule('GET', 'backup-status', { lastBackup: null }), rule('GET', 'notification-channels', { channels: [] }),
      rule('GET', 'settings/production-agent-updates', { default: 'manual', parallel_limit: 2, slots: [], halted: [] }),
      rule('GET', 'settings/access-policy', windowsPolicy), rule('PUT', 'settings/access-policy', windowsPolicy),
      rule('GET', 'updates', updates), rule('POST', 'updates/install', {}, 202),
      rule('GET', 'settings/console-address', config), rule('PUT', 'settings/console-address', saved),
      rule('GET', 'consumers/proxy', proxy),
      rule('DELETE', 'consumers/proxy/bindings/target2', null, 204),
      ...['windows', 'linux'].map(agentPlatform => rule('GET', 'consumers/' + agentPlatform, {
        id: agentPlatform, name: 'Test host', agentPlatform, adapterType: 'agent', capabilities: [], bindings: [],
      })),
      rule('GET', 'adapters', { adapters: [{ type: 'local', capabilities: { in_process: true }, binding_kinds: [{ kind: 'local_name', params: ['name'] }] },
        { type: 'agent', capabilities: { async_external_actor: true }, binding_kinds: agentKinds },
        { type: 'cloud', capabilities: {}, binding_kinds: [{ kind: 'app_proxy_custom_domain' }] }] }), rule('GET', 'certificates/cert', inspectCertificate ? issued : renewal ? { ...cert, latestIssueJob: parked, currentVersion: 1, state: 'renewal_due',
        versions: [{ number: 1, notAfter: '2026-12-19T10:00:00Z' }], renewalSource: 'fraction' } : cert), rule('GET', 'certificates', { certificates: inventory }),
      rule('GET', 'team-access', { teams: [] }), rule('GET', 'approvals', { approvals: inspectCertificate
        ? [{ id: 'standing', certificateId: cert.id, kind: 'standing', state: 'active', actions: ['renew'], bindingIds: bindings.map(b => b.id) }] : [] }), rule('GET', 'users', { users: [] }),
      rule('GET', 'consumers', { consumers: [] }), rule('GET', 'jobs', { jobs: [] }),
      rule('GET', 'ca-profiles', { caProfiles: [] }), rule('GET', 'dns-profiles', { dnsProfiles: [] }),
      rule('GET', 'connection-profiles', { connectionProfiles: [] }), rule('GET', 'acme-profiles', { profiles: [] }), rule('GET', 'scep-profiles', { profiles: [] }),
      rule('PUT', 'certificates/cert/archived', {}, 204),
      rule('POST', 'approvals/preview', standing ? grant : { required: 'single_use', production: true, action: renewal ? 'renew' : 'issue', named }),
      rule('POST', 'approvals', { id: 'approval' }, 201), rule('POST', 'certificates/cert/issue', { id: 'order' }, 202),
      rule('PUT', 'discovery/networks', {}),
      rule('GET', 'discovery/sources', { items: [], scanAllowlist: ranges, networkOverride: !!ranges.length, networkDefaults: [],
        networkPolicyChanged: false, networkRevision: '2'.repeat(64) }), rule('GET', 'discovery/policy', { expiringDays: 14 }),
    ]);
  };
  const wait = selector => page.wait(`document.querySelector('${selector}')`, selector, 6000);
  const close = () => page.wait("!document.querySelector('#modal').open", 'closed dialog', 4000);
  const latest = (method, endpoint) => page.requests.slice(firstRequest).findLast(req => req.method === method && new URL(req.url).pathname === '/api/v1/' + endpoint);
  await page.size(1440, 900);
  await given(null);
  await page.goto(url + '/?fixture=install#settings/updates');
  await wait('#signin-admin-options');
  assert.equal(await page.eval("document.querySelector('#signin-admin-options').open"), false);
  await page.click('#signin-admin-options > summary');
  assert.equal(await page.eval("document.querySelector('#signin-admin-options').open"), true);
  assert.equal(await page.eval("document.querySelector('#signin-order-install').checked"), false);
  assert.equal(await page.eval("document.querySelector('#signin-renewal').checked"), false);
  await page.check('#signin-renewal');
  await page.check('#signin-order-install');
    await page.click('#signin-admin-options > summary');
    assert.equal(await page.eval("document.querySelector('#signin-admin-options').open"), false);
    assert.equal(await page.eval("document.querySelector('.login-admin-state').getClientRects().length > 0"), true);
  await page.fill('#signin-username', 'fixture');
  await page.eval("document.querySelector('#signin-password').value = crypto.randomUUID()");
  await given(session);
  await page.click('#sign-in-submit');
  await wait('[data-action=update-install]');
  assert.equal(JSON.parse(latest('POST', 'session').body).orderInstallConfirm, true);
  assert.equal(JSON.parse(latest('POST', 'session').body).renewalConfirm, true);
  assert.equal('hostAdoptionConfirm' in JSON.parse(latest('POST', 'session').body), false, 'orders and renewal never bring host adoption along');
  const buttons = await page.eval(`[...document.querySelectorAll('[data-action=update-refresh],#update-actions button')].map(b=>{
    const {y, height} = b.getBoundingClientRect(); return [y, height];
  })`);
  assert.equal(buttons.length, 3);
  assert.deepEqual(buttons, Array(3).fill(buttons[0]));
  if (capture) await page.shot('update-actions', { viewport: true });
  await page.click('[data-action=update-install]');
  await wait('#confirm-form-submit');
  assert.equal(await page.exists('#confirm-form input[type=password]'), false);
  assert.match(await page.text('#modal-body'), /confirm with this sign-in/);
  await page.click('#confirm-form-submit');
  await close();
  assert.deepEqual(JSON.parse(latest('POST', 'updates/install').body), { version: '2.0.0', releaseId: 2, confirmWithSession: true });

  // Another tab replacing the session must not silently change who confirms.
  for (const replacement of [{ ...session, csrfToken: 'another-fixture' }, { ...session, user: { ...session.user, id: 'two' } }]) {
    await given(replacement);
    await page.click('[data-action=update-install]');
    await wait('#modal-body [role=alert]');
    assert.match(await page.text('#modal-body'), /sign-in changed/i);
    assert.equal(await page.exists('#confirm-form-submit'), false);
    await page.key('Escape', 27);
    await close();
  }
  await given(session);
  await page.click('#main a[href="#settings/address"]');
  await wait('[data-action=choose-agent-url]');
  await page.click('[data-action=choose-agent-url]');
  await page.fill('#agent-link-selectedUrl', agent);
  await given(session, [], {});
  await page.click('#agent-link-submit');
  await page.wait("document.querySelector('#agent-link-error')?.textContent.includes('did not confirm')", 'missing confirmation', 4000);
  await given(session, [], savedLink, savedLink);
  await page.click('#agent-link-submit');
  await close();
  await page.wait("document.querySelector('#main').textContent.includes('Active address')", 'active tray address', 4000);
  assert.deepEqual(JSON.parse(latest('PUT', 'settings/console-address').body), { selectedUrl: agent, revision: address.revision });

  const start = page.requests.length;
  await page.click('[data-action=edit-server-url]');
  assert.equal(await page.eval("document.querySelector('#server-change').getAttribute('aria-labelledby')"), 'modal-title');
  await page.fill('#server-change-proposal', agent);
  await page.click('#server-change-submit');
  await wait('[data-save]');
  assert.match(await page.text('#modal-body'), /Microsoft sign-in/);
  assert.ok((await page.text('#modal-body')).includes(agent + '/api/v1/auth/entra/callback'));
  assert.ok(page.requests.slice(start).every(req => req.method === 'GET'));
  await given(session, [], { ...savedLink, serverUrl: agent }, { ...savedLink, serverUrl: agent, publicUrl: agent });
  await page.click('[data-save]');
  await close();
  assert.deepEqual(JSON.parse(latest('PUT', 'settings/console-address').body), { serverUrl: agent, revision: address.revision });
  await page.wait("document.querySelector('#main').textContent.includes('Agents use the server address')", 'verified server address', 5000);
  await page.click('[data-action=edit-server-url]');
  await page.fill('#server-change-proposal', '');
  await page.click('#server-change-submit');
  await wait('[data-save]');
  assert.match(await page.text('#modal-body'), /disables inbound ACME enrollment/);
  assert.match(await page.text('#modal-body'), /Agents will use/);
  await page.click('[data-close]');
  await page.eval("location.hash = '#discovery/sources'");
  await wait('[data-action=edit-network-ranges]');
  await page.size(390, 844);
  await page.click('[data-action=edit-network-ranges]');
  for (const value of ['invalid', '10.20.0.1/24', '10.20.0.1\n10.20.0.1/32', 'fd12::1/64', '10.0.0.0/8']) {
    await page.fill('#server-change-proposal', value);
    await page.click('#server-change-submit');
    assert.ok(await page.text('#server-change-proposal-error'), value);
  }
  const ranges = ['10.20.0.0/24', 'fd12::/64'];
  await page.fill('#server-change-proposal', ranges.join('\n'));
  await page.click('#server-change-submit');
  await wait('[data-back]');
  await page.click('[data-back]');
  assert.equal(await page.eval("document.querySelector('#server-change-proposal').value"), ranges.join('\n'));
  await page.click('#server-change-submit');
  await wait('[data-save]');
  assert.ok(!latest('PUT', 'discovery/networks'));
  assert.equal(await page.eval("document.querySelector('#modal').scrollWidth <= document.querySelector('#modal').clientWidth + 1"), true);
  if (capture) await page.shot('network-review', { viewport: true });
  await page.click('[data-save]');
  await page.wait("document.querySelector('#settings-status')?.textContent.includes('Could not confirm')", 'unchanged server', 4000);
  assert.deepEqual(JSON.parse(latest('PUT', 'discovery/networks').body), { scanAllowlist: ranges, networkRevision: '2'.repeat(64) });
  await given(session, ranges);
  await page.click('[data-save]');
  await close();
  await page.wait("document.querySelector('#main').textContent.includes('fd12::/64')", 'active ranges', 4000);
  assert.equal(page.requests.slice(start).filter(r => r.method !== 'GET').length, 2, 'verification never repeats the change');
  await page.click('[data-action=edit-network-ranges]');
  await page.click('[data-reset]');
  await wait('[data-save]');
  await given(session);
  await page.click('[data-save]');
  await close();
  assert.deepEqual(JSON.parse(latest('PUT', 'discovery/networks').body), { useDefault: true, networkRevision: '2'.repeat(64) });
  await page.size(1280, 900);
  await page.eval("location.hash = '#certificates/cert'");
  await wait('[data-action=issue]');
  await page.click('[data-action=issue]');
  await wait('#approval-reason');
  assert.match(await page.text('#modal-body'), /confirm with this sign-in/);
  assert.equal(await page.exists('#approval-password'), false);
  assert.ok(!latest('POST', 'approvals'));
  await page.click('#action-submit');
  await close();
  const approval = JSON.parse(latest('POST', 'approvals').body);
  assert.deepEqual(approval.objects, named);
  assert.equal(approval.action, 'issue');
  assert.equal(approval.kind, 'single_use');
  assert.equal(approval.confirmWithSession, true);
  assert.equal('password' in approval, false);
  assert.ok(latest('POST', 'certificates/cert/issue'));
  renewal = true;
  await given(session);
  await page.goto(url + '/?fixture=due#certificates/cert');
  await wait('[data-action=renew-once]');
  const beforeRenew = page.requests.length;
  await page.click('[data-action=renew-once]');
  await wait('#approval-reason');
  assert.equal(await page.exists('#approval-password'), false);
  await page.click('#action-submit');
  await close();
  const once = JSON.parse(latest('POST', 'approvals').body);
  assert.deepEqual(once.objects, named);
  assert.equal(once.action, 'renew');
  assert.equal(once.renewalJobId, parked.id);
  assert.equal(once.kind, 'single_use');
  assert.equal(once.confirmWithSession, true);
  assert.deepEqual(page.requests.slice(beforeRenew).filter(r => r.method === 'POST').map(r => new URL(r.url).pathname),
    ['/api/v1/approvals/preview', '/api/v1/approvals']);
  inspectCertificate = true;
  await given(session);
  await page.goto(url + '/?fixture=issued#certificates/cert');
  await wait('[data-detail=verified-proxy]');
  assert.match(await page.text('#main .next-step'), /files.lab.example:443/);
  assert.equal(await page.eval("document.querySelector('[data-detail=renewal-approval]').open"), false);
  assert.equal(await page.eval("document.querySelector('[data-detail=verified-proxy]').open"), false);
  assert.equal(await page.eval("document.querySelectorAll('[data-action=probe-binding][data-binding=target0]').length"), 1);
  if (capture) await page.shot('certificate-review', { viewport: true });
  await page.size(390, 844);
  assert.equal(await page.eval('document.documentElement.scrollWidth <= innerWidth'), true);
  await page.click('[data-detail=verified-proxy] summary');
  assert.equal(await page.eval("document.querySelector('[data-detail=verified-proxy]').open"), true);
  const review = '.page-title-actions a[href="#certificates/cert?remove=1"]';
  assert.match(await page.text(review), /Remove from inventory/);
  await page.click(review);
  const target = '[data-action=remove-binding][data-binding=target2]';
  await wait(target);
  assert.match(await page.text('#main'), /Remove bindings first[\s\S]*Published apps[\s\S]*application-2/);
  assert.equal(await page.eval("document.querySelectorAll('[data-action=remove-binding]').length"), 3);
  assert.equal(await page.exists('[data-action=archive-certificate]'), false);
  assert.equal(await page.eval('document.documentElement.scrollWidth <= innerWidth'), true);
  await page.click(target);
  await wait('#action-submit');
  assert.match(await page.text('#modal-body'), /application-2[\s\S]*rollback/);
  await page.click('#action-cancel');
  await close();
  assert.ok(!latest('DELETE', 'consumers/proxy/bindings/target2'));
  await page.size(1280, 900);
  for (const os of ['windows', 'linux']) {
    await page.goto(url + '/?fixture=' + os + '#consumers/' + os + '/bind');
    await wait('#binding-form-kind');
    const choices = await page.eval("[...document.querySelector('#binding-form-kind').options].map(o => o.value).filter(Boolean)");
    assert.deepEqual(choices, os === 'windows' ? ['iis', 'rdgw'] : ['nginx', 'apache']);
  }
  await page.goto(url + '/?fixture=applications#consumers/proxy');
  await wait('[data-detail=binding-target2] summary');
  assert.match(await page.text('[data-detail=binding-target2] summary'), /portal.lab.example:443[\s\S]*application-2/);
  if (capture) await page.shot('binding-list', { viewport: true });
  await page.size(390, 844);
  assert.equal(await page.eval('document.documentElement.scrollWidth <= innerWidth'), true);
  await page.click('[data-detail=binding-target2] summary');
  const remove = '[data-detail=binding-target2] [data-action=remove-binding]';
  await page.click(remove);
  await wait('#action-submit');
  assert.match(await page.text('#modal-body'), /application-2/);
  await page.click('#action-cancel');
  await close();
  assert.ok(!latest('DELETE', 'consumers/proxy/bindings/target2'));
  await page.click(remove);
  await wait('#action-submit');
  await page.click('#action-submit');
  await close();
  assert.deepEqual(page.requests.filter(r => r.method === 'DELETE').map(r => new URL(r.url).pathname),
    ['/api/v1/consumers/proxy/bindings/target2']);
  await page.size(1280, 900);

  await page.goto(url + '/?fixture=update-alignment#hosts/active');
  await wait('[data-action=update-host-agent]');
  const y = await page.eval("[...document.querySelectorAll('[data-action=update-host-agent],[data-action=host-agent-update-policy]')].map(e=>e.getBoundingClientRect().top)");
  assert.equal(y.length, 2);
  assert.ok(Math.abs(y[0] - y[1]) <= 1, JSON.stringify(y));
  assert.ok(await page.exists('a[href="#requests?host=gateway.lab.example"]'));
  await page.click('[data-action=revoke-host]');
  await wait('#approval-confirm');
  assert.match(await page.text('#modal-body'), /Removing the host revokes/);
  await page.click('#action-cancel');
  await close();
  assert.ok(!latest('POST', 'hosts/active/revoke'));
  await page.goto(url + '/?fixture=agent-setup#hosts');
  await wait('[data-action=agent-downloads]');
  assert.ok(await page.exists('details:not([open]) a[href="#hosts/old"]'));
  assert.equal(await page.eval(`document.querySelectorAll('a[href="#hosts/old"]').length`), 1);
  await page.click('[data-action=agent-downloads]');
  await wait('a[href*="windows-amd64?format=configured"]');
  assert.match(await page.text('#modal-body'), /VERNIMP-Setup\.exe/);
  assert.ok(await page.exists('a[href*="windows-amd64?format=exe"]'));
  assert.match(await page.text('#modal-body'), /Download Windows installer/);
  assert.doesNotMatch(await page.text('#modal-body'), /Setup-Agent.ps1/);
  await page.key('Escape', 27);
  await close();
  renewal = inspectCertificate = false;
  standing = true;
  const showApproval = async (label, auth) => {
    await given(auth);
    await page.goto(url + '/?fixture=' + label + '#certificates/cert');
    await wait('[data-action=standing-approval]');
    await page.click('[data-action=standing-approval]');
    await wait('#standing-form-submit');
  };
  await showApproval('login-renewal', { ...session, renewalConfirm: true });
  assert.equal(await page.exists('#standing-form-password'), false);
  await page.click('#standing-form-submit');
  await close();
  const consent = JSON.parse(latest('POST', 'approvals').body);
  assert.equal(consent.confirmWithSession, true);
  assert.equal(consent.kind, 'standing');
  assert.equal('password' in consent, false);
  await showApproval('login-fresh', session);
  assert.ok(await page.visible('#standing-form-password'));
  await page.key('Escape', 27);
  await close();
  await showApproval('login-entra', { ...session, user: { ...session.user, source: 'entra' } });
  assert.equal(await page.exists('#standing-form-password'), false);
  assert.match(await page.text('#modal-body'), /Microsoft/);
  await page.key('Escape', 27);
  await close();
  standing = false;
  await page.click('[data-action=issue]');
  await wait('#action-submit:not([disabled])');
  assert.equal(await page.exists('#approval-password'), false);
  assert.match(await page.text('#modal-body'), /Microsoft/);
  await page.key('Escape', 27);
  await close();

  // The last binding and the certificate have separate confirmations, even after a refresh.
  cert.totalBindings = 1;
  cert.destinations = [{ ...proxy, bindings: [bindings[2]] }];
  await given(session);
  await page.goto(url + '/?fixture=last-binding#certificates');
  const removeFromList = '#main a[href="#certificates/cert?remove=1"]';
  const certMore = '[popovertarget="certificate-actions-cert"]';
  await wait(certMore);
  assert.equal(await page.visible(removeFromList), false);
  await page.click(certMore);
  await wait(removeFromList);
  await page.click(removeFromList);
  await wait(target);
  await page.click(target);
  await wait('#action-submit');
  const beforeRemoval = page.requests.length;
  cert.totalBindings = 0;
  cert.destinations = [];
  await given(session);
  await page.click('#action-submit');
  await close();
  await wait('[data-action=archive-certificate]');
  assert.match(await page.text('#main'), /No bindings remain/);
  assert.deepEqual(page.requests.slice(beforeRemoval).filter(r => r.method !== 'GET').map(r => [r.method, new URL(r.url).pathname]),
    [['DELETE', '/api/v1/consumers/proxy/bindings/target2']]);
  await page.click('[data-action=archive-certificate]');
  await wait('#archive-confirmName');
  await page.key('Escape', 27);
  await close();
  await given(session);
  await page.goto(url + '/?fixture=archive-overview#overview');
  const overviewRemove = '.overview-certificate-list [data-action=archive-certificate]';
  await wait(certMore);
  await page.click(certMore);
  await wait(overviewRemove);
  await page.click(overviewRemove);
  await wait('#archive-confirmName');
  assert.match(await page.text('#modal-body'), /Remove Test certificate from inventory\?[\s\S]*Archived certificates[\s\S]*does not revoke[\s\S]*paused/);
  await page.key('Escape', 27);
  await close();
  await page.click('#find-task');
  await page.fill('#task-query', 'delete certificate');
  await page.click('#task-results a[href="#certificates"]');
  await wait('#main a[href="#certificates/cert"]');
  await page.click('#main a[href="#certificates/cert"]');
  await wait('.page-title-actions [data-action=archive-certificate]');
  await page.click('.page-title-actions [data-action=archive-certificate]');
  await wait('#archive-confirmName');
  await page.key('Escape', 27);
  await close();
  assert.ok(!latest('PUT', 'certificates/cert/archived'));
  for (const archived of [false, true]) {
    cert.archived = archived;
    await given(session);
    await page.goto(url + '/?fixture=archive-' + archived + '#certificates');
    const control = '[data-action=archive-certificate]';
    if (!archived) {
      await wait(certMore);
      await page.click(certMore);
    }
    await wait(control);
    if (archived) await page.click('#archive-history summary');
    assert.match(await page.text(control), archived ? /Restore/ : /Remove/);
    await page.click(control);
    await wait('#archive-confirmName');
    const last = latest('PUT', 'certificates/cert/archived');
    await page.fill('#archive-confirmName', 'other');
    await page.click('#archive-submit');
    assert.equal(latest('PUT', 'certificates/cert/archived'), last);
    await page.fill('#archive-confirmName', cert.name);
    await page.click('#archive-submit');
    await close();
    assert.deepEqual(JSON.parse(latest('PUT', 'certificates/cert/archived').body), { archived: !archived, confirmName: cert.name });
  }
  cert.archived = false;

  // Long names used to push the last column off screen, even on a desktop.
  const longName = { ...cert, name: 'staging-' + 'x'.repeat(57) + '.example.test', names: ['a'.repeat(50) + '.example.test'],
    state: 'valid', notAfter: version.notAfter, currentVersion: 2, caProfile: 'Example-CA-' + 'A'.repeat(53) };
  for (const list of ['certificates', 'overview', 'archived']) {
    const archived = list === 'archived';
    await given(session, [], savedLink, address, [{ ...longName, archived }]);
    await page.goto(url + '/?fixture=archive-width-' + list + '#' + (archived ? 'certificates' : list));
    await wait('[data-action=archive-certificate]');
    if (archived) await page.click('#archive-history summary');
    for (const width of [1280, 1024, 805, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval(`(() => {
        const button = document.querySelector('[popovertarget="certificate-actions-cert"]') || document.querySelector('[data-action=archive-certificate]');
        const wrap = button.closest('.table-wrap');
        const rect = button.getBoundingClientRect();
        return rect.width > 0 && rect.right <= innerWidth && wrap.scrollWidth <= wrap.clientWidth;
      })()`), list + ' actions should fit without horizontal scrolling at ' + width);
    }
  }
  await page.size(1280, 900);

  // An ordinary login retains the existing fresh confirmation.
  await given({ ...session, orderInstallConfirm: false });
  await page.goto(url + '/?fixture=ordinary#settings/updates');
  await wait('[data-action=update-install]');
  await page.click('[data-action=update-install]');
  await wait('#confirm-form-ownPassword');
  assert.equal(await page.eval("document.querySelector('#confirm-form-ownPassword').autocomplete"), 'current-password');
  await page.key('Escape', 27);
  await close();

  await page.click('[data-action=production-agent-policy]');
  await wait('#production-agent-policy-default');
  assert.equal(await page.eval("document.activeElement.id"), 'production-agent-policy-default');
  assert.ok(await page.eval(`['default','parallel_limit'].every(name =>
    document.getElementById('production-agent-policy-' + name).labels.length === 1)`));
  await page.key('Escape', 27);
  await close();
  assert.ok(!latest('PUT', 'settings/production-agent-updates'));

  await page.goto(url + '/?fixture=windows-groups#settings/users');
  await wait('[data-action=windows-group]');
  const addGroup = '[data-action=windows-group]:not([data-id])';
  await page.click(addGroup);
  await wait('#windows-group-form-name');
  assert.equal(await page.exists('#windows-group-form input[value="existing"]'), false, 'a host in another group cannot be selected');
  assert.equal(await page.eval('document.querySelector("#windows-group-form input[name=choice]:checked").value'), 'admin');
  await page.fill('#windows-group-form-name', 'West');
  await page.check('#windows-group-form input[value=active]');
  await page.check('#windows-group-form input[value=exception]');
  for (const width of [1280, 390]) {
    await page.size(width, 900);
    assert.ok(await page.eval('document.querySelector("#modal").scrollWidth <= document.querySelector("#modal").clientWidth'), 'group form fits at ' + width);
  }
  await page.click('#windows-group-form-submit');
  await wait('#confirm-form-ownPassword');
  assert.match(await page.text('#modal-body'), /Individual setting retained/);
  assert.match(await page.text('#modal-body'), /active.lab.example/);
  assert.ok(!latest('PUT', 'settings/access-policy'), 'review does not save the group');
  await page.eval("document.querySelector('#confirm-form-ownPassword').value = crypto.randomUUID()");
  await page.click('#confirm-form-submit');
  await close();
  const sent = JSON.parse(latest('PUT', 'settings/access-policy').body);
  assert.equal(sent.feature, 'windowsGroup');
  assert.equal(sent.revision, 3);
  assert.deepEqual(sent.group, { name: 'West', choice: 'admin', hostIds: ['active', 'exception'] });
  await page.size(1280, 900);
}
