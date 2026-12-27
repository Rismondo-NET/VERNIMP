// Real console, loopback-only browser with synthetic TLS and approval results.
import assert from 'node:assert/strict';
import { leafKeys } from './leaf-keys.mjs';

export async function consoleTLSWalk(page, url, capture) {
  const name = 'console.lab.example';
  const endpoint = { host: '10.0.1.15', port: 8443, environment: 'production', allowLoopback: false };
  const names = [name.toUpperCase(), 'alias.lab.example', '10.0.1.15', '::1'].map(name => ({ name, certificate: 'internal_ca' }));
  const address = { options: ['https://' + name + ':8443'], tlsEndpoint: endpoint };
  const adapter = { type: 'local', display_name: 'VERNIMP console', capabilities: { in_process: true, receives_private_key: true },
    binding_kinds: [{ kind: 'local_name', params: ['name'] }] };
  const profile = { id: 'local-profile', name: adapter.display_name, adapter: adapter.type, environment: endpoint.environment };
  const consumer = { id: 'local-consumer', name: adapter.display_name, connectionProfileId: profile.id,
    environment: endpoint.environment, adapterType: adapter.type, bindings: [] };
  const cert = { id: 'one', name: 'Console wildcard', environment: 'production', caProfile: 'Example issuer', names: ['*.lab.example'],
    state: 'valid', currentVersion: 1, versions: [{ id: 'leaf', number: 1, fingerprint: 'a'.repeat(64), notAfter: '2030-01-01T10:00:00Z' }] };
  const fresh = { ...cert, id: 'new', name, names: [name], currentVersion: 0, versions: [], state: 'not_issued', actions: { issue: { allowed: true } } };
  const consumers = [], connectionProfiles = [];
  const binding = { id: 'homepage', kind: 'local_name', label: 'Console name', params: { name },
    certificateId: cert.id, certificateName: cert.name, versions: cert.versions,
    endpoints: [{ host: endpoint.host, port: endpoint.port, sni: name }] };
  const change = { what: name, from: '', to: cert.versions[0].fingerprint };
  const approval = { required: 'single_use', production: true, action: 'pair',
    named: [{ type: 'consumer', id: consumer.id }, { type: 'certificate', id: cert.id }] };
  const certificates = ['expired', 'revoked', 'paused'].map(state => ({ ...cert, id: state, state }));
  certificates.push({ ...cert, id: 'csr', source: 'csr' }, { ...cert, id: 'wrong', names: ['*.example'] },
    { ...cert, id: 'external', keyDeliveryRestricted: true });
  const session = { user: { id: 'one', role: 'admin', name: 'Admin' }, leafKeys, version: 'test', serverTime: '2026-12-11T09:00:00Z' };
  const answers = {
    policy: { autoRollback: false },
    'settings/mcp': { enabled: true, endpoint: 'https://10.0.1.15:8443/mcp', directoryVerificationDays: 7 },
    'mcp/tokens': { tokens: [] },
    health: { status: 'ok', bootstrapRequired: false }, session, 'setup-guide': { finished: true }, alerts: { alerts: [] },
    updates: { hold: { active: false } }, 'settings/console-address': address, 'console/names': { names }, adapters: { adapters: [adapter] },
    'connection-profiles': { connectionProfiles }, consumers: { consumers }, 'consumers/local-consumer': consumer,
    certificates: { certificates }, 'certificates/one': cert, 'certificates/new': fresh,
    'certificates/signed': { ...cert, id: 'signed', name, names: [name], renewalSource: 'manual', destinations: [], actions: {}, dnsProfiles: [] },
    'certificates/signed/manual': { environment: 'production', pending: { id: 'request', createdAt: session.serverTime } },
    'ca-profiles': { caProfiles: [] },
    'ca-profiles/issuer/templates': { templates: [{ id: 'default', name: 'CA defaults', keyPolicies: ['ecdsa-p256', 'rsa-3072'], sanTypes: ['dns'], allowWildcard: true }] },
    'ca-catalogue': { entries: [{ id: 'test-ca', name: 'Example issuer', directoryUrl: 'https://acme.example/directory', eab: 'none', environment: 'production' }] },
    'dns-providers': { providers: [{ id: 'example', displayName: 'Example DNS', fields: [{ name: 'account', description: 'Account name', required: true }] }] },
    'dns-profiles': { dnsProfiles: [] }, approvals: { approvals: [] }, users: { users: [] }, 'acme-profiles': { profiles: [] }, 'scep-profiles': { profiles: [] },
    // The consumer page reads delivery history to say up front whether removal is possible.
    deployments: { deployments: [] }, hosts: { hosts: [] },
  };
  const writes = [];
  const post = {
    'ca-profiles': () => {
      const ca = { id: 'issuer', name: 'Example issuer', source: 'acme', environment: 'production' };
      answers['ca-profiles'].caProfiles.push(ca);
      return ca;
    },
    'dns-profiles': () => {
      const dns = { id: 'proof', name: 'Example DNS', zones: ['lab.example'], provider: 'example', environment: 'production' };
      answers['dns-profiles'].dnsProfiles.push(dns);
      return dns;
    },
    'certificates/manual': () => ({ id: 'signed' }),
    certificates: () => { certificates.push(fresh); return { id: fresh.id }; },
    'connection-profiles': () => { connectionProfiles.push(profile); return { id: profile.id }; },
    consumers: () => { consumers.push(consumer); return { id: consumer.id }; },
    'approvals/preview': () => approval,
    'consumers/local-consumer/bindings': () => { consumer.bindings.push(binding); return { id: binding.id }; },
    'consumers/local-consumer/preview': () => ({ change, changes: [change], notes: [], objectName: name, objectExists: true }),
  };
  await page.rules([
    { match: (target, method) => method === 'POST' && new URL(target).pathname === '/api/v1/dns-plan',
      fulfill: { body: { domains: [], cnamesChecked: false } } },
    ...Object.entries(answers).map(([path, body]) => ({
      match: (target, method) => method === 'GET' && new URL(target).pathname === '/api/v1/' + path,
      fulfill: { body },
    })),
    ...Object.entries(post).map(([path, answer]) => ({
      match: (target, method) => method === 'POST' && new URL(target).pathname === '/api/v1/' + path,
      fulfill: { code: path.endsWith('/preview') ? 200 : 201, get body() { writes.push(path); return answer(); } },
    })),
  ]);
  const wait = selector => page.wait(`document.querySelector(${JSON.stringify(selector)})`, selector, 5000);
  const review = '#main a[href^="#settings/address/certificate?"]';
  await page.size(1280, 900);
  const first = page.requests.length;
  const requests = () => page.requests.slice(first);
  await page.goto(url + '/?fixture=console-tls#settings/mcp');
  await wait('#mcp-example-url');
  const example = () => page.eval("JSON.parse(document.querySelector('#mcp-client-config').value).mcpServers.vernimp.url");
  assert.equal(await example(), answers['settings/mcp'].endpoint);
  await page.fill('#mcp-example-url', address.options[0] + '/mcp');
  assert.equal(await example(), address.options[0] + '/mcp');
  assert.equal(await page.text('#mcp-endpoint'), answers['settings/mcp'].endpoint);
  assert.ok(requests().every(r => r.method === 'GET'));
  await page.click('#main a[href="#settings/address"]');
  await wait(review);
  assert.equal(await page.eval(`document.querySelectorAll('${review}').length`), 2);
  assert.match(await page.text('#main'), /https:\/\/console\.lab\.example:8443\/mcp/);
  if (capture) await page.shot('console-tls', { viewport: true });
  // A similar host is not covered. The only other eligible certificate
  // is a shared wildcard. Neither may be silently substituted for this name.
  const typo = { ...cert, id: 'typo', name: 'consol.lab.example', names: ['consol.lab.example'] };
  const sibling = { ...cert, id: 'sibling', names: ['*.ad.lab.example'] };
  certificates.push(typo, sibling, cert);
  await page.click(review);
  const create = 'a[href^="#settings/address/certificate/new"]';
  const selection = () => page.eval("document.querySelector('#console-tls-certificateId').value");
  const options = () => page.eval("[...document.querySelectorAll('#console-tls-certificateId option')].map(o=>o.value).filter(Boolean)");
  await wait('#console-tls-submit');
  assert.match(await page.text('#main'), /consol\.lab\.example.*does not cover.*console\.lab\.example/s);
  assert.deepEqual(await options(), [cert.id]);
  assert.equal(await selection(), '');
  await page.click('#console-tls-submit');
  assert.deepEqual(writes, []);
  const reload = '#main [data-action=reload-view]';
  certificates.pop();
  await page.click(reload);
  await page.wait("!document.querySelector('#console-tls-submit') && document.querySelector('#main a[href*=\"certificate/new\"]')", 'refreshed inventory without eligible certificates', 4000);
  await wait(create);
  assert.equal(await page.exists('#console-tls'), false);
  // A manual issuer needs the same DNS name. A query value alone does
  // not make a host eligible. Cancelling leaves the console unchanged.
  const manual = '#main a[href^="#certificates/manual/new"]';
  await page.click('#main details:has(a[href^="#certificates/manual/new"]) > summary');
  await wait(manual);
  await page.click(manual);
  await wait('#manual-csr-form-submit');
  assert.equal(await page.eval("document.querySelector('#manual-csr-form-names').value"), name);
  await page.fill('#manual-csr-form-names', 'different.example');
  await page.click('#manual-csr-form-submit');
  await page.wait("document.querySelector('#manual-csr-form [data-field=names]').textContent.includes('Include console.lab.example')", 'missing console name');
  assert.deepEqual(writes, []);
  await page.fill('#manual-csr-form-names', name);
  await page.click('#manual-csr-form-submit');
  await page.wait("document.querySelector('#main').textContent.includes('Upload the signed certificate to continue setting up HTTPS for console.lab.example')", 'named console CSR awaiting signature');
  assert.deepEqual(writes.splice(0), ['certificates/manual']);
  delete answers['certificates/signed/manual'].pending;
  await page.goto(url + '/?fixture=returned-csr#certificates/signed?for=console&name=' + name);
  await wait('#main a[href="#settings/address/certificate?name=console.lab.example&certificate=signed"]');
  await page.eval("location.hash='#certificates/manual/new?for=console&name=unknown.example'");
  await page.wait("document.querySelector('#main').textContent.includes('Console name unavailable')", 'refused console name');
  assert.equal(await page.exists('#manual-csr-form-submit'), false);
  await page.eval(`location.hash='#settings/address/certificate?name=${name}'`);
  await wait(create);
  await page.click(create);
  const prerequisite = type => `dialog a[href^="#settings/${type}/new?"]`;
  await wait(prerequisite('ca'));
  await page.click(prerequisite('ca'));
  await wait('#ca-form-submit');
  await page.fill('#ca-form-catalogueId', 'test-ca');
  await page.fill('#ca-form-name', 'Example issuer');
  await page.fill('#ca-form-contactEmail', 'owner@example.test');
  await page.click('#ca-form-submit');
  await wait(prerequisite('dns'));
  await page.click(prerequisite('dns'));
  await wait('#dns-form-cancel');
  await page.click('#dns-form-cancel');
  await wait(prerequisite('dns'));
  assert.deepEqual(writes, ['ca-profiles']);
  await page.click(prerequisite('dns'));
  await wait('#dns-form-credential_account');
  await page.fill('#dns-form-name', 'Example DNS');
  await page.fill('#dns-form-zones', 'lab.example');
  await page.fill('#dns-form-credential_account', 'lab');
  await page.click('#dns-form-submit');
  await wait('#certificate-form-submit');
  assert.equal(await page.eval("document.querySelector('#certificate-form-caProfileId').value"), 'issuer');
  assert.equal(await page.eval("document.querySelector('#certificate-form-environment').value"), 'production');
  assert.equal(await page.eval("document.querySelector('#certificate-form [data-field=dnsProfileIds] input:checked').value"), 'proof');
  assert.equal(await page.eval("document.querySelector('#certificate-form-name').value"), name);
  assert.equal(await page.eval("document.querySelector('#certificate-form [data-dns-name]').value"), name);
  await page.click('#certificate-form-submit');
  await wait('#console-tls-submit');
  assert.equal(await page.eval("document.querySelector('#console-tls-certificateId').value"), fresh.id);
  assert.deepEqual(writes, ['ca-profiles', 'dns-profiles', 'certificates']);
  // A newly issued exact certificate takes precedence over a wildcard
  // even when the server lists the wildcard first.
  certificates.unshift(cert);
  Object.assign(fresh, { currentVersion: 1, state: 'valid', versions: cert.versions });
  await page.click(reload);
  await page.wait("document.querySelector('#console-tls')?.textContent.includes('Version 1')", 'refreshed selected version', 4000);
  assert.equal(await selection(), fresh.id);
  assert.deepEqual(await options(), [fresh.id, cert.id]);
  fresh.keyDeliveryRestricted = true;
  await page.click(reload);
  await page.wait("document.querySelector('#main')?.textContent.includes('private key') && !document.querySelector('#console-tls-certificateId')?.value", 'restricted key explained', 4000);
  assert.deepEqual(await options(), [cert.id]);
  assert.equal(await selection(), '');
  delete fresh.keyDeliveryRestricted;
  Object.assign(fresh, { currentVersion: 0, state: 'not_issued', versions: [] });
  await page.click('#main a[href="#settings/address"]');
  await wait(review);
  await page.click(review);
  await wait('#console-tls-submit');
  await page.fill('#console-tls-certificateId', cert.id);
  assert.match(await page.text('#console-tls'), /alias\.lab\.example/);
  assert.deepEqual(await page.eval("[...document.querySelectorAll('#console-tls-certificateId option')].map(o=>o.value).filter(Boolean)"), ['new', 'one']);
  for (const width of [390, 1280]) {
    await page.size(width, 860);
    assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'));
    if (capture) await page.shot('console-certificate-' + width, { viewport: true });
  }
  await page.click('#console-tls-submit');
  await wait('#action-submit');
  assert.match(await page.text('#modal-body'), /console.lab.example/);
  await page.key('Escape', 27);
  await page.wait("!document.querySelector('#modal').open", 'pairing cancelled', 4000);
  // Consumer and Settings entry points must both pin the server's own listener.
  await page.eval("location.hash='#consumers/local-consumer/bind?certificate=new'");
  await page.wait("location.hash.startsWith('#consumers/') && document.querySelector('#main h1')?.textContent.includes('HTTPS for') && document.querySelector('#console-tls-certificateId')?.value === 'new'", 'exact name on the console system', 5000);
  assert.equal(await page.exists('#binding-form'), false);
  await page.eval("location.hash='#consumers/local-consumer/bind?certificate=one'");
  await wait(review);
  await page.click(review);
  await wait('#console-tls-submit');
  assert.equal(await page.eval("document.querySelector('#console-tls-certificateId').value"), cert.id);
  assert.equal(await page.exists('#binding-form'), false);
  assert.ok(await page.eval("location.hash.includes('consumer=local-consumer')"));
  // Even when the server does not need a grant, review is a separate step.
  await page.click('#console-tls-firstDelivery'); // Save only, then deliver explicitly.
  Object.assign(approval, { required: 'none', production: false });
  await page.click('#console-tls-submit');
  await wait('#action-submit');
  assert.match(await page.text('#modal-body'), /10\.0\.1\.15:8443/);
  assert.equal(writes.filter(p => p === 'connection-profiles').length, 1);
  assert.equal(writes.filter(p => p === 'consumers').length, 1);
  assert.ok(writes.includes('approvals/preview'));
  assert.ok(!requests().some(r => r.method === 'POST' && /\/(bindings|deploy|issue)$/.test(r.url) && r.url.includes('local-consumer')));
  await wait('#action-submit:not([disabled])');
  assert.equal(consumer.bindings.length, 0);
  await page.click('#action-submit');
  await wait('#main [data-action=deliver]');
  const created = requests().findLast(r => r.method === 'POST' && r.url.endsWith('/consumers/local-consumer/bindings'));
  assert.deepEqual(JSON.parse(created.body), { certificateId: cert.id, kind: binding.kind, firstDelivery: 'hold', deliveryWindow: 'system:off', params: binding.params, endpoints: binding.endpoints });
  assert.equal(writes.filter(p => p === 'consumers/local-consumer/bindings').length, 1);
  approval.action = 'deliver';
  await page.click('#main [data-action=deliver]');
  await wait('#action-submit:not([disabled])');
  assert.match(await page.text('#modal-body'), /Rollback clears this selection/);
  await page.key('Escape', 27);
  await page.wait("!document.querySelector('#modal').open", 'close review', 4000);
  assert.equal(requests().some(r => r.method === 'POST' && r.url.endsWith('/consumers/local-consumer/deploy')), false);
  // A selected leaf and a historical success do not prove the latest handshake.
  const fp = cert.versions[0].fingerprint;
  Object.assign(names[0], { certificate: 'managed', fingerprint: fp, notAfter: cert.versions[0].notAfter });
  binding.deployment = { id: 'delivery', jobId: 'job', state: 'succeeded', stage: 'verified', mode: 'deploy', versionNumber: 1,
    versionFingerprint: fp, bindings: [{ bindingId: binding.id, state: 'verified', verifiable: true }] };
  const live = binding.endpoints[0];
  Object.assign(live, { checkedAt: '2026-12-11T08:00:00Z', servedFingerprint: fp, fingerprintMatch: true,
    servedNotAfter: names[0].notAfter, chainResult: 'untrusted', nameMatch: true });
  const check = '#main [data-action=probe-binding]';
  await page.goto(url + '/?fixture=untrusted#settings/address');
  await wait(check);
  assert.match(await page.text('#main'), /Fingerprint matches · Trust unconfirmed · Name matches/);
  assert.match(await page.text('#main'), /Served certificate expires/);
  Object.assign(live, { servedFingerprint: 'b'.repeat(64), fingerprintMatch: false, chainResult: 'trusted' });
  await page.goto(url + '/?fixture=mismatch#settings/address');
  await wait(check);
  assert.match(await page.text('#main'), /Review fingerprint · Chain trusted by server/);
  live.configuredReadAt = '2026-12-11T08:30:00Z';
  await page.goto(url + '/?fixture=old-probe#settings/address');
  await wait(check);
  assert.match(await page.text('#main'), /predates the current configuration/);
  assert.doesNotMatch(await page.text('#main'), /Chain trusted by server/);
  delete binding.deployment;
  binding.endpoints = [{ host: endpoint.host, port: endpoint.port, sni: name }];
  profile.environment = 'staging';
  await page.goto(url + '/?fixture=changed-policy#settings/address');
  await wait('#main a[href="#certificates/one"]');
  assert.match(await page.text('#main'), /does not match the listener/);
  assert.equal(await page.exists('#main [data-action=deliver], #main [data-action=retry-delivery], #main [data-action=issue]'), false);
  assert.equal(await page.exists(review), false);
  profile.environment = endpoint.environment;
  Object.assign(binding, { versions: [], certificateId: fresh.id, certificateName: fresh.name });
  // Separate AD CS fixture for the issuance review below.
  answers['ca-profiles'].caProfiles.push({ id: 'enterprise', name: 'Enterprise CA', source: 'adcs-agent', environment: 'production' });
  fresh.caProfileId = 'enterprise';
  for (const state of ['running', 'needs_attention']) {
    fresh.latestIssueJob = { id: 'order', kind: 'issue', state };
    await page.goto(url + '/?fixture=order-' + state + '#settings/address');
    await wait('#main a[href="#certificates/new"]');
    assert.match(await page.text('#main'), state === 'running' ? /Issuance in progress/ : /Review issuance/);
    assert.equal(await page.exists('#main [data-action=issue]'), false);
    assert.ok(requests().some(r => r.url.endsWith('/certificates/new?include=destinations')));
  }
  delete fresh.latestIssueJob;
  approval.action = 'issue';
  await page.goto(url + '/?fixture=ready-to-issue#settings/address');
  await wait('#main [data-action=issue]');
  await page.click('#main [data-action=issue]');
  await page.wait("document.querySelector('#modal-body').textContent.includes('Microsoft AD CS')", 'review AD CS issuance', 4000);
  await page.key('Escape', 27);
  await page.wait("!document.querySelector('#modal').open", 'dismiss issuance', 4000);
  assert.ok(!requests().some(r => r.method === 'POST' && r.url.endsWith('/issue')));
  fresh.currentVersion = 1;
  fresh.state = 'expired';
  await page.goto(url + '/?fixture=expired-version#settings/address');
  await wait('#main a[href="#certificates/new"]');
  assert.match(await page.text('#main'), /Review renewal/);
  assert.equal(await page.exists('#main [data-action=issue], #main [data-action=deliver]'), false);
  await page.eval("location.hash='#settings/address/certificate?name=unapproved.example'");
  await page.wait("document.querySelector('#main').textContent.includes('no longer available')", 'refuse unapproved name', 4000);
  assert.equal(await page.exists('#console-tls-submit'), false);
}
