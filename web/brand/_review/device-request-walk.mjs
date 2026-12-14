import assert from 'node:assert/strict';

// Browser fixtures use only synthetic data. No request should create a login,
// a binding or an order as a side effect of opening the link or approving.
export async function deviceRequestWalk(page, url, setAnswers, base) {
  const hostname = 'dc.lab.example.test';
  const link = '#requests?host=' + hostname;
  const route = (method, path, fulfill) => ({
    match: (url, verb) => verb === method && new URL(url).pathname === '/api/v1/' + path,
    fulfill,
  });
  const first = page.requests.length;
  const writes = () => page.requests.slice(first).filter(r => r.method === 'POST');
  await page.size(390, 844);
  await setAnswers({ health: base.health, 'auth/options': {} }, [
    route('GET', 'session', { code: 401, body: { error: 'sign in' } }),
    route('POST', 'device-requests/options', { body: { destinations: ['auto', 'windows_store', 'windows_ldaps'] } }),
    route('POST', 'device-requests', { code: 202, text: '' }),
  ]);
  await page.goto(url + '/?fixture=guest' + link);
  const waitForm = () => page.wait("document.querySelector('#device-code')", 'request with a local code', 5000);
  await waitForm();
  assert.match(await page.text('#gate'), /dc\.lab\.example\.test/);
  assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'));
  await page.click('#device-sign-in');
  await page.wait("document.querySelector('#sign-in-form')", 'optional sign-in', 5000);
  assert.equal(await page.eval('location.hash'), link);
  await page.clickText('Request with an agent code instead', '#gate');
  await waitForm();
  await page.fill('#device-code', 'ABCDE');
  await page.click('#device-form button[type=submit]');
  assert.match(await page.text('#device-error'), /10 characters/);
  assert.equal(writes().length, 0);
  await page.fill('#device-code', 'ABCDE FGHJK');
  await page.click('#device-form button[type=submit]');
  await page.wait("document.querySelector('#device-destination')", 'inspected choices', 5000);
  await page.fill('#device-destination', 'windows_ldaps');
  await page.click('#device-form button[type=submit]');
  await page.wait("document.querySelector('#gate').innerText.includes('Request sent')", 'guest receipt', 5000);
  assert.equal(await page.exists('#device-code'), false);
  assert.equal(writes().length, 2);
  assert.deepEqual(JSON.parse(writes()[1].body), { hostname, code: 'ABCDEFGHJK', destination: 'windows_ldaps' });
  assert.ok(page.requests.slice(first).every(r => !r.url.includes('ABCDE')));

  const host = { hostname, id: 'worker', state: 'active', mode: 'inspect', connection_profile_id: 'p', agent_version: '1.4.0',
    environment: 'lab', observations: { inventory: { result: { discovery: { coverage: { ldaps: 'read', iis: 'absent' }, uses: [] } } } } };
  const consumer = { id: 'site', name: 'Domain controller', connectionProfileId: 'p', adapterType: 'hostagent', environment: 'lab' };
  const adapter = { type: 'hostagent', capabilities: { async_external_actor: true }, binding_kinds: [
    { kind: 'windows_store', agent_platform: 'windows', certificate_store: true, read_back_only: true },
    { kind: 'ldaps', agent_platform: 'windows', params: ['dc_fqdn'], endpoint_from_target: true },
    { kind: 'iis', agent_platform: 'windows' },
  ] };
  const answers = { ...base, hosts: { hosts: [host] }, 'hosts/worker': host, adapters: { adapters: [adapter] },
    consumers: { consumers: [consumer] }, 'connection-profiles': { connectionProfiles: [{ id: 'p', adapter: adapter.type, environment: 'lab' }] },
    'device-requests': { items: [{ hostname, id: 'drq', hostId: host.id, environment: 'lab', destination: 'windows_ldaps', createdAt: base.session.serverTime }] } };
  await setAnswers(answers, [route('POST', 'device-requests/drq/decision', { code: 204, text: '' })]);
  await page.size(1280, 900);
  await page.goto(url + '/?fixture=review#requests');
  await page.wait("document.querySelector('[data-action=review-device-request]')", 'incoming device request', 5000);
  await page.click('[data-action=review-device-request]');
  assert.match(await page.text('#modal-body'), /Nothing is issued or installed/);
  await page.click('[data-decision=approve]');
  const choices = () => page.wait("document.querySelector('#request-place')", 'direct certificate setup', 5000);
  await choices();
  assert.equal(writes().length, 3);
  assert.deepEqual(JSON.parse(writes()[2].body), { decision: 'approve' });
  assert.equal(await page.eval("document.querySelector('#request-place').value"), 'ldaps');
  assert.equal(await page.exists('#request-place option[value=iis]'), false);
  assert.equal(await page.exists('[data-action=host-mode]'), true);
  await page.goto(url + '/?fixture=signed-in' + link);
  await choices();
  assert.equal(await page.exists('#device-code'), false);
  await page.fill('#request-place', 'windows_store');
  await page.click('[data-action=choose-device-certificate][data-use=new]');
  await page.wait("location.hash.startsWith('#certificates/new?')", 'new certificate with destination', 5000);
  const query = new URLSearchParams((await page.eval('location.hash')).split('?')[1]);
  assert.equal(query.get('consumer'), 'site');
  assert.equal(query.get('kind'), 'windows_store');
  assert.equal(query.get('host'), hostname);
  assert.equal(writes().length, 3);

  await setAnswers({ ...base, session: { ...base.session, user: { id: 'view', name: 'Viewer', role: 'viewer', source: 'local' } } });
  await page.goto(url + '/?fixture=no-team' + link);
  await page.wait("document.querySelector('[data-action=request-with-code]')", 'no team fallback', 5000);
  await page.click('[data-action=request-with-code]');
  await waitForm();
  await page.click('#device-sign-in');
  assert.equal(await page.exists('#device-code'), false);
  assert.equal(writes().length, 3);
}
