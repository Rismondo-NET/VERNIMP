// The validation listeners in the console: the form without a credential, a listener that is off,
// the test of a name, and the method of each name of a certificate. Loopback devserver, invented names.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { leafKeys } from './leaf-keys.mjs';

const off = 'the TLS-ALPN-01 listener of this server is off. A server administrator turns it on under Settings > Server settings > Listeners';
const providers = [
  { id: 'first-dns', displayName: 'First DNS', labOnly: false, fields: [{ name: 'api_token', description: 'API token', secret: true, required: true }] },
  { id: 'http-01', displayName: 'HTTP-01 through this server', labOnly: false, challenge: 'http-01', fields: [],
    help: 'VERNIMP answers the CA on port 80 under the name itself. The names must lead to this server, or the web server there must forward /.well-known/acme-challenge/ to it. Wildcards need a DNS provider.' },
  { id: 'tls-alpn-01', displayName: 'TLS-ALPN-01 through this server', labOnly: false, challenge: 'tls-alpn-01', fields: [], problem: off, help: 'VERNIMP answers the CA on port 443.' },
];
const web = { id: 'dns_web', name: 'Web server', provider: 'http-01', challenge: 'http-01', environment: 'staging', zones: ['www.example.test', 'shop.example.test'], status: 'ok' };
const zone = { id: 'dns_zone', name: 'Zone', provider: 'first-dns', environment: 'staging', zones: ['example.test'], status: 'ok' };
const ca = { id: 'ca_1', name: 'Test CA', source: 'acme', environment: 'staging', status: 'ok', directoryUrl: 'https://ca.example.test/directory' };
const template = { id: 'default', name: 'CA defaults', keyPolicies: ['ecdsa-p256', 'rsa-3072'], sanTypes: ['dns'] };
const unreachable = 'Nothing answered at shop.example.test on port 80 (IPv4). Open the port in the firewall and forward it to the validation listener. If the name works from the internet, this server needs a way to reach it too: NAT loopback, or an internal DNS record';

const common = { viaCname: false, wildcardCname: '', profileStatus: 'ok', delaySeconds: 0 };
const plan = { cnamesChecked: true, problem: '', domains: [
  { ...common, domain: 'shop.example.test', names: ['shop.example.test'], method: 'http-01', challenge: 'shop.example.test', record: 'shop.example.test', profileId: web.id, profile: web.name, zone: 'shop.example.test', check: 'name' },
  { ...common, domain: 'shop.example.test', names: ['*.shop.example.test'], method: 'dns-01', challenge: '_acme-challenge.shop.example.test', record: '_acme-challenge.shop.example.test', profileId: zone.id, profile: zone.name, zone: 'example.test', check: 'authoritative' },
] };

test('validation-listener', () => runConsoleWalk('validation-listener', async ({ page, dev, capture, phase }) => {
  const answers = {
    health: { status: 'ok', bootstrapRequired: false },
    session: { user: { id: 'admin', name: 'admin', role: 'admin', source: 'local' }, leafKeys, version: 'test', serverTime: '2026-12-23T09:00:00Z' },
    'console/names': { names: [] }, 'setup-guide': { finished: false }, alerts: { alerts: [] }, approvals: { approvals: [] },
    'dns-profiles': { dnsProfiles: [web, zone] }, 'dns-providers': { providers }, 'ca-profiles': { caProfiles: [ca] }, certificates: { certificates: [] }, 'ca-profiles/ca_1/templates': { templates: [template] }, teams: { teams: [] }, updates: { hold: { active: false }, installedVersion: 'test' },
  };
  let test = { zone: 'shop.example.test', record: 'shop.example.test', ok: false, steps: [{ name: 'reach name', ok: false, detail: unreachable }] };
  const rules = () => page.rules(Object.entries(answers).map(([path, body]) => ({
    match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/' + path, fulfill: { body },
  })).concat([
    { match: (url, method) => method === 'POST' && new URL(url).pathname === '/api/v1/dns-profiles', fulfill: { code: 400, body: { error: 'refused by the test' } } },
    { match: (url, method) => method === 'POST' && new URL(url).pathname === '/api/v1/dns-profiles/dns_web/test', fulfill: { body: test } },
    { match: (url, method) => method === 'POST' && new URL(url).pathname === '/api/v1/dns-plan', fulfill: { body: plan } },
  ]));
  const shot = async (name) => {
    if (!capture) return;
    for (const [width, height] of [[1280, 900], [390, 844]]) for (const scheme of ['light', 'dark']) {
      await page.size(width, height); await page.scheme(scheme); await page.shot(`${name}-${width}-${scheme}`, { viewport: true });
    }
    await page.size(1280, 900); await page.scheme('light');
  };
  await rules();
  await page.size(1280, 900);

  await page.goto(dev.info.url + '/?fixture=listener#settings/dns');
  await page.wait("document.querySelector('[data-action=test-dns][data-id=dns_web]')", 'the profiles', 8000);
  await shot('list');
  const row = await page.eval("document.querySelector('[data-action=test-dns][data-id=dns_web]').closest('tr').textContent");
  assert.match(row, /HTTP-01 through this server/);
  assert.match(row, /Edit names/);
  assert.doesNotMatch(row, /Replace credential/, 'a listener has no credential');
  phase('list');

  await page.click('[data-action=test-dns][data-id=dns_web]');
  await page.wait("document.querySelector('#test-name')", 'the name to test');
  assert.equal(await page.eval("document.querySelector('#test-name').value"), 'www.example.test');
  assert.doesNotMatch(await page.text('#modal'), /approval|TXT/i);
  await shot('test');
  await page.eval("document.querySelector('#test-name').value = 'shop.example.test'");
  const run = "[...document.querySelectorAll('#modal button')].find((b) => /Run the test/.test(b.textContent))";
  await page.eval(run + '.click()');
  await page.wait("document.querySelector('#dns-test-summary')", 'the result');
  assert.match(await page.text('#modal'), /Test failed.*shop\.example\.test.*Nothing answered at shop\.example\.test on port 80 \(IPv4\)\. Open the port/s);
  await shot('test-failed');
  test = { zone: 'www.example.test', record: 'www.example.test', ok: true, steps: [{ name: 'reach name', ok: true, detail: 'found' }] };
  await rules();
  phase('test');

  await page.goto(dev.info.url + '/?fixture=form#settings/dns/new');
  await page.wait("document.querySelector('#dns-form-provider-trigger')", 'the form', 8000);
  const choose = async (label) => {
    await page.click('#dns-form-provider-trigger');
    await page.eval(`[...document.querySelectorAll('#dns-form-provider-options [role=option]')].find((o) => o.textContent.includes('${label}')).click()`);
    await page.settle();
  };
  await choose('TLS-ALPN-01');
  assert.match(await page.text('#dns-form'), /The TLS-ALPN-01 listener of this server is off\. A server administrator turns it on/);
  await shot('form-off');
  await choose('HTTP-01 through');
  const form = await page.text('#dns-form');
  assert.match(form, /Names/);
  assert.match(form, /Wildcards need a DNS provider/);
  assert.doesNotMatch(form, /API token|Zones/);
  await shot('form');
  phase('form');

  await page.goto(dev.info.url + '/?fixture=certificate#certificates/new');
  await page.wait("document.querySelector('#certificate-form')", 'the certificate form', 8000);
  assert.match(await page.text('#certificate-form'), /HTTP-01, names: www\.example\.test, shop\.example\.test/);
  assert.match(await page.text('#certificate-form'), /Wildcards need a provider that writes DNS records/);
  const expected = (names, profiles) => page.eval(`Vernimp.views['certificate-new'].expectedPlan(${JSON.stringify(names)}, ${JSON.stringify(profiles)}).map((r) => r.best?.profile.name || '')`);
  assert.deepEqual(await expected(['shop.example.test', '*.shop.example.test', 'db.example.test'], [web, zone]), ['Web server', 'Zone', 'Zone']);
  assert.deepEqual(await expected(['*.shop.example.test'], [web]), ['']);
  await page.fill('#certificate-form-caProfileId', 'ca_1');
  await page.fill('#certificate-form-names', 'shop.example.test, *.shop.example.test');
  await page.eval("document.querySelectorAll('#certificate-form [name=dnsProfileIds]').forEach((box) => box.checked || box.click())");
  await page.wait("/Under the name itself/.test(document.querySelector('#plan-preview')?.textContent)", 'the plan of the server', 8000);
  await page.eval("document.querySelectorAll('#plan-preview details').forEach((d) => { d.open = true; })");
  assert.match(await page.text('#plan-preview'), /HTTP-01.*Under the name itself.*Web server.*Name shop\.example\.test.*Asks for a test answer under the name.*_acme-challenge\.shop\.example\.test.*Zone example\.test/s);
  assert.match(await page.text('#plan-preview'), /Web server · HTTP-01 · shop\.example\.test/);
  await page.eval("document.querySelector('#plan-preview').scrollIntoView()");
  await shot('certificate');
  phase('certificate');
}));
