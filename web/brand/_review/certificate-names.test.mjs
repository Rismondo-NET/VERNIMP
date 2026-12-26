import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

const at = '2026-10-01T08:00:00Z';

test('the certificate form marks a name that the AD CS CA does not allow', () => runConsoleWalk('certificate-names', async ({ page, dev, capture }) => {
  const answer = (method, path, fulfill) => ({ match: (url, m) => m === method && new URL(url).pathname === '/api/v1/' + path, fulfill });
  const ca = { id: 'ca1', name: 'Corp AD CS', source: 'adcs-agent', environment: 'staging', status: 'ok',
    adcs: { hostId: 'one', hostIds: ['one'], agents: [{ id: 'one', name: 'one.example.test' }], caConfig: 'ca.example.test\\Corp', template: 'Web', allowedNames: ['web.example.test'], allowedSuffixes: ['svc.example.test'] } };
  const refused = 'The certificate authority Corp AD CS does not allow new.svc.example.test. Change the name, or have the allowed names of this CA changed.';
  await page.rules([
    answer('POST', 'certificates', { code: 400, body: { error: 'invalid request: ' + refused, cause: { code: 'ca_names_not_allowed', summary: refused, severity: 'warning', evidence: {} } } }),
    ...Object.entries({ health: { status: 'ok', bootstrapRequired: false }, 'console/names': { names: [] }, 'setup-guide': { finished: true },
      session: { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at },
      updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] }, jobs: { jobs: [] },
      certificates: { certificates: [] }, consumers: { consumers: [] }, bindings: { bindings: [] }, hosts: { hosts: [] },
      'ca-profiles': { caProfiles: [ca] }, 'dns-profiles': { dnsProfiles: [] },
      'ca-profiles/ca1/templates': { templates: [{ id: 'default', name: 'CA defaults', isDefault: true, keyPolicies: ['rsa-3072'], sanTypes: ['dns'], subjectFields: {}, allowWildcard: true }] },
    }).map(([path, body]) => answer('GET', path, { body })),
    { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { body: {} } },
  ]);
  const sent = () => page.requests.filter((r) => r.method === 'POST' && r.url.endsWith('/api/v1/certificates')).length;
  const problem = () => page.text('#certificate-form [data-field=names] .field-error');
  const submit = async (name) => {
    await page.fill('#certificate-form [data-dns-name]', name);
    await page.click('#certificate-form-submit');
  };
  await page.goto(dev.info.url + '/?fixture=names#certificates/new');
  await page.wait(`!!document.querySelector('#certificate-form [data-dns-name]')`, 'the form', 8000);
  await page.wait(`document.querySelector('#plan-preview').textContent.includes('This CA allows web.example.test, names under svc.example.test.')`, 'the allowed names', 5000);
  await page.fill('#certificate-form [name=name]', 'Outside');
  await submit('other.example.test');
  assert.equal(await problem(), 'This CA does not allow other.example.test.');
  assert.equal(sent(), 0, 'nothing is sent for a name that is known to be refused');
  for (const width of [1280, 390]) {
    await page.size(width, 900);
    assert.ok(await page.eval(`(() => { const d = document.querySelector('#modal'); return document.documentElement.scrollWidth <= innerWidth && d.scrollWidth <= d.clientWidth + 1; })()`), 'width ' + width);
    assert.deepEqual((await page.eval(SPACING)).tight, [], 'button spacing at ' + width);
    for (const scheme of capture ? ['light', 'dark'] : []) {
      await page.scheme(scheme);
      await page.shot(`names-${scheme}-${width}`, { viewport: true });
    }
  }
  await page.size(1280, 900);
  // The same name written another way is allowed.
  await submit('NEW.Svc.Example.Test.');
  await page.wait(`document.querySelector('#certificate-form [data-field=names] .field-error').textContent === ${JSON.stringify(refused)}`, 'the answer to an absolute name', 5000);
  assert.equal(sent(), 1);
  // The rules of the CA changed after the page was loaded: the server says it, at the same field.
  await submit('new.svc.example.test');
  await page.wait(`document.querySelector('#certificate-form [data-field=names] .field-error').textContent === ${JSON.stringify(refused)}`, 'the refusal of the server', 5000);
  assert.equal(sent(), 2);
}));
