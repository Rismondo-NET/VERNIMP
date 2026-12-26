import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';
import { leafKeys } from './leaf-keys.mjs';

const at = '2026-10-01T08:00:00Z';

test('the certificate form marks a name that the AD CS CA does not allow', () => runConsoleWalk('certificate-names', async ({ page, dev, capture }) => {
  const answer = (method, path, fulfill) => ({ match: (url, m) => m === method && new URL(url).pathname === '/api/v1/' + path, fulfill });
  const ca = { id: 'ca1', name: 'Corp AD CS', source: 'adcs-agent', environment: 'staging', status: 'ok',
    keyHint: { readAt: at, keyPolicies: ['rsa-3072'] },
    adcs: { hostId: 'one', hostIds: ['one'], agents: [{ id: 'one', name: 'one.example.test' }], caConfig: 'ca.example.test\\Corp', template: 'Web', allowedNames: ['web.example.test'], allowedSuffixes: ['svc.example.test'] } };
  ca.adcs.rootCheck = { agent: 'agent.example.test', readAt: at, found: [{ name: 'Office Root', fingerprint: 'a'.repeat(64) }], selected: [{ name: 'Other Root', fingerprint: 'b'.repeat(64) }] };
  const caProfiles = [ca];
  const refused = 'The certificate authority Corp AD CS does not allow new.svc.example.test. Change the name, or have the allowed names of this CA changed.';
  await page.rules([
    answer('POST', 'certificates', { code: 400, body: { error: 'invalid request: ' + refused, cause: { code: 'ca_names_not_allowed', summary: refused, severity: 'warning', evidence: {} } } }),
    ...Object.entries({ health: { status: 'ok', bootstrapRequired: false }, 'console/names': { names: [] }, 'setup-guide': { finished: true },
      session: { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, leafKeys, version: 'test', serverTime: at },
      updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] }, jobs: { jobs: [] },
      certificates: { certificates: [] }, consumers: { consumers: [] }, bindings: { bindings: [] }, hosts: { hosts: [] },
      'ca-profiles': { caProfiles }, 'ca-catalogue': { entries: [] }, 'dns-profiles': { dnsProfiles: [] },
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
  assert.match(await page.text('#certificate-form [data-field=keyPolicy]'), /suggests RSA 3072/);
  await submit('other.example.test');
  assert.equal(await problem(), 'This CA does not allow other.example.test.');
  assert.equal(sent(), 0, 'nothing is sent for a name that is known to be refused');
  assert.equal(await page.eval("document.querySelector('#plan-preview a').hash"), '#settings/ca/adcs/ca1');
  assert.match(await page.text('#plan-preview'), /does not reach[\s\S]*agent\.example\.test[\s\S]*2026[\s\S]*does not block orders[\s\S]*Office Root[\s\S]*Other Root/);
  assert.equal(await page.eval("document.querySelector('#plan-preview details').open"), true);
  for (const width of [1920, 1280, 390]) {
    await page.size(width, 900);
    assert.ok(await page.eval(`(() => { const d = document.querySelector('#modal'); return document.documentElement.scrollWidth <= innerWidth && d.scrollWidth <= d.clientWidth + 1; })()`), 'width ' + width);
    assert.deepEqual((await page.eval(SPACING)).tight, [], 'button spacing at ' + width);
    for (const scheme of capture ? ['light', 'dark'] : []) {
      await page.scheme(scheme);
      await page.eval("document.querySelector('#plan-preview').scrollIntoView({ block: 'center' })");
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

  // Follow the warning from a fresh draft. The two kinds of CA have different checks.
  await page.goto(dev.info.url + '/?fixture=compare#certificates/new');
  await page.wait("document.querySelector('#plan-preview details')?.open", 'the reported and selected roots');
  caProfiles.push({ id: 'ca2', name: 'Office issuing CA', source: 'vernimp', environment: 'staging' });
  await page.click('#plan-preview a');
  await page.wait("!!document.querySelector('#adcs-form [name=issuerRootsPem]')", 'the saved AD CS profile');
  assert.equal(await page.eval("document.querySelector('#adcs-form [name=name]').value"), ca.name);
  await page.key('Escape', 27);
  await page.wait(`!document.querySelector('#modal').open && !!document.querySelector('a[href="#settings/ca/vernimp/ca2"]')`, 'both CA profiles');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#main [data-action=adcs-list]')].map(b => b.dataset.id)`), ['ca1']);
  assert.equal(await page.eval("document.querySelectorAll('#main [data-action=test-issuing-addresses]').length"), 0);
  for (const width of [1280, 390]) {
    await page.size(width, 900);
    await page.eval(`document.querySelector('a[href="#settings/ca/adcs/ca1"]').scrollIntoView({ block: 'center' })`);
    assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), 'CA list at ' + width);
    for (const scheme of capture ? ['light', 'dark'] : []) {
      await page.scheme(scheme);
      await page.shot(`first-ca-${scheme}-${width}`, { viewport: true });
    }
  }
  assert.equal(sent(), 2, 'following the warning does not issue a certificate');
}));
