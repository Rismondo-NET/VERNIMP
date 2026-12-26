// A form that ends in an approval closes its dialog and opens the approval at once. The browser reports the first
// closing later, when the approval is already open. The approval must not take that for its own closing.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';

const at = '2026-12-11T09:00:00Z';

test('the approval stays after the form that led to it has closed', () => runConsoleWalk('approval-after-form', async ({ page, dev, capture }) => {
  const names = { commonNames: [], dns: ['*.example.test'], ipRanges: [], emailDomains: [], upnSuffixes: [], uriPrefixes: [], subject: [] };
  const profile = { id: 'scp_1', name: 'Printers', caId: 'ca_1', environment: 'production', enabled: true, authorization: 'manual', names, keyTypes: ['rsa-2048'], keyUsages: ['digital_signature'],
    extendedKeyUsages: ['client_auth'], validityDays: 90, allowRenewal: true, renewalDays: 18, maxPerHour: 60, allowHttp: false, status: 'grant_needed', pending: 0, url: 'https://pki.example.test/scep/scp_1', caFingerprint: 'AB:CD' };
  const need = { required: 'single_use', production: true, action: 'scep_grant_create', limits: { singleUse: { defaultMinutes: 60 } }, named: [{ type: 'scep_profile', id: 'scp_1' }],
    objects: [{ type: 'scep_profile', id: 'scp_1', name: 'Printers', environment: 'production' }] };
  const answers = {
    health: { status: 'ok', bootstrapRequired: false }, session: { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at },
    'console/names': { names: [] }, 'setup-guide': { finished: true }, updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] }, jobs: { jobs: [] },
    'dns-profiles': { dnsProfiles: [] }, 'scep-profiles/scp_1': profile, 'scep-profiles/scp_1/requests': { requests: [] },
    'ca-profiles': { caProfiles: [{ id: 'ca_1', name: 'Own CA', source: 'vernimp', environment: 'production' }] },
  };
  const path = (url) => new URL(url).pathname.replace('/api/v1/', '');
  await page.size(1280, 900);
  await page.rules([
    { match: (url, m) => m === 'POST' && path(url) === 'approvals/preview', fulfill: { body: need } },
    { match: (url, m) => m === 'POST' && path(url) === 'approvals', fulfill: { code: 201, body: { id: 'apv_1', kind: 'single_use', state: 'active' } } },
    { match: (url, m) => m === 'POST' && path(url) === 'scep-profiles/scp_1/grant', fulfill: { body: {} } },
    ...Object.entries(answers).map(([name, body]) => ({ match: (url, m) => m === 'GET' && path(url) === name, fulfill: { body } })),
    { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { body: {} } },
  ]);
  const open = () => page.eval(`document.querySelector('#modal').open`);
  const text = () => page.eval(`document.querySelector('#modal-body').textContent.replace(/\\s+/g, ' ').trim()`);

  await page.goto(dev.info.url + '/?fixture=approval#settings/scep/scp_1');
  await page.wait(`!!document.querySelector('[data-action=grant-scep-profile]')`, 'the profile', 8000);
  await page.click('[data-action=grant-scep-profile]');
  await page.wait(`!!document.querySelector('#scep-grant-submit')`, 'the form', 8000);
  await page.click('#scep-grant-submit');
  await page.wait(`/Valid for/.test(document.querySelector('#modal-body').textContent)`, 'the approval', 8000);
  assert.equal(await open(), true);
  assert.match(await text(), /Allow enrollment for Printers.*for 90 days/);
  for (const scheme of capture ? ['light', 'dark'] : []) { await page.scheme(scheme); await page.shot('approval-' + scheme, { viewport: true }); }
  const grants = () => page.requests.filter((r) => r.method === 'POST' && path(r.url) === 'scep-profiles/scp_1/grant');
  assert.equal(grants().length, 0, 'nothing is approved by itself');

  // Its own closing still ends it, with Escape too.
  await page.click('#action-cancel');
  await page.wait(`!document.querySelector('#modal').open && !document.querySelector('#modal-body').textContent`, 'the end of the approval', 8000);

  // The whole way: days, approval, grant.
  await page.click('[data-action=grant-scep-profile]');
  await page.wait(`!!document.querySelector('#scep-grant-submit')`, 'the form again', 8000);
  await page.fill('#scep-grant [name=grantDays]', '30');
  await page.click('#scep-grant-submit');
  await page.wait(`!!document.querySelector('#modal-body input[type=password]')`, 'the password', 8000);
  await page.fill('#modal-body input[type=password]', 'synthetic');
  await page.click('#action-submit');
  await page.wait(`!document.querySelector('#modal').open`, 'the grant', 8000);
  assert.deepEqual(grants().map((r) => JSON.parse(r.body)), [{ grantDays: 30 }]);

  // Closed with X while its question is open, and replaced by another dialog in the same moment: it ends at once as
  // cancelled, although a dialog is open, and its late answer does not draw over the other one.
  for (const how of ['the X', 'nothing but the other dialog']) {
    await page.eval(`(() => {
      window.late = {};
      Vernimp.approvals.perform({ heading: 'First', body: '', confirm: 'Go', declaredNeed: ${JSON.stringify(need)}, subjects: [], request: () => ['session', {}],
        details: () => { window.late.asked = true; return new Promise((done) => { window.late.answer = () => done('Late answer'); }); } }).then((value) => { window.late.result = value === Vernimp.forms.CANCELLED ? 'cancelled' : typeof value; });
    })()`);
    await page.wait('window.late.asked', 'the open question', 8000);
    await page.eval(`(() => {
      ${how === 'the X' ? `document.querySelector('#close-modal').click();` : ''}
      Vernimp.ui.openModal('<p>Second</p>');
      window.late.answer();
    })()`);
    await page.wait('!!window.late.result', `the end of the first dialog after ${how}`, 8000);
    assert.equal(await page.eval('window.late.result'), 'cancelled', how);
    assert.equal(await open(), true, how);
    assert.equal(await text(), '<p>Second</p>', how);
    await page.eval(`Vernimp.ui.closeModal()`);
  }

  // Another version can need another warning, so each choice asks the server again. The list keeps the focus, or the
  // next Arrow Down would go nowhere.
  await page.eval(`(() => {
    const { html } = Vernimp.ui;
    Vernimp.approvals.perform({ heading: 'Redeploy', body: html\`<select id="version-select"><option value="3">3</option><option value="2">2</option><option value="1">1</option></select>\`, confirm: 'Go', noDefault: true,
      question: { action: 'deliver' }, selectedQuestion: () => ({ action: 'deliver', versionId: document.querySelector('#version-select').value }), detailsOn: '#version-select', subjects: [],
      request: () => ['session', {}], details: async () => 'Read' });
  })()`);
  const chosen = () => page.eval(`[document.activeElement.id, document.querySelector('#version-select').value].join()`);
  const asked = () => page.requests.filter((r) => r.method === 'POST' && path(r.url) === 'approvals/preview' && JSON.parse(r.body).versionId).map((r) => JSON.parse(r.body).versionId);
  await page.wait(`/Read/.test(document.querySelector('#modal-body').textContent)`, 'the review', 8000);
  await page.eval(`document.querySelector('#version-select').focus()`);
  for (const version of ['2', '1']) {
    await page.key('ArrowDown', 40);
    await page.wait(`document.querySelector('#version-select')?.value === '${version}' && /Read/.test(document.querySelector('#modal-body').textContent)`, 'version ' + version, 8000);
    assert.equal(await chosen(), 'version-select,' + version);
  }
  assert.deepEqual(asked().slice(-2), ['2', '1']);
}));
