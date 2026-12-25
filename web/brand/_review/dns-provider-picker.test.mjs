// The searchable provider list in the DNS form: order, search, keyboard, focus, field help and the
// request that is sent. Loopback devserver, invented providers and values.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';

const token = { name: 'api_token', description: 'API token', secret: true, required: true, hint: 'Give the token access to this one zone.' };
const named = (id, displayName, more) => ({ id, displayName, labOnly: false, fields: [token], tested: 'Tested against a simulated service only. No use of the real service is recorded.', ...more });
const providers = [
  named('first-dns', 'First DNS', { common: true, help: 'VERNIMP changes only its own TXT values.' }),
  named('second-dns', 'Second DNS', { common: true }),
  ...Array.from({ length: 30 }, (_, i) => named(`other-${i}`, `Other service ${String.fromCharCode(65 + (i % 26))}${i}`)),
  named('zurich-dns', 'Zürich Hosting'),
  named('lab-dns', 'Lab server', { labOnly: true }),
];

test('dns-provider-picker', () => runConsoleWalk('dns-provider-picker', async ({ page, dev, capture, phase }) => {
  const answers = {
    health: { status: 'ok', bootstrapRequired: false },
    session: { user: { id: 'admin', name: 'admin', role: 'admin', source: 'local' }, version: 'test', serverTime: '2026-12-11T09:00:00Z' },
    'console/names': { names: [] }, 'setup-guide': { finished: false }, alerts: { alerts: [] }, approvals: { approvals: [] },
    'dns-profiles': { dnsProfiles: [] }, 'dns-providers': { providers }, updates: { hold: { active: false }, installedVersion: 'test' },
  };
  await page.rules(Object.entries(answers).map(([path, body]) => ({
    match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/' + path, fulfill: { body },
  })).concat([{ match: (url, method) => method === 'POST' && new URL(url).pathname === '/api/v1/dns-profiles', fulfill: { code: 400, body: { error: 'the zone is not valid' } } }]));
  await page.size(1280, 900);
  await page.goto(dev.info.url + '/?fixture=picker#settings/dns/new');
  await page.wait("document.querySelector('#dns-form-provider-trigger')", 'provider choice', 8000);
  const open = () => page.eval("document.querySelector('#dns-form-provider-menu').matches(':popover-open')");
  const shown = () => page.eval("[...document.querySelectorAll('#dns-form-provider-options [role=option]')].map((o) => o.querySelector('span').textContent.trim())");
  const focused = () => page.eval('document.activeElement.id');
  const type = async (text) => { for (const c of text) await page.cdp('Input.insertText', { text: c }); await page.settle(); };
  const value = () => page.eval("document.querySelector('#dns-form-provider').value");

  // The whole catalogue in the server's order, under two headings.
  assert.equal(await page.text('#dns-form-provider-chosen'), 'Choose a provider…');
  await page.click('#dns-form-provider-trigger');
  assert.ok(await open());
  assert.equal(await focused(), 'dns-form-provider-search');
  assert.deepEqual(await shown(), providers.map((p) => p.labOnly ? `${p.displayName} (lab only)` : p.displayName));
  assert.deepEqual(await page.eval("[...document.querySelectorAll('.picker-group')].map((g) => g.textContent)"), ['Most used', 'All other providers']);
  assert.equal(await page.eval("document.querySelector('#dns-form-provider-error').textContent"), '', 'opening the list is not a mistake');
  for (const [width, height] of [[1280, 900], [1280, 560], [390, 844], [320, 640]]) {
    await page.key('Escape', 27);
    assert.equal(await open(), false);
    assert.ok(await page.eval("document.querySelector('#modal').open"), 'Escape closes the list, not the form');
    await page.size(width, height);
    await page.click('#dns-form-provider-trigger');
    const box = await page.eval("(({ left, top, right, bottom, height }) => ({ left, top, right, bottom, height }))(document.querySelector('#dns-form-provider-menu').getBoundingClientRect())");
    assert.ok(box.left >= 0 && box.top >= 0 && box.right <= width && box.bottom <= height && box.height > 180, `${width}x${height} ${JSON.stringify(box)}`);
    if (capture) for (const scheme of ['light', 'dark']) { await page.scheme(scheme); await page.shot(`picker-${width}x${height}-${scheme}`, { viewport: true }); }
  }
  await page.key('Escape', 27);
  await page.size(1280, 900);
  phase('list');

  // Search ignores accents and case, and the arrow keys and Enter choose without sending the form.
  await page.key('ArrowDown', 40);
  assert.ok(await open(), 'the arrow key opens the list');
  await type('zurich');
  assert.deepEqual(await shown(), ['Zürich Hosting']);
  assert.equal(await page.text('.picker-count'), '1 provider');
  await page.key('Enter', 13, '\r');
  assert.equal(await open(), false);
  assert.equal(await value(), 'zurich-dns');
  assert.equal(await focused(), 'dns-form-provider-trigger', 'the focus returns to the choice');
  assert.equal(await page.text('#dns-form-provider-chosen'), 'Zürich Hosting');
  assert.match(await page.text('#dns-form-provider-hint'), /simulated service only/);
  assert.match(await page.text('#dns-form-credential_api_token-hint'), /access to this one zone.*Stored encrypted/);
  await page.click('#dns-form-provider-trigger');
  assert.equal(await page.eval("document.querySelector('.picker-option[aria-selected=true] span').textContent"), 'Zürich Hosting');
  await type('nothing like this');
  assert.deepEqual(await shown(), []);
  assert.match(await page.text('.picker-empty'), /No provider matches/);
  await page.key('Enter', 13, '\r');
  assert.equal(await value(), 'zurich-dns', 'Enter without a match changes nothing');
  await page.key('Escape', 27);
  phase('search');

  // A pointer choice clears the secret that was typed for another provider.
  await page.fill('#dns-form-credential_api_token', 'invented-token-value');
  await page.click('#dns-form-provider-trigger');
  await page.eval("document.querySelector('#dns-form-provider-options [role=option]').click()");
  assert.equal(await value(), 'first-dns');
  assert.equal(await page.eval("document.querySelector('#dns-form-credential_api_token').value"), '');
  assert.match(await page.text('#dns-form-provider-hint'), /only its own TXT values/);

  // A missing choice is named and focused, and nothing is sent.
  await page.fill('#dns-form-provider', '');
  await page.fill('#dns-form-name', 'Example');
  await page.fill('#dns-form-zones', 'example.test');
  await page.click('#dns-form-submit');
  assert.match(await page.text('#dns-form-provider-error'), /Provider is required/);
  assert.equal(await focused(), 'dns-form-provider-trigger');
  assert.ok(page.requests.every((r) => r.method === 'GET'));
  await page.fill('#dns-form-provider', 'second-dns');
  await page.fill('#dns-form-credential_api_token', 'invented-token-value');
  await page.click('#dns-form-submit');
  await page.wait("/zone is not valid/.test(document.querySelector('#dns-form-error').textContent)", 'the refusal', 4000);
  assert.equal(await page.text('#dns-form-provider-chosen'), 'Second DNS', 'a refusal keeps the choice');
  const sent = page.requests.filter((r) => r.method === 'POST');
  assert.equal(sent.length, 1);
  phase('submit');
}));
