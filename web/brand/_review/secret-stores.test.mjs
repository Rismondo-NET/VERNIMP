// A credential from a secret store, in the real console against a stand-in for OpenBao on loopback: the quiet choice beside
// the field, a store added in between without losing what was typed, the test, the change and the way back.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test as step } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-secret-stores-'));
const admin = { username: 'admin', password: randomUUID() }, viewer = { username: 'reader', password: randomUUID() };
const js = JSON.stringify;
let dev, browser, page, s, client, broken = '';

const test = (name, body) => step(name, async () => {
  assert.equal(broken, '', 'an earlier step failed');
  try {
    await body();
    assert.deepEqual(page.problems, [], 'the console reported a problem');
  } catch (error) {
    broken = name;
    error.message += '\nThe page said: ' + await page.eval(`(document.querySelector('#modal[open]') || document.querySelector('#main')).innerText.replace(/\\s+/g, ' ').slice(0, 1500)`).catch(() => '');
    throw error;
  }
});
const get = async (path) => (await client.call('GET', '/api/v1/' + path)).body;
const request = async (path, body, method = 'POST') => {
  const { status, body: result } = await client.call(method, '/api/v1/' + path, body);
  assert.ok(status < 300, `${path} returned ${status}: ${js(result)}`);
  return result;
};
const says = (selector, pattern, p = page) => p.wait(`(() => { const e = document.querySelector(${js(selector)}); return !!e && ${pattern}.test(e.innerText.replace(/\\s+/g, ' ')); })()`, `${selector} to say ${pattern}`, 15000);
const go = async (hash, heading, p = page) => {
  await p.eval(`document.querySelector('#modal').open && document.querySelector('#modal').close(); location.hash = '#settings'`);
  await p.wait(`!document.querySelector('#modal').open && location.hash.startsWith('#settings')`, 'the page in between');
  await p.eval(`location.hash = ${js(hash)}`);
  await p.wait(`${heading}.test(document.querySelector('#main h1')?.textContent || '')`, 'the page ' + hash);
};
const press = (label, root = '#modal') => page.clickText(label, root);
const field = (name) => `#modal [name=${name}]`, own = (name) => `#secret-store [name=${name}]`; // own: of the store, not of the form it was opened from
const visible = (name) => page.eval(`(() => { const e = document.querySelector(${js(field(name))}); return !!e && e.getClientRects().length > 0 && !e.closest('details:not([open])'); })()`);
const shown = (name) => page.wait(`document.querySelector(${js(field(name))})?.getClientRects().length`, name, 12000);
const unfold = (text) => page.eval(`[...document.querySelectorAll('#modal form:not([hidden]) summary')].find((x) => x.textContent === ${js(text)}).click()`);
const typeStore = async (secretId = s.secretStore.secretId) => {
  await page.fill(own('name'), 'OpenBao');
  await page.fill(own('address'), s.secretStore.address);
  await page.fill(own('roleId'), s.secretStore.roleId);
  await page.fill(own('secretId'), secretId);
};
/** Every state fits every width. With VERNIMP_SHOTS it is also kept as a picture. */
const shot = async (name) => {
  for (const width of [390, 768, 1920, 1280]) {
    await page.size(width, width === 390 ? 844 : 900);
    const over = await page.eval(`(() => { const m = document.querySelector('#modal'); return [document.documentElement.scrollWidth - innerWidth, m.open ? m.scrollWidth - m.clientWidth : 0]; })()`);
    assert.ok(Math.max(...over) <= 0, `${name} at ${width}: ${over} px too wide`);
    if (!process.env.VERNIMP_SHOTS || width === 768) continue;
    for (const scheme of ['light', 'dark']) { await page.scheme(scheme); await page.shot(`${name}-${width}-${scheme}`, { viewport: true }); }
  }
  await page.scheme('light');
};
const signIn = async (p, user) => {
  await p.goto(s.url);
  await p.wait(`document.querySelector('#signin-username')?.getClientRects().length`, 'the sign-in');
  await p.fill('#signin-username', user.username);
  await p.fill('#signin-password', user.password);
  await p.click('#sign-in-submit');
  await p.wait(`document.querySelector('#shell:not([hidden]) #main h1')`, 'the console');
};

before(async () => {
  dev = await startDevServer({ root, outDir, go: 'go' });
  s = dev.info;
  client = dev.client();
  await request('bootstrap', { ...admin, token: s.bootstrapToken });
  await request('session', admin);
  browser = await launch({ spki: s.tlsSpkiSha256, shots: process.env.VERNIMP_SHOTS || outDir });
  page = await browser.newPage();
  await signIn(page, admin);
});
after(async () => {
  await browser?.close();
  await dev?.stop();
  await rm(outDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

test('an installation without a store says that nothing is missing', async () => {
  await go('#settings/secret-stores', /^Secret stores$/);
  await says('#main', /No secret stores You can go on entering credentials in VERNIMP\./);
  await shot('01-empty');
});

test('typing stays as it is, and a store added in between keeps what was typed', async () => {
  await page.eval(`location.hash = '#consumers/connections/new'`);
  await shown('adapter');
  await page.fill(field('adapter'), s.adapterType);
  await shown('token');
  assert.equal(await visible('storeId'), false, 'the choice is folded');
  await page.eval(`document.querySelector('#modal [name=environment][value=lab]').click()`);
  await page.fill(field('port'), String(s.device.port));
  await page.eval(`document.querySelector('#modal [name=allowLoopback]').click()`);
  await page.fill(field('host'), s.device.host);
  await page.wait(`document.querySelector('#modal [data-approve-key]')`, 'the certificate of the device', 20000);
  await page.fill(field('token'), 'typed-before');
  await shot('02-typed');
  await unfold('Use a secret store');
  await says('#modal', /There is no secret store yet\. Add a secret store…/);
  await shot('03-no-store-yet');
  await press('Add a secret store…');
  await says('#modal-title', /^Add a secret store$/);
  assert.equal(await visible('host'), false, 'one form at a time');
  // Going back changes nothing.
  await press('Cancel');
  await shown('token');
  assert.equal(await page.eval(`document.querySelector(${js(field('token'))}).value`), 'typed-before');
  await press('Add a secret store…');
  await typeStore();
  await shot('04-add-store-here');
  // The stand-in has a private CA. The server says what is wrong, and only the secret is typed again.
  await press('Add secret store');
  await says('#modal #secret-store-error', /shows a certificate that is not trusted.*Re-enter the cleared secret fields/);
  await unfold('The store uses a private CA');
  await page.fill(own('trustedRootsPem'), s.secretStore.tlsRootsPem);
  await page.fill(own('secretId'), 'wrong');
  await press('Add secret store');
  await says('#modal #secret-store-error', /refused the sign-in\. Check the role ID, the secret ID and the namespace\. Re-enter/);
  await shot('05-sign-in-refused');
  await page.fill(own('secretId'), s.secretStore.secretId);
  await press('Add secret store');
  await shown('storePath');
  assert.equal(await page.eval(`document.querySelector(${js(field('host'))}).value`), s.device.host, 'what was typed is still there');
  assert.equal(await page.eval(`document.querySelector(${js(field('storeId'))}).selectedOptions[0].textContent`), 'OpenBao');
  assert.equal(await visible('token'), false, 'nothing is typed any more');
});

test('the test names the fields and never a value', async () => {
  await page.fill(field('storePath'), 'network/none');
  await press('Test access');
  await says('#modal', /OpenBao has no secret at secret\/network\/none\. Check the mount and the path/);
  await shot('06-path-missing');
  await page.fill(field('storePath'), 'network/firewall');
  await page.fill(field('storeField_credential'), 'password');
  await press('Test access');
  await says('#modal', /VERNIMP can read it\. Fields: owner, token\./);
  await says('#modal', /The secret has no field with this name\. Choose one of its fields\./);
  await page.fill(field('storeField_credential'), 'token');
  assert.ok(!(await page.eval(`document.querySelector('#modal').innerHTML`)).includes(s.device.token));
  await shot('07-tested');
});

test('an answer about another path leaves nothing behind, and the field that was entered stays', async () => {
  const offered = `document.querySelector(${js(field('storeField_credential'))}).list.options.length`;
  assert.equal(await page.eval(offered), 2, 'the fields are offered');
  await page.eval(`(() => { const { api } = window.Vernimp, real = api.call;
    api.call = (name, ...rest) => name !== 'testSecretStore' ? real(name, ...rest) : new Promise((_, no) => { window.answerLate = () => { api.call = real; no(new Error('Invented late failure')); }; }); })()`);
  await press('Test access');
  await page.wait(`!!window.answerLate`, 'the request');
  await page.fill(field('storePath'), 'network/other');
  await page.eval(`answerLate()`);
  await page.wait(`!document.querySelector('#modal [data-test-access]').disabled`, 'the late answer');
  assert.doesNotMatch(await page.eval(`document.querySelector('#modal').innerText`), /Invented late failure|VERNIMP can read it|Reading the names/);
  assert.equal(await page.eval(offered), 0, 'the fields of the other secret are gone');
  assert.equal(await page.eval(`document.querySelector(${js(field('storeField_credential'))}).value`), 'token');
  await press('Test access');
  await says('#modal', /has no secret at secret\/network\/other/);
  await page.fill(field('storePath'), 'network/firewall');
  assert.doesNotMatch(await page.eval(`document.querySelector('#modal').innerText`), /has no secret at/, 'the failure belongs to the path that was asked');
});

test('the connection is saved with the place, and its page says where the credential is', async () => {
  await page.click('#modal [data-approve-key]');
  await press('Add connection');
  await page.wait(`!document.querySelector('#modal').open || !/connections.new/.test(location.hash)`, 'the connection', 20000);
  const [p] = (await get('connection-profiles')).connectionProfiles;
  assert.deepEqual([p.fromStore.mount, p.fromStore.path, p.fromStore.fields], ['secret', 'network/firewall', { credential: 'token' }]);
  // The console tests a new connection itself, and only one test runs at a time.
  let tested;
  for (let i = 0; i < 60 && (!tested || tested.status === 409 && /current operation/.test(tested.body.error)); i++) {
    if (tested) await new Promise((next) => { setTimeout(next, 250); });
    tested = await client.call('POST', `/api/v1/connection-profiles/${p.id}/test-connection`, {});
  }
  assert.ok(tested.status < 300, js(tested));
  await go('#consumers/connections/' + p.id, /./);
  await says('#main', /Read from a secret store: secret\/network\/firewall/);
  await shot('08-connection');
});

test('the page of the stores says who uses one, and does not delete it', async () => {
  await go('#settings/secret-stores', /^Secret stores$/);
  await says('#main', /OpenBao https:\/\/127\.0\.0\.1:\d+ 127\.0\.0\.1/);
  await shot('09-list');
  await page.eval(`document.querySelector('[data-action=delete-secret-store]').click()`);
  await says('#modal', /OpenBao is in use VERNIMP reads these credentials from it\. Replace each one first/);
  await shot('10-in-use');
  await press('Close');
  await page.eval(`document.querySelector('[data-action=test-secret-store]').click()`);
  await shown('storePath');
  await press('Test access');
  await says('#modal', /The sign-in works\./);
  await page.fill(field('storePath'), 'dns/example');
  await press('Test access');
  await says('#modal', /Fields: owner, secret\./);
  await shot('11-test');
});

test('another address asks for the secret ID again', async () => {
  await go('#settings/secret-stores', /^Secret stores$/);
  await page.eval(`document.querySelector('[data-action=edit-secret-store][data-id]').click()`);
  await page.wait(`document.querySelector(${js(own('address'))})`, 'the store');
  assert.equal(await page.eval(`document.querySelector(${js(own('secretId'))}).value`), '');
  await page.fill(own('address'), 'https://bao.example.test:8200');
  await press('Save secret store');
  await says('#modal', /Enter the secret ID again, because the address changes\./);
  await shot('12-change');
  await page.fill(own('address'), s.secretStore.address);
  await page.fill(own('name'), 'Network OpenBao');
  await press('Save secret store');
  await says('#main', /Network OpenBao/);
});

test('the way back is a typed credential, and then the store can go', async () => {
  const [p] = (await get('connection-profiles')).connectionProfiles;
  await go('#consumers/connections/' + p.id, /./);
  await page.eval(`document.querySelector('[data-action=replace-connection]').click()`);
  await page.wait(`document.querySelector(${js(field('storeId'))})?.selectedOptions[0]?.textContent === 'Network OpenBao'`, 'the store that counts today', 15000);
  assert.equal(await page.eval(`document.querySelector(${js(field('storePath'))}).value`), 'network/firewall');
  await shot('13-replace');
  await page.fill(field('storeId'), '');
  await shown('secret');
  await page.fill(field('secret'), s.device.token);
  await press('Replace and check');
  await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close', 20000);
  assert.equal((await get('connection-profiles')).connectionProfiles[0].fromStore, undefined);
  await go('#settings/secret-stores', /^Secret stores$/);
  await says('#main', /Nothing yet/);
  await page.eval(`document.querySelector('[data-action=delete-secret-store]').click()`);
  await says('#modal', /Delete Network OpenBao\?/);
  await press('Delete secret store');
  await says('#main', /No secret stores/);
});

test('a DNS provider takes its secrets from a store and keeps its options typed', async () => {
  const { id } = await request('secret-stores', { name: 'OpenBao', address: s.secretStore.address, trustedRootsPem: s.secretStore.tlsRootsPem, namespace: '', roleId: s.secretStore.roleId, secretId: s.secretStore.secretId });
  const provider = (await get('dns-providers')).providers.find((x) => x.id === 'rfc2136');
  const secrets = provider.fields.filter((f) => f.secret).map((f) => f.name), typed = provider.fields.filter((f) => !f.secret && f.required).map((f) => f.name);
  await page.eval(`location.hash = '#settings/dns/new'`);
  await page.wait(`document.querySelector('#modal [name=provider]')`, 'the form');
  await page.fill(field('provider'), provider.id);
  await shown('credential_' + secrets[0]);
  await page.fill('#modal form [name=name]', 'Example DNS');
  await page.fill(field('zones'), 'example.test');
  await unfold('Use a secret store');
  await page.wait(`document.querySelector(${js(field('storeId'))}).options.length === 3`, 'the store to choose');
  await page.fill(field('storeId'), id);
  for (const name of secrets) assert.equal(await visible('credential_' + name), false);
  for (const name of typed) assert.equal(await visible('credential_' + name), true);
  await page.fill(field('storePath'), 'dns/example');
  await press('Test access');
  await says('#modal', /Fields: owner, secret\./);
  await shot('14-dns');
  // The accounts of acme-dns cannot come from a store. Back at the first provider, the store and the place are still chosen.
  await page.fill(field('provider'), 'acme-dns');
  await page.wait(`!document.querySelector(${js(field('storeId'))})`, 'a provider without the choice');
  await page.fill(field('provider'), provider.id);
  await shown('storeField_secret');
  assert.deepEqual(await page.eval(`[${js(field('storeId'))}, ${js(field('storePath'))}].map((x) => document.querySelector(x).value)`), [id, 'dns/example']);
  await page.fill(field('credential_server'), s.dnsExamples.rfc2136Address);
  await page.fill(field('credential_key_name'), 'example-key.');
  await page.eval(`document.querySelector('#modal [name=allowLoopback]').click()`);
  await press('Add DNS provider');
  await says('#main', /Example DNS Read from a secret store: secret\/dns\/example/);
  await shot('15-dns-list');
});

test('a viewer sees nothing of the stores', async () => {
  await request('users', { ...viewer, role: 'viewer', ownPassword: admin.password });
  const context = await browser.newContext(), p = await browser.newPage({ context });
  await signIn(p, viewer);
  await p.eval(`location.hash = '#settings'`);
  await says('#main', /DNS providers/, p);
  assert.equal(await p.exists('#main a[href="#settings/secret-stores"]'), false);
  await browser.disposeContext(context);
});
