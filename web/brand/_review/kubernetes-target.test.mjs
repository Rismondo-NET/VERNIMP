// The two dialogs of a target that is verified by its CA and lists its places: the connection form with
// the text to apply in the cluster, and the binding form with the list, the typed names and the role.
// The manifest comes from the real loopback server. What the cluster would say is invented.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { sleep } from './browser.mjs';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

const pem = '-----BEGIN CERTIFICATE-----\nSW52ZW50ZWQ=\n-----END CERTIFICATE-----';
const token = [{ alg: 'RS256' }, { sub: 'test' }].map((part) => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.') + '.invented';
const place = (namespace, name, more) => ({ binding: `tls-secret?namespace=${namespace}&secret_name=${name}`, name: `${namespace}/${name}`, managed: true, ...more });
const listed = [
  place('gateway', 'edge-tls'), place('shop', 'shop-tls'),
  place('shop', 'mail-tls', { managed: false, cause: { code: 'kubernetes_secret_owned', severity: 'info', evidence: {},
    summary: 'The secret shop/mail-tls belongs to cert-manager (recognised by cert-manager.io/certificate-name), which would put its own certificate back.' } }),
];
const notAllowed = { code: 'kubernetes_list_not_allowed', severity: 'info', evidence: {}, summary: 'The service account may not list secrets, and does not need to. Enter the namespace and the secret name.' };
const consumer = { id: 'con_test', name: 'Shop cluster', adapter: 'Kubernetes', adapterType: 'kubernetes', connectionProfileId: 'conn_test', connection: 'Cluster one', environment: 'staging', bindings: [], deployments: [], jobs: [] };

await runConsoleWalk('kubernetes target', async ({ page, dev, capture, phase }) => {
  const admin = { username: 'admin', password: randomUUID() };
  const client = dev.client();
  for (const [path, body] of [['bootstrap', { ...admin, token: dev.info.bootstrapToken }], ['session', admin]]) {
    const { status } = await client.call('POST', '/api/v1/' + path, body);
    assert.ok(status < 300, path);
  }
  const { body: { adapters } } = await client.call('GET', '/api/v1/adapters');
  consumer.manifest = adapters.find((a) => a.type === 'kubernetes');
  let inventory = { objects: [], bindings: {}, unmanaged_references: [], places: [], notice: notAllowed };
  const on = (method, path, reply) => ({ match: (url, m) => m === method && new URL(url).pathname === '/api/v1/' + path, get fulfill() { return reply(); } });
  await page.rules([
    on('GET', 'consumers/con_test', () => ({ body: consumer })),
    on('GET', 'certificates', () => ({ body: { certificates: [{ id: 'crt_test', name: 'Shop', names: ['shop.example.test'], environment: 'staging', currentVersion: 1, renewalSource: 'acme' }] } })),
    on('POST', 'connection-profiles/conn_test/inventory', () => ({ body: { inventory, partial: false } })),
    on('POST', 'settings/device-addresses/check', () => ({ body: { answers: [{ address: '192.0.2.10', status: 'allowed' }], environments: { staging: { installed: [], allowed: [] } } } })),
    on('POST', 'connection-profiles', () => ({ code: 400, body: { error: 'stopped here by the test' } })),
    on('POST', 'approvals/preview', () => ({ body: { required: 'none', objects: [] } })),
    on('POST', 'consumers/con_test/bindings', () => ({ code: 400, body: { error: 'stopped here by the test' } })),
  ]);
  const seen = (expression, what) => page.wait(expression, what, 8000);
  const value = (selector) => page.eval(`document.querySelector(${JSON.stringify(selector)}).value`);
  const sent = async (path) => {
    for (let i = 0; i < 80; i++, await sleep(100)) {
      const request = page.requests.findLast((r) => r.method === 'POST' && new URL(r.url).pathname === '/api/v1/' + path);
      if (request) return JSON.parse(request.body);
    }
    assert.fail(`nothing was sent to ${path}: ${await page.text('#modal')}`);
  };
  const looks = async (name) => {
    for (const width of [1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval(`(() => { const d = document.querySelector('#modal'); return document.documentElement.scrollWidth <= innerWidth && (!d.open || d.scrollWidth <= d.clientWidth + 1); })()`), `${name} fits at ${width}`);
      assert.deepEqual((await page.eval(SPACING)).tight, [], `${name} at ${width}: button spacing`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
      }
    }
    await page.size(1280, 900);
  };

  await page.size(1280, 900);
  await page.goto(dev.info.url + '/#consumers/connections/new');
  await seen(`document.querySelector('#signin-username')`, 'the sign-in page');
  await page.fill('#signin-username', admin.username);
  await page.fill('#signin-password', admin.password);
  await page.click('#sign-in-submit');
  await seen(`!document.querySelector('#shell').hidden`, 'the shell');
  await page.eval(`navigator.clipboard.writeText = async (text) => { window.copied = text; }`);
  await page.eval(`location.hash = '#consumers/connections/new'`);

  // ---- the connection ----
  const c = '#connection-form';
  await seen(`document.querySelector('${c}-adapter')`, 'the connection form');
  await page.fill(`${c}-adapter`, 'kubernetes');
  await seen(`document.querySelector('${c}-trustedRootsPem')`, 'the CA field');
  assert.equal(await page.eval(`!!document.querySelector('${c} [data-field=pins]')`), false, 'a pin is no choice');
  assert.equal(await page.eval(`document.querySelector('${c}-trustedRootsPem').checkVisibility()`), true, 'the CA certificate is not folded away');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('${c} .device-trust button')].filter((b) => b.checkVisibility()).map((b) => b.textContent)`), []);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('${c} .snippet summary')].map((s) => s.textContent)`), ['Service account', 'CA certificate and token']);
  await looks('kubernetes-connection');
  await page.click(`${c} .access-help > summary`);
  await page.click(`${c} .snippet summary`);
  await page.click(`${c} .snippet [data-action=copy-snippet]`);
  assert.match(await page.eval('window.copied'), /^apiVersion: v1\nkind: Namespace[\s\S]+type: kubernetes\.io\/service-account-token\n$/);
  await looks('kubernetes-connection-snippet');
  await page.click(`${c}-submit`);
  assert.match(await page.text(`${c}-trustedRootsPem-error`), /CA certificate is required/);
  await page.fill(`${c}-name`, 'Cluster one');
  await page.check(`${c} [name=environment][value=staging]`);
  await page.fill(`${c}-host`, 'api.cluster.example.test');
  await page.fill(`${c}-trustedRootsPem`, 'not a certificate');
  await page.fill(`${c}-token`, token);
  await page.click(`${c}-submit`);
  assert.match(await page.text(`${c}-trustedRootsPem-error`), /BEGIN and END lines/);
  await page.fill(`${c}-trustedRootsPem`, pem);
  await page.click(`${c}-submit`);
  const connection = await sent('connection-profiles');
  assert.deepEqual([connection.pins, connection.trustedRootsPem, connection.token], [[], pem, token]);
  phase('connection');

  // Another target keeps its pins and its folded CA field.
  await page.fill(`${c}-adapter`, 'fortios');
  await seen(`document.querySelector('${c} [data-field=pins]')`, 'the pins');
  await seen(`document.querySelector('${c} [data-inspect-certificate]')?.checkVisibility()`, 'the read of the certificate');
  assert.equal(await page.eval(`!!document.querySelector('${c} .snippet')`), false);

  // ---- the binding ----
  const b = '#binding-form';
  const open = async () => {
    await page.eval(`location.hash = '#consumers'`);
    await seen(`!document.querySelector('${b}')`, 'the form to close');
    await page.eval(`location.hash = '#consumers/con_test/bind?request=req_test'`);
    await seen(`document.querySelector('${b}-listed, ${b} [data-field="param.namespace"]')`, 'the binding form');
  };
  const field = (name) => `${b} [name="${name}"]`;
  const button = `${b} .field > button`;
  const role = () => page.eval(`document.querySelector('${b} .snippet pre')?.textContent || ''`);
  page.clear();
  await page.eval(`V = window.Vernimp; V.ui.requestModalClose()`);
  await page.eval(`document.querySelector('[data-discard-edits]')?.click()`);
  await open();
  assert.equal(await page.text(button), 'Find a TLS secret…');
  assert.match(await page.text(b), /Fill in the fields above to see the access VERNIMP needs there/);
  assert.match(await page.text(b), /an ingress or a gateway.*“bound, not probed \(no endpoint\)”/);
  assert.equal(page.requests.some((r) => r.url.endsWith('/inventory')), false, 'nothing is read before it is asked for');
  await looks('kubernetes-binding');

  // The recommended role cannot list. The names are typed, and the form says why.
  await page.click(button);
  await seen(`document.querySelector('${b} [role=status]')?.textContent.includes('may not list secrets')`, 'the reason');
  assert.equal(await page.eval(`document.activeElement.name`), 'param.namespace');
  await page.fill(field('param.namespace'), 'shop');
  assert.equal(await role(), '');
  await page.fill(field('param.secret_name'), 'Shop"]\nverbs: ["*');
  assert.equal(await role(), '', 'a name that is none does not reach the role');
  await page.fill(field('param.secret_name'), 'shop-tls');
  assert.match(await role(), /name: "vernimp-shop-tls"\n {2}namespace: "shop"[\s\S]+resourceNames: \["shop-tls"\]\n {4}verbs: \["get", "update"\]/);
  assert.doesNotMatch(await role(), /create|\{/);
  await page.fill(field('choice-option-missing_secret'), 'create');
  assert.match(await role(), /verbs: \["create"\]/);
  assert.match(await page.text(`${b} .snippet`), /cannot limit the right to create to one name/);
  await page.click(`${b} .snippet summary`);
  await looks('kubernetes-binding-role');
  await page.click(`${b} .snippet [data-action=copy-snippet]`);
  assert.equal(await page.eval('window.copied'), await role());
  await page.check(`${b} [name=firstDelivery][value=hold]`); // "Save and deliver" goes to the review of "Add a certificate"
  await page.click(`${b}-submit`);
  const binding = await sent('consumers/con_test/bindings');
  assert.deepEqual([binding.kind, binding.params, binding.endpoints], ['tls-secret', { namespace: 'shop', secret_name: 'shop-tls', 'option.missing_secret': 'create' }, []]);
  phase('typed');

  // With a wider role the secrets are offered. Those of other tools are named, not offered.
  inventory = { objects: [], bindings: {}, unmanaged_references: [], places: listed };
  await page.click(button);
  await seen(`document.querySelector('${b}-listed-trigger')`, 'the list');
  await page.click(`${b}-listed-trigger`);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('${b}-listed-options [role=option]')].map((o) => o.textContent.trim())`), ['gateway/edge-tls', 'shop/shop-tls']);
  assert.equal(await page.text('.picker-count'), '2 TLS secrets');
  await looks('kubernetes-binding-list');
  await page.key('ArrowDown', 40);
  await page.key('ArrowDown', 40);
  await page.key('Enter', 13, '\r');
  assert.deepEqual([await value(field('param.namespace')), await value(field('param.secret_name'))], ['shop', 'shop-tls']);
  assert.match(await role(), /resourceNames: \["shop-tls"\]/);
  assert.match(await page.text(`${b} [data-field] , ${b}`), /1 not offered/);
  await page.click(`${b} details:not(.snippet) > summary`);
  await looks('kubernetes-binding-chosen');
  phase('listed');
});
