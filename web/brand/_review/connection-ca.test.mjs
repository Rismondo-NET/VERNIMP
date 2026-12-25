// Replacing the CA certificate of a saved connection: what is shown, compared and sent.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function consoleFor(role) {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {} }, actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { role } }, redraw() {} }, settingsTitle: () => '', confirm: { note: () => '' }, handlers,
    api: { isSample: () => false, ApiError: class extends Error { constructor(message, extra) { super(message); Object.assign(this, extra); } } },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test', hash: '' }, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'tables', 'model', 'views-settings', 'views-secret-stores']) vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  return V;
}
const certificate = (n) => ({ subject: `CN=Example CA ${n}`, issuer: `CN=Example CA ${n}`, fingerprint: String(n).repeat(64), notAfter: '2030-01-01T00:00:00Z' });
const page = (extra) => ({ pins: [], trustedRoots: true, trustedCertificates: [certificate(1)], approval: { required: 'none' },
  profile: { id: 'con', name: 'Example cluster', host: 'cluster.example.test', port: 6443, environment: 'lab', pins: [] }, ...extra });
const pem = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----';

test('the page names what verifies the connection and offers its replacement', () => {
  const view = consoleFor('admin').views['connection-pins'];
  assert.equal(view.title(page()), 'CA certificate of Example cluster');
  const text = view.render(page()).text;
  assert.match(text, /CN=Example CA 1/);
  assert.match(text, new RegExp('1'.repeat(64)));
  assert.match(text, /data-action="replace-connection-ca"/);
  const pinned = page({ pins: ['ab'.repeat(32)], trustedRoots: false, trustedCertificates: [] });
  assert.equal(view.title(pinned), 'Pinned keys of Example cluster');
  assert.doesNotMatch(view.render(pinned).text, /replace-connection-ca|CA certificates/);
  assert.match(view.render(page({ trustedCertificates: [] })).text, /cannot be read/);
  // With both, the page must not say that only a pinned key is accepted.
  const both = view.render(page({ pins: ['ab'.repeat(32)] })).text;
  assert.match(both, /one of the pinned keys, or a certificate that leads to one of the CA certificates/);
  assert.match(both, /either is enough/);
  assert.doesNotMatch(both, /any other key is not talked to/);
  assert.match(view.render(pinned).text, /any other key is not talked to/);
});

test('both certificates are compared before the test, and the server gets exactly the reviewed text', async () => {
  const V = consoleFor('admin');
  V.current.data = page();
  let form, dialog;
  V.ui.openEditor = () => ({ querySelector: () => ({ querySelector: () => null }) });
  V.ui.focusEditor = () => {};
  V.forms = { mount: (_, spec) => { form = spec; } };
  V.approvals = { perform: (spec) => { dialog = spec; return 'done'; } };
  const calls = [];
  let answer = [certificate(2)];
  V.api.call = async (name, options) => { calls.push([name, options]); return { trustedCertificates: answer }; };
  V.handlers.get('replace-connection-ca')();
  assert.notEqual(form.fields[0].validate('nothing'), '');
  assert.equal(form.fields[0].validate(pem), '');

  assert.equal(await form.onSubmit({ trustedRootsPem: pem }), 'done');
  assert.deepEqual(calls.map(([name]) => name), ['reviewTrustedRoots'], 'nothing is saved before the comparison');
  const body = dialog.body.text;
  assert.ok(body.indexOf('1'.repeat(64)) < body.indexOf('2'.repeat(64)));
  assert.match(body, /If that fails, nothing changes/);
  assert.equal(dialog.question.action, 'pin_change');
  const [name, options] = dialog.request();
  assert.equal(name, 'setTrustedRoots');
  assert.equal(options.params.id, 'con');
  assert.equal(options.body.trustedRootsPem, pem);

  answer = [certificate(1)];
  await assert.rejects(form.onSubmit({ trustedRootsPem: pem }), /already accepts exactly/);
});
