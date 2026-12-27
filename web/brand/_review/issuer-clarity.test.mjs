// Issuer workflows: CA activation errors stay beside the action, CSR file errors name their cause,
// ACME empty states follow the role, and archive, restore and binding labels say what happens.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { leafKeys } from './leaf-keys.mjs';

const staticFile = (name) => new URL('../../static/' + name, import.meta.url);
const compose = (parts, ...values) => parts.map((part, i) => part + (values[i] ?? '')).join('');
const label = (...parts) => parts.join(' ');

function views(files, capabilities = [], overrides = {}) {
  const toasts = [];
  const elements = new Map();
  const ui = new Proxy({
    html: compose,
    may: (action) => capabilities.includes(action),
    clock: { now: () => 0 },
    table: (_, rows) => rows.flat().join(' '),
    linkButton: (text, href) => `<a href="${href}">${text}</a>`,
    button: (text, { action, allowed = true, data = {} } = {}) => `${allowed ? '' : 'Disabled: '}<button data-action="${action}" data-id="${data.id || ''}">${text}</button>`,
    toast: (message) => toasts.push(message),
    $: (selector) => elements.get(selector) || null,
    role: () => 'admin',
    panel: (heading, body, { actions = '' } = {}) => `${heading} ${body} ${actions}`,
    ...overrides,
  }, { get: (target, key) => target[key] || label });
  const handlers = new Map();
  const app = {
    api: { isSample: () => false, keyed: () => ({}), newKey: () => 'key', call: async () => ({}) },
    ui, actions: { handlers, register: (name, handler) => handlers.set(name, handler), context: () => ({ reload: async () => {} }) },
    views: { 'team-consumer-new': { allowed: () => false } }, model: {}, pieces: {},
    app: { session: { user: { role: 'admin' } } },
    causes: { block: () => '' },
    approvals: { certificatePanel: () => '' },
    forms: { explain: (error) => error.message, mount: () => {} },
    settingsTitle: (_, text, action) => `${text}${action || ''}`,
  };
  app.secure ??= { href: (id, { place, certificate, consumer } = {}) => `#secure/system/${id}?${new URLSearchParams({ ...(place && { place }), ...(certificate && { certificate }), ...(consumer && { consumer }) })}`.replace(/\?$/, '') };
  const context = { window: { Vernimp: app }, URLSearchParams, Event: class { constructor(type) { this.type = type; } } };
  for (const file of files) vm.runInNewContext(readFileSync(staticFile(file), 'utf8'), context);
  return { app, toasts, elements };
}

// A button and the page it sits on, with just the DOM calls the activation code uses.
function page() {
  const byId = new Map();
  const document = {
    getElementById: (id) => byId.get(id) || null,
    createElement: () => ({ attributes: {}, textContent: '', setAttribute(name, value) { this.attributes[name] = value; } }),
  };
  const button = {
    ownerDocument: document, isConnected: true, disabled: false, dataset: { id: 'ca_1' }, attributes: {},
    setAttribute(name, value) { this.attributes[name] = value; },
    removeAttribute(name) { delete this.attributes[name]; },
    closest: () => null,
    after(node) { byId.set(node.id, node); },
  };
  return { button, note: () => byId.get('activation-error-ca_1') };
}

const productionCA = { id: 'ca_1', name: 'Production CA', environment: 'production', kind: 'root' };

test('a failed activation preparation stays next to the button until the retry succeeds', async () => {
  const { app, toasts } = views(['views-issuingca.js'], ['manage']);
  const performed = [];
  app.approvals.perform = (spec) => performed.push(spec);
  app.current = { data: { ca: productionCA } };
  let fail = true;
  app.api.call = async (name) => {
    assert.equal(name, 'prepareIssuingRoot');
    if (fail) throw new Error('The CA signing key is not available.');
    return { fingerprint: 'ab'.repeat(32) };
  };
  const { button, note } = page();
  await app.actions.handlers.get('activate-issuing-root')(button);
  assert.equal(note().attributes.role, 'alert');
  assert.equal(note().className, 'error-text');
  assert.match(note().textContent, /^Activation could not be prepared\. The CA signing key is not available\. Nothing was activated\. Fix the cause, then try again\.$/);
  assert.equal(button.attributes['aria-describedby'], 'activation-error-ca_1');
  assert.equal(button.disabled, false);
  assert.deepEqual(toasts, []);
  assert.equal(performed.length, 0);

  fail = false;
  await app.actions.handlers.get('activate-issuing-root')(button);
  assert.equal(note().textContent, '');
  assert.equal(button.attributes['aria-describedby'], undefined);
  assert.equal(performed.length, 1);
  assert.deepEqual(performed[0].question.caFingerprint, 'ab'.repeat(32));
});

test('a preparation that fails after the page was left reports nothing late', async () => {
  const { app, toasts } = views(['views-issuingca.js'], ['manage']);
  app.current = { data: { ca: productionCA } };
  app.approvals.perform = () => assert.fail('activation must not open after navigation');
  const { button, note } = page();
  app.api.call = async () => {
    button.isConnected = false;
    throw new Error('Server error.');
  };
  await app.actions.handlers.get('activate-issuing-root')(button);
  assert.equal(note(), undefined);
  assert.deepEqual(toasts, []);
});

test('setup keeps a failed CA load beside its activation button', async () => {
  const { app, toasts } = views(['views-issuingca.js'], ['manage']);
  app.api.call = async () => { throw new Error('No answer from the server.'); };
  const { button, note } = page();
  await app.actions.handlers.get('setup-issuing-ca')(button);
  assert.match(note().textContent, /^The CA could not be loaded\. No answer from the server\. Nothing was changed\. Try again\.$/);
  assert.deepEqual(toasts, []);
  assert.equal(button.disabled, false);
});

function csrUpload(file) {
  const loaded = views(['views-acmes.js'], ['sign_csr']);
  const field = { value: '', events: [], focused: false, dispatchEvent(e) { this.events.push(e.type); }, focus() { this.focused = true; } };
  const host = { isConnected: true, querySelector: () => field };
  const upload = { files: [file], value: 'C:\\fakepath\\request.csr' };
  const error = { textContent: 'stale' };
  loaded.elements.set('#csr-prepare-form', host);
  loaded.elements.set('#csr-upload', upload);
  loaded.elements.set('#csr-file-error', error);
  loaded.app.views['csr-new'].bind({}, { caProfiles: [{ id: 'ca_1', name: 'Lab CA', source: 'vernimp', environment: 'lab' }] });
  return { run: () => upload.onchange(), field, upload, error };
}

test('a CSR file of exactly 96 KiB is read into the request field', async () => {
  const pem = '-----BEGIN CERTIFICATE REQUEST-----\nAA==\n-----END CERTIFICATE REQUEST-----';
  const { run, field, upload, error } = csrUpload({ size: 96 * 1024, text: async () => pem });
  await run();
  assert.equal(error.textContent, '');
  assert.equal(field.value, pem);
  assert.deepEqual(field.events, ['input']);
  assert.equal(field.focused, true);
  assert.equal(upload.value, '');
});

test('a CSR file one byte over 96 KiB is refused without reading it', async () => {
  const { run, field, error } = csrUpload({ size: 96 * 1024 + 1, text: async () => assert.fail('an oversized file must not be read') });
  await run();
  assert.equal(error.textContent, 'This file is larger than 96 KiB. Choose a PEM CSR file of 96 KiB or less.');
  assert.equal(field.value, '');
});

test('a CSR file that cannot be read says so instead of blaming its size', async () => {
  const { run, field, upload, error } = csrUpload({ size: 10, text: async () => { throw new Error('NotReadableError'); } });
  await run();
  assert.equal(error.textContent, 'This file could not be read. Choose it again, or paste the CSR into the field below.');
  assert.doesNotMatch(error.textContent, /96 KiB/);
  assert.equal(field.value, '');
  assert.equal(upload.value, '');
});

test('the empty ACME profile list invites only administrators to create one', () => {
  const admin = views(['views-acmes.js'], ['manage']).app.views['settings-acme'].render({ profiles: [] });
  assert.match(admin, /New ACME profile/);
  assert.match(admin, /Create a profile for an active VERNIMP issuing CA/);
  const viewer = views(['views-acmes.js'], []).app.views['settings-acme'].render({ profiles: [] });
  assert.doesNotMatch(viewer, /New ACME profile|Create a profile/);
  assert.match(viewer, /A VERNIMP administrator creates ACME profiles/);
});

const certificateFiles = ['tables.js', 'views-monitor.js', 'views-templates.js', 'views-certs.js'];
const certificate = { id: 'cert_1', name: 'Web', names: ['web.example.test'], caProfile: 'Lab CA', environment: 'lab', totalBindings: 0, rows: [], versions: [] };

test('an RSA 2048 key is kept for a certificate that has it and never offered to another', () => {
  const { app } = views(['ui.js', 'views-templates.js'], ['manage']);
  app.app.session.leafKeys = leafKeys;
  const all = ['rsa-3072', 'ecdsa-p256', 'rsa-4096', 'ecdsa-p384', 'rsa-2048'];
  const template = { id: 'default', keyPolicies: all, sanTypes: ['dns'], allowWildcard: true };
  const keys = (source, current) => app.templates.renderCertificateNameFields([{ id: 'ca', source }], {}, new Map([['ca', [template]]]))
    .key({ caProfileId: 'ca', templateId: 'default' }, current).options.map((o) => o.value);
  assert.ok(keys('acme', 'rsa-2048').includes('rsa-2048'));
  assert.ok(!keys('acme', 'rsa-3072').includes('rsa-2048'));
  assert.ok(!keys('vernimp', 'rsa-2048').includes('rsa-2048'));
  for (const source of ['vernimp', 'acme', 'adcs-agent']) {
    assert.deepEqual([...keys(source)], leafKeys.map((o) => o.value));
    const form = app.templates.renderCertificateNameFields([{ id: 'ca', source }], {});
    assert.equal(form.key({}).value, 'ecdsa-p256');
    assert.match(form.key({}).hint, /Check support on the CA and every receiving service/);
    const restricted = form.key({}, 'rsa-4096', { 'ecdsa-p256': 'Requires RSA', 'ecdsa-p384': 'Requires RSA' });
    assert.equal(restricted.value, 'rsa-4096');
    assert.equal(restricted.hint, 'Requires RSA');
    assert.deepEqual([...restricted.options.map((o) => !!o.disabled)], [false, false, true, true]);
    const changed = form.key({ keyPolicy: 'ecdsa-p256' }, undefined, { 'ecdsa-p256': 'Requires RSA' });
    assert.ok(changed.derivedValue);
    assert.equal(changed.value, 'rsa-3072');
  }
});

test('Windows directory advice keeps the draft selectable and shows when to check again', () => {
  const { app } = views(['ui.js', 'views-templates.js'], ['manage']);
  app.app.session.leafKeys = leafKeys;
  const keyHint = { readAt: '2026-06-01T10:00:00Z', keyPolicies: ['rsa-4096'] };
  const form = app.templates.renderCertificateNameFields([{ id: 'win', source: 'adcs-agent', keyHint }], {});
  const field = form.key({ keyPolicy: 'ecdsa-p256' });
  assert.equal(field.value, 'ecdsa-p256');
  assert.equal(field.derivedValue, false);
  assert.equal(field.validate('ecdsa-p256'), '');
  assert.equal(field.options.some((o) => o.disabled), false);
  assert.match(field.options.find((o) => o.value === 'ecdsa-p256').label, /check template/);
  assert.equal(field.options.find((o) => o.value === 'rsa-4096').label, 'RSA 4096');
  assert.ok(field.hint.includes(app.ui.dateTime(keyHint.readAt)));
  assert.match(field.hint, /suggests RSA 4096.*Read the directory again/);
  keyHint.keyPolicies = [];
  assert.match(form.key({}).hint, /no matching key type/);
  const change = form.key({}, 'ecdsa-p384', { 'ecdsa-p384': 'Requires RSA', 'ecdsa-p256': 'Requires RSA' });
  assert.equal(change.value, 'ecdsa-p384');
  assert.equal(change.validate('ecdsa-p384'), '');
  assert.equal(change.validate('ecdsa-p256'), 'Requires RSA');
  assert.equal(change.validate('rsa-3072'), '');
});

test('Remove stays in the list and the review explains the archive and a paused restore', () => {
  const { app } = views(certificateFiles, ['manage']);
  const { archiveAction } = app.certificateActions;
  assert.match(archiveAction(certificate), /Remove…<span class="visually-hidden"> Web<\/span>/);
  assert.match(archiveAction({ ...certificate, archived: true }), /Restore paused…/);
  const review = app.views.certificate.render(certificate, { remove: true });
  assert.match(review, /moves the certificate to Archived certificates/);
  assert.match(review, /Installed copies stay on their devices/);
  assert.match(review, /comes back with renewal and delivery paused/);
  assert.match(review, /Remove from inventory…/);
});

test('the archive confirmation names the destination and the restore confirmation the pause', () => {
  for (const archived of [false, true]) {
    let dialog = '';
    let submit = '';
    const { app } = views(certificateFiles, ['manage'], { openModal: (body) => { dialog = body; return {}; } });
    app.forms.mount = (_, form) => { submit = form.submit; };
    app.current = { data: { id: 'cert_1', ...certificate, archived } };
    app.actions.handlers.get('archive-certificate')({ dataset: { id: 'cert_1' } });
    if (archived) {
      assert.match(dialog, /Restore Web paused\?/);
      assert.match(dialog, /Nothing is renewed or delivered until you resume renewal/);
      assert.equal(submit, 'Restore paused');
    } else {
      assert.match(dialog, /Remove Web from inventory\?/);
      assert.match(dialog, /moves to Archived certificates/);
      assert.match(dialog, /Installed copies stay on their devices\.[^]*does not revoke it/);
      assert.match(dialog, /comes back with renewal and delivery paused/);
      assert.equal(submit, 'Remove from inventory');
    }
  }
});

