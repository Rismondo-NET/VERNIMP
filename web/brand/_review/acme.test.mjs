import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const staticFile = (name) => new URL('../../static/' + name, import.meta.url);
const substituted = JSON.parse(process.env.VERNIMP_ACME_JS || '{}');
const compose = (parts, ...values) => parts.map((part, i) => part + (values[i] || '')).join('');
const label = (...parts) => parts.join(' ');

function views(file, capabilities = [], overrides = {}) {
  const ui = new Proxy({
    html: compose,
    may: (action) => capabilities.includes(action),
    clock: { now: () => 0 },
    table: (_, rows) => rows.flat().join(' '),
    linkButton: (text, href) => `<a href="${href}">${text}</a>`,
    button: (text, { action, allowed = true, data = {} }) => `${allowed ? '' : 'Disabled: '}${text} ${action} ${data.id || ''}`,
    ...overrides,
  }, { get: (target, key) => target[key] || label });
  const handlers = new Map();
  const app = {
    api: { isSample: () => false, keyed: () => ({}) },
    ui, actions: { handlers, register: (name, handler) => handlers.set(name, handler) }, views: {}, model: { versionIssuer: (c) => c.issuingCa, objectWord: String }, pieces: {},
    parts: new Proxy({}, { get: () => (...values) => values.flatMap((v) => v && typeof v === 'object' ? Object.values(v) : v).join(' ') }),
    app: { session: { user: { role: 'admin' } } },
    causes: { block: (_, opts) => `<a href="${opts.href}">${opts.hrefLabel}</a>`, nextOf: () => null, profileStep: () => null },
    approvals: { certificatePanel: () => '' },
  };
  const context = { window: { Vernimp: app } };
  vm.runInNewContext(readFileSync(staticFile('tables.js'), 'utf8'), context);
  if (file === 'views-certs.js') {
    vm.runInNewContext(readFileSync(staticFile('views-monitor.js'), 'utf8'), context);
    vm.runInNewContext(readFileSync(staticFile('views-templates.js'), 'utf8'), context);
  }
  vm.runInNewContext(readFileSync(substituted[file] || staticFile(file), 'utf8'), context);
  return app;
}

test('consumer retention keeps the global policy separate from filtered evidence', async () => {
  const app = views('views-certs.js', ['manage']);
  const row = { consumerId: 'one', consumerName: 'First', state: 'current', objectName: 'leaf-current' };
  app.api.call = async () => ({ graceDays: 14, items: [row, { ...row, state: 'rollback', objectName: 'leaf-safe' },
    { ...row, consumerId: 'two', consumerName: 'Second', objectName: 'leaf-second' }] });
  const view = app.views.retention;
  const page = view.render(await view.load({ consumer: 'one', state: 'current' }));
  assert.match(page, /leaf-current/);
  assert.doesNotMatch(page, /leaf-safe|leaf-second/);
  assert.match(page, /Retention policy for all systems/);
  assert.match(page, /Second/);
  assert.match(view.render(await view.load({ consumer: 'missing' })), /No versions match/);
});

test('CSR entry points follow sign_csr permission', () => {
  const caProfiles = [{ id: 'ca_1', name: 'Lab CA', source: 'vernimp', environment: 'lab' }];
  assert.match(views('views-acmes.js', ['sign_csr']).views['csr-new'].render({ caProfiles }), /id="csr-/);
  assert.match(views('views-acmes.js', ['manage']).views['csr-new'].render({ caProfiles }), /Administrator access required/);
  const draft = { certificateId: 'draft', caId: 'ca_1', names: ['node.example.test'], validityDays: 30, keyType: 'ecdsa-p256' };
  assert.doesNotMatch(views('views-acmes.js', ['sign_csr']).views['csr-review'].render({ request: draft, requestId: 'draft' }), /Disabled/);
  assert.match(views('views-acmes.js', ['manage']).views['csr-review'].render({ request: draft, requestId: 'draft' }), /Disabled/);
});

test('certificate system panel is absent for keyless sources', () => {
  const app = views('views-certs.js', ['manage']);
  const item = {
    id: 'cert', name: 'Certificate', names: ['node.example.test'], caProfile: 'Lab CA', dnsProfiles: [],
    issuingCa: { id: 'ca_1' }, versions: [{ id: 'ver_1', number: 1, notAfter: '2099-01-01T00:00:00Z' }],
    rows: [], approvals: [], actions: {},
  };
  app.issuingCA = { href: (id) => '#settings/ca/vernimp/' + id, versionAction: () => '' };
  assert.match(app.views.certificate.render(item), /Where it is delivered/);
  assert.match(app.views.certificate.render(item), /Delivery bundle…/);
  for (const source of ['acme_server', 'csr']) {
    const output = app.views.certificate.render({ ...item, source });
    assert.doesNotMatch(output, /Where it is delivered|Delivery bundle…|\bforce-renew\b/);
  }

  const manual = app.views.certificate.render({ ...item, issuingCa: null, manual: {}, renewalSource: 'manual', renewBeforeDays: 30 });
  assert.match(manual, /Manual CSR/);
  assert.match(manual, /Where it is delivered/);
  assert.match(manual, /Delivery bundle…/);
  assert.match(manual, /A fresh CSR is prepared 30 days before expiry/);
  assert.doesNotMatch(manual, /\bforce-renew\b|DNS providers/);
});

test('an ACME validation alert opens its enrollment profile', () => {
  const app = views('views-overview.js');
  const alert = {
    id: 'alt_1', objectType: 'acme_profile_account', objectId: 'acp_1/aca_1',
    state: 'open', condition: 'acme_validation_failed', cause: { code: 'acme_validation_failed' },
    page: 'settings/acme/acp_1', pageName: 'ACME profile',
  };
  const output = app.views.alerts.render({ alerts: [alert], certificates: [], connectionProfiles: [], deployments: [], hosts: [], jobs: [] });
  assert.match(output, /href="#settings\/acme\/acp_1">Open ACME profile/);
});

test('an ACME enrollment grant names the profile and can be revoked', () => {
  const app = views('approvals.js', ['manage'], { role: () => 'admin' });
  const grant = { id: 'apv_1', state: 'active', kind: 'standing', action: 'acme_enroll', objects: [{ type: 'acme_profile', id: 'acp_1' }],
    bindingIds: [], actions: ['acme_enroll'], expiresAt: '2027-01-01T00:00:00Z' };
  const map = new Map([['acme_profile:acp_1', { name: 'Private production enrollment' }]]);
  const output = app.views.approvals.render({ approvals: [grant], waiting: [], jobs: [], map });
  assert.match(output, /Clients may fetch and renew certificates by ACME/);
  assert.match(output, /href="#settings\/acme\/acp_1">Private production enrollment/);
  assert.match(output, /revoke-approval apv_1/);
});

test('a device enrollment grant for AD CS names the template and the host', () => {
  const app = views('approvals.js', ['manage'], { role: () => 'admin' });
  const grant = { id: 'apv_2', state: 'active', kind: 'standing', action: 'scep_enroll', bindingIds: [], actions: ['scep_enroll'], expiresAt: '2027-01-01T00:00:00Z',
    objects: [{ type: 'scep_profile', id: 'scp_1' }, { type: 'adcs_template', id: 'ca01.example.test\\Office CA\\DeviceAuth' }, { type: 'worker_host', id: 'h_1' }, { type: 'scep_settings', id: 'ab12cd34'.repeat(8) }] };
  const map = new Map([['scep_profile:scp_1', { name: 'Notebooks' }], ['worker_host:h_1', { name: 'agent01.example.test' }]]);
  const output = app.views.approvals.render({ approvals: [grant], waiting: [], jobs: [], map });
  assert.match(output, /href="#settings\/scep\/scp_1">Notebooks/);
  assert.ok(output.includes('AD CS template: DeviceAuth at ca01.example.test\\Office CA'), output);
  assert.match(output, /agent01\.example\.test/);
  assert.match(output, /Profile settings: as of the approval \(ab12cd34\)/);
});

test('an expired ACME grant is visible on the credential and account', () => {
  const app = views('views-acmes.js', ['manage']);
  const expiry = '2027-01-01T00:00:00Z';
  const grant = { grantId: 'apv_1', grantState: 'expired', grantExpiresAt: expiry };
  const profile = { id: 'acp_1', name: 'Production enrollment', caId: 'ca_1', environment: 'production',
    identifiers: ['node.example.test'], keyTypes: ['ecdsa-p256'], challenges: ['dns-01'] };
  const account = { ...grant, id: 'aca_1', status: 'valid' };
  const credential = { ...grant, id: 'eab_1', label: 'Client', accountId: account.id };
  const render = app.views['settings-acme-profile'].render;
  const output = render({ profile, accounts: [account], orders: [], keys: [credential] });
  assert.equal((output.match(/Enrollment grant: warning Expired/g) || []).length, 2);
  assert.equal(output.split(expiry).length - 1, 2);
  assert.doesNotMatch(output, /success Bound/);
  assert.match(output, /renew-acme-grant aca_1/);
  assert.doesNotMatch(render({ profile, accounts: [{ ...account, status: 'deactivated' }], orders: [], keys: [] }), /renew-acme-grant/);
});

test('ACME grant dialogs identify their task and name their forms', () => {
  const control = { focus() {} };
  const root = { querySelector: () => control };
  const closeModal = () => {};
  let markup, form;
  const app = views('views-acmes.js', ['manage'], {
    $: () => root, closeModal, openModal: (value) => { markup = value; return root; },
    grantDuration: { field: (alert) => ({ name: 'grantDays', alert }) },
  });
  const profile = { id: 'acp_1', name: 'Production enrollment', caId: 'ca_1', environment: 'production' };
  app.current = { data: { profile, accounts: [{ id: 'aca_1', status: 'valid' }] } };
  app.forms = { mount: (_, spec) => { form = spec; } };

  app.actions.handlers.get('renew-acme-grant')({ dataset: { id: 'aca_1' } });
  assert.match(markup, /Production enrollment/);
  assert.match(markup, /aca_1/);
  assert.equal(form.labelledBy, 'modal-title');
  assert.equal(form.onCancel, closeModal);
  assert.equal(form.submit, 'Continue to approval');
  assert.equal(form.fields[0].alert, undefined);

  app.actions.handlers.get('new-acme-eab')();
  assert.match(form.fields[1].alert, /^Once an account has registered/, 'no alert is promised before that');
  assert.match(markup, /Production enrollment/);
  assert.equal(form.labelledBy, 'modal-title');
  assert.equal(form.onCancel, closeModal);
});

test('ACME profile and CSR editor forms reference their visible headings', () => {
  const app = views('views-acmes.js', ['manage', 'sign_csr'], {
    $: () => ({}), panel: (title, body, { id } = {}) => `<h2 id="${id}">${title}</h2>${body}`,
  });
  const data = { caProfiles: [{ id: 'ca_1', name: 'Lab CA', source: 'vernimp', environment: 'lab' }] };
  let form;
  app.forms = { mount: (_, spec) => { form = spec; } };
  const editor = app.views['settings-acme-new'];
  const onCancel = () => {};
  editor.bind({}, data, {}, { host: {}, labelledBy: 'modal-title', onCancel });
  assert.equal(form.labelledBy, 'modal-title');
  assert.equal(form.onCancel, onCancel);
  assert.equal(editor.title, 'New ACME profile');
  assert.equal(editor.base, '#settings/acme');
  const csr = app.views['csr-new'];
  csr.bind({}, data);
  assert.ok(csr.render(data).includes(`id="${form.labelledBy}">Certificate request</h2>`));
});
