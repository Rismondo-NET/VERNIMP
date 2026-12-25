import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function consoleFor(role, settings) {
  const handlers = {}, calls = [];
  const profile = { id: 'one', name: 'Lab', provider: 'agent', status: 'ok', environment: 'lab', zones: ['example.test'] };
  const V = {
    views: {}, current: { data: { dnsProfiles: [profile], providers: [{ id: 'agent', journaledOnly: true }],
      entries: [], caProfiles: [{ ...profile, source: 'acme', directoryUrl: 'https://issuer.test' }] } },
    app: { session: { user: { role } } }, templates: { templateButton: () => '' },
    actions: { register: (name, fn) => { handlers[name] = fn; } },
    forms: { mount: (_, spec) => { V.form = spec; } },
    pieces: { confirmAction: (spec) => { V.confirm = spec; } },
    api: { isSample: () => false, keyed: () => ({}), ApiError: Error,
      call: async (name, opts) => { calls.push([name, opts]); return settings; } },
  };
  const context = vm.createContext({ window: { Vernimp: V }, location: {}, URL, Intl });
  for (const script of ['ui', 'tables', 'profile-retire', 'views-settings', 'views-secret-stores'])
    vm.runInContext(readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8'), context);
  V.ui.openEditor = () => ({ querySelector: () => ({ querySelector: () => null }) });
  V.ui.focusEditor = () => {};
  return { V, calls, handlers, render: (tab) => V.views['settings-' + tab].render(V.current.data).text };
}

test('only global admins get profile changes, including for agent-backed DNS', async () => {
  for (const role of ['operator', 'viewer', 'scoped']) {
    const { render, handlers, calls } = consoleFor(role);
    assert.doesNotMatch(render('ca') + render('dns'), /Delete profile|Edit zones|DNS and issuance settings/);
    await handlers['issuance-settings']({ isConnected: true });
    assert.equal(calls.length, 0);
  }
  const { render, V, handlers, calls } = consoleFor('admin');
  assert.match(render('dns'), /Edit zones/);
  assert.match(render('ca'), /Delete profile/);
  assert.doesNotMatch(render('ca') + render('dns'), /Retire profile/);
  for (const list of ['caProfiles', 'dnsProfiles']) V.current.data[list][0].hasHistory = true;
  for (const tab of ['ca', 'dns']) {
    assert.match(render(tab), /Retire profile…/);
    assert.doesNotMatch(render(tab), /Delete profile/);
  }
  handlers['edit-dns-zones']({ dataset: { id: 'one' } });
  assert.deepEqual(V.form.fields[0].value, ['example.test']);
  await V.form.onSubmit({ zones: ['fixed.test'] }, {});
  assert.deepEqual(JSON.parse(JSON.stringify(calls)), [['setDnsZones', { params: { id: 'one' },
    body: { expectedZones: ['example.test'], zones: ['fixed.test'] } }]]);
});

test('reviewing DNS cleanup confirms only the displayed public test value', () => {
  const { V, handlers, render } = consoleFor('admin');
  const testCleanup = { record: '_acme-challenge.example.test', value: 'vernimp-dns-test-0001' };
  V.current.data.providers[0].journaledOnly = false;
  V.current.data.dnsProfiles[0].testCleanup = testCleanup;
  const row = render('dns');
  assert.match(row, /Check test record/);
  assert.match(row, /Review cleanup/);
  assert.doesNotMatch(row, /Edit zones|Delete profile|vernimp-dns-test-/);
  handlers['review-dns-cleanup']({ dataset: { id: 'one' } });
  assert.ok(V.confirm.body.text.includes(testCleanup.record) && V.confirm.body.text.includes(testCleanup.value));
  assert.match(V.confirm.acknowledge, /value is absent/);
  const request = (checked) => V.confirm.request({ querySelector: () => ({ checked }) });
  assert.equal(request(false)[1].body.confirmedAbsent, false);
  assert.deepEqual(JSON.parse(JSON.stringify(request(true))), ['acknowledgeDnsTestCleanup', {
    params: { id: 'one' }, body: { ...testCleanup, confirmedAbsent: true },
  }]);
  assert.match(V.dnsTestStatus({ cleanupPending: true, steps: [] }).text, /Cleanup incomplete/);
  const op = consoleFor('operator');
  op.V.current.data.dnsProfiles[0].testCleanup = testCleanup;
  op.handlers['review-dns-cleanup']({ dataset: { id: 'one' } });
  assert.equal(op.V.confirm, undefined);
  assert.doesNotMatch(op.render('dns'), /Review cleanup/);
});

test('a marked DNS test requires a check of both displayed values', () => {
  const { V, handlers, render } = consoleFor('admin');
  const pending = { record: '_acme-challenge.example.test', value: 'vernimp-dns-test-0001', marker: 'vernimp-dns01=' + 'f'.repeat(64) };
  V.current.data.dnsProfiles[0].testCleanup = pending;
  assert.doesNotMatch(render('dns'), /vernimp-dns01=/);
  handlers['review-dns-cleanup']({ dataset: { id: 'one' } });
  for (const text of Object.values(pending)) assert.ok(V.confirm.body.text.includes(text));
  assert.match(V.confirm.acknowledge, /Both the test value and marker are absent/);
  const [, request] = V.confirm.request({ querySelector: () => ({ checked: true }) });
  assert.deepEqual(JSON.parse(JSON.stringify(request.body)), { ...pending, confirmedAbsent: true });
});

test('removing a profile needs its name and targets the selected row', () => {
  const { V, handlers } = consoleFor('admin');
  for (const kind of ['ca', 'dns']) {
    handlers['delete-issuer-profile']({ dataset: { kind, id: 'one' } });
    assert.equal(V.confirm.tone, 'danger');
    const root = (value) => ({ querySelector: () => ({ value, focus() {} }) });
    assert.throws(() => V.confirm.request(root('lab')), /exactly/);
    const [name, opts] = V.confirm.request(root('Lab'));
    assert.equal(name, kind === 'ca' ? 'deleteCaProfile' : 'deleteDnsProfile');
    assert.equal(opts.params.id, 'one');
    assert.equal(opts.body.confirmName, 'Lab');
  }
});

test('server choices keep their scope and revision, without sending trust data', async () => {
  const current = { recursive: ['192.0.2.1:53'], validation: [], zoneServers: { 'example.test': ['192.0.2.3:53'] }, grantWarningDays: 14 };
  const data = { installed: { ...current, recursive: [...current.recursive, '192.0.2.2:53'] }, current, revision: 'previous',
    privateDirectories: {}, stagingDirectories: ['<never markup>'], stagingZones: [], trustAnchors: {} };
  const { V, handlers, calls } = consoleFor('admin', data);
  await handlers['issuance-settings']({ isConnected: true });
  assert.match(V.form.summary.text, /&lt;never markup&gt;/);
  assert.match(V.form.fields[1].validate('192.0.2.2:53', { recursive_0: '192.0.2.2:53' }), /only once/);
  await V.form.onSubmit({ grantWarningDays: 28, recursive_0: '192.0.2.2:53' }, {});
  assert.deepEqual(JSON.parse(JSON.stringify(calls[1])), ['saveIssuanceSettings', { body: {
    ...current, recursive: ['192.0.2.2:53'], grantWarningDays: 28, revision: 'previous',
  } }]);
});

test('the list of CAs has one main button, and the rest is behind More', () => {
  const head = (role) => { const page = consoleFor(role).render('ca'); return page.slice(0, page.indexOf('<section')).replace(/<nav[^]*?<\/nav>/, ''); };
  const admin = head('admin'), shown = admin.replace(/<div id="ca-more"[^]*?<\/div>/, '');
  assert.deepEqual([...shown.matchAll(/<(?:a|button)[^>]*>([^<]+)</g)].map((m) => m[1]), ['More', 'Add an ACME CA']);
  const menu = admin.match(/<div id="ca-more"[^]*?<\/div>/)[0];
  assert.deepEqual([...menu.matchAll(/<(?:a|button)[^>]*>([^<]+)</g)].map((m) => m[1]), ['Create VERNIMP CA…', 'Add Microsoft AD CS…', 'DNS and issuance settings…']);
  assert.doesNotMatch(head('viewer'), /<button|class="button/, 'nobody gets an empty menu');
});

test('a new CA asks for what differs from CA to CA; the rest is closed', () => {
  const { V } = consoleFor('admin');
  const context = vm.createContext({ window: { Vernimp: V }, location: {}, URL, Intl });
  vm.runInContext(readFileSync(new URL('../../static/views-issuingca.js', import.meta.url), 'utf8'), context);
  V.settingsFields = { environment: () => ({ name: 'environment', required: true, value: 'production' }) };
  const fields = (publicationOrigin, values) => {
    V.views['issuing-ca-new'].bind(null, { publicationOrigin }, {}, { host: { addEventListener() {} }, onCancel: () => {} });
    return V.form.fields({ kind: 'root', ...values });
  };
  const open = (list) => [...list.filter((f) => !f.advanced)].map((f) => f.name);
  const usual = ['ekuTemplate', 'name', 'kind', 'environment', 'allowedNamePatterns', 'leafValidityDays'];
  assert.deepEqual(open(fields('https://pki.example.test')), usual);
  // Without an address of its own the CA cannot be created before both are typed: they must not hide.
  assert.deepEqual(open(fields('')), [...usual, 'issuerUrl', 'crlUrl']);
  // The certificate of the CA fixes these for good. How many CAs may stand below it is no question: VERNIMP signs none.
  const all = fields('https://pki.example.test').map((f) => f.name);
  assert.ok(all.includes('permittedDNSDomains') && !all.includes('pathLength'));
  // What stays closed has a value that works.
  for (const f of fields('https://pki.example.test').filter((f) => f.advanced && f.required)) assert.ok(f.value !== undefined && f.value !== '', f.name);
});
