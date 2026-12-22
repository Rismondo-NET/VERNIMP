import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function fixture(role = 'admin', result = { result: 'blocked', accountRegistered: false }) {
  const handlers = {}, calls = [];
  const profile = { id: 'one', name: 'Test <CA>', source: 'acme', status: 'ok', environment: 'lab', directoryUrl: 'https://ca.example.test/dir',
    contactEmail: 'admin@example.test', allowLoopback: true, acmeEdit: { revision: 'r1', tlsRootsPem: 'tls', issuerRootsPem: 'issuer', directoryLocked: false } };
  const button = { focus() { this.focused = true; } };
  const host = { isConnected: true, addEventListener() {}, querySelector: (q) => q === '[data-ca-done]' ? button : null };
  const V = {
    views: {}, current: { data: { entries: [], caProfiles: [profile] } },
    app: { session: { user: { role } } }, templates: { templateButton: () => '' },
    actions: { register: (name, fn) => { handlers[name] = fn; } },
    forms: { mount: (_, spec) => { V.form = spec; }, explain: () => 'No answer from the server.' },
    pieces: { confirmAction: (spec) => { V.confirm = spec; } },
    api: { isSample: () => false, keyed: () => ({}), ApiError: Error, call: async (name, opts) => {
      calls.push([name, opts]);
      if (name === 'testCaProfile' && !result) throw new Error('test failed');
      return name === 'testCaProfile' ? result : { id: profile.id };
    } },
  };
  const context = vm.createContext({ window: { Vernimp: V }, location: {}, URL, Intl });
  for (const script of ['ui', 'tables', 'views-settings'])
    vm.runInContext(readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8'), context);
  V.ui.openEditor = () => ({ querySelector: () => host });
  V.ui.activeEditor = () => null;
  V.ui.focusEditor = () => {};
  const run = name => handlers[name]({ dataset: { id: profile.id, name: profile.name } });
  return { V, calls, host, button, profile, run, render: () => V.views['settings-ca'].render(V.current.data).text };
}

test('ACME actions require a global admin and send only explicit profile settings', async () => {
  for (const role of ['operator', 'viewer', 'scoped']) {
    const { V, run, render } = fixture(role);
    assert.doesNotMatch(render(), /data-action="(edit|test)-ca"/);
    run('edit-ca');
    run('test-ca');
    assert.equal(V.form, undefined);
    assert.equal(V.confirm, undefined);
  }
  const { V, calls, run, render, profile } = fixture();
  assert.match(render(), /data-action="test-ca".*Test &lt;CA&gt;/);
  assert.match(render(), /data-action="edit-ca"/);
  run('edit-ca');
  const fields = Object.fromEntries(V.form.fields.map(f => [f.name, f]));
  assert.equal(fields.directoryUrl.readOnly, false);
  assert.equal(fields.allowLoopback.value, true);
  await V.form.onSubmit({ ...profile, ...profile.acmeEdit, testAfterSave: true }, {});
  assert.deepEqual(JSON.parse(JSON.stringify(calls)), [['updateCaProfile', { params: { id: 'one' }, body: {
    revision: 'r1', directoryUrl: profile.directoryUrl, contactEmail: profile.contactEmail, tlsRootsPem: 'tls', issuerRootsPem: 'issuer', allowLoopback: true,
  } }]]);
  Object.assign(profile, { accountRegistered: true, environment: 'production', privateDirectory: true });
  profile.acmeEdit.directoryLocked = true;
  run('edit-ca');
  const locked = Object.fromEntries(V.form.fields.map(f => [f.name, f]));
  assert.equal(locked.directoryUrl.readOnly, true);
  assert.ok(locked.tlsRootsPem.required && locked.issuerRootsPem.required);
  assert.equal(locked.allowLoopback, undefined);
  assert.match(locked.contactEmail.hint, /local contact only/);
});

test('the saved CA test asks for no approval and distinguishes trust from issuance', () => {
  const { V, run } = fixture();
  run('test-ca');
  assert.match(V.confirm.body.text, /No approval is needed, including in production/);
  assert.equal(V.confirm.question, undefined);
  assert.deepEqual(JSON.parse(JSON.stringify(V.confirm.request())), ['testCaProfile', { params: { id: 'one' } }]);
  assert.match(V.confirm.showResult({ result: 'ok', accountRegistered: true }).text, /Directory reached.*[\s\S]*Issuance and renewal.*[\s\S]*registration record/);
  assert.match(V.confirm.showResult({ result: 'untrusted' }).text, /certificate failed verification/);
  assert.match(V.confirm.showResult({ result: 'blocked' }).text, /blocked this address/);
});

test('save and test keeps failed checks visible and never submits a second create', async () => {
  for (const result of [{ result: 'untrusted' }, null, { result: 'ok' }]) {
    const { V, host, button, calls, profile } = fixture('admin', result);
    const submitter = {};
    let saved;
    V.views['settings-ca-new'].bind({}, { entries: [] }, {}, { host, onSaved: (_profile, next) => { saved = next; } });
    assert.ok(V.form.fields({}).some(f => f.name === 'testAfterSave'));
    const values = { ...profile, ...profile.acmeEdit, testAfterSave: true };
    const created = await V.form.onSubmit(values, { keyFor: () => 'once' });
    await V.form.onSuccess(created, values, submitter);
    assert.equal(saved, undefined);
    assert.equal(button.focused, true);
    assert.match(host.innerHTML, /Profile saved/);
    assert.match(host.innerHTML, result?.result === 'ok' ? /Directory reached/ : /failed|incomplete/);
    button.onclick();
    assert.equal(saved, result?.result === 'ok' ? submitter : null);
    assert.deepEqual(calls.map(([name]) => name), ['createCaProfile', 'testCaProfile']);
    assert.equal(calls[0][1].body.testAfterSave, undefined);
    assert.equal(calls[1][1].body, undefined);
  }
});
