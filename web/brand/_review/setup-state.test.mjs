import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function fixture(answers = {}, role = 'admin') {
  const handlers = {}, calls = [];
  const host = { id: 'host', hostname: 'agent.test', connection_profile_id: 'p' };
  const editor = { querySelector: () => ({ querySelector: () => null }) };
  let close;
  const modal = { addEventListener(name, fn) { assert.equal(name, 'close'); close = fn; } };
  const location = { hash: '#hosts/host' };
  const V = {
    views: {}, current: { token: 1, data: { host } }, app: { session: { user: { role } } },
    api: { isSample: () => false, keyed() {}, ApiError: Error, ENDPOINTS: {},
      async call(name, options) {
        calls.push({ name, options });
        if (name === 'consumer') return answers[options.params.id];
        if (answers[name] instanceof Error) throw answers[name];
        return answers[name];
      } },
    actions: { register(name, fn) { handlers[name] = fn; } },
    approvals: { perform(spec) { V.dialog = spec; } },
    pieces: { confirmAction(spec) { V.dialog = spec; } },
    forms: { mount(_, spec) { V.form = spec; } },
  };
  const document = { querySelector: (sel) => sel === '#modal' ? modal : sel === '#gate' ? { dataset: {} } : null };
  const ctx = vm.createContext({ window: { Vernimp: V }, document, location, URL, Intl });
  for (const name of ['ui', 'model', 'views-hosts', 'views-settings', 'views-updates', 'views-signin', 'views-setup']) {
    vm.runInContext(readFileSync(new URL('../../static/' + name + '.js', import.meta.url), 'utf8'), ctx);
    if (name === 'ui') Object.assign(V.ui, { openModal: () => editor, openEditor: () => editor, focusEditor(root) { V.focus = root; } });
  }
  V.settingsTitle = () => '';
  return { V, calls, editor, location, close: () => close(), run(name, dataset) { handlers[name]({ dataset }); } };
}

test('removal previews only this enrollment and retains both consumer links after revocation', async () => {
  const a = { id: 'a', name: 'Site <one>', connectionProfileId: 'p', bindings: [{ id: 'b/1', label: 'Site', certificateName: 'a.test' }] };
  const b = { id: 'b', name: 'Second', connectionProfileId: 'p', bindings: [] };
  const { V, run, calls, close, location } = fixture({ consumers: { consumers: [a, b, { id: 'other', connectionProfileId: 'q' }] }, a, b });
  run('revoke-host', { id: 'host' });
  assert.equal(V.dialog.detailsRequired, true);
  assert.equal(V.dialog.typedTarget, 'agent.test');
  const preview = (await V.dialog.details()).text;
  assert.match(preview, /aria-labelledby="host-impact"><h3 id="host-impact"/);
  assert.match(preview, /href="#consumers\/a">Site &lt;one&gt;/);
  assert.match(preview, /href="#consumers\/a\?binding=b%2F1">Site · a.test/);
  assert.match(preview, /href="#consumers\/b">Second<\/a>\s*<small>No bindings/);
  assert.deepEqual(calls.map(c => c.name), ['consumers', 'consumer', 'consumer']);
  assert.equal(V.dialog.request()[0], 'revokeHost');
  V.dialog.after();
  const result = V.dialog.showResult().text;
  assert.ok(result.includes(preview));
  assert.match(result, /role="status">Host removed/);
  assert.equal(location.hash, '#hosts/host');
  V.current.token++;
  location.hash = '#consumers/b';
  close();
  assert.equal(location.hash, '#consumers/b');
});

test('missing or moved dependencies cannot be reported as an empty list', async () => {
  for (const answers of [{ consumers: new Error('offline') }, {
    consumers: { consumers: [{ id: 'a', connectionProfileId: 'p' }] }, a: { id: 'a', connectionProfileId: 'q', bindings: [] },
  }]) {
    const { V, run, calls } = fixture(answers);
    run('revoke-host', { id: 'host' });
    await assert.rejects(V.dialog.details());
    assert.equal(V.dialog.detailsRequired, true);
    assert.ok(!calls.some(c => c.name === 'revokeHost'));
  }
  const { V, run } = fixture({ consumers: { consumers: [] } });
  run('revoke-host', { id: 'host' });
  assert.match((await V.dialog.details()).text, /No consumers/);
  run('reject-host', { id: 'host' });
  assert.equal(V.dialog.detailsRequired, false);
});

test('the update offer discloses escaped plain text ahead of its action', () => {
  const candidate = { version: '2.0.0', releaseId: 7, digest: 'c'.repeat(64), commit: 'a'.repeat(40), size: 1024 };
  const render = (overrides = {}, role = 'admin') => fixture({}, role).V.views['settings-updates'].render({
    alerts: [], status: { state: 'Update available', installedVersion: '1.0.0', repository: 'example/repo', candidate,
      actions: ['prepare'], releaseNotes: '<em>release</em>\nLine two', ...overrides },
  }).text;
  const offer = render();
  assert.match(offer, /<summary>Release notes for 2.0.0<\/summary>[^]*&lt;em&gt;release&lt;\/em&gt;\nLine two[^]*data-action="update-prepare"/);
  assert.doesNotMatch(offer, /<em>release/);
  assert.match(render({ releaseNotes: '' }), /No release notes/);
  assert.doesNotMatch(render({}, 'viewer'), /Line two/);
  assert.match(render({ state: 'Ready to install', actions: ['install'] }), /Line two/);
  assert.match(render({ state: 'Installed outside the console' }), /Line two[^]*data-action="update-prepare"/);
  const pending = render({ state: 'Preparing', cancellationPending: true, actions: [] });
  assert.match(pending, /role="status"[^]*Cancelling/);
  assert.doesNotMatch(pending, /Downloading and verifying|aria-current="step"/);
  assert.match(render({ state: 'Preparing', actions: [] }), /Downloading and verifying/);
});

test('success, delete focus and production policy fields have distinct accessible targets', () => {
  const { V, run, editor } = fixture();
  const page = V.signInPage({ options: {}, message: 'Administrator created.', username: 'operator' }).text;
  assert.match(page, /id="sign-in-status" role="status">Administrator created\.<\/p>/);
  assert.match(page, /id="sign-in-error" class="error-text" role="alert"><\/p>/);
  V.current.data.caProfiles = [{ id: 'issuer', name: 'Issuer' }];
  run('delete-issuer-profile', { id: 'issuer', kind: 'ca' });
  assert.equal(V.dialog.noDefault, true);
  assert.match(V.dialog.body.text, /for="delete-profile-name"[^]*id="delete-profile-name"/);
  V.current.data.agentRollout = { default: 'manual', parallel_limit: 2 };
  run('production-agent-policy');
  assert.equal(V.form.id, 'production-agent-policy');
  assert.equal(V.form.labelledBy, 'modal-title');
  assert.equal(V.focus, editor);
});

test('single-zone metadata drives setup, creation and editing with array requests', async () => {
  const { V, calls, run } = fixture();
  const providers = [{ id: 'one', singleZone: true }, { id: 'many' }];
  V.views['settings-dns-new'].bind(null, { providers }, {}, { host: {} });
  const zones = provider => V.form.fields({ provider }).find(f => f.name === 'zones');
  assert.equal(zones('many').type, 'list');
  assert.equal(zones('one').type, 'text');
  assert.match(zones('one').validate('a.test,b.test'), /exactly one/);
  assert.equal(zones('one').validate('a.test'), '');
  await V.form.onSubmit({ provider: 'one', zones: 'a.test' }, { keyFor() {} });
  V.current.data = { providers, dnsProfiles: [{ id: 'old', provider: 'one', name: 'Zone', zones: ['a.test'] }] };
  run('edit-dns-zones', { id: 'old' });
  assert.equal(V.form.fields[0].value, 'a.test');
  assert.equal(V.form.fields[0].type, 'text');
  await V.form.onSubmit({ zones: 'b.test' }, {});
  assert.deepEqual(calls.map(c => Array.from(c.options.body.zones)), [['a.test'], ['b.test']]);
});

test('guide visits are review history, settings and policy links describe the installation', async () => {
  const setupGuide = { step: 'review', steps: { sources: 'saved', dns: 'deferred' } };
  const { V } = fixture({ setupGuide, caProfiles: { caProfiles: [] }, dnsProfiles: { dnsProfiles: [{}] } });
  const view = V.views['settings-setup'];
  const page = view.render(await view.load()).text;
  assert.match(page, /aria-label="Guide progress"/);
  assert.match(page, /Certificate sources<small>Reviewed/);
  assert.match(page, /href="#settings\/ca">Certificate sources<\/a><\/dt><dd>None configured<\/dd>/);
  assert.match(page, /href="#settings\/dns">DNS validation<\/a><\/dt><dd>1 configured<\/dd>/);
  setupGuide.step = 'policies';
  assert.match(view.render(await view.load()).text, /href="#settings\/users">Settings → Users<\/a>, use Certificate requests/);
});
