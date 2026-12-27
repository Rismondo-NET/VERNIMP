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
    actions: { register(name, fn) { handlers[name] = fn; }, context: () => undefined },
    approvals: { perform(spec) { V.dialog = spec; } },
    pieces: { confirmAction(spec) { V.dialog = spec; } },
    forms: { mount(_, spec) { V.form = spec; } },
  };
  const document = { querySelector: (sel) => sel === '#modal' ? modal : sel === '#gate' ? { dataset: {} } : null };
  const ctx = vm.createContext({ window: { Vernimp: V }, document, location, URL, Intl });
  for (const name of ['ui', 'model', 'views-hosts', 'views-settings', 'views-secret-stores', 'release-notes', 'views-updates', 'views-signin', 'views-discovery', 'views-setup']) {
    vm.runInContext(readFileSync(new URL('../../static/' + name + '.js', import.meta.url), 'utf8'), ctx);
    if (name === 'ui') Object.assign(V.ui, { openModal: () => editor, openEditor: () => editor, focusEditor(root) { V.focus = root; } });
  }
  V.settingsTitle = () => '';
  V.views.secure = { load: async () => ({}), render: () => '', bind() {} };
  return { V, calls, editor, location, close: () => close(), run(name, dataset) { handlers[name]({ dataset }); } };
}

test('removal previews only this enrollment and retains both system links after revocation', async () => {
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
  assert.match(preview, /href="#consumers\/b">Second<\/a>\s*<small>No places/);
  assert.deepEqual(calls.map(c => c.name), ['consumers', 'consumer', 'consumer']);
  assert.equal(V.dialog.request()[0], 'revokeHost');
  V.dialog.after();
  const result = V.dialog.showResult().text;
  assert.ok(result.includes(preview));
  assert.match(result, /role="status">Computer removed/);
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
  assert.match((await V.dialog.details()).text, /No certificate goes to this computer/);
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
  const marked = { releaseNotes: 'Short note\n[Release notes truncated]' };
  assert.doesNotMatch(render(marked), /longer than 16 KiB|Read all notes on GitHub/);
  assert.match(render(marked), /Short note\s*\[Release notes truncated\]/);
  const cut = { ...marked, releaseNotesTruncated: true };
  assert.match(render(cut), /longer than 16 KiB[^]*href="https:\/\/github.com\/example\/repo\/releases\/tag\/v2\.0\.0"/);
  assert.doesNotMatch(render(cut), /View all releases/);
  const cutWithGap = render({ ...cut, releaseNotesIncomplete: true });
  assert.match(cutWithGap, /releases\/tag\/v2\.0\.0"/);
  assert.match(cutWithGap, /earlier versions may be missing[^]*href="https:\/\/github.com\/example\/repo\/releases"/);
  const history = { earlierReleases: [
    { version: '1.2.0', notes: '## Important\n[Guide](https://example.test/)\n```\nunfinished' },
    { version: '1.1.0', notes: '## Next\n[Guide](https://example.test/) <script>bad</script>' },
  ], releaseNotesIncomplete: true };
  const several = render(history);
  assert.equal(several.match(/id="update-notes-text"/g).length, 1);
  assert.match(several, /Release notes for 3 versions[^]*Version 2\.0\.0[^]*Version 1\.2\.0[^]*<h5>Important<\/h5>[^]*unfinished<\/code><\/pre>[^]*Version 1\.1\.0[^]*<h5>Next<\/h5>[^]*&lt;script&gt;/);
  assert.match(several, /Some earlier versions may be missing[^]*href="https:\/\/github.com\/example\/repo\/releases"/);
  assert.match(several, /data-id="1.2.0-1"[^]*data-id="1.1.0-1"/);
  assert.doesNotMatch(render(history, 'viewer'), /earlier versions|Important|unfinished/);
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

test('sign-in is open while a directory is set up and not switched on', async () => {
  const signIn = { active: false, tenantId: '', roleSources: { groups: [] } }, ldap = { active: false, version: 0, directory: { servers: [], groups: [] } };
  const answers = { setupGuide: { step: 'signin', steps: {} }, signInConfig: signIn, ldapConfig: ldap };
  const { V } = fixture(answers);
  const view = V.views['settings-setup'];
  const said = async () => {
    const text = view.render(await view.load()).text;
    return [text.match(/setup-goal">(?:<span class="state[^>]*><svg[^]*?<\/svg><span>(\w+))?/)[1], text.match(/value="(\w+)" data-setup-pick="signin" checked/)[1], text.match(/data-setup-action="(continue|defer)"/)[1]];
  };
  assert.deepEqual(await said(), ['Done', 'local', 'continue']);
  signIn.tenantId = 'tenant';
  assert.deepEqual(await said(), ['Open', 'microsoft', 'defer']);
  signIn.active = true;
  assert.deepEqual(await said(), ['Done', 'microsoft', 'continue']);
  Object.assign(signIn, { active: false, tenantId: '' });
  ldap.directory.servers = ['ldaps://dc.example.test'];
  assert.deepEqual(await said(), ['Open', 'ldap', 'defer']);
  ldap.active = true;
  assert.deepEqual(await said(), ['Done', 'ldap', 'continue']);
  answers.signInConfig = null;
  assert.deepEqual((await said())[0], undefined, 'unknown settings are not called done');
});

test('domain proof explains staging before credentials and keeps server settings with the server administrator', async () => {
  const answers = { setupGuide: { step: 'dns', steps: {} },
    caProfiles: { caProfiles: [{ id: 'c', name: 'Test CA', source: 'acme', environment: 'staging' }] },
    dnsProfiles: { dnsProfiles: [] }, dnsProviders: { providers: [{ id: 'web', challenge: 'http-01' }] } };
  const { V } = fixture(answers);
  V.views['settings-server'] = {};
  const view = V.views['settings-setup'];
  const show = async () => view.render(await view.load()).text;
  const first = (await show()).split('id="setup-dns-title"')[0];
  assert.match(first, /href="#settings\/server\/dns\?setting=staging_zones"/);
  assert.match(first, /HTTP-01 through this server/);
  assert.match(first, /wildcard/i);
  answers.dnsProfiles.dnsProfiles.push({ id: 'p', name: 'Live', zones: ['example.test'], environment: 'production' });
  assert.match(await show(), /only production providers/i);
  V.app.session.activeTenantId = 'tenant';
  const tenant = await show();
  assert.match(tenant, /Staging zones apply only to the first tenant/);
  assert.match(tenant, /use a CA of your own/);
  assert.doesNotMatch(tenant, /HTTP-01 through this server|ask the server administrator/i, 'neither works in an added tenant');
  assert.doesNotMatch(tenant, /href="#settings\/server/);
});

test('a partial read leaves the other sources available and an older backup cannot confirm a new one', async () => {
  const answers = { setupGuide: { step: 'sources', steps: {} }, hosts: { hosts: [] }, caCatalogue: new Error('offline'),
    backupStatus: { lastBackup: { authenticated: true }, manualBackup: { lastResult: { outcome: 'unconfirmed' } } } };
  const { V } = fixture(answers);
  const view = V.views['settings-setup'];
  const sources = view.render(await view.load()).text;
  assert.match(sources, /href="#settings\/ca">Open Certificate authorities/);
  assert.doesNotMatch(sources, /data-setup-editor-host="(ca|issuing-ca)"/);
  assert.match(sources, /data-setup-editor-host="adcs"/);
  answers.setupGuide.step = 'platform';
  const backup = view.render(await view.load()).text;
  assert.match(backup, /Last manual backup unconfirmed/);
  assert.match(backup, /href="#settings\/backup"/);
  assert.doesNotMatch(backup, /data-setup-action="continue"/);
  // A backup made after the uncertain one settles it, one made before does not.
  const { lastBackup, manualBackup } = answers.backupStatus;
  manualBackup.lastResult.recordedAt = '2026-03-02T10:00:00Z';
  lastBackup.createdAt = '2026-03-02T09:00:00Z';
  assert.match(view.render(await view.load()).text, /Last manual backup unconfirmed/);
  lastBackup.createdAt = '2026-03-03T01:00:00Z';
  const settled = view.render(await view.load()).text;
  assert.doesNotMatch(settled, /unconfirmed/);
  assert.match(settled, /data-setup-action="continue"/);
});

test('a port for agents that is off reads as no computers, a failed list as a failure', async () => {
  const answers = { setupGuide: { step: 'sources', steps: {} }, hosts: Object.assign(new Error('off'), { status: 404 }) };
  const { V } = fixture(answers);
  const view = V.views['settings-setup'];
  const off = view.render(await view.load()).text;
  assert.match(off, /data-setup-editor-host="adcs"/);
  assert.doesNotMatch(off, /Could not load the computers/);
  answers.hosts = Object.assign(new Error('offline'), { status: 500 });
  assert.match(view.render(await view.load()).text, /Could not load the computers/);
});

test('a step reads as done only when the settings show it, and the last step names what was skipped', async () => {
  const setupGuide = { step: 'sources', steps: { platform: 'saved', dns: 'deferred' } };
  const answers = { setupGuide, caProfiles: { caProfiles: [] }, dnsProfiles: { dnsProfiles: [{ id: 'd', name: 'Test zone', zones: ['example.test'] }] } };
  const { V } = fixture(answers);
  const view = V.views['settings-setup'];
  const show = async (step) => { setupGuide.step = step; return view.render(await view.load()).text; };
  const sources = await show('sources');
  assert.match(sources, /aria-label="Guide progress"/);
  assert.match(sources, /Domain proof[^<]*<small[^>]*>Skipped/);
  assert.match(sources, /setup-goal">[^]*?Open[^]*?Done when one source can sign/);
  assert.match(await show('dns'), /setup-goal">[^]*?Done[^]*?Your sources do not ask for this/);
  // A CA of one's own needs no proof, whatever was recorded for the step and wherever the guide stands.
  answers.caProfiles.caProfiles = [{ id: 'own', name: 'Own CA', source: 'vernimp', environment: 'lab', status: 'ok' }];
  for (const recorded of ['deferred', 'saved', 'untouched']) {
    setupGuide.steps.dns = recorded;
    for (const step of ['platform', 'sources', 'targets', 'notifications', 'signin', 'policies'])
      assert.match(await show(step), /Domain proof<small class="">Not needed</, `${step}, ${recorded}`);
    assert.doesNotMatch(await show('policies'), /id="setup-deferred"/);
  }
  setupGuide.steps.dns = 'deferred';
  answers.caProfiles.caProfiles = [];
  answers.caProfiles.caProfiles.push({ id: 'c', name: 'Test CA', source: 'acme', environment: 'staging', status: 'ok' });
  assert.match(await show('sources'), /setup-goal">[^]*?Done[^]*?A source can sign/);
  assert.match(await show('dns'), /setup-goal">[^]*?Done[^]*?A provider is listed/);
  const first = await show('platform');
  assert.doesNotMatch(first, /<details|vernimpd\.json/, 'nothing is needed before the first backup');
  assert.match(first, /Domain proof<small class="">Skipped</);
  assert.match(await show('policies'), /setup-goal"> <span>Could not load all rules/, 'rules that were not loaded are not called in effect');
  const last = await show('policies');
  assert.match(last, /id="setup-deferred"[^]*Domain proof/);
  assert.match(last, /href="#settings\/users">Certificate requests<\/a>/);
});
