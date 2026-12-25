import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { systemPage, SYSTEM_SCRIPTS } from './system-fixture.mjs';

// Renders the settings, connection and console-address views in a VM, without a browser.
function consoleFor(role, scripts, document = undefined) {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {} }, api: { isSample: () => false, keyed: () => ({}) },
    actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { role } } }, settingsTitle: () => '',
    confirm: { note: () => '' }, secure: { href: (id) => '#secure/system/' + id }, consoleTLS: { panel: () => '' }, handlers,
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, document, location: { origin: 'https://console.example.test' }, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'tables', ...scripts]) vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  return V;
}

const rowOf = (text, name) => text.split('<tr').find((row) => row.includes(name)) || '';
const visiblePart = (row) => row.split('popover>')[0];

test('DNS rows keep Test visible and put the credential change behind a keyboard-operable More', () => {
  const V = consoleFor('admin', ['model', 'views-settings', 'views-secret-stores']);
  const providers = [{ id: 'rfc2136', displayName: 'RFC 2136' }, { id: 'journal', displayName: 'Journal', journaledOnly: true }];
  const dnsProfiles = [
    { id: 'a', name: 'Lab DNS with a long descriptive name', provider: 'rfc2136', zones: ['example.test'], status: 'ok', environment: 'lab' },
    { id: 'b', name: 'Refused DNS', provider: 'rfc2136', zones: ['example.test'], status: 'credential_rejected', environment: 'lab' },
    { id: 'c', name: 'Journal DNS', provider: 'journal', zones: ['example.test'], status: 'ok', environment: 'lab' },
  ];
  const text = V.views['settings-dns'].render({ dnsProfiles, providers }).text;
  const readonly = consoleFor('viewer', ['model', 'views-settings', 'views-secret-stores']).views['settings-dns'].render({ dnsProfiles, providers }).text;
  assert.match(readonly, /Lab DNS with/);
  assert.doesNotMatch(readonly, /popovertarget="dns-actions-|data-action="(?:replace|test)-dns"/);
  const ok = rowOf(text, 'Lab DNS with');
  assert.match(visiblePart(ok), /data-action="test-dns"/);
  assert.doesNotMatch(visiblePart(ok), /data-action="replace-dns"/);
  assert.match(ok, /<button type="button" class="icon-button" popovertarget="dns-actions-a" aria-label="More actions for Lab DNS with a long descriptive name"/);
  assert.match(ok, /id="dns-actions-a" class="connection-more" popover>[^]*data-action="replace-dns"/);
  const refused = rowOf(text, 'Refused DNS');
  assert.match(visiblePart(refused), /data-action="replace-dns"/, 'a refused credential shows its fix first');
  assert.match(refused, /popover>[^]*data-action="test-dns"/);
  const journal = rowOf(text, 'Journal DNS');
  assert.doesNotMatch(journal, /data-action="test-dns"/);
  assert.match(journal, /popover>[^]*data-action="edit-dns-zones"[^]*data-action="delete-issuer-profile"/);
  assert.match(journal, /Test this DNS profile by issuing[^]*<div class="row-actions">\s*<button[^>]*data-action="replace-dns"/,
    'the help sits with the provider, not in the action column');
});

test('CA rows keep the next step visible and put the rare actions behind More', () => {
  const ca = (id, more) => ({ id, name: `CA ${id}`, source: 'acme', directoryUrl: 'https://ca.example.test/dir', environment: 'lab', status: 'ok', acmeEdit: {}, ...more });
  const caProfiles = [
    ca('fresh'), ca('used', { accountRegistered: true }), ca('failing', { accountRegistered: true, status: 'unreachable' }),
    ca('abandoned', { accountRegistered: true, abandonedOrders: 1 }),
    ca('refused', { status: 'credential_rejected', eabConfigured: true, eabRejected: true }), ca('without', { catalogueId: 'eab' }),
    { id: 'windows', name: 'CA windows', source: 'adcs', environment: 'lab', status: 'ok', adcs: { caConfig: 'ca.example.test\\Example', template: 'Web', hostIds: [] } },
    { id: 'own', name: 'CA own', source: 'vernimp', environment: 'lab', status: 'ok' },
  ];
  const entries = [{ id: 'eab', directoryUrl: 'https://ca.example.test/dir', eab: 'required' }];
  const rows = (role) => {
    const V = consoleFor(role, ['model', 'views-settings', 'views-secret-stores']);
    V.issuanceSettingsButton = () => '';
    V.adcs = { availability: () => '' };
    V.issuingCA = { href: (id) => `#settings/ca/${id}` };
    V.templates = { templateButton: (p) => V.ui.button('Templates…', { action: 'certificate-templates', data: { id: p.id } }) };
    V.caReissue = { button: (p) => role === 'admin' && V.ui.linkButton('Replace certificates…', `#settings/ca/${p.id}/reissue`) };
    const text = V.views['settings-ca'].render({ caProfiles, entries }).text;
    return (id) => rowOf(text, `CA ${id}<`);
  };
  const admin = rows('admin');
  for (const [id, first, hidden] of [
    ['fresh', 'test-ca', ['edit-ca', 'certificate-templates', 'delete-issuer-profile']],
    ['used', 'test-ca', ['edit-ca', 'certificate-templates']],
    ['failing', 'reset-ca', ['test-ca', 'edit-ca', 'certificate-templates']],
    ['abandoned', 'reset-ca', ['test-ca', 'edit-ca']],
    ['refused', 'set-ca-eab', ['test-ca', 'edit-ca', 'certificate-templates', 'delete-issuer-profile']],
    ['without', 'set-ca-eab', ['test-ca', 'edit-ca']],
    ['windows', '#settings/ca/adcs/windows', ['certificate-templates', 'delete-issuer-profile']],
  ]) {
    const [shown, menu] = admin(id).split('popover>');
    assert.ok(shown.includes(first), `${id}: ${first} is visible`);
    assert.equal((shown.match(/data-action=/g) || []).length, first.startsWith('#') ? 0 : 1, `${id}: one action beside More`);
    for (const action of hidden) assert.ok(menu.includes(action), `${id}: ${action} is behind More`);
    assert.equal(menu.includes(`data-action="${first}"`), false, `${id}: no action appears twice`);
  }
  assert.doesNotMatch(admin('own').split('popover>')[0], /href="#settings\/ca\/own\/reissue"|data-action="certificate-templates"/, 'nothing but the menu beside a name that is a link');
  assert.doesNotMatch(rows('viewer')('fresh'), /popover|data-action="(?:test|edit)-ca"/);
});

test('an address that is known opens its system only in the environment it is marked with, and says which one it is', async () => {
  const V = consoleFor('admin', ['model', 'pieces', 'views-settings', 'views-secret-stores'], { querySelector: () => null });
  const known = { id: 'a', name: 'Shop firewall', adapter: 'sample', host: 'FW.example.test', port: 443, environment: 'production' };
  const calls = [], said = [];
  let spec;
  V.api.ApiError = class extends Error { constructor(message, fields) { super(message); Object.assign(this, fields); } };
  V.api.call = async (name) => { calls.push(name); return { connectionProfiles: [known] }; };
  V.forms = { mount: (_host, given) => { spec = given; } };
  V.connections.form({}, { reuse: true, adapters: [{ type: 'sample', display_name: 'Sample', capabilities: {} }] });
  const values = { adapter: 'sample', host: 'fw.example.test', port: 443, environment: 'lab', token: 'typed' };
  await assert.rejects(spec.onSubmit(values, {}), (error) => error.field === 'environment' && error.message === 'Shop firewall has this address already and is marked Production. Choose Production to open it.');
  assert.equal((await spec.onSubmit({ ...values, environment: 'production' }, {})).id, 'a');
  assert.deepEqual(calls, ['connectionProfiles'], 'nothing is created');
});

test('a saved device can be checked explicitly and a rejected token gets a replacement action', async () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-settings', 'views-secret-stores', 'views-certs', ...SYSTEM_SCRIPTS]);
  const adapter = { type: 'sample', capabilities: {} };
  const profile = { id: 'target', name: 'Lab device', adapter: adapter.type, host: 'device.example.test',
    pins: [], port: 443, environment: 'lab', status: 'ok' };
  const page = () => systemPage(V, null, { connection: { profile, adapter } });
  assert.match(page(), /data-action="test-connection"/);
  // A new connection goes on to its system. That page signs in, and says there if the credential is refused.
  assert.equal(V.views['connection-new'].destination(profile), '#secure/system/target');
  assert.equal(V.views['connection-new'].destination({ ...profile, certificateCredential: true }), '#consumers/connections/target');
  assert.match(page(), /href="#secure\/system\/target"[^>]*>Add a certificate…/);
  profile.status = 'credential_rejected';
  // The replacement comes first. The stored credential can be tested again, for a refusal that was not its fault.
  V.repair = { of: () => null, ask: () => '', step: () => null, control: () => '' };
  assert.match(page(), /data-action="test-connection"[^>]*>Test the stored credential again…/);
  assert.match(page(), /data-action="replace-connection"/);
  assert.doesNotMatch(page(), /class="[^"]*primary[^"]*"[^>]*#secure/, 'nothing can be read before the credential works');
});

test('credential recovery reviews the stopped delivery before requesting its original job', async () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'causes/generic', 'views-settings', 'views-secret-stores', 'views-certs', ...SYSTEM_SCRIPTS]);
  const failure = { code: 'credential_rejected', summary: 'The device rejected the previous credential.', evidence: { credentialReplaced: true } };
  const alert = V.causes.block(failure, { href: '#consumers/c', hrefLabel: 'Open system' }).text;
  assert.match(alert, /Review the stopped delivery[^]*href="#consumers\/c"/);
  assert.doesNotMatch(alert, /Replace the credential|Nothing calls/);
  const deployment = { id: 'd', jobId: 'j', versionId: 'v', versionNumber: 2, mode: 'deploy', consumerId: 'c',
    certificateName: 'Renewed', consumerName: 'Gateway', certificateId: 'crt', state: 'needs_attention', failure };
  const adapter = { type: 'sample', capabilities: {} };
  const profile = { id: 'p', adapter: 'sample', name: 'Lab device', host: 'gw.example.test', port: 443, environment: 'lab', pins: [], status: 'ok', stoppedDeliveries: [deployment] };
  const page = systemPage(V, null, { connection: { profile, adapter } });
  assert.match(page, /One stopped delivery[^]*Gateway[^]*Renewed[^]*Version 2[^]*data-action="retry-credential-delivery"/);
  const consumer = { id: 'c', connectionProfileId: 'p', name: 'Gateway', bindings: [
    { id: 'b', label: 'Portal', certificateId: 'crt', reviewToken: 'review' },
    { id: 'other', label: 'Other service', certificateId: 'another' },
  ] };
  const reads = [];
  V.api.call = async (name) => { reads.push(name); return { consumer, deployment }[name]; };
  let review;
  V.approvals = { perform(spec) { review = spec; } };
  await V.actions.run('retry-credential-delivery', { isConnected: true, dataset: {
    connection: 'p', consumer: 'c', deployment: 'd', job: 'j', version: 'v',
  } });
  assert.deepEqual(reads, ['consumer', 'deployment']);
  assert.equal(review.question.jobId, 'j');
  assert.match(review.body.text, /same certificate[^]*version 2[^]*Portal/);
  assert.doesNotMatch(review.body.text, /Other service/);
  assert.deepEqual(JSON.parse(JSON.stringify(review.request())), ['retryDeployment',
    { params: { id: 'd' }, body: { recoveryConnectionId: 'p', reviewedBindings: ['review'] } }]);
});

test('disabling a user starts from a secondary button and still confirms in red', () => {
  const V = consoleFor('admin', ['model', 'views-settings', 'views-secret-stores']);
  const text = V.views['settings-users'].render({ users: [{ id: 'u', name: 'Ada', role: 'admin', source: 'local' }] }).text;
  const disable = text.match(/<button[^>]*data-action="disable-user"[^>]*>/)?.[0] || '';
  assert.ok(disable, 'Disable button rendered');
  assert.doesNotMatch(disable, /danger/);
  const source = readFileSync(new URL('../../static/views-settings.js', import.meta.url), 'utf8');
  assert.match(source, /confirm: 'Disable this user',\s*danger: true/, 'the confirmation keeps its destructive tone');
});

test('Windows suggestions use the shared confirmation and revision for the default and one named host', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'views-hosts', 'views-settings', 'views-secret-stores']);
  const policy = { revision: 3, requests: { enabled: true }, windowsDestinations: { enabled: false, locked: false } };
  const users = () => V.views['settings-users'].render({ users: [], policy }).text;
  assert.match(rowOf(users(), 'Windows tray suggestions'), /data-feature="windowsDestinations"/);
  let dialog;
  V.confirm.dialog = (spec) => { dialog = spec; };
  V.actions.run('access-setting', { dataset: { feature: 'windowsDestinations', revision: '3', enabled: 'true' } });
  assert.equal(dialog.change.action, 'access.configure');
  assert.equal(dialog.change.policy.enabled, true);
  assert.equal(dialog.change.policy.revision, 3);
  assert.match(dialog.body.text, /Individual computer settings take precedence/);
  policy.windowsDestinations.locked = true;
  assert.match(rowOf(users(), 'Windows tray suggestions'), /Certificate requests are off/);
  assert.doesNotMatch(users(), /data-feature="windowsDestinations"/);

  const host = { id: 'one', hostname: 'gateway.example.test', state: 'active', mode: 'inspect', agent_version: '1.2.3',
    destinationPolicy: { choice: 'inherit', default: 'host', revision: 4, locked: false } };
  V.current.data.host = host;
  const render = () => V.views.host.render({ host, alerts: [], connectionProfiles: [], consumers: [] }).text;
  assert.match(render(), /Certificate requests · Tray suggestions allowed/);
  assert.match(render(), /value="inherit" checked/);
  const el = { dataset: { id: host.id }, closest: () => ({ querySelector: () => ({ value: 'admin' }) }) };
  V.actions.run('host-destination-policy', el);
  assert.match(dialog.heading, /gateway.example.test/);
  let sent;
  V.api.call = (op, opts) => { sent = [op, opts.body]; };
  dialog.send({ reauthId: 'confirmation' });
  assert.deepEqual(JSON.parse(JSON.stringify(sent)), ['changeAccessPolicy',
    { feature: 'hostDestination', hostId: 'one', choice: 'admin', revision: 4, reauthId: 'confirmation' }]);
  assert.equal(dialog.change.policy.hostId, host.id);
  Object.assign(host.destinationPolicy, { groupName: 'West', groupId: 'west', groupChoice: 'admin' });
  assert.match(render(), /Certificate requests · Console administrator chooses/);
  assert.match(render(), /Use group default · West/);
  host.destinationPolicy.groupChoice = 'host';
  host.destinationPolicy.choice = 'admin';
  assert.match(render(), /Certificate requests · Console administrator chooses/);
  assert.match(render(), /setting of this computer takes precedence/);
  host.destinationPolicy.locked = true;
  assert.match(render(), /Certificate requests · Paused/);
  assert.doesNotMatch(render(), /data-action="host-destination-policy"/);
  host.destinationPolicy.locked = false;
  V.app.session.user.role = 'operator';
  assert.doesNotMatch(render(), /host-request-policy/);
  V.app.session.user.role = 'admin';
  host.linux = { arch: 'amd64', paths: [], units: [] };
  assert.doesNotMatch(render(), /host-request-policy/);
});

test('Windows groups distinguish equal hostnames in the same environment through review and confirmation', async () => {
  const V = consoleFor('admin', ['model', 'pieces', 'views-settings', 'views-secret-stores']);
  const ids = ['wrk_1234567890abcdef0001', 'wrk_1234567890abcdef0002'];
  const policy = { revision: 3, requests: { enabled: true }, windowsDestinations: { enabled: false },
    windowsGroups: [{ id: 'group', name: 'West', choice: 'admin', hostIds: ids }],
    windowsHosts: ids.map(id => ({ id, hostname: 'same.example.test', environment: 'lab', choice: 'inherit', eligible: true })) };
  V.current.data = { users: [], policy };
  const list = V.views['settings-users'].render(V.current.data).text;
  for (const id of ids) assert.ok(list.includes(`href="#hosts/${id}"`));
  policy.windowsGroups = [];
  let editor, dialog;
  V.ui.openModal = () => ({ querySelector: () => ({ querySelector: () => null }) });
  V.forms = { mount: (_, spec) => { editor = spec; } };
  V.confirm.dialog = spec => { dialog = spec; };
  V.actions.run('windows-group', { dataset: {} });
  const choices = editor.fields.find(f => f.name === 'hostIds').options;
  for (const id of ids) {
    const option = choices.find(o => o.value === id);
    assert.ok((option.hint.text || option.hint).includes(id));
    editor.onSuccess(await editor.onSubmit({ name: 'East', choice: 'host', hostIds: [id] }));
    assert.ok(dialog.body.text.includes(id));
    assert.ok(!dialog.body.text.includes(ids.find(other => other !== id)));
    assert.deepEqual(Array.from(dialog.change.policy.group.hostIds), [id]);
  }
});

test('Windows group membership is exclusive and changing or deleting a group requires the current confirmed revision', async () => {
  const V = consoleFor('admin', ['model', 'pieces', 'views-settings', 'views-secret-stores']);
  const policy = { revision: 8, requests: { enabled: true }, windowsDestinations: { enabled: true },
    windowsGroups: [{ id: 'a', name: 'West', choice: 'host', hostIds: ['one'] },
      { id: 'b', name: 'East', choice: 'admin', hostIds: ['two'] }, { id: 'c', name: 'Other', choice: 'admin', hostIds: [] }],
    windowsHosts: ['one', 'two', 'three', 'four'].map(id => ({ id, hostname: id + '.example.test', environment: 'lab',
      eligible: id !== 'one' && id !== 'four', choice: 'inherit' })) };
  V.current.data = { users: [], policy };
  const render = () => V.views['settings-users'].render(V.current.data).text;
  assert.match(render(), /Windows computer groups/);
  assert.equal((render().match(/data-action="delete-windows-group"/g) || []).length, 1);
  let editor, dialog, sent;
  V.confirm.dialog = spec => { dialog = spec; };
  V.ui.openModal = () => ({ querySelector: () => ({ querySelector: () => null }) });
  V.forms = { mount: (_, spec) => { editor = spec; } };
  V.api.call = (op, opts) => { sent = [op, opts.body]; };
  const run = (action, id) => V.actions.run(action, { dataset: { id } });
  run('delete-windows-group', 'a');
  assert.equal(dialog, undefined);
  run('windows-group', 'a');
  const hosts = editor.fields.find(f => f.name === 'hostIds');
  assert.deepEqual(Array.from(hosts.options, o => o.value), ['one', 'three']);
  assert.deepEqual(hosts.value, ['one']);
  assert.match(hosts.options[0].hint.text, /Enrollment ID one · Inactive/);
  editor.onSuccess(await editor.onSubmit({ name: 'West 2', choice: 'admin', hostIds: ['three'] }));
  assert.match(dialog.body.text, /Leaving/);
  assert.match(dialog.body.text, /Enrollment ID one · Inactive/);
  assert.match(dialog.body.text, /Joining/);
  assert.equal(sent, undefined);
  dialog.send({ reauthId: 'proof' });
  assert.deepEqual(JSON.parse(JSON.stringify(sent)), ['changeAccessPolicy', { feature: 'windowsGroup', revision: 8,
    group: { id: 'a', name: 'West 2', choice: 'admin', hostIds: ['three'] }, reauthId: 'proof' }]);
  run('delete-windows-group', 'c');
  assert.deepEqual(JSON.parse(JSON.stringify(dialog.change)), { action: 'access.configure', policy: {
    feature: 'removeWindowsGroup', group: { id: 'c' }, revision: 8 } });
  dialog = editor = undefined;
  policy.requests.enabled = false;
  assert.doesNotMatch(render(), /data-action="windows-group"/);
  run('windows-group', 'a');
  run('delete-windows-group', 'c');
  assert.equal(dialog, undefined);
  assert.equal(editor, undefined);
  policy.requests.enabled = true;
  V.app.session.user.role = 'operator';
  assert.doesNotMatch(render(), /Windows computer groups/);
  run('windows-group', 'a');
  assert.equal(editor, undefined);
});

test('Windows host move reviews the effective choices and confirms exactly one enrollment and both groups', async () => {
  const V = consoleFor('admin', ['model', 'pieces', 'views-settings', 'views-secret-stores']);
  const policy = { revision: 6, requests: { enabled: true }, windowsDestinations: { enabled: false },
    windowsGroups: [{ id: 'a', name: 'West', choice: 'host', hostIds: ['one', 'two'] },
      { id: 'b', name: 'East', choice: 'admin', hostIds: [] }, { id: 'c', name: 'North', choice: 'host', hostIds: [] }],
    windowsHosts: ['one', 'two'].map(id => ({ id, hostname: 'same.example.test', environment: 'lab', eligible: id === 'two', choice: 'inherit' })) };
  V.current.data = { users: [], policy };
  const render = () => V.views['settings-users'].render(V.current.data).text;
  const run = (id = 'two', from = 'a') => V.actions.run('move-windows-host', { dataset: { id, from } });
  let editor, dialog, sent;
  V.ui.openModal = () => ({ querySelector: () => ({ querySelector: () => null }) });
  V.forms = { mount: (_, spec) => { editor = spec; } };
  V.confirm.dialog = spec => { dialog = spec; };
  V.api.call = (op, opts) => { sent = [op, opts.body]; };
  assert.equal((render().match(/data-action="move-windows-host"/g) || []).length, 1);
  run('one');
  run('two', 'b');
  assert.equal(editor, undefined);
  run();
  assert.deepEqual(Array.from(editor.fields[0].options, o => o.value), ['b', 'c']);
  const review = async toGroupId => editor.onSuccess(await editor.onSubmit({ toGroupId }));
  await review('a');
  assert.equal(dialog, undefined);
  await review('b');
  assert.match(dialog.body.text, /same.example.test.*lab · Enrollment ID two/);
  assert.doesNotMatch(dialog.body.text, /Enrollment ID one/);
  assert.match(dialog.body.text, /Before · West.*Local Windows administrator can suggest/);
  assert.match(dialog.body.text, /After · East.*Console administrator chooses/);
  assert.equal(sent, undefined);
  const change = { feature: 'moveWindowsHost', revision: 6, move: { hostId: 'two', fromGroupId: 'a', toGroupId: 'b' } };
  assert.deepEqual(JSON.parse(JSON.stringify(dialog.change)), { action: 'access.configure', policy: change });
  dialog.send({ reauthId: 'proof' });
  assert.deepEqual(JSON.parse(JSON.stringify(sent)), ['changeAccessPolicy', { ...change, reauthId: 'proof' }]);
  await review('c');
  assert.match(dialog.body.text, /Both groups use the same default/);
  for (const [choice, message] of [['host', /Local Windows administrator can suggest/g], ['admin', /Console administrator chooses/g]]) {
    policy.windowsHosts[1].choice = choice;
    run();
    await review('b');
    assert.equal(dialog.body.text.match(message).length, 2);
    assert.match(dialog.body.text, /individual computer setting stays in effect/);
  }
  editor = undefined;
  const blocked = () => {
    assert.doesNotMatch(render(), /data-action="move-windows-host"/);
    run();
    assert.equal(editor, undefined);
  };
  policy.requests.enabled = false;
  blocked();
  policy.requests.enabled = true;
  V.app.session.user.role = 'operator';
  blocked();
  V.app.session.user.role = 'admin';
  V.api.isSample = () => true;
  blocked();
  V.api.isSample = () => false;
  policy.windowsGroups.length = 1;
  blocked();
});

test('the DNS wait names its condition and its unit', () => {
  const V = consoleFor('admin', ['model', 'views-settings', 'views-secret-stores']);
  let fields;
  V.forms = { mount: (_, form) => { fields = form.fields; } };
  V.views['settings-policy'].bind(null, { autoRollback: true, renewalSpacingMinutes: 60, dnsFixedDelaySeconds: 60 }, {}, { host: {} });
  const field = fields.find((f) => f.name === 'dnsFixedDelaySeconds');
  assert.equal(field.label, 'Wait time when DNS checks are unavailable (seconds)');
  assert.match(field.hint, /^10 to 3600 seconds\./);
});

test('the console address explains a missing eligible address once and leads to the certificate panel', () => {
  const V = consoleFor('admin', ['views-address']);
  const render = (data) => V.views['settings-address'].render({ options: [], selectedUrl: '', agentUrl: '', serverUrl: '', defaultUrl: '', publicUrl: '', ...data }).text;
  const count = (text) => (text.match(/No address can be chosen yet/g) || []).length;
  const none = render({});
  assert.equal(count(none), 1);
  assert.doesNotMatch(none, /No eligible addresses/);
  assert.match(none, /data-action="show-console-certificate"/);
  assert.match(none, /href="#settings\/server\/console\?setting=public_url"[^>]*>Set server address…/);
  const withAddress = render({ publicUrl: 'https://vernimp.example.test', agentUrl: 'https://vernimp.example.test' });
  assert.match(withAddress, /The console cannot confirm that a certificate covers this address\./);
  assert.match(withAddress, /href="#settings\/server\/console\?setting=public_url"[^>]*>Change server address…/);
  assert.equal(count(render({ options: ['https://a.example.test'] })), 0);

  let focused = 0;
  const heading = { tabIndex: 0, scrollIntoView() {}, focus() { focused++; } };
  const V2 = consoleFor('admin', ['views-address'], { querySelector: (selector) => (selector === '#panel-console-certificate' ? heading : null) });
  V2.handlers.get('show-console-certificate')();
  assert.equal(focused, 1);
  assert.equal(heading.tabIndex, -1, 'the heading takes focus so keyboard and screen reader users land on it');
});
