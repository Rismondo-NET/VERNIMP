// Settings → Server settings: how the values, their origin and a change read, and the whole way in a browser.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { serverSettingsWalk } from './server-settings-walk.mjs';

const source = (path) => readFileSync(new URL('../../../' + path, import.meta.url), 'utf8');
const RULE = { dns_name: 'app.staging.example.test', team_id: 'team_1', requester_id: 'usr_1', consumer_id: 'cns_1', ca_profile_id: 'ca_1', template_version_id: 'tpl_1', reviewer_id: 'usr_2' };
const setting = (key, group, value, more) => ({ key, group, value, startValue: value, source: 'file', ...more });
const page = (more) => ({ revision: 4, restarting: false, workingJobs: 0, trial: null, reverted: null, settings: [
  setting('listen', 'console', '10.0.0.5:8443'), setting('public_url', 'console', ''),
  setting('worker_listen', 'listeners', ''), setting('est_listen', 'listeners', ''),
  setting('disable_worker_adoption', 'agents', true), setting('disable_unassigned_worker_adoption', 'agents', false),
  setting('lab_networks', 'devices', ['10.40.0.0/24']),
  setting('issuing_ca_trust_anchors', 'cas', { lab: ['a'.repeat(64)] }), setting('private_acme_directories', 'cas', {}),
  setting('dns_zone_servers', 'dns', { 'lab.example.test': ['10.0.0.53:53'] }),
  setting('request_policy', 'requests', { disabled: false, preauthorized: [RULE, { ...RULE, dns_name: 'web.staging.example.test' }] }),
  setting('database', 'fixed', '/var/lib/vernimp/vernimp.db', { fixed: 'The settings are stored in this file.' }),
], ...more });
const plainJSON = (value) => JSON.parse(JSON.stringify(value));

function load({ role = 'admin', tenant = false, platform = false, data = page(), call, covered } = {}) {
  const calls = [], forms = [], handlers = new Map(), toasts = [];
  const node = () => ({ isConnected: true, dataset: {}, classList: { add() {}, toggle() {} }, focus() {}, prepend() {}, querySelector: () => null, querySelectorAll: () => [], text: '' });
  const V = { app: { session: { user: { role } }, reloads: 0, reload() { this.reloads++; } }, views: {}, current: { name: 'settings-server', data },
    actions: { register: (name, handler) => handlers.set(name, handler) },
    forms: { CANCELLED: Symbol('cancelled'), mount(host, spec) { forms.push(spec); return {}; }, explain: (error) => error.message },
    confirm: { note: () => '', passwordFields: () => [{ name: 'ownPassword' }], proof: async ({ values, body }) => { calls.push(['proof', body]); return { ownPassword: values.ownPassword }; },
      alwaysNote: () => 'VERNIMP always asks again for this.', recentNote: (at) => at,
      covering: async (action) => action === covered ? 'Confirmed 11:20 when you signed in.' : null, guarded: async (at, send) => send(await V.confirm.proof(at)) },
    settingsTitle: (key, text) => text };
  V.api = { isSample: () => false, ApiError: class extends Error { constructor(message, more) { super(message); Object.assign(this, more); } },
    async call(name, { body } = {}) { calls.push([name, body && plainJSON(body)]); return call(name, body, V.api); } };
  const context = vm.createContext({ window: { Vernimp: V, location: { origin: 'https://console.example.test' } }, location: { origin: 'https://console.example.test' },
    document: { createElement: node }, setTimeout: (done) => setImmediate(done), URL, Intl });
  for (const file of ['ui', 'tables', 'snippets', 'views-server']) {
    if (file === 'views-server') {
      let open;
      Object.assign(V.ui, { inTenant: () => tenant, canManageTenants: () => platform, settingOpen: () => true, hrefOpen: () => true, toast: (text) => toasts.push(text),
        openModal(content) { const first = node(); if (open) open.first.isConnected = false; open = { ...node(), first, firstElementChild: first, text: content.text }; V.dialog = open; return open; },
        closeModal() { if (open) open.first.isConnected = false; }, put(host, content) { host.text = content.text; if (host === open) { open.first.isConnected = false; open.first = open.firstElementChild = node(); } },
        $: (selector) => { V.nodes ||= {}; return selector.startsWith('a.') || selector === 'input' ? null : V.nodes[selector] ||= node(); } });
    }
    vm.runInContext(source(`web/static/${file}.js`), context, { filename: file });
  }
  /** One group, or with '*' every group that has settings here. */
  const render = (view = data, group = '*') => (group === '*' ? [...new Set(view.settings.map((s) => s.group))] : [group])
    .map((name) => V.views['settings-server'].render(view, { group: name }).text ?? '').join('');
  return { V, calls, forms, handlers, toasts, render,
    act: (name, dataset = {}) => handlers.get(name)({ dataset }) };
}
const answers = (review = {}) => (name, body) => name === 'reviewServerSettings'
  ? { revision: 4, changes: Object.keys(body.values).map((key) => ({ key, from: null, to: body.values[key] })), effects: [], confirm: true, trial: false, workingJobs: 0, ...review } : page({ revision: 5 });
const row = (text, key) => text.split('data-setting="').find((part) => part.startsWith(key + '"'))?.split('</dl>')[0];

test('every key of the configuration file has words of its own on the page', () => {
  const { render } = load();
  const keys = [...source('internal/serversettings/keys.go').matchAll(/\{Key: "(\w+)",(?: Name: "([^"]+)",)? Group: Group(\w+)/g)];
  assert.ok(keys.length > 30);
  const places = new Map([...source('internal/serversettings/keys.go').matchAll(/\bGroup(\w+): "([^"]+)"/g)].map(([, group, name]) => [group, name]));
  for (const [, key, name, group] of keys) {
    const text = render(page({ settings: [setting(key, group === 'Fixed' ? 'fixed' : group.toLowerCase(), null, group === 'Fixed' && { fixed: 'Why.' })] }));
    const label = row(text, key)?.match(/<dt>([^<]+)<\/dt>/);
    assert.ok(label, `${key} needs a label`);
    assert.doesNotMatch(label[1], /_|\.json/, key);
    if (name) assert.equal(label[1], name, `${key}: an alert calls it by the name on the page`);
    if (group !== 'Fixed') assert.ok(places.has(group) && text.includes(`<span>${places.get(group)}</span>`), `${group}: an alert calls the group by the name on the page`);
  }
});

test('a value says where it comes from, and one that is not used says why', () => {
  const held = setting('lab_networks', 'devices', ['10.40.0.0/24'], { savedValue: ['10.41.0.0/24'], notApplied: 'The start value changed after this was saved.' });
  const { render } = load();
  const text = render(page({ settings: [setting('worker_listen', 'listeners', '10.0.0.5:8444', { startValue: '', source: 'console', savedBy: '<b>root</b>', savedAt: '2026-06-01T10:00:00Z' }), setting('est_listen', 'listeners', ''), held] }));
  assert.match(row(text, 'worker_listen'), /10\.0\.0\.5:8444[^]*Changed[^]*Start value: Off · Set by &lt;b&gt;root&lt;\/b&gt;[^]*Back to start value…/);
  assert.match(row(text, 'worker_listen'), /After a restart/);
  assert.doesNotMatch(row(text, 'est_listen'), /Changed|[Ss]tart value/, 'an unchanged value repeats nothing');
  assert.match(text, /1 of 3 settings differs from the start value of the installation\./);
  assert.match(render(), /All settings have the start value of the installation\./);
  assert.match(row(text, 'lab_networks'), /10\.40\.0\.0\/24[^]*The saved value is not used[^]*10\.41\.0\.0\/24[^]*The start value changed after this was saved\.[^]*Use saved value…[^]*Back to start value…/);
  assert.match(text.split('class="server-settings"')[0], /Lab: the saved value is not used[^]*href="#settings\/server\/devices\?setting=lab_networks"[^]*Show Lab/, 'the top of the page leads to it');
  assert.match(text, /<span>Device networks<\/span><span class="state is-amber"><svg(?:(?!<\/svg>)[^])*<\/svg><span>Check<\/span>/, 'the list of groups marks it');
  assert.doesNotMatch(render().split('class="server-settings"')[0], /not used/);
  assert.match(row(render(), 'disable_worker_adoption'), /Enrollment without a code[^]*Not allowed/);
  assert.match(row(render(), 'database'), /The settings are stored in this file\./);
  assert.doesNotMatch(render(undefined, 'fixed'), /server-setting-edit|server-settings-edit/);
});

test('one group is shown at a time, and a value that waits for the restart says so', () => {
  const { V, render } = load();
  const text = render(undefined, 'listeners');
  assert.match(text, /data-setting="worker_listen"/);
  assert.doesNotMatch(text, /data-setting="listen"|data-setting="lab_networks"/);
  assert.match(text, /href="#settings\/server\/listeners" aria-current="page"/);
  assert.match(render(undefined, 'unknown'), /data-setting="listen"/, 'an unknown group falls back to the first one');
  const pending = render(page({ restarting: true, settings: [setting('worker_listen', 'listeners', '10.0.0.5:8444', { startValue: '', source: 'console', savedBy: 'root', savedAt: '2026-06-01T10:00:00Z', pendingValue: '' }), setting('est_listen', 'listeners', '')] }));
  assert.match(row(pending, 'worker_listen'), /10\.0\.0\.5:8444[^]*Restart pending[^]*After the restart: Off/);
  assert.doesNotMatch(row(pending, 'worker_listen'), /Changed|Back to start value/);
  assert.doesNotMatch(row(pending, 'est_listen'), /Restart pending|After the restart/);
  // A setting with one value is changed in its row, several related ones in one dialog.
  const single = render(page({ settings: [setting('tick_seconds', 'background', 2)] }));
  assert.match(single, /data-action="server-setting-edit" data-key="tick_seconds"/);
  assert.doesNotMatch(single, /server-settings-edit/);
  assert.doesNotMatch(text, /server-setting-edit/);
  const linked = V.views['settings-server'].render(page(), { group: 'listeners', setting: 'est_listen' }).text;
  assert.match(linked, /data-setting="est_listen" data-match/);
  assert.equal(linked.match(/data-match/g).length, 1);
});

test('a setting is found by its name and by the words administrators use', () => {
  const { V } = load();
  const settings = [...source('internal/serversettings/keys.go').matchAll(/\{Key: "(\w+)",(?: Name: "[^"]+",)? Group: Group(\w+)/g)]
    .map(([, key, group]) => setting(key, group === 'Fixed' ? 'fixed' : group.toLowerCase(), key === 'tick_seconds' ? 2 : null, group === 'Fixed' && { fixed: 'Why.' }));
  const found = (query) => plainJSON(V.serverSettings.find(settings, query)).map((entry) => entry.label);
  assert.equal(found('listen address')[0], 'Listen address');
  for (const [query, label] of [['port', 'Listen address'], ['port', 'EST'], ['proxy', 'Allowed names'], ['proxy', 'Server address'], ['DNS server', 'DNS servers'], ['dns server', 'Name servers of a zone'],
    ['firewall', 'Production'], ['subnet', 'Lab'], ['certificate https', 'HTTPS certificate'], ['github', 'Source of updates'], ['seconds', 'Check interval']])
    assert.ok(found(query).includes(label), `${query} finds ${label}, not only ${found(query)}`);
  assert.equal(V.serverSettings.find(settings, '  '), null);
  assert.deepEqual(found('zzz'), []);
  for (const entry of V.serverSettings.find(settings, 'e')) assert.match(entry.href, /^#(settings|discovery)\//);
});

test('a trial asks where it can be answered, and nothing else can be changed meanwhile', () => {
  const { render } = load();
  const trial = { keys: ['public_url'], startedBy: 'admin', endsAt: '2026-06-01T10:05:00Z', address: 'https://console.example.test' };
  const here = render(page({ trial }));
  assert.match(here, /server-trial-keep[^]*server-trial-undo/);
  assert.doesNotMatch(here, /server-settings-edit|server-rule-(add|remove)|server-setting-(edit|start)/);
  const elsewhere = render(page({ trial: { ...trial, address: 'https://new.example.test:9443' } }));
  assert.match(elsewhere, /href="https:\/\/new\.example\.test:9443\/#settings\/server"/);
  assert.doesNotMatch(elsewhere, /server-trial-keep/);
  assert.match(elsewhere, /server-trial-undo/);
  assert.doesNotMatch(render(page({ trial: { ...trial, endsAt: null } })), /server-trial-(keep|undo)/, 'the server is still starting');
  assert.match(render(page({ restarting: true, workingJobs: 2 })), /2 jobs finish their current step first\./);
  assert.match(render(page({ reverted: { keys: ['listen'], at: '2026-06-01T10:05:00Z', reason: 'Nobody confirmed it.' } })), /The previous values were restored[^]*Listen address[^]*Nobody confirmed it\./);
});

test('only administrators of the server see the page', () => {
  assert.equal(load({ role: 'viewer' }).render(), '');
  assert.equal(load({ role: 'operator' }).render(), '');
  assert.equal(load({ tenant: true }).render(), '');
  assert.match(load({ tenant: true, platform: true, role: 'viewer' }).render(), /for every tenant/);
});

test('only what changed is sent, and the server names the field it refuses', async () => {
  const f = load({ call: answers() });
  f.act('server-settings-edit', { group: 'listeners' });
  await assert.rejects(f.forms[0].onSubmit({ worker_listen: '', est_listen: '' }), /Nothing is changed yet/);
  const done = await f.forms[0].onSubmit({ worker_listen: '', est_listen: '10.0.0.5:9443' });
  assert.deepEqual(f.calls, [['reviewServerSettings', { revision: 4, values: { est_listen: '10.0.0.5:9443' } }]]);
  await f.forms[0].onSuccess(done);
  await f.forms[1].onSubmit({ ownPassword: 'typed' });
  assert.deepEqual(plainJSON(f.calls.slice(1)), [['proof', { action: 'server_settings.change', settingsRevision: 4, serverSettings: { est_listen: '10.0.0.5:9443' } }],
    ['saveServerSettings', { revision: 4, values: { est_listen: '10.0.0.5:9443' }, ownPassword: 'typed' }]]);

  // The switches of the file say what is refused. The boxes ask what is allowed.
  f.calls.length = 0;
  f.act('server-settings-edit', { group: 'agents' });
  await f.forms[2].onSubmit({ disable_worker_adoption: true, disable_unassigned_worker_adoption: true });
  assert.deepEqual(f.calls[0][1].values, { disable_worker_adoption: false });

  const refused = load({ call: (name, body, api) => { throw new api.ApiError('No address of this server.', { status: 400, field: 'issuing_ca_trust_anchors' }); } });
  refused.act('server-settings-edit', { group: 'cas' });
  await assert.rejects(refused.forms[0].onSubmit({ issuing_ca_trust_anchors_production: ['b'.repeat(64)], issuing_ca_trust_anchors_staging: [], issuing_ca_trust_anchors_lab: [], private_acme_directories: {} }),
    { field: 'issuing_ca_trust_anchors_production', fieldMessage: 'No address of this server.', message: /One field needs attention/ });
  refused.act('server-settings-edit', { group: 'listeners' });
  await assert.rejects(refused.forms[1].onSubmit({ worker_listen: '10.0.0.5:8444', est_listen: '' }), { field: undefined, message: 'No address of this server.' }, 'a field of another group is explained in the form');
});

test('the sign-in covers a change, unless it lets somebody in for good', async () => {
  for (const [fresh, fields, words] of [[false, 0, /Confirmed 11:20/], [true, 1, /always asks again/]]) {
    const f = load({ covered: 'server_settings.change', call: answers({ fresh }) });
    f.act('server-settings-edit', { group: 'listeners' });
    await f.forms[0].onSuccess(await f.forms[0].onSubmit({ worker_listen: '', est_listen: '10.0.0.5:9443' }));
    assert.equal(f.forms[1].fields.length, fields);
    assert.match(String(f.forms[1].intro.text ?? f.forms[1].intro), words);
  }
});

test('a changed listener shows the firewall command for its new port, and one that only this server reaches does not', async () => {
  const f = load({ call: answers() });
  const review = async (values) => {
    f.act('server-settings-edit', { group: 'listeners' });
    await f.forms.at(-1).onSuccess(await f.forms.at(-1).onSubmit({ worker_listen: '', est_listen: '', ...values }));
    return f.V.dialog.text;
  };
  const one = await review({ est_listen: '10.0.0.5:9443' });
  assert.match(one, /data-server-firewall/);
  assert.match(one, /sudo ufw allow proto tcp to 10\.0\.0\.5 port 9443</);
  assert.match(one, /sudo firewall-cmd --permanent --add-port=9443\/tcp/);
  assert.match(await review({ est_listen: '[fd00::5]:9443' }), /sudo ufw allow proto tcp to fd00::5 port 9443</);
  for (const every of ['0.0.0.0:9443', '[::]:9443']) assert.match(await review({ worker_listen: every }), /sudo ufw allow 9443\/tcp</, every);
  for (const local of ['127.0.0.1:9443', '[::1]:9443']) assert.doesNotMatch(await review({ worker_listen: local }), /data-server-firewall/, local);
});

test('a value that is not used is offered again and can be saved unchanged', async () => {
  const held = setting('lab_networks', 'devices', [], { savedValue: ['10.41.0.0/24'], notApplied: 'Why.' });
  const f = load({ data: page({ settings: [held] }), call: answers() });
  f.act('server-settings-edit', { group: 'devices' });
  assert.deepEqual(plainJSON(f.forms[0].fields[0].value), ['10.41.0.0/24']);
  await f.forms[0].onSubmit({ lab_networks: ['10.41.0.0/24'] });
  assert.deepEqual(f.calls[0][1].values, { lab_networks: ['10.41.0.0/24'] });
  await f.act('server-setting-again', { key: 'lab_networks' });
  assert.deepEqual(f.calls[1][1].values, { lab_networks: ['10.41.0.0/24'] });
  await new Promise((done) => setImmediate(done)); // the review reads the session before its form
  // An empty saved value must not turn into "use the start value".
  held.savedValue = null;
  await f.act('server-setting-again', { key: 'lab_networks' });
  assert.equal(f.calls.length, 2);
  await f.forms.at(-1).onSubmit({ lab_networks: [] });
  assert.deepEqual(f.calls[2][1].values, { lab_networks: [] });
});

test('after a restore one decision covers everything that waits', async () => {
  const waits = (key, group, value, savedValue) => setting(key, group, value, { savedValue, restored: true, notApplied: 'From the backup.' });
  const data = page({ settings: [waits('lab_networks', 'devices', [], ['10.41.0.0/24']), setting('device_allow_cidrs', 'devices', []), waits('worker_listen', 'listeners', '', '10.0.0.5:8444'),
    waits('request_policy', 'requests', { disabled: true, preauthorized: [] }, { disabled: false, preauthorized: [RULE] })] });
  const f = load({ data, call: (name, body) => name === 'serverSettings' ? data : answers()(name, body) });
  const text = f.render(), top = text.split('class="server-settings"')[0];
  assert.match(top, /After the restore, 3 settings wait for you[^]*Lab, Agents, Accept requests[^]*data-action="server-restored"/);
  assert.doesNotMatch(top, /not used/, 'nothing else reports the same settings');
  assert.match(row(text, 'lab_networks'), /Waits for your decision[^]*10\.41\.0\.0\/24[^]*server-restored/);
  assert.doesNotMatch(text, /server-setting-again|server-setting-start|server-settings-edit|server-rule-add/, 'there is no second way to decide');
  f.act('server-restored');
  const [use] = f.forms[0].fields;
  assert.deepEqual(plainJSON(use.value), [], 'nothing is ticked beforehand');
  assert.deepEqual(use.options.map((option) => [option.value, option.label, /* formatted or plain */ JSON.stringify(option.hint).match(/10\.[\d.:/]+|Certificate[^"]+/)[0]]), [['lab_networks', 'Device networks: Lab', '10.41.0.0/24'], ['worker_listen', 'Listeners: Agents', '10.0.0.5:8444'],
    ['request_policy', 'Certificate requests: Accept requests', 'Certificate requests: on, app.staging.example.test, reviewed as usr_2']]);
  const answer = await f.forms[0].onSubmit({ use: ['lab_networks'] });
  assert.deepEqual(f.calls[0][1], { revision: 4, values: { lab_networks: ['10.41.0.0/24'], worker_listen: null, request_policy: null } });
  answer.result.changes = [{ key: 'lab_networks', from: [], to: ['10.41.0.0/24'] }, { key: 'worker_listen', from: '', to: '', startValue: true }];
  f.forms[0].onSuccess(answer);
  assert.match(f.V.dialog.text, /Added[^]*10\.41\.0\.0\/24[^]*The value from the backup is discarded\. This stays: Off/);
  assert.deepEqual(plainJSON(await f.V.serverSettings.restored()), ['Device networks: Lab', 'Listeners: Agents', 'Certificate requests: Accept requests']);
});

test('an answer to an earlier trial is not used, and the page says so', async () => {
  const trial = (revision) => ({ revision, keys: ['listen'], startedBy: 'other', endsAt: '2026-06-01T10:05:00Z' });
  const f = load({ data: page({ trial: trial(7) }), call: async (name, body, api) => { throw new api.ApiError('Another change was started.', { status: 409 }); } });
  assert.match(f.render(), /server-trial-keep"[^>]*data-revision="7"/);
  await f.act('server-trial-keep', { revision: '7' });
  assert.deepEqual(f.calls[0], ['confirmServerSettings', { revision: 7 }]);
  assert.match(f.render(page({ trial: trial(9) })), /data-overtaken[^]*Your answer was not used/);
});

test('a start value that would close the console is named as left out', () => {
  const text = load().render(page({ settings: [setting('est_listen', 'listeners', '', { startValue: '10.0.0.5:8443', notApplied: 'The console already uses it.' }), setting('listen', 'console', '10.0.0.5:8443')] }));
  assert.match(row(text, 'est_listen'), /The start value is not used[^]*10\.0\.0\.5:8443[^]*The console already uses it/);
  assert.doesNotMatch(row(text, 'est_listen'), /server-setting-again/);
});

test('a long list opens on demand, and the addresses of the server are offered', () => {
  const many = Array.from({ length: 40 }, (_, i) => `10.40.${i}.0/24`);
  const f = load({ data: { ...page({ settings: [setting('lab_networks', 'devices', many), setting('listen', 'console', '10.0.0.5:8443'), setting('allowed_hosts', 'console', ['vernimp.example.test']), setting('public_url', 'console', '')] }), serverAddresses: ['172.17.0.1', '10.0.0.5', 'fd00::5'] } });
  const text = row(f.render(), 'lab_networks');
  assert.match(text, /<details class="setting-more"><summary>35 more<\/summary>/);
  assert.equal(text.match(/10\.40\.\d+\.0\/24/g).length, 40, 'every entry is there once');
  f.act('server-settings-edit', { group: 'console' });
  const list = (name) => plainJSON(f.forms[0].fields.find((field) => field.name === name).list);
  assert.deepEqual(list('listen'), ['10.0.0.5:8443', '172.17.0.1:8443', '[fd00::5]:8443'], 'the address of the console comes first');
  assert.deepEqual(list('public_url'), ['https://vernimp.example.test:8443']);
});

test('removing a rule keeps the others, and the start value is asked for by its absence', async () => {
  const f = load({ call: answers() });
  assert.match(f.render().replaceAll('<wbr>', ''), /app\.staging\.example\.test[^]*web\.staging\.example\.test/);
  await f.act('server-rule-remove', { index: '0' });
  assert.deepEqual(f.calls[0][1].values, { request_policy: { disabled: false, preauthorized: [{ ...RULE, dns_name: 'web.staging.example.test' }] } });
  await f.act('server-setting-start', { key: 'listen' });
  assert.deepEqual(f.calls[1][1].values, { listen: null });
});

test('a lost answer is not taken for a saved change', async () => {
  let revision = 4;
  const f = load({ call: (name, body, api) => {
    if (name === 'saveServerSettings') throw new api.ApiError('No answer.', { unreachable: true });
    return name === 'serverSettings' ? page({ revision }) : answers()(name, body);
  } });
  const save = async () => {
    f.act('server-settings-edit', { group: 'listeners' });
    await f.forms.at(-1).onSuccess(await f.forms.at(-1).onSubmit({ worker_listen: '', est_listen: '10.0.0.5:9443' }));
    await f.forms.at(-1).onSuccess(await f.forms.at(-1).onSubmit({}));
  };
  await save();
  assert.match(f.V.nodes['#server-progress'].textContent, /did not store the change/);
  assert.deepEqual(f.toasts, []);
  revision = 5;
  await save();
  assert.deepEqual(f.toasts, ['Saved. VERNIMP runs with the new settings.']);
});

test('a change, a refusal, the start value and a tried address work against the real server', () => serverSettingsWalk());
