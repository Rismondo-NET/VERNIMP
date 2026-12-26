import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

// Reading errors and empty lists in the console's own markup. Only the dialog host, the element
// lookup and the transport are stand-ins: no browser, server or network. Every stubbed call is a
// read, and the tests check that a second attempt only reads again.

/** A stand-in element: it keeps its markup, attributes, listeners and focus. */
function element(name) {
  const el = {
    name, innerHTML: '', attributes: {}, listeners: [], focused: false, disabled: false, isConnected: true,
    setAttribute(key, value) { el.attributes[key] = value; },
    removeAttribute(key) { delete el.attributes[key]; },
    addEventListener(type, fn) { el.listeners.push([type, fn]); },
    closest: () => ({ open: true }),
    focus() { el.focused = true; },
  };
  return el;
}

function fixture({ role = 'admin', views = [], answers = {} } = {}) {
  const calls = [];
  const events = [];
  const elements = new Map();
  const lookup = (selector) => {
    if (!elements.has(selector)) elements.set(selector, element(selector));
    return elements.get(selector);
  };
  const modal = { body: element('modal-body'), open: false };
  const handlers = new Map();
  const V = {
    current: { data: {} },
    app: { session: { user: { role } }, reload: () => events.push('reload') },
    views: {}, settingsTitle: (key, text, action) => `<h1>${key}</h1><p>${text}</p>${action?.text || ''}`,
    approvals: { perform: (spec) => events.push(['approval', spec.heading]) },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, crypto: webcrypto, location: { protocol: 'https:', hash: '' }, AbortSignal, CSS: { escape: (s) => s } });
  const load = (name) => vm.runInContext(readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8'), ctx);
  for (const name of ['api', 'ui', 'tables', 'pieces', 'forms', 'causes', 'causes/updates']) load(name);
  V.actions.register = (name, fn) => handlers.set(name, fn);
  V.actions.run = (name, el) => handlers.get(name)?.(el);
  V.api.call = async (name, options = {}) => {
    calls.push(name);
    const answer = answers[name];
    if (typeof answer === 'function') return answer(options);
    if (answer instanceof Error) throw answer;
    return answer;
  };
  Object.assign(V.ui, {
    openModal(markup) {
      modal.open = true;
      elements.clear();
      modal.body.innerHTML = markup?.text ?? String(markup);
      return modal.body;
    },
    closeModal() { modal.open = false; events.push('close'); },
    toast(message) { events.push(['toast', message]); },
    $: (selector) => lookup(selector),
  });
  for (const name of views) load(name);
  return { V, calls, events, modal, lookup, handlers, run: (name, el) => handlers.get(name)(el) };
}

const unreachable = (V) => new V.api.ApiError('', { unreachable: true });

test('the template dialog says a read failed, keeps a way out and reads again without a second listener', async () => {
  let fail = true;
  const f = fixture({ views: ['views-templates'] });
  f.V.api.call = async (name) => {
    f.calls.push(name);
    if (fail) throw unreachable(f.V);
    return { templates: [{ id: 'default', name: 'CA defaults', sanTypes: ['dns'], keyPolicies: [] }] };
  };
  await f.run('certificate-templates', { dataset: { id: 'ca-1', name: 'Lab CA', source: 'acme' } });
  const list = f.lookup('[data-template-list]');
  assert.match(list.innerHTML, /role="alert"/);
  assert.match(list.innerHTML, /The templates could not be read\. No answer from the server\. Nothing was changed\./);
  assert.match(list.innerHTML, /data-close-templates>Close</);
  assert.match(list.innerHTML, /data-read-templates>Read again</);
  assert.equal(f.lookup('[data-read-templates]').focused, true);
  assert.equal(list.listeners.length, 1);

  fail = false;
  const [, click] = list.listeners[0];
  const target = { matches: (selector) => selector === '[data-read-templates]' };
  f.lookup('#modal-title').focused = false;
  click({ target: { closest: () => target } });
  await new Promise((resolve) => setImmediate(resolve));
  assert.match(list.innerHTML, /Certificate templates/);
  assert.equal(f.lookup('#modal-title').focused, true);
  assert.doesNotMatch(list.innerHTML, /role="alert"/);
  assert.equal(list.listeners.length, 1);
  assert.deepEqual(f.calls, ['certificateTemplates', 'certificateTemplates']);
});

test('a request that cannot be read opens a dialog with the cause and reads it again in place', async () => {
  let fail = true;
  const f = fixture({ role: 'viewer', views: ['views-requests'] });
  f.V.current.data = { teams: [{ id: 't1', name: 'Web' }], productionReview: false };
  f.V.api.call = async (name) => {
    f.calls.push(name);
    if (fail) throw unreachable(f.V);
    return { id: 'r1', name: 'shop', type: 'renew', environment: 'staging', state: 'submitted', names: ['shop.example'], createdAt: '2026-12-01T00:00:00Z', mine: true, teamId: 't1' };
  };
  const trigger = { dataset: { id: 'r1' } };
  await f.run('open-request', trigger);
  assert.match(f.modal.body.innerHTML, /role="alert"/);
  assert.match(f.modal.body.innerHTML, /Request could not be read<\/h2>[^]*No answer from the server\. Nothing was changed\./);
  const again = f.lookup('[data-read-request]');
  assert.equal(again.focused, true);
  assert.equal(typeof f.lookup('[data-close-request]').onclick, 'function');

  fail = false;
  again.onclick({ currentTarget: again });
  assert.equal(again.disabled, true);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(f.modal.open, true);
  assert.ok(!f.events.includes('close'), 'the dialog stays open so focus can return to the list');
  assert.match(f.modal.body.innerHTML, /shop\.example/);
  assert.deepEqual(f.calls, ['portalRequest', 'portalRequest']);
});

test('a request read that ends the session is left to the sign-in', async () => {
  const f = fixture({ views: ['views-requests'] });
  f.V.api.call = async () => { throw new f.V.api.ApiError('', { status: 401 }); };
  await assert.rejects(f.run('open-request', { dataset: { id: 'r1' } }), (error) => error.status === 401);
  assert.equal(f.modal.open, false);
});

test('an empty request list names the next step for each role and context', () => {
  const render = (role, data) => {
    const f = fixture({ role, views: ['views-requests'] });
    return f.V.views.requests.render({ requests: [], teams: [], ...data }).text;
  };
  assert.match(render('viewer', { teams: [{ id: 't1' }] }), /No requests yet.*Request a certificate for a service your team owns/s);
  const paused = render('viewer', { disabled: true, teams: [{ id: 't1' }] });
  assert.match(paused, /Certificate requests are paused\. New submissions and approvals are on hold\./);
  assert.match(paused, /No requests yet.*when an administrator resumes them/s);
  assert.match(paused, /<button[^>]*disabled[^>]*data-action="new-portal-request"/);
  assert.doesNotMatch(paused, /Review request settings/);
  assert.match(render('admin', { disabled: true }), /href="#settings\/users">Review request settings/);
  assert.match(render('viewer', {}), /ask an administrator to add you to a team/);
  assert.match(render('admin', {}), /Create a team.*href="#settings\/teams"/s);
  assert.doesNotMatch(render('admin', {}), /You have no requests/);
});

test('an empty team list says what a team is for and points to New team', () => {
  const f = fixture({ views: ['views-teams'] });
  const out = f.V.views['settings-teams'].render({ teams: [], users: [], cas: [], dns: [], connections: [] }).text;
  assert.match(out, /No teams yet/);
  assert.match(out, /Choose New team to let people request certificates/);
  assert.doesNotMatch(out, /No teams configured/);
});

test('an empty MCP token list fits the role and says when MCP is off', () => {
  const page = (role, enabled) => {
    const f = fixture({ role, views: ['views-mcp'] });
    return f.V.views['settings-mcp'].render({ enabled, endpoint: 'https://vernimp.example/mcp', examples: [], tokens: [], approval: null,
      labApprovalRequired: true, productionApprovalRequired: true, directoryVerificationDays: 7 }).text;
  };
  assert.match(page('admin', true), /No tokens yet.*for each MCP client/s);
  assert.doesNotMatch(page('admin', true), /MCP is off/);
  assert.match(page('admin', false), /Turn on the MCP server under Connection/);
  assert.match(page('viewer', false), /An administrator has to turn it on/);
  assert.match(page('viewer', true), /connect your MCP client/);
});

test('an ended MCP token can be deleted, a valid one only revoked', () => {
  const f = fixture({ role: 'viewer', views: ['views-mcp'] });
  const token = (id, fields) => ({ id, name: `Token ${id}`, userName: 'Ada', role: 'viewer', scopes: ['certificates:read'], beforeScopes: false, createdByName: 'Ada', createdAt: '2020-01-01T00:00:00Z', ...fields });
  const page = f.V.views['settings-mcp'].render({ enabled: true, endpoint: 'https://vernimp.example/mcp', examples: [], approval: null,
    labApprovalRequired: true, productionApprovalRequired: true, directoryVerificationDays: 7,
    tokens: [token('live', {}), token('later', { expiresAt: '2999-01-01T00:00:00Z' }), token('expired', { expiresAt: '2020-02-01T00:00:00Z' }), token('revoked', { revokedAt: '2020-02-01T00:00:00Z' })] }).text;
  const actions = [...page.matchAll(/data-action="(revoke|delete)-mcp-token" data-id="(\w+)"/g)].map((m) => `${m[1]} ${m[2]}`);
  assert.deepEqual(actions, ['revoke live', 'revoke later', 'delete expired', 'delete revoked']);
  assert.match(page, /Expired/);
});

test('sent notifications are not called deliveries, and the list points to certificate deliveries', () => {
  const f = fixture({ views: ['views-notifications'] });
  const out = f.V.views['settings-notifications'].render({ kinds: [], channels: [], rules: [], messages: [] }).text;
  assert.match(out, /Recent messages/);
  assert.match(out, /No messages sent yet/);
  assert.match(out, /Certificate deliveries to systems are listed under <a href="#deployments">Deliveries<\/a>/);
  assert.doesNotMatch(out, /Recent deliveries|No deliveries yet/);
});

test('an unreadable backup status offers a read again and holds back the restore acknowledgement', async () => {
  const f = fixture({ views: ['views-backup'], answers: { policy: { backupMaxAgeDays: 7 }, alerts: { alerts: [] } } });
  f.V.api.call = async (name) => {
    f.calls.push(name);
    if (name === 'backupStatus') throw unreachable(f.V);
    return name === 'policy' ? { backupMaxAgeDays: 7 } : { alerts: [] };
  };
  const view = f.V.views['settings-backup'];
  const data = await view.load();
  assert.equal(data.status, null);
  const out = view.render(data).text;
  assert.match(out, /id="backup-status-unread" role="alert"[^]*Backup status could not be read\.<\/strong> The last verified backup is unknown\. Reading it again changes nothing on the server\./);
  assert.match(out, /data-action="reload-view">Read status again</);

  const review = { open: true, certs: [], systems: [], jobs: [], connectionProfiles: [], hosts: [], names: new Map() };
  const blocked = view.render({ status: null, policy: null, review }).text;
  assert.match(blocked, /disabled[^>]*data-action="acknowledge-restore"/);
  assert.match(blocked, /Read the status again before acknowledging/);
  f.V.current.data = { status: null };
  f.run('acknowledge-restore');
  assert.deepEqual(f.events, []);

  f.V.api.call = async () => { throw new f.V.api.ApiError('', { status: 401 }); };
  await assert.rejects(view.load(), (error) => error.status === 401);
});

test('an update that failed without a cause says how to read it again and where to look on the server', () => {
  const f = fixture({ views: ['views-updates'] });
  const status = { state: 'Update failed', installedVersion: '1.0.0', repository: 'example/releases', policyRevision: 'r', daily: true,
    tokenConfigured: false, hold: { active: false }, actions: ['check'] };
  const out = f.V.views['settings-updates'].render({ status, alerts: [], agentRollout: null }).text;
  assert.match(out, /id="update-unknown-failure"/);
  assert.match(out, /Choose Refresh status to read it again\. That only reads the status; it does not repeat the update\./);
  assert.match(out, /journalctl -u vernimp-updater\.service/);
  assert.match(out, /data-action="update-refresh">Refresh status</);
});
