import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function editor(manage = true, tenant = false) {
  let spec;
  let closed = 0;
  const calls = [];
  const handlers = new Map();
  const data = {
    certificates: [{ id: 'a', name: 'Alpha' }], teams: [{ id: 'red', name: 'Red' }], rules: [],
    channels: [{ id: 'ch', name: 'Relay' }], kinds: [{ id: 'smtp', fields: [] }, { id: 'syslog', fields: [] }],
  };
  const V = {
    views: {}, settingsTitle: () => '', api: { isSample: () => false, call: (name, args) => { calls.push({ name, args }); return {}; } },
    ui: { ENVIRONMENTS: { lab: 'Lab', staging: 'Staging', production: 'Production' }, may: () => manage, rowMore: (_id, _name, items) => items, rowActions: (_id, _name, first, others) => [first, ...others], inTenant: () => tenant, settingOpen: (key) => !tenant || !['address', 'backup', 'signin', 'server'].includes(key),
      html: (parts, ...values) => String.raw({ raw: parts }, ...values.map((v) => (Array.isArray(v) ? v.join('') : v || v === 0 ? v : ''))),
      panel: (heading, body) => `${heading}${body}`, empty: (heading) => heading, table: (heads, rows) => rows.flat().join(' '), chip: (tone, text) => text,
      button: (label) => label, roleReason: () => '', fit: (text) => text, when: (at) => at, openModal: () => ({}), closeModal: () => { closed++; }, $: () => ({}) },
    actions: { register: (name, handler) => handlers.set(name, handler), context: () => ({ data }) },
    tables: { time: () => ({}), readPages: async () => ({ messages: [], total: 0, all: 0 }) },
  };
  vm.runInNewContext(readFileSync(new URL('../../static/forms.js', import.meta.url), 'utf8'), { window: { Vernimp: V } });
  V.forms.mount = (_, current) => { spec = current; };
  vm.runInNewContext(readFileSync(new URL('../../static/views-notifications.js', import.meta.url), 'utf8'), { window: { Vernimp: V } });
  return { V, calls, data, closed: () => closed, load: V.views['settings-notifications'].load, page: (values, embedded = true) => V.views['settings-notifications'].render(values, { embedded }),
    open(name, id = '') { handlers.get(name)({ dataset: { id } }); return spec; } };
}

test('queued and cancelled messages cannot hide the latest attempted result or retry date', async () => {
  const { V, load, page, data } = editor();
  V.causes = { block: (c) => c.summary };
  const events = [
    { state: 'cancelled' }, { state: 'pending' },
    { state: 'parked', result: { cause: { summary: 'Authentication refused.' } } },
    { state: 'retrying', next_at: 'later' },
  ].map((m, i) => ({ ...m, channel_id: 'ch', id: String(i) }));
  V.api.call = async (name) => name === 'notificationOutbox' ? { messages: events } : data;
  for (const params of [{ id: 'ch' }, {}]) {
    const body = page(await load(params), false);
    assert.match(body, /Authentication refused/);
    assert.match(body, /Queued/);
    assert.match(body, /Next attempt: later/);
  }
});

test('a failed supplemental lookup leaves the channel, history and test controls usable', async () => {
  const { V, load, page, data } = editor();
  V.api.call = async (name, args) => {
    if (name === 'notificationOutbox' && args?.query) throw Error('timeout');
    return data;
  };
  const body = page(await load({ id: 'ch' }), false);
  assert.match(body, /Result unavailable/);
  assert.match(body, /Relay/);
  assert.match(body, /Send a test message/);
  assert.match(body, /Recent messages/);
});

test('notification modal owns Cancel across changes to kind and delivery', () => {
  const view = editor();
  for (const [action, field, value] of [['edit-notification', 'kind', 'syslog'], ['edit-notification-rule', 'delivery', 'summary']]) {
    const form = view.open(action);
    assert.equal(form.labelledBy, 'modal-title');
    assert.ok(form.redrawOn.includes(field));
    form.fields({ [field]: value });
    form.onCancel();
  }
  assert.equal(view.closed(), 2);
  assert.equal(view.calls.length, 0);
});

test('immediate rules offer seven events and keep routing filters across delivery modes', () => {
  const view = editor();
  const form = view.open('edit-notification-rule');
  const field = (name, delivery) => form.fields({ delivery }).find((f) => f.name === name);
  const events = field('events', 'immediately').options.map((o) => o.value);
  assert.equal(events.length, 7);
  assert.equal(events.includes('summary'), false);
  assert.equal(field('events', 'summary').options.length, 8);
  const values = { name: 'Failures', events, delivery: 'immediately', certificate_ids: ['a'], channel_ids: ['ch'],
    team_id: 'red', environment: 'lab', reminder_hours: 6 };
  const reminder = field('reminder_hours', 'immediately');
  assert.equal(reminder.showWhen(values), true);
  assert.equal(reminder.showWhen({ ...values, events: ['warning'] }), false);
  form.onSubmit(values);
  const sent = view.calls[0].args.body;
  assert.equal(sent.team_id, 'red');
  assert.equal(sent.environment, 'lab');
  assert.equal(sent.reminder_hours, 6);
  assert.equal(sent.events.length, 7);
  form.onSubmit({ ...values, delivery: 'expiry_digest', expiry_frequency: 'daily', expiry_days: 14 });
  const digest = view.calls[1].args.body;
  assert.equal(digest.events.join(), 'expiry_digest');
  assert.equal(digest.team_id, 'red');
  assert.equal(digest.reminder_hours, undefined);
  view.data.event_options = { immediately: ['failure'] };
  const limited = view.open('edit-notification-rule').fields({ delivery: 'immediately' }).find((f) => f.name === 'events');
  assert.equal(limited.options.length, 1);
  assert.equal(limited.options[0].value, 'failure');
});

test('viewers do not request the admin team list and missing choices stay selected', async () => {
  const viewer = editor(false);
  await viewer.load();
  assert.equal(viewer.calls.some(({ name }) => name === 'teams'), false);
  const admin = editor();
  await admin.load();
  assert.equal(admin.calls.some(({ name }) => name === 'teams'), true);
  admin.data.rules.push({ id: 'r', name: 'Scope', team_id: 'old', events: ['failure'], certificate_ids: ['unlisted'] });
  const fields = admin.open('edit-notification-rule', 'r').fields({ delivery: 'immediately' });
  for (const [name, id] of [['team_id', 'old'], ['certificate_ids', 'unlisted']]) {
    const f = fields.find((field) => field.name === name);
    assert.ok(f.options.some((option) => option.value === id));
    assert.ok(f.value.includes(id));
  }
});

test('the option for shared systems belongs to a rule with a filter', () => {
  const view = editor();
  const form = view.open('edit-notification-rule');
  const option = form.fields({ delivery: 'immediately' }).find((f) => f.name === 'installation_wide');
  const values = { name: 'Lab', delivery: 'immediately', events: ['failure'], channel_ids: ['ch'], certificate_ids: [], installation_wide: true };
  assert.equal(option.showWhen(values), false);
  for (const filter of [{ team_id: 'red' }, { environment: 'lab' }, { certificate_ids: ['a'] }]) {
    assert.equal(option.showWhen({ ...values, ...filter }), true);
    assert.equal(option.showWhen({ ...values, ...filter, delivery: 'expiry_digest' }), false);
    form.onSubmit({ ...values, ...filter });
    assert.equal(view.calls.at(-1).args.body.installation_wide, true);
  }
  form.onSubmit(values);
  assert.equal('installation_wide' in view.calls.at(-1).args.body, false);
  assert.match(option.hint, /backups.*sign-in.*CAs/s);
  assert.match(option.hint, /selected certificates needs an owner team or environment/);
});

test('Notifications warns while no rule sends the failures of VERNIMP itself', () => {
  const view = editor();
  const page = (...rules) => view.page({ ...view.data, messages: [], rules });
  const rule = { id: 'r', name: 'Lab', events: ['failure'], channel_ids: ['ch'], certificate_ids: [], delivery: 'immediately' };
  const warning = /No rule sends failures of VERNIMP itself/;
  assert.match(page({ ...rule, environment: 'lab' }), warning);
  assert.match(page({ ...rule, environment: 'lab' }), /select “Failures” and turn on/);
  assert.match(page({ ...rule, events: ['warning'] }), warning);
  assert.doesNotMatch(page({ ...rule, environment: 'lab', installation_wide: true }), warning);
  assert.doesNotMatch(page({ ...rule, environment: 'lab' }, rule), warning);
  assert.doesNotMatch(page(), warning);
});

test('a tenant is told only about alerts it can receive', () => {
  const view = editor(true, true);
  const rule = { id: 'r', name: 'Lab', events: ['failure'], channel_ids: ['ch'], certificate_ids: [], delivery: 'immediately', environment: 'lab' };
  const page = view.page({ ...view.data, messages: [], rules: [rule] });
  assert.match(page, /No rule sends failures that belong to no certificate, such as a failed discovery scan or notification channel\./);
  assert.match(page, /turn on “Also send alerts about VERNIMP and shared systems”/);
  assert.match(view.page({ ...view.data, messages: [], rules: [rule] }, false), /ask the server administrator to set the server address/);
  assert.doesNotMatch(page, /#settings\/address|failed backup/);
  const option = view.open('edit-notification-rule').fields({ delivery: 'immediately' }).find((f) => f.name === 'installation_wide');
  assert.match(option.hint, /never sends alerts about notification channels, discovery scans/);
  assert.doesNotMatch(option.hint, /backups|sign-in|server address/);
});
