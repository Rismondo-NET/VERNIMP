import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function editor(manage = true) {
  let spec;
  let closed = 0;
  const calls = [];
  const handlers = new Map();
  const data = {
    certificates: [{ id: 'a', name: 'Alpha' }], teams: [{ id: 'red', name: 'Red' }], rules: [],
    channels: [{ id: 'ch', name: 'Relay' }], kinds: [{ id: 'smtp', fields: [] }, { id: 'syslog', fields: [] }],
  };
  const V = {
    views: {}, api: { isSample: () => false, call: (name, args) => { calls.push({ name, args }); return {}; } },
    ui: { ENVIRONMENTS: { lab: 'Lab', staging: 'Staging', production: 'Production' }, may: () => manage,
      html: () => '', openModal: () => ({}), closeModal: () => { closed++; }, $: () => ({}) },
    actions: { register: (name, handler) => handlers.set(name, handler), context: () => ({ data }) },
    forms: { mount: (_, current) => { spec = current; } },
  };
  vm.runInNewContext(readFileSync(new URL('../../static/views-notifications.js', import.meta.url), 'utf8'), { window: { Vernimp: V } });
  return { calls, data, closed: () => closed, load: V.views['settings-notifications'].load,
    open(name, id = '') { handlers.get(name)({ dataset: { id } }); return spec; } };
}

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
