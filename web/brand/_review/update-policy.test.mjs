import assert from 'node:assert/strict';
import { randomBytes, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

// Use the console's real markup, role check and API client. Only the editor host and
// transport are stand-ins. No browser, server, sample writes or release lookup.
function fixture(overrides = {}, role = 'admin') {
  const status = {
    state: 'Up to date', installedVersion: '1.0.0', repository: 'example/releases',
    policyRevision: 'initial', daily: true, tokenConfigured: true, hold: { active: false }, actions: ['check'], ...overrides,
  };
  const handlers = new Map();
  const requests = [];
  const events = [];
  const input = { value: '' };
  const submit = {};
  const root = { isConnected: true, querySelector: (selector) => ({ '#update-policy-token': input, '#update-policy-submit': submit })[selector] };
  const V = {
    current: { data: { status, alerts: [] } }, app: { session: { user: { role } }, reload: () => events.push('reload') },
    views: {}, settingsTitle() {}, actions: { register: (name, fn) => handlers.set(name, fn) },
  };
  const ctx = vm.createContext({
    window: { Vernimp: V }, crypto: webcrypto, location: { protocol: 'https:' }, AbortSignal, CSS: { escape: (name) => name },
    fetch: async (url, options) => {
      const body = JSON.parse(options.body);
      requests.push({ url, method: options.method, body });
      return Response.json({ ...status, daily: body.daily, tokenConfigured: 'token' in body ? !!body.token : status.tokenConfigured });
    },
  });
  const load = (name) => vm.runInContext(readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8'), ctx);
  for (const name of ['api', 'ui', 'picker', 'forms', 'causes', 'causes/updates']) load(name);
  let editor, spec, form;
  Object.assign(V.ui, {
    openEditor(heading, options) { editor = { heading, options }; return root; },
    focusEditor() { events.push('focus'); }, requestModalClose() { events.push('cancel'); },
    closeModal() { events.push('close'); }, toast(message) { events.push(message); },
  });
  // Let forms.js draw the actual labels, choices and password input. No event
  // handlers run in this host, so exercise the submission callbacks directly.
  const element = { querySelector: () => null, querySelectorAll: () => [], addEventListener() {} };
  const host = { closest: () => true, querySelector: (selector) => selector === 'form' ? element : null };
  const mount = V.forms.mount;
  V.forms.mount = (_, options) => { spec = options; form = mount(host, options); };
  load('views-updates');
  return {
    V, ctx, requests, events, input, submit, status,
    render: () => V.views['settings-updates'].render(V.current.data).text,
    open() { handlers.get('update-policy')(); return { editor, spec }; },
    markup(values) { form.redraw(values); return host.innerHTML; },
  };
}

test('daily checks use the current setting, keep the token by omission and refresh status after saving', async () => {
  const { render, open, requests, events } = fixture({ actions: [], checkCauseCode: 'update_check_failed' });
  assert.match(render(), /<button type="button" class="" data-action="update-policy">Edit update policy/);
  const { editor, spec } = open();
  assert.equal(editor.options.owner, null);
  assert.equal(spec.labelledBy, 'modal-title');
  const fields = spec.fields({});
  assert.equal(fields.find((f) => f.name === 'daily').value, true);
  assert.equal(fields.find((f) => f.name === 'tokenAction').value, 'keep');
  assert.ok(!fields.some((f) => f.type === 'secret' || f.name === 'confirmRemoval'));
  const values = { daily: false, tokenAction: 'keep' };
  const result = await spec.onSubmit(values);
  assert.deepEqual(requests, [{ method: 'PUT', url: '/api/v1/updates/policy', body: { policyRevision: 'initial', daily: false } }]);
  await spec.onSuccess(result, values);
  assert.equal(events[0], 'focus');
  assert.ok(events.includes('close'));
  assert.equal(events.at(-1), 'reload');
});

test('only the replacement choice draws a labelled, blank password field and removal starts unconfirmed', () => {
  const { open, markup } = fixture();
  open();
  const initial = markup({});
  assert.match(initial, /aria-labelledby="modal-title"/);
  assert.match(initial, /role="radiogroup" aria-labelledby="update-policy-tokenAction-legend"/);
  assert.match(initial, /value="keep" checked/);
  assert.doesNotMatch(initial, /type="password"|confirmRemoval/);
  const replace = markup({ tokenAction: 'replace' });
  assert.match(replace, /<label for="update-policy-token">New release token/);
  assert.match(replace, /<input id="update-policy-token"[^>]*type="password" autocomplete="new-password"/);
  assert.doesNotMatch(replace, /<input id="update-policy-token"[^>]*value=/);
  const remove = markup({ tokenAction: 'remove', confirmRemoval: true });
  assert.match(remove, /name="confirmRemoval"[^>]*aria-required="true"/);
  assert.doesNotMatch(remove, /type="password"|name="confirmRemoval"[^>]*checked/);
  assert.match(remove, />Cancel<\/button>/);
});

test('adding or replacing a token requires a fresh valid value and clears it before the reply', async () => {
  for (const tokenConfigured of [true, false]) {
    const { open, input, requests, render } = fixture({ tokenConfigured, daily: false });
    const { spec } = open();
    const fields = spec.fields({ tokenAction: 'replace' });
    const token = fields.find((f) => f.name === 'token');
    assert.equal(token.type, 'secret');
    assert.equal(token.required, true);
    assert.equal(token.value, undefined);
    assert.equal(spec.clearSecrets, true);
    assert.ok(spec.discardSecretsOn.includes('tokenAction'));
    assert.equal(token.validate('a_9'.padEnd(512, 'X')), '');
    for (const bad of ['', ' ', 'abc ', 'a-b', 'a'.repeat(513)]) assert.ok(token.validate(bad));
    await assert.rejects(spec.onSubmit({ daily: true, tokenAction: 'replace', token: '' }));
    assert.equal(requests.length, 0);
    const synthetic = randomBytes(16).toString('hex');
    input.value = synthetic;
    const values = { daily: true, tokenAction: 'replace', token: synthetic };
    const pending = spec.onSubmit(values);
    assert.equal(input.value, '');
    assert.equal(values.token, '');
    await pending;
    assert.deepEqual(requests, [{ method: 'PUT', url: '/api/v1/updates/policy', body: { policyRevision: 'initial', daily: true, token: synthetic } }]);
    assert.ok(!render().includes(synthetic));
  }
});

test('removal is offered only for a stored token and requires a separate impact confirmation', async () => {
  const empty = fixture({ tokenConfigured: false }).open().spec;
  assert.ok(!empty.fields({}).find((f) => f.name === 'tokenAction').options.some((o) => o.value === 'remove'));
  await assert.rejects(empty.onSubmit({ daily: true, tokenAction: 'remove', confirmRemoval: true }));
  const { open, requests, events, submit } = fixture();
  const { spec } = open();
  const values = { daily: true, tokenAction: 'remove', confirmRemoval: false };
  spec.onChange(values, 'tokenAction');
  assert.match(submit.textContent, /Remove token/);
  const confirmation = spec.fields(values).find((f) => f.name === 'confirmRemoval');
  assert.equal(confirmation.type, 'checkbox');
  assert.match(confirmation.label, /private.*(check|download)|(?:check|download).*private/i);
  assert.ok(confirmation.validate(false));
  assert.equal(confirmation.validate(true), '');
  await assert.rejects(spec.onSubmit(values), /confirm/i);
  assert.equal(requests.length, 0);
  await spec.onSubmit({ ...values, confirmRemoval: true });
  assert.deepEqual(requests, [{ method: 'PUT', url: '/api/v1/updates/policy', body: { policyRevision: 'initial', daily: true, token: '' } }]);
  spec.onCancel();
  assert.equal(events.at(-1), 'cancel');
});

test('refusals, incomplete and missing replies clear the token, never echo it, and do not retry', async () => {
  for (const code of [200, 400, 401, 403, 409, 429, 500, 0]) {
    const { ctx, input, open, events, V } = fixture();
    const synthetic = randomBytes(16).toString('hex');
    let attempts = 0;
    ctx.fetch = async () => {
      attempts++;
      if (!code) throw new Error(synthetic);
      return Response.json({ error: synthetic }, { status: code });
    };
    const { spec } = open();
    input.value = synthetic;
    const values = { daily: false, tokenAction: 'replace', token: synthetic };
    await assert.rejects(spec.onSubmit(values), (error) => {
      const message = V.forms.explain(error);
      assert.ok(!message.includes(synthetic));
      assert.match(message, /cleared/i);
      if (code === 403) assert.match(message, /Reload.*administrator/);
      if (code === 409) assert.match(message, /review.*restore quarantine/);
      if (code === 0 || code === 200 || code === 500) assert.match(message, /unknown|may have changed/i);
      return true;
    });
    assert.equal(input.value, '');
    assert.equal(values.token, '');
    assert.equal(attempts, 1);
    assert.deepEqual(events, ['focus']);
  }
});

test('sample, read-only and unavailable states explain the disabled control and cannot open the editor', () => {
  for (const [status, role, reason] of [
    [{}, 'viewer', /administrator/], [{}, 'operator', /administrator/],
    [{ repository: '', actions: undefined }, 'sample', /sample/i],
    [{ repository: '' }, 'admin', /release source/i],
    [{ hold: { active: true, effects: [] } }, 'admin', /hold|in progress/i],
    [{ state: 'Preparing' }, 'admin', /in progress/i],
    [{ state: 'Installing' }, 'admin', /in progress/i],
    [{ state: 'Ready to install' }, 'admin', /prepared/i],
    [{ state: 'Recovery required' }, 'admin', /recovery/i],
    [{ policyRevision: undefined }, 'admin', /unavailable/i],
    [{ policyRevision: '' }, 'admin', /unavailable/i],
    [{ daily: undefined }, 'admin', /unavailable/i],
    [{ tokenConfigured: undefined }, 'admin', /unavailable/i],
    [{ hold: undefined }, 'admin', /unavailable/i],
  ]) {
    const { V, render, open, requests } = fixture(status, role === 'sample' ? 'admin' : role);
    if (role === 'sample') V.api.useSample(() => assert.fail('Unexpected sample request'));
    const markup = render();
    const match = markup.match(/disabled aria-describedby="([^"]+)" data-action="update-policy"[^>]*>[^<]+<\/button\s*><span class="reason" id="\1">([^<]+)/);
    assert.ok(match, role + ' ' + status.state);
    assert.match(match[2], reason);
    assert.equal(open().spec, undefined);
    assert.deepEqual(requests, []);
  }
});

test('daily checks off hides a retry timestamp left by an earlier failure', () => {
  const { render } = fixture({ daily: false, nextCheck: '2027-01-08T11:40:00Z' });
  assert.match(render(), /Next check<\/dt><dd>Not scheduled/);
  assert.doesNotMatch(render(), /Manual retry available/);
  const refused = fixture({ daily: false, nextCheck: '2027-01-08T11:40:00Z', checkCauseCode: 'update_check_failed', actions: [] });
  assert.match(refused.render(), /Manual retry available<\/dt><dd>.*2027/);
  assert.match(refused.render(), /Next check<\/dt><dd>Not scheduled/);
});

test('a finished update names the release and when it was installed', () => {
  const { render } = fixture({ state: 'Update complete', installedVersion: '1.0.1', lastCheck: '2027-01-08T11:40:00Z', changedAt: '2027-01-08T11:45:00Z' });
  const markup = render();
  assert.match(markup, /Updated to 1\.0\.1 <time[^>]*datetime="2027-01-08T11:45:00/);
  assert.doesNotMatch(markup, /\[object Object\]/);
});

test('permission loss, a hold or stale settings after opening the editor prevent the write', async () => {
  for (const change of [
    (f) => { f.V.app.session.user.role = 'operator'; },
    (f) => { f.V.app.expired = true; },
    (f) => { f.V.api.useSample(() => null); },
    (f) => { f.status.hold.active = true; },
    (f) => { f.status.repository = 'example/other'; },
    (f) => { f.status.daily = false; },
    (f) => { f.status.policyRevision = 'replaced'; },
    (f) => { f.status.tokenConfigured = false; },
  ]) {
    const f = fixture();
    const { spec } = f.open();
    change(f);
    await assert.rejects(spec.onSubmit({ daily: false, tokenAction: 'keep' }));
    assert.deepEqual(f.requests, []);
  }
});
