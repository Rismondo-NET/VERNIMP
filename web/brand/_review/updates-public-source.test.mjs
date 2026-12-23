import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

// The public release source is read anonymously: the console offers no token there and
// only lets an administrator remove one left from an earlier setup. Real console markup,
// role check and API client; only the editor host and transport are stand-ins.
function fixture(overrides = {}) {
  const status = {
    state: 'Up to date', installedVersion: '1.0.0', repository: 'Rismondo-NET/VERNIMP', publicSource: true,
    policyRevision: 'initial', daily: true, tokenConfigured: false, hold: { active: false }, actions: ['check'], ...overrides,
  };
  const requests = [];
  const events = [];
  const handlers = new Map();
  const submit = {};
  const input = { value: '' };
  const root = { isConnected: true, querySelector: (selector) => ({ '#update-policy-token': input, '#update-policy-submit': submit })[selector] };
  const V = {
    current: { data: { status, alerts: [] } }, app: { session: { user: { role: 'admin' } }, reload: () => events.push('reload') },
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
  let spec, form;
  Object.assign(V.ui, {
    openEditor() { return root; }, focusEditor() { events.push('focus'); }, requestModalClose() { events.push('cancel'); },
    closeModal() { events.push('close'); }, toast(message) { events.push(message); },
  });
  const element = { querySelector: () => null, querySelectorAll: () => [], addEventListener() {} };
  const host = { closest: () => true, querySelector: (selector) => selector === 'form' ? element : null };
  const mount = V.forms.mount;
  V.forms.mount = (_, options) => { spec = options; form = mount(host, options); };
  load('views-updates');
  return {
    V, ctx, status, requests, events, submit,
    render: () => V.views['settings-updates'].render(V.current.data).text,
    open() { handlers.get('update-policy')(); return spec; },
    markup(values) { form.redraw(values); return host.innerHTML; },
  };
}

const TOKEN_WORDS = /Release token|Replace|Add token|fine-grained|Contents access|type="password"|tokenAction/;

test('public source details name the source and show no token row when none is stored', () => {
  const markup = fixture().render();
  assert.match(markup, /Release source<\/dt><dd><code>Rismondo-NET\/VERNIMP<\/code> · public, read without a token/);
  assert.match(markup, /Checks every day<\/dt><dd>Yes/);
  assert.doesNotMatch(markup, TOKEN_WORDS);
  assert.doesNotMatch(markup, /Stored token/);
});

test('a legacy token on the public source is reported as unused, never as needing replacement', () => {
  for (const tokenSourceChanged of [false, true]) {
    const markup = fixture({ tokenConfigured: true, tokenSourceChanged }).render();
    assert.match(markup, /Stored token<\/dt><dd>Not used\. Checks and downloads work without it\. You can remove it/);
    assert.doesNotMatch(markup, TOKEN_WORDS);
    assert.doesNotMatch(markup, /another repository/);
  }
});

test('the public editor offers only daily checks and saves without a token field', async () => {
  const { open, markup, requests, events } = fixture({ daily: false });
  const spec = open();
  const fields = spec.fields({});
  assert.deepEqual([...fields.map((f) => f.name)], ['daily']);
  assert.equal(fields[0].value, false);
  assert.match(fields[0].hint.text, /public repository <code>Rismondo-NET\/VERNIMP<\/code>\. No token is needed/);
  const drawn = markup({});
  assert.doesNotMatch(drawn, TOKEN_WORDS);
  assert.doesNotMatch(drawn, /removeToken/);
  assert.match(drawn, /Check for updates daily/);
  const values = { daily: true };
  const saved = await spec.onSubmit(values);
  assert.deepEqual(requests, [{ method: 'PUT', url: '/api/v1/updates/policy', body: { policyRevision: 'initial', daily: true } }]);
  spec.onSuccess(saved, values);
  assert.deepEqual(events, ['focus', 'close', 'Update policy saved.', 'reload']);
});

test('a legacy token can be kept by omission or explicitly removed with an empty token, never replaced', async () => {
  const keep = fixture({ tokenConfigured: true });
  const keepSpec = keep.open();
  const fields = keepSpec.fields({});
  assert.deepEqual([...fields.map((f) => f.name)], ['daily', 'removeToken']);
  const removal = fields[1];
  assert.equal(removal.type, 'checkbox');
  assert.equal(removal.value, false);
  assert.match(removal.label, /^Remove the stored token$/);
  assert.match(removal.hint, /read without it, so checks and downloads work either way/);
  const drawn = keep.markup({});
  assert.doesNotMatch(drawn, TOKEN_WORDS);
  assert.doesNotMatch(drawn, /name="removeToken"[^>]*checked/);
  await keepSpec.onSubmit({ daily: true, removeToken: false });
  assert.deepEqual(keep.requests.map((r) => r.body), [{ policyRevision: 'initial', daily: true }]);

  const remove = fixture({ tokenConfigured: true });
  const spec = remove.open();
  spec.onChange({ removeToken: true }, 'removeToken');
  assert.equal(remove.submit.textContent, 'Remove token and save policy');
  spec.onChange({ removeToken: false }, 'removeToken');
  assert.equal(remove.submit.textContent, 'Save policy');
  const values = { daily: true, removeToken: true };
  const saved = await spec.onSubmit(values);
  assert.deepEqual(remove.requests, [{ method: 'PUT', url: '/api/v1/updates/policy', body: { policyRevision: 'initial', daily: true, token: '' } }]);
  spec.onSuccess(saved, values);
  assert.ok(remove.events.includes('Update policy saved. The stored token was removed.'));
});

test('the public editor refuses any token entry or a removal with nothing stored, before sending', async () => {
  for (const [overrides, values] of [
    [{ tokenConfigured: true }, { daily: true, tokenAction: 'replace', token: 'abc' }],
    [{ tokenConfigured: true }, { daily: true, token: 'abc' }],
    [{ tokenConfigured: false }, { daily: true, tokenAction: 'replace', token: 'abc' }],
    [{ tokenConfigured: false }, { daily: true, removeToken: true }],
    [{ tokenConfigured: false }, { daily: true, tokenAction: 'remove' }],
  ]) {
    const f = fixture(overrides);
    const spec = f.open();
    await assert.rejects(spec.onSubmit(values), (error) => {
      assert.match(f.V.forms.explain(error), /public/i);
      assert.doesNotMatch(f.V.forms.explain(error), /abc/);
      return true;
    });
    assert.deepEqual(f.requests, []);
  }
});

test('a source that changes between public and private after opening blocks the write', async () => {
  const toPrivate = fixture({ tokenConfigured: true });
  const spec = toPrivate.open();
  toPrivate.status.publicSource = false;
  await assert.rejects(spec.onSubmit({ daily: true, removeToken: true }), /changed/);
  assert.deepEqual(toPrivate.requests, []);

  const toPublic = fixture({ publicSource: false, repository: 'example/private', tokenConfigured: true });
  const privateSpec = toPublic.open();
  toPublic.status.publicSource = true;
  await assert.rejects(privateSpec.onSubmit({ daily: true, tokenAction: 'keep' }), /changed/);
  assert.deepEqual(toPublic.requests, []);
});

test('an unconfirmed removal reply reports an unknown outcome', async () => {
  const f = fixture({ tokenConfigured: true });
  f.ctx.fetch = async () => Response.json({ ...f.status, tokenConfigured: true });
  const spec = f.open();
  await assert.rejects(spec.onSubmit({ daily: true, removeToken: true }), (error) => {
    assert.match(f.V.forms.explain(error), /unknown/i);
    return true;
  });
});

test('custom and private sources keep the token row and the keep, replace and remove choices', () => {
  for (const publicSource of [false, undefined, 'true']) {
    const f = fixture({ publicSource, repository: 'example/private', tokenConfigured: true });
    const markup = f.render();
    assert.match(markup, /Release token<\/dt><dd>Stored, write-only/);
    assert.doesNotMatch(markup, /public, read without a token|Stored token/);
    const spec = f.open();
    const choice = spec.fields({}).find((field) => field.name === 'tokenAction');
    assert.deepEqual([...choice.options.map((o) => o.value)], ['keep', 'replace', 'remove']);
    assert.equal(spec.fields({ tokenAction: 'replace' }).find((field) => field.name === 'token').type, 'secret');
  }
});
