// The folded CA field of a new device connection, in every form that shows it.
// Real console and API on the loopback lab doubles only. All credentials are disposable.
import assert from 'node:assert/strict';
import { randomUUID, X509Certificate } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';
import { missedFields } from './reach.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-trust-fold-'));
let dev, browser, page, s, ca, connection;
const js = JSON.stringify;
const wait = (selector) => page.wait(`document.querySelector(${js(selector)})`, selector, 8000);
const exists = (selector) => page.eval(`!!document.querySelector(${js(selector)})`);
const valueOf = (id) => page.eval(`document.querySelector('#${id}').value`);
const active = () => page.eval(`document.activeElement?.id || document.activeElement?.tagName`);
const open = (form) => page.eval(`document.querySelector('#${form} .field-fold').open`);
const go = async (hash, selector) => {
  await page.eval(`(() => { document.querySelector('#modal').close(); location.hash = '#overview'; })()`);
  await page.wait(`!document.querySelector('#modal').open && document.querySelector('#main h1')`, 'the overview');
  await page.eval(`location.hash = ${js(hash)}`);
  await wait(selector);
};
const manual = (form) => page.click(`#${form} [data-manual-trust]`);
const tab = () => page.key('Tab', 9);
const text = (selector) => page.eval(`document.querySelector(${js(selector)}).textContent.trim()`);
const saves = () => page.requests.filter((r) => r.method === 'POST' && r.url.endsWith('/api/v1/connection-profiles'));
// A person's click also moves the focus to the summary first.
const toggle = async (form) => {
  await page.eval(`document.querySelector(${js(summary(form))}).focus()`);
  await page.click(summary(form));
};
const summary = (form) => `#${form} .field-fold > summary`;

const forms = {
  'connection-form': async () => {
    await go('#consumers/connections/new', '#connection-form-adapter');
    await page.fill('#connection-form-adapter', s.adapterType);
    await wait('#connection-form-pins');
  },
  'consumer-form': async () => {
    await go('#consumers/new', '#consumer-form-adapter');
    await page.fill('#consumer-form-adapter', s.adapterType);
    await wait('#consumer-form-connectionMode-new');
    await page.check('#consumer-form-connectionMode-new');
    await wait('#consumer-form-pins');
  },
  'change-address': async () => {
    await go(`#consumers/connections/${connection}`, '[data-action=change-management-address]');
    await page.click('[data-action=change-management-address]');
    await wait('#change-address-pins');
  },
};
const destination = async (form, port = s.device.port) => {
  if (await exists(`#${form}-name`)) await page.fill(`#${form}-name`, `Lab ${randomUUID().slice(0, 8)}`);
  if (form === 'consumer-form') await page.fill('#consumer-form-connectionName', `Lab ${randomUUID().slice(0, 8)}`);
  await page.fill(`#${form}-environment`, 'lab');
  await page.fill(`#${form}-host`, s.device.host);
  await page.fill(`#${form}-port`, String(port));
  await page.check(`#${form}-allowLoopback`);
  await page.fill(`#${form}-token`, randomUUID());
};

before(async () => {
  dev = await startDevServer({ root, outDir, go: 'go' });
  s = dev.info;
  const client = dev.client();
  const request = async (path, body) => {
    const { status, body: result } = await client.call('POST', '/api/v1/' + path, body);
    assert.ok(status < 300, `${path} returned ${status}`);
    return result;
  };
  const user = { username: 'admin', password: randomUUID() };
  await request('bootstrap', { ...user, token: s.bootstrapToken });
  await request('session', user);
  ({ id: connection } = await request('connection-profiles', { environment: 'lab', allowLoopback: true, adapter: s.adapterType,
    name: 'Original connection', host: s.device.host, port: 1, pins: [s.device.pin], token: randomUUID() }));
  // Any readable certificate will do here: saving does not contact the device.
  const url = new URL(s.url);
  ca = await new Promise((done, fail) => {
    const socket = tls.connect({ host: url.hostname, port: url.port, rejectUnauthorized: false }, () => {
      done(new X509Certificate(socket.getPeerCertificate().raw).toString().trim());
      socket.destroy();
    });
    socket.on('error', fail);
  });
  browser = await launch({ spki: s.tlsSpkiSha256, shots: outDir });
  page = await browser.newPage();
  await page.goto(s.url);
  await wait('#signin-username');
  await page.fill('#signin-username', user.username);
  await page.fill('#signin-password', user.password);
  await page.click('#sign-in-submit');
  await wait('#shell:not([hidden]) #main h1');
});
after(async () => {
  await browser?.close();
  await dev?.stop();
  rmSync(outDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

const layout = (form) => page.eval(`(() => {
  const form = document.querySelector('#${form}'), modal = document.querySelector('#modal');
  const fields = form.querySelector('.editor-fields');
  const cut = [...form.querySelectorAll('*')].filter((e) => e.getClientRects().length && !e.matches('textarea, input, select, option')
    && (e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).display !== 'inline' || e.getBoundingClientRect().right > modal.getBoundingClientRect().right + 1))
    .map((e) => e.className || e.tagName);
  const submit = form.querySelector('[type=submit]').getBoundingClientRect();
  return { overflow: fields.scrollHeight - fields.clientHeight, cut, submit: submit.bottom <= innerHeight + 1 && submit.right <= innerWidth + 1,
    page: document.documentElement.scrollWidth - innerWidth,
    summary: Math.round(form.querySelector('.field-fold > summary').getBoundingClientRect().height), columns: [...form.querySelectorAll('[data-editor-column]')].map((c) => Math.round(c.getBoundingClientRect().height)) };
})()`);

test('every form with the CA field stays readable at each size and text size', async () => {
  for (const [form, show] of Object.entries(forms)) {
    await page.size(1280, 900);
    await show();
    await destination(form);
    for (const state of ['normal', 'checked', 'read', 'manual', 'open']) {
      if (state === 'checked') {
        await page.click(`#${form} [data-check-device]`);
        await page.wait(`/Address allowed/.test(document.querySelector('#${form} [data-certificate-status]').textContent)`, 'the allowed address');
      }
      if (state === 'read') {
        await page.click(`#${form} [data-inspect-certificate]`);
        await wait(`#${form} [data-approve-key]`);
      }
      if (state === 'manual') await manual(form);
      if (state === 'open') await toggle(form);
      for (const [width, height, scale] of [[1280, 900, 1], [1280, 900, 2], [390, 844, 1], [390, 844, 2]]) {
        await page.size(width, height);
        await page.eval(`document.documentElement.style.fontSize = '${87.5 * scale}%'`);
        const result = await layout(form);
        if (process.env.VERNIMP_TRUST_MEASURE) console.log(form, state, width, scale, js(result));
        assert.deepEqual({ cut: result.cut, page: result.page, submit: result.submit }, { cut: [], page: 0, submit: true }, `${form} ${state} ${width}px × ${scale}`);
        // Reading a certificate or typing a CA may need scrolling. The start of every form does not, nor does Add consumer before that.
        if (width === 1280 && scale === 1 && (state === 'normal' || (form === 'consumer-form' && state === 'checked')))
          assert.ok(result.overflow <= 1, `${form} ${state}: ${result.overflow}px need scrolling`);
        if (['manual', 'open'].includes(state)) assert.ok(result.summary >= (width === 390 ? 44 : 28), `${form}: the summary is ${result.summary}px high`);
        if (state === 'open') assert.deepEqual(await missedFields(page, form, `#${form}-pins`), [], `${form} ${width}px × ${scale}`);
      }
      await page.eval(`document.documentElement.style.removeProperty('font-size')`);
      await page.size(1280, 900);
    }
  }
});

test('a present CA opens the field, and closing it keeps the text', async () => {
  await go('#consumers', '#main h1');
  const state = await page.eval(`(async () => {
    const V = window.Vernimp, host = document.createElement('div');
    document.querySelector('#main').append(host);
    const adapter = (await V.api.call('adapters')).adapters.find((a) => a.type === ${js(s.adapterType)});
    const mount = (value) => {
      const form = V.forms.mount(host, { id: 'saved-trust', submit: 'Save', onSubmit() {}, fields: [
        { name: 'adapter', label: 'Kind', type: 'text', value: adapter.type },
        ...V.connections.fields(adapter, { environment: 'lab' }).map((f) => f.name === 'trustedRootsPem' ? { ...f, value } : f)] });
      const fold = host.querySelector('.field-fold');
      const before = { open: fold.open, hidden: fold.closest('[data-field]').hidden, value: form.values().trustedRootsPem };
      fold.open = false;
      return { ...before, closed: form.values().trustedRootsPem };
    };
    const out = { present: mount(${js(ca)}), empty: mount('') };
    host.remove();
    return out;
  })()`);
  assert.deepEqual(state.present, { open: true, hidden: false, value: ca, closed: ca });
  assert.equal(state.empty.open, false);
});

test('a CA without a pin is found, entered and saved by keyboard', async () => {
  const form = 'connection-form';
  await forms[form]();
  await destination(form);
  await manual(form);
  assert.equal(await active(), `${form}-pins`);
  assert.equal(await open(form), false);
  assert.match(await text(summary(form)), /No pin\?.*trusted CA certificates \(PEM\)/);
  const onSummary = `document.activeElement === document.querySelector(${js(summary(form))})`;
  for (let i = 0; i < 6 && !(await page.eval(onSummary)); i++) await tab();
  assert.ok(await page.eval(onSummary), 'Tab reaches the summary from the pins');
  await page.key('Enter', 13, '\r');
  assert.equal(await open(form), true);
  await tab();
  assert.equal(await active(), `${form}-trustedRootsPem`);
  await page.fill(`#${form}-trustedRootsPem`, ca);
  await page.eval(`document.querySelector(${js(summary(form))}).focus()`);
  await page.key(' ', 32, ' ');
  assert.equal(await open(form), false);
  assert.equal(await valueOf(`${form}-trustedRootsPem`), ca);
  await tab();
  assert.equal(await active(), `${form}-token`, 'a closed field is not a keyboard stop');
  assert.equal(await text(`#${form}-pins-error`), '', 'a CA is enough');

  const sent = saves().length;
  await page.click(`#${form}-submit`);
  await page.wait("!document.querySelector('#modal').open", 'the saved connection', 8000);
  const body = JSON.parse(saves()[sent].body);
  assert.deepEqual([body.pins, body.trustedRootsPem], [[], ca]);
});

test('an error opens the CA field and takes the focus there, in every form', async () => {
  // Passes the check of the BEGIN and END lines in the form. Only the server can tell that it is no certificate.
  const unreadable = '-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----';
  for (const [form, show] of Object.entries(forms)) {
    const roots = `${form}-trustedRootsPem`;
    await show();
    await destination(form);
    await manual(form);
    const sent = saves().length;

    // Neither a pin nor a CA: the rule and its message stay at the pins.
    await page.click(`#${form}-submit`);
    assert.equal(await text(`#${form}-pins-error`), 'Enter a pinned key or a trusted chain.');
    assert.deepEqual([await active(), await open(form)], [`${form}-pins`, false]);

    await toggle(form);
    await page.fill(`#${roots}`, 'not a certificate');
    await toggle(form);
    await tab();
    assert.equal(await open(form), false, 'leaving the summary does not open it again');
    assert.ok(await page.visible(`#${roots}-error`), 'the error stays visible while closed');
    await page.click(`#${form}-submit`);
    assert.deepEqual([await active(), await open(form), await valueOf(roots)], [roots, true, 'not a certificate']);
    assert.match(await text(`#${roots}-error`), /BEGIN and END/);
    assert.equal(saves().length, sent, 'nothing was sent');

    await page.fill(`#${roots}`, unreadable);
    await toggle(form);
    await page.fill(`#${form}-token`, randomUUID());
    assert.equal(await open(form), false);
    await page.click(`#${form}-submit`);
    await page.wait(`/could not be read/.test(document.querySelector('#${form}-error').textContent)`, 'the server to refuse the list', 8000);
    assert.equal(saves().length, sent + 1);
    assert.deepEqual([await active(), await open(form), await valueOf(roots)], [roots, true, unreadable]);
    assert.match(await text(`#${roots}-error`), /could not read these certificates/);
    assert.doesNotMatch(await text(`#${form}`), /trusted_roots_pem/i);
  }
});
