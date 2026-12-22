// Customer reports on the real loopback server: sender, saved report, document tab, files, refusals.
// --screens keeps screenshots. --documents <folder> also shows rendered customer-*.html files in the
// document tab and prints them, so a report with data can be reviewed as the console displays it.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-customer-reports-'));
const shots = join(outDir, 'screens');
const capture = process.argv.includes('--screens');
const documents = process.argv.includes('--documents') ? process.argv[process.argv.indexOf('--documents') + 1] : '';
if (capture || documents) console.log(shots);
const admin = { username: 'admin', password: 'correct-horse-battery-1' };
const viewer = { username: 'viewer', password: 'a-viewer-password-12' };
const svg = (body) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 220 64">${body}</svg>`;

const dev = await startDevServer({ root, outDir, go: 'go' });
let browser;
try {
  const api = dev.client();
  const send = async (method, path, body, want) => {
    const answer = await api.call(method, '/api/v1/' + path, body);
    assert.equal(answer.status, want, `${method} ${path}: ${JSON.stringify(answer.body)}`);
    return answer.body;
  };
  await send('POST', 'bootstrap', { ...admin, token: dev.info.bootstrapToken }, 201);
  await send('POST', 'session', admin, 200);
  await send('POST', 'users', { ...viewer, role: 'viewer', ownPassword: admin.password }, 201);

  browser = await launch({ spki: dev.info.tlsSpkiSha256, shots });
  // Edge starts with an empty tab. It is used here, so that later an empty tab can only be a document.
  const first = await browser.popup((url) => url === 'about:blank', 'the first tab');
  const signIn = async (who, page) => {
    await page.size(1280, 900);
    await page.scheme('light');
    await page.goto(dev.info.url + '/#reports');
    await page.wait("document.querySelector('#sign-in-form')", 'sign-in form');
    await page.fill('#sign-in-form [name=username]', who.username);
    await page.fill('#sign-in-form [name=password]', who.password);
    await page.click('#sign-in-form [type=submit]');
    await page.wait("!document.querySelector('#shell').hidden", 'console');
    return page;
  };
  const open = async (page, hash, title) => {
    await page.eval(`location.hash = ${JSON.stringify(hash)}`);
    await page.wait(`document.querySelector('#main h1')?.textContent === ${JSON.stringify(title)}`, title);
  };
  const shot = async (page, name) => {
    if (!capture) return;
    for (const [width, height] of [[1280, 900], [390, 844]]) for (const scheme of ['light', 'dark']) {
      await page.size(width, height);
      await page.scheme(scheme);
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${name} overflows at ${width}`);
      await page.shot(`${name}-${scheme}-${width}`);
    }
    await page.size(1280, 900);
    await page.scheme('light');
  };
  const choose = (page, name, text, type) => page.eval(`(() => {
    const input = document.querySelector('#report-provider-logo');
    const files = new DataTransfer();
    files.items.add(new File([${JSON.stringify(text)}], ${JSON.stringify(name)}, { type: ${JSON.stringify(type)} }));
    input.files = files.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);

  const page = await signIn(admin, first);
  await open(page, '#settings/reports', 'Customer reports');
  await page.fill('#report-provider-name', 'Example Managed Services');
  await page.fill('#report-provider-email', 'service@provider.example.test');
  await page.fill('#report-provider-website', 'http://provider.example.test');
  await page.click('#report-provider-submit');
  assert.match(await page.text('[data-field=website] .field-error'), /https:/);
  assert.equal(page.requests.some((r) => r.method === 'PUT' && /customer-reports/.test(r.url)), false, 'an invalid sender is not sent');
  await page.fill('#report-provider-website', 'https://provider.example.test');
  await choose(page, 'logo.svg', svg('<script>window.pwned = 1</script>'), 'image/svg+xml');
  await page.wait("document.querySelector('.report-logo').textContent.includes('logo.svg')", 'chosen file');
  await page.click('#report-provider-submit');
  await page.wait("document.querySelector('#report-provider-error').textContent", 'refused logo');
  assert.match(await page.text('#report-provider-error'), /SVG|logo/i);
  assert.equal(await page.eval("document.querySelector('#report-provider-name').value"), 'Example Managed Services');
  await choose(page, 'logo.svg', svg('<g fill="#0b5563"><circle cx="32" cy="32" r="28"/><path d="M80 20h120v8h-120zM80 36h90v8h-90z"/></g>'), 'image/svg+xml');
  await page.wait("document.querySelector('.report-logo').textContent.includes('logo.svg')", 'chosen file');
  await page.click('#report-provider-submit');
  await page.wait("document.querySelector('.report-logo .logo svg circle')", 'stored logo');
  await shot(page, 'settings');

  await open(page, '#reports', 'Reports');
  assert.match(await page.text('[aria-labelledby=customer-reports]'), /No customer reports yet/);
  await shot(page, 'reports-none');
  await page.clickText('Add customer report', '#main');
  await page.wait("document.querySelector('#customer-report-form')", 'editor');
  await page.fill('#customer-report-form-customer', 'Example <b>Customer</b>');
  await page.click('#customer-report-form-submit');
  assert.match(await page.text('[data-field=scope] .field-error'), /required/, 'the selection has no default');
  await page.fill('#customer-report-form-scope', 'names');
  assert.ok(await page.visible('#customer-report-form-domains'));
  await page.fill('#customer-report-form-domains', 'customer.example.test');
  await page.fill('#customer-report-form-language', 'de');
  await page.fill('#customer-report-form-timeZone', 'Europe/Vienna');
  await page.fill('#customer-report-form-remarks', 'Bitte prüfen.');
  if (capture) await page.shot('dialog-edit', { viewport: true });
  await page.click('#customer-report-form-submit');
  await page.wait("document.querySelector('[data-action=create-customer-report]')", 'saved report');
  assert.match(await page.text('[aria-labelledby=customer-reports] tbody'), /Example <b>Customer<\/b>.*0 certificates.*customer\.example\.test.*German.*Europe\/Vienna/);
  await shot(page, 'reports-one');

  const mail = async (action, ready) => {
    await page.click(`[data-action=${action}-customer-report]`);
    await page.wait(`document.querySelector('#modal').open && document.querySelector(${JSON.stringify(ready)})`, action + ' dialog');
  };
  await mail('email', '#modal .notice');
  assert.match(await page.text('#modal'), /Add an SMTP mail channel first/);
  await page.eval("document.querySelector('#modal').close()");
  // Port 1 on this machine: the channel is valid and every attempt fails before a message leaves.
  const channel = await send('POST', 'notification-channels', { name: 'Company mail', kind: 'smtp',
    settings: { host: '127.0.0.1', port: 1, tls_mode: 'starttls', from: 'reports@provider.example.test', to: ['ops@provider.example.test'] } }, 201);
  await mail('test', '#customer-report-test');
  await page.fill('#customer-report-test-recipient', 'me@provider.example.test');
  if (capture) await page.shot('dialog-test', { viewport: true });
  await page.click('#customer-report-test-submit');
  await page.wait("document.querySelector('#modal [data-done]')", 'test result');
  assert.match(await page.text('#modal'), /Stopped.*The test was not sent\./);
  if (capture) await page.shot('dialog-test-result', { viewport: true });
  await page.click('#modal [data-done]');
  await page.wait("!document.querySelector('#modal').open", 'closed result');
  await mail('email', '#customer-report-email');
  assert.equal(await page.eval("document.querySelector('#customer-report-email-frequency').value"), 'off', 'email is off until chosen');
  await page.fill('#customer-report-email-frequency', 'monthly');
  await page.fill('#customer-report-email-recipients', 'not an address');
  await page.click('#customer-report-email-submit');
  await page.wait("document.querySelector('#customer-report-email-error').textContent", 'refused recipient');
  await page.fill('#customer-report-email-recipients', 'it@customer.example.test');
  if (capture) await page.shot('dialog-email', { viewport: true });
  await page.click('#customer-report-email-submit');
  await page.wait("/Every month.*Next/.test(document.querySelector('[aria-labelledby=customer-reports] tbody')?.textContent)", 'saved schedule');
  await page.click('[data-action=edit-customer-report][data-id]');
  await page.wait("document.querySelector('#customer-report-form')", 'editor');
  await page.fill('#customer-report-form-remarks', 'Bitte prüfen.');
  await page.click('#customer-report-form-submit');
  await page.wait("!document.querySelector('#modal').open", 'saved report');
  const kept = (await send('GET', 'customer-reports', undefined, 200)).reports[0];
  assert.deepEqual([kept.delivery.channelId, kept.delivery.recipients], [channel.id, ['it@customer.example.test']], 'editing the content keeps the schedule');
  await shot(page, 'reports-scheduled');

  // An email with an unknown outcome waits for the operator. The mail server is not involved here.
  assert.equal(await page.exists('[data-action=send-customer-report-again]'), false, 'nothing to send again');
  await page.eval(`(() => {
    const real = window.fetch;
    window.repeats = [];
    window.lastEmail = { period: '2026-11', state: 'unknown', at: '2026-12-01T08:00:00Z', reason: 'The mail server closed the connection after it had the message.' };
    window.fetch = async (url, options) => {
      if (/\\/send-again$/.test(url)) {
        repeats.push(options.method);
        lastEmail.nextAt = '2026-12-01T09:00:00Z';
        return new Response(null, { status: 204 });
      }
      const answer = await real(url, options);
      if (!/\\/customer-reports$/.test(url) || (options?.method || 'GET') !== 'GET') return answer;
      const body = await answer.json();
      body.reports[0].lastEmail = lastEmail;
      return new Response(JSON.stringify(body), { status: 200, headers: answer.headers });
    };
    window.restoreFetch = () => { window.fetch = real; };
  })()`);
  const rows = '[aria-labelledby=customer-reports] tbody';
  await page.eval('Vernimp.app.reload()');
  await page.wait(`/Outcome unknown.*closed the connection/s.test(document.querySelector('${rows}')?.textContent)`, 'unknown outcome');
  await shot(page, 'reports-unknown');
  await page.click('[data-action=send-customer-report-again]');
  await page.wait("document.querySelector('#modal').open && document.querySelector('#action-submit')", 'confirmation');
  assert.match(await page.text('#modal'), /November 2026 goes to it@customer\.example\.test.*receives this report twice/);
  if (capture) await page.shot('dialog-send-again', { viewport: true });
  await page.click('#action-submit');
  await page.wait(`/Queued/.test(document.querySelector('${rows}')?.textContent)`, 'queued email');
  assert.deepEqual(await page.eval('repeats'), ['POST']);
  assert.equal(await page.exists('[data-action=send-customer-report-again]'), false, 'a queued email is not queued twice');
  await page.eval("restoreFetch(); document.querySelector('#modal').open && document.querySelector('#modal').close(); Vernimp.app.reload()");
  await page.wait(`!/Queued/.test(document.querySelector('${rows}')?.textContent)`, 'real data');

  const dialog = async (target) => {
    await target.click('[data-action=create-customer-report]');
    await target.wait("document.querySelector('#customer-report-create')", 'period dialog');
  };
  await dialog(page);
  if (capture) await page.shot('dialog-create', { viewport: true });
  await page.fill('#customer-report-create-period', 'custom');
  await page.fill('#customer-report-create-from', '2026-01-02');
  await page.fill('#customer-report-create-to', '2026-01-01');
  const asked = page.requests.length;
  await page.click('#customer-report-create-submit');
  assert.match(await page.text('[data-field=to] .field-error'), /before the first day/);
  assert.equal(page.requests.length, asked);
  await page.fill('#customer-report-create-to', '2099-01-01');
  await page.eval("document.querySelector('#customer-report-create-submit').click()");
  await page.wait("document.querySelector('#customer-report-create-error').textContent", 'refused period');
  await page.cdp('Page.bringToFront');
  assert.match(await page.text('#customer-report-create-error'), /366 days/, 'the server explains the refusal in the dialog');
  assert.equal((await browser.pages()).filter((url) => url === 'about:blank').length, 0, 'a refused report leaves no empty tab');

  // The new tab covers this page, so nothing may wait for a frame of it.
  const submit = (target) => target.eval("document.querySelector('#customer-report-create-submit').click()");
  const back = async (tab) => {
    await tab.close();
    await page.cdp('Page.bringToFront');
    await page.wait("!document.querySelector('#modal').open", 'closed dialog');
  };
  const read = async (target) => {
    const before = target.requests.filter((r) => /\/document\?/.test(r.url)).length;
    await submit(target);
    const tab = await browser.popup((url) => url === 'about:blank', 'the document tab');
    await tab.wait("document.querySelector('#report-end')", 'document');
    assert.equal(target.requests.filter((r) => /\/document\?/.test(r.url)).length, before + 1, 'one audited request per document');
    return tab;
  };
  await page.fill('#customer-report-create-period', await page.eval("document.querySelector('#customer-report-create-period').options[0].value"));
  const tab = await read(page);
  assert.equal(await tab.text('.customer'), 'Example <b>Customer</b>');
  assert.equal(await tab.eval("document.querySelector('main').lang"), 'de');
  assert.equal(await tab.eval("document.querySelectorAll('.logo svg circle').length"), 1);
  assert.match(await tab.text('main'), /Example Managed Services.*Bitte prüfen\./);
  assert.equal(await tab.exists('script, main style, [onclick], a[href]'), false);
  assert.match(await tab.eval('[...document.adoptedStyleSheets[0].cssRules].map((r) => r.cssText).join()'), /bottom-left.*Customer/);
  assert.equal(await tab.eval("getComputedStyle(document.querySelector('main')).maxWidth"), '860px', 'the document style applies');
  assert.equal(await tab.text('.report-toolbar button'), 'Print or save PDF…');
  assert.deepEqual(tab.problems, []);
  if (capture) await tab.shot('document-empty');
  await back(tab);

  await page.eval("window.saved = []; HTMLAnchorElement.prototype.click = function () { saved.push(this.download); }");
  for (const [format, name] of [['csv', /^certificate-report-example-b-customer-b-\d{4}-.*\.csv$/], ['html', /\.html$/]]) {
    await dialog(page);
    await page.check(`#customer-report-create-format-${format}`);
    await page.click('#customer-report-create-submit');
    await page.wait("!document.querySelector('#modal').open", 'saved file');
    assert.match(await page.eval('saved.at(-1)'), name);
  }

  const context = await browser.newContext();
  const reader = await signIn(viewer, await browser.newPage({ context }));
  await reader.wait("document.querySelector('[data-action=create-customer-report]')", 'report list');
  assert.equal(await reader.exists('[data-action=edit-customer-report], [data-action=delete-customer-report], #main a[href="#settings/reports"]'), false);
  await dialog(reader);
  await reader.check('#customer-report-create-format-csv');
  await reader.eval("window.saved = []; HTMLAnchorElement.prototype.click = function () { saved.push(this.download); }");
  await reader.click('#customer-report-create-submit');
  await reader.wait('saved.length', 'viewer download');
  await open(reader, '#settings/reports', 'Customer reports');
  assert.equal(await reader.eval("[...document.querySelectorAll('#report-provider input')].every((e) => e.disabled)"), true);
  assert.equal(await reader.exists('#report-provider-submit'), false);
  assert.deepEqual(reader.problems, []);
  await reader.close();

  for (const file of documents ? readdirSync(documents).filter((f) => /^customer-.*\.html$/.test(f)) : []) {
    await dialog(page);
    await page.eval(`(() => {
      const real = window.realFetch ||= window.fetch;
      window.fetch = (url, options) => /\\/document\\?/.test(url)
        ? Promise.resolve(new Response(${JSON.stringify(readFileSync(join(documents, file), 'utf8'))}, { headers: { 'Content-Type': 'text/html; charset=utf-8' } }))
        : real(url, options);
    })()`);
    await submit(page);
    const shown = await browser.popup((url) => url === 'about:blank', file);
    await shown.wait("document.querySelector('#report-end')", file);
    assert.deepEqual(shown.problems, []);
    const name = file.replace('.html', '');
    for (const width of [1280, 390]) {
      await shown.size(width, 900);
      assert.ok(await shown.eval('document.documentElement.scrollWidth <= innerWidth'), `${file} overflows at ${width}`);
      if (capture) await shown.shot(`${name}-${width}`);
    }
    const pdf = await shown.cdp('Page.printToPDF', { preferCSSPageSize: false, paperWidth: 8.27, paperHeight: 11.69, printBackground: false });
    writeFileSync(join(shots, name + '-tab.pdf'), Buffer.from(pdf.data, 'base64'));
    await back(shown);
  }

  await page.click('[data-action=delete-customer-report]');
  await page.wait("document.querySelector('#modal').open", 'delete confirmation');
  await page.click('#action-submit');
  await page.wait("/No customer reports yet/.test(document.querySelector('[aria-labelledby=customer-reports]')?.textContent)", 'deleted report');
  assert.deepEqual(page.external(), []);
  assert.deepEqual(page.problems.filter((p) => !/Failed to load resource/.test(p)), []);
  console.log('ok customer reports');
} finally {
  if (browser) await browser.close();
  await dev.stop();
  if (!capture && !documents) rmSync(outDir, { recursive: true, force: true });
}
