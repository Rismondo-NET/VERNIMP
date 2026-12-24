// The reports page on the real loopback server: first use, sender, customers, files, copies.
// A held, a refused and an uncertain report are answered here instead of by the server.
// --screens keeps screenshots.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-customer-reports-'));
const shots = join(outDir, 'screens');
const capture = process.argv.includes('--screens');
if (capture) console.log(shots);
const admin = { username: 'admin', password: 'correct-horse-battery-1' };
const viewer = { username: 'viewer', password: 'a-viewer-password-12' };
const svg = (body) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 220 64">${body}</svg>`;

const dev = await startDevServer({ root, outDir, go: 'go' });
let browser;
test('the reports page in a browser', async () => {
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
  const shot = async (page, name) => {
    for (const [width, height] of [[1920, 1080], [1280, 900], [390, 844]]) for (const scheme of ['light', 'dark']) {
      await page.size(width, height);
      await page.scheme(scheme);
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${name} overflows at ${width}`);
      if (capture) await page.shot(`${name}-${scheme}-${width}`);
    }
    await page.size(1280, 900);
    await page.scheme('light');
  };
  const dialog = (page, action) => page.click(`[data-action=${action}]`).then(() => page.wait("document.querySelector('#modal').open && document.querySelector('#report-form')", action));
  const closed = (page, what) => page.wait("!document.querySelector('#modal').open", what);
  const paper = (page, expression) => page.eval(`(() => { const doc = document.querySelector('#report-paper')?.shadowRoot; return ${expression}; })()`);
  const document = (page, pattern, what) => page.wait(`${pattern}.test(document.querySelector('#report-paper')?.shadowRoot?.textContent)`, what);
  const reports = async () => (await send('GET', 'customer-reports', undefined, 200)).reports;

  // The first report exists before anybody set anything up. One address starts the monthly sending.
  const page = await signIn(admin, first);
  await page.wait("location.hash.startsWith('#settings')", 'the setup guide of a new server');
  await page.eval("location.hash = '#reports'");
  await page.wait("document.querySelector('#report-first-form')", 'first report');
  await page.wait("document.querySelector('#report-paper')?.shadowRoot", 'the document');
  assert.match(await page.text('.rp-says'), /This is your first report.*so far\. Nobody receives it yet/);
  assert.equal(await page.exists('[data-action=report-send]'), false, 'a running month cannot be sent');
  await shot(page, 'first');
  await page.fill('#report-first-form-to', 'nobody');
  await page.click('#report-first-form-submit');
  assert.match(await page.text('#report-first'), /not a complete address/);
  await page.fill('#report-first-form-to', 'management@example.test');
  await page.click('#report-first-form-submit');
  await page.wait("document.querySelector('#report-form-smtp_host')", 'the mail server is asked for here');
  // Port 1 on this machine: the server is valid and every attempt fails before a message leaves.
  await page.fill('#report-form-smtp_host', '127.0.0.1');
  await page.fill('#report-form-smtp_port', '1');
  await page.fill('#report-form-smtp_from', 'reports@example.test');
  if (capture) await page.shot('dialog-mail-server', { viewport: true });
  await page.click('#report-form-submit');
  await page.wait("/Every month/.test(document.querySelector('.rp-side')?.textContent)", 'saved report');
  const [own] = await reports();
  assert.deepEqual([own.own, own.delivery.frequency, own.delivery.recipients], [true, 'monthly', ['management@example.test']]);
  assert.match(await page.text('.rp-side'), /management@example\.test/);

  // What somebody writes is text in the document.
  await dialog(page, 'report-message');
  await page.fill('#report-form-message', '<img src=x onerror=alert(1)> Hello <b>you</b>');
  await page.click('#report-form-submit');
  await closed(page, 'message');
  await document(page, '/<img src=x onerror=alert\\(1\\)> Hello <b>you<\\/b>/', 'the message in the document');
  assert.equal(await paper(page, "doc.querySelectorAll('script, style, img, a, [onerror], [style]').length"), 0);

  await page.eval("window.saved = []; HTMLAnchorElement.prototype.click = function () { saved.push(this.download); }");
  for (const [n, kind] of ['PDF', 'CSV'].entries()) {
    await page.click(`[data-kind=customerReport${kind}]`);
    await page.wait(`saved.length === ${n + 1}`, kind + ' file');
    assert.match(await page.eval('saved.at(-1)'), new RegExp(`^certificate-report-management-report-\\d{4}-.*\\.${kind.toLowerCase()}$`));
  }

  await dialog(page, 'report-retention');
  assert.match(await page.text('#modal'), /Keep copies/);
  await page.eval("[...document.querySelectorAll('#report-form input[type=radio]')].find((x) => /limit/i.test(x.closest('label').textContent)).click()");
  await page.click('#report-form-submit');
  await closed(page, 'retention');
  await page.wait("/without limit/.test(document.querySelector('.rp-side').textContent)", 'retention');
  assert.equal((await send('GET', 'customer-reports', undefined, 200)).keepDays, null);

  // A customer report needs a sender. It is asked for once, where it is missing.
  await dialog(page, 'report-add');
  await page.click('#report-form-submit');
  assert.match(await page.text('#report-form'), /Enter the name of the customer.*Enter at least one domain/);
  await page.fill('#report-form-customer', 'Example <b>Customer</b>');
  await page.fill('#report-form-domains', 'customer.example.test');
  await page.fill('#report-form-recipients', 'it@customer.example.test');
  await page.fill('#report-form-language', 'de');
  if (capture) await page.shot('dialog-customer', { viewport: true });
  await page.click('#report-form-submit');
  await page.wait("document.querySelector('#report-form-website')", 'the sender is asked for here');
  const choose = (name, text) => page.eval(`(() => {
    const input = document.querySelector('#report-form-logo');
    const files = new DataTransfer();
    files.items.add(new File([${JSON.stringify(text)}], ${JSON.stringify(name)}, { type: 'image/svg+xml' }));
    input.files = files.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  })()`).then(() => page.wait(`document.querySelector('.report-logo').textContent.includes(${JSON.stringify(name)})`, 'chosen file'));
  await page.fill('#report-form-name', 'Example Managed Services');
  await page.fill('#report-form-email', 'service@provider.example.test');
  await page.fill('#report-form-website', 'http://provider.example.test');
  await page.click('#report-form-submit');
  assert.match(await page.text('[data-field=website] .field-error'), /https:/);
  assert.equal(page.requests.some((r) => r.method === 'PUT' && /reports\/provider/.test(r.url)), false, 'an invalid sender is not sent');
  await page.fill('#report-form-website', 'https://provider.example.test');
  await choose('script.svg', svg('<script>window.pwned = 1</script>'));
  await page.click('#report-form-submit');
  await page.wait("/SVG|logo/i.test(document.querySelector('#report-form-error').textContent)", 'refused logo');
  assert.equal(await page.eval("document.querySelector('#report-form-name').value"), 'Example Managed Services');
  await choose('logo.svg', svg('<g fill="#0b5563"><circle cx="32" cy="32" r="28"/><path d="M80 20h120v8h-120zM80 36h90v8h-90z"/></g>'));
  await page.click('#report-form-submit');
  await closed(page, 'sender');
  await page.wait("/Every month/.test(document.querySelector('.rp-side')?.textContent)", 'monthly after the sender');
  await document(page, '/Example Managed Services/', 'the document of the customer');
  const customer = (await reports()).find((r) => !r.own);
  assert.deepEqual([customer.customer, customer.delivery.frequency, customer.delivery.recipients, customer.language], ['Example <b>Customer</b>', 'monthly', ['it@customer.example.test'], 'de']);
  assert.equal(await page.text('.rp-says h2'), 'Example <b>Customer</b>');
  assert.equal(await paper(page, "doc.querySelectorAll('.logo svg circle').length"), 1);
  assert.equal(await paper(page, "doc.querySelector('[lang]').lang"), 'de');
  assert.equal(await page.eval('window.pwned'), undefined);
  await shot(page, 'customer');

  await dialog(page, 'report-plan');
  await page.fill('#report-form-recipients', 'it@customer.example.test\nnobody');
  await page.click('#report-form-submit');
  assert.match(await page.text('#report-form'), /nobody is not a complete address/);
  await page.fill('#report-form-recipients', 'it@customer.example.test');
  await page.fill('#report-form-frequency', 'quarterly');
  if (capture) await page.shot('dialog-plan', { viewport: true });
  await page.click('#report-form-submit');
  await closed(page, 'plan');
  await page.wait("/Every quarter/.test(document.querySelector('.rp-side').textContent)", 'every quarter');
  assert.deepEqual((await reports()).find((r) => !r.own).delivery.recipients, ['it@customer.example.test']);

  // Whoever changes the customer sees who gets the report, in the same dialog.
  const other = async () => (await reports()).find((r) => !r.own);
  const rename = async (customer, recipients) => {
    await dialog(page, 'report-certificates');
    await page.fill('#report-form-customer', customer);
    await page.fill('#report-form-recipients', recipients);
    await page.click('#report-form-submit');
  };
  await dialog(page, 'report-certificates');
  assert.match(await page.text('#report-form'), /The report goes to/);
  assert.equal(await page.eval("document.querySelector('#report-form-recipients').value"), 'it@customer.example.test');
  if (capture) await page.shot('dialog-certificates', { viewport: true });
  await page.fill('#report-form-recipients', 'nobody');
  await page.click('#report-form-submit');
  assert.match(await page.text('#report-form'), /nobody is not a complete address/);
  await page.fill('#report-form-customer', 'Second Customer');
  await page.fill('#report-form-recipients', 'it@second.example.test');
  await page.click('#report-form-submit');
  await closed(page, 'another customer');
  assert.deepEqual([(await other()).customer, (await other()).delivery.recipients, (await other()).delivery.frequency], ['Second Customer', ['it@second.example.test'], 'quarterly']);
  await rename('Third Customer', '');
  await closed(page, 'nobody gets it');
  await page.wait("/not sent by email any more/.test(document.body.textContent)", 'what happens without an address');
  const unsent = await other();
  assert.deepEqual([unsent.customer, unsent.delivery.recipients, unsent.delivery.frequency], ['Third Customer', [], 'never']);
  await dialog(page, 'report-certificates');
  assert.equal(await page.exists('#report-form-recipients'), false, 'nobody to confirm');
  await page.fill('#report-form-customer', 'Example <b>Customer</b>');
  await page.click('#report-form-submit');
  await closed(page, 'the first name');
  await dialog(page, 'report-plan');
  await page.fill('#report-form-recipients', 'it@customer.example.test');
  await page.fill('#report-form-frequency', 'quarterly');
  await page.fill('#report-form-recipients', 'it@customer.example.test');
  await page.click('#report-form-submit');
  await closed(page, 'the plan');
  await page.wait("/Every quarter/.test(document.querySelector('.rp-side').textContent)", 'every quarter again');

  // Somebody else makes it a report for another customer while a dialog is open. Nothing is stored for
  // the wrong one: the dialog opens again for the report as it is now, with what was typed.
  const elsewhere = async (change) => {
    const { id, revision, customer, scope, domains, language, timeZone, showTargets, own, paper, annex, delivery } = await other();
    return send('PUT', `customer-reports/${id}`, { revision, customer, scope, domains, language, timeZone, showTargets, own, paper, annex, delivery, seenRecipients: delivery.recipients, ...change }, 200);
  };
  const again = async (what) => {
    await page.click('#report-form-submit');
    await page.wait("document.querySelector('#report-changed')", what);
    assert.equal(await page.eval("document.activeElement.id"), 'report-changed', 'what changed is read first');
    return page.text('#report-changed');
  };
  const value = (name) => page.eval(`document.querySelector('#report-form-${name}').value`);
  const before = await other();
  await dialog(page, 'report-message');
  await page.fill('#report-form-message', 'Words for the first customer.');
  await elsewhere({ customer: 'Second Customer', domains: ['second.example.test'], delivery: { ...before.delivery, recipients: ['it@second.example.test'] } });
  assert.match(await again('a message for another customer'), /Nothing was saved or sent\. It is now for Second Customer, covers the certificates with names under second\.example\.test, and goes to it@second\.example\.test\./);
  assert.equal(await value('message'), 'Words for the first customer.');
  assert.equal(await page.text('.rp-says h2'), 'Second Customer', 'the page behind shows it as well');
  if (capture) await page.shot('dialog-changed', { viewport: true });
  await page.click('#report-form-submit');
  await closed(page, 'the confirmed message');
  await document(page, '/Words for the first customer/', 'the confirmed message');

  // A page that is out of date gives no file of the changed report.
  await page.eval("window.saved = []; HTMLAnchorElement.prototype.click = function () { saved.push(this.download); }");
  await elsewhere({ customer: 'Third Customer' });
  await page.click('[data-kind=customerReportCSV]');
  await page.wait("/the report was changed\\. Load the page again/i.test(document.body.textContent)", 'the page has to be loaded again');
  assert.equal(await page.eval('saved.length'), 0);

  await dialog(page, 'report-plan');
  await page.fill('#report-form-day', '9');
  await elsewhere({ delivery: { ...(await other()).delivery, recipients: ['office@second.example.test'] } });
  await again('another schedule');
  assert.deepEqual([await value('day'), await value('recipients')], ['9', 'office@second.example.test'], 'only what was typed stays');
  await page.click('#report-form-submit');
  await closed(page, 'the confirmed schedule');
  assert.deepEqual([(await other()).delivery.day, (await other()).delivery.recipients], [9, ['office@second.example.test']]);

  await dialog(page, 'report-certificates');
  await page.fill('#report-form-customer', before.customer);
  await elsewhere({ delivery: before.delivery });
  await again('other recipients');
  assert.deepEqual([await value('customer'), await value('recipients')], [before.customer, before.delivery.recipients[0]]);
  await page.fill('#report-form-domains', before.domains[0]);
  await page.click('#report-form-submit');
  await closed(page, 'the first customer again');
  const restored = await other();
  assert.deepEqual([restored.customer, restored.domains, restored.delivery], [before.customer, before.domains, before.delivery]);

  // The states that take a month to happen. Everything else on the page is the server's.
  const list = await send('GET', 'customer-reports', undefined, 200);
  const today = new Date();
  const month = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth() - 1, 1)).toISOString().slice(0, 7);
  const at = new Date().toISOString();
  const portal = { key: 'cert_portal', name: 'portal.customer.example.test', start: month + '-14T06:00:00Z', expired: month + '-14T06:00:00Z', found: false, left: false, end: month + '-14T09:10:00Z', tried: month + '-13T06:00:00Z', label: '', labelled: true, explained: false };
  const report = list.reports.find((r) => !r.own);
  const read = await send('GET', `customer-reports/${report.id}/report?period=${month}`, undefined, 200);
  report.delivery.frequency = 'monthly';
  const listed = { body: { ...list, recordsFrom: '2026-01-01T00:00:00Z' } }, shown = { body: read }, wrote = { code: 204, body: null }, sent = { body: {} };
  const put = (state) => {
    const s = { id: 'crs_1', period: month, state, at, recipients: report.delivery.recipients, finding: { known: true, interruptions: 1, expired: 0, open: 0, retried: 0, asks: 0 }, customer: report.customer, copied: state === 'unknown', reason: '', refused: '' };
    if (state === 'failed') Object.assign(s, { refused: 'it@customer.example.test', reason: 'The mail server refused the address.' });
    report.sends = [s];
    shown.body = { ...read, interruptions: [{ ...portal, explained: state !== 'held' }], cause: '', send: s, copy: s.copied };
  };
  put('held');
  const path = (url) => new URL(url).pathname.replace('/api/v1/customer-reports', '');
  await page.rules([
    { match: (url, method) => method === 'GET' && path(url) === '', fulfill: listed },
    { match: (url, method) => method === 'GET' && path(url) === `/${report.id}/report`, fulfill: shown },
    { match: (url, method) => method === 'POST' && path(url) === `/${report.id}/note`, fulfill: wrote },
    { match: (url, method) => method === 'POST' && path(url) === `/${report.id}/send`, fulfill: sent },
  ]);
  const show = async (state, text) => {
    put(state);
    await page.eval('Vernimp.app.reload()');
    await page.wait(`${text}.test(document.querySelector('.rp-says')?.textContent)`, state);
  };
  const posted = (end) => JSON.parse(page.requests.filter((r) => r.method === 'POST' && r.url.endsWith(end)).at(-1).body);
  await page.goto(`${dev.info.url}/?held#reports`);
  await page.wait("/Held: it reports an interruption, but not the cause/.test(document.querySelector('.rp-says')?.textContent)", 'held report');
  assert.equal(await page.eval("document.querySelectorAll('.rp-says .primary').length"), 1, 'one button');
  assert.match(await page.text('.rp-rows li'), /Example <b>Customer<\/b>.*Held.*1 interruption/, 'what waits is first');
  await shot(page, 'held');
  await dialog(page, 'report-cause');
  assert.match(await page.text('#modal'), /The first attempt to replace the certificate failed.*The old certificate expired.*It was replaced/);
  await page.click('#report-form-submit');
  assert.match(await page.text('#report-form'), /Write what happened/);
  await page.fill('[id="report-form-label cert_portal"]', 'the customer portal');
  await page.fill('#report-form-cause', 'The agent had stopped.');
  if (capture) await page.shot('dialog-cause', { viewport: true });
  await page.click('#report-form-submit');
  await closed(page, 'cause');
  assert.deepEqual(posted('/note'), { revision: report.revision, period: month, cause: 'The agent had stopped.', covers: ['cert_portal'], labels: { cert_portal: 'the customer portal' } });

  await show('failed', '/The mail server refused it@customer\\.example\\.test.*Nobody received the report/s');
  await dialog(page, 'report-send');
  await page.click('#report-form-submit');
  assert.match(await page.text('#report-form'), /refused it@customer\.example\.test\. Enter another address/);
  await page.fill('#report-form-recipients', 'office@customer.example.test');
  sent.body = { state: 'failed', steps: [], cause: { summary: 'The mail server refused an address.' }, refused: 'office@customer.example.test', revision: report.revision + 1 };
  await page.click('#report-form-submit');
  await page.wait("/refused office@customer/.test(document.querySelector('#report-form').textContent)", 'a refusal stays in the dialog');
  assert.equal(await page.eval("document.querySelector('#report-form-recipients').value"), 'office@customer.example.test');
  sent.body = { state: 'sent', steps: [], cause: null, refused: '', revision: report.revision + 1 };
  await page.fill('#report-form-recipients', 'help@customer.example.test');
  await page.click('#report-form-submit');
  await closed(page, 'sent');
  assert.deepEqual([posted('/send').recipients, posted('/send').keep, posted('/send').test], [['help@customer.example.test'], true, false]);

  assert.equal(posted('/send').revision, report.revision + 1, 'keeping the addresses changed the report');

  // The same in the dialogs that need a past month. Another customer has no interruption to explain.
  const moved = { ...report, revision: report.revision + 5, customer: 'Second Customer', delivery: { ...report.delivery, recipients: ['it@second.example.test'] }, sends: [] };
  const conflict = { code: 409, body: { error: 'conflict: somebody changed this report in the meantime. Read it as it is now and confirm again' } };
  const meanwhile = () => {
    listed.body = { ...listed.body, reports: [moved] };
    shown.body = { ...read, interruptions: [], cause: '' };
  };
  const undo = () => { listed.body = { ...listed.body, reports: [report] }; };
  await show('sent', '/Below is a new report/');
  await dialog(page, 'report-send');
  await page.fill('#report-form-subject', 'My subject');
  Object.assign(sent, conflict);
  meanwhile();
  assert.match(await again('sending for another customer'), /for Second Customer.*goes to it@second/);
  assert.deepEqual([await value('subject'), await value('recipients')], ['My subject', 'it@second.example.test']);
  assert.match(await page.text('#modal-title'), /Send the report to Second Customer/);
  if (capture) await page.shot('dialog-send-changed', { viewport: true });
  Object.assign(sent, { code: 200, body: { state: 'sent', steps: [], revision: moved.revision } });
  await page.click('#report-form-submit');
  await closed(page, 'the confirmed sending');
  assert.deepEqual([posted('/send').revision, posted('/send').recipients, posted('/send').lastSend], [moved.revision, ['it@second.example.test'], null]);
  undo();
  await show('held', '/Held/');
  await dialog(page, 'report-cause');
  await page.fill('#report-form-cause', 'The agent had stopped.');
  Object.assign(wrote, conflict);
  meanwhile();
  await page.click('#report-form-submit');
  await page.wait("/Your text was not saved/.test(document.querySelector('#modal-title').textContent)", 'a cause without an interruption');
  assert.equal(await value('text'), 'The agent had stopped.');
  if (capture) await page.shot('dialog-not-saved', { viewport: true });
  await page.click('#report-form-submit');
  await closed(page, 'the text that was not saved');
  undo();
  Object.assign(wrote, { code: 204, body: null });

  await show('sent', '/Sent on .*No copy is kept\\. Below is a new report/s');
  await dialog(page, 'report-send');
  assert.match(await page.text('#modal'), /was already sent on .*written again from today/);
  sent.code = 409;
  sent.body = { error: 'conflict: this report was sent in the meantime. Close this dialog and look at it before you send it again' };
  await page.click('#report-form-submit');
  await page.wait("/sent in the meantime/.test(document.querySelector('#report-form').textContent)", 'a second tab');
  assert.deepEqual(posted('/send').lastSend, { id: 'crs_1', state: 'sent' });
  put('unknown');
  await page.key('Escape', 27);
  await page.wait("/may have accepted it/.test(document.querySelector('.rp-says')?.textContent)", 'the new state after closing');
  Object.assign(sent, { code: 200, body: { state: 'sent', steps: [], cause: null, refused: '', revision: report.revision } });

  await show('unknown', '/may have accepted it.*Ask a recipient/s');
  await dialog(page, 'report-send');
  assert.match(await page.text('#modal'), /recipients get it twice/);
  if (capture) await page.shot('dialog-send-again', { viewport: true });
  await page.click('#report-form-submit');
  await closed(page, 'sent again');
  assert.equal(posted('/send').fresh, false, 'the same copy unless somebody chooses otherwise');
  await page.rules([]);

  // Readers see everything and change nothing.
  const context = await browser.newContext();
  const reader = await signIn(viewer, await browser.newPage({ context }));
  await reader.wait("document.querySelector('#report-paper')?.shadowRoot", 'the document for a viewer');
  assert.equal(await reader.eval("[...document.querySelectorAll('#main [data-action]')].map((x) => x.dataset.action).filter((x) => x !== 'report-file').length"), 0);
  await reader.eval("location.hash = '#settings/reports'");
  await reader.wait("document.querySelector('.report-logo .logo svg circle')", 'stored logo');
  assert.equal(await reader.eval("[...document.querySelectorAll('#report-provider input')].every((e) => e.disabled)"), true);
  assert.equal(await reader.exists('#report-provider-submit'), false);
  assert.deepEqual(reader.problems, []);
  await reader.close();

  await page.goto(`${dev.info.url}/?end#reports/${report.id}`);
  await page.wait("document.querySelector('[data-action=report-delete]')", 'the real report');
  await page.click('[data-action=report-delete]');
  await page.wait("document.querySelector('#modal').open && document.querySelector('#action-submit')", 'delete confirmation');
  await elsewhere({ annex: true });
  await page.click('#action-submit');
  await page.wait("document.querySelector('#action-recover')", 'a report that changed is not deleted');
  assert.match(await page.text('#modal'), /somebody changed this report in the meantime/i);
  assert.ok(await other());
  await page.click('#action-recover');
  await page.wait("document.querySelector('#modal').open && document.querySelector('#action-submit') && !document.querySelector('#action-recover')", 'the question again');
  await page.click('#action-submit');
  await page.wait("!document.querySelector('#modal').open && /Reports to send/.test(document.querySelector('.section-tabs')?.textContent)", 'the own report again');
  assert.equal((await reports()).length, 1);
  assert.deepEqual(page.external(), []);
  assert.deepEqual(page.problems.filter((p) => !/Failed to load resource/.test(p)), []);
  console.log('ok reports');
});

after(async () => {
  if (browser) await browser.close();
  await dev.stop();
  if (!capture) rmSync(outDir, { recursive: true, force: true });
});
