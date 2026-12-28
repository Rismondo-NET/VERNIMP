// The weekly mail on the real loopback server: turned on without a mail server, read, changed, sent to one
// person, turned off. A mail that was not sent is answered here instead of by the server.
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
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-weekly-mail-'));
const shots = join(outDir, 'screens');
const capture = process.argv.includes('--screens');
if (capture) console.log(shots);
const admin = { username: 'admin', password: 'correct-horse-battery-1' };
const viewer = { username: 'viewer', password: 'a-viewer-password-12' };

const dev = await startDevServer({ root, outDir, go: 'go' });
let browser;
test('the weekly mail from turning it on to turning it off', async () => {
  const api = dev.client();
  const send = async (method, path, body, want) => {
    const answer = await api.call(method, '/api/v1/' + path, body);
    assert.equal(answer.status, want, `${method} ${path}: ${JSON.stringify(answer.body)}`);
    return answer.body;
  };
  await send('POST', 'bootstrap', { ...admin, token: dev.info.bootstrapToken }, 201);
  await send('POST', 'session', admin, 200);
  await send('POST', 'users', { ...viewer, role: 'viewer', ownPassword: admin.password }, 201);
  const rules = async () => (await send('GET', 'notification-rules', undefined, 200)).rules;

  browser = await launch({ spki: dev.info.tlsSpkiSha256, shots });
  const signIn = async (who, page) => {
    await page.size(1280, 900);
    await page.scheme('light');
    await page.goto(dev.info.url + '/#reports/weekly');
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
  const dialogShot = async (page, name) => {
    if (!capture) return;
    await page.shot(name, { viewport: true });
    await page.size(390, 844);
    await page.shot(name + '-390', { viewport: true });
    await page.size(1280, 900);
  };
  const says = (page, pattern, what) => page.wait(`${pattern}.test(document.querySelector('.rp-says')?.textContent)`, what);
  const mail = (page, expression) => page.eval(`(() => { const doc = document.querySelector('#weekly-mail').shadowRoot; return ${expression}; })()`);
  const dialog = (page, action, scope = '') => page.click(`${scope} [data-action=${action}]`).then(() => page.wait("document.querySelector('#modal').open && document.querySelector('#report-form')", action));

  // Nobody set anything up. One dialog for the mail server is all it takes.
  const page = await signIn(admin, await browser.newPage());
  await page.wait("location.hash.startsWith('#settings')", 'the setup guide of a new server');
  await page.eval("location.hash = '#reports/weekly'");
  await says(page, '/The weekly mail is off/', 'off');
  await page.wait("document.querySelector('#weekly-mail')?.shadowRoot", 'the mail');
  assert.equal(await page.exists('[data-action=weekly-send]'), false, 'nothing can send it yet');
  assert.equal(await page.eval("document.querySelectorAll('.rp-says .primary').length"), 1);
  await shot(page, 'off');
  await dialog(page, 'weekly-on');
  assert.match(await page.text('[data-field=smtp_to]'), /Send to.*weekly mail/s);
  // Port 1 on this machine: the server is valid and every attempt fails before a message leaves.
  await page.fill('#report-form-smtp_host', '127.0.0.1');
  await page.fill('#report-form-smtp_port', '1');
  await page.fill('#report-form-smtp_from', 'vernimp@example.test');
  await page.fill('#report-form-smtp_to', 'it@example.test\noperations@example.test');
  await dialogShot(page, 'dialog-mail-server');
  await page.click('#report-form-submit');
  await says(page, '/The next mail goes out on Monday, .*07:00.*None has gone out yet/s', 'on');
  let [weekly, ...more] = (await rules()).filter((r) => r.delivery === 'summary');
  assert.equal(more.length, 0, 'one weekly mail, not two');
  const zone = await page.eval('Intl.DateTimeFormat().resolvedOptions().timeZone');
  assert.deepEqual(weekly.schedule, { frequency: 'weekly', weekday: 1, hour: 7, time_zone: zone });
  assert.match(await page.text('.rp-side'), /Every week.*Monday, 07:00.*it@example\.test.*operations@example\.test.*They get the alerts as well/s);

  // The page shows the mail itself: its own look, no scripts and nothing to load, links into this console.
  await page.wait("document.querySelector('#weekly-mail')?.shadowRoot", 'the mail');
  assert.equal(await page.text('.rp-subject b'), (await send('GET', 'overview-mail?rule=' + weekly.id, undefined, 200)).mail.subject);
  assert.match(await mail(page, 'doc.textContent'), /Sent every Monday at 07:00/);
  assert.equal(await mail(page, "getComputedStyle(doc.querySelector('h1')).fontSize"), '20px');
  assert.equal(await mail(page, "doc.querySelectorAll('script, img, [onclick], [src]').length"), 0);
  await page.wait("document.querySelector('#weekly-mail').shadowRoot.querySelector('canvas[role=img][aria-label=Logo]')?.width === 64", 'the drawn logo');
  assert.equal(await mail(page, "[...doc.querySelectorAll('a')].every((a) => a.getAttribute('href')?.startsWith('#'))"), true);
  await page.scheme('dark');
  assert.equal(await mail(page, "getComputedStyle(doc.querySelector('.page')).backgroundColor"), 'rgb(11, 14, 18)');
  await page.scheme('light');
  await shot(page, 'on');
  // It uses the page to its edge, as every other one. The settings keep their width.
  await page.size(1920, 1080);
  const edges = await page.eval("['#main .section-tabs', '.rp.is-mail', '.rp-side'].map((s) => document.querySelector(s).getBoundingClientRect()).map((b) => [Math.round(b.right), Math.round(b.width)])");
  assert.ok(edges.every(([right]) => right === edges[0][0]) && edges[2][1] === 300, `edges at 1920: ${JSON.stringify(edges)}`);
  await page.size(1280, 900);

  await dialog(page, 'weekly-plan');
  await dialogShot(page, 'dialog-plan');
  await page.fill('#report-form-frequency', 'monthly');
  await page.wait("document.querySelector('[data-field=day]')?.getClientRects().length && !document.querySelector('[data-field=weekday]')?.getClientRects().length", 'a day of the month');
  await page.fill('#report-form-day', '3');
  await page.fill('#report-form-hour', '6');
  await page.click('#report-form-submit');
  await page.wait("/Every month.*Day 3, 06:00/s.test(document.querySelector('.rp-side')?.textContent)", 'every month');
  [weekly] = (await rules()).filter((r) => r.delivery === 'summary');
  assert.deepEqual(weekly.schedule, { frequency: 'monthly', day: 3, hour: 6, time_zone: zone });

  await dialog(page, 'weekly-send');
  await page.click('#report-form-submit');
  assert.match(await page.text('#report-form'), /Enter an address/);
  await page.fill('#report-form-to', 'me@example.test, you@example.test');
  await page.click('#report-form-submit');
  assert.match(await page.text('#report-form'), /Enter one address/);
  await page.fill('#report-form-to', 'me@example.test');
  await dialogShot(page, 'dialog-send');
  await page.click('#report-form-submit');
  await page.wait("document.querySelector('#report-form-error')?.textContent.trim()", 'what the mail server said');
  assert.equal(await page.eval("document.querySelector('#report-form-to').value"), 'me@example.test');
  await dialogShot(page, 'dialog-send-failed');
  // The way on is the mail server.
  await page.clickText('Edit the mail server…', '#modal');
  await page.wait("document.querySelector('#modal').open && document.querySelector('#modal [id$=smtp_host]')", 'the mail server after a refusal');
  await page.clickText('Cancel', '#modal');
  await page.wait("!document.querySelector('#modal').open", 'closed');

  await page.click('[data-action=weekly-off]');
  await page.wait("document.querySelector('#modal').open && document.querySelector('#action-submit')", 'the question');
  assert.match(await page.text('#modal'), /Nobody gets it by mail any more\.\s+Alerts still go out when something fails\./);
  await page.click('#action-submit');
  await says(page, '/The weekly mail is off/', 'off again');
  assert.deepEqual((await rules()).map((r) => r.delivery), ['immediately'], 'alerts still go out');
  assert.match(await mail(page, 'doc.textContent'), /Turn on this mail/);
  assert.doesNotMatch(await mail(page, 'doc.textContent'), /Sent every|UTC/, 'no schedule that nobody chose');

  // A summary for something else keeps its time and its place, whatever happens to the mail.
  const relay = await send('POST', 'notification-channels', { name: 'Log server', kind: 'syslog', settings: { host: '127.0.0.1', port: 6514 } }, 201);
  const monthly = await send('POST', 'notification-rules', { name: 'Weekly mail', delivery: 'summary', events: ['summary'], certificate_ids: [], channel_ids: [relay.id], schedule: { frequency: 'monthly', day: 5, hour: 4, time_zone: 'UTC' } }, 201);
  await page.eval('Vernimp.app.reload()');
  await says(page, '/The weekly mail is off.*Log server gets it as a message, nobody by mail/s', 'only a message');
  await dialog(page, 'weekly-on');
  assert.match(await page.text('#modal'), /It goes to it@example\.test, operations@example\.test/);
  await dialogShot(page, 'dialog-turn-on');
  await page.click('#report-form-submit');
  await says(page, '/The next mail goes out on Monday, .*07:00/', 'on again');
  [weekly, ...more] = (await rules()).filter((r) => r.delivery === 'summary' && r.id !== monthly.id);
  assert.equal(more.length, 0);
  assert.equal(weekly.name, 'Weekly mail 2');
  assert.deepEqual((await rules()).find((r) => r.id === monthly.id), monthly, 'the other summary is as it was');
  assert.match(await page.text('.rp-side'), /Another summary: Weekly mail(?! 2)/);

  // Two mails: turning off ends the one on the page, and says so.
  const extra = await send('POST', 'notification-rules', { name: 'Zurich office', delivery: 'summary', events: ['summary'], certificate_ids: [], channel_ids: weekly.channel_ids, schedule: { frequency: 'daily', hour: 4, time_zone: 'UTC' } }, 201);
  await page.eval('Vernimp.app.reload()');
  await page.wait("/Other summaries: Weekly mail, Zurich office/.test(document.querySelector('.rp-side')?.textContent)", 'the names of the others');
  await page.click('[data-action=weekly-off]');
  await page.wait("document.querySelector('#modal').open && document.querySelector('#action-submit')", 'the question for one of two');
  assert.match(await page.text('#modal'), /“Weekly mail 2” no longer goes out by mail\..*“Zurich office” still goes out by mail\./s);
  assert.equal(await page.eval("document.querySelector('#modal a[href=\"#settings/notifications\"]').textContent"), 'Settings → Notifications');
  await dialogShot(page, 'dialog-turn-off');
  await page.clickText('Cancel', '#modal');
  await page.wait("!document.querySelector('#modal').open", 'not turned off');
  await send('DELETE', 'notification-rules/' + extra.id, undefined, 204);

  // What takes a week to happen is answered here.
  const real = await send('GET', 'overview-mail?rule=' + weekly.id, undefined, 200);
  const later = (hours) => new Date(Date.now() + hours * 3600000).toISOString();
  // This server has no address, so its mail has no links. With one they open the page of this console.
  real.mail.html = real.mail.html.replace('</h1>', '</h1><p><a class="link" href="https://vernimp.example.test/#certificates/a" style="color:#285691">app.example.test</a></p>');
  const answer = { body: real };
  const sent = { body: { state: 'sent', steps: [] } };
  await page.rules([{ match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/overview-mail', fulfill: answer },
    { match: (url, method) => method === 'POST' && new URL(url).pathname === '/api/v1/overview-mail/send', fulfill: sent }]);
  const show = async (state, pattern) => {
    answer.body = { ...real, sends: [{ rule_id: weekly.id, channel_id: weekly.channel_ids[0], at: later(-2), ...state }] };
    await page.eval('Vernimp.app.reload()');
    await says(page, pattern, state.state);
    assert.ok(await page.eval("document.querySelectorAll('.rp-says .primary').length") <= 1, 'one main button');
  };
  await show({ state: 'sent', sent_at: later(-2) }, '/accepted the last one/');
  assert.deepEqual(await mail(page, "[...doc.querySelectorAll('a')].map((a) => a.getAttribute('href'))"), ['#certificates/a']);
  await shot(page, 'sent');
  // The next person at this browser is somebody else: no address is kept.
  await dialog(page, 'weekly-send');
  assert.match(await page.text('#modal'), /Nobody else gets this one\. The next mail goes out as planned\./);
  await page.fill('#report-form-to', 'me@example.test');
  await page.click('#report-form-submit');
  await page.wait("!document.querySelector('#modal').open && /accepted the mail for me@example\\.test/.test(document.body.textContent)", 'sent to me');
  await dialog(page, 'weekly-send');
  assert.equal(await page.eval("document.querySelector('#report-form-to').value"), '', 'the address of the last one');
  await page.clickText('Cancel', '#modal');
  await page.wait("!document.querySelector('#modal').open", 'closed again');
  await show({ state: 'retrying', next_at: later(1), cause: 'The mail server did not answer.' }, '/is on its way.*did not answer\\. VERNIMP tries again on/s');
  await page.click('[data-action=weekly-off]');
  await page.wait("document.querySelector('#modal').open && document.querySelector('#action-submit')", 'the question while one waits');
  assert.match(await page.text('#modal'), /The one that still waits is not sent\./);
  await page.clickText('Cancel', '#modal');
  await page.wait("!document.querySelector('#modal').open", 'still on');
  await show({ state: 'unknown', next_at: later(1) }, '/It is not known whether the last mail arrived.*repeats the same mail once, on/s');
  await show({ state: 'unknown' }, '/It is not known whether the last mail arrived.*does not send it again\\. Send one to yourself.*The next mail goes out on/s');
  assert.equal(await page.text('.rp-says .primary'), 'Send one now to me…');
  await shot(page, 'unknown');
  await show({ state: 'parked', again_at: later(4), cause: 'The mail server refused the sender' }, '/was not sent.*refused the sender\\. VERNIMP sends a new one on .*gets through/s');
  await shot(page, 'not-sent');
  await dialog(page, 'weekly-send');
  const follows = 'Nobody else gets this one. If it gets through, VERNIMP also sends the mail that it could not send through this mail server.';
  const planned = 'Nobody else gets this one. The next mail goes out as planned.';
  const hint = () => page.text('#report-form-to-hint');
  assert.equal(await hint(), follows);
  await dialogShot(page, 'dialog-send-parked');
  await page.clickText('Cancel', '#modal');
  await page.wait("!document.querySelector('#modal').open", 'closed after the question');

  // Two mail servers: the sentence is about the one that is chosen, whatever rule its mail belongs to.
  const [held] = weekly.channel_ids;
  const healthy = await send('POST', 'notification-channels', { name: 'Backup mail', kind: 'smtp', settings: { host: '127.0.0.1', port: 1, tls_mode: 'starttls', from: 'vernimp@example.test', to: ['third@example.test'] } }, 201);
  await send('PUT', 'notification-rules/' + weekly.id, { name: weekly.name, delivery: 'summary', events: ['summary'], certificate_ids: [], channel_ids: [held, healthy.id], schedule: weekly.schedule }, 200);
  const parked = { state: 'parked', at: later(-2), again_at: later(4), cause: 'The mail server refused the sender' };
  const fine = { state: 'sent', at: later(-2), sent_at: later(-2) };
  const said = [];
  for (const [what, sends, pattern] of [
    ['this mail', [{ rule_id: weekly.id, channel_id: held, ...parked }, { rule_id: weekly.id, channel_id: healthy.id, ...fine }], '/was not sent/'],
    ['the mail of another rule', [{ rule_id: weekly.id, channel_id: held, ...fine }, { rule_id: weekly.id, channel_id: healthy.id, ...fine }, { rule_id: monthly.id, channel_id: held, ...parked }], '/accepted the last one/'],
  ]) {
    answer.body = { ...real, sends };
    await page.eval('Vernimp.app.reload()');
    await says(page, pattern, what);
    await dialog(page, 'weekly-send');
    for (const id of [held, healthy.id, held]) {
      await page.fill('#report-form-channel', id);
      said.push([what, id === held ? 'held' : 'healthy', await hint()]);
    }
    await page.clickText('Cancel', '#modal');
    await page.click('[data-discard-edits]');
    await page.wait("!document.querySelector('#modal').open", 'closed after ' + what);
  }
  assert.deepEqual(said, ['this mail', 'the mail of another rule'].flatMap((what) => [[what, 'held', follows], [what, 'healthy', planned], [what, 'held', follows]]));
  await show(parked, '/was not sent/');
  await page.click('.rp-says [data-action=edit-notification]');
  await page.wait("document.querySelector('#modal').open && document.querySelector('#modal [id$=smtp_host]')", 'the mail server');
  await page.rules([]);
  assert.deepEqual(page.problems, []);

  // A viewer reads the mail and changes nothing.
  const reader = await signIn(viewer, await browser.newPage({ context: await browser.newContext() }));
  await reader.wait("document.querySelector('#weekly-mail')?.shadowRoot", 'the mail for a viewer');
  assert.equal(await reader.eval("document.querySelectorAll('#main [data-action]').length"), 0);
  assert.deepEqual(reader.problems, []);
  await reader.close();
  console.log('weekly mail: ok');
});

after(async () => {
  await browser?.close();
  await dev.stop();
  if (!capture) rmSync(outDir, { recursive: true, force: true });
});
