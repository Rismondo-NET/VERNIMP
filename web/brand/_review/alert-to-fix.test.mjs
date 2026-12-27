// Real routes, buttons and dialogs on the loopback development server. The
// order failures and mail receiver are doubles. No message leaves the test.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';
import { CONTRAST, OVERFLOW } from './layout-audit.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-alerts-'));
const shots = process.env.VERNIMP_CHECK_SHOTS;
let dev, browser, page;
const js = JSON.stringify;
const wait = (selector) => page.wait(`document.querySelector(${js(selector)})`, selector);


async function look(name) {
  const problems = [];
  for (const scheme of ['light', 'dark']) for (const width of shots ? [1920, 1280, 390] : [1280, 390]) {
    await page.scheme(scheme);
    await page.size(width, 900);
    for (const [what, audit] of [['contrast', CONTRAST], ['overflow', OVERFLOW]]) {
      const result = await page.eval(audit), found = result.bad ?? result.over;
      if (found.length) problems.push(`${name} ${scheme} ${width} ${what}: ${JSON.stringify(found).slice(0, 400)}`);
    }
    if (shots) {
      if (name === 'alerts') await page.eval(`document.querySelector('[data-alert-id="store"]').scrollIntoView({ block: 'center' })`);
      await page.shot(`incident-${name}-${width}-${scheme}`, { viewport: true });
    }
  }
  await page.scheme('light');
  await page.size(1280, 900);
  assert.deepEqual(problems, []);
}

before(async () => {
  if (shots) mkdirSync(shots, { recursive: true });
  dev = await startDevServer({ root, outDir, go: 'go' });
  const admin = { username: 'admin', password: randomUUID() };
  await dev.client().call('POST', '/api/v1/bootstrap', { ...admin, token: dev.info.bootstrapToken });
  browser = await launch({ spki: dev.info.tlsSpkiSha256, shots: shots || outDir, profileRoot: outDir });
  page = await browser.newPage();
  await page.goto(dev.info.url + '/');
  await wait('#gate input[type=password]');
  await page.fill('#gate input[autocomplete=username]', admin.username);
  await page.fill('#gate input[type=password]', admin.password);
  await page.eval(`document.querySelector('#gate form').requestSubmit()`);
  await wait('#main h1');

  await page.eval(`(() => {
    const V = Vernimp, call = V.api.call;
    window.restoreReads = () => { V.api.call = call; };
    const ago = new Date(V.ui.clock.now() - 3_600_000).toISOString();
    const due = new Date(V.ui.clock.now() + 3_600_000).toISOString();
    const alert = (id, condition, title, summary, page, evidence = {}) => ({
      id, condition, title, message: summary, page, objectId: id, objectName: id + '.example.test', objectType: 'certificate',
      state: 'open', severity: 'error', openedAt: ago, updatedAt: ago, occurrences: 1, pageName: 'certificate',
      cause: { code: condition, summary, page, pageName: 'certificate', evidence },
    });
    const alerts = [
      { ...alert('relay', 'notification_failed', 'Notification delivery failed', 'The receiver refused the message.', 'settings/notifications/relay'),
        objectType: 'notification_channel', objectName: 'Night shift', pageName: 'notification channel' },
      alert('vpn', 'approval_due', 'Renewal needs approval', 'The next renewal needs approval.', 'certificates/vpn', { neededBy: due }),
      alert('store', 'issuance_failed', 'Issuance failed', 'The secret store was unavailable. The order could not continue.', 'settings/secret-stores'),
      { ...alert('manual', 'expiring', 'Certificate expires soon', 'The newest certificate version was close to expiry.', 'certificates/manual',
        { detail: 'The newest manual certificate version is due to expire.', expiresAt: due }), severity: 'warning' },
      ...['dns', 'again'].map(id => ({
        ...alert(id, 'issuance_failed', 'Issuance failed', 'DNS provider Example zone refused access.', 'settings/dns?profile=zone'),
        pageName: 'DNS providers', cause: { code: 'dns_provider_authentication_failed', summary: 'DNS provider Example zone refused access.',
          evidence: { dnsProfileId: 'zone', dnsProfile: 'Example zone' } },
      })),
      { ...alert('agent', 'host_silent', 'Agent does not contact VERNIMP', 'Deliveries wait. Last seen: ' + ago + '.', 'hosts/agent'),
        objectType: 'worker_host', pageName: 'agent', severity: 'warning' },
      alert('ca', 'issuance_failed', 'Issuance failed', 'This order reached a rate limit.', 'certificates/ca'),
      { ...alert('edge', 'not_serving:one', 'Could not check the endpoint certificate', 'The TLS check did not return a certificate.', 'consumers/edge'),
        objectType: 'consumer', pageName: 'system', cause: { code: 'endpoint_not_observable', summary: 'The TLS check did not return a certificate.', evidence: { bindingId: 'web', endpoint: 'edge.example.test:443' } } },
    ];
    alerts[0].cause.nextStep = 'Check the channel and choose Send a test message.';
    alerts[0].cause.pageName = 'notification channel';
    alerts[2].cause.nextStep = 'Open Settings, Secret stores and choose Test.';
    alerts[2].cause.pageName = alerts[2].pageName = 'Secret stores';
    alerts[3].cause.nextStep = 'Open the certificate and check why it has not been renewed. Renew it or upload a replacement before it expires.';
    const silent = alerts.find(a => a.id === 'agent');
    Object.assign(silent.cause, { pageName: 'agent', nextStep: 'Check the computer and its agent service.', evidence: { hostId: 'agent' } });
    const limited = alerts.find(a => a.id === 'ca');
    limited.cause.nextStep = 'Open the certificate and check when the authority allows another attempt before retrying.';
    window.retry = { id: 'inflight', state: 'queued', nextRunAt: due };
    Object.assign(alerts.find(a => a.id === 'again'), { message: 'Previous attempt failed during authorization.', orderAttempt: window.retry });
    const channels = [{ id: 'ops', name: 'Day shift', kind: 'smtp' }, { id: 'relay', name: 'Night shift', kind: 'smtp' }];
    const latest = { id: 'msg', channel_id: 'relay', channel_name: 'Night shift', state: 'retrying', event: 'warning',
      created_at: ago, updated_at: ago, next_at: due, attempts: 2, result: { cause: { code: 'notification_rejected', summary: 'The mail server refused this message.' } } };
    window.acceptedTests = 0;
    V.api.call = async (name, args) => {
      switch (name) {
        case 'alerts': return { alerts: alerts.map(a => {
          if (a.id !== 'store' || V.ui.may('manage')) return a;
          const route = { page: 'certificates/store', pageName: 'certificate', nextStep: 'Ask an administrator to test the secret store. Open the certificate to check the order.' };
          return { ...a, ...route, cause: { ...a.cause, ...route } };
        }).sort((a,b) => Number(!!b.orderAttempt) - Number(!!a.orderAttempt)) };
        case 'certificates': return { certificates: [{ id: 'vpn', name: 'vpn.example.test', approvalNeededBy: due, renewalStartsAt: due }] };
        case 'certificatesOf': {
          const vpn = { id: 'vpn', name: 'vpn.example.test', systems: [{ id: 'edge', name: 'Gateway' }], state: 'valid', seen: 'right', servedNotAfter: due, status: { level: 'amber', code: 'act' }, renewal: 'approve', next: { kind: 'approve', at: ago }, notAfter: due };
          const running = [...'abcdefghij'].map(id => ({ ...vpn, id, name: id + '.example.test', renewal: 'renew', next: { kind: 'running' } }));
          return { certificates: [...running, vpn], counts: { total: running.length + 1 } };
        }
        case 'hosts': return { hosts: [{ id: 'agent', hostname: 'agent.example.test', last_seen: ago }] };
        case 'jobs': return { jobs: [] };
        case 'notificationChannels': return { channels };
        case 'notificationRules': return { rules: [] };
        case 'notificationOutbox': {
          if (!args?.query?.activity) return { messages: [], total: 0, all: 0 };
          if (window.noActivity) throw Error('timeout');
          return { messages: [{ id: 'new', channel_id: 'relay', state: 'pending', event: 'warning' }, latest] };
        }
        case 'testNotificationChannel': {
          if (args.params.id !== 'relay') throw Error('Wrong channel');
          window.acceptedTests++;
          latest.state = 'sent';
          delete latest.next_at;
          latest.result = { state: 'sent', steps: [{ name: 'accepted', state: 'ok' }] };
          alerts[0].state = 'closed';
          alerts[0].closedAt = due;
          return latest.result;
        }
        default: return call(name, args);
      }
    };
    location.hash = '#alerts';
  })()`);
  await wait('[data-alert-id="relay"]');
});

after(async () => {
  await browser?.close();
  await dev?.stop();
  rmSync(outDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
});

const row = (id) => `[data-alert-id="${id}"]`;
const links = (id) => page.eval(`[...document.querySelectorAll('${row(id)} a, ${row(id)} button')].map(e => e.getAttribute('href') || e.dataset.action)`);

test('a stopped order offers one repair, a queued one opens its progress', async () => {
  await look('alerts');
  assert.deepEqual(await links('dns'), ['open-repair']);
  assert.ok((await links('vpn')).includes('standing-approval'));
  assert.deepEqual(await links('again'), ['#jobs/inflight']);
  assert.match(await page.text(row('again')), /Next attempt/);
  assert.match(await page.text(row('again')), /Example zone refused access/);
  await page.click(row('again') + ' summary');
  assert.match(await page.text(row('again')), /Previous attempt failed/);
  assert.deepEqual(await links('store'), ['#settings/secret-stores']);
  assert.match(await page.text(row('store')), /The secret store was unavailable\. The order could not continue\./);
  assert.match(await page.text(row('manual')), /The newest certificate version was close to expiry\. Expiry date/);
  assert.equal((await page.text(row('agent'))).match(/last (seen|contact)/gi)?.length, 1);
  assert.deepEqual(await links('agent'), ['#hosts/agent']);
  assert.deepEqual(await links('edge'), ['#consumers/edge?binding=web']);
  assert.match(await page.text(row('edge')), /Check live/);
});

test('a held or overdue order keeps its cause and one link', async () => {
  for (const [held, label] of [[true, 'paused'], [false, 'overdue']]) {
    await page.eval(`Object.assign(window.retry, { held: ${held}, nextRunAt: '2021-01-01T00:00:00Z' }); Vernimp.app.reload()`);
    await page.wait(`document.querySelector('${row('again')}')?.innerText.includes('${label}')`, label);
    assert.match(await page.text(row('again')), /Example zone refused access/);
    assert.doesNotMatch(await page.text(row('again')), /Next attempt|in progress/);
    assert.deepEqual(await links('again'), ['#jobs/inflight']);
  }
});

test('team and viewer can see who can approve or test the store', async () => {
  try {
    for (const role of ['scoped', 'viewer']) {
      await page.eval(`Vernimp.app.session.user.role = '${role}'; Vernimp.app.reload()`);
      await wait(row('vpn'));
      assert.match(await page.text(row('vpn')), /Ask an administrator/);
      assert.match(await page.text(row('store')), /Ask an administrator/);
      assert.doesNotMatch(await page.text(row('ca')), /administrator/);
      assert.match(await page.text(row('ca')), /before retrying/);
      assert.deepEqual(await links('ca'), ['#certificates/ca']);
      assert.deepEqual(await links('store'), ['#certificates/store']);
      assert.ok(!(await links('vpn')).includes('standing-approval'));
      assert.match(await page.text(row('dns')), /administrator/);
      assert.ok(!(await links('dns')).includes('open-repair'));
      if (role === 'scoped') assert.ok(!(await links('dns')).some(href => href.startsWith('#settings')));
    }
  } finally {
    await page.eval("Vernimp.app.session.user.role = 'admin'; Vernimp.app.reload()");
    await wait(row('relay'));
  }
});

test('the notification opens its own channel even outside the last page of messages', async () => {
  const follow = `${row('relay')} a[href="#settings/notifications/relay"]`;
  await page.eval(`document.querySelector('${follow}').focus()`);
  await page.key('Enter', 13);
  await wait('#channel-relay');
  await look('notifications');
  assert.match(await page.text('#channel-relay'), /Will retry/);
  assert.match(await page.text('#channel-relay'), /Queued/);
  assert.match(await page.text('#channel-relay'), /Next attempt/);
  assert.match(await page.text('#channel-relay'), /mail server refused/);
  assert.equal(await page.eval("document.querySelector('#main .primary')?.dataset.id"), 'relay');
  await page.eval("window.noActivity = true; Vernimp.app.reload()");
  await page.wait("document.querySelector('#channel-relay')?.innerText.includes('Result unavailable')", 'activity unavailable');
  assert.match(await page.text('#main'), /Recent messages/);
  await page.eval("window.noActivity = false");
  await page.click('#channel-relay [data-action=test-notification]');
  await wait('#modal[open] .primary');
  await page.click('#modal[open] .primary');
  await page.wait("document.querySelector('#modal').innerText.includes('receiver accepted')", 'accepted test');
  assert.equal(await page.eval('window.acceptedTests'), 1);
  await page.key('Escape', 27);
  await page.wait("document.querySelector('#channel-relay')?.innerText.includes('Accepted')", 'new channel result');
  await page.eval("location.hash = '#alerts'");
  await wait(row('vpn'));
  assert.ok(!(await page.eval(`document.querySelector('${row('relay')}')?.checkVisibility()`)));
});

test('Overview keeps the missed deadline with the expiry', async () => {
  await page.eval("location.hash = '#overview'");
  await page.wait("document.querySelector('#main')?.innerText.includes('Approval is overdue')", 'overdue renewal');
  await look('overview');
  assert.doesNotMatch(await page.text('#main'), /Nothing needs you/);
  assert.match(await page.text('#main'), /Approval is overdue since/);
  assert.equal(await page.eval("document.querySelector('.coming-name a')?.getAttribute('href')"), '#certificates/vpn');
});

test('both computer lists open the fingerprint comparison in one click', async () => {
  await page.eval('window.restoreReads()');
  await dev.control('POST', '/fixture/host-pending');
  for (const route of ['#systems?show=agents', '#systems']) {
    await page.eval(`location.hash = '${route}'`);
    await wait('#main [data-action=review-host]');
    await page.click('#main [data-action=review-host]');
    await page.wait("document.querySelector('#modal[open]')?.innerText.includes('Compare and confirm')", 'confirm computer');
    assert.match(await page.text('#modal'), /fingerprint/i);
    await page.key('Escape', 27);
    await page.wait("!document.querySelector('#modal[open]')", 'closed');
  }
});

test('the certificate authority menu fits its labels on a wide screen', async () => {
  await page.size(1920, 1080);
  await page.eval("location.hash = '#settings/ca'");
  await wait('[popovertarget="ca-more"]');
  await page.click('[popovertarget="ca-more"]');
  await wait('#ca-more:popover-open');
  const menu = await page.text('#ca-more');
  assert.match(menu, /Create VERNIMP CA…/);
  assert.match(menu, /Add Microsoft AD CS…/);
  assert.ok(await page.eval("document.querySelector('#ca-more').offsetWidth <= 22 * parseFloat(getComputedStyle(document.documentElement).fontSize) + 2"));
  await page.key('Escape', 27);
});
