// Runs the shipped console on the loopback development server with read-only API fixtures.
// Pass --screens for the fixture matrix or --agenda-screens for the four agenda review captures.
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';
import { SPACING } from './geometry-walk.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '../../..');
const outDir = mkdtempSync(join(tmpdir(), 'vernimp-reporting-'));
const shots = join(outDir, 'screens');
const capture = process.argv.includes('--screens');
const captureAgenda = process.argv.includes('--agenda-screens');
if (capture || captureAgenda) console.log(shots);
const serverTime = '2026-12-11T09:00:00Z';
const at = (days) => new Date(Date.parse(serverTime) + days * 86_400_000).toISOString();
const cert = (id, fields) => ({
  id, name: id, names: [id + '.example.test'], environment: 'lab', caProfile: 'Lab CA', caProfileId: 'ca-lab',
  state: 'valid', paused: false, currentVersion: 1,
  totalBindings: 0, verifiedBindings: 0, unprobedBindings: 0, failedBindings: 0, inProgressBindings: 0, notVerifiedBindings: 0,
  renewalStartsAt: at(20), renewalSource: 'override', notAfter: at(50), renewalProblem: '', approvalNeededBy: null, ...fields,
});
const production = cert('gateway', {
  name: 'Example FortiGate', environment: 'production', caProfile: 'Public ACME', caProfileId: 'ca-public',
  renewalStartsAt: at(60), notAfter: at(90 - 0.125), approvalNeededBy: at(60),
  totalBindings: 4, bindingIds: [1, 2, 3, 4].map((n) => `gateway-${n}`), verifiedBindings: 2, unprobedBindings: 2,
});
const delivery = (certificateId, fields) => ({
  id: 'delivery-' + certificateId, certificateId, consumerId: 'target', versionNumber: 1,
  state: 'succeeded', stage: 'bound', mode: 'deploy', verifiedAt: null, bindings: [], endpoints: [], rollbackEndpoints: [], ...fields,
});
const probe = (bindingId, fields) => ({
  bindingId, host: bindingId + '.example.test', port: 443, checkedAt: at(-3), configuredReadAt: at(-4),
  servedFingerprint: 'a'.repeat(64), fingerprintMatch: true, nameMatch: true, chainResult: 'trusted', ...fields,
});
const succeeded = delivery(production.id, {
  consumerName: 'Edge gateway',
  bindings: [1, 2, 3, 4].map((n) => ({
    bindingId: 'gateway-' + n, state: n <= 2 ? 'verified' : 'bound', verifiable: n <= 2,
  })),
  endpoints: [probe('gateway-1', { servedNotAfter: at(37), chainResult: 'untrusted' }),
    probe('gateway-2', { servedNotAfter: at(37) })],
});
const failed = delivery('Exchange', {
  consumerId: 'mail', consumerName: 'Mail server', certificateName: 'Exchange',
  state: 'failed', updatedAt: at(-2), error: 'The endpoint served a different certificate.',
  bindings: [{ bindingId: 'mail-tls', state: 'bound', verifiable: true }],
  endpoints: [probe('mail-tls', { servedNotAfter: at(2), checkedAt: at(-2), fingerprintMatch: false, nameMatch: false })],
});
const buildDelivery = delivery('Build agents', {
  consumerId: 'build', stage: 'verified', verifiedAt: at(-4),
  bindings: [{ bindingId: 'build-tls', state: 'verified', verifiable: true }],
  endpoints: [probe('build-tls', { checkedAt: at(-4) })],
});
const manualRollback = delivery('Webmail', {
  consumerId: 'target', state: 'rolled_back',
  bindings: [{ bindingId: 'web-tls', state: 'restored', verifiable: true }],
  failure: { code: 'rolled_back_by_administrator', severity: 'info', evidence: {} },
});
const mixedDeliveries = [failed, succeeded, buildDelivery, manualRollback,
  { ...failed, id: 'old-attempt', endpoints: [probe('mail-tls', { servedNotAfter: at(-10) })] }];
const monitored = [
  { id: 'web/1', name: 'Customer portal', lastStatus: 'observed', lastExpiry: at(-1), certificateId: 'Exchange' },
  { id: 'mail', name: 'Mailbox', lastStatus: 'unreachable', lastExpiry: at(1) },
  { id: 'paused', name: 'Old site', paused: true, lastStatus: 'observed', lastExpiry: at(-5) },
  { id: 'new', name: 'Pending site' },
];
const mixed = [
  { ...production, renewalStartsAt: at(7), notAfter: at(37), approvalNeededBy: at(7) },
  cert('Exchange', { state: 'renewal_due', renewalStartsAt: at(-3), notAfter: at(12), totalBindings: 2, bindingIds: ['mail-tls', 'mail-other'], failedBindings: 1, inProgressBindings: 1, next: { kind: 'repair', at: null, about: 'delivery' } }),
  cert('VPN', { state: 'expired', environment: 'production', caProfile: 'Public ACME', renewalStartsAt: at(-32), notAfter: at(-1), next: { kind: 'repair', at: null, about: 'order' } }),
  cert('File transfer', { state: 'renewal_due', environment: 'production', caProfile: 'Offline signer',
    renewalSource: 'manual', renewalStartsAt: at(-7), notAfter: at(23), status: { level: 'amber', code: 'act' }, next: { kind: 'by_hand', at: at(-7) },
    trouble: { kind: 'manual_csr_ready', code: 'manual_csr_ready', title: 'CSR ready' } }),
  cert('Webmail', { environment: 'staging', caProfile: 'Offline signer', renewalSource: 'manual',
    renewalStartsAt: at(12), notAfter: at(47), totalBindings: 1, bindingIds: ['web-tls'], notVerifiedBindings: 1 }),
  cert('Build agents', { renewalStartsAt: at(15), notAfter: at(45), totalBindings: 1, bindingIds: ['build-tls'], verifiedBindings: 1 }),
  cert('Identity service', { environment: 'production', caProfile: 'Internal CA', caProfileId: 'ca-internal',
    renewalStartsAt: at(12), notAfter: at(42), renewalProblem: 'clock_offset' }),
  cert('Operations dashboard', { environment: 'production', caProfile: 'Public ACME', renewalStartsAt: at(200), notAfter: at(230), approvalNeededBy: at(200) }),
  cert('Pilot gateway', { state: 'paused', environment: 'production', caProfile: 'Public ACME', paused: true, renewalStartsAt: at(2), notAfter: at(27),
    status: { level: 'grey', code: 'paused' }, next: { kind: 'paused', at: null } }),
  cert('New proxy', { state: 'not_issued', currentVersion: 0, notAfter: null, renewalStartsAt: null }),
];
const alert = (condition, objectType, objectId, title, message, fields = {}) => ({
  id: condition + '-' + objectId, condition, objectType, objectId, title, message,
  state: 'open', severity: 'warning', openedAt: at(-1), ...fields,
});
const approvalDue = alert('approval_due', 'certificate', production.id, 'Approval due', 'Approval does not cover the next renewal.');
const clockSkewMessage = 'The CA dated the newest version from 10 December. This server’s clock recorded the order on 11 December. Check the time synchronisation of this server. The CA-dated renewal is still scheduled for 26 December.';
const clockSkew = alert('clock_skew', 'certificate', 'Build agents', 'Server clock and CA dates disagree', clockSkewMessage, {
  cause: { code: 'clock_skew', summary: clockSkewMessage, severity: 'warning', evidence: { detail: clockSkewMessage } },
});
const deliveryAlert = alert('deploy_failed:Exchange', 'consumer', 'mail', 'Delivery failed', 'The endpoint served a different certificate.',
  { objectName: 'Mail server', severity: 'error' });
const caClock = alert('clock_offset', 'ca_profile', 'ca-internal', "Server clock differs from the CA's", 'Unattended renewal is paused. Check the server clock.',
  { objectName: 'Internal CA' });
const agendaAlerts = [[clockSkew, 'Server clock and CA disagree'], [deliveryAlert, 'Delivery failed'], [caClock, 'CA clock offset']];
const mixedAlerts = [
  approvalDue,
  alert('approval_missing', 'consumer', 'target', 'Approval missing', 'Delivery requires approval.', { certificateId: production.id }),
  deliveryAlert,
  clockSkew,
  alert('expired', 'certificate', 'VPN', 'Certificate expired', 'The last certificate version has expired.', { objectName: 'VPN', severity: 'error' }),
  alert('manual_csr_ready', 'certificate', 'File transfer', 'CSR ready', 'Sign the CSR and upload the new certificate.', { objectName: 'File transfer' }),
  caClock,
];
// What the server adds for the lists: a judgement of each certificate, and one row for each cause.
const judged = (c) => ({ systems: [], servedNotAfter: null, lastCheckedAt: null, ...c,
  renewal: c.source ? 'by_client' : c.paused ? 'paused' : c.renewalProblem ? 'on_hold' : c.approvalNeededBy ? 'approve' : c.renewalSource === 'manual' ? 'by_hand' : c.renewalStartsAt ? 'renew' : 'none',
  status: c.status || (Date.parse(c.notAfter) <= Date.parse(serverTime) ? { level: 'red', code: 'ended' } : c.currentVersion === 0 ? { level: 'grey', code: 'not_issued' } : { level: 'green', code: 'ok' }),
  next: c.next || (c.source ? { kind: 'by_client', at: null } : c.paused ? { kind: 'paused', at: null } : c.approvalNeededBy ? { kind: 'approve', at: c.approvalNeededBy } : c.renewalSource === 'manual' ? { kind: 'by_hand', at: Date.parse(c.renewalStartsAt) > Date.parse(serverTime) ? c.renewalStartsAt : null }
    : c.renewalStartsAt ? { kind: 'renew', at: c.renewalStartsAt } : { kind: 'none', at: null }) });
const incidentOf = (a, i) => { const c = mixed.find((x) => [a.objectId, a.certificateId, a.condition.split(':')[1]].includes(x.id)); return { id: a.condition.startsWith('approval') ? `certificate:${c.id}:approval` : 'alert:' + a.id, level: a.severity === 'error' ? 'red' : 'amber', failed: a.condition.startsWith('deploy_failed'),
  title: a.title, summary: a.message, cause: a.cause || { code: a.condition, summary: a.message, severity: a.severity, evidence: {} }, nextStep: 'Read the alert.', page: c ? 'certificates/' + c.id : 'settings/ca', pageName: c ? 'certificate' : 'certificate authorities',
  object: { type: a.objectType, id: a.objectId, name: a.objectName || a.objectId }, certificates: c ? [{ id: c.id, name: c.name, endsAt: c.notAfter, failed: false }] : [], systems: [], firstEnd: c?.notAfter || null, since: a.openedAt, nextAttemptAt: null, alerts: [{ id: a.id, condition: a.condition, objectId: a.objectId }], jobs: [] }; };
// Two certificates need somebody although no alert is open.
const bare = [['Pilot gateway', 'paused', 'is paused and will not be renewed'], ['New proxy', 'not_issued', 'is not issued yet']].map(([id, code, words]) => ({
  ...incidentOf({ ...alert(code, 'certificate', id, `${id} ${words}`, 'VERNIMP does not renew it.'), objectName: id }), id: `certificate:${id}:${code}`, alerts: [] }));
const mixedApprovals = [{ id: 'approval-identity', kind: 'standing', certificateId: 'Identity service', state: 'active', expiresAt: at(35) }];

const dev = await startDevServer({ root, outDir, go: 'go' });
let browser;
test('the console with read-only fixtures in a browser', async () => {
  browser = await launch({ spki: dev.info.tlsSpkiSha256, shots });
  const page = await browser.newPage();
  const checkRequests = async () => {
    assert.equal(page.requests.some((r) => /\/api\/v1\/consumers\/[^/]+$/.test(new URL(r.url).pathname)), false);
    assert.deepEqual(await page.external(), []);
    assert.deepEqual(page.problems, []);
  };
  await page.cdp('Emulation.setTimezoneOverride', { timezoneId: 'Europe/Berlin' });
  for (const [name, certificates, deployments, alerts, approvals] of [
    ['one', [production], [succeeded], [], []],
    ['mixed', mixed, mixedDeliveries, mixedAlerts, mixedApprovals],
    ['empty', [], [], [], []],
  ]) {
    const listed = certificates.length > 0;
    const incidents = [...alerts.filter((a) => a.condition !== 'approval_missing').map(incidentOf), ...name === 'mixed' ? bare : []];
    const fixtureURL = `${dev.info.url}/?fixture=${name}`;
    const answers = {
      health: { status: 'ok', bootstrapRequired: false },
      session: { user: { id: 'operator', name: 'Lab administrator', role: 'admin' }, version: 'test', serverTime, csrfToken: 'fixture' },
      'setup-guide': { finished: listed },
      'console/names': { names: [] }, systems: { systems: [] }, certificates: { certificates: certificates.map(judged) }, deployments: { deployments }, alerts: { alerts }, incidents: { incidents, count: incidents.length },
      consumers: { consumers: listed ? [{ id: 'target', name: 'Example FortiGate', attention: name === 'mixed' ? 'A delivery requires approval.' : '' }, { id: 'mail', name: 'Mail server' }] : [] },
      'ca-profiles': { caProfiles: listed ? [{ name: 'Public ACME' }] : [] },
      'dns-profiles': { dnsProfiles: listed ? [{ name: 'Lab DNS' }] : [] },
      'connection-profiles': { connectionProfiles: listed ? [{ name: 'Gateway' }] : [] },
      'notification-channels': { channels: [] }, 'notification-rules': { rules: [] },
      'backup-status': { lastBackup: null },
      'discovery/summary': { total: 0, byFinding: {} }, blackouts: { blackouts: [] },
      'discovery/monitored-endpoints': { endpoints: name === 'mixed' ? monitored : [] },
      policy: { backupMaxAgeDays: 7 }, approvals: { approvals }, hosts: { hosts: [] }, jobs: { jobs: [] }, requests: { requests: [] }, 'device-requests': { items: [] },
      updates: { hold: { active: false }, installedVersion: 'test' },
    };
    const stub = (unavailable = []) => page.rules(Object.entries(answers).map(([path, body]) => ({
      match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/' + path,
      fulfill: unavailable.includes(path) ? { code: 500, body: { error: 'Fixture unavailable' } } : { body },
    })));
    await stub();
    for (const route of ['overview', 'reports']) {
      await page.goto(fixtureURL + '#' + (route === 'reports' ? 'reports/inventory' : route));
      await page.wait(`!document.querySelector('#shell').hidden && ${route === 'overview' ? "document.querySelector('#main .overview h1')" : "document.querySelector('#main h1')?.textContent === 'Reports'"}`, route);
      await page.wait(`(() => {
        const badge = document.querySelector('#alert-count');
        return ${incidents.length} ? !badge.hidden && parseInt(badge.textContent, 10) === ${incidents.length} : badge.hidden;
      })()`, 'alert count for ' + name);
      if (name === 'one' && route === 'overview') {
        assert.equal(await page.text('#panel-needs-attention'), 'Nothing needs you');
        assert.equal(await page.text('#renews-itself'), 'The one certificate does not renew by itself');
        assert.match(await page.eval("document.querySelector('#panel-renews').closest('section').textContent"), /1 after an approval \(the first by 9 Feb 2027\)/);
      }
      if (name === 'one' && route === 'reports') {
        assert.equal(await page.exists('.report-month'), false);
        assert.equal(await page.eval("document.querySelectorAll('.report-agenda tbody tr').length"), 2);
        assert.match(await page.text('.report-agenda'), /Renewal lacks approval/);
        assert.match(await page.text('.report-agenda thead'), /Date.*Certificate.*Event.*Status/);
        assert.equal(await page.eval("document.querySelector('.report-agenda time').title"), '2027-02-09 09:00:00 UTC');
        assert.match(await page.text('.report-agenda time'), /10:00 CET/);
        assert.ok(await page.visible('.report-agenda .utc'), 'UTC is visible without hovering');
        assert.equal(await page.text('.report-agenda .utc'), '2027-02-09 09:00:00 UTC');
        assert.match(await page.text('[aria-labelledby=report-bindings]'), /Verified live 2.*Without live check \(read back only\) 2/);
      }
      if (name === 'mixed' && route === 'overview') {
        const found = await page.eval("[...document.querySelectorAll('.work-text strong')].map((e) => e.textContent)");
        assert.equal(await page.text('#panel-needs-attention'), found.length + ' things need you');
        // Each alert of the fixture, and each certificate that no alert speaks for, once.
        for (const thing of ['VPN', 'File transfer', 'Mail server', 'Internal CA', 'Build agents', 'Pilot gateway', 'New proxy']) assert.equal(found.filter((title) => title.includes(thing)).length, 1, thing + ': ' + found);
        // The authority whose clock is wrong stands for its certificate.
        assert.equal(found.filter((title) => title.includes('Identity service')).length, 0);
        assert.match(await page.eval("document.querySelector('#panel-renews').closest('section').textContent"), /1 of 10 renews by itself.*2 in the list above.*2 after an approval.*2 renewed by hand.*1 paused.*1 on hold.*1 without a planned renewal/s);
      }
      if (name === 'mixed' && route === 'reports') {
        assert.match(await page.text('#report-inventory'), /Certificates 10 .*1 expired.*3 expiring/);
        assert.match(await page.text('#report-renewals'), /Renewal work 4 .*2 due.*2 need approval/);
        assert.match(await page.text('#report-deliveries'), /Delivery endpoints 4 .*1 expiring.*1 unknown.*2 with TLS issues/);
        assert.match(await page.text('#report-monitors'), /Watched services 4 .*1 expired.*3 unknown/);
        assert.match(await page.text('#report-detail tbody tr'), /VPN.*Expired/);
        assert.ok(await page.exists('#report-detail a[href="#certificates/File%20transfer"]'));
        await page.fill('#report-filter', 'month');
        assert.equal(await page.eval("document.querySelectorAll('#report-detail tbody tr').length"), 3);
        assert.match(await page.text('#report-detail tbody'), /Exchange.*File transfer.*Pilot gateway/);
        assert.doesNotMatch(await page.text('#report-detail tbody'), /VPN|New proxy/);
        await page.fill('#report-filter', 'week');
        assert.match(await page.text('#report-detail'), /No results for this filter/);
        await page.fill('#report-filter', 'failed');
        assert.equal(await page.eval("document.querySelectorAll('#report-detail tbody tr').length"), 1);
        assert.ok(await page.exists('#report-detail a[href="#alerts?alert=deploy_failed%3AExchange-mail"]'));
        await page.eval("document.querySelector('#report-renewals').focus()");
        await page.key('Enter', 13, '\r');
        assert.ok(await page.exists('#report-renewals[aria-pressed=true]'));
        assert.match(await page.text('#report-detail tbody'), /File transfer.*Upload due.*Exchange.*Example FortiGate.*Approval by 18 Dec.*Operations dashboard/);
        await page.fill('#report-filter', 'approval');
        assert.equal(await page.eval("document.querySelectorAll('#report-detail tbody tr').length"), 2);
        await page.eval('Vernimp.app.reload()');
        assert.ok(await page.exists('#report-renewals[aria-pressed=true]'));
        assert.equal(await page.eval("document.querySelector('#report-filter').value"), 'approval');
        await page.click('#report-deliveries');
        assert.match(await page.text('#report-detail tbody tr'), /mail-tls.*13 Dec 2026.*Exchange.*23 Dec 2026.*Differs from v1.*Trusted.*Does not cover/);
        assert.match(await page.text('#report-detail tbody'), /gateway-1.*Matches v1.*Not trusted.*Covers the name/);
        assert.ok(await page.exists('#report-detail a[href="#deployments/delivery-Exchange"]'));
        assert.equal(await page.exists('#report-detail a[href="#deployments/old-attempt"]'), false);
        if (capture) {
          await page.size(1280, 900);
          await page.shot('delivery-probes', { viewport: true });
        }
        await page.fill('#report-filter', 'tls');
        assert.equal(await page.eval("document.querySelectorAll('#report-detail tbody tr').length"), 2);
        for (const [width, scale] of [[320, 1], [390, 2], [801, 1], [1024, 1.5]]) {
          await page.size(width, 900);
          await page.eval(`document.documentElement.style.fontSize = '${87.5 * scale}%'`);
          const overflow = await page.eval(`[...document.querySelectorAll('.reports-page, .reports-page .panel, .report-summary button, .reports-page .table-wrap')]
            .filter((e) => e.getClientRects().length && e.scrollWidth > e.clientWidth + 1)
            .map((e) => e.id || e.getAttribute('aria-labelledby') || e.className)`);
          if (overflow.length) console.log(await page.eval(`[...document.querySelectorAll('.reports-page *')].filter((el) =>
            el.getClientRects().length && el.getBoundingClientRect().left + el.scrollWidth > innerWidth - 16)
            .slice(0, 20).map((el) => [el.tagName, el.className, el.scrollWidth, el.clientWidth, el.textContent.trim().slice(0, 30)])`));
          assert.deepEqual(overflow, [], `${width}px × ${scale} text fits`);
        }
        await page.eval("document.documentElement.style.removeProperty('font-size')");
        await page.fill('#report-filter', 'unknown');
        assert.match(await page.text('#report-detail tbody'), /build-tls.*Unknown.*Expiry not recorded/);
        await page.click('#report-monitors');
        assert.ok(await page.exists('#report-detail a[href="#discovery/monitored-endpoints/web%2F1"]'));
        assert.match(await page.text('#report-detail tbody tr'), /Customer portal.*10 Dec 2026.*Expired.*Exchange.*23 Dec 2026/);
        await page.fill('#report-filter', 'unknown');
        assert.match(await page.text('#report-detail tbody'), /Mailbox.*Unreachable.*Unknown.*Last known expiry.*Old site.*Paused.*Unknown.*Pending site.*Awaiting first probe/);
        assert.doesNotMatch(await page.text('#report-detail tbody'), /Expired|Within 30 days/);
        await page.click('#report-inventory');
        await page.click('[data-jump=report-agenda]');
        assert.equal(await page.eval('document.activeElement.id'), 'report-agenda');
        await page.click('[data-jump=report-downloads]');
        assert.equal(await page.eval('document.activeElement.id'), 'report-downloads');
        await page.eval('scrollTo(0,0)');
        assert.doesNotMatch(await page.text('.report-agenda'), /The CA dated the newest version/);
        for (const [a, label] of agendaAlerts) {
          const target = `.report-agenda a[href="#alerts?alert=${encodeURIComponent(a.id)}"]`;
          assert.equal(await page.text(target), label);
        }
        assert.match(await page.text('[aria-labelledby=report-status]'), /Valid 5.*Renewal or upload due 2.*Expired 1.*Not issued 1.*Paused 1/);
        assert.equal(await page.eval(`(() => {
          const chart = document.querySelector('[aria-labelledby=report-status]');
          return getComputedStyle(chart.querySelector('.report-donut-mark.is-paused')).stroke !==
            getComputedStyle(chart.querySelector('.report-donut-mark.is-neutral')).stroke;
        })()`), true, 'Paused and Not issued use distinct ring marks');
        assert.match(await page.text('[aria-labelledby=report-bindings]'), /Verified live 3.*Without live check \(read back only\) 2.*Failed 1.*In progress 1.*Not verified 1/);
        assert.match(await page.text('[aria-labelledby=report-timeline]'), /Expiries.*Renewal starts and CSR preparations/);
        assert.equal(await page.eval(`document.querySelectorAll('.report-agenda time[datetime="${at(2)}"]').length`), 0, 'paused renewal omitted');
        assert.match(await page.text('.report-agenda'), /CSR preparation/);
        assert.match(await page.text('.report-more-events summary'), /Show \d+ more events/);
        assert.equal(await page.eval("document.querySelectorAll('.report-agenda > .table-wrap tbody tr').length"), 8);
        assert.equal(await page.eval(`(() => {
          const dates = [...document.querySelectorAll('.report-agenda tbody time')].map((e) => Date.parse(e.dateTime));
          return dates.length > 8 && dates.every((at, i) => !i || dates[i - 1] <= at);
        })()`), true, 'the agenda is one list in time order, with the rest behind the summary');
        assert.equal(await page.eval("document.querySelectorAll('.report-timeline-chart g > title').length"),
          await page.eval("document.querySelectorAll('.report-timeline-labels span').length"));
      }
      if (name === 'empty' && route === 'reports') {
        assert.match(await page.text('#main'), /No certificates to report/);
        assert.match(await page.text('#main'), /No certificate events in the next 90 days/);
        assert.equal(await page.text('.empty a'), 'Add certificate');
        assert.equal(await page.eval("document.querySelectorAll('.report-downloads a[download]').length"), 4);
      }
      if (name === 'empty' && route === 'overview') assert.deepEqual(await page.eval("[...document.querySelectorAll('.ways a')].map((a) => a.hash)"), ['#settings/setup', '#secure', '#discovery']);
      for (const width of [1920, 1280, 390]) {
        await page.size(width, width === 1920 ? 1080 : width === 1280 ? 900 : 844);
        for (const theme of ['light', 'dark']) {
          await page.scheme(theme);
          assert.ok(await page.visible('#main h1'), `${name} ${route} left the signed-in console`);
          assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${name} ${route} ${theme} ${width} overflows`);
          if (route === 'overview' && width >= 1280) {
            assert.deepEqual((await page.eval(SPACING)).tight, [], 'Overview work items have space before their actions');
          }
          if (route === 'reports' && width >= 1280) {
            assert.ok(await page.eval(`(() => {
              const rows = [...document.querySelectorAll('.report-download-actions')];
              const rightEdges = rows.map((row) => row.lastElementChild.getBoundingClientRect().right);
              const widths = rows.flatMap((row) => [...row.children].map((button) => button.getBoundingClientRect().width));
              const range = [...document.querySelectorAll('.report-audit :is(input, button)')].map((el) => el.getBoundingClientRect());
              return Math.max(...rightEdges) - Math.min(...rightEdges) < 1 &&
                Math.max(...widths) - Math.min(...widths) < 1 &&
                Math.max(...range.map((box) => box.bottom)) - Math.min(...range.map((box) => box.bottom)) < 1;
            })()`), 'download actions align, including the audit range');
          }
          if (capture && (width >= 1280 || route === 'overview')) await page.shot(`${name}-${route}-${theme}-${width}`);
          if (name === 'mixed' && route === 'reports') {
            assert.ok(await page.eval(`Array.from(document.querySelectorAll('.report-status-note')).every((note) => {
              const style = getComputedStyle(note);
              return note.getBoundingClientRect().height - parseFloat(style.paddingTop) - parseFloat(style.paddingBottom)
                <= parseFloat(style.lineHeight) + 1;
            })`), 'status conditions fit one line');
            if (captureAgenda && width !== 1920) await page.shot(`reports-${theme}-${width}`);
          }
        }
      }
    }
    if (name === 'one') {
      answers.certificates = { certificates: [{ ...production, approvalGap: 'deliver' }] };
      answers.alerts = { alerts: [{ ...approvalDue, cause: { code: 'approval_due', evidence: { action: 'deliver' } } }] };
      await stub();
      await page.goto(fixtureURL + '&gap=deliver#reports/inventory');
      await page.wait("document.querySelector('.report-agenda a.report-status-note')", 'delivery approval note');
      assert.equal(await page.text('.report-agenda a.report-status-note'), 'Delivery lacks approval');
      assert.match(await page.eval("document.querySelector('.report-agenda a.report-status-note').ariaLabel"), /^Delivery lacks approval/);
      const parked = { ...production, state: 'renewal_due', renewalStartsAt: at(-1), approvalNeededBy: at(-1) };
      const missing = alert('approval_missing', 'certificate', production.id, 'Approval missing', 'Renewal requires approval.');
      answers.certificates = { certificates: [judged({ ...parked, status: { level: 'amber', code: 'act' } })] };
      answers.alerts = { alerts: [missing] };
      answers.incidents = { incidents: [incidentOf(missing)] };
      await stub();
      await page.goto(fixtureURL + '#overview');
      await page.wait("document.querySelector('.work-row [data-action=standing-approval]')", 'parked renewal');
      assert.equal(await page.eval("document.querySelectorAll('#main [data-action=standing-approval]').length"), 1);
      assert.match(await page.text('.work-row'), /waits for an approval/);
      answers.incidents = { incidents: [] };
      answers.certificates = { certificates: [judged(cert('Lab enrollment', {
        state: 'client_renewed', source: 'csr', paused: true, renewalStartsAt: null, renewalSource: '', notAfter: at(12),
      }))] };
      answers.deployments = { deployments: [] };
      answers.alerts = { alerts: [] };
      await stub();
      await page.goto(fixtureURL + '#reports/inventory');
      await page.wait("document.querySelector('#main h1')?.textContent === 'Reports'", 'client-renewed certificate report');
      assert.match(await page.text('.report-agenda'), /Lab enrollment.*Expiry.*Renewed by its client/s);
      assert.equal(await page.eval("document.querySelectorAll('.report-event-kind.is-renewal').length"), 0);
      await page.goto(fixtureURL + '#overview');
      await page.wait("document.querySelector('#panel-renews')?.closest('section').textContent.includes('1 by the client that asked for it')", 'client-renewed certificate overview');
      assert.doesNotMatch(await page.text('#main'), /paused/i);
    }
    if (name === 'mixed') {
      await page.size(880, 900);
      assert.equal(await page.eval("Array.from(document.querySelectorAll('.report-timeline-labels span')).every((n) => getComputedStyle(n).visibility === 'visible' && n.textContent.trim())"), true);
      await page.cdp('Emulation.setEmulatedMedia', { features: [{ name: 'forced-colors', value: 'active' }] });
      assert.equal(await page.eval("getComputedStyle(document.querySelector('.report-donut svg')).display"), 'none');
      assert.match(await page.text('[aria-labelledby=report-bindings]'), /Verified live 3/);
      await page.cdp('Emulation.setEmulatedMedia', { features: [] });
      for (const [a] of agendaAlerts) {
        const target = JSON.stringify(`.report-agenda a[href="#alerts?alert=${encodeURIComponent(a.id)}"]`);
        await page.eval(`document.querySelector(${target}).closest('tr').querySelector('a').focus()`);
        await page.key('Tab', 9);
        assert.ok(await page.eval(`document.activeElement === document.querySelector(${target})`), 'agenda link is in the tab order');
        assert.equal(await page.eval('getComputedStyle(document.activeElement).outlineStyle'), 'solid', 'agenda link has a focus ring');
        await page.key('Enter', 13, '\r');
        await page.wait(`document.activeElement?.dataset.alertId === ${JSON.stringify(a.id)}`, 'linked alert focused');
        assert.ok((await page.text(`.work-row[data-alert-id="${a.id}"]`)).includes(a.message), 'alert retains its details');
        await page.goto(fixtureURL + '#reports/inventory');
        await page.wait("document.querySelector('#main h1')?.textContent === 'Reports'", 'back to reports');
      }
      await page.goto(fixtureURL + '#alerts?ca=ca-internal');
      await page.wait("document.activeElement?.dataset.alertObject === 'ca-internal'", 'CA profile alert focused');
      await page.goto(fixtureURL + '#certificates');
      await page.wait("document.querySelector('#main h1')?.textContent === 'Certificates'", 'certificate lifecycle list');
      assert.match(await page.text('#main'), /File transfer.*Waits for the CA.*Upload signed certificate.*Pilot gateway.*Paused/s);
    }
    if (name === 'empty') {
      const reportsAs = async (role, testName) => {
        await checkRequests();
        answers.session.user.role = role;
        await stub();
        page.clear();
        await page.goto(`${dev.info.url}/?fixture=${testName}#reports/inventory`);
        await page.wait("document.querySelector('#main h1')?.textContent === 'Reports'", testName);
        assert.deepEqual(page.problems, []);
      };
      answers['discovery/monitored-endpoints'] = { endpoints: monitored };
      await reportsAs('viewer', 'no-inventory');
      assert.equal(await page.exists('#main a[href="#certificates/new"]'), false);
      assert.ok(await page.exists('.report-audit'));
      assert.equal(await page.eval("document.querySelectorAll('.report-downloads a[download]').length"), 4);
      await page.click('#report-monitors');
      assert.match(await page.text('#report-detail'), /Customer portal.*No linked certificate/);
      assert.equal(page.requests.some((r) => r.url.endsWith('/deployments')), false);
      await page.fill('#report-from', '2026-03-03');
      await page.fill('#report-to', '2026-03-02');
      await page.click('.report-audit [value=csv]');
      assert.match(await page.text('#report-audit-error'), /start date before/);
      await page.fill('#report-to', '2026-03-10');
      await page.eval('Vernimp.app.reload()');
      assert.equal(await page.eval("document.querySelector('#report-to').value"), '2026-03-10');
      assert.equal(await page.text('#report-audit-error'), '');
      answers['team-access'] = { teams: [{ id: 'ops', access: 'read' }] };
      answers.certificates = { certificates: [production] };
      answers.deployments = { deployments: [succeeded] };
      await reportsAs('scoped', 'team');
      assert.match(await page.text('#main'), /Your teams.*Example FortiGate/);
      assert.equal(await page.exists('#report-monitors, .report-audit, #main a[href^="#discovery"], #main a[href="#certificates/new"]'), false);
      assert.equal(await page.eval("document.querySelectorAll('.report-downloads a[download]').length"), 4);
      assert.ok(await page.exists('.report-downloads a[download][href="/api/v1/reports/certificates?view=compliance&format=csv"]'));
      assert.ok(await page.exists('.report-downloads a[target="_blank"][href="/api/v1/reports/certificates?view=compliance&format=html"]'));
      assert.equal(page.requests.some((r) => /\/discovery\/|\/reports\/audit/.test(r.url)), false);
      answers['team-access'] = { teams: [] };
      await reportsAs('scoped', 'no-team');
      assert.match(await page.text('#main'), /need read access to a team/);
      assert.equal(await page.exists('#main a[download], a[href*="view=compliance"], .report-audit, #report-detail'), false);
      assert.equal(page.requests.some((r) => /\/(certificates|deployments|discovery\/monitored-endpoints)$/.test(r.url)), false);
      console.log('ok viewer and restricted team reports');

      // Thousands of devices are one table by profile. Every number leads to its rows, and nothing else counts them.
      const states = { in_order: 2550, ending: 180, ended: 180, waiting: 90, revoked: 0 };
      answers.certificates = { certificates: [production], counts: { total: 3001, services: 1, devices: 3000, deviceStates: states, devicesIssued: 60, deviceProfiles: [
        { profile: { id: 'phones', name: 'Phones' }, protocol: 'scep', devices: 2000, states: { in_order: 1700, ending: 120, ended: 120, waiting: 60, revoked: 0 }, issued: 40, renewed: 30 },
        { profile: { id: 'switches', name: 'Switches' }, protocol: 'est', devices: 1000, states: { in_order: 850, ending: 60, ended: 60, waiting: 30, revoked: 0 }, issued: 20, renewed: 20 }] } };
      answers.deployments = { deployments: [succeeded] };
      await reportsAs('operator', 'devices');
      assert.match(await page.text('.reports-page'), /3,001 certificates, 3,000 of them of clients and devices/);
      assert.match(await page.text('#report-inventory'), /Certificates 1/);
      assert.match(await page.text('.panel:has(#report-devices)'), /Clients and devices.*3,000.*Phones.*SCEP.*2,000.*1,700.*120.*120.*60.*0.*30.*Switches.*EST.*1,000/);
      assert.deepEqual(await page.eval("[...document.querySelectorAll('.panel:has(#report-devices) tbody tr:first-child a')].map((a) => a.getAttribute('href'))"),
        ['', '&state=in_order', '&state=ending', '&state=ended', '&state=waiting'].map((x) => '#certificates?list=devices&profile=phones' + x));
      const withProbe = (id, fields) => ({
        ...succeeded, id, bindings: [{ bindingId: id, state: 'verified', verifiable: true }],
        endpoints: [probe(id, { servedNotAfter: at(-3), ...fields })],
      });
      answers.certificates = { certificates: [{ ...production, currentVersion: 2, renewalStartsAt: at(-3), approvalNeededBy: at(-4),
        bindingIds: ['reverted', 'stale', 'no-leaf', 'conflict', 'prior-version'],
        state: 'renewal_due', totalBindings: 5, verifiedBindings: 0, unprobedBindings: 0, notVerifiedBindings: 5 }] };
      answers.deployments = { deployments: [
        { ...withProbe('reverted'), state: 'rolled_back', rollbackEndpoints: [probe('reverted', { checkedAt: at(-1) })] },
        withProbe('stale', { configuredReadAt: at(-2) }),
        withProbe('no-leaf', { servedFingerprint: null, fingerprintMatch: false, nameMatch: false }),
        { ...withProbe('conflict', { servedNotAfter: at(65) }), versionFingerprint: 'b'.repeat(64) },
        { ...withProbe('prior-version', { servedNotAfter: at(4) }), rollbackEndpoints: [probe('prior-version', { checkedAt: at(-5) })] },
        withProbe('unpaired', { servedNotAfter: at(-10), host: 'prior-version.example.test' }),
        { ...withProbe('old'), supersededBy: 'stale' }, { ...withProbe('ignored'), mode: 'import' },
      ] };
      await reportsAs('operator', 'probe-evidence');
      assert.ok(page.requests.some((r) => r.url.endsWith('/certificates?include=binding_ids&category=services')));
      assert.match(await page.text('#report-renewals'), /Renewal work 1 .*1 due.*1 needs approval/);
      await page.click('#report-renewals');
      assert.match(await page.text('#report-detail tbody'), /Approval overdue.*7 Dec 2026.*8 Dec 2026/);
      assert.match(await page.text('#report-deliveries'), /Delivery endpoints 5 .*1 expiring.*3 unknown.*1 with TLS issues/);
      await page.click('#report-deliveries');
      assert.match(await page.text('#report-detail tbody tr'), /Matches v1.*Inventory is v2/);
      await page.fill('#report-filter', 'tls');
      assert.match(await page.text('#report-detail tbody'), /conflict.*14 Feb 2027.*Conflicting evidence.*Trusted/);
      await page.fill('#report-filter', 'unknown');
      assert.match(await page.text('#report-detail tbody'), /No usable probe result.*Rollback.*Check predates read-back/);
      assert.doesNotMatch(await page.text('#report-detail tbody'), /Matches v|Trusted|Expired|Differs from/);
      await stub(['alerts', 'deployments', 'discovery/monitored-endpoints']);
      await page.eval('Vernimp.app.reload()');
      assert.match(await page.text('.report-warning'), /Alert details are unavailable/);
      assert.match(await page.text('#report-deliveries'), /Data unavailable/);
      assert.match(await page.text('#report-monitors'), /Data unavailable/);
      assert.match(await page.text('#report-detail'), /could not be loaded.*Try again/);
      assert.ok(await page.exists('.report-agenda'));
      assert.ok(await page.exists('.report-downloads'));
      await stub();
      await page.click('#report-detail [data-report-retry]');
      await page.wait("document.querySelector('#report-deliveries')?.textContent.includes('expiring')", 'retry');
      assert.equal(await page.exists('.report-warning'), false);
      assert.equal(await page.eval("document.querySelector('#report-filter').value"), 'unknown');
      await stub(['certificates']);
      await page.eval('Vernimp.app.reload()');
      assert.ok(await page.exists('#stale-banner'));
      assert.match(await page.text('#report-inventory'), /Certificates 1/);
      console.log('ok stale, missing, superseded and rolled-back probes, partial failure and recovery');
      await checkRequests();
      page.clear();
      await page.goto(dev.info.url + '/?sample#reports/inventory');
      await page.wait("document.querySelector('#report-detail')", 'sample reports');
      assert.equal(await page.exists('#main a[download], a[href*="view=compliance"], #report-monitors'), false);
      assert.ok(await page.exists('.report-audit fieldset[disabled]'));
      assert.equal(page.requests.some((r) => r.url.includes('/api/')), false);
      assert.deepEqual(page.problems, []);
    }
    console.log(`ok ${name} fixture`);
  }
  await checkRequests();
  console.log('ok binding totals without per-consumer requests');
});

after(async () => {
  if (browser) await browser.close();
  await dev.stop();
});
