// Runs the shipped console on the loopback development server with read-only API fixtures.
// Pass --screens for the fixture matrix or --agenda-screens for the four agenda review captures.
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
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
  cert('Exchange', { state: 'renewal_due', renewalStartsAt: at(-3), notAfter: at(12), totalBindings: 2, bindingIds: ['mail-tls', 'mail-other'], failedBindings: 1, inProgressBindings: 1 }),
  cert('VPN', { state: 'expired', environment: 'production', caProfile: 'Public ACME', renewalStartsAt: at(-32), notAfter: at(-1) }),
  cert('File transfer', { state: 'renewal_due', environment: 'production', caProfile: 'Offline signer',
    renewalSource: 'manual', renewalStartsAt: at(-7), notAfter: at(23) }),
  cert('Webmail', { environment: 'staging', caProfile: 'Offline signer', renewalSource: 'manual',
    renewalStartsAt: at(12), notAfter: at(47), totalBindings: 1, bindingIds: ['web-tls'], notVerifiedBindings: 1 }),
  cert('Build agents', { renewalStartsAt: at(15), notAfter: at(45), totalBindings: 1, bindingIds: ['build-tls'], verifiedBindings: 1 }),
  cert('Identity service', { environment: 'production', caProfile: 'Internal CA', caProfileId: 'ca-internal',
    renewalStartsAt: at(12), notAfter: at(42), renewalProblem: 'clock_offset' }),
  cert('Operations dashboard', { environment: 'production', caProfile: 'Public ACME', renewalStartsAt: at(200), notAfter: at(230), approvalNeededBy: at(200) }),
  cert('Pilot gateway', { state: 'paused', environment: 'production', caProfile: 'Public ACME', paused: true, renewalStartsAt: at(2), notAfter: at(27) }),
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
const customerReports = [
  { id: 'crp_1', revision: 1, customer: 'Example Customer', scope: 'names', domains: ['example.test', 'example.org', 'example.net', 'example.com'],
    language: 'de', timeZone: 'Europe/Vienna', remarks: '', showTargets: false, certificates: 4, partial: 2, teamMissing: false },
  { id: 'crp_2', revision: 3, customer: 'Old Customer', scope: 'team', teamId: 'gone', domains: [], language: 'en', timeZone: 'UTC',
    remarks: '', showTargets: false, certificates: 0, partial: 0, teamMissing: true },
];
const mixedApprovals = [{ id: 'approval-identity', kind: 'standing', certificateId: 'Identity service', state: 'active', expiresAt: at(35) }];

const dev = await startDevServer({ root, outDir, go: 'go' });
let browser;
try {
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
    const fixtureURL = `${dev.info.url}/?fixture=${name}`;
    const answers = {
      health: { status: 'ok', bootstrapRequired: false },
      session: { user: { id: 'operator', name: 'Lab administrator', role: 'admin' }, version: 'test', serverTime, csrfToken: 'fixture' },
      'setup-guide': { finished: listed },
      'console/names': { names: [] }, certificates: { certificates }, deployments: { deployments }, alerts: { alerts },
      consumers: { consumers: listed ? [{ id: 'target', name: 'Example FortiGate', attention: name === 'mixed' ? 'A delivery requires approval.' : '' }, { id: 'mail', name: 'Mail server' }] : [] },
      'ca-profiles': { caProfiles: listed ? [{ name: 'Public ACME' }] : [] },
      'dns-profiles': { dnsProfiles: listed ? [{ name: 'Lab DNS' }] : [] },
      'connection-profiles': { connectionProfiles: listed ? [{ name: 'Gateway' }] : [] },
      'notification-channels': { channels: [] },
      'backup-status': { lastBackup: null },
      'discovery/summary': { total: 0, byFinding: {} },
      'discovery/monitored-endpoints': { endpoints: name === 'mixed' ? monitored : [] },
      'customer-reports': { provider: { revision: 0, name: '' }, reports: name === 'mixed' ? customerReports : [] },
      policy: { backupMaxAgeDays: 7 }, approvals: { approvals }, hosts: { hosts: [] }, jobs: { jobs: [] },
      updates: { hold: { active: false }, installedVersion: 'test' },
    };
    const stub = (unavailable = []) => page.rules(Object.entries(answers).map(([path, body]) => ({
      match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/' + path,
      fulfill: unavailable.includes(path) ? { code: 500, body: { error: 'Fixture unavailable' } } : { body },
    })));
    await stub();
    for (const route of ['overview', 'reports']) {
      await page.goto(fixtureURL + '#' + route);
      await page.wait(`!document.querySelector('#shell').hidden && document.querySelector('#main h1')?.textContent === '${route === 'overview' ? 'Overview' : 'Reports'}'`, route);
      await page.wait(`(() => {
        const badge = document.querySelector('#alert-count');
        return ${alerts.length} ? !badge.hidden && parseInt(badge.textContent, 10) === ${alerts.length} : badge.hidden;
      })()`, 'alert count for ' + name);
      if (name === 'one' && route === 'overview') {
        assert.equal(await page.exists('.status-banner'), false);
        assert.equal(await page.eval('document.querySelectorAll(\'.worklist [data-action="standing-approval"][data-id="gateway"]\').length'), 1);
        assert.match(await page.text('.worklist-row[data-alert=approval-next-step]'), /Next step.*The next renewal is not covered/);
        // Read-back-only bindings are neither verified nor a failed live check: the denominator is what a probe can check.
        assert.match(await page.text('.overview-binding-figure'), /2 of 2 bindings verified live.*2 without live check \(read back only\)/);
        assert.match(await page.text('.overview-certificate-list'), /2 of 2 bindings verified live.*2 without live check \(read back only\)/);
        assert.doesNotMatch(await page.text('.overview-binding-figure'), /2 of 4/);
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
        assert.match(await page.text('.overview-binding-figure'), /3 of 6 bindings verified live.*2 without live check \(read back only\).*1 failed.*1 in progress.*1 not verified/);
        assert.match(await page.text('.worklist'), /Delivery failed: Exchange on Mail server/);
        assert.match(await page.text('.worklist-row[data-alert=approval_due]'), /Warning.*The next renewal is not covered/);
        assert.doesNotMatch(await page.text('.worklist'), /Build agents has no deliveries|Rolled back: Webmail|Example FortiGate needs attention/);
        assert.match(await page.text('.worklist-row[data-alert=approval-next-step]'), /Next step.*Operations dashboard.*The next renewal is not covered/);
        assert.equal(await page.exists('.worklist-row[data-alert=approval-next-step] .status-chip.warning'), false);
        assert.match(await page.text('.worklist'), /CSR ready: File transfer.*Pilot gateway: expiry while paused/s);
        assert.match(await page.text('.overview-certificate-list'), /Upload due/);
        assert.equal(await page.eval('document.querySelector(\'.worklist a[href="#alerts?ca=ca-internal"]\')?.textContent'), 'Open CA profile alert');
      }
      if (name === 'mixed' && route === 'reports') {
        assert.match(await page.text('#report-inventory'), /Certificates 10 .*1 expired.*3 expiring/);
        assert.match(await page.text('#report-renewals'), /Renewal work 4 .*2 due.*2 need approval/);
        assert.match(await page.text('#report-deliveries'), /Delivery endpoints 4 .*1 expiring.*1 unknown.*2 with TLS issues/);
        assert.match(await page.text('#report-monitors'), /Monitored endpoints 4 .*1 expired.*3 unknown/);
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
        assert.match(await page.text('[aria-labelledby=customer-reports]'), /Example Customer.*4 certificates.*2 certificates left out: only some names match.*Old Customer.*Team deleted/);
        assert.equal(await page.eval(`(() => {
          const rows = [...document.querySelectorAll('[aria-labelledby=customer-reports] tbody tr')];
          return rows.map((row) => row.querySelector('[data-action=create-customer-report]').disabled).join();
        })()`), 'false,true', 'a report without its team cannot be created');
        assert.equal(await page.eval("document.querySelectorAll('.report-timeline-chart g > title').length"),
          await page.eval("document.querySelectorAll('.report-timeline-labels span').length"));
      }
      if (name === 'empty' && route === 'reports') {
        assert.match(await page.text('#main'), /No certificates to report/);
        assert.match(await page.text('#main'), /No certificate events in the next 90 days/);
        assert.equal(await page.text('.empty a'), 'Add certificate');
        assert.equal(await page.eval("document.querySelectorAll('.report-downloads a[download]').length"), 4);
      }
      if (name === 'empty' && route === 'overview') assert.match(await page.text('.status-banner'), /Prepare your first delivery/);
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
            assert.ok(await page.eval(`[...document.querySelectorAll('[aria-labelledby=customer-reports] tbody button')]
              .every((b) => !b.getClientRects().length || b.getBoundingClientRect().height < 48)`), 'report actions stay on one line');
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
      await page.goto(fixtureURL + '&gap=deliver#reports');
      await page.wait("document.querySelector('.report-agenda a.report-status-note')", 'delivery approval note');
      assert.equal(await page.text('.report-agenda a.report-status-note'), 'Delivery lacks approval');
      assert.match(await page.eval("document.querySelector('.report-agenda a.report-status-note').ariaLabel"), /^Delivery lacks approval/);
      answers.certificates = { certificates: [{ ...production, state: 'renewal_due', renewalStartsAt: at(-1), approvalNeededBy: at(-1) }] };
      const missing = alert('approval_missing', 'certificate', production.id, 'Approval missing', 'Renewal requires approval.');
      answers.alerts = { alerts: [missing] };
      await stub();
      await page.goto(fixtureURL + '#overview');
      await page.wait("document.querySelector('#main h1')?.textContent === 'Overview'", 'parked renewal');
      assert.match(await page.text('.worklist-row[data-alert=approval_missing]'), /Warning.*The approval deadline was/s);
      assert.match(await page.text('.worklist-wait'), /10 Dec 2026.*10:00 CET/);
      assert.equal(await page.exists('.worklist-row[data-alert=approval-next-step]'), false);
      answers.alerts = { alerts: [missing,
        alert('approval_missing', 'consumer', 'target', 'Approval missing', 'Renewal delivery requires approval.',
          { certificateId: production.id, severity: 'error' }),
      ] };
      await stub();
      await page.eval('Vernimp.app.reload()');
      await page.wait("document.querySelector('.worklist-row[data-alert=approval_missing] .status-chip')?.textContent === 'Error'", 'most severe approval alert');
      assert.equal(await page.eval("document.querySelectorAll('.worklist [data-action=standing-approval]').length"), 1);
      answers.certificates = { certificates: [cert('Lab enrollment', {
        state: 'client_renewed', source: 'csr', paused: true, renewalStartsAt: null, renewalSource: '', notAfter: at(12),
      })] };
      answers.deployments = { deployments: [] };
      answers.alerts = { alerts: [] };
      await stub();
      await page.goto(fixtureURL + '#reports');
      await page.wait("document.querySelector('#main h1')?.textContent === 'Reports'", 'client-renewed certificate report');
      assert.match(await page.text('.report-agenda'), /Lab enrollment.*Expiry.*Renewed by its client/s);
      assert.equal(await page.eval("document.querySelectorAll('.report-event-kind.is-renewal').length"), 0);
      await page.goto(fixtureURL + '#overview');
      await page.wait("document.querySelector('.overview-certificate-list')?.textContent.includes('Lab enrollment')", 'client-renewed certificate overview');
      assert.match(await page.text('.overview-certificate-list'), /Renewed by its client/);
      assert.doesNotMatch(await page.text('#main'), /expiry while paused|Paused/i);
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
        assert.ok((await page.text(`.worklist-row[data-alert-id="${a.id}"]`)).includes(a.message), 'alert retains its details');
        await page.goto(fixtureURL + '#reports');
        await page.wait("document.querySelector('#main h1')?.textContent === 'Reports'", 'back to reports');
      }
      await page.goto(fixtureURL + '#alerts?ca=ca-internal');
      await page.wait("document.activeElement?.dataset.alertObject === 'ca-internal'", 'CA profile alert focused');
      await page.goto(fixtureURL + '#certificates');
      await page.wait("document.querySelector('#main h1')?.textContent === 'Certificates'", 'certificate lifecycle list');
      assert.match(await page.text('#main'), /File transfer.*Upload due.*Pilot gateway.*Paused/s);
      answers.alerts = { alerts: alerts.filter((a) => a.objectId !== 'mail') };
      answers.deployments = { deployments: [{ ...failed, id: 'later-delivery', state: 'succeeded', bindings: [], endpoints: [] }, ...deployments] };
      await stub();
      await page.goto(fixtureURL + '#overview');
      await page.wait("document.querySelector('.worklist')?.textContent.includes('Exchange: 1 binding failed')", 'failed binding remains open work after a later delivery to another binding');
    }
    if (name === 'empty') {
      const reportsAs = async (role, testName) => {
        await checkRequests();
        answers.session.user.role = role;
        await stub();
        page.clear();
        await page.goto(`${dev.info.url}/?fixture=${testName}#reports`);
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
      assert.ok(page.requests.some((r) => r.url.endsWith('/certificates?include=binding_ids')));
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
      await page.goto(dev.info.url + '/?sample#reports');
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
} finally {
  if (browser) await browser.close();
  await dev.stop();
}
