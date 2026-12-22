// The Overview as one actionable queue: the summary, the work list and each certificate's status are read
// from one list, failures come first, an expiring standing approval is never shown as merely scheduled,
// and the page's own actions follow the signed-in role. Layout in a browser runs in console-ux.test.mjs.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const NOW = Date.parse('2026-12-13T10:00:00Z');

function overviewConsole(role = 'admin', { sample = false } = {}) {
  const V = {
    views: {}, current: { data: {}, name: 'overview' },
    api: { isSample: () => sample, keyed: () => ({}) },
    actions: { register: () => {} }, app: { session: { user: { role } }, reload: () => {} },
    settingsTitle: () => '', confirm: { note: () => '' },
  };
  const storage = new Map();
  const localStorage = { getItem: (k) => storage.get(k) ?? null, setItem: (k, v) => storage.set(k, String(v)) };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test' }, URL, URLSearchParams, Intl, localStorage });
  for (const script of ['ui', 'tables', 'model', 'pieces', 'causes', 'causes/generic', 'approvals', 'views-certs', 'views-overview', 'sample'])
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  V.ui.clock.now = () => NOW;
  V.api.ApiError = class extends Error {};
  return { V, storage };
}

const base = { caProfiles: [], dnsProfiles: [], connectionProfiles: [], consumers: [], deployments: [], alerts: [], jobs: [], approvals: [], hosts: [] };
const certificate = (id, fields = {}) => ({ id, name: id + '.example.test', names: [id + '.example.test'], environment: 'staging', caProfile: 'CA', caProfileId: 'ca',
  state: 'valid', currentVersion: 1, notAfter: '2027-03-01T00:00:00Z', renewalSource: 'fraction', renewalStartsAt: '2027-01-30T00:00:00Z',
  dnsProfiles: [], totalBindings: 1, verifiedBindings: 1, bindingIds: ['binding-' + id], ...fields });
const render = (role, fields) => overviewConsole(role).V.views.overview.render({ ...base, ...fields }).text;
const queueOf = (page) => page.match(/<section [^>]*aria-labelledby="panel-needs-attention"[^]*?<\/section>/)?.[0] || '';
const rowsOf = (page) => queueOf(page).split('<li class="worklist-row').slice(1);

test('the expiry tile and certificate row agree even just before the day changes', () => {
  for (const [left, expected] of [[28 * 86400 - 1, '27 days'], [5400, '1 h 30 min'], [30, 'less than a minute']]) {
    const notAfter = new Date(NOW + left * 1000).toISOString();
    const page = render('admin', { certificates: [certificate('soon', { notAfter })] });
    const tile = page.split('Next expiry</span>')[1].split('</a>')[0];
    assert.ok(tile.includes('>' + expected + '</strong>'), tile);
    assert.ok(page.includes('>in ' + expected + '</time>'), expected);
  }
});

test('the sample raises the delivery alert as the server does and lists the failed delivery once', () => {
  const { V } = overviewConsole('admin', { sample: true });
  const { handler } = V.sample(NOW);
  const { alerts } = handler('alerts');
  const certificates = handler('reportCertificates').certificates;
  // The server keys a consumer's delivery alert by certificate: deploy_failed:<certificate id>.
  for (const a of alerts.filter((x) => String(x.condition).startsWith('deploy_failed:'))) {
    assert.equal(a.objectType, 'consumer');
    assert.ok(certificates.some((c) => c.id === a.condition.slice('deploy_failed:'.length)), a.condition);
  }
  const data = { ...base, certificates, alerts, consumers: handler('consumers').consumers, deployments: handler('deployments').deployments,
    jobs: handler('jobs').jobs, approvals: handler('approvals').approvals, notificationChannels: [], backup: handler('backupStatus') };
  const page = V.views.overview.render(data).text;
  const vpn = rowsOf(page).filter((row) => /Delivery (?:failed|stopped)|VPN gateway/.test(row));
  assert.equal(vpn.length, 1, 'one row for the failed VPN delivery');
  assert.equal(rowsOf(page).filter((row) => /vpn\.example\.test/.test(row)).length, 2, 'the failure and the due renewal, nothing else');
  assert.match(vpn[0], /^ is-error/);
  assert.match(vpn[0], /Delivery failed: vpn\.example\.test on VPN gateway/);
  assert.equal(rowsOf(page)[0], vpn[0], 'the failure leads the queue');
  // The fingerprints of the failure are behind the disclosure, not in the row.
  assert.doesNotMatch(vpn[0].split('<details')[0], /fingerprint/);
});

test('the header has one primary action and no second way into Requests', () => {
  const certificates = [certificate('site')];
  const { V } = overviewConsole('admin');
  const admin = V.views.overview.render({ ...base, certificates, guide: { finished: true } }).text;
  const header = admin.slice(0, admin.indexOf('</div>\n    </div>'));
  assert.match(header, /<a class="button primary" href="#certificates\/new">New certificate<\/a>/);
  assert.doesNotMatch(admin, /href="#requests"/);
  for (const role of ['viewer', 'operator']) {
    const page = render(role, { certificates });
    assert.doesNotMatch(page, /href="#certificates\/new"|href="#requests"/, role);
  }
  // An unfinished guide does not override completed delivery setup.
  const guided = V.views.overview.render({ ...base, certificates, guide: { finished: false } }).text;
  assert.doesNotMatch(guided, /data-continue-setup|Continue setup/);
  assert.match(guided, /class="button primary" href="#certificates\/new"/);
  assert.equal((guided.slice(0, guided.indexOf('status-heading')).match(/button primary/g) || []).length, 1);
  // While the setup banner shows, its button is the primary action and the header keeps New certificate as a plain button.
  const setup = render('admin', { certificates: [certificate('site', { verifiedBindings: 0 })] });
  assert.match(setup, /<a class="button " href="#certificates\/new">New certificate<\/a>/);
  assert.match(setup, /status-banner is-setup[^]*class="button primary" href="#settings\/ca">Add a certificate authority/);
  assert.equal((setup.match(/button primary/g) || []).length, 1);
});

test('Overview separates guide visits from first delivery and keeps operational alerts visible', () => {
  const guide = { fresh: true, finished: false, step: 'review', steps: { sources: 'saved' } };
  const page = render('admin', { guide, certificates: [] });
  assert.match(page, /class="button primary" href="#settings\/ca">Add a certificate authority/);
  assert.match(page, /aria-current="step"[^]*Start<span class="visually-hidden"> · Add a certificate authority/);
  assert.equal((page.match(/aria-current="step"/g) || []).length, 1);
  assert.match(page, /class="button" href="#settings\/setup" data-continue-setup/);
  for (const change of [{ finished: true }, { fresh: false }]) {
    const changed = render('admin', { guide: { ...guide, ...change }, certificates: [] });
    assert.doesNotMatch(changed, /data-continue-setup/);
    assert.match(changed, /Prepare your first delivery/);
  }
  const certificates = [certificate('site', { verifiedBindings: 0, unprobedBindings: 1 })];
  const dispatch = { id: 'delivery', certificateId: 'site', consumerId: 'server', state: 'succeeded', mode: 'deploy',
    versionNumber: 1, bindings: [{ bindingId: 'binding-site', verifiable: false, state: 'bound' }], stage: 'bound' };
  const established = render('admin', { guide, certificates, deployments: [dispatch],
    alerts: [{ id: 'backup', objectType: 'system', objectId: 'backup', state: 'open', condition: 'backup_stale', severity: 'warning' }] });
  assert.doesNotMatch(established, /data-continue-setup|overview-setup|Continue setup/);
  assert.match(established, /no live check/);
  assert.match(queueOf(established), /href="#settings\/backup">Open backup/);
  for (const change of [{ state: 'failed' }, { mode: 'import' }]) {
    assert.match(render('admin', { guide, certificates, deployments: [{ ...dispatch, ...change }] }), /overview-setup/);
  }
});

test('an expiring standing approval is named and reviewable, never shown as a scheduled renewal', () => {
  const certificates = [certificate('shop', { environment: 'production' })];
  const approvals = [{ id: 'grant', kind: 'standing', state: 'active', certificateId: 'shop', actions: ['renew', 'deliver'], bindingIds: [],
    createdAt: '2026-11-01T00:00:00Z', expiresAt: '2026-12-18T10:00:00Z' }];
  const admin = render('admin', { certificates, approvals });
  const [row] = rowsOf(admin);
  assert.match(row, /shop\.example\.test: standing approval expires soon/);
  assert.match(row, /Expires <time datetime="2026-12-18T10:00:00Z"[^>]*>in 5 days<\/time><small>18 Dec 2026/);
  assert.match(row, /<button type="button" class="primary" data-action="standing-approval" data-id="shop">Review standing approval…<\/button>/);
  assert.match(row, /<a class="overview-link" href="#certificates\/shop">Open certificate<\/a>/);
  assert.doesNotMatch(admin, /Scheduled|renewal starts/i);
  assert.match(admin, /0 of 1 certificate ready for unattended renewal · 1 needs action/);
  assert.doesNotMatch(admin, /Next unattended renewal/, 'a certificate with open work is not the next unattended renewal');
  assert.match(admin, /data-label="Status"><a class="overview-status is-warning" href="#certificates\/shop" aria-label="Standing approval expires soon for shop.example.test">[^]*Standing approval expires soon/);
  const viewer = rowsOf(render('viewer', { certificates, approvals }))[0];
  assert.doesNotMatch(viewer, /data-action=/);
  assert.match(viewer, /<a class="button" href="#certificates\/shop">Open certificate<\/a>/);
});

test('dates are labelled and relative with the exact time beside them, and overdue ones say so', () => {
  const page = render('admin', { certificates: [
    certificate('gone', { state: 'expired', notAfter: '2026-12-10T10:00:00Z' }),
    certificate('late', { state: 'renewal_due', renewalStartsAt: '2026-12-09T10:00:00Z', notAfter: '2027-01-09T10:00:00Z' }),
    certificate('fine'),
  ] });
  const list = page.match(/<div class="overview-certificate-list">[^]*?<\/table>/)[0];
  const row = (name) => list.slice(list.indexOf(`<strong>${name}.example.test</strong>`)).split('</tr>')[0];
  assert.match(row('gone'), /overview-date is-overdue">Expired <time datetime="2026-12-10T10:00:00Z" title="2026-12-10 10:00:00 UTC"[^>]*>3 days ago<\/time><small>10 Dec 2026/);
  assert.match(row('late'), /overview-date">Window opened <time datetime="2026-12-09T10:00:00Z"[^>]*>4 days ago/);
  assert.match(row('fine'), /overview-date">Expires <time datetime="2027-03-01T00:00:00Z"[^>]*>in 77 days<\/time>/);
  assert.match(row('fine'), /overview-date">Starts <time datetime="2027-01-30T00:00:00Z"[^>]*>in 47 days/);
  // The expired certificate leads both the queue and the inventory, as an error.
  assert.match(rowsOf(page)[0], /^ is-error[^]*gone\.example\.test expired/);
  assert.ok(list.indexOf('gone.example.test') < list.indexOf('late.example.test') && list.indexOf('late.example.test') < list.indexOf('fine.example.test'));
  assert.match(page, /1 error/);
  assert.match(page, /Next unattended renewal: <a href="#certificates\/fine">fine\.example\.test<\/a>, <span class="overview-date"><time[^>]*>in 47 days<\/time> <span class="overview-date-exact">\(30 Jan 2027/);
});

test('a window opening is not a missed deadline and skipped alerts cannot suppress a revoked certificate', () => {
  const page = render('admin', { certificates: [
    certificate('new', { state: 'renewal_due', renewalStartsAt: '2026-12-13T09:00:00Z' }),
    certificate('old', { state: 'revoked' }),
  ], jobs: [{ id: 'j', kind: 'issue', subjectType: 'certificate', subjectId: 'new', state: 'running' }],
  alerts: [{ objectType: 'certificate', objectId: 'old', condition: 'approval_due', state: 'open' }] });
  assert.match(page, /Window opened/);
  assert.match(page, /Order in progress/);
  assert.doesNotMatch(page, /is-overdue/);
  assert.match(queueOf(page), /old.example.test revoked/);
});

test('a single-use approval for a running order accounts for the certificate without promising future coverage', () => {
  const page = render('admin', {
    certificates: [certificate('once', { totalBindings: 0, verifiedBindings: 0, approvalNeededBy: '2026-12-13T10:00:00Z' })],
    jobs: [{ id: 'renew', kind: 'issue', subjectType: 'certificate', subjectId: 'once', approvalId: 'approval', state: 'running' }],
    approvals: [{ id: 'approval', kind: 'single_use', action: 'renew', state: 'used', usedBy: 'renew' }],
  });
  assert.match(page, /0 of 1 certificate ready for unattended renewal · 1 approved once/);
  assert.doesNotMatch(page, /Next unattended renewal/);
});

test('missing order data cannot make an automatic renewal look ready', () => {
  const page = render('admin', { certificates: [certificate('site'), certificate('manual', { renewalSource: 'manual' })], jobsUnavailable: true });
  assert.match(page, /0 of 2 certificates ready[^.]*1 with manual signing · 1 awaiting verification/);
  assert.doesNotMatch(page, /Next unattended renewal/);
});

test('backup and notifications share one shape, and a missing channel is signalled until dismissed', () => {
  const certificates = [certificate('site')];
  const card = (page, heading) => page.match(new RegExp(`<section [^>]*aria-labelledby="panel-${heading}"[^]*?</section>`))?.[0] || '';
  const { V, storage } = overviewConsole('admin');
  const draw = (fields) => V.views.overview.render({ ...base, certificates, ...fields }).text;
  const none = draw({ notificationChannels: [], backup: { lastBackup: null } });
  assert.match(card(none, 'notifications'), /status-chip warning">No channel[^]*Alerts appear only in this console[^]*Add notification channel[^]*data-action="skip-notifications"/);
  assert.match(card(none, 'backup'), /status-chip warning">No backup[^]*No verified backup recorded[^]*href="#settings\/backup"/);
  storage.set('vernimp-notification-setup', 'later');
  const dismissed = card(draw({ notificationChannels: [] }), 'notifications');
  assert.match(dismissed, /status-chip neutral">No channel/);
  assert.doesNotMatch(dismissed, /skip-notifications/);
  const channels = [{ id: 'mail', name: 'Mail' }, { id: 'chat', name: 'Chat' }];
  assert.match(card(draw({ notificationChannels: channels }), 'notifications'), /status-chip success">Active[^]*Alerts go to 2 channels/);
  const failing = { id: 'n', state: 'open', severity: 'warning', objectType: 'notification_channel', objectId: 'chat', condition: 'notification_failed', title: 'Notification failed' };
  assert.match(card(draw({ notificationChannels: channels, alerts: [failing] }), 'notifications'), /status-chip warning">Check channel[^]*1 of 2 channels cannot deliver alerts/);
  const verified = draw({ backup: { lastBackup: { authenticated: true, createdAt: '2026-12-12T10:00:00Z' } } });
  assert.match(card(verified, 'backup'), /status-chip success">Verified[^]*Last verified backup <span class="overview-date"><time datetime="2026-12-12T10:00:00Z"[^>]*>24 h 0 min ago<\/time><small>12 Dec 2026/);
  const uncertain = draw({ backup: { lastBackup: { authenticated: true, createdAt: '2026-12-12T10:00:00Z' }, manualBackup: { state: 'ready', lastResult: { outcome: 'unconfirmed' } } } });
  assert.match(card(uncertain, 'backup'), /status-chip warning">Unconfirmed[^]*last manual backup[^]*href="#settings\/backup"/);
  assert.doesNotMatch(card(uncertain, 'backup'), /Verified/);
  assert.match(card(draw({ backup: { lastBackup: { authenticated: false, createdAt: '2026-12-12T10:00:00Z' } } }), 'backup'), /status-chip warning">Unverified[^]*Last recorded backup/);
  // A viewer cannot read the channels and is not shown a card about them.
  assert.equal(card(render('viewer', { certificates }), 'notifications'), '');
});

test('alerts about a delivery, a CA profile or a restore mark the certificates they hold up', () => {
  const certificates = [certificate('site'), certificate('other', { caProfileId: 'other-ca' })];
  const deployments = [{ id: 'dep', certificateId: 'site', consumerId: 'gw', certificateName: 'site.example.test', consumerName: 'Gateway', state: 'succeeded' }];
  const alertOf = (fields) => ({ id: fields.objectType, state: 'open', severity: 'warning', title: 'Check this', openedAt: '2026-12-13T09:00:00Z', ...fields });
  const status = (page, name) => page.slice(page.indexOf(`<strong>${name}.example.test</strong>`)).split('</tr>')[0].match(/data-label="Status">([^]*?)<\/td>/)[1];
  const delivery = render('admin', { certificates, deployments, alerts: [alertOf({ objectType: 'deployment', objectId: 'dep', condition: 'read_back_unknown' })] });
  assert.match(status(delivery, 'site'), /overview-status is-warning" href="#deployments\/dep"[^]*Check this/);
  assert.match(status(delivery, 'other'), /Valid/);
  const ca = render('admin', { certificates, alerts: [alertOf({ objectType: 'ca_profile', objectId: 'other-ca', condition: 'eab_rejected' })] });
  assert.match(status(ca, 'other'), /Check this/);
  assert.match(status(ca, 'site'), /Valid/);
  assert.match(ca, /1 of 2 certificates ready for unattended renewal · 1 needs action/);
  const restore = render('admin', { certificates, alerts: [alertOf({ objectType: 'system', objectId: 'system', condition: 'restored', title: 'Restored from backup' })] });
  for (const name of ['site', 'other']) assert.match(status(restore, name), /Restored from backup/);
  assert.match(restore, /0 of 2 certificates ready for unattended renewal · 2 need action/);
  // One item, however many certificates it holds up: the count is the length of the list.
  assert.match(restore, /<h2 id="status-heading">1 item needs attention<\/h2>/);
});
