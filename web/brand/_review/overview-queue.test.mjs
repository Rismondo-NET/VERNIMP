// The overview: one heading, one list of causes, one button for each. Every number on the page can be checked against
// the rows below it. The browser parts (keyboard, focus, widths) run in console-ux.test.mjs and reporting.test.mjs.
process.env.TZ = 'Europe/Vienna';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const NOW = Date.parse('2026-12-13T10:00:00Z');
const DAY = 864e5;

function overviewConsole(role = 'admin', { sample = false, answers = {}, platform = false, now = NOW } = {}) {
  const calls = [];
  const V = {
    views: {}, current: { data: {}, name: 'overview' },
    api: { isSample: () => sample, keyed: () => ({}), call: async (name) => { calls.push(name); const answer = answers[name] ?? 503; if (typeof answer === 'number') throw Object.assign(new Error(name), { status: answer }); return answer; } },
    systems: {}, actions: { register: () => {} }, app: { session: { user: { id: 'usr', role } }, reload: () => {} },
    settingsTitle: () => '', confirm: { note: () => '' }, discovery: { summary: async () => null },
  };
  const storage = new Map();
  const localStorage = { getItem: (k) => storage.get(k) ?? null, setItem: (k, v) => storage.set(k, String(v)) };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test' }, URL, URLSearchParams, Intl, localStorage });
  for (const script of ['ui', 'tables', 'model', 'pieces', 'parts', 'causes', 'causes/generic', 'approvals', 'views-installation', 'views-overview', 'sample'])
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
  V.ui.clock.now = () => now;
  V.api.ApiError = class extends Error {};
  if (platform) V.ui.canManageTenants = () => true;
  return { V, storage, calls };
}

const iso = (ms) => new Date(ms).toISOString();
const certificate = (id, fields = {}) => ({ id, name: id + '.example.test', environment: 'staging', caProfileId: 'ca', state: 'valid', currentVersion: 1, notAfter: '2027-03-01T00:00:00Z',
  seen: 'right', servedNotAfter: '2027-03-01T00:00:00Z', lastCheckedAt: '2026-12-13T09:00:00Z', renewalProblem: '', systems: [{ id: 's-' + id, name: 'System ' + id }], status: { level: 'green', code: 'ok' }, renewal: 'renew', next: { kind: 'renew', at: '2027-01-30T00:00:00Z' }, ...fields });
const incident = (id, fields = {}) => ({ id, level: 'red', failed: true, urgent: false, title: 'Something failed', summary: 'It failed.', cause: { code: 'unknown_' + id, summary: 'It failed.', severity: 'error', evidence: {} }, nextStep: 'Open the system and look.',
  page: 'consumers/x', pageName: 'system', object: { type: 'consumer', id: 'x', name: 'Gateway X' }, certificates: [], systems: [{ id: 'x', name: 'Gateway X' }], hidden: false, installation: false, firstEnd: null, since: null, nextAttemptAt: null, alerts: [{ id: 'al-' + id, condition: 'deploy_failed' }], jobs: [], ...fields });
const data = (fields = {}) => ({ certificates: [certificate('fine')], incidents: [], count: (fields.incidents || []).filter((i) => !i.hidden).length, jobs: [], silent: [], notificationChannels: [{ id: 'mail', name: 'Mail' }], ...fields });
const draw = (fields, { role = 'admin', ...options } = {}) => overviewConsole(role, options).V.views.overview.render(data(fields)).text;
const text = (markup) => markup.replace(/^ is-\w+">/, '').replace(/<[^>]+>/g, ' ').replace(/\u00a0/g, ' ').replace(/\s+/g, ' ').replace(/ ([.,])/g, '$1').trim();
const rows = (page) => page.split('<li class="work-row').slice(1).map((row) => row.split('</li>')[0]);
// The page is named like its menu entry. Its first panel says what needs somebody, and until when.
const answer = (page) => page.match(/<h2 id="panel-needs-attention"[^>]*>([^]*?)<\/h2>([^]*?)<\/div>/) || page.match(/<h1>([^]*?)<\/h1>([^]*?)<\/div>/);
const heading = (page) => text(answer(page)[1]);
const under = (page) => text(answer(page)[2]);
const card = (page, id) => page.match(new RegExp(`<section [^>]*aria-labelledby="${id}"[^]*?</section>`))?.[0] || '';
const primaries = (page) => page.match(/<(?:a|button)[^>]*class="[^"]*\bprimary\b[^"]*"[^>]*>[^<]*/g) || [];

test('the number in the heading is that of the server, and the rows are all there', () => {
  for (const n of [0, 1, 2, 9, 19]) {
    const incidents = Array.from({ length: n }, (_, i) => incident('i' + i));
    const page = draw({ incidents });
    assert.equal(rows(page).length, n);
    assert.equal(heading(page), n ? `${n} ${n === 1 ? 'thing needs' : 'things need'} you` : 'Nothing needs you');
    assert.equal((page.match(/<h1>/g) || []).length, 1);
    // More than ten are folded behind one line, which says how many.
    assert.equal(/<summary>11 more<\/summary>/.test(page), n === 19);
  }
  // The bell reads the same number. The page never counts again.
  assert.equal(heading(draw({ incidents: [incident('a')], count: 7 })), '7 things need you');
});

test('the rows are those of the server, in its order', () => {
  const dated = incident('certificate:ended:ended', { title: 'ended.example.test has ended', page: 'certificates/ended', pageName: 'certificate', object: { type: 'certificate', id: 'ended', name: 'ended.example.test' }, alerts: [],
    cause: { code: 'certificate_ended', summary: 'Clients no longer trust it.', severity: 'error', evidence: {} }, certificates: [{ id: 'ended', name: 'ended.example.test', endsAt: '2026-12-10T10:00:00Z' }], firstEnd: '2026-12-10T10:00:00Z' });
  const requests = incident('requests', { level: 'amber', failed: false, title: '2 requests wait for a decision', summary: 'Nothing is issued before somebody decides.', cause: { code: 'requests_waiting', summary: 'Nothing is issued before somebody decides.', severity: 'warning', evidence: {} },
    page: 'requests', pageName: 'requests', object: { type: 'system', id: '', name: '' }, systems: [], alerts: [] });
  const page = draw({ certificates: [certificate('ended'), certificate('clock', { renewal: 'on_hold' }), certificate('fine')], incidents: [incident('urgent'), dated, requests, incident('hidden', { hidden: true })] });
  assert.deepEqual(rows(page).map((row) => row.match(/data-detail="([^"]+)"/)?.[1]), ['urgent', 'certificate:ended:ended', 'requests', 'hidden']);
  assert.match(text(rows(page)[1]), /^ended\.example\.test has ended Clients no longer trust it\. It ended on 10 Dec 2026\..*Open certificate$/);
  assert.match(text(rows(page)[2]), /^2 requests wait for a decision Nothing is issued before somebody decides\..*Open requests$/);
  assert.equal(heading(page), '3 things need you');
  assert.match(page, /<summary>1 hidden by you<\/summary>/);
  assert.match(text(card(page, 'panel-renews')), /^1 of 3 renews by itself .*The other 2: 1 in the list above, 1 on hold/);
});

test('a page never says that nothing is wrong while a source it may read is silent', async () => {
  const answers = { certificates: { certificates: [certificate('a')] }, incidents: { incidents: [], count: 0 }, finishedJobs: { jobs: [] }, notificationChannels: { channels: [{}] },
    backupStatus: { lastBackup: { authenticated: true, createdAt: iso(NOW) } }, installationChannels: { channels: [{}] }, installationBackup: { lastCopyAt: iso(NOW) } };
  const open = async (changed, options) => { const { V } = overviewConsole('admin', { answers: { ...answers, ...changed }, platform: true, ...options }); return V.views.overview.render(await V.views.overview.load()).text; };
  assert.equal(heading(await open({})), 'Nothing needs you');
  for (const name of Object.keys(answers).slice(2)) {
    const page = await open({ [name]: 503 });
    assert.equal(heading(page), '1 check did not answer', name);
    assert.match(under(page), /^Not read: [a-z ,]+\. What did answer needs nobody\.$/, name);
    // A source that says it is not for this person has answered.
    assert.equal(heading(await open({ [name]: 403 })), 'Nothing needs you', name);
  }
  let page = await open({ backupStatus: 503, installationBackup: 503, notificationChannels: 503 });
  assert.equal(heading(page), '3 checks did not answer');
  assert.match(under(page), /backup copies, notification channels, the backup/);
  page = await open({ backupStatus: 503, incidents: { incidents: [incident('a')], count: 1 } });
  assert.equal(heading(page), '1 thing needs you, 1 check did not answer');
  page = await open({ backupStatus: 503, certificates: { certificates: [] }, setupGuide: { steps: [] } });
  assert.equal(heading(page), '1 check did not answer');
});

test('a restore comes before everything, and nothing renews by itself until it is reviewed', () => {
  const restored = incident('alert:r', { level: 'amber', failed: false, urgent: true, title: 'Restore quarantine', object: { type: 'system', id: 'restore', name: 'Restore' }, systems: [], page: 'settings/backup', pageName: 'backup', alerts: [{ id: 'r', condition: 'restored' }] });
  const held = (id) => certificate(id, { renewal: 'on_hold' });
  let page = draw({ incidents: [restored], certificates: [held('a'), held('b')] });
  const said = text(card(page, 'panel-renews'));
  assert.match(said, /^None of 2 renews by itself .*2 on hold\./);
  assert.doesNotMatch(said, /2027/, 'no date is promised');
  page = draw({ incidents: [restored], certificates: [] });
  assert.equal(heading(page), '1 thing needs you');
  assert.ok(page.indexOf('Restore quarantine') < page.indexOf('class="ways"'), 'the restore comes before the ways to begin');
});

test('expired certificates outside VERNIMP are one quiet row, and only if there are some', () => {
  const note = (discovery) => draw({ discovery });
  let page = note({ total: 12, byFinding: { discovery_expired: 7 }, expiredInUse: 3 });
  assert.match(text(card(page, 'panel-note')), /3 certificates outside VERNIMP have expired and are still in use/);
  assert.match(card(page, 'panel-note'), /href="#discovery\?match=expired"/);
  assert.equal(heading(page), 'Nothing needs you', 'it is no matter of VERNIMP');
  assert.equal(rows(page).length, 0);
  assert.match(text(card(note({ total: 1, byFinding: {}, expiredInUse: 1 }), 'panel-note')), /1 certificate outside VERNIMP has expired and is still in use/);
  // Replaced ones have expired too. Discovery may be off, or not for this person.
  for (const discovery of [{ total: 12, byFinding: { discovery_expired: 7 }, expiredInUse: 0 }, { total: 0, byFinding: {}, expiredInUse: 0 }, null]) assert.doesNotMatch(note(discovery), /expired/);
});

test('the renewal figures add up for every inventory, and each reason has a name and a link', () => {
  const kinds = ['renew', 'approve', 'by_client', 'by_hand', 'paused', 'none', 'on_hold', 'something_new'];
  for (const total of [0, 1, 2, 60, 500]) for (let shift = 0; shift < kinds.length; shift++) {
    const certificates = Array.from({ length: total }, (_, i) => {
      // What runs now says nothing about the rule: every third one is being delivered.
      return certificate('c' + i, { renewal: kinds[(i * i + shift) % kinds.length], next: i % 3 ? { kind: 'renew', at: '2027-01-30T00:00:00Z' } : { kind: 'running', at: null } });
    });
    const inRow = certificates.slice(0, Math.floor(total / 7)).map((c) => ({ id: c.id, name: c.name, endsAt: c.notAfter, failed: false }));
    const page = draw({ certificates, incidents: inRow.length ? [incident('many', { certificates: inRow })] : [] });
    if (!total) { assert.equal(card(page, 'panel-renews'), ''); continue; }
    const said = card(page, 'panel-renews'), head = text(said.match(/<h2[^]*?<\/h2>/)[0]);
    const itself = head === 'It renews by itself' ? 1 : /^All (\d+) renew by themselves$/.test(head) ? Number(head.match(/\d+/)[0]) : head === 'It does not renew by itself' ? 0 : Number(head.match(/^(\d+|None) of/)[1].replace('None', 0));
    const lead = said.match(/<p class="feed-lead">([^]*?)<\/p>/)?.[1] || '';
    const parts = itself === total ? [] : text(lead).replace(/^The other (one|\d+): /, '').replace(/ \(the first by [^)]*\)/g, '').replace(/\.$/, '').split(', ');
    const sum = parts.reduce((n, part) => n + Number(part.match(/^\d+/)[0]), 0);
    assert.equal(itself + sum, total, `${total}/${shift}: ${head} ${text(lead)}`);
    if (/The other \d+/.test(text(lead))) assert.equal(Number(text(lead).match(/The other (\d+)/)[1]), sum);
    assert.equal((lead.match(/href="#certificates\?state=[a-z_]+"/g) || []).length, parts.filter((part) => !part.includes('in the list above')).length);
  }
});

test('days are calendar days of the reader, in the row, the heading and the fold', () => {
  // 23:30 in Vienna: 40 minutes later is tomorrow, 24 hours and 40 minutes later is in 2 days.
  const late = Date.parse('2026-12-13T22:30:00Z');
  for (const [end, inWords, left] of [['2026-12-13T22:50:00Z', 'today', 'Ends today'], ['2026-12-13T23:10:00Z', 'tomorrow', 'Ends tomorrow'], ['2026-12-14T23:10:00Z', 'in 2 days', '2 days left'],
    ['2026-12-13T08:00:00Z', 'today', 'Ended today'], ['2026-12-12T22:59:00Z', 'yesterday', 'Ended yesterday'], ['2026-12-10T22:30:00Z', '3 days ago', 'Ended 3 days ago']]) {
    const page = draw({ incidents: Array.from({ length: 11 }, (_, i) => incident('i' + i, { firstEnd: end, certificates: [{ id: 'c', name: 'c.example.test', endsAt: end }] })) }, { now: late });
    assert.match(under(page), new RegExp(`, ${inWords}\\.$`), end);
    assert.match(rows(page)[0], new RegExp(`<p class="work-left">${left.replace(/^\d+/, '<strong>$&</strong>')}</p>`), end);
    assert.match(page, new RegExp(`<summary>3 more, the next one (ends|ended) ${inWords}</summary>`), end);
  }
  // The week with only 167 hours still has seven days.
  const { V } = overviewConsole('admin', { now: Date.parse('2027-03-25T12:00:00Z') });
  assert.equal(V.ui.inDays('2027-04-01T11:00:00Z'), 'in 7 days');
});

test('a cause that no page can help with says what to do and leads to its alert', () => {
  const next = 'Free space on the server or enlarge the volume.';
  const disk = incident('disk', { failed: false, title: 'Server disk space is low', page: 'alerts', pageName: 'alert', nextStep: next, object: { type: 'system', id: 'storage', name: 'Server storage' }, systems: [],
    cause: { code: 'disk_space', summary: 'The server is running out of disk space.', severity: 'error', evidence: { detail: 'The volume has 800 MiB free.' } } });
  const [first, second] = rows(draw({ incidents: [disk, incident('approval', { id: 'certificate:shop:approval', certificates: [{ id: 'shop', name: 'shop.example.test', endsAt: null }] })] }));
  assert.match(first, /^ is-red/);
  assert.match(first, /<div class="work-act"><a class="button " href="#alerts\?alert=al-disk">Open alert/);
  assert.ok(first.split('<div class="work-more">')[0].includes(next));
  assert.equal(first.split(next).length, 2, 'the step is said once');
  assert.equal(first.split('#alerts?alert=').length, 2, 'the alert is linked once');
  assert.match(first, /800 MiB free/);
  // What can be repaired here is the main thing, not the first row.
  assert.match(second, /class="primary" data-action="standing-approval"/);
});

test('a failure says when VERNIMP tries again', () => {
  assert.match(text(rows(draw({ incidents: [incident('a', { nextAttemptAt: '2026-12-14T02:00:00Z' })] }))[0]), /VERNIMP tries again on 14 Dec 2026, 03:00 CET\./);
});

test('there is one main button: the first repair, else the first page, else securing a system', () => {
  const approval = incident('certificate:shop:approval', { failed: false, page: 'certificates/shop', pageName: 'certificate', certificates: [{ id: 'shop', name: 'shop.example.test', endsAt: null }], systems: [] });
  let page = draw({ incidents: [incident('a', { firstEnd: '2026-12-20T10:00:00Z' }), approval] });
  assert.equal(primaries(page).length, 1);
  assert.match(primaries(page)[0], /data-action="standing-approval" data-id="shop">Approve renewal…/);
  // An order that waits already asks its own question: its page has the button for it.
  page = draw({ incidents: [{ ...approval, jobs: [{ id: 'order', kind: 'issue' }] }] });
  assert.match(page, /class="button primary" href="#jobs\/order">Open order/);
  assert.doesNotMatch(page, /standing-approval/);
  page = draw({ incidents: [incident('a')] });
  assert.match(primaries(page).join(), /^<a class="button primary" href="#systems\/x">Open system$/);
  page = draw({});
  assert.match(primaries(page).join(), /^<a class="button primary" href="#secure">Add a certificate…$/);
  // Somebody who may only read has pages, no repairs, and nothing to secure.
  for (const role of ['viewer', 'operator']) {
    page = draw({ incidents: [approval] }, { role });
    assert.doesNotMatch(page, /data-action|href="#secure"/, role);
    assert.match(page, /href="#certificates\/shop">Open certificate/, role);
  }
  assert.doesNotMatch(draw({ incidents: [approval] }, { sample: true }), /data-action=/);
  // Who may only read is not told to act, by the words or by a main button.
  page = draw({ incidents: [approval] }, { role: 'viewer' });
  assert.equal(heading(page), '1 thing needs attention');
  assert.equal(primaries(page).length, 0);
  assert.equal(heading(draw({}, { role: 'viewer' })), 'Nothing needs attention');
});

test('an approval is asked for until the server says it is there, and nobody guesses that', () => {
  const approval = incident('certificate:shop:approval', { failed: false, level: 'amber', page: 'certificates/shop', pageName: 'certificate', object: { type: 'certificate', id: 'shop', name: 'shop.example.test' },
    certificates: [{ id: 'shop', name: 'shop.example.test', endsAt: null }], systems: [] });
  const { V } = overviewConsole();
  for (const [name, fields] of [['due', { approvalNeededBy: '2026-12-20T00:00:00Z', approvalGap: 'renew' }], ['overdue', { approvalNeededBy: '2026-12-01T00:00:00Z', approvalGap: 'renew' }], ['paused', { paused: true, renewal: 'paused' }], ['no word about it', {}]]) {
    const given = data({ certificates: [certificate('shop', fields)], incidents: [approval] });
    const page = V.views.overview.render(given).text;
    assert.match(rows(page)[0], /data-action="standing-approval"/, name);
    assert.doesNotMatch(page, /is approved/, name);
    assert.equal(V.views.overview.busy(given), false, name + ': no fast reading');
    if (name === 'due') assert.match(text(rows(page)[0]), /Its renewal needs an approval by 20 Dec 2026\./);
    if (name === 'overdue') assert.match(text(rows(page)[0]), /Its renewal needed an approval by 1 Dec 2026\./);
  }
});

test('no row links a page twice, whatever its address is called', () => {
  const one = [{ id: 'c1', name: 'c1.example.test', endsAt: null }];
  for (const [page, extra] of [['consumers/x', {}], ['consumers/connections/p', {}], ['hosts/h', {}], ['certificates/c1', {}], ['settings/dns', { systems: [] }], ['deployments/d', {}]]) {
    const [row] = rows(draw({ incidents: [incident('a', { page, certificates: one, ...extra })] }));
    const links = [...row.matchAll(/href="([^"]+)"/g)].map((m) => m[1]);
    assert.equal(new Set(links).size, links.length, page + ': ' + links);
    assert.equal(links.filter((href) => /^#(consumers|hosts|systems)/.test(href)).length, extra.systems ? 0 : 1, page + ': ' + links);
  }
});

test('the repair dialog takes over as soon as it is there, and only for those who may repair', () => {
  const broken = incident('credential', { cause: { code: 'credential_rejected', summary: 'Rejected.', severity: 'error', evidence: {} } });
  for (const [role, repairs] of [['admin', true], ['viewer', false]]) {
    const { V } = overviewConsole(role);
    V.repairDialog = { open() {} };
    V.repair = { step: (c, object) => c.code === 'credential_rejected' && object.id === 'x' ? { label: 'Replace credential…' } : null };
    const page = V.views.overview.render(data({ incidents: [broken, incident('other')] })).text;
    assert.equal(/<button type="button" class="primary" data-action="open-repair" data-incident="credential" data-name="Gateway X">Replace credential…/.test(page), repairs, role);
    assert.match(rows(page).at(-1), /Open system/);
  }
});

test('what is good to know and needs nobody stands at the end, and is not counted', () => {
  const foot = (fields, options) => text(draw(fields, options).match(/<ul class="feed is-note">[^]*?<\/ul>/)?.[0] || '');
  const backup = { lastBackup: null };
  assert.equal(heading(draw({ backup, notificationChannels: [], installation: { channels: [] } })), 'Nothing needs you');
  assert.equal(foot({ backup, notificationChannels: [], installation: { channels: [] } }),
    'Alerts about the server appear only in this console. Add a channel Alerts appear only in this console. Add a channel');
  assert.equal(foot({ notificationChannels: [] }, { role: 'viewer' }), 'Alerts appear only in this console');
  assert.equal(foot({ notificationChannels: null, backup: null }), '');
  assert.match(foot({ backup: { lastBackup: { authenticated: true, createdAt: iso(NOW) } } }), /^Last verified backup 13 Dec 2026, 11:00 CET.*Alerts go to 1 channel$/);
  assert.doesNotMatch(draw({}), /server-about|development/, 'the version stands in the menu');
});

test('alerts about the installation are marked and offer no repair of this tenant', () => {
  const alert = (id, page, more) => incident('installation:' + id, { installation: true, failed: false, title: 'Title ' + id, summary: 'Summary ' + id, nextStep: 'Step ' + id, page, pageName: page === 'alerts' ? 'alert' : 'tenants', systems: [],
    cause: { code: 'credential_rejected', summary: 'Summary ' + id, severity: 'error', evidence: { detail: 'Message ' + id } }, object: { type: 'tenant', id: 'x', name: 'North' }, alerts: [{ id }], ...more });
  const { V } = overviewConsole('admin');
  V.repairDialog = { open() {} };
  V.repair = { step: () => ({ label: 'Replace credential…' }) };
  const page = V.views.overview.render(data({ incidents: [alert('files', 'alerts'), alert('closed', 'settings/tenants')] })).text;
  const [files, closed] = rows(page);
  for (const row of [files, closed]) assert.match(row, />Installation<[^]*This is about the whole installation/);
  assert.match(text(files), /^North: Title files Installation Summary files\. Step files .*Message files.*Open alert$/);
  assert.match(closed, /href="#settings\/tenants">Open tenants/);
  assert.doesNotMatch(page, /open-repair/);
});

const job = (id, at, more = {}, result = {}) => ({ id: id + at, kind: 'deploy', state: 'succeeded', updatedAt: at, ...more, result: { certificate: { id, name: id + '.example.test' }, versionId: id + '-2', system: { id: 's', name: 'Gateway' }, seenAt: at, ...result } });
const doneRows = (jobs) => [...card(draw({ jobs }), 'panel-done').matchAll(/<li>[^]*?<\/li>/g)].map(([row]) => text(row));

test('what was done says when in short, with the full date behind it', () => {
  const jobs = [job('a', '2026-12-13T04:22:00Z'), job('b', '2026-12-12T21:10:00Z', {}, { seenAt: null }), job('a', '2026-12-13T04:20:00Z', { kind: 'issue' }, { system: undefined, seenAt: undefined })];
  const done = card(draw({ jobs }), 'panel-done');
  assert.match(done, /<time datetime="2026-12-13T04:22:00Z" title="13 Dec 2026, 05:22 CET">05:22<\/time>/);
  assert.match(done, /title="12 Dec 2026, 22:10 CET">yesterday, 22:10<\/time>/);
  assert.deepEqual(doneRows(jobs).map((row) => row.replace(/ [\d:]+$/, '')), ['a.example.test was renewed and delivered to Gateway, seen live', 'b.example.test was delivered to Gateway yesterday,']);
  assert.match(card(draw({ jobs: undefined }), 'panel-done'), /could not be read/);
  assert.match(text(card(draw({ jobs: [] }), 'panel-done')), /No renewal or delivery finished by itself\./);
});

test('one sentence is about one version, and says only what was recorded for it', () => {
  const at = '2026-12-13T04:22:00Z', before = '2026-12-13T04:00:00Z';
  // The old version was delivered and seen, the new one was only issued.
  assert.deepEqual(doneRows([job('a', at, { kind: 'issue' }, { system: undefined, seenAt: undefined }), job('a', before, {}, { versionId: 'a-1' })]),
    ['a.example.test was renewed 05:22', 'a.example.test was delivered to Gateway, seen live 05:00']);
  // Without a version nothing is joined.
  assert.equal(doneRows([job('a', at, { kind: 'issue' }, { versionId: undefined }), job('a', before, {}, { versionId: undefined })]).length, 2);
  // A delivery whose system is gone was still a delivery.
  assert.deepEqual(doneRows([job('a', at, {}, { system: undefined })]), ['a.example.test was delivered, seen live 05:22']);
  assert.deepEqual(doneRows([job('a', at), job('a', before, {}, { system: { id: 't', name: 'Other' }, seenAt: null })]), ['a.example.test was delivered to 2 systems 05:22']);
});

test('what runs now is what comes next, not something done', () => {
  const page = draw({ certificates: [certificate('a', { renewal: 'by_hand', next: { kind: 'running', at: null } }), certificate('b')] });
  assert.match(text(card(page, 'panel-renews')), /^1 of 2 renews by itself .*1 renewed by hand\. Now a\.example\.test in progress 30 Jan 2027 b\.example\.test/);
  assert.doesNotMatch(card(page, 'panel-done'), /a\.example/);
});

test('a quiet page says what was seen, and never claims more', () => {
  // One that lives for days is always near its end. It is served as expected all the same.
  assert.match(under(draw({ certificates: [certificate('a', { status: { level: 'red', code: 'ends_soon' } })] })), /^The one certificate is served as expected/);
  assert.match(under(draw({})), /^The one certificate is served as expected, last seen live 13 Dec 2026/);
  assert.match(under(draw({ certificates: [certificate('a'), certificate('b', { seen: 'stale', status: { level: 'grey', code: 'not_seen' } })] })), /^1 of 2 certificates are served as expected/);
  assert.match(under(draw({ certificates: [certificate('b', { seen: 'stale', status: { level: 'grey', code: 'not_seen' } })] })), /No certificate is confirmed live right now/);
  // It was seen, and is no longer confirmed.
  assert.doesNotMatch(under(draw({ certificates: [certificate('p', { status: { level: 'grey', code: 'paused' } })] })), /yet/);
});

test('an empty console offers the ways to begin, by role and by the state of the setup', () => {
  const links = (fields, options) => [...draw({ certificates: [], ...fields }, options).matchAll(/<li><a href="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(links({}), ['#secure', '#discovery']);
  assert.deepEqual(links({ guide: { fresh: true, finished: false } }), ['#settings/setup', '#secure', '#discovery']);
  for (const guide of [{ fresh: false, finished: false }, { fresh: true, finished: true }]) assert.deepEqual(links({ guide }), ['#secure', '#discovery']);
  assert.deepEqual(links({}, { role: 'viewer' }), []);
});

test('the page reads the installation only for its administrators, and leaves counting to the server', async () => {
  const answers = { certificates: { certificates: [certificate('a'), certificate('old', { archived: true })] }, incidents: { incidents: [], count: 0 }, finishedJobs: { jobs: [] }, notificationChannels: { channels: [{}] } };
  const own = overviewConsole('admin', { answers });
  const loaded = await own.V.views.overview.load();
  assert.equal(loaded.certificates.length, 1, 'an archived certificate is not managed any more');
  assert.deepEqual([...own.calls].sort(), ['backupStatus', 'certificates', 'finishedJobs', 'incidents', 'notificationChannels']);
  // Without the certificates or the incidents there is no answer to give.
  for (const name of ['certificates', 'incidents']) await assert.rejects(overviewConsole('admin', { answers: { ...answers, [name]: undefined } }).V.views.overview.load(), { status: 503 });
});

/** refresh() of the shell with a view whose reads are answered by hand. */
function shellRefresh() {
  const source = readFileSync(new URL('../../static/app.js', import.meta.url), 'utf8').replaceAll('\r\n', '\n');
  const reads = [], drawn = [], stale = [];
  const view = { load: () => new Promise((resolve, reject) => reads.push({ resolve, reject })), render: () => '' };
  const current = { name: 'page', token: 1, params: [], data: { n: 0 }, json: '{"n":0}', drawnAt: 0 };
  const ctx = vm.createContext({ current, views: { page: view }, app: { mode: 'live' }, clock: { now: () => ctx.now }, now: Date.parse('2026-12-13T10:00:00Z'), V: { tables: { menuOpen: () => false, asked: () => 0 }, ui: { rowMenuOpen: () => false, inTenant: () => false } }, $: () => ({ open: false }),
    typing: () => false, waitingForSignIn: () => false, setStale: (on) => stale.push(on), alertCount: async () => {}, draw: () => { drawn.push(current.data); current.drawnAt = ctx.now; }, chrome: () => {}, heldDrawer: () => false, updateBanner: async () => {}, showUpdateStatus: () => {} });
  vm.runInContext('let updateRequest = 0;' + source.match(/( {2}\/\*\* [^\n]*\n)? {2}const outdated = [^]*?;\n/)?.[0] + source.match(/ {2}async function refresh\([^]*?\n {2}}\n/)[0] + ';globalThis.refresh = refresh;', ctx);
  current.drawnAt = ctx.now;
  return { ctx, current, reads, drawn, stale };
}

test('an older answer never replaces a newer one, on any page', async () => {
  for (const [older, newer] of [['answers', 'answers'], ['fails', 'answers'], ['answers', 'fails']]) for (const order of ['older last', 'newer last']) {
    const { ctx, current, reads, stale } = shellRefresh();
    const poll = ctx.refresh(), asked = ctx.refresh({ force: true });
    assert.equal(reads.length, 2);
    const end = (read, how, n) => how === 'answers' ? read.resolve({ n }) : read.reject(new Error('no answer'));
    const steps = [() => end(reads[0], older, 1), () => end(reads[1], newer, 2)];
    for (const step of order === 'older last' ? steps.reverse() : steps) { step(); await new Promise(setImmediate); }
    await Promise.all([poll, asked]);
    assert.equal(current.data.n, newer === 'answers' ? 2 : 0, `${older}, ${newer}, ${order}`);
    assert.equal(stale.at(-1), newer === 'fails', `${older}, ${newer}, ${order}`);
  }
});

test('the same data is drawn again when a day begins or a date in it passes', async () => {
  const { ctx, current, reads, drawn } = shellRefresh();
  const again = async (now, data) => { ctx.now = Date.parse(now); const read = ctx.refresh(); reads.at(-1).resolve(data); await read; return drawn.length; };
  const same = { n: 0, endsAt: '2026-12-13T12:00:00Z' };
  Object.assign(current, { data: same, json: JSON.stringify(same) });
  assert.equal(await again('2026-12-13T11:59:30Z', same), 0);
  assert.equal(await again('2026-12-13T12:00:00Z', same), 1, 'the certificate has just ended');
  assert.equal(await again('2026-12-13T12:00:30Z', same), 1);
  assert.equal(await again('2026-12-13T22:59:59Z', same), 1);
  assert.equal(await again('2026-12-13T23:00:10Z', same), 2, 'in Vienna a day has begun');
});

test('the links from the overview and the filter of the certificates use the same words', () => {
  const page = draw({ certificates: ['approve', 'by_client', 'by_hand', 'paused', 'none', 'on_hold', 'renew'].map((renewal) => certificate(renewal, { renewal })) });
  const asked = [...page.matchAll(/#certificates\?state=([a-z_]+)/g)].map(([, word]) => word);
  assert.deepEqual([...asked].sort(), ['approve', 'by_client', 'by_hand', 'none', 'on_hold', 'paused']);
  // "Paused" is one of the groups that the list offers itself, for the same certificates.
  const list = readFileSync(new URL('../../static/views-certificates.js', import.meta.url), 'utf8');
  const rules = list.match(/const RULES = \{([^\n]*)\};/)[1];
  for (const word of asked) assert.ok(word === 'paused' ? /\['paused', 'Paused', isPaused\]/.test(list) : rules.includes(`${word}: '`), word);
  assert.match(list, /RULES\[wanted\] \? c\.renewal === wanted/);
});

test('the sample shows its one failure once and adds up', () => {
  const { V } = overviewConsole('admin', { sample: true });
  const { handler } = V.sample(NOW);
  const page = V.views.overview.render(data({ certificates: handler('certificates').certificates, ...handler('incidents'), jobs: handler('finishedJobs').jobs, notificationChannels: [], backup: handler('backupStatus') })).text;
  assert.equal(rows(page).filter((row) => row.includes('vpn.example.test')).length, 1);
  assert.match(text(rows(page)[1]), /^portal\.example\.test is not issued yet Its first certificate is missing\. .*Open certificate$/);
  assert.match(text(rows(page)[0]), /^vpn\.example\.test was not delivered to VPN gateway/);
  assert.match(text(card(page, 'panel-renews')), /^1 of 4 renews by itself .*The other 3: 1 in the list above, 1 after an approval, 1 without a planned renewal/);
  assert.match(text(card(page, 'panel-done')), /fw\.example\.test was delivered to Edge firewall, seen live/);
});

const crowd = (n, fields = {}) => incident('crowd', { id: 'computers:silent:1', level: 'amber', failed: false, title: `${n} computers do not contact VERNIMP`,
  summary: 'They stopped at about the same time. No other computer has contact either, so the cause is probably at this server or in front of it.',
  cause: { code: 'computers_silent', summary: 'They stopped at about the same time. No other computer has contact either, so the cause is probably at this server or in front of it.', severity: 'warning', evidence: {} },
  nextStep: 'Open Settings, Server settings and check the address and port for agents.', page: 'settings/server/listeners?setting=worker_listen', pageName: 'server settings',
  object: { type: 'system', id: 'computers', name: '' }, since: '2026-12-13T09:40:00Z', systems: Array.from({ length: n }, (_, k) => ({ id: 'c' + k, name: `web-${k}.example.test` })),
  alerts: Array.from({ length: n }, (_, k) => ({ id: 'silent-' + k, condition: 'host_silent', title: 'Agent does not contact VERNIMP', objectType: 'worker_host', objectId: 'c' + k })), ...fields });

test('computers that went silent together are one row with their number, the time, the likely cause and the way there', () => {
  const page = draw({ incidents: [crowd(300)] }), list = rows(page);
  assert.equal(list.length, 1);
  const said = text(list[0]);
  assert.match(said, /300 computers do not contact VERNIMP/);
  assert.match(said, /probably at this server or in front of it\. No contact since 13 Dec 2026, 10:40/);
  assert.match(list[0], /href="#settings\/server\/listeners\?setting=worker_listen">Open server settings/);
  assert.match(list[0], /href="#systems\?show=agents&(amp;)?state=Silent">290 more</);
  assert.equal(said.match(/web-\d+\.example\.test/g).length, 10);
});

test('the alerts page shows the same row once, and every alert of it leads there', async () => {
  const incidents = [crowd(300)];
  const alerts = [...incidents[0].alerts.map((a) => ({ ...a, state: 'open', severity: 'error', objectName: `web-${a.objectId.slice(1)}.example.test`, openedAt: '2026-12-13T09:45:00Z', updatedAt: '2026-12-13T09:45:00Z', message: 'No contact.', occurrences: 1 })),
    { id: 'old', state: 'open', severity: 'error', condition: 'host_silent', title: 'Agent does not contact VERNIMP', objectType: 'worker_host', objectId: 'old', objectName: 'old.example.test', openedAt: '2026-11-01T09:45:00Z', updatedAt: '2026-11-01T09:45:00Z', message: 'No contact.', occurrences: 1 }];
  const { V, calls } = overviewConsole('admin', { answers: { incidents: { incidents, count: 1 }, certificates: { certificates: [] }, deployments: { deployments: [] }, jobs: { jobs: [] }, hosts: { hosts: [] }, connectionProfiles: { connectionProfiles: [] }, backupStatus: { lastBackup: null } } });
  let read = alerts;
  V.readAlerts = async () => ({ alerts: read });
  const page = V.views.alerts.render(await V.views.alerts.load()).text;
  assert.equal(rows(page).length, 2);
  assert.equal(page.match(/300 computers do not contact VERNIMP/g).length, 1);
  assert.match(page, /old\.example\.test/);
  assert.match(page, /data-alert-id="silent-0"/);
  // Three are three rows, and the page then asks for nothing more.
  calls.length = 0;
  read = alerts.slice(0, 3);
  assert.equal(rows(V.views.alerts.render(await V.views.alerts.load()).text).length, 3);
  assert.ok(!calls.includes('incidents'));
});
