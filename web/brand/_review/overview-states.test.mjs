// The overview in a browser, with invented answers for each state that an installation can be in: that the strip counts
// like the lists behind it, that nothing is wider than the window, and that the keyboard and a screen reader get it all.
// VERNIMP_CHECK_SHOTS=<directory> also takes the pictures, of all states in all widths.
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, extname, join, resolve } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { CONTRAST, OVERFLOW } from './layout-audit.mjs';

const NOW = Date.parse('2026-12-24T09:00:00Z'), HOUR = 36e5, DAY = 24 * HOUR;
const at = (days) => new Date(NOW + days * DAY).toISOString();
const green = { level: 'green', code: 'ok' };
const cert = (name, renews, ends, systems = [], more = {}) => ({ id: name, name, names: [name], environment: 'production', caProfile: 'Example CA', caProfileId: 'ca', state: 'valid', currentVersion: 1, versions: [], notAfter: at(ends), servedNotAfter: systems.length ? at(ends) : null,
  renewalStartsAt: at(renews), lastCheckedAt: at(-4 / 1440), seen: systems.length ? 'right' : '', renewalProblem: '', systems: systems.map((s) => ({ id: s, name: s })), status: systems.length ? green : { level: 'grey', code: 'unused' }, renewal: 'renew', next: { kind: 'renew', at: at(renews) }, actions: {}, ...more });
const system = (name, more = {}) => ({ id: name, name, type: 'Example gateway', via: 'direct', environment: 'production', paused: false, consumers: [], certificates: 1, seen: 'right', status: green, lastCheckedAt: at(-4 / 1440), servedNotAfter: at(80), ...more });
const computer = (name, more = {}) => system(name, { type: 'Windows computer', via: 'agent', hostId: name, agent: { state: 'active', lastSeenAt: at(-20 / 86400), version: '0.1.43' }, ...more });
const incident = (id, level, title, summary, more = {}) => ({ id, level, failed: level === 'red', urgent: false, installation: false, hidden: false, title, summary, cause: { code: 'unknown_' + id, summary, severity: level === 'red' ? 'error' : 'warning', evidence: {} }, nextStep: 'Open it and read what the last check says.', page: 'alerts', pageName: 'alert',
  object: { type: 'system', id: '', name: '' }, certificates: [], systems: [], firstEnd: null, since: at(-1), nextAttemptAt: null, alerts: [{ id: 'al-' + id, condition: id, title, objectType: 'system', objectId: '' }], jobs: [], ...more });
const summary = (total) => ({ total, byFinding: {} });
const done = (name, days, system, renewed = true) => [...renewed ? [{ kind: 'issue' }] : [], { kind: 'deploy', system: { id: system, name: system }, seenAt: at(days) }].map(({ kind, ...more }) => ({ id: name + kind + days, kind, state: 'succeeded', updatedAt: at(days), result: { certificate: { id: name, name }, versionId: name + days, ...more } }));

const certificates = [cert('wildcard.example.test', 9, 89, ['GW01', 'GW02', 'WEB01']), cert('console.example.test', 48, 78, ['VERNIMP console']), cert('wildcard.corp.example.test', 48, 78, ['DC01']), cert('dc01.corp.example.test', 51, 81, ['DC01']), cert('files.corp.example.test', 52, 82, ['NAS01']), cert('packages.corp.example.test', 59, 89, ['PKG01'])];
const systems = [system('GW01'), system('GW02'), computer('WEB01'), system('VERNIMP console', { via: 'this_server' }), computer('DC01'), system('NAS01'), computer('PKG01')];
const jobs = [...done('wildcard.example.test', -0.68, 'GW01'), ...done('files.corp.example.test', -2.2, 'NAS01'), ...done('packages.corp.example.test', -2.27, 'PKG01', false), ...done('dc01.corp.example.test', -4.25, 'DC01')];
const takeOver = incident('discovery_expiring', 'amber', 'printer.example.test ends in 12 days, and nobody here renews it', 'It is in use on printer.example.test:443. VERNIMP can take it over and renew it from then on.', { failed: false, firstEnd: at(12), page: 'discovery/sightings/s-printer.example.test', pageName: 'certificate', alerts: [{ id: 'printer', condition: 'discovery_expiring', title: 'Certificate expires soon', objectType: 'monitored_endpoint', objectId: 'printer' }] });
const base = { certificates, systems, incidents: [], jobs, backup: { lastBackup: { authenticated: true, createdAt: at(-2 / 24) }, ageSeconds: 7200 }, channels: [{ id: 'mail', name: 'Mail', kind: 'smtp' }], rules: [{ id: 'all', name: 'Failures', events: ['failure', 'approval_due'], certificate_ids: [], channel_ids: ['mail'], delivery: 'immediately' }], summary: summary(3) };

const wrong = {
  ...base,
  certificates: [cert('vpn.example.test', 0, -2, ['GW01'], { status: { level: 'red', code: 'ended' }, next: { kind: 'repair', at: null }, trouble: null }), cert('shop.example.test', 20, 45, ['GW02'], { renewal: 'approve', approvalNeededBy: at(20), next: { kind: 'approve', at: at(20), early: true } }),
    cert('mail.example.test', 25, 55, ['WEB01'], { renewal: 'by_hand', renewalSource: 'manual', next: { kind: 'by_hand', at: at(25) } }), cert('old.example.test', 10, 40, ['NAS01'], { paused: true, renewal: 'paused', status: { level: 'grey', code: 'paused' }, next: { kind: 'paused', at: null } }),
    cert('files.example.test', 3, 33, ['NAS01'], { status: { level: 'running', code: 'running' }, next: { kind: 'running', at: null } }), cert('intranet.example.test', 40, 70, ['WEB01'])],
  systems: [system('GW01', { status: { level: 'red', code: 'ended' }, servedNotAfter: at(-2) }), system('GW02', { seen: 'other', status: { level: 'amber', code: 'not_right' } }), computer('WEB01', { agent: { state: 'active', lastSeenAt: at(-0.4), version: '0.1.43' }, seen: 'stale', status: { level: 'grey', code: 'not_seen' }, lastCheckedAt: at(-2) }), system('NAS01', { seen: 'cannot', status: { level: 'grey', code: 'cannot_see' } }), computer('PKG01')],
  incidents: [incident('ended', 'red', 'vpn.example.test has ended', 'Clients no longer trust it.', { id: 'certificate:vpn.example.test:ended', page: 'certificates/vpn.example.test', pageName: 'certificate', certificates: [{ id: 'vpn.example.test', name: 'vpn.example.test', endsAt: at(-2) }], firstEnd: at(-2) }),
    incident('backup_stale', 'red', 'The last backup is too old', 'It is older than the alert rule allows.', { page: 'settings/backup', pageName: 'backup' }),
    incident('not_right', 'amber', 'GW02 serves another certificate', 'The last live check saw it.', { page: 'systems/GW02', pageName: 'system', systems: [{ id: 'GW02', name: 'GW02' }] }),
    incident('host_silent', 'amber', 'WEB01: Agent does not contact VERNIMP', 'Deliveries to it wait.', { page: 'systems/WEB01', pageName: 'computer', systems: [{ id: 'WEB01', name: 'WEB01' }], alerts: [{ id: 'silent', condition: 'host_silent', title: 'Agent does not contact VERNIMP', objectType: 'host', objectId: 'WEB01' }] })],
  backup: { lastBackup: { authenticated: true, createdAt: at(-9) }, ageSeconds: 777600 }, channels: [], rules: [],
  summary: summary(4),
};
const crowd = Array.from({ length: 300 }, (_, i) => cert(`service-${String(i).padStart(3, '0')}.example.test`, 1 + i / 5, 31 + i / 5, ['WEB' + i]));
// 3,000 devices of two profiles beside the servers. 40 of them end soon, 12 have ended, 7 wait for somebody and one is revoked.
const PROFILES = [{ id: 'laptops', name: 'Laptops' }, { id: 'phones', name: 'Phones and tablets' }];
const deviceList = (n) => Array.from({ length: n }, (_, i) => {
  const [deviceState, deviceReason] = i < 40 ? ['ending', 'scep'] : i < 52 ? ['ended', 'intune'] : i < 59 ? ['waiting', 'scep_acme_withheld'] : i === 59 ? ['revoked'] : ['in_order'], phone = i < 40 ? 0 : i % 2;
  return { id: 'device-' + i, name: `device-${String(i).padStart(4, '0')}.example.test`, names: [`device-${String(i).padStart(4, '0')}.example.test`], environment: 'production', caProfile: 'Example CA', serial: (0x5a0000 + i).toString(16), enrollmentProfile: PROFILES[phone], enrollmentProtocol: phone ? 'est' : 'scep',
    issuedAt: at(i % 300 === 299 ? -2 : -40 - i % 300), notAfter: at(deviceState === 'ended' ? -3 : deviceState === 'ending' ? 5 : 60 + i % 300), deviceState, ...deviceReason && { deviceReason }, ...!phone && { intuneReport: 'sent' } };
});
const crowdOfDevices = deviceList(3000), healthy = deviceList(300).slice(60);
const countsOf = (services, devices) => { const states = { in_order: 0, ending: 0, ended: 0, waiting: 0, revoked: 0 }; for (const d of devices) states[d.deviceState]++;
  return { total: services.length + devices.length, services: services.length, devices: devices.length, devicesIssued: devices.filter((d) => Date.parse(d.issuedAt) >= NOW - 7 * DAY).length, deviceStates: states }; };
const together = (state, reason, profile, title) => { const list = crowdOfDevices.filter((d) => d.deviceState === state && d.deviceReason === reason && d.enrollmentProfile.id === profile);
  return incident('x', 'amber', `${list.length} device certificates of ${list[0].enrollmentProfile.name} ${title}`, 'The device did not renew it.', { id: `devices:${profile}:${state}:${reason}`, object: { type: 'scep_profile', id: profile, name: list[0].enrollmentProfile.name }, devices: list.length,
    page: `certificates?list=devices&profile=${profile}&reason=${reason}&state=${state}`, pageName: 'certificates', certificates: list.map((d) => ({ id: d.id, name: d.name, endsAt: d.notAfter, failed: false })), firstEnd: list[0].notAfter }); };
const needing = [together('ended', 'intune', 'phones', 'ended without a renewal'), together('ending', 'scep', 'laptops', 'end soon without a renewal'), together('waiting', 'scep_acme_withheld', 'phones', 'wait')];
const STATES = {
  good: base,
  devices: { ...base, devices: crowdOfDevices, incidents: needing },
  calm: { ...base, devices: healthy },
  // What a team member gets: the protocol, and no word about the profile.
  teamdevices: { ...base, devices: crowdOfDevices.map(({ enrollmentProfile, ...d }) => d) },
  onlydevices: { ...base, certificates: [], systems: [], jobs: [], devices: healthy },
  attention: { ...base, incidents: [takeOver] },
  first: { ...base, certificates: [], systems: [], jobs: [], backup: { lastBackup: null, ageSeconds: null }, channels: [], rules: [], summary: summary(0), guide: { finished: false, fresh: true } },
  found: { ...base, certificates: [], systems: [], jobs: [], summary: summary(2), guide: { finished: false, fresh: true } },
  one: { ...base, certificates: [cert('www.example.test', 30, 60, ['WEB01'])], systems: [system('WEB01')], jobs: done('www.example.test', -1.1, 'WEB01'), summary: summary(0) },
  wrong,
  many: { ...base, certificates: crowd, systems: crowd.map((c, i) => i % 3 ? system('WEB' + i) : computer('WEB' + i)), jobs: crowd.slice(0, 20).flatMap((c, i) => done(c.name, -0.1 - i / 4, 'WEB' + i)), summary: summary(42) },
  viewer: { ...base, incidents: [takeOver], role: 'viewer' },
  team: { ...base, certificates: certificates.slice(3, 5), systems: systems.filter((s) => ['DC01', 'NAS01'].includes(s.name)).map(({ agent, hostId, ...s }) => s), jobs: jobs.filter((j) => /files|dc01/.test(j.id)), role: 'operator', refused: ['backup-status', 'notification-channels', 'notification-rules', 'discovery/summary'] },
  tenant: { ...base, tenant: true },
  silent: { ...base, broken: ['systems', 'discovery/summary', 'backup-status'] },
};

const answersOf = (s) => ({
  health: { status: 'ok', bootstrapRequired: false },
  session: { user: { id: 'usr', name: 'Example person', role: s.role || 'admin', source: 'local' }, version: 'test', serverTime: at(0), csrfToken: 'fixture', ...s.tenant ? { activeTenantId: 'north', tenants: [{ id: 'north', name: 'North' }], platformAdmin: false } : {} },
  certificates: { certificates: [...s.certificates.map((c) => ({ ...c, category: 'services' })), ...(s.devices || []).map((d) => ({ ...cert(d.name, 0, 60), ...d, source: d.enrollmentProtocol, category: 'devices', renewal: 'by_client', next: { kind: 'by_client', at: null } }))], counts: countsOf(s.certificates, s.devices || []) }, systems: { systems: s.systems }, incidents: { incidents: s.incidents, count: s.incidents.length }, 'jobs?finished': { jobs: s.jobs }, 'backup-status': s.backup, 'notification-channels': { channels: s.channels }, 'notification-rules': { rules: s.rules }, 'discovery/summary': s.summary, 'setup-guide': s.guide || { finished: true }, blackouts: { blackouts: [] },
  'console/names': { names: [] }, alerts: { alerts: [] }, jobs: { jobs: [] }, updates: { hold: { active: false }, installedVersion: 'test' }, approvals: { approvals: [] }, requests: { requests: [] }, 'device-requests': { items: [] }, teams: { teams: [] }, 'ca-profiles': { caProfiles: [] }, 'dns-profiles': { dnsProfiles: [] }, 'connection-profiles': { connectionProfiles: [] }, consumers: { consumers: [] }, hosts: { hosts: [] }, adapters: { adapters: [] },
  'discovery/sources': { items: [], scanAllowlist: [] }, 'discovery/sightings': { items: Array.from({ length: s.summary.total }, (_, i) => ({ id: 's' + i, sourceId: 'network_scan', names: [`found-${i}.example.test`], place: `found-${i}.example.test:443`, lastSeen: at(-1), notAfter: at(9), match: { status: 'unmanaged' }, findings: [] })), total: s.summary.total, all: s.summary.total, next: '' },
});

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'static');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.woff2': 'font/woff2' };
// The rule that the server sends with every page. A style in the markup would be refused and reported.
const CSP = readFileSync(new URL('../../../internal/httpapi/middleware.go', import.meta.url), 'utf8').match(/"Content-Security-Policy", "([^"]+)"/)[1];
let state, answers, asked;
const server = createServer((request, response) => {
  const path = decodeURIComponent(request.url.split('?')[0]);
  const send = (code, type, body) => response.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', 'Content-Security-Policy': CSP }).end(body);
  if (path.startsWith('/api/v1/')) {
    if (path.endsWith('/sightings')) asked = new URL(request.url, 'http://x').searchParams;
    const category = new URL(request.url, 'http://x').searchParams.get('category');
    if (path.endsWith('/certificates') && category) {
      const { certificates: all, counts } = answers.certificates;
      return send(200, 'application/json', JSON.stringify({ certificates: category === 'devices' ? [] : all.filter((c) => c.category === category), counts, ...category === 'devices' && { devices: state.devices || [] } }));
    }
    const name = path.slice(8) + (request.url.includes('finished=') ? '?finished' : ''), code = state.refused?.includes(name) ? 403 : state.broken?.includes(name) ? 503 : answers[name] ? 200 : 404;
    return send(code, 'application/json', JSON.stringify(code === 200 ? answers[name] : { error: 'Not in this example' }));
  }
  const file = join(root, path.endsWith('/') ? path + 'index.html' : path);
  if (!file.startsWith(root) || !existsSync(file)) return send(404, 'text/plain', '');
  send(200, TYPES[extname(file)] || 'text/plain', readFileSync(file));
});
await new Promise((ready) => server.listen(0, '127.0.0.1', ready));
const origin = `http://127.0.0.1:${server.address().port}`, shots = process.env.VERNIMP_CHECK_SHOTS;
const browser = await launch({ spki: 'AAAA', shots: shots || join(tmpdir(), 'vernimp-overview') });
const only = process.env.VERNIMP_OVERVIEW_STATE?.split(',');
test('the overview for each state of an installation', async () => {
  const page = await browser.newPage({ width: 1280, height: 900, scheme: 'light' });
  await page.cdp('Emulation.setTimezoneOverride', { timezoneId: 'Europe/Vienna' });
  const show = async (name) => {
    state = STATES[name]; answers = answersOf(state);
    page.clear();
    await page.goto(`${origin}/?state=${name}#overview`);
    await page.wait(`document.querySelector('.overview h1')`, name, 15000);
  };
  const STRIP = `Object.fromEntries([...document.querySelectorAll('.standing li')].map((li) => [li.querySelector('.standing-topic').textContent, { level: li.querySelector('.state').className.match(/is-(\\w+)/)[1], claim: li.querySelector('a, strong').textContent.replace(/^.*?: /, ''), href: li.querySelector('a')?.getAttribute('href') || '' }]))`;
  const seen = {};
  for (const name of Object.keys(STATES).filter((n) => !only || only.includes(n))) {
    await show(name);
    seen[name] = await page.eval(STRIP);
    for (const [width, height] of [[390, 844], [768, 1000], [1280, 900], [1920, 1080], ...shots ? [[2560, 1200]] : []]) {
      await page.size(width, height);
      await page.settle();
      const over = await page.eval(OVERFLOW);
      assert.ok(over.scroll <= 0, `${name} ${width}: ${over.scroll} px wider than the window, ${over.over.join(', ')}`);
      // A date or a word of the time line that is cut off would say something else.
      assert.deepEqual(await page.eval(`[...document.querySelectorAll('.coming-when, .standing li > *')].filter((e) => !e.matches('.state') && e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).display !== 'inline').map((e) => e.textContent)`), [], `${name} ${width}`);
      for (const scheme of shots || width === 1280 ? ['dark', 'light'] : ['light']) {
        await page.scheme(scheme);
        if (width === 1280) assert.deepEqual((await page.eval(CONTRAST)).bad, [], `${name} ${scheme}`);
        if (shots) await page.shot(`state-${name}-${width}-${scheme}`);
      }
    }
    assert.deepEqual(page.problems.filter((p) => !/status of 40[34]|status of 503/.test(p)), [], name);
  }
  if (!only) {
    const levels = (name) => Object.fromEntries(Object.entries(seen[name]).map(([topic, cell]) => [topic, cell.level]));
    assert.deepEqual(levels('good'), { Certificates: 'green', Systems: 'green', Computers: 'green', Safety: 'green' });
    assert.deepEqual(levels('attention'), levels('good'), 'a certificate outside VERNIMP is a row of the list and changes no cell');
    assert.deepEqual(levels('wrong'), { Certificates: 'red', Systems: 'amber', Computers: 'amber', Safety: 'red' });
    assert.deepEqual(levels('silent'), { Certificates: 'green', Systems: 'grey', Safety: 'grey' });
    assert.deepEqual(Object.keys(seen.team), ['Certificates', 'Systems'], 'a team member gets no cell about what is not theirs');
    assert.deepEqual([seen.first, seen.found], [{}, {}], 'no strip of zeros');
    assert.equal(seen.tenant.Safety.claim, 'Failures go to 1 channel');

    // The number of a cell is the number of rows on the page behind it. For the agents it is that of all computers.
    await page.size(1280, 900);
    for (const name of ['good', 'wrong']) for (const topic of ['Certificates', 'Systems', 'Computers']) {
      const { href, claim } = seen[name][topic], numbers = claim.match(/\d+/g), rows = topic === 'Computers' ? numbers.at(-1) : numbers[0];
      await show(name);
      await page.eval(`location.hash = ${JSON.stringify(href)}`);
      await page.wait(`document.querySelectorAll('#main table tbody tr').length === ${rows}`, `${rows} rows behind ${name}, ${topic}, ${href}`, 5000);
    }
    // Every number about devices leads to exactly that many rows, and the two parts add up to the total.
    for (const name of ['devices', 'calm', 'onlydevices']) {
      await show(name);
      const links = await page.eval(`[...document.querySelectorAll('.page-title p a, .standing a, section[aria-labelledby="panel-done"] .feed-lead a, .work-rows a.button, .work-rows a.next')].filter((a) => /^#certificates(\\?|$)/.test(a.getAttribute('href')) && /\\d/.test(a.textContent)).map((a) => [a.getAttribute('href'), Number(a.textContent.match(/\\d+/)[0])])`);
      const { counts } = answers.certificates;
      assert.equal(counts.services + counts.devices, counts.total);
      assert.deepEqual(links.filter(([href]) => href.endsWith('list=all')), [['#certificates?list=all', counts.total]], 'the total stands on the page once');
      const wanted = { devices: 9, calm: 4, onlydevices: 3 }[name];
      assert.ok(links.length >= wanted, `${name}: ${JSON.stringify(links)}`);
      for (const [href, n] of links) {
        await page.eval(`location.hash = ${JSON.stringify(href)}`);
        await page.wait(`(document.querySelector('#main .inventory-controls [role=status]')?.textContent.match(/(\\d+) (matching|in total)|of (\\d+)$/) || []).some((x) => x === '${n}') && location.hash.startsWith(${JSON.stringify(href.split('&')[0])})`, `${n} rows behind ${name}, ${href}`, 8000);
      }
    }
    assert.deepEqual(levels('devices'), { 'Servers and services': 'green', 'Clients and devices': 'amber', Systems: 'green', Computers: 'green', Safety: 'green' }, 'a phone never colours the servers');
    assert.equal(seen.devices['Clients and devices'].claim, '2940 of 3000 are in order');
    assert.deepEqual([seen.onlydevices['Clients and devices'].claim, seen.onlydevices['Servers and services']], ['All 240 are issued and valid', undefined]);

    // So is the number in the last line, on the first page too.
    for (const [name, rows] of [['good', 3], ['found', 2]]) {
      await show(name);
      assert.match(await page.eval(`document.querySelector('.overview > :last-child').textContent.replace(/\\s+/g, ' ')`), new RegExp(`Good to know ?${rows} certificates found outside VERNIMP`), name);
      await page.click('.overview > :last-child a');
      await page.wait(`document.querySelectorAll('#main table tbody tr').length === ${rows}`, `${rows} rows behind the last line of ${name}`, 5000);
      assert.equal(asked.get('match'), 'outside');
    }

    // By keyboard: every cell is one stop, in order, with the topic in its name, and Enter opens its page.
    await show('good');
    const stops = [];
    await page.eval(`document.querySelector('#main h1').tabIndex = -1, document.querySelector('#main h1').focus()`);
    for (let i = 0; i < 5; i++) { await page.key('Tab', 9); stops.push(await page.eval(`document.activeElement.textContent.replace(/\\s+/g, ' ').trim()`)); }
    assert.deepEqual(stops.slice(1).map((words) => words.split(':')[0]), ['Certificates', 'Systems', 'Computers', 'Safety'], stops.join(' | '));
    assert.equal(await page.eval(`getComputedStyle(document.activeElement.closest('li')).outlineStyle`), 'solid', 'the focus is visible');
    const tree = (await page.cdp('Accessibility.getFullAXTree')).nodes.filter((n) => !n.ignored).map((n) => [n.role?.value, n.name?.value]);
    for (const [role, name] of [['link', 'Certificates: All 6 are valid and seen live'], ['link', 'Systems: All 7 are checked and right'], ['link', 'Computers: All 3 report in'], ['heading', 'Coming up'], ['link', 'wildcard.example.test']])
      assert.ok(tree.some(([r, n]) => r === role && n === name), `${role} "${name}"`);
    assert.ok(tree.some(([, n]) => n === 'would end 23 Mar 2027'), 'every row says in words what the drawing shows');
    assert.equal(tree.some(([, n]) => n === 'Jan'), false, 'the drawing itself is not read out');
    await page.key('Enter', 13, '\r');
    await page.wait(`location.hash === '#settings/backup'`, 'the page behind the last cell', 5000);
  }
});

test('the lists of certificates with many, few and only devices', async () => {
  const page = await browser.newPage({ width: 1280, height: 900, scheme: 'light' });
  await page.cdp('Emulation.setTimezoneOverride', { timezoneId: 'Europe/Vienna' });
  const open = async (name, hash) => {
    state = STATES[name]; answers = answersOf(state);
    page.clear();
    await page.goto(`${origin}/?list=${name}${hash.length}${hash}`);
    await page.wait(`document.querySelector('#main h1')?.textContent === 'Certificates' && document.querySelector('#main .certificate-list, #main .empty')`, name + hash, 15000);
  };
  const tabs = () => page.eval(`[...document.querySelectorAll('.section-tabs a')].map((a) => a.textContent.replace(/\\s+/g, ' ').trim() + (a.ariaCurrent === 'page' ? '*' : ''))`);
  const shown = () => page.eval(`document.querySelector('#main .inventory-controls [role=status]')?.textContent`);
  const heads = () => page.eval(`[...document.querySelectorAll('#main .certificate-list thead th')].map((h) => (h.querySelector('button')?.firstChild || h).textContent).filter(Boolean)`);
  const views = [['devices', '#certificates'], ['devices', '#certificates?list=devices'], ['devices', '#certificates?list=all'], ['onlydevices', '#certificates'], ['good', '#certificates']];
  for (const [name, hash] of views) {
    await open(name, hash);
    for (const [width, height] of [[390, 844], [1280, 900], [1920, 1080]]) {
      await page.size(width, height);
      await page.settle();
      const over = await page.eval(OVERFLOW);
      assert.ok(over.scroll <= 0, `${name} ${hash} ${width}: ${over.scroll} px wider than the window, ${over.over.join(', ')}`);
      for (const scheme of shots || width === 1280 ? ['dark', 'light'] : ['light']) {
        await page.scheme(scheme);
        if (width === 1280) assert.deepEqual((await page.eval(CONTRAST)).bad, [], `${name} ${hash} ${scheme}`);
        if (shots) await page.shot(`list-${name}-${hash.split('=')[1] || 'services'}-${width}-${scheme}`);
      }
    }
    assert.deepEqual(page.problems.filter((p) => !/status of 40[34]|status of 503/.test(p)), [], name + hash);
  }
  await page.size(1280, 900);
  await open('good', '#certificates');
  assert.deepEqual([await tabs(), await shown()], [[], '6 in total'], 'without a device there are no tabs');
  await open('devices', '#certificates');
  assert.deepEqual([await tabs(), await shown()], [['Servers and services 6*', 'Clients and devices 3000'], '6 in total']);
  // An old bookmark that searched for a device finds the way to it.
  await open('devices', '#certificates?q=device-0007');
  assert.match(await page.text('#certificate-rows'), /Nothing matches/);
  await page.click('#certificate-elsewhere a');
  await page.wait(`document.querySelectorAll('#every-certificate-rows tbody tr').length === 1`, 'the device in the complete inventory', 8000);
  assert.match(await page.text('#every-certificate-rows'), /device-0007[^]*Clients and devices[^]*SCEP profile Laptops[^]*Ends soon/);
  assert.deepEqual(await tabs(), ['Servers and services 6', 'Clients and devices 3000']);
  await open('devices', '#certificates?list=devices');
  assert.deepEqual([await tabs(), await shown()], [['Servers and services 6', 'Clients and devices 3000*'], '50 of 3000']);
  assert.deepEqual(await heads(), ['Certificate', 'Profile', 'Protocol', 'Issued', 'Until', 'State', 'Intune'], 'no column for a system that no device has');
  // What needs a person comes first, and the choices add up to all.
  assert.match(await page.text('#device-certificate-rows tbody tr'), /Ended/);
  const parts = await page.eval(`[...document.querySelectorAll('#device-certificate-scope button')].map((b) => Number(b.lastElementChild.textContent))`);
  assert.equal(parts[0], parts.slice(1).reduce((a, b) => a + b, 0));
  // The row about devices leads a team member to the protocol, because the list names no profile.
  const wanted = STATES.teamdevices.devices.filter((d) => d.enrollmentProtocol === 'scep' && d.deviceState === 'ended' && d.deviceReason === 'intune').length;
  assert.ok(wanted > 1);
  await open('teamdevices', '#certificates?list=devices&protocol=scep&reason=intune&state=ended');
  assert.equal(await shown(), `${wanted} matching, 3000 in total`);
});

after(async () => {
  await browser.close();
  server.close();
});
