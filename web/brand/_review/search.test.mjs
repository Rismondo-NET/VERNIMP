// Search (Ctrl+K) in a browser: groups with a count, every result within reach, where a result leads, the keyboard,
// and what happens to answers that are late, superseded or missing. Last, the three states of the alerts drawer.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

const at = '2026-12-11T09:00:00Z';

test('search', () => runConsoleWalk('search', async ({ page, dev, capture, phase }) => {
  const fingerprint = '1a2b3c4d' + '5e'.repeat(28);
  const version = (number, notAfter) => ({ id: `ver_${number}`, number, issuedAt: '2026-09-01T08:00:00Z', notAfter, fingerprint: number === 1 ? fingerprint : String(number).repeat(64), serial: `0${number}` });
  const cert = { id: 'cert_portal', name: 'Customer portal', names: ['portal.example.test'], environment: 'lab', state: 'valid',
    versions: [4, 3, 2, 1].map((n) => version(n, '2027-02-20T08:00:00Z')), currentVersion: 4, notAfter: '2027-02-20T08:00:00Z', actions: {}, destinations: [],
    dnsProfiles: [], caProfile: 'Public CA', caProfileId: 'ca', keyPolicy: 'ecdsa-p256', totalBindings: 0, renewalSource: 'none' };
  const old = { ...cert, id: 'cert_old', name: 'Old portal', archived: true, paused: true, versions: [version(1, '2026-11-20T08:00:00Z')], currentVersion: 1 };
  const session = { user: { id: 'u', name: 'Administrator', role: 'admin', source: 'local' }, version: 'test', serverTime: at, confirmationRules: {} };
  const everything = ['certificate', 'consumer', 'service', 'monitored_endpoint', 'host', 'connection', 'request', 'job', 'alert', 'approval', 'ca_profile', 'dns_profile', 'team', 'notification_channel'];
  const bulk = (from, to) => Array.from({ length: to - from }, (_, i) => ({ id: `cert_${from + i}`, name: `portal ${String(from + i).padStart(3, '0')}.example.test`, detail: 'Public CA', environment: 'staging' }));
  const portal = [
    { kind: 'certificate', total: 120, results: [{ id: 'cert_portal', name: 'Customer portal', detail: 'portal.example.test', environment: 'lab' },
      { id: 'cert_old', name: 'Old portal', detail: 'portal-old.example.test', environment: 'lab', archived: true }, ...bulk(2, 5)] },
    { kind: 'service', total: 1, results: [{ id: 'bnd_1', name: 'portal.example.test:443', detail: 'Edge gateway · Customer portal', environment: 'production', consumerId: 'cns_1', certificateId: 'cert_portal' }] },
    { kind: 'host', total: 1, results: [{ id: 'host_1', name: 'PORTAL01 <img src=x>', detail: '192.0.2.10', environment: 'lab', state: 'active' }] },
    { kind: 'request', total: 1, results: [{ id: 'req_1', name: 'portal-new.example.test', detail: 'Sam Carter', environment: 'lab', state: 'submitted', type: 'new_certificate' }] },
    { kind: 'job', total: 1, results: [{ id: 'job_1', name: 'Customer portal', state: 'needs_attention', type: 'deploy' }] },
    { kind: 'alert', total: 1, results: [{ id: 'alr_1', name: 'Delivery to portal failed', detail: 'Edge gateway', state: 'error', type: 'needs_attention', objectType: 'deployment', objectId: 'dep_1' }] },
    { kind: 'approval', total: 2, results: [{ id: 'apr_1', name: 'Customer portal', state: 'active', type: 'force_renew', certificateId: 'cert_portal' }, { id: 'apr_2', name: 'Customer portal', type: 'standing', certificateId: 'cert_portal' }] },
    { kind: 'ca_profile', total: 2, results: [{ id: 'ca_1', name: 'Portal CA', environment: 'lab', type: 'acme' }, { id: 'ca_2', name: 'Portal issuing CA', environment: 'lab', type: 'vernimp' }] },
    { kind: 'dns_profile', total: 1, results: [{ id: 'dns_1', name: 'Portal DNS', detail: 'portal.example.test', type: 'cloudflare' }] },
    { kind: 'team', total: 1, results: [{ id: 'team_1', name: 'Portal team' }] },
    { kind: 'notification_channel', total: 1, results: [{ id: 'chn_1', name: 'Portal mail', type: 'smtp' }] }];
  const asked = [];
  let broken = null;
  let searched = everything;
  const search = {
    match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/search' && asked.push(Object.fromEntries(new URL(url).searchParams)) > 0,
    get fulfill() {
      const { q, kind, offset } = asked.at(-1);
      if (broken) return broken;
      const found = (groups) => ({ body: { searched, groups } });
      if (kind) return found([{ kind, total: 120, results: bulk(Number(offset), Math.min(Number(offset) + 50, 120)) }]);
      if (q === 'portal') return found(portal);
      if (q.toLowerCase().replaceAll(':', '').startsWith('1a2b3c4d')) return found([{ kind: 'certificate', total: 1,
        results: [{ id: 'cert_portal', name: 'Customer portal', detail: 'portal.example.test', environment: 'lab', version: { id: 'ver_1', number: 1, matched: 'fingerprint' } }] }]);
      if (q === '0abc') return found([{ kind: 'certificate', total: 1,
        results: [{ id: 'cert_old', name: 'Old portal', detail: 'portal-old.example.test', environment: 'lab', archived: true, version: { id: 'ver_1', number: 1, matched: 'serial' } }] }]);
      return found([]);
    },
  };
  const answers = { health: { status: 'ok', bootstrapRequired: false }, session, 'console/names': { names: [] }, 'setup-guide': { finished: true },
    updates: { hold: { active: false }, installedVersion: 'test' }, adapters: { adapters: [] }, 'team-access': { teams: [] }, approvals: { approvals: [] }, users: { users: [] },
    alerts: { alerts: [] }, jobs: { jobs: [] }, 'ca-profiles': { caProfiles: [] }, 'connection-profiles': { connectionProfiles: [] }, 'dns-profiles': { dnsProfiles: [] },
    hosts: { hosts: [] }, consumers: { consumers: [] }, deployments: { deployments: [] }, certificates: { certificates: [cert, old] },
    'certificates/cert_portal': cert, 'certificates/cert_old': old };
  const serve = (changed = {}) => page.rules([search,
    ...Object.entries({ ...answers, ...changed }).map(([path, body]) => ({ match: (url, m) => m === 'GET' && new URL(url).pathname === '/api/v1/' + path, fulfill: { body } })),
    { match: (url, m) => m === 'GET' && new URL(url).pathname.startsWith('/api/v1/'), fulfill: { body: {} } }]);
  const load = async (hash, heading) => {
    await page.goto(dev.info.url + '/?fixture=' + Math.random().toString(36).slice(2) + hash);
    await page.wait(`document.querySelector('#main h1')?.textContent === ${JSON.stringify(heading)}`, heading, 8000);
  };
  const status = '.task-finder [role=status]';
  const says = (text) => page.wait(`document.querySelector(${JSON.stringify(status)})?.textContent.includes(${JSON.stringify(text)})`, text, 5000);
  const open = async () => {
    await page.cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'k', code: 'KeyK', modifiers: 2, windowsVirtualKeyCode: 75 });
    await page.wait("document.activeElement?.id === 'task-query'", 'the search field', 3000);
  };
  const close = async () => {
    await page.key('Escape', 27);
    await page.wait(`!document.querySelector('#modal').open`, 'the dialog to close', 3000);
  };
  const looks = async (name) => {
    for (const width of [1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval(`(() => { const d = document.querySelector('#modal'); return document.documentElement.scrollWidth <= innerWidth && d.scrollWidth <= d.clientWidth + 1; })()`), `${name} at ${width}`);
      assert.deepEqual((await page.eval(SPACING)).tight, [], `${name} at ${width}: button spacing`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
      }
    }
    await page.size(1280, 900);
    await page.scheme('light');
  };
  const links = (kind) => page.eval(`[...document.querySelectorAll('[data-kind=${kind}] a')].map((a) => a.hash)`);

  // Tasks and pages need no server. One character is not worth a question either.
  await page.size(1280, 900);
  await serve();
  await load('#certificates', 'Certificates');
  await open();
  assert.ok(await page.exists('#task-pages a[href="#certificates/new"]'));
  if (capture) await looks('search-open');
  await page.fill('#task-query', 'p');
  await says('Type one more character');
  assert.equal(asked.length, 0);

  // Typing on asks once, for the last text. Each kind has its count, its words and its own place to go.
  for (const text of ['po', 'port', 'porta', 'portal']) await page.fill('#task-query', text);
  await says('132 results');
  assert.deepEqual(asked, [{ q: 'portal' }]);
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('#task-objects h3')].map((h) => h.textContent)`),
    ['Certificates 120', 'Services 1', 'Computers 1', 'Requests 1', 'Jobs 1', 'Open alerts 1', 'Approvals 2', 'CA profiles 2', 'DNS providers 1', 'Teams 1', 'Notification channels 1']);
  const text = await page.text('#task-objects');
  assert.match(text, /Old portal[\s\S]*Archived · portal-old\.example\.test/);
  assert.match(text, /Edge gateway · Customer portal/);
  assert.match(text, /Deliver a certificate · Failed/);
  assert.match(text, /Force a new order of the certificate · Active/);
  assert.match(text, /Standing approval/);
  assert.equal(await page.exists('#task-objects img'), false, 'names are text');
  assert.deepEqual((await Promise.all(['service', 'host', 'request', 'job', 'alert', 'approval', 'ca_profile', 'dns_profile', 'team', 'notification_channel'].map(links))).flat(),
    ['#consumers/cns_1?binding=bnd_1', '#hosts/host_1', '#requests', '#jobs/job_1', '#alerts?alert=alr_1', '#approvals', '#approvals', '#settings/ca?profile=ca_1', '#settings/ca/vernimp/ca_2', '#settings/dns?profile=dns_1', '#settings/teams', '#settings/notifications/chn_1']);
  await looks('search-results');
  phase('groups');

  // Every result is within reach, also from the keyboard, and the focus follows the new rows.
  const button = '[data-kind=certificate] [data-more]';
  assert.equal(await page.text(button), 'Show 50 more');
  await page.eval(`document.querySelector('[data-kind=certificate] li:last-child a').focus()`);
  await page.key('ArrowDown', 40);
  assert.ok(await page.eval(`document.activeElement.matches('${button}')`));
  await page.key('Enter', 13, '\r');
  await says('55 of 120 certificates shown');
  assert.equal(await page.eval(`[...document.querySelectorAll('[data-kind=certificate] a')].indexOf(document.activeElement)`), 5);
  await page.click(button);
  await says('105 of 120');
  assert.equal(await page.text(button), 'Show all 120');
  if (capture) await page.shot('search-more', { viewport: true });
  await page.click(button);
  await says('120 of 120');
  assert.equal(await page.visible(button), false);
  assert.equal((await links('certificate')).length, 120);
  assert.deepEqual(asked.slice(1).map((r) => [r.q, r.kind, r.limit, r.offset]), [5, 55, 105].map((n) => ['portal', 'certificate', '50', String(n)]));
  await close();
  phase('all results');

  // A pasted fingerprint and Return: it waits for the answer, then shows the version that has it.
  await open();
  await page.fill('#task-query', '1A:2B:3C:4D:5E');
  await page.key('Enter', 13, '\r');
  await page.wait(`location.hash === '#certificates/cert_portal?version=ver_1' && document.activeElement.matches('tr:has([data-match])')`, 'the version', 8000);
  assert.equal(await page.eval(`document.activeElement.querySelector('strong').textContent`), '1');
  assert.equal(await page.eval(`document.querySelectorAll('[data-match]').length`), 1);
  assert.ok(await page.eval(`(() => { const box = document.activeElement.getBoundingClientRect(); return box.top >= 0 && box.bottom <= innerHeight; })()`), 'in view');
  if (capture) await page.shot('search-version', { viewport: true });
  await open();
  await page.fill('#task-query', '1a2b3c4d');
  await says('1 result.');
  assert.match(await page.text('#task-objects'), /Version 1 has this fingerprint · portal\.example\.test · Lab/i);
  await looks('search-fingerprint');
  await page.fill('#task-query', '0abc');
  await page.wait(`document.querySelector('#task-objects:not([inert]) a[href="#certificates/cert_old?version=ver_1"]')`, 'the serial number', 5000);
  assert.match(await page.text('#task-objects'), /Archived · Version 1 has this serial number/);
  await page.key('ArrowDown', 40);
  await page.key('Enter', 13, '\r');
  await page.wait(`document.querySelector('#main h1')?.textContent === 'Old portal' && document.activeElement.matches('tr:has([data-match])')`, 'the archived version', 8000);
  phase('versions');

  // A late answer to an earlier text never replaces a newer one, and a waiting list cannot be opened by mistake.
  await page.eval(`(() => {
    const real = window.fetch;
    window.gates = [];
    window.fetch = async (url, options) => {
      if (window.gated && String(url).includes('/api/v1/search')) {
        await new Promise((open) => window.gates.push({ open, options }));
        if (window.deaf) {
          const answer = await real(url, { ...options, signal: undefined }), body = await answer.text();
          window.arrived = (window.arrived || 0) + 1;
          return new Response(body, answer);
        }
      }
      return real(url, options);
    };
  })()`);
  await open();
  await page.fill('#task-query', '1a2b3c4d');
  await says('1 result.');
  await page.eval('window.gated = window.deaf = true');
  await page.fill('#task-query', 'portal');
  await page.wait('window.gates.length === 1', 'the first question', 3000);
  assert.ok(await page.eval(`document.querySelector('#task-objects').inert && !!document.querySelector('#task-objects a')`));
  await page.key('ArrowDown', 40);
  assert.equal(await page.eval('document.activeElement.id'), 'task-query', 'nothing to move to yet');
  await page.fill('#task-query', 'nothing like it');
  await page.wait('window.gates.length === 2', 'the second question', 3000);
  assert.equal(await page.eval('window.gates[0].options.signal.aborted'), true, 'the first question is cancelled');
  await page.eval('window.gates[1].open()');
  await says('No results. Searched tasks, pages, certificates, systems, services, watched services, computers');
  await page.eval('window.gates[0].open()');
  await page.wait('window.arrived === 2', 'the late answer');
  await page.idle();
  assert.equal(await page.exists('#task-objects a'), false, 'the late answer is dropped');
  await looks('search-none');
  await page.eval('window.gated = false');
  phase('order of answers');

  // A failure says what is missing and can be repeated. Tasks and pages still work.
  broken = { code: 500, body: { error: 'private error' } };
  await page.fill('#task-query', 'certificate');
  await says('Certificates and other objects could not be searched.');
  assert.ok(await page.visible('#task-retry'));
  assert.doesNotMatch(await page.text('.task-finder'), /private error/);
  assert.ok(await page.exists('#task-pages a[href="#certificates"]'));
  await looks('search-failed');
  broken = null;
  const before = asked.length;
  await page.click('#task-retry');
  await says('results.');
  assert.deepEqual([asked.length, asked.at(-1).q, await page.visible('#task-retry'), await page.eval('document.activeElement.id')], [before + 1, 'certificate', false, 'task-query']);
  await close();

  // A team member is told the truth about the scope and gets the summary of a host, not its page.
  await serve({ session: { ...session, user: { ...session.user, role: 'scoped' } } });
  searched = ['certificate', 'consumer', 'service', 'host', 'request', 'job', 'alert', 'approval'];
  await load('#certificates', 'Certificates');
  await open();
  assert.match(await page.text('#task-scope'), /belongs to your teams/);
  await page.fill('#task-query', 'portal');
  await says('results');
  await page.wait(`document.querySelector('[data-kind=host] a')`, 'the host', 5000);
  assert.deepEqual(await links('host'), ['#hosts?host=host_1']);
  await page.fill('#task-query', 'nothing like it');
  await says('No results. Searched tasks, pages, certificates, systems, services, computers, requests, jobs, open alerts, and approvals.');
  await close();
  phase('team');

  // Viewers and operators are not told that settings or archived certificates are searched.
  for (const role of ['viewer', 'operator']) {
    await serve({ session: { ...session, user: { ...session.user, role } } });
    await load('#certificates', 'Certificates');
    await open();
    assert.match(await page.text('#task-scope'), /what VERNIMP manages, except settings and archived certificates\./, role);
    // The digit rule matches the server: a short complete serial is found, leading zeros make no prefix.
    assert.match(await page.text('#task-scope'), /Enter a complete serial number, or the first 8 or more digits of a serial number or fingerprint\. Leading zeros of a serial number are not counted\./, role);
    await close();
  }

  // The bell: nothing waits, everything is hidden on the overview, and a list.
  const matter = (id, hidden = false) => ({ id: `certificate:${id}:failed`, level: 'red', failed: true, hidden, title: 'Issuance failed', summary: 'The CA refused the order.', cause: { code: 'issuance_failed', summary: 'The CA refused the order.', evidence: {} }, nextStep: 'Read the cause.', page: 'certificates/' + id,
    object: { type: 'certificate', id, name: id }, certificates: [{ id, name: id + '.example.test', endsAt: at, failed: true }], systems: [], firstEnd: at, since: at, nextAttemptAt: null, alerts: [], jobs: [] });
  for (const [name, incidents, expected] of [['alerts-none', [], /^Nothing needs you$/], ['alerts-cleared', [matter('a1', true)], /^Nothing needs you\s*1 hidden by you\. Open the overview$/], ['alerts-list', [matter('a1'), matter('a2')], /^a1\.example\.test could not be renewed[^]*The certificate end(s|ed) on [^]*a2\.example\.test could not be renewed/]]) {
    await serve({ incidents: { incidents, count: incidents.filter((i) => !i.hidden).length } });
    await load('#certificates', 'Certificates');
    await page.click('#open-alerts');
    await page.wait(`document.querySelector('#alerts-preview')?.textContent.trim() && !document.querySelector('#alerts-preview > [role=status]')`, name, 5000);
    assert.match((await page.text('#alerts-preview')).trim(), expected);
    assert.ok(await page.eval(`(() => { const box = document.querySelector('#alerts-preview > :first-child'); const style = getComputedStyle(box);
      return !box.matches('.empty') || parseFloat(style.paddingInlineStart) >= 16; })()`), name + ' keeps its distance from the edge');
    if (capture) for (const scheme of ['light', 'dark']) { await page.scheme(scheme); await page.shot(`${name}-${scheme}`, { viewport: true }); }
    await page.scheme('light');
  }
  phase('alerts drawer');
}));
