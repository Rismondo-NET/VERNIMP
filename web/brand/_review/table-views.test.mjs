// Every list that got the shared table later: its headings sort, its search narrows, a chosen column stays, the
// address and the back button restore the view, and the keyboard is enough. Files on disk and invented answers only.
import assert from 'node:assert/strict';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { launch } from './browser.mjs';
import { serveConsole } from './static-console.mjs';

const origin = await serveConsole();

const count = 12;
const items = (make) => Array.from({ length: count }, (_, i) => make(i + 1));
const at = (i) => `2026-11-${String(i).padStart(2, '0')}T08:00:00Z`;
const name = (i) => `item${i}.example.test`;
const facts = (i) => ({ names: [name(i)], issuer: `CN=Issuer ${i}`, serial: `0a${i}`, keyType: 'ECDSA', notBefore: at(i), notAfter: at(i), fingerprint: String(i).padStart(64, 'f') });
const people = items((i) => ({ id: `usr_${i}`, name: `item${i}`, role: i === 7 ? 'viewer' : 'admin', source: 'local', disabled: i === 7 }));
const caProfile = (i) => ({ id: `ca_${i}`, name: `item${i}`, environment: 'lab', source: 'vernimp' });

const answers = {
  discoveryManaged: { items: items((i) => ({ ...facts(i), name: `item${i}`, certificateId: `crt_${i}`, versionId: `ver_${i}`, findings: i === 7 ? [{ code: 'discovery_expired' }] : [] })) },
  discoverySources: { items: [{ id: 'ct', name: 'Public log', kind: 'ct_log', settings: { baseUrl: 'https://ct.example.test' } }], scanAllowlist: ['192.0.2.0/24'] },
  discoveryScanJobs: { items: items((i) => ({ id: `scan_${i}`, name: `item${i}`, targets: [`192.0.2.${i}`], ports: [{ port: 443, protocol: 'tls' }], intervalSeconds: 3600, nextRun: at(i) })) },
  discoveryCTWatches: { items: items((i) => ({ id: `w${i}`, domain: name(i), sourceId: 'ct', intervalSeconds: 3600, nextRun: at(i) })) },
  ctIssuances: { items: items((i) => ({ ...facts(i), sighting: `sight_${i}`, issuanceId: `iss_${i}`, sourceId: 'ct', class: i === 7 ? 'unknown' : 'ours', origin: 'issued' })) },
  monitorEndpoints: { endpoints: items((i) => ({ id: `end_${i}`, name: `item${i}`, address: `192.0.2.${i}:443`, protocol: 'tls', lastStatus: i === 7 ? 'unreachable' : 'observed', lastExpiry: at(i), nextProbeAt: at(i) })) },
  portalRequests: { requests: [true, false].flatMap((mine) => items((i) => ({ id: `req_${i}`, name: `item${i}`, names: [name(i)], type: 'renew', state: i === 7 ? 'failed' : 'done', mine, requesterName: `Person ${i}`, environment: 'lab', createdAt: at(i), updatedAt: at(i) }))) },
  portalOptions: { teams: [], disabled: false },
  deviceRequests: { items: [], approved: items((i) => ({ id: `drq_${i}`, hostId: `host_${i}`, hostname: `item${i}`, environment: 'lab', destination: 'iis', progress: 'approved', createdAt: at(i) })) },
  hosts: { hosts: items((i) => ({ id: `host_${i}`, hostname: `item${i}`, address: `192.0.2.${i}`, state: 'revoked', environment: 'lab', last_seen: at(i) })) },
  issuingRevocations: { revocations: items((i) => ({ id: `rev_${i}`, certificateId: `crt_${i}`, certificateName: `item${i}`, serial: `0a${i}`, generation: i, reasonCode: 1, revokedAt: at(i), crlStatus: 'published', crlNumber: i, publishedAt: at(i) })) },
  issuingCa: { id: 'ca_1', name: 'Issuing CA', environment: 'lab', status: 'active', activeGeneration: 1, notAfter: '2036-01-01T00:00:00Z', generations: [], policy: { subject: 'CN=Issuing CA', leafValidityDays: 90, ekuTemplate: 'tls_server', keyUsages: ['digital_signature'] } },
  caPolicy: { history: [] },
  users: { users: people },
  teams: { teams: items((i) => ({ id: `team_${i}`, name: `item${i}`, memberSources: Array(i).fill({}), caProfileIds: ['ca_1'], dnsProfileIds: [], allowedNamePatterns: [] })) },
  connectionProfiles: { connectionProfiles: items((i) => ({ id: `con_${i}`, name: `item${i}`, availableTeamIds: [`team_${i}`], environment: 'lab', host: 'gateway.example.test' })) },
  caProfiles: { caProfiles: items(caProfile) },
  caCatalogue: { entries: [] },
  dnsProfiles: { dnsProfiles: items((i) => ({ id: `dns_${i}`, name: `item${i}`, provider: 'example-dns', zones: [`zone${i}.example.test`], environment: 'lab', status: 'ok' })) },
  dnsProviders: { providers: [{ id: 'example-dns', displayName: 'Example DNS', fields: [] }] },
  mcpTokens: { tokens: items((i) => ({ id: `mcpt_${i}`, name: `item${i}`, userName: `Person ${i}`, createdByName: 'Administrator', role: 'viewer', scopes: ['certificates:read'], beforeScopes: false, createdAt: at(i), lastUsedAt: at(i), expiresAt: at(i) })) },
  acmeProfiles: { profiles: items((i) => ({ id: `acp_${i}`, name: `item${i}`, caId: 'ca_1', environment: 'lab', identifiers: [name(i)], challenges: ['dns-01'], keyTypes: ['ecdsa-p256'], validityDays: 90, directory: 'https://acme.example.test/directory' })) },
  acmeKeys: { keys: items((i) => ({ id: `eab_${i}`, label: `item${i}`, createdAt: at(i), accountId: `acct_${i}` })) },
  notificationChannels: { channels: [{ id: 'ch', name: 'Operations', kind: 'smtp' }] },
  notificationKinds: { kinds: [{ id: 'smtp', name: 'Email', fields: [] }] },
  alerts: { alerts: items((i) => ({ id: `alt_${i}`, severity: i === 7 ? 'error' : 'warning', state: i % 2 ? 'open' : 'closed', cleared: false, clearToken: `t${i}`, objectType: 'certificate', objectId: `crt_${i}`, objectName: `item${i}`,
    title: 'Renewal failed', condition: 'renewal_failed', message: 'The order failed.', cause: { code: 'x', summary: 'The order failed.', severity: 'warning', evidence: {} }, occurrences: 1, openedAt: at(i), updatedAt: at(i), closedAt: i % 2 ? null : at(i) })) },
};
// These lists are searched and sorted by the server. The answer here does the same with invented rows.
const server = {
  notificationOutbox: { field: 'messages', rows: items((i) => ({ id: `nmsg_${i}`, channel_id: 'ch', channel_name: `item${i}`, event: 'failure', event_id: `e${i}`, state: 'sent', attempts: i, created_at: at(i), updated_at: at(i) })), by: { channel: 'channel_name', created: 'created_at' } },
  acmeAccounts: { field: 'accounts', rows: items((i) => ({ id: `item${i}`, thumbprint: `print${i}`, status: 'valid', contacts: [`mailto:${name(i)}`], createdAt: at(i), eabId: `eab_${i}` })), by: { account: 'id', created: 'createdAt' } },
  acmeOrders: { field: 'orders', rows: items((i) => ({ id: `order_${i}`, accountId: 'acct', identifiers: [{ type: 'dns', value: `item${i}` }], status: 'valid', createdAt: at(i), expires: at(i) })), by: { identifiers: 'id', created: 'createdAt' } },
  discoverySightings: { field: 'items', rows: items((i) => ({ ...facts(i), id: `sight_${i}`, place: `tls://${name(i)}`, host: name(i), sourceId: 'network_scan', findings: [], match: { status: 'matched' }, firstSeen: at(i), lastSeen: at(i) })), by: { name: 'id', seen: 'lastSeen' } },
};

// key, route, the column of the names, and an optional column with its heading.
const TABLES = [
  ['managed', 'discovery/managed', 'name', 'serial', 'Serial number'],
  ['scan-job', 'discovery/scan-jobs', 'name'],
  ['ct-watch', 'discovery/ct-watches', 'domain'],
  ['ct-issuance', 'discovery/ct-watches/w1', 'names'],
  ['endpoint', 'discovery/monitored-endpoints', 'name', 'address', 'Address'],
  ['discovery', 'discovery', 'name', 'serial', 'Serial number'],
  ['request', 'requests', 'name', 'requester', 'Requested by'],
  ['review', 'requests', 'name', 'names', 'DNS names'],
  ['approved-computer', 'requests', 'computer'],
  ['removed-host', 'systems?show=agents', 'host'],
  ['archived', 'certificates?', 'name'],
  ['revocation', 'settings/ca/vernimp/ca_1', 'certificate'],
  ['alert', 'alerts', 'name'],
  ['user', 'settings/users', 'name'],
  ['team', 'settings/teams', 'name', 'ca-names', 'CA profile names'],
  ['connection-access', 'settings/teams', 'name'],
  ['ca-profile', 'settings/ca', 'name'],
  ['dns-profile', 'settings/dns', 'name'],
  ['mcp-token', 'settings/mcp', 'name'],
  ['acme-profile', 'settings/acme', 'name'],
  ['acme-credential', 'settings/acme/acp_1', 'label'],
  ['acme-account', 'settings/acme/acp_1', 'account', 'eab', 'EAB credential'],
  ['acme-order', 'settings/acme/acp_1', 'identifiers', 'expires', 'Expires'],
  ['message', 'settings/notifications', 'channel', 'updated', 'Last change'],
];
const PREFIX = { review: 'review.', 'approved-computer': 'approved.', 'removed-host': 'removed.', archived: 'archived.', 'connection-access': 'access.', 'acme-credential': 'credential.', 'acme-account': 'account.', 'acme-order': 'order.' };

test('each list sorts by heading, searches, keeps a column and returns to its view', async (t) => {
  // Edge drops page changes after about 200 in 10 seconds. On a fast computer this test makes more than that.
  const browser = await launch({ spki: '', shots: tmpdir(), flags: ['--disable-ipc-flooding-protection'] });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.goto(origin + '/?sample#certificates');
  await page.wait("document.querySelector('#certificate-filter')", 'the console', 8000);
  await page.eval(`(() => {
    const V = window.Vernimp, demo = V.api.call, answers = ${JSON.stringify(answers)}, server = ${JSON.stringify(server)};
    window.questions = [];
    V.api.call = async (method, opts = {}) => {
      const list = server[method];
      if (/^certificateInventory/.test(method)) {
        const { certificates } = await demo('certificates');
        return { certificates: certificates.concat(Array.from({ length: ${count} }, (_, i) => ({ ...certificates[0], id: 'old' + i, name: 'item' + (i + 1), archived: true, paused: true }))) };
      }
      if (!list) return structuredClone(answers[method]) ?? demo(method, opts).catch(() => ({}));
      if (!opts.query) return { [list.field]: list.rows };
      window.questions.push([method, opts.query]);
      const { q = '', sort = '' } = opts.query, by = sort.replace('-', '');
      const rows = list.rows.filter((row) => q.toLowerCase().split(' ').every((word) => JSON.stringify(row).includes('"' + word) || JSON.stringify(row).includes(':' + word)))
        .sort((a, b) => String(a[list.by[by]] ?? '').localeCompare(String(b[list.by[by]] ?? ''), 'en', { numeric: true }));
      if (sort.startsWith('-')) rows.reverse();
      return { [list.field]: rows, total: rows.length, all: list.rows.length, next: '' };
    };
    V.api.isSample = () => false;
  })()`);

  for (const [key, route, column, optional, heading] of TABLES) {
    await t.test(key, async () => {
      const prefix = PREFIX[key] || '';
      const drawn = `document.querySelector('#${key}-rows :is(tbody tr, li)') && !document.querySelector('#${key}-rows[aria-busy]')`;
      const go = async (hash) => {
        await page.eval(`location.hash = '#certificates'`);
        await page.wait("document.querySelector('#certificate-filter')", 'another page', 2500);
        await page.eval(`location.hash = ${JSON.stringify('#' + hash)}`);
        await page.wait(drawn, hash, 2500);
        await page.eval(`document.querySelector('#${key}-rows').closest('details')?.setAttribute('open', '')`);
      };
      const order = () => page.eval(`[...document.querySelectorAll('#${key}-rows :is(tbody tr, li.work-row)')].map((row) => Number(/item(\\d+)/.exec([...(row.cells || [row.querySelector('.work-text')])].map((cell) => cell.textContent).join(' '))?.[1]))`);
      const settled = (check, what) => page.wait(`${drawn} && ${check}`, what, 2500);
      const address = () => page.eval(`decodeURIComponent(location.hash)`);
      await go(route);
      assert.equal((await order()).length, count);
      assert.ok(await page.visible(`#${key}-filter`), 'the search is shown');
      // Every list lies on the surface of a panel, never on the background of the page.
      const [below, surface] = await page.eval(`(() => {
        const colour = (e) => getComputedStyle(e).backgroundColor, probe = document.body.appendChild(Object.assign(document.createElement('i'), { className: 'panel' }));
        let e = document.getElementById('${key}-rows');
        while (colour(e) === 'rgba(0, 0, 0, 0)') e = e.parentElement;
        const seen = [colour(e), colour(probe)];
        probe.remove();
        return seen;
      })()`);
      assert.equal(below, surface, 'the list lies in a panel');
      const inventory = ['managed', 'scan-job', 'ct-watch', 'ct-issuance', 'endpoint', 'discovery', 'removed-host'].includes(key);
      if (key === 'ct-issuance') {
        await page.click('[data-ct-select]');
        assert.equal(await page.exists('#modal[open]'), false);
        assert.match(await page.text('#ct-selection'), /1 selected/);
      }
      if (inventory) {
        const entry = `#${key}-rows [data-entry]`;
        assert.equal(await page.eval(`document.querySelector('#${key}-rows [data-action=copy-value]').dataset.value`), await page.text(entry));
        if (key === 'removed-host') assert.equal(await page.exists(entry + '[href]'), false);
        await page.click(entry);
        await page.wait("document.querySelector('.entry-drawer .facts')", 'details for ' + key, 2500);
        assert.equal(await page.visible('.entry-drawer .column-actions a'), !['scan-job', 'removed-host'].includes(key));
        await page.key('Escape', 27);
        await page.wait("document.activeElement.matches('[data-entry]')", 'back to the row', 2500);
      }
      if (key === 'ct-issuance') {
        assert.ok(await page.exists('[data-ct-select]:checked'));
        await page.click('#ct-clear');
      }
      const up = items((i) => i), down = up.toReversed();

      if (key === 'alert') {
        // Alerts stay in their groups. Within each, the chosen order applies.
        await page.fill('#alert-order', 'name');
        assert.deepEqual(await order(), [...up.filter((i) => i % 2), ...up.filter((i) => !(i % 2))]);
      } else {
        const head = `#${key}-sort-${column}`;
        const sorted = () => page.eval(`document.querySelector('${head}').closest('th').getAttribute('aria-sort')`);
        // The standard order may already be this one: a click then turns it around.
        await page.eval(`document.querySelector('${head}').focus()`);
        await page.key('Enter', 13, '\r');
        await settled(`document.querySelector('${head}').closest('th').getAttribute('aria-sort') !== 'none'`, 'the order');
        const first = await sorted();
        assert.deepEqual(await order(), first === 'ascending' ? up : down, first);
        assert.equal(await page.eval('document.activeElement.id'), head.slice(1), 'the heading keeps the focus');
        await page.click(head);
        await settled(`document.querySelector('${head}').closest('th').getAttribute('aria-sort') !== '${first}'`, 'the other order');
        assert.deepEqual(await order(), first === 'ascending' ? down : up);
        if (await sorted() !== 'descending') {
          await page.click(head);
          await settled(`document.querySelector('${head}').closest('th').getAttribute('aria-sort') === 'descending'`, 'the order downwards');
        }
        assert.ok((await address()).includes(`${prefix}sort=-${column}`), await address());
      }

      await page.fill(`#${key}-filter`, 'item7');
      await settled(`document.querySelectorAll('#${key}-rows :is(tbody tr, li.work-row)').length === 1`, 'one match');
      assert.deepEqual(await order(), [7]);
      assert.match(await page.text(`#${key}-filter-count`), /^1 matching, 12 in total$/);
      assert.ok((await address()).includes(`${prefix}q=item7`), await address());

      // Away and back: the same rows, from the address alone.
      await page.eval(`location.hash = '#certificates'`);
      await page.wait("document.querySelector('#certificate-filter')", 'another page', 2500);
      await page.eval('history.back()');
      await settled(`document.querySelector('#${key}-filter').value === 'item7'`, 'the view again');
      assert.deepEqual(await order(), [7]);
      assert.ok(await page.visible(`#${key}-filter`), 'a list with a search is not left closed');

      await page.fill(`#${key}-filter`, 'nothing-like-this');
      await page.wait(`/Nothing matches/.test(document.querySelector('#${key}-rows').textContent)`, 'the empty state', 2500);
      assert.match(await page.text(`#${key}-rows`), /None of the 12 /);
      await page.click(`#${key}-reset`);
      await settled(`document.querySelectorAll('#${key}-rows :is(tbody tr, li.work-row)').length === 12`, 'all rows');
      assert.equal(await page.eval('document.activeElement.id'), `${key}-filter`);

      if (optional) {
        const heads = `[...document.querySelectorAll('#${key}-rows th')].map((th) => th.textContent).join('|')`;
        assert.ok(!(await page.eval(heads)).includes(heading));
        await page.click(`#${key}-columns`);
        if (inventory) {
          await page.fill('[aria-label="Add column"]', optional);
          await page.click('.column-editor .primary');
        } else await page.click(`#${key}-column-${optional}`);
        assert.ok((await page.eval(heads)).includes(heading));
        await page.key('Escape', 27);
        await go(route);
        assert.ok((await page.eval(heads)).includes(heading), 'the column is still there');
        await page.click(`#${key}-columns`);
        if (inventory) {
          await page.click('[data-table-columns-reset]');
          await page.click('.column-editor .primary');
        } else await page.click(`#${key}-columns-menu [data-table-columns-reset]`);
        assert.ok(!(await page.eval(heads)).includes(heading));
        await page.key('Escape', 27);
      }
      for (const width of inventory ? [1280, 390, 320] : [1280, 390]) {
        await page.size(width, 900);
        assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${key} fits at ${width}`);
        if (inventory) {
          await page.idle();
          assert.ok(await page.eval(`[...document.querySelectorAll('#${key}-rows tbody td')].every(cell =>
            !cell.clientWidth || cell.scrollWidth <= cell.clientWidth + 2)`), `${key} cells fit at ${width}`);
        }
      }
      await page.size(1280, 900);
    });
  }

  // A short list of settings has no search bar. Its headings still sort, and a link with a search shows the bar.
  await page.eval(`(() => { const all = Vernimp.api.call; Vernimp.api.call = async (m, o) => { const a = await all(m, o); return m === 'dnsProfiles' ? { dnsProfiles: a.dnsProfiles.slice(0, 3) } : a; }; location.hash = '#settings/dns'; })()`);
  await page.wait("document.querySelectorAll('#dns-profile-rows tbody tr').length === 3", 'the short list', 2500);
  assert.equal(await page.visible('#dns-profile-filter'), false);
  await page.click('#dns-profile-sort-name');
  await page.click('#dns-profile-sort-name');
  assert.match(await page.text('#dns-profile-rows tbody tr'), /item3/);
  await page.eval("location.hash = '#certificates'");
  await page.wait("document.querySelector('#certificate-filter')", 'another page', 2500);
  await page.eval("location.hash = '#settings/dns?q=item2'");
  await page.wait("document.querySelectorAll('#dns-profile-rows tbody tr').length === 1", 'the linked view', 2500);
  assert.equal(await page.visible('#dns-profile-filter'), true);

  // The CA page leads to the certificates it issued: the inventory, filtered by this CA.
  await page.eval("location.hash = '#settings/ca/vernimp/ca_1'");
  await page.wait(`document.querySelector('#main a[href="#certificates?list=all&ca=Issuing%20CA"]')`, 'the CA page', 2500);
  await page.click('#main a[href="#certificates?list=all&ca=Issuing%20CA"]');
  await page.wait("document.querySelector('[data-remove-filter=ca]')?.textContent.includes('Issuing CA')", 'the filtered inventory', 2500);
  assert.match(await page.text('#certificate-filter-count'), /^\d+ matching, \d+ in total$/);

  const asked = await page.eval('window.questions');
  for (const [method, column] of [['notificationOutbox', '-channel'], ['acmeAccounts', '-account'], ['acmeOrders', '-identifiers'], ['discoverySightings', '-name']])
    assert.ok(asked.some(([m, q]) => m === method && q.q === 'item7' && q.sort === column && q.limit), `${method} was asked for item7 in the order ${column}`);
  assert.deepEqual(page.problems, []);
});
