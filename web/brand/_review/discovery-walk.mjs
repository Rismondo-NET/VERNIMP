const prefix = '/api/v1/discovery';
const expired = {
  code: 'discovery_expired', tone: 'error', summary: 'The certificate has expired.',
  evidence: { notAfter: '2021-01-01T00:00:00Z' },
};
const observed = {
  id: 'outside-fixture', sourceId: 'network_scan', place: 'tls://inventory.example.test:443',
  host: 'inventory.example.test', port: 443, protocol: 'tls', names: ['inventory.example.test'],
  issuer: 'CN=Local fixture issuer', serial: '1234', fingerprint: 'a'.repeat(64), spkiFingerprint: 'b'.repeat(64),
  firstSeen: '2021-01-01T01:00:00Z', lastSeen: '2021-01-02T01:00:00Z',
  notBefore: '2020-12-01T00:00:00Z', notAfter: '2021-01-01T00:00:00Z',
  chainResult: 'expired', trustRoots: ['configured_issuer_roots'], presentedCerts: 1, nameMatches: true,
  keyType: 'RSA', keyBits: 3072, signatureAlgorithm: 'SHA256-RSA', findings: [expired],
  tlsVersion: 'TLS 1.0', tlsCipherSuite: 'TLS_RSA_WITH_AES_128_CBC_SHA', tlsWeak: true,
  match: { status: 'unmanaged', certificates: [] },
};
const certificate = { id: 'crt_discovery_fixture', name: 'Candidate fixture', currentVersion: 0, environment: 'lab' };
const candidate = {
  ...observed, id: 'candidate-fixture', names: ['candidate.example.test'],
  match: { status: 'candidate', rule: 'names', certificates: [{ certificateId: certificate.id, name: certificate.name }] },
};
const matched = {
  ...observed, id: 'matched-fixture', names: ['matched.example.test'], findings: [],
  sourceId: 'ct_crtsh', place: 'ct:ct_crtsh', host: undefined, port: undefined, protocol: undefined,
  tlsVersion: undefined, tlsCipherSuite: undefined, tlsWeak: undefined, chainResult: 'not_observed', presentedCerts: 0,
  precertificate: true, ctIssueMatch: 'precertificate_tbs',
  match: { status: 'matched', rule: 'precertificate_tbs', certificates: [{ certificateId: 'crt_held_fixture', name: 'Held fixture' }] },
};

const samePath = (path, method = 'GET') => (url, verb) => verb === method && new URL(url).pathname === path;
const reply = (path, body, method, code = 200) => ({ match: samePath(path, method), fulfill: { code, body } });
const rows = [observed, candidate, matched];
const inventoryRules = [
  ...[['', rows], ['unmanaged', [observed]], ['outside', [observed, candidate]], ['candidate', [candidate]], ['matched', [matched]]]
    .map(([match, items]) => ({
      match: (url, method) => samePath(prefix + '/sightings')(url, method) && (new URL(url).searchParams.get('match') || '') === match,
      fulfill: { body: { items, more: false, total: items.length, all: rows.length, next: '' } },
    })),
  reply(prefix + '/sightings/' + observed.id, observed),
  reply(prefix + '/sightings/' + candidate.id, candidate),
  reply(prefix + '/sightings/' + matched.id, matched),
  reply(prefix + '/summary', { total: 2, byFinding: { discovery_expired: 2 } }),
];

export async function discoveryWalk({ page, check, hash, dialogGone, approve, OVERFLOW, CONTRAST }) {
  console.log('\n-- discovery --');
  await page.size(1280, 900);
  const body = () => page.text('#main');
  const fault = (path) => ({ match: samePath(path), fail: true });
  const scope = (selector) => page.eval(`document.querySelector(${JSON.stringify(selector)})?.value`);
  const contrast = async (label) => {
    const result = await page.eval(CONTRAST);
    check(`discovery ${label}: text meets WCAG AA`, result.judged > 0 && result.bad.length === 0, result.bad.join(' | '));
  };
  await hash(page, 'discovery');
  check('discovery: navigation opens the empty inventory with a way to scan jobs',
    /Find certificates that VERNIMP does not manage yet/.test(await body()) && await page.exists('#main a[href="#discovery/scan-jobs"]'));
  check('discovery: the empty inventory distinguishes endpoint checks, log watches and host inspection',
    await page.visible('#main a[href="#discovery/monitored-endpoints"]') && await page.exists('#main a[href="#agents"]') &&
    /The logs cannot tell which certificate is in use/.test(await body()));
  await page.shot('discovery-empty-1280');
  await page.size(390, 844);
  check('discovery: empty inventory fits at 390 px and says what a scan does',
    (await page.eval(OVERFLOW)).scroll <= 0 && /It changes nothing/.test(await body()));
  await page.size(1280, 900);
  await hash(page, 'discovery/monitored-endpoints');
  await page.click('#main [data-action=monitor-add]');
  await page.fill('#monitor-endpoint-form-address', 'example.test:443');
  await page.fill('#monitor-endpoint-form-expiryDays', '7, 7');
  await page.click('#monitor-endpoint-form-submit');
  check('discovery: duplicate expiry thresholds show an inline correction',
    /different whole numbers/.test(await page.text('#modal')));
  await page.key('Escape', 27);
  await dialogGone(page);
  await hash(page, 'discovery/scan-jobs');
  check('discovery: blocked jobs point administrators to network ranges before preparation',
    /Scans are blocked.*Add approved network ranges.*Prepare a scan/s.test(await body())
      && await page.exists('#main .notice a[href="#discovery/sources"]'));
  await page.click('#main .notice a[href="#discovery/sources"]');
  await page.wait("document.querySelector('[data-action=edit-network-ranges]')", 'network range editor');
  check('discovery: an administrator can reach network range setup from a blocked job',
    /Add network ranges/.test(await page.text('[data-action=edit-network-ranges]')));
  await hash(page, 'discovery/scan-jobs');
  await page.click('[data-action=discovery-edit-scan]');
  check('discovery: the editor explains the limits of saving', /Saving a job does not approve/.test(await page.text('#modal')));
  await page.fill('#discovery-edit-name', 'Console scan fixture');
  await page.fill('#discovery-edit-targets', '127.0.0.1');
  await page.click('#discovery-edit-submit');
  await dialogGone(page);
  await page.wait(`document.querySelector('#main').textContent.includes('Console scan fixture')`, 'the saved scan job');
  check('discovery: a manual job can be saved but cannot be run without approval',
    /Blocked.*Manual only/s.test(await body()) && !(await page.exists('#main [data-action=discovery-run-scan]')));
  await page.click('[data-action=discovery-delete-scan]');
  check('discovery: scan removal names the schedule and explains retention', /Console scan fixture.*Past runs.*history stay available/s.test(await page.text('#modal')));
  await page.click('#action-cancel');
  await dialogGone(page);
  check('discovery: cancelling leaves the scan job', /Console scan fixture/.test(await body()));
  await page.click('[data-action=discovery-delete-scan]');
  await page.click('#action-submit');
  await dialogGone(page);
  await page.wait(`!document.querySelector('[data-action=discovery-delete-scan]')`, 'scan job removed');
  check('discovery: scan removal returns to the list', /No scans/.test(await body()));
  await hash(page, 'discovery/ct-watches');
  await page.click('[data-action=discovery-edit-watch]');
  check('discovery: the CT watch editor has a labeled source, an empty domain and fallback off',
    await page.visible('#discovery-edit-sourceId') && await scope('#discovery-edit-domain') === '' &&
    await page.visible('#discovery-edit-fallbackSourceId') && await scope('#discovery-edit-fallbackSourceId') === '');
  await page.fill('#discovery-edit-domain', 'paused.example.test');
  await page.click('#discovery-edit-paused');
  await page.click('#discovery-edit-submit');
  await dialogGone(page);
  await page.wait(`document.querySelector('[data-action=discovery-delete-watch]')`, 'paused watch');
  await page.click('#ct-watch-rows [data-entry]');
  await page.click('.entry-drawer .column-actions a');
  await page.wait(`document.querySelector('[data-action=discovery-delete-watch]') && !document.querySelector('#main tbody')`, 'paused watch detail');
  await page.click('[data-action=discovery-delete-watch]');
  check('discovery: deleting the watch explains the new review', /paused.example.test.*beginning/s.test(await page.text('#modal')));
  await page.click('#action-submit');
  await dialogGone(page);
  await page.wait(`location.hash === '#discovery/ct-watches' && document.querySelector('[data-action=discovery-edit-watch]') && !document.querySelector('[data-action=discovery-delete-watch]')`, 'back to the list after deleting the watch');
  check('discovery: deleting a watch keeps its provider available', /No domain watches/.test(await body()) && await page.visible('[data-action=discovery-edit-watch]'));
  await hash(page, 'discovery/sources');
  check('discovery: sources show the configured CT search and editable expiry window',
    /crt\.sh/.test(await body()) && await page.visible('[data-action=discovery-edit-policy]'));
  const source = { id: 'ct-fixture', kind: 'ct_log', name: 'Local CT', tlsRootStatus: 'missing', tokenConfigured: true,
    settings: { provider: 'cert_spotter', baseUrl: 'https://ct.example.test/' } };
  const watch = { id: 'watch-fixture', sourceId: source.id, domain: 'example.test', intervalSeconds: 3600,
    paused: false, lastRunId: 'job-ct-fixture', lastRunState: 'succeeded', lastPollPartial: true };
  const watchRules = [
    reply(prefix + '/sources', { scanAllowlist: [], items: [source] }),
    reply(prefix + '/ct-watches', { items: [watch] }),
    reply('/api/v1/jobs/' + watch.lastRunId, { id: watch.lastRunId, state: watch.lastRunState, updatedAt: observed.lastSeen }),
    reply(prefix + '/ct-watches/watch-fixture/issuances', { items: [
      { sighting: observed.id, names: observed.names, issuer: observed.issuer,
        notBefore: observed.notBefore, notAfter: observed.notAfter, class: 'unknown' },
      { sighting: matched.id, names: matched.names, issuer: matched.issuer,
        notBefore: matched.notBefore, notAfter: matched.notAfter, class: 'ours', origin: 'issued' },
      { sighting: 'imported-fixture', names: matched.names, issuer: matched.issuer,
        notBefore: matched.notBefore, notAfter: matched.notAfter, class: 'ours', origin: 'discovery_import' },
      { sighting: 'unparseable-fixture', names: [], class: 'unknown', problem: 'unparseable', issuanceId: 'bad-entry' },
    ] }),
  ];
  const run = {
    job: { id: 'job-scan-fixture', state: 'succeeded', updatedAt: observed.lastSeen },
    counts: { no_answer: 1, unavailable: 1 }, items: [{
      host: '127.0.0.1', port: 444, protocol: 'tls', intentAt: observed.firstSeen, attempts: 1, outcome: 'no_answer',
      cause: { code: 'discovery_scan_no_answer', severity: 'warning', summary: 'The endpoint did not answer before the scan deadline.' },
    }, {
      host: 'unresolved.example.test', port: 443, protocol: 'tls', intentAt: observed.firstSeen, attempts: 1, outcome: 'unavailable',
      cause: { code: 'discovery_scan_name_unresolved', severity: 'warning', summary: "The scan could not resolve the endpoint's name to an address." },
    }],
  };
  const runPath = prefix + '/scan-runs/' + run.job.id;
  await page.rules([...watchRules, reply(runPath, run)]);
  await page.eval('Vernimp.app.reload()');
  check('discovery: the source names missing TLS roots in plain language', /TLS roots missing/.test(await body()));
  check('discovery: the source lists its provider and token status', /Cert Spotter.*Token stored/.test(await body()));
  await page.shot('discovery-sources-1280');
  await hash(page, 'discovery/ct-watches');
  check('discovery: a completed CT poll can show a partial warning', /Completed.*Partial results/.test(await body()));
  check('discovery: a watch with missing TLS roots sends the operator to Sources before polling',
    await page.exists('[data-action=discovery-poll-ct][disabled]') && await page.exists('#main tbody a[href="#discovery/sources"]'));
  await page.shot('discovery-watches-1280');
  await hash(page, 'discovery/ct-watches/watch-fixture');
  check('discovery: watch results retain source, partial warning, job link and last job update',
    /Local CT.*Partial results/.test(await body()) && await page.exists('#main a[href="#jobs/job-ct-fixture"]') &&
    await page.exists(`#main .facts time[datetime="${observed.lastSeen}"]`));
  await page.shot('discovery-issuances-1280');
  const ctRows = await page.text('#main tbody');
  check('discovery: the CT watch labels issued, imported, and unknown issuances',
    ['Unknown', 'Issued by VERNIMP', 'Imported (claimed in Discovery)', 'Could not be parsed'].every((label) => ctRows.includes(label)));
  const headers = await page.eval(`[...document.querySelectorAll('#main th.fit')].map((h) => h.innerText.replace(/[↑↓↕]/, '').trim())`);
  check('discovery: the CT watch uses compact date columns', headers.includes('Not before') && headers.includes('Not after'));
  await page.size(390, 844);
  check('discovery: CT issuances fit at 390 px', (await page.eval(OVERFLOW)).scroll <= 0);
  await page.click('[data-action=discovery-ack-ct]');
  check('discovery: acknowledging one CT issuance asks for a note', await page.visible('#discovery-edit-note'));
  await page.fill('#discovery-edit-note', 'é'.repeat(251));
  await page.click('#discovery-edit-submit');
  check('discovery: acknowledgement checks UTF-8 bytes before sending', /at most 500 bytes/.test(await page.text('#modal')));
  await page.click('#discovery-edit-cancel');
  await page.size(1280, 900);
  await page.click('#ct-issuance-add');
  await page.fill('#ct-issuance-field', 'class');
  await page.fill('#ct-issuance-value', 'acknowledged');
  await page.click('#ct-issuance-apply');
  await page.wait(`document.querySelector('#main .empty')`, 'filtered CT results');
  check('discovery: a class with no results still reports partial coverage and can clear its filter',
    /Partial results.*Nothing matches/s.test(await body()) && await page.visible('#ct-issuance-reset'));
  await page.rules([
    reply(prefix + '/sources', { scanAllowlist: [], items: [{ ...source, tlsRootStatus: 'configured' }] }),
    reply(prefix + '/ct-watches/watch-fixture/poll', { id: watch.lastRunId }, 'POST', 202),
    ...watchRules, reply(runPath, run),
  ]);
  await hash(page, 'discovery/ct-watches');
  await page.click('[data-action=discovery-poll-ct]');
  await page.wait(`document.querySelector('#ct-issuance-add')`, 'issuances after the fixture poll');
  check('discovery: Poll now returns to the watched domain with a link to the job',
    await page.eval(`location.hash === '#discovery/ct-watches/watch-fixture'`) && await page.visible('#main a[href="#jobs/job-ct-fixture"]'));
  const retrying = { id: watch.lastRunId, createdAt: observed.firstSeen, updatedAt: observed.lastSeen, kind: 'discovery_ct_poll', state: 'queued', subjectType: 'discovery_ct_watch',
    subjectId: watch.id, steps: [{ name: 'poll', state: 'unknown', attempts: 2, error: 'unknown' }], nextRunAt: observed.lastSeen,
    cause: { code: 'discovery_ct_poll_failed', evidence: { host: 'ct.example.test' }, summary: 'The poll needs attention.' } };
  await page.rules([reply('/api/v1/jobs/' + watch.lastRunId, retrying), ...watchRules]);
  await hash(page, 'jobs/' + watch.lastRunId);
  check('discovery: queued CT retry names the domain and points to the watch',
    /Read public logs.*example.test.*try again automatically/s.test(await body()) &&
    !/needs attention|read back before/i.test(await body()) && await page.visible('#main a[href="#discovery/ct-watches/watch-fixture"]'));
  await page.wait(`document.querySelector('#toast').hidden`, 'prior deletion notice dismissed');
  await page.shot('discovery-poll-retry');
  await page.rules([...watchRules, reply(runPath, run)]);
  await hash(page, 'discovery/scan-runs/job-scan-fixture');
  const outcomes = await body();
  check('discovery: a successful scan shows no-answer counts and endpoint evidence',
    /Completed/.test(outcomes) && /No answer\s*1/.test(outcomes) && /did not answer before the scan deadline/.test(outcomes));
  check('discovery: unresolved names have their own endpoint evidence',
    /Unavailable\s*1/.test(outcomes) && /could not resolve the endpoint.s name/.test(outcomes));
  check('discovery: a completed scan with no certificates explains the outcome', /No certificate was recorded/.test(outcomes));
  const mixed = { ...run, counts: { ...run.counts, observed: 1 },
    items: [...run.items, { ...run.items[0], host: observed.host, port: observed.port, cause: null, outcome: 'observed',
      outcomeAt: observed.lastSeen, sightingId: observed.id, certificate: observed }] };
  await page.rules([...inventoryRules, reply(runPath, mixed)]);
  await page.eval('Vernimp.app.reload()');
  check('discovery: certificates first, issuer and expiry visible without opening a sighting',
    await scope('#scan-outcome') === 'observed' && /Local fixture issuer.*Expired/s.test(await body()) &&
    !/did not answer before the scan deadline/.test(await body()));
  await page.shot('discovery-mixed-1280');
  // Match a busy fleet scan while it is still collecting observations.
  const scanItem = (host, outcome, extra = {}) => ({ ...run.items[0], host, outcome, cause: null, ...extra });
  const fleet = { job: { ...run.job, state: 'running' }, counts: { intended: 3, observed: 7, no_answer: 12, unavailable: 193 },
    items: [
      ...Array.from({ length: 193 }, (_, i) => scanItem(`192.0.2.${i + 1}`, 'unavailable')),
      ...Array.from({ length: 12 }, (_, i) => scanItem(`timeout${i}.test`, 'no_answer')),
      ...Array.from({ length: 3 }, (_, i) => scanItem(`checking${i}.test`, 'intended')),
      ...Array.from({ length: 7 }, (_, i) => scanItem(`198.51.100.${i + 1}`, 'observed', { port: 443, sightingId: observed.id,
        outcomeAt: observed.lastSeen, certificate: { ...observed, names: [`portal-${i}.example.test`], notAfter: `203${i}-01-01T00:00:00Z` } })),
    ] };
  await page.rules([...inventoryRules, reply(runPath, fleet)]);
  await page.eval('Vernimp.app.reload()');
  check('discovery: seven observations remain prominent among 215 recorded endpoints',
    await page.eval(`document.querySelectorAll('#scan-rows tbody tr').length === 7`) && /Gaps \(205\)/.test(await body()));
  check('discovery: at desktop size the first seven results fit without scrolling',
    await page.eval(`document.querySelector('#scan-rows tbody tr:last-child').getBoundingClientRect().bottom <= innerHeight`));
  await page.shot('discovery-running-1280');
  await page.fill('#scan-outcome', 'gap');
  await page.click('#scan-next');
  check('discovery: paging pauses the display while the scan continues', /scan continues/.test(await body()) && await page.text('#scan-live') === 'Resume live updates');
  await page.click('#scan-live');
  await page.wait(`document.querySelector('#scan-live')?.textContent === 'Pause live updates'`, 'automatic updates resumed');
  await page.eval('Vernimp.app.reload()');
  check('discovery: a refresh keeps the page and filter for a running scan',
    await scope('#scan-outcome') === 'gap' && /51–100 of 205/.test(await body()));
  await page.fill('#scan-outcome', 'observed');
  await page.rules([...inventoryRules, reply(runPath, mixed)]);
  await page.eval('Vernimp.app.reload()');
  await page.fill('#scan-outcome', 'gap');
  check('discovery: the gaps filter keeps both reasons and hides observed endpoints',
    await page.eval(`document.querySelectorAll('#main tbody tr:not([hidden])').length === 2`) &&
    !await page.visible('#main tbody a[href^="#discovery/sightings/"]') && !await page.exists('#main tbody .cause-wide') &&
    /did not answer before the scan deadline/.test(await body()) && /could not resolve/.test(await body()));
  await page.fill('#scan-search', 'unresolved');
  check('discovery: searching filters within gaps', await page.eval(`document.querySelectorAll('#scan-rows tbody tr').length === 1`));
  await page.fill('#scan-search', '');
  await page.size(390, 844);
  check('discovery: a mixed run fits at 390 px', (await page.eval(OVERFLOW)).scroll <= 0);
  await page.shot('discovery-gaps-390');
  await contrast('gaps 390 px');
  await page.fill('#scan-outcome', 'observed');
  check('discovery: switching to observations opens the specific sighting',
    await page.visible('#main tbody a[href="#discovery/sightings/outside-fixture"]') && !await page.visible('#main tbody .cause-wide'));
  await page.click('#main tbody a[href="#discovery/sightings/outside-fixture"]');
  await page.wait(`document.querySelector('#main [data-action=monitor-claim]')`, 'monitoring option after reviewing a scan');
  await page.eval('history.back()');
  await page.wait(`document.querySelector('#scan-outcome')?.value === 'observed'`, 'returned to scan');
  await page.fill('#scan-outcome', 'gap');
  await page.fill('#scan-search', 'unresolved');
  await hash(page, 'discovery/scan-jobs');
  await page.eval('history.back()');
  await page.wait(`document.querySelector('#scan-outcome')?.value === 'gap'`, 'restored gaps');
  check('discovery: back keeps the search and outcome without sharing the query in the URL',
    await scope('#scan-search') === 'unresolved' && await page.eval(`!location.href.includes('unresolved') && document.querySelectorAll('#scan-rows tbody tr').length === 1`));
  await page.size(1280, 900);

  await page.rules([fault(prefix + '/sightings')]);
  await hash(page, 'discovery');
  check('discovery: a failed read gives a retry action', await page.visible('#main [data-action=reload-view]'));
  await page.rules(inventoryRules);
  await hash(page, 'overview');
  check('discovery: the Overview says how many certificates were found outside VERNIMP and links to them',
    /2 certificates found outside VERNIMP/.test(await body()) && await page.exists('#main a[href="#discovery?match=outside"]'), await body());
  await hash(page, 'discovery');
  const inventory = await page.text('#main tbody');
  await page.shot('discovery-inventory-1280');
  await page.click('#main details[data-detail=discovery-tasks] summary');
  check('discovery: populated inventory keeps source guidance available without hiding results',
    await page.visible('#main details a[href="#agents"]') && await page.visible('#main #discovery-add'));
  await page.click('#main details[data-detail=discovery-tasks] summary');
  check('discovery: the table shows all three match states', ['In VERNIMP', 'Possible match', 'Not managed'].every((state) => inventory.includes(state)));
  const fit = await page.eval(`(() => {
    const table = document.querySelector('#main table');
    return !!table && Math.abs(table.offsetWidth - table.parentElement.clientWidth) <= 1 &&
      table.querySelector('thead').offsetHeight === 48;
  })()`);
  check('discovery: the inventory table fills its panel and has the inventory heading', fit);
  for (const [width, height] of [[1280, 900], [390, 844]]) {
    await page.size(width, height);
    check(`discovery inventory at ${width} px: no sideways scroll`, (await page.eval(OVERFLOW)).scroll <= 0);
    for (const scheme of ['dark', 'light']) {
      await page.scheme(scheme);
      await contrast(`inventory ${width} px ${scheme}`);
    }
  }
  await hash(page, 'discovery/sightings/' + matched.id);
  check('discovery: the CT sighting explains why its precertificate matched',
    /VERNIMP issuance matched by\s*Matching precertificate fields/.test(await body()));
  check('discovery: a CT record cannot start monitoring without an address',
    !await page.exists('#main [data-action=monitor-claim]') && /Public logs show issuance/.test(await body()));
  await hash(page, 'discovery');
  await page.click('#discovery-scope-unmanaged');
  await page.wait(`document.querySelectorAll('#main tbody tr').length === 1`, 'filtered inventory');
  await page.click('#main tbody a');
  await page.click('.entry-drawer .column-actions a');
  await page.wait(`document.querySelector('#main h1')?.textContent === 'inventory.example.test'`, 'sighting detail');
  const detail = await body();
  check('discovery: a network sighting separates monitoring and managed renewal',
    /Monitor only/.test(detail) && /Renew it with VERNIMP/.test(detail) && await page.visible('#main [data-action=monitor-claim]') &&
    await page.exists('#main a[href="#agents"]') && await page.exists('#main a[href="#consumers/connections"]'));
  check('discovery: detail shows trust roots, fingerprint evidence and the finding in a wide cause box',
    /Configured issuer roots/.test(detail) && /Leaf fingerprint/.test(detail) && /certificate has expired/i.test(detail) &&
    await page.exists('#main .cause-wide'));
  check('discovery: the detail labels a legacy TLS negotiation and names its cipher',
    /TLS 1\.0 Weak transport/.test(detail) && /TLS_RSA_WITH_AES_128_CBC_SHA/.test(detail));
  check('discovery: Back to inventory retains the match scope',
    await page.exists('#main a[href="#discovery?match=unmanaged"]'));

  const profile = { id: 'fixture-profile', name: 'Fixture profile', source: 'acme', environment: 'lab', zones: ['example.test'] };
  await page.rules([
    ...inventoryRules, reply('/api/v1/ca-profiles', { caProfiles: [profile] }), reply('/api/v1/dns-profiles', { dnsProfiles: [profile] }),
    reply('/api/v1/consumers', { consumers: [] }), reply('/api/v1/connection-profiles', { connectionProfiles: [] }), reply('/api/v1/certificates', { certificates: [] }),
  ]);
  await page.eval(`document.querySelector('[data-action=discovery-claim]').focus()`);
  await page.click('[data-action=discovery-claim]');
  await page.wait(`document.querySelector('#takeover-name')`, 'takeover form');
  check('discovery: taking over prefills the observed name and the only certificate authority',
    await scope('#takeover-name') === observed.names[0] && await scope('#takeover-caProfileId') === profile.id);
  check('discovery: the takeover names the server and keeps a way out',
    (await page.text('dialog[open]')).includes(observed.host + ':443') && await page.visible('#takeover-cancel'));
  await page.key('Escape', 27);
  await dialogGone(page);
  check('discovery: Escape closes claim and returns focus to its action',
    await page.eval(`document.activeElement?.dataset.action === 'discovery-claim'`));

  const importPath = prefix + '/sightings/' + candidate.id + '/import-key';
  await page.rules([
    ...inventoryRules, reply('/api/v1/certificates', { certificates: [certificate] }),
    reply('/api/v1/approvals/preview', { required: 'none' }, 'POST'),
    reply(importPath, { error: 'The PFX password did not unlock the file.', cause: {
      code: 'discovery_pfx_password', tone: 'warning', summary: 'The PFX password did not unlock the file.', evidence: {},
    } }, 'POST', 400),
  ]);
  await hash(page, 'discovery/sightings/' + candidate.id);
  await page.click('[data-action=discovery-import]');
  await page.wait(`document.querySelector('#discovery-upload')`, 'import file form after approval preview');
  check('discovery: import provides a labeled password field and the alternative PEM format',
    await page.eval(`document.querySelector('#discovery-password')?.type === 'password'`));
  await page.fill('#discovery-format', 'pem');
  check('discovery: PEM import shows both file fields and hides the PFX password',
    await page.visible('#discovery-key') && await page.visible('#discovery-chain') && !await page.visible('#discovery-password'));
  await page.fill('#discovery-format', 'pfx');
  const setFile = (size) => page.eval(`(() => {
    const upload = new DataTransfer();
    upload.items.add(new File([new Uint8Array(${size})], 'fixture.pfx'));
    document.querySelector('#discovery-pfx').files = upload.files;
  })()`);
  await setFile(512 * 1024 + 1);
  await page.click('#discovery-import-submit');
  check('discovery: oversized files receive an inline refusal before upload',
    /exceeds 512 KiB/.test(await page.text('#discovery-import-error')) && !page.requests.some((r) => r.url.endsWith(importPath)));
  await setFile(32);
  await page.fill('#discovery-password', 'fixture-password');
  await page.click('#discovery-import-submit');
  await page.wait(`document.querySelector('#discovery-import-error')?.textContent.includes('did not unlock')`, 'password refusal');
  check('discovery: an import refusal clears the password and file inputs',
    await scope('#discovery-password') === '' && await scope('#discovery-pfx') === '');
  check('discovery import at 390 px: dialog fits the viewport', await page.eval(`(() => {
    const dialog = document.querySelector('#modal').getBoundingClientRect();
    return dialog.left >= 0 && dialog.right <= document.documentElement.clientWidth;
  })()`));
  await contrast('import refusal at 390 px light');
  await page.click('#discovery-import-cancel');

  await page.rules([
    ...inventoryRules,
    reply('/api/v1/certificates', { certificates: [{ ...certificate, environment: 'production' }] }),
    reply('/api/v1/approvals/preview', {
      action: 'import_existing', required: 'single_use', named: [{ type: 'certificate', id: certificate.id }],
      productionObjects: [`certificate ${certificate.id}`],
    }, 'POST'),
    reply('/api/v1/approvals', { id: 'approval_discovery_fixture' }, 'POST', 201),
  ]);
  await page.eval('Vernimp.app.reload()');
  await page.click('[data-action=discovery-import]');
  await page.wait(`document.querySelector('.approval-objects')?.textContent.includes('Candidate fixture')`, 'the named approval dialog');
  check('discovery: production import names the certificate before presenting file inputs',
    /single-use approval/i.test(await page.text('#modal-body')) && !await page.exists('#discovery-pfx'));
  const uploads = () => page.requests.filter((r) => r.url.endsWith(importPath)).length;
  const beforeApproval = uploads();
  await approve(page);
  await page.wait(`document.querySelector('#discovery-upload')`, 'the file form after approval');
  check('discovery: giving the approval opens the file form without uploading a key', uploads() === beforeApproval);
  await page.click('#discovery-import-cancel');
  const endpoint = {
    id: 'existing-fixture', sightingId: observed.id, host: observed.host, port: observed.port, protocol: observed.protocol,
    name: 'Existing service', address: 'inventory.example.test:443', intervalSeconds: 21600,
    latest: { checkedAt: observed.lastSeen, status: 'unreachable' },
    lastServed: { facts: observed, checkedAt: observed.firstSeen, fingerprint: observed.fingerprint, chainCompleteness: 'unknown' },
  };
  await page.rules([...inventoryRules,
    reply(prefix + '/monitored-endpoints', { endpoints: [endpoint] }),
    reply(prefix + '/monitored-endpoints/' + endpoint.id, { endpoint, findings: [], history: [] }),
  ]);
  await hash(page, 'discovery/sightings/' + observed.id);
  const savedLink = '#main a[href="#discovery/monitored-endpoints/existing-fixture"]';
  check('discovery: a monitored sighting links to its history instead of duplicating the monitor',
    await page.visible(savedLink) && /Unreachable/.test(await page.text(savedLink)) && !await page.exists('#main [data-action=monitor-claim]'));
  await page.shot('discovery-monitored-sighting-390');
  await page.click(savedLink);
  await page.wait(`document.querySelector('#main h1')?.textContent === 'Existing service'`, 'monitor detail');
  check('discovery: failed checks separate last known evidence from current verification',
    /Last known expiry/.test(await body()) && /current certificate is unknown/.test(await body()) &&
    !/Verified on the wire/.test(await body()) && await page.exists('#main a[href="#discovery/sightings/outside-fixture"]'));
  await page.size(390, 844);
  check('discovery: monitor details fit at 390 px', (await page.eval(OVERFLOW)).scroll <= 0);
  await page.rules([]);
  await page.size(1280, 900);
  await page.scheme('dark');
}
