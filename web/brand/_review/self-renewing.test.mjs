// A certificate that a service renews by itself is information: it colours no system and says so on its page. An
// administrator can watch the service and stop again. The files on disk, a made-up server, no account.
// With VERNIMP_SHOTS set to a folder it also takes the pictures for a review.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { launch } from './browser.mjs';

const SHOTS = process.env.VERNIMP_SHOTS || '';
const causes = ['generic', 'windows_targets', 'worker', 'host_certificates'].map((name) => readFileSync(new URL(`../../static/causes/${name}.js`, import.meta.url), 'utf8')).join('\n');

/** Runs in the page. `world` is what the server has: the choices, and what the last inspection of app01 found. */
function install() {
  const V = window.Vernimp, demo = V.api.call, day = 864e5, at = (ms) => new Date(Date.now() + ms).toISOString();
  const NAME = 'Microsoft Entra private network connector', SERVICE = 'entra_connector', OLD = 'a1'.repeat(32), SQL = 'b2'.repeat(32), RDP = 'c3'.repeat(32);
  V.api.isSample = () => false;
  V.app.mode = 'live'; // A choice reads the page again, as with a server.
  window.make = (change = {}) => Object.assign(window.world = { calls: [], choices: [], role: 'admin', state: 'unsure', version: '1.1.43', end: at(-20 * day), seen: at(-9 * day), inspected: at(-3 * 36e5), sql: false, stale: false, leaked: false, leftover: false, reported: true, options: null }, change);
  make();
  // As the server says it: the choices that keep the connector quiet here, also when somebody turned the warnings on for all.
  const blocks = (all) => world.choices.filter((c) => !c.watched && (!c.hostId || c.hostId === 'app01') && (c.covers !== 'service' || c.value === SERVICE && (!all || c.hostId)));
  const quietOn = () => [...(blocks(true).length ? [{ hostId: 'app01', host: 'app01.example.test', blockedBy: blocks(true) }] : []),
    ...world.choices.filter((c) => !c.watched && c.hostId && c.hostId !== 'app01').map((c) => ({ hostId: c.hostId, host: c.host, blockedBy: [c] }))];
  const warns = () => watched() && !blocks().length;
  const watched = () => { const own = (id) => world.choices.find((c) => c.covers === 'service' && c.value === SERVICE && (c.hostId || '') === id); return !!(own('app01') || own(''))?.watched; };
  const alert = (id, title, text) => ({ id, level: 'amber', title, summary: text, cause: null, nextStep: 'Choose Inspect now.', page: '', object: { type: 'worker_host', id: 'app01', name: 'app01.example.test' }, certificates: [], alerts: [{ id, condition: id === 'sql' ? 'unmanaged_expiring:' + SQL : 'renewal_unseen' }], jobs: [], systems: [{ id: 'con_app01', name: 'app01.example.test' }] });
  const incidents = () => [world.sql && alert('sql', 'Certificate outside VERNIMP expires soon', 'SQL Server on app01.example.test uses a certificate that ends soon. VERNIMP does not manage it.'),
    warns() && alert('connector', 'Renewal of a certificate cannot be seen', `VERNIMP cannot see whether the ${NAME} on app01.example.test renewed its certificate.`)].filter(Boolean);
  const place = () => ({ bindingId: 'b_rdp', label: 'RDP listener', endpoint: 'app01.example.test:3389', serverName: 'app01.example.test', certificate: { id: 'crt_app01', name: 'app01.example.test' }, system: { id: 'con_app01', name: 'app01.example.test' }, consumerId: 'cns_app01',
    seen: world.stale ? 'stale' : 'right', currentVersion: 3, servedVersion: 3, servedNotAfter: at(71 * day), checkedAt: at(world.stale ? -5 * day : -36e5), attemptedAt: at(-36e5), chainResult: 'trusted', nameMatch: true, installedVersion: 3, installedAt: at(-19 * day) });
  const system = () => { const open = incidents(), act = open.length > 0; return { id: 'con_app01', name: 'app01.example.test', type: 'Windows computer', via: 'agent', address: 'app01.example.test', environment: 'staging', paused: false, seen: place().seen, certificates: 1,
    status: world.leaked ? { level: 'red', code: 'leaked' } : act ? { level: 'amber', code: 'act' } : world.stale ? { level: 'grey', code: 'not_seen' } : { level: 'green', code: 'ok' }, ...(act && !world.leaked && { reason: { text: world.sql ? 'SQL Server: certificate ends soon' : `${NAME}: renewal cannot be seen`, decision: false } }), ...(!act && world.stale && { place: place() }),
    servedNotAfter: place().servedNotAfter, lastCheckedAt: place().checkedAt, consumers: [{ id: 'cns_app01', name: 'app01.example.test' }], connectionId: 'con_app01', hostId: 'app01', agent: { state: 'active', lastSeenAt: at(-4e4), version: world.version }, places: [place()], incidents: open, incident: open[0] }; };
  const host = () => ({ id: 'app01', hostname: 'app01.example.test', address: '192.0.2.10', environment: 'staging', state: 'active', mode: 'deliver', agent_version: world.version, windows_payload_version: world.version, last_seen: at(-4e4), not_after: at(60 * day), created: at(-90 * day), connection_profile_id: 'con_app01',
    fingerprint: 'ab'.repeat(32), agent_update_supported: true, agent_update_policy: 'manual', windows_role_report: 'managed:rdp_listener', windows_roles: 'rdp_listener', agent_updates: { available_version: '1.1.53', available_sha256: 'cd'.repeat(32), latest: null },
    certificatesElsewhere: world.choices.filter((c) => !c.hostId || c.hostId === 'app01'), certificateStates: world.state === 'unsure' ? [{ fingerprint: OLD, state: 'unsure' }] : warns() ? [] : [{ fingerprint: OLD, state: watched() ? 'elsewhere' : 'renews_itself' }],
    selfRenewing: world.state === 'absent' ? [] : [{ service: SERVICE, name: NAME, state: world.state, watched: watched(), warns: warns(), blockedBy: blocks(), ...(world.end && { last: { fingerprint: OLD, notAfter: world.end, ...(world.leftover && { leftover: true }), seenAt: world.state === 'read' ? world.inspected : world.seen } }) }],
    observations: { bindings: [], inventory: { observed_at: world.inspected, job_id: 'job_i', result: { certificates: [{ fingerprint: RDP, not_after: at(71 * day), details: { common_name: 'app01.example.test', issuer: 'Example CA' } },
        ...(world.state === 'read' && world.end ? [{ fingerprint: OLD, not_after: world.end, details: { common_name: 'connector.example.test', issuer: 'Example Connector CA' } }] : [])],
      discovery: { coverage: { rdp_listener: 'read' }, uses: [{ provider: 'rdp_listener', place: 'RDP-Tcp', label: 'RDP-Tcp', fingerprint: RDP }], services: !world.reported ? null : [
        ...(world.state === 'absent' ? [] : [{ service: SERVICE, state: world.state === 'unsure' ? 'partial' : 'read', uses: [{ place: world.state === 'read' ? 'Connector certificate' : 'Connector identity', fingerprint: OLD, not_after: world.end }] }]),
        ...(world.sql ? [{ service: 'sql_server', state: 'read', uses: [{ place: 'MSSQLSERVER', fingerprint: SQL, not_after: at(5 * day) }] }] : [])] } } } } });
  const consumer = async () => { const c = structuredClone(await demo('consumer', { params: { id: 'cns_fw' } })), b = c.bindings[0];
    Object.assign(b, { id: 'b_rdp', kind: 'rdp_listener', params: {}, label: 'RDP listener', certificateId: 'crt_app01', certificateName: 'app01.example.test' });
    const d = b.deployment; Object.assign(d, { state: 'succeeded', consumerId: 'cns_app01', certificateId: 'crt_app01', certificateName: 'app01.example.test', versionNumber: b.versions[0].number, bindings: [{ ...d.bindings[0], bindingId: 'b_rdp' }] });
    return Object.assign(c, { id: 'cns_app01', name: 'app01.example.test', adapterType: 'hostagent', connection: 'app01.vernimp.invalid:443', connectionProfileId: 'con_app01', bindings: [b], actions: { ...c.actions, remove: { allowed: true } } }); };
  const answers = {
    system, systems: () => ({ systems: [system()] }), consumer, consumers: async () => ({ consumers: [await consumer()] }), host, hosts: () => ({ hosts: [host()], updates: {}, enrollmentCodes: { items: [] } }), incidents: () => ({ incidents: incidents(), count: incidents().length }),
    connectionProfiles: async () => ({ connectionProfiles: [{ ...(await demo('connectionProfiles')).connectionProfiles[0], id: 'con_app01', name: 'app01.example.test', adapter: 'hostagent', host: 'app01.vernimp.invalid' }] }),
    adapters: async () => ({ adapters: [...(await demo('adapters')).adapters, { type: 'hostagent', display_name: 'Windows computer', config_schema: [], binding_kinds: [{ kind: 'rdp_listener', params: [], description: 'Certificate of the RDP listener' }], capabilities: { async_external_actor: true, supports_dry_run: true, can_rollback: true } }] }),
    certificates: () => ({ certificates: [{ id: 'crt_app01', name: 'app01.example.test', systems: [{ id: 'con_app01' }], bindings: [], next: { kind: 'renew', at: at(41 * day) } }] }), alerts: () => ({ alerts: [] }), jobs: () => ({ jobs: [] }), deployments: () => ({ deployments: [] }), teamAccess: () => ({ teams: [] }), approvals: () => ({ approvals: [] }),
    certificatesElsewhere: () => ({ choices: world.choices.map((c) => ({ ...c, ...(!c.watched && { count: 1 }) })), selfRenewing: [{ id: SERVICE, name: NAME, quietOn: quietOn() }] }),
    hostCertificateElsewhereOptions: () => ({ options: world.options || [] }),
    // As the server keeps them: the choice for one computer comes before the one for all, and "not on any computer" ends them all.
    setCertificatesElsewhere: (_params, { hostId = '', covers, value, elsewhere }) => {
      const mine = (c) => c.covers === covers && c.value === value && (c.hostId || '') === hostId, all = world.choices.find((c) => c.covers === covers && c.value === value && !c.hostId);
      world.choices = world.choices.filter((c) => !mine(c));
      const without = !!hostId && !!all?.watched;
      if (without === elsewhere) world.choices.unshift({ ...(hostId && { hostId, host: 'app01.example.test' }), covers, value, name: NAME, by: 'Alex Example', at: at(0), ...(!elsewhere && { watched: true }) });
      return {};
    },
  };
  V.api.call = async (name, options = {}) => { world.calls.push([name, options.body]); return Object.hasOwn(answers, name) ? answers[name](options.params || {}, options.body) : demo(name, options); };
  window.words = (e) => e?.textContent.replace(/\s+/g, ' ').trim() || '';
}

test('a certificate that its service renews by itself', async (t) => {
  const browser = await launch({ spki: '', shots: SHOTS || tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage({ scheme: 'light' });
  await page.goto(new URL('../../static/index.html?sample#overview', import.meta.url).href);
  await page.wait("document.querySelector('#main h1')", 'the console', 8000);
  await page.eval(`${causes}\n(${install})()`);
  const run = async (body) => JSON.parse(await page.eval(`(async()=>{${body}})().then((x) => JSON.stringify(x ?? null))`));
  /** Opens a page the way a person does, coming from another one. */
  const open = async (hash, ready) => {
    await page.eval(`location.hash = '#jobs'`);
    await page.wait(`!document.querySelector(${JSON.stringify(ready)})`, 'another page');
    await page.eval(`location.hash = ${JSON.stringify(hash)}`);
    await page.wait(`document.querySelector(${JSON.stringify(ready)})`, hash, 8000);
  };
  const unfold = () => page.eval(`for (const id of ['system-access', 'agent-found']) document.getElementById(id).open = true`);
  const row = () => page.text('.self-renewing');
  const answer = () => run(`const a = document.querySelector('.answer'); return [a.className, words(a.querySelector('.answer-says')), words(a)]`);
  const listed = () => run(`return words(document.querySelector('tbody td[data-label=State]'))`);
  const scene = async (change) => { await page.eval(`void make(${JSON.stringify(change || {})})`); };
  const show = async () => { await open('#systems/con_app01', '.answer'); await unfold(); await page.wait(`document.querySelector('.self-renewing, #agent-found .fold-body')`, 'what was found'); };
  /** The number at the bell, read again as the page does every few seconds. */
  const bell = () => run(`await Vernimp.app.reload(); return words(document.querySelector('#open-alerts')).replace(/\\D+/g, '')`);
  const pictures = async (name, root) => {
    if (!SHOTS) return;
    for (const scheme of ['light', 'dark']) for (const width of [390, 1280, 1920]) {
      await page.scheme(scheme); await page.size(width, 900);
      await page.eval(root ? `document.querySelector(${JSON.stringify(root)})?.scrollIntoView({ block: 'center' })` : 'scrollTo(0, 0)');
      await page.shot(`${name}-${width}-${scheme}`, { viewport: !!root });
    }
    await page.scheme('light'); await page.size(1280, 900);
  };

  await t.test('the connector colours nothing, and its row says what is known and what is not', async () => {
    await scene();
    await open('#systems', 'tbody .state');
    assert.equal(await listed(), 'Right certificate');
    assert.equal(await bell(), '0');
    await pictures('list-quiet');
    await show();
    const [level, says, all] = await answer();
    assert.equal(level, 'answer is-green');
    assert.match(says, /^The right certificate is served, until /);
    assert.doesNotMatch(all, /connector/i);
    const text = await row();
    assert.match(text, /renews its certificate by itself\. VERNIMP does not warn about it\. Warn about this service….* Computer inspected .*\. Not known whether it was renewed since\. Agent 1\.1\.43 cannot read which certificate the service uses\. Version 1\.1\.44 or later can\.\s*Update the agent to 1\.1\.53…/);
    assert.match(await run(`return words(document.querySelector('.self-renewing').closest('tr').children[1])`), /^Last seen in use \d/);
    assert.match(text, /Update the agent to 1\.1\.53…/);
    assert.doesNotMatch(text, /stopped renewing|Handled elsewhere/);
    assert.equal(await run(`return document.querySelector('.self-renewing').closest('tr').querySelectorAll('.chip').length`), 0, 'no warning colour');
    await pictures('system-quiet');
    await pictures('connector-quiet', '.self-renewing');
  });

  await t.test('each thing that is not known has its reason, and a next step only where there is one', async () => {
    for (const [change, said, step] of [
      [{ state: 'read' }, /^The service renews its certificate by itself\. VERNIMP does not warn about it\./, ''],
      [{ state: 'unsure', version: '1.1.46' }, /could not read the settings of the service/, 'Inspect now'],
      [{ state: 'unread', version: '1.1.46' }, /could not read the certificate that the service uses/, 'Inspect now'],
      [{ state: 'unsure', version: '1.1.46', reported: false }, /The last inspection says nothing about the service\./, 'Inspect now'],
      [{ state: 'unsure', version: '1.1.46', leftover: true }, /could not read the settings of the service/, 'Inspect now'],
      [{ state: 'unsure', version: '1.1.43', end: '' }, /Version 1\.1\.44 or later can\./, 'Update the agent to 1.1.53…'],
    ]) {
      await scene(change); await show();
      assert.match(await row(), said, JSON.stringify(change));
      const found = await run(`return [...document.querySelectorAll('.self-renewing .actions button')].map(words)`);
      assert.equal(found.length, step ? 1 : 0, JSON.stringify(found));
      assert.ok(!step || found[0].startsWith(step), found[0]);
      const cells = await run(`return words(document.querySelector('.self-renewing').closest('tr'))`);
      if ('end' in change) assert.match(cells, /No certificate seen yet/);
      assert.equal(/Found in the certificate store \d/.test(cells), !!change.leftover, cells);
    }
  });

  await t.test('watch the service on this computer, and stop again', async () => {
    await scene(); await show();
    await page.click('[data-action="service-watch"]');
    await page.wait(`document.querySelector('#service-watch')`, 'the dialog');
    assert.match(await page.text('#modal'), /Warn about this service.*Only app01\.example\.test.*All computers.*Turns on warnings for app01\.example\.test\. They appear in Systems and in mails\.\s*Cancel\s*Turn on warnings/);
    await pictures('watch-dialog', '#modal');
    await page.click('#service-watch [type=submit]');
    await page.wait(`/is-amber/.test(document.querySelector('.answer')?.className)`, 'the state after the choice');
    const [, says, all] = await answer();
    assert.equal(says, 'Microsoft Entra private network connector: renewal cannot be seen.');
    assert.match(all, /The right certificate is served, until /);
    await unfold();
    assert.match(await row(), /Warnings on\. Stop warning.* Chosen by Alex Example/);
    assert.deepEqual(await run(`return world.calls.filter(([name]) => name === 'setCertificatesElsewhere').map(([, body]) => body)`), [{ hostId: 'app01', covers: 'service', value: 'entra_connector', elsewhere: false }]);
    await pictures('system-watched');
    await pictures('connector-watched', '.self-renewing');
    await open('#systems', 'tbody .state');
    assert.equal(await listed(), 'Microsoft Entra private network connector: renewal cannot be seen');
    await pictures('list-watched');
    await show();
    await page.click('[data-action="service-unwatch"]');
    await page.wait(`/is-green/.test(document.querySelector('.answer')?.className)`, 'the state without the choice');
    assert.match(await row(), /VERNIMP does not warn about it\./);
  });

  await t.test('for all computers the dialog names the one that stays quiet, and Settings lists and ends the choice', async () => {
    await scene({ choices: [{ hostId: 'db02', host: 'db02.example.test', covers: 'service', value: 'entra_connector', name: 'Microsoft Entra private network connector', by: 'Kim Example', at: '2026-11-02T09:00:00Z' }] });
    await open('#settings/policy', '.panel:has(#quiet) table');
    assert.match(await page.text('.panel:has(#quiet)'), /Services that renew their certificate by themselves.*All computers\s*Warnings off\s*Turn on warnings…/);
    await page.click('.panel:has(#quiet) [data-action="service-watch"]:not([data-id])');
    await page.wait(`document.querySelector('#service-watch')`, 'the dialog');
    assert.match(await page.text('#modal'), /on all computers.*None come yet on db02\.example\.test \(this service is handled elsewhere\)\. To be warned there too, take that choice back in Renewal policy\./);
    await page.click('#service-watch [type=submit]');
    await page.wait(`document.querySelector('.panel:has(#quiet) [data-action="service-unwatch"]')`, 'the choice in the list');
    assert.match(await page.text('.panel:has(#quiet)'), /All computers\s*Warnings on\s*Not on db02\.example\.test \(this service is handled elsewhere\)\s*Alex Example/);
    await pictures('settings', '.panel:has(#quiet)');
    await page.click('.panel:has(#quiet) [data-action="service-unwatch"]');
    await page.wait(`document.querySelector('.panel:has(#quiet) [data-action="service-watch"]:not([data-id])')`, 'the list without the choice');
  });

  await t.test('a choice that keeps the certificate quiet is named before and after the warnings are turned on', async () => {
    const quiet = (covers, value, name) => ({ hostId: covers === 'issuer' ? '' : 'app01', host: 'app01.example.test', covers, value, name, by: 'Kim Example', at: '2026-11-02T09:00:00Z' });
    for (const [choice, why] of [
      [quiet('certificate', 'a1'.repeat(32), ''), 'this certificate is handled elsewhere'],
      [quiet('issuer', 'Example Connector CA', 'Example Connector CA'), 'certificates from Example Connector CA are handled elsewhere'],
      [quiet('computer', '', ''), 'all warnings are off for the whole computer'],
    ]) {
      await scene({ choices: [choice] }); await show();
      await page.click('[data-action="service-watch"]');
      await page.wait(`document.querySelector('#service-watch')`, 'the dialog');
      assert.ok((await page.text('#modal')).includes(`None come yet: ${why}. To be warned, take that choice back in Renewal policy.`), await page.text('#modal'));
      if (choice.covers === 'certificate') await pictures('dialog-blocked', '#modal');
      await page.click('#service-watch input[value="all"]');
      await page.wait(`words(document.querySelector('#service-watch-effect')).includes(${JSON.stringify(`None come yet on app01.example.test (${why}). To be warned there too, take that choice back in Renewal policy.`)})`, 'the same for all computers');
      await page.click('#service-watch input[value="here"]');
      await page.click('#service-watch [type=submit]');
      await page.wait(`words(document.querySelector('.self-renewing')).includes('Warnings on, but none come')`, 'the state after the choice');
      assert.ok((await page.text('body')).includes(`for app01.example.test. None come yet: ${why}. To be warned, take that choice back in Renewal policy.`), 'the message');
      const text = await row();
      assert.ok(text.includes(`Warnings on, but none come: ${why}. See what is quiet`), text);
      assert.equal(await run(`return document.querySelector('.self-renewing a[href="#settings/policy"]')?.textContent`), 'See what is quiet');
      assert.equal(await run(`return document.querySelector('.self-renewing a[href="#settings/policy"]').closest('p').contains(document.querySelector('[data-action="service-unwatch"]'))`), false, 'two links do not read as one');
      assert.equal((await answer())[0], 'answer is-green');
      await unfold();
      if (choice.covers === 'certificate') await pictures('connector-blocked', '.self-renewing');
      await open('#settings/policy', '.panel:has(#quiet) table');
      assert.ok((await page.text('.panel:has(#quiet)')).includes(`Warnings on, but none come: ${why}`));
    }
  });

  await t.test('the headline has the words of what gives the colour, also beside another warning', async () => {
    await scene({ sql: true, leaked: true }); await show();
    const [level, says, all] = await answer();
    assert.deepEqual([level, says], ['answer is-red', 'Key leaked.']);
    assert.match(all, /SQL Server on app01\.example\.test uses a certificate that ends soon/);
    await pictures('system-leaked');
    await open('#systems', 'tbody .state');
    assert.equal(await listed(), 'Key leaked');
  });

  await t.test('links and buttons that wrap stand in line with the text, and sections keep their distance', async () => {
    await scene(); await show(); await page.size(390, 900);
    // Where the words of a control start, against the start of the text around it.
    const off = (selector, root) => run(`const e = document.querySelector(${JSON.stringify(selector)}), r = document.createRange(); r.selectNodeContents(e);
      return Math.round(10 * (r.getClientRects()[0].left - e.closest(${JSON.stringify(root)}).getBoundingClientRect().left)) / 10`);
    assert.equal(await off('[data-action="service-watch"]', 'p'), 0);
    // Whether it wraps depends on the font. A line of its own is what is checked here.
    await run(`document.querySelector('#host-certificate-watch button').before(document.createElement('br'))`);
    assert.equal(await off('#host-certificate-watch button', 'p'), 0);
    assert.equal(await run(`const e = document.querySelector('[data-action="check-system"]'); return e.getBoundingClientRect().left - e.closest('p').getBoundingClientRect().left`), 0);
    assert.ok(await run(`return document.querySelector('[data-action="service-watch"]').getBoundingClientRect().height >= 44`), 'the target keeps its size');
    await page.size(1280, 900);
    await open('#settings/policy', '.panel:has(#quiet) h3');
    assert.ok(await run(`const h = document.querySelector('.panel:has(#quiet) h3'); return h.getBoundingClientRect().top - h.previousElementSibling.getBoundingClientRect().bottom >= 20`), 'the distance between two sections');
  });

  await t.test('what else asks for a person is the headline, never a good sentence in its colour', async () => {
    for (const change of [{ sql: true }, { sql: true, stale: true }]) {
      await scene(change); await show();
      const [level, says, all] = await answer();
      assert.deepEqual([level, says], ['answer is-amber', 'SQL Server: certificate ends soon.']);
      assert.match(all, change.stale ? /The right certificate was served on .* Now it is not known\./ : /The right certificate is served, until /);
      assert.equal(all.split('SQL Server: certificate ends soon').length, 2, 'it is said once');
      await open('#systems', 'tbody .state');
      assert.equal(await listed(), 'SQL Server: certificate ends soon');
    }
    await scene({ sql: true }); await show();
    assert.equal(await bell(), '1');
    await pictures('system-sql');
  });

  await t.test('Settings Warn again on a self-renewing service opens the dialog and names blocking choices (M3)', async () => {
    const NAME = 'Microsoft Entra private network connector';
    // Global watch on, local stop on app01, plus an issuer mute that keeps app01 quiet.
    await scene({
      choices: [
        { covers: 'service', value: 'entra_connector', name: NAME, by: 'Alex Example', at: '2026-11-01T09:00:00Z', watched: true },
        { hostId: 'app01', host: 'app01.example.test', covers: 'service', value: 'entra_connector', name: NAME, by: 'Kim Example', at: '2026-11-02T09:00:00Z' },
        { covers: 'issuer', value: 'Example Connector CA', name: 'Example Connector CA', by: 'Kim Example', at: '2026-11-02T09:00:00Z' },
      ],
    });
    await open('#settings/policy', '.panel:has(#quiet) table');
    assert.match(await page.text('.panel:has(#quiet)'), /Each certificate of Microsoft Entra private network connector.*app01\.example\.test.*Warn again…/);
    await pictures('settings-m3', '.panel:has(#quiet)');
    await page.click('.panel:has(#quiet) table:first-of-type [data-action="service-watch"]');
    await page.wait(`document.querySelector('#service-watch')`, 'the dialog from Settings');
    const modal = await page.text('#modal');
    assert.match(modal, /Warn about this service on app01\.example\.test/);
    assert.ok(modal.includes('None come yet: certificates from Example Connector CA are handled elsewhere. To be warned, take that choice back in Renewal policy.'), modal);
    assert.equal(await run(`return document.querySelectorAll('#service-watch input[name="where"]').length`), 0, 'global watch is already on');
    await page.click('#service-watch [type=submit]');
    await page.wait(`!document.querySelector('#service-watch')`, 'dialog closes');
    const bodyText = await page.text('body');
    assert.doesNotMatch(bodyText, /VERNIMP warns again\./);
    assert.ok(bodyText.includes('None come yet: certificates from Example Connector CA are handled elsewhere'), bodyText);
    assert.deepEqual(await run(`return world.calls.filter(([name]) => name === 'setCertificatesElsewhere').map(([, body]) => body)`),
      [{ hostId: 'app01', covers: 'service', value: 'entra_connector', elsewhere: false }]);

    // Legacy global service mute also opens the dialog for all computers instead of silently enabling global watch.
    await scene({
      choices: [{ covers: 'service', value: 'entra_connector', name: NAME, by: 'Kim Example', at: '2026-11-02T09:00:00Z' }],
    });
    await open('#settings/policy', '.panel:has(#quiet) table');
    await page.click('.panel:has(#quiet) table:first-of-type [data-action="service-watch"]');
    await page.wait(`document.querySelector('#service-watch')`, 'legacy global mute dialog');
    assert.match(await page.text('#modal'), /Warn about this service on all computers/);
    await page.click('#service-watch button[type="button"]');
    await page.wait(`!document.querySelector('#service-watch')`, 'cancel closes without saving');
    assert.deepEqual(await run(`return world.calls.filter(([name]) => name === 'setCertificatesElsewhere')`), []);
  });

  await t.test('Handled elsewhere says that a choice of one computer stays', async () => {
    const NAME = 'Microsoft Entra private network connector';
    const FP = 'a1'.repeat(32);
    await scene({
      state: 'read',
      end: new Date(Date.now() + 100 * 864e5).toISOString(),
      choices: [{ hostId: 'app01', host: 'app01.example.test', covers: 'service', value: 'entra_connector', name: NAME, by: 'Alex Example', at: '2026-11-01T09:00:00Z', watched: true }],
      options: [
        { covers: 'service', value: 'entra_connector', name: NAME, here: { ends: 0 }, everywhere: { ends: 0, remains: [NAME] } },
        { covers: 'certificate', value: FP, name: 'connector.example.test', here: { ends: 0 }, everywhere: { ends: 0 } },
      ],
    });
    await show();
    await page.click(`[data-action="host-certificate-elsewhere"][data-fingerprint="${FP}"]`);
    await page.wait(`document.querySelector('#host-elsewhere')`, 'handled elsewhere dialog');
    assert.match(await page.text('#host-elsewhere-effect'), /^No open warning ends\. Later ones are quiet too/);
    await page.click('#host-elsewhere input[name="where"][value="all"]');
    await page.wait(`words(document.querySelector('#host-elsewhere-effect')).includes('its own choice')`, 'the choices that stay');
    assert.match(await page.text('#host-elsewhere-effect'), /^No open warning ends\. app01\.example\.test has its own choice and still warns, also about later certificates\. To stop that, choose Only app01\.example\.test\.$/);
    await pictures('elsewhere-watches', '#modal');
    await page.click('#host-elsewhere [type=submit]');
    await page.wait(`!document.querySelector('#host-elsewhere')`, 'the dialog closes');
    assert.match(await page.text('body'), /Warnings are off where a computer has no choice of its own\. app01\.example\.test still warns\./);
    assert.match(await row(), /Warnings on\./);
  });
});
