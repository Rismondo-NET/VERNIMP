// The local harness supplies a separate Edge profile, the built-in sample inventory and
// simulated responses. Drive the UI by keyboard and overlap refreshes via the same handler.
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launch } from './browser.mjs';
import { startDevServer } from './devserver.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));

const MORE = '#main [popovertarget="certificates-more"]';

function keyboard(page) {
  const keys = { Tab: 9, Enter: 13, Escape: 27, ArrowUp: 38, ArrowDown: 40, ArrowLeft: 37, k: 75, ' ': 32 };
  async function press(key, modifiers = 0) {
    const event = { key, code: key === 'k' ? 'KeyK' : key === ' ' ? 'Space' : key, modifiers, windowsVirtualKeyCode: keys[key] };
    await page.cdp('Input.dispatchKeyEvent', { ...event, type: 'keyDown', text: key === 'Enter' ? '\r' : key === ' ' ? ' ' : '' });
    await page.cdp('Input.dispatchKeyEvent', { ...event, type: 'keyUp' });
  }
  const matches = selector => `document.activeElement.matches(${JSON.stringify(selector)})`;
  const focused = selector => page.wait(matches(selector), 'focus on ' + selector, 3000);
  async function tabTo(selector, reverse = false) {
    for (let i = 0; i < 32; i++) {
      if (await page.eval(matches(selector))) {
        assert.ok(await page.eval("document.activeElement.getClientRects().length && document.activeElement.matches(':focus-visible')"), selector);
        return;
      }
      await press('Tab', reverse ? 8 : 0);
    }
    assert.fail('Tab did not reach ' + selector);
  }
  const type = text => page.cdp('Input.insertText', { text });
  /** The form of a certificate without a system is in the menu "More" of the list. */
  async function newCertificate() {
    await tabTo(MORE);
    await press('Enter');
    await page.wait(matches(MORE) + " && document.querySelector('#certificates-more').matches(':popover-open')", 'the open menu', 3000);
    await tabTo('#certificates-more a[href="#certificates/new"]');
    await press('Enter');
    await focused('#certificate-form-name');
  }
  return { press, focused, tabTo, type, newCertificate };
}

test('keyboard workflows and the update hold', async t => {
  const outDir = mkdtempSync(join(tmpdir(), 'vernimp-keyboard-'));
  let dev, browser;
  t.after(async () => {
    await browser?.close();
    await dev?.stop();
    // On Windows a terminated server can still hold its executable while
    // the exit event is pending. Let Node deliver it before deleting files.
    if (dev && dev.child.exitCode === null && dev.child.signalCode === null) {
      await once(dev.child, 'exit', { signal: AbortSignal.timeout(5000) });
    }
    await rm(outDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  });
  dev = await startDevServer({ root, outDir, go: 'go' });
  browser = await launch({ spki: dev.info.tlsSpkiSha256, shots: outDir, profileRoot: outDir });

  await t.test('navigate, protect a draft, filter and inspect a certificate, search backwards and open approvals', async () => {
    const page = await browser.newPage();
    const { press, tabTo, focused, type, newCertificate } = keyboard(page);
    await page.goto(dev.info.url + '/?sample#overview');
    await page.wait("document.querySelector('#main h1')", 'overview');
    await press('Tab');
    await focused('.skip');
    await press('Enter');
    await focused('#main');
    await tabTo('#main-navigation a[href="#certificates"]', true);
    await press('Enter');
    await focused('#main');
    await newCertificate();
    await type('Draft');
    await press('Escape');
    await focused('[data-keep-editing]');
    await press('Tab', 8);
    await focused('#close-modal');
    await press('Tab', 8);
    await focused('[data-discard-edits]');
    await press('Escape');
    await focused('#certificate-form-name');
    assert.equal(await page.eval('document.activeElement.value'), 'Draft');
    await press('Escape');
    await focused('[data-keep-editing]');
    await press('Tab');
    await focused('[data-discard-edits]');
    await press('Enter');
    await focused(MORE); // the menu is closed again, so its button has the focus
    await tabTo('#certificate-filter');
    await type('no-matches');
    assert.match(await page.text('#certificate-rows'), /Nothing matches/);
    await tabTo('#certificate-reset');
    await press(' ');
    await focused('#certificate-filter');
    await type('vpn');
    await tabTo('#certificate-rows a[href="#certificates/crt_vpn"]');
    await press('Enter');
    await focused('#close-modal');
    await tabTo('.entry-drawer a[href="#certificates/crt_vpn"]', true);
    await press('Enter');
    await focused('#main');
    await press('k', 2);
    await focused('#task-query');
    await press('ArrowUp');
    await focused('#task-results li:last-child a');
    await press('ArrowDown');
    await focused('#task-query');
    await type('approvals');
    await press('ArrowDown');
    await focused('#task-results a[href="#approvals"]');
    await press('Enter');
    await focused('#main');
    assert.equal(await page.eval('location.hash'), '#approvals');
    assert.equal(await page.text('#main h1'), 'Approvals');
    await press('k', 2);
    await focused('#task-query');
    await type('deliveries');
    await press('Enter');
    await focused('#main');
    await tabTo('#main a[href="#deployments/dep_vpn2"]');
    await press('Enter');
    await focused('#main');
    await tabTo('#main a[href="#jobs/job_dep_vpn2"]');
    await press('Enter');
    await focused('#main');
    assert.match(await page.text('#main'), /vpn.example.test/i);
    assert.equal(await page.eval('location.hash'), '#jobs/job_dep_vpn2');
    assert.deepEqual(page.problems, []);
  });

  await t.test('compact menu, alert drawer and search restore their trigger on Escape', async () => {
    const page = await browser.newPage();
    const { press, tabTo, focused } = keyboard(page);
    await page.size(390, 844);
    await page.goto(dev.info.url + '/?sample#certificates');
    await page.wait("document.querySelector('#certificate-filter')", 'inventory');
    await tabTo('#find-task');
    await press('Enter');
    await focused('#task-query');
    await press('Escape');
    await focused('#find-task');
    await press('Tab');
    await focused('#open-alerts');
    await press('Enter');
    await focused('#close-alerts');
    await press('Escape');
    await focused('#open-alerts');
    await press('Tab');
    await focused('#nav-toggle');
    await press('Enter');
    await tabTo('#main-navigation a[href="#systems"]');
    await press('Escape');
    await focused('#nav-toggle[aria-expanded=false]');
    await press('Enter');
    await tabTo('#main-navigation a[href="#systems"]');
    await press('Enter');
    await focused('#main');
    assert.equal(await page.eval('location.hash'), '#systems');
    assert.equal(await page.visible('#main-navigation'), false);
    assert.deepEqual(page.problems, []);
  });

  await t.test('review update policy and an unresolved slot without submitting either form', async () => {
    const page = await browser.newPage();
    const { tabTo, focused, press } = keyboard(page);
    const now = '2026-12-11T09:00:00Z';
    const fixtures = {
      health: { status: 'ok' }, session: { user: { id: 'admin', name: 'Admin', role: 'admin', source: 'local' }, serverTime: now },
      updates: { hold: { active: false, effects: [] }, state: 'Up to date', installedVersion: 'test', actions: [] },
      'setup-guide': { autoOpen: false }, alerts: { alerts: [] },
      'settings/production-agent-updates': { default: 'manual', parallel_limit: 1, halted: [],
        slots: [{ state: 'unknown', update_id: 'sample', hostname: 'agent.example.test', host_id: 'agent', version: 'test', since: now }] },
    };
    await page.rules([...Object.entries(fixtures).map(([name, body]) => ({
      match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/' + name,
      fulfill: { body },
    })), { match: () => true, fulfill: { code: 403, text: 'Not available' } }]);
    await page.goto(dev.info.url + '/?fixture=policy#settings/updates');
    await page.wait("document.querySelector('[data-action=production-agent-policy]')", 'policy panel', 5000);
    await tabTo('.skip');
    await press('Enter');
    for (const [action, field] of [['production-agent-policy', 'production-agent-policy-default'],
      ['release-production-agent-slot', 'production-slot-release-reason']]) {
      const trigger = `[data-action="${action}"]`;
      await tabTo(trigger);
      await press('Enter');
      await focused('#' + field);
      assert.equal(await page.eval('document.activeElement.labels.length'), 1);
      assert.equal(await page.exists('#modal [id^="undefined"]'), false);
      await press('Escape');
      await focused(trigger);
    }
    assert.ok(page.requests.every(r => r.method === 'GET'));
    assert.deepEqual(page.problems, []);
  });

  const zero = { expiring: 0, liveExpiring: 0, liveStale: 0, windowExpiry: 0, windowInvalid: 0 };
  const held = { match: () => true, fulfill: { code: 503, text: 'platform update in progress' } };
  const offline = { match: () => true, fulfill: { code: 502, text: 'Unavailable' } };
  const free = { hold: { active: false, effects: [] }, state: 'Up to date', installedVersion: 'test', actions: [] };
  const paused = expiring => ({ ...free, state: 'Installing',
    hold: { active: true, effects: ['renewals'], localWarnings: { ...zero, expiring } } });
  const rule = (name, body) => ({
    match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/' + name,
    fulfill: { body },
  });
  async function session(role = 'viewer', route = 'settings/updates') {
    const page = await browser.newPage();
    await page.rules([rule('health', { status: 'ok' }),
      rule('session', { user: { id: 'local', name: 'Test', role, source: 'local' }, serverTime: '2026-12-11T09:00:00Z' }),
      rule('updates', route === 'certificates' ? free : paused(8)), rule('setup-guide', { autoOpen: false }),
      rule('certificates', { certificates: [] }), rule('ca-reissues', { reissues: [] }), rule('team-access', { teams: [] }), rule('alerts', { alerts: [] }),
      rule('ca-profiles', { caProfiles: [{ id: 'one', source: 'acme', name: 'Lab', environment: 'staging' }] }),
      rule('dns-profiles', { dnsProfiles: [] }), { match: () => true, fulfill: { code: 403, text: 'Unavailable' } }]);
    await page.goto(dev.info.url + '/?fixture=offline#' + route);
    await page.wait("document.querySelector('#main h1')", 'fixture loaded', 5000);
    return page;
  }

  for (const target of ['second input', 'second remove button', 'discard prompt']) {
    await t.test('late templates preserve focus and selection at the ' + target, async () => {
      const page = await session('admin', 'certificates');
      const { press, tabTo, focused, type, newCertificate } = keyboard(page);
      await page.eval(`(() => {
        const call = Vernimp.api.call;
        Vernimp.api.call = (op, ...args) => op === 'certificateTemplates' ? new Promise(done => {
          window.releaseTemplates = () => done({ templates: [{ id: 'default', name: 'Loaded',
            keyPolicies: ['ecdsa-p256'], sanTypes: ['dns'], allowWildcard: true }] });
        }) : call(op, ...args);
      })()`);
      await tabTo('.skip');
      await press('Enter');
      await newCertificate();
      const prompt = target === 'discard prompt';
      const button = target === 'second remove button';
      if (prompt) await tabTo('#certificate-form-names');
      else {
        await tabTo('[data-add-dns-name]');
        await press('Enter');
      }
      const input = prompt ? '#certificate-form-names' : '[data-dns-name-row] + [data-dns-name-row] [data-dns-name]';
      const selector = button ? '[data-dns-name-row] + [data-dns-name-row] [data-remove-dns-name]' : input;
      await focused(input);
      await type('sample.test');
      if (button) await press('Tab');
      else await press('ArrowLeft', 8);
      await focused(selector);
      if (prompt) {
        await press('Escape');
        await focused('[data-keep-editing]');
      }
      await page.eval('window.releaseTemplates()');
      await page.wait("document.querySelector('#certificate-form-templateId').textContent.includes('Loaded')", 'template redraw', 3000);
      if (prompt) {
        await focused('[data-keep-editing]');
        await press('Escape');
      }
      await focused(selector);
      await press('Escape');
      await focused('[data-keep-editing]');
      await press('Enter');
      await focused(selector);
      if (!button) {
        assert.deepEqual(await page.eval('((el) => [el.selectionStart, el.selectionEnd, el.selectionDirection])(document.activeElement)'), [10, 11, 'backward']);
        await type('t.org');
        assert.equal(await page.eval('document.activeElement.value'), 'sample.test.org');
      }
      assert.equal(await page.eval('Vernimp.ui.activeEditor().dirty'), true);
      assert.ok(page.requests.every(r => r.method === 'GET'));
      assert.deepEqual(page.problems, []);
    });
  }

  for (const late of ['success', 'failure']) {
    await t.test('a late ' + late + ' cannot undo a newer update status', async () => {
      const page = await session();
      await page.rules([rule('updates', free), rule('alerts', { alerts: [] }), offline]);
      await page.eval(`(() => {
        const call = Vernimp.api.call;
        Vernimp.api.call = (op, ...args) => {
          if (op !== 'updates') return call(op, ...args);
          Vernimp.api.call = call;
          return new Promise((resolve, reject) => {
            window.finishOld = () => ${late === 'success' ? 'resolve(' + JSON.stringify(paused(9)) + ')' : 'reject(new Error("Unavailable"))'};
          });
        };
        window.first = Vernimp.app.reload();
      })()`);
      await page.eval('Vernimp.app.reload()');
      assert.equal(await page.exists('#update-banner, #update-local-warnings, #stale-banner'), false);
      await page.eval('window.finishOld(); window.first');
      assert.equal(await page.exists('#update-banner, #update-local-warnings, #stale-banner'), false);
      assert.deepEqual(page.problems, []);
    });
  }

  await t.test('a second failed status read via Try again cannot revive warning counts', async () => {
    const page = await session('operator');
    const { press, tabTo } = keyboard(page);
    assert.match(await page.text('#update-banner'), /8 open local warnings/);
    await page.rules([offline]);
    await tabTo('[data-action=update-refresh]');
    await press('Enter');
    await page.wait("document.querySelector('#stale-banner')", 'first failure', 3000);
    await tabTo('#stale-banner button', true);
    await press('Enter');
    await page.wait("document.querySelector('#main [data-action=reload-view]')", 'second failure', 3000);
    assert.doesNotMatch(await page.text('#banners'), /8 open|hold is in place|update is in progress/);
    await page.rules([rule('updates', paused(3)), held]);
    await tabTo('#main [data-action=reload-view]');
    await press('Enter');
    await page.wait("document.querySelector('#update-banner')?.innerText.includes('3 open local warnings')", 'status restored', 3000);
    assert.match(await page.text('#update-local-warnings'), /3 open local warnings/);
    assert.deepEqual(page.problems, []);
  });

  for (const route of ['settings/updates', 'certificates']) {
    await t.test('open drawer on ' + route + ' follows status loss, recovery and end of hold without losing focus', async () => {
      const page = await session('viewer', route);
      const { press, tabTo, focused } = keyboard(page);
      await page.rules([rule('updates', paused(8)), held]);
      await tabTo('#open-alerts');
      await press('Enter');
      await page.wait("document.querySelector('#alerts-preview').innerText.includes('8 open')", 'held drawer', 3000);
      await tabTo('#refresh-alerts', true);
      for (const [rules, expected] of [
        [[offline], /unavailable/],
        [[rule('updates', paused(3)), held], /3 open local warnings/],
        [[rule('updates', free), rule('incidents', { incidents: [] }), rule('certificates', { certificates: [] }), offline], /Refresh alerts/],
      ]) {
        await page.rules(rules);
        await page.eval('Vernimp.app.reload()');
        await focused('#refresh-alerts');
        assert.match(await page.text('#alerts-preview'), expected);
        assert.doesNotMatch(await page.text('#alerts-preview'), /8 open/);
      }
      assert.doesNotMatch(await page.text('#alerts-preview'), /paused|open local warnings/);
      await press('Enter');
      await page.wait("document.querySelector('#alerts-preview').innerText.includes('Nothing needs you') && !document.querySelector('.alerts-links').hidden", 'normal drawer', 3000);
      assert.ok(page.requests.every(r => r.method === 'GET'));
      assert.deepEqual(page.problems, []);
    });
  }

  // The page clock follows serverTime of the session, so every age below is fixed.
  const warnings = {
    held: true, evaluatedAt: '2026-12-11T08:59:30Z', warnings: [
      { kind: 'liveExpiring', certificateName: 'Gateway certificate', consumerName: 'Gateway 01', endpoint: 'vpn.example.test:443',
        expiresAt: '2026-12-10T10:00:00Z', lastCheckedAt: '2026-12-11T06:00:00Z' },
      { kind: 'expiring', certificateName: 'Mail certificate', expiresAt: '2026-12-14T10:00:00Z', lastCheckedAt: null },
      { kind: 'liveStale', certificateName: '<b>Portal</b> ' + 'long-name-'.repeat(12), consumerName: 'Portal 01', endpoint: 'portal.example.test:8443',
        expiresAt: null, lastCheckedAt: null },
      { kind: 'windowInvalid', consumerName: 'Directory 01', expiresAt: null, lastCheckedAt: null },
      { kind: 'windowInvalid', certificateName: 'Relay certificate', consumerName: 'Relay 01', expiresAt: null, lastCheckedAt: null },
      { kind: 'windowExpiry', consumerName: 'Archive 01', expiresAt: '2026-12-20T10:00:00Z', lastCheckedAt: null },
    ],
  };
  const list = 'updates/expiry-warnings';
  const reads = page => page.requests.filter(r => new URL(r.url).pathname === '/api/v1/' + list).length;
  const drawer = "document.querySelector('#alerts-preview').innerText";

  await t.test('the held page opens the stored expiry warnings and gets focus back', async () => {
    const page = await session('viewer', 'certificates');
    const { press, tabTo, focused } = keyboard(page);
    await page.size(390, 844);
    await page.rules([rule('updates', paused(5)), rule(list, warnings), held]);
    await page.eval("location.hash = '#jobs'");
    const opener = '#main [data-action="show-expiry-warnings"]';
    await page.wait(`document.querySelector(${JSON.stringify(opener)})`, 'held page', 3000);
    assert.equal(reads(page), 0);
    await tabTo(opener);
    await press('Enter');
    await focused('#close-alerts');
    await page.wait(drawer + ".includes('Expiry warnings during the update')", 'stored list', 3000);
    const rows = await page.eval("[...document.querySelectorAll('#alerts-preview li')].map(li => li.innerText)");
    assert.equal(rows.length, 6);
    for (const [i, words] of [
      ['Gateway certificate', 'Served certificate has ended', 'Gateway 01 · vpn.example.test:443', 'Expired 10 Dec 2026', 'Last checked 11 Dec 2026'],
      ['Mail certificate', 'Certificate expires soon', 'Expires 14 Dec 2026', 'From the stored certificate'],
      ['<b>Portal</b>', 'Endpoint check out of date', 'Expiry not known', 'Never checked'],
      ['Directory 01', 'Invalid maintenance window'],
      ['Relay certificate', 'Invalid maintenance window', 'Relay 01'],
      ['Name not recorded', 'Archive 01', 'Certificate ends before deliveries resume', 'Expires 20 Dec 2026'],
    ].entries()) for (const word of words) assert.ok(rows[i].includes(word), word + ' in ' + rows[i]);
    assert.doesNotMatch(rows[3], /Expir|checked/);
    const text = await page.text('#alerts-preview');
    assert.match(text, /Stored data, not a live check\. Last evaluated 11 Dec 2026/);
    assert.match(text, /Other alerts return when the update ends/);
    assert.doesNotMatch(text, /out of date\./);
    assert.equal(await page.eval("document.querySelectorAll('#alerts-preview :is(a, button)').length"), 0);
    assert.equal(await page.visible('.alerts-links'), false);
    assert.equal(await page.visible('#clear-alerts'), false);
    assert.ok(await page.eval("(p => p.scrollWidth <= p.clientWidth)(document.querySelector('#alerts-panel'))"));
    assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'));
    await press('Escape');
    await focused(opener);
    assert.ok(page.requests.every(r => r.method === 'GET'));
    assert.deepEqual(page.problems, []);
  });

  await t.test('Platform updates opens the list, and status polls neither reload nor redraw it', async () => {
    const page = await session('operator');
    const { press, tabTo, focused } = keyboard(page);
    await page.rules([rule('updates', paused(5)), rule(list, { ...warnings, evaluatedAt: '2026-12-11T08:40:00Z' }), held]);
    const opener = '#main [data-action="show-expiry-warnings"]';
    await tabTo(opener);
    await press('Enter');
    await page.wait(drawer + ".includes('Mail certificate')", 'stored list', 3000);
    assert.match(await page.text('#alerts-preview'), /These warnings may be out of date\./);
    assert.equal(reads(page), 1);
    await page.eval("window.row = document.querySelector('#alerts-preview li')");
    await page.eval('Vernimp.app.reload()');
    await page.eval('Vernimp.app.reload()');
    assert.equal(reads(page), 1);
    assert.equal(await page.eval("window.row.isConnected"), true);
    // Without a pass since the start, and with nothing open.
    await page.rules([rule('updates', paused(0)), rule(list, { held: true, evaluatedAt: null, warnings: [] }), held]);
    await tabTo('#refresh-alerts', true);
    await press('Enter');
    await page.wait(drawer + ".includes('No open expiry warnings recorded')", 'empty list', 3000);
    assert.match(await page.text('#alerts-preview'), /Not evaluated since the server started\.[\s\S]*may be out of date/);
    await focused('#refresh-alerts');
    await press('Escape');
    await focused(opener);
    assert.deepEqual(page.problems, []);
  });

  await t.test('an unreadable list falls back to the counts and never looks empty', async () => {
    const page = await session('viewer');
    const { press, tabTo } = keyboard(page);
    await tabTo('#open-alerts');
    for (const body of [null, { held: false, evaluatedAt: null, warnings: [] }, { held: true }]) {
      await page.rules([rule('updates', paused(8)), ...(body ? [rule(list, body)] : []), held]);
      await press('Enter');
      await page.wait(drawer + ".includes('could not be loaded')", 'fallback', 3000);
      assert.match(await page.text('#alerts-preview'), /8 open local warnings/);
      assert.doesNotMatch(await page.text('#alerts-preview'), /No open/);
      await press('Escape');
    }
    assert.deepEqual(page.problems, []);
  });

  await t.test('a late list cannot return after the hold, a status loss or a newer answer', async () => {
    const page = await session('viewer');
    const { press, tabTo } = keyboard(page);
    await page.rules([rule('updates', paused(5)), rule(list, warnings), held]);
    await page.eval(`(() => {
      const call = Vernimp.api.call;
      window.late = [];
      Vernimp.api.call = (op, ...args) => op === 'heldExpiryWarnings'
        ? new Promise(done => window.late.push(name => done({ ...${JSON.stringify(warnings)}, warnings: [{ kind: 'expiring', certificateName: name, expiresAt: null, lastCheckedAt: null }] })))
        : call(op, ...args);
    })()`);
    await tabTo('#open-alerts');
    await press('Enter');
    await page.wait('window.late.length === 1', 'first read', 3000);
    await tabTo('#refresh-alerts', true);
    await press('Enter');
    await page.wait('window.late.length === 2', 'second read', 3000);
    await page.eval("window.late[1]('Newer')");
    await page.wait(drawer + ".includes('Newer')", 'newer answer', 3000);
    await page.eval("window.late[0]('Older')");
    assert.doesNotMatch(await page.text('#alerts-preview'), /Older/);
    // A lost status makes the list unknown. The recovered status reads it again.
    await page.rules([offline]);
    await page.eval('Vernimp.app.reload()');
    assert.match(await page.text('#alerts-preview'), /unavailable/);
    assert.doesNotMatch(await page.text('#alerts-preview'), /Newer/);
    await page.rules([rule('updates', paused(5)), held]);
    await page.eval('Vernimp.app.reload()');
    await page.wait('window.late.length === 3', 'read after recovery', 3000);
    await page.rules([rule('updates', free), rule('alerts', { alerts: [] }), offline]);
    await page.eval('Vernimp.app.reload()');
    await page.eval("window.late[2]('After the hold')");
    assert.match(await page.text('#alerts-preview'), /The update hold has ended/);
    assert.doesNotMatch(await page.text('#alerts-preview'), /After the hold/);
    assert.equal(await page.exists('#main [data-action="show-expiry-warnings"]'), false);
    assert.deepEqual(page.problems, []);
  });

  await t.test('a held viewer sees stored counts, unknown and zero, then a normal refresh', async () => {
    const page = await browser.newPage();
    const { press, tabTo, focused } = keyboard(page);
    const hold = { active: true, effects: ['renewals', 'deliveries'], since: '2026-12-11T08:30:00Z',
      localWarnings: { expiring: 2, liveExpiring: 1, liveStale: 3, windowExpiry: 1, windowInvalid: 1 } };
    const updates = { hold, state: 'Installing', installedVersion: 'test', actions: [] };
    const answers = { health: { status: 'ok', bootstrapRequired: false },
      session: { user: { id: 'reader', name: 'Viewer', role: 'viewer', source: 'local' }, serverTime: '2026-12-11T09:00:00Z' },
      updates };
    // The session already exists before the gate begins refusing new work.
    await page.rules([rule('health', answers.health), rule('session', answers.session),
      rule('updates', { ...updates, hold: { active: false, effects: [] } }),
      rule('team-access', { teams: [] }), rule('certificates', { certificates: [] }), rule('ca-reissues', { reissues: [] }), rule('alerts', { alerts: [] })]);
    await page.size(390, 844);
    await page.goto(dev.info.url + '/?fixture=hold#certificates');
    await page.wait("document.querySelector('#main h1')?.innerText === 'Certificates'", 'viewer inventory', 5000);
    await page.rules([rule('updates', updates), held]);
    await tabTo('#open-alerts');
    await press('Enter');
    await focused('#close-alerts');
    await page.wait("document.querySelector('#update-banner')?.innerText.includes('8 open local warnings')", 'hold banner', 5000);
    await page.wait("document.querySelector('#alerts-preview').innerText.includes('8 open local warnings')", 'held drawer', 3000);
    assert.equal(await page.visible('#clear-alerts'), false);
    assert.equal(await page.visible('.alerts-links'), false);
    assert.doesNotMatch(await page.text('#alerts-preview'), /Check the connection/);
    await press('Escape');
    await focused('#open-alerts');
    await tabTo('#nav-toggle');
    await press('Enter');
    await tabTo('#main-navigation a[href="#activity"]');
    await press('Enter');
    await focused('#main');
    await tabTo('#update-banner a', true);
    await press('Enter');
    await focused('#main');
    const summary = '#update-local-warnings';
    await page.wait("document.querySelector('#update-local-warnings')", 'held status', 3000);
    const text = await page.text(summary);
    for (const phrase of ['Latest certificate near or past expiry (2)', 'Last observed certificate near or past expiry (1)',
      'Endpoint check missing or out of date (3)', 'Certificate ends before deliveries resume (1)', 'Invalid maintenance window (1)',
      'Based on stored data']) assert.ok(text.includes(phrase), phrase);
    assert.equal(await page.exists('#update-actions'), false);
    assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'));
    await tabTo('#main [data-action="update-refresh"]');
    await page.rules([{ match: () => true, fulfill: { code: 502, text: 'Unavailable' } }]);
    await press('Enter');
    await page.wait("document.querySelector('#stale-banner')", 'temporary loss of update status', 3000);
    assert.equal(await page.visible(summary), false);
    assert.equal(await page.visible('#update-banner'), false);
    await page.rules([rule('updates', updates), held]);
    delete hold.localWarnings;
    await press('Enter');
    await page.wait("document.querySelector('#update-local-warnings')?.innerText.includes('unavailable')", 'unknown counts', 3000);
    await focused('[data-action="update-refresh"]');
    hold.localWarnings = zero;
    await press('Enter');
    await page.wait("document.querySelector('#update-local-warnings')?.innerText.includes('No open local warnings recorded')", 'zero warnings', 3000);
    await focused('[data-action="update-refresh"]');
    updates.hold = { active: false, effects: [] };
    updates.state = 'Up to date';
    await page.rules([rule('updates', updates), rule('alerts', { alerts: [] }),
      { match: () => true, fulfill: { code: 403, text: 'Not available' } }]);
    await press('Enter');
    await page.wait("!document.querySelector('#update-banner, #update-local-warnings')", 'end of hold', 3000);
    assert.ok(page.requests.every(r => r.method === 'GET'));
    assert.deepEqual(page.problems, []);
  });

  await t.test('no global warning read for a team-only session or a blocked sign-in', async () => {
    const page = await browser.newPage();
    const { tabTo, press } = keyboard(page);
    const health = { match: url => new URL(url).pathname === '/api/v1/health', fulfill: { body: { status: 'ok' } } };
    const held = { match: () => true, fulfill: { code: 503, text: 'platform update in progress' } };
    await page.rules([health, { match: url => new URL(url).pathname === '/api/v1/session',
      fulfill: { body: { user: { id: 'team', name: 'Team member', role: 'scoped' }, serverTime: '2026-12-11T09:00:00Z' } } }, held]);
    await page.goto(dev.info.url + '/?fixture=team#certificates');
    await tabTo('#open-alerts');
    await press('Enter');
    await page.wait("document.querySelector('#alerts-preview').innerText.includes('Alert details are paused')", 'team hold', 3000);
    assert.doesNotMatch(await page.text('#alerts-preview'), /local warning|expiry warning/i);
    assert.equal(await page.exists('[data-action="show-expiry-warnings"]'), false);
    await page.rules([health, held]);
    await page.goto(dev.info.url + '/?fixture=blocked');
    await page.wait("document.querySelector('#update-held')", 'held sign-in', 3000);
    assert.equal(await page.visible('#shell'), false);
    assert.ok(!page.requests.some(r => new URL(r.url).pathname.startsWith('/api/v1/updates')));
    assert.deepEqual(page.problems, []);
  });
});
