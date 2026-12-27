// Headless Edge against the local devserver, with a different read-only session
// fixture for each role. --screens uses an isolated temporary directory.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { leafKeys } from './leaf-keys.mjs';
import { deviceRequestWalk } from './device-request-walk.mjs';
import { settingsWalk } from './settings-walk.mjs';
import { consoleTLSWalk } from './console-tls-walk.mjs';
import { operator027Walk } from './operator-027-walk.mjs';
import { deliveryMaintenanceWalk } from './delivery-maintenance-walk.mjs';
import { SPACING } from './geometry-walk.mjs';
import { systemRule } from './system-answer.mjs';

test('console-ux', () => runConsoleWalk('console-ux', async ({ page, dev, capture, phase }) => {
  const setAnswers = (answers, extra = []) => {
    const rules = Object.entries(answers).map(([path, body]) => ({
      match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/' + path,
      fulfill: { body },
    }));
    return page.rules([...rules, ...extra, systemRule(rules)]);
  };
  await setAnswers({ health: { status: 'ok', bootstrapRequired: true } });
  await page.goto(dev.info.url + '/?fixture=first-start');
  await page.wait("document.querySelector('#bootstrap-form')", 'initial administrator form', 5000);
  // Measure the rendered colors, including the browser's color-mix() on hover.
  for (const scheme of ['light', 'dark']) {
    await page.scheme(scheme);
    const point = await page.eval(`(() => {
      const b = document.querySelector('#bootstrap-form-submit');
      b.scrollIntoView({block: 'center'});
      const r = b.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`);
    for (const hover of [false, true]) {
      await page.cdp('Input.dispatchMouseEvent', { type: 'mouseMoved', ...(hover ? point : {x: 1, y: 1}) });
      await page.settle();
      const [over, contrast] = await page.eval(`(() => {
        const b = document.querySelector('#bootstrap-form-submit');
        const style = getComputedStyle(b);
        const ctx = document.createElement('canvas').getContext('2d');
        function luminance(color) {
          ctx.fillStyle = color;
          ctx.fillRect(0, 0, 1, 1);
          const [r, g, b] = Array.from(ctx.getImageData(0, 0, 1, 1).data, x => x / 255)
            .map(x => x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4);
          return 0.2126 * r + 0.7152 * g + 0.0722 * b;
        }
        const fg = luminance(style.color), bg = luminance(style.backgroundColor);
        return [b.matches(':hover'), (Math.max(fg, bg) + 0.05) / (Math.min(fg, bg) + 0.05)];
      })()`);
      assert.equal(over, hover);
      assert.ok(contrast >= 4.5, `primary button contrast ${contrast} in ${scheme}, hover ${hover}`);
    }
  }
  await page.click('#gate-renew summary');
  assert.match(await page.text('#gate-renew'), /vernimp-installer setup-link/);
  assert.match(await page.text('#gate-renew'), /init -config .* -new-token/);
  const initial = page.requests.length;
  await page.fill('#bootstrap-form-username', '.admin');
  await page.click('#bootstrap-form-submit');
  assert.match(await page.text('#bootstrap-form-username-error'), /start/i);
  assert.ok(page.requests.slice(initial).every(r => r.method === 'GET'));
  phase('bootstrap');
  for (const role of ['admin', 'operator', 'viewer', 'scoped', 'requester']) {
    const source = role === 'admin' || role === 'scoped' ? 'entra' : role === 'operator' ? 'ldap' : 'local';
    const name = role === 'admin' ? 'Administrator with a particularly long display name' : 'Example ' + role;
    const answers = {
      health: { status: 'ok', bootstrapRequired: false },
      session: { user: { id: role, name, role, source }, leafKeys, version: 'test', serverTime: '2026-12-11T09:00:00Z' },
      'console/names': { names: [] }, 'setup-guide': { finished: false }, certificates: { certificates: [] }, incidents: { incidents: [] }, jobs: { jobs: [] }, 'device-requests': { items: [] }, consumers: { consumers: [] },
      'ca-profiles': { caProfiles: [] }, 'dns-profiles': { dnsProfiles: [] }, 'connection-profiles': { connectionProfiles: [] },
      alerts: { alerts: [] }, deployments: { deployments: [] }, 'backup-status': { lastBackup: null },
      'notification-channels': { channels: [] }, 'notification-rules': { rules: [] }, teams: { teams: [] }, approvals: { approvals: [] }, hosts: { hosts: [] },
      'hosts/enrollment-codes': { items: [] },
      'discovery/summary': { total: 0, byFinding: {} }, blackouts: { blackouts: [] }, updates: { hold: { active: false }, installedVersion: 'test' },
      adapters: { adapters: [] }, 'team-access': { teams: [] }, 'ca-reissues': { reissues: [] }, requests: { requests: [] }, 'requests/options': { teams: [] },
      search: { searched: [], groups: [] },
    };
    if (role === 'admin') await deviceRequestWalk(page, dev.info.url, setAnswers, answers);
    await setAnswers(answers);
    await page.size(1280, 900);
    await page.goto(dev.info.url + '/?fixture=' + role + '#overview');
    let settings = [];
    const home = role === 'scoped' ? 'certificates' : role === 'requester' ? 'requests' : 'overview';
    await page.wait(`document.querySelector('#main h1') && location.hash === '#${home}' && !document.querySelector('#shell').hidden`, role + ' home', 8000);
    assert.equal(await page.eval("document.querySelector('.shell .brand').hash"), '#' + home);
    const roleLabel = { admin: 'Administrator', operator: 'Operator', viewer: 'Viewer', scoped: 'Team access only', requester: 'Requester' }[role];
    assert.equal(await page.text('#operator'), name);
    const access = await page.text('#operator-access');
    assert.ok(access.includes(roleLabel) && access.includes({ entra: 'Microsoft Entra', ldap: 'LDAP', local: 'Local account' }[source]), access);
    assert.equal(await page.text('#sidebar-status'), 'Version test');
    const sections = await page.eval("[...document.querySelectorAll('#main-navigation a:not([hidden])')].map(a=>a.dataset.section)");
    assert.equal(await page.eval("document.querySelectorAll('#main-navigation [aria-current=page]').length"), 1);
    if (role === 'requester') {
      assert.deepEqual(sections, ['approvals']);
      assert.equal(await page.text('#main-navigation [data-section=approvals]'), 'Requests', 'an entry with one list carries its name');
      assert.equal(await page.visible('#find-task'), false);
    } else {
      const every = ['overview', 'certificates', 'systems', 'discovery', 'activity', 'approvals', 'reports', 'settings'];
      assert.deepEqual(sections, every.filter((s) => role !== 'scoped' || !['overview', 'discovery', 'reports', 'settings'].includes(s)), role);
      await page.click('#main-navigation [data-section="systems"]');
      await page.wait("document.querySelector('#main .section-tabs')", 'the lists of Systems', 5000);
      assert.equal((await page.text('#main .section-tabs')).includes('Agents'), role !== 'scoped');
      await page.eval(`location.hash = '#${home}'`);
      await page.wait(`document.querySelector('#main-navigation [aria-current=page]').hash === '#${home}' && document.querySelector('#main h1')`, 'home again', 5000);
      if (home === 'overview') {
        assert.deepEqual(await page.eval("[...document.querySelectorAll('.ways a')].map((a) => a.hash)"), role === 'admin' ? ['#settings/setup', '#secure', '#discovery'] : []);
        if (role === 'admin') {
          if (capture) await page.shot('first-run', { viewport: true });
          for (const width of [805, 768, 390, 320]) {
            await page.size(width, 844);
            if (width <= 700) {
              assert.equal(await page.visible('#operator-access'), false);
              assert.ok(await page.eval(`(() => {
                const buttons = ['find-task','nav-toggle'].map(id => document.getElementById(id).getBoundingClientRect());
                return buttons.every(r => r.height >= 44 && r.width >= 44 && Math.abs(r.y - buttons[0].y) <= 1);
              })()`), 'single row of touch targets at ' + width);
              await page.click('#nav-toggle');
              assert.ok(await page.visible('#menu-account .appearance-control'));
            } else await page.click('#account');
            assert.ok(await page.eval(`(() => {
              const access = document.querySelector('#operator-access');
              return access.clientWidth > 0 && access.scrollWidth <= access.clientWidth;
            })()`), 'header at ' + width);
            await page.key('Escape', 27);
            assert.ok(await page.eval(`document.documentElement.scrollWidth <= innerWidth &&
              [...document.querySelectorAll('.ways a')].every(e=>e.scrollWidth<=e.clientWidth)`), 'ways to begin at ' + width);
            if (capture && width === 390) await page.shot('mobile-setup', { viewport: true });
          }
          await page.size(1280, 900);
          await page.click('#account');
          await page.wait("document.querySelector('.header-actions [data-theme-option]:checked')?.getClientRects().length", 'desktop appearance control');
          await page.eval("document.querySelector('.header-actions [data-theme-option]:checked').focus()");
          await page.wait("document.activeElement?.matches('.header-actions [data-theme-option]')", 'focus desktop appearance control');
          await page.size(390, 844);
          await page.wait("document.activeElement?.matches('#menu-account [data-theme-option]') && document.querySelector('#nav-toggle').ariaExpanded === 'true'", 'keep focused theme visible in menu');
          await page.size(1280, 900);
          await page.wait("document.activeElement?.matches('.header-actions [data-theme-option]')", 'keep focused theme in desktop header');
          await page.key('Escape', 27);
          await page.wait("!document.querySelector('#account-menu').matches(':popover-open')", 'closed account menu');
        }
      }
      await page.eval("document.querySelector('#find-task').focus()");
      await page.cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'k', code: 'KeyK', modifiers: 2, windowsVirtualKeyCode: 75 });
      await page.wait("document.activeElement?.id === 'task-query'", 'task finder keyboard focus', 3000);
      const routes = await page.eval("[...document.querySelectorAll('#task-results a')].map(a=>a.hash)");
      assert.ok(!routes.some((hash) => hash.startsWith('#settings/')), 'single settings are listed once something is typed');
      await page.fill('#task-query', 's');
      settings = await page.eval("[...document.querySelectorAll('[aria-labelledby=found-Settings] a')].map(a=>a.hash)");
      assert.equal(routes.includes('#consumers/retention'), role === 'admin');
      assert.equal(routes.includes('#certificates/new'), role === 'admin');
      for (const hash of ['#hosts?show=downloads', '#certificates/sign-csr']) assert.equal(routes.includes(hash), role === 'admin', role + ' access to ' + hash);
      for (const hash of ['#settings/signin', '#settings/dns', '#settings/backup', '#settings/notifications', '#settings/updates', '#settings/address'])
        assert.ok(role !== 'admin' || settings.includes(hash), 'the administrator finds ' + hash);
      if (role === 'scoped') assert.deepEqual(settings, []);
      if (role === 'scoped') assert.deepEqual(routes, ['#certificates', '#consumers', '#hosts', '#deployments', '#jobs', '#alerts', '#approvals', '#requests']);
      if (role !== 'admin') assert.ok(!routes.some((hash) => hash.endsWith('/new') || hash.includes('sign-csr')));
      await page.fill('#task-query', '<no match>');
      assert.equal(await page.exists('#task-results a'), false);
      await page.wait("/^No results\\. Searched/.test(document.querySelector('.task-finder [role=status]').textContent)", 'an empty answer', 5000);
      if (role === 'admin') {
        await page.fill('#task-query', 'cleanup');
        assert.equal(await page.eval("document.querySelector('#task-results a').hash"), '#consumers/retention');
        await page.fill('#task-query', 'Entra');
        assert.match(await page.text('#task-results'), /Sign-in.*Microsoft Entra ID, callback URL/s);
        if (capture) await page.shot('tasks', { viewport: true });
        await page.fill('#task-query', 'connections and hosts');
        await page.key('ArrowDown', 40);
        assert.equal(await page.eval('document.activeElement.hash'), '#consumers');
        await page.key('Enter', 13, '\r');
        await page.wait("document.querySelector('#main h1')?.textContent === 'Systems'", 'the list for the old word', 5000);
        assert.equal(await page.eval("document.querySelector('#main-navigation [aria-current=page]').hash"), '#systems');
        assert.equal(await page.eval('location.hash'), '#systems');
        await page.click('#find-task');
        await page.fill('#task-query', 'download agent');
        await page.key('Enter', 13, '\r');
        await page.wait("location.hash === '#systems?show=agents' && document.querySelector('#modal-title')?.textContent === 'Install an agent'", 'package chooser', 5000);
        assert.equal(page.requests.some((request) => new URL(request.url).pathname.startsWith('/api/v1/agent-packages/')), false);
        await page.key('Escape', 27);
        const codePath = '/api/v1/hosts/enrollment-codes';
        await setAnswers(answers, [{
          match: (url, method) => method === 'POST' && new URL(url).pathname === codePath,
          fulfill: { code: 201, body: { id: 'bulk-test', name: 'Test batch', environment: 'staging', code: 'fixture-only', uses: 0 } },
        }]);
        await page.click('[data-action=agent-downloads]');
        await page.click('#setup-more details:last-child > summary');
        await page.click('#modal [data-action=new-enrollment-code]');
        await page.wait("document.querySelector('#host-enrollment-code-name')", 'bulk code form');
        await page.fill('#host-enrollment-code-name', 'Test batch');
        await page.click('#host-enrollment-code-lifetime-never');
        await page.click('#host-enrollment-code-submit');
        await page.wait("document.activeElement?.id === 'copy-bulk-code' && document.querySelector('#bulk-code')?.textContent === 'fixture-only'", 'single bulk code display');
        const posted = page.requests.filter(r => r.method === 'POST' && new URL(r.url).pathname === codePath);
        assert.equal(posted.length, 1);
        assert.deepEqual(JSON.parse(posted[0].body), { name: 'Test batch', environment: 'staging' });
        await page.click('#bulk-code-close');
        await page.wait("!document.body.textContent.includes('fixture-only')", 'bulk code removed after closing');
        await setAnswers(answers);
      } else {
        await page.fill('#task-query', '');
        await page.key('Escape', 27);
        await page.wait("document.activeElement?.id === 'find-task'", 'return focus', 3000);
      }
    }
    assert.ok(!sections.includes('alerts'), 'alerts belong in the top bar');
    if (role === 'requester') {
      assert.equal(await page.visible('#open-alerts'), false);
    } else {
      if (home === 'overview') {
        // The bell is on every page, with the number of the overview.
        await page.eval("location.hash = '#overview'");
        await page.wait("document.querySelector('.overview h1')", 'the overview', 5000);
        assert.equal(await page.visible('header #open-alerts'), true);
        await page.eval("location.hash = '#certificates'");
        await page.wait("!document.querySelector('.overview') && document.querySelector('#main h1')", 'a page with the alerts button', 5000);
      }
      assert.equal(await page.visible('header #open-alerts'), true);
      const here = await page.eval('location.hash');
      const warning = { id: 'warn', objectId: 'site', objectName: 'shop.example.test', objectType: 'certificate',
        condition: 'live_expiring', title: 'Expiring soon', message: 'Check the certificate', state: 'open', severity: 'warning' };
      const alerts = [{ ...warning, clearToken: 'a'.repeat(64) }, { ...warning, id: 'old', state: 'closed' },
        { ...warning, id: 'broken', title: 'Delivery failed', severity: 'error', clearToken: 'b'.repeat(64) }];
      // What the bell lists is what the overview lists: the rows of the server, without those that this account has hidden there.
      const matter = (a, more = {}) => ({ id: 'alert:' + a.id, level: a.severity === 'error' ? 'red' : 'amber', failed: a.severity === 'error', hidden: false, title: a.title, summary: a.message, cause: { code: a.condition, summary: a.message, evidence: {} }, nextStep: 'Look at it.',
        page: 'alerts', object: { type: a.objectType, id: a.objectId, name: a.objectName }, certificates: [], systems: [], firstEnd: null, nextAttemptAt: null, alerts: [a], jobs: [], ...more });
      const incidents = [matter(alerts[2]), matter(alerts[0]), matter({ ...warning, id: 'put-aside' }, { hidden: true })];
      await setAnswers({ ...answers, alerts: { alerts }, incidents: { incidents, count: 2 }, jobs: { jobs: [] } });
      if (role === 'scoped') {
        // Hold one background request and let four more refreshes overlap it.
        const polls = await page.eval(`(async () => {
          const V = window.Vernimp, call = V.api.call;
          let count = 0, release, first;
          const view = V.views[V.current.name], load = view.load;
          view.load = async () => V.current.data;
          const ready = new Promise(r => { first = r; });
          const waiting = new Promise(r => { release = r; });
          V.api.call = async (name, ...args) => {
            if (name === 'incidents') { count++; first(); await waiting; return { incidents: ${JSON.stringify(incidents)}, count: 2 }; }
            return call(name, ...args);
          };
          try {
            const firstRead = V.app.reload();
            await ready;
            const reads = Array.from({length: 4}, () => V.app.reload());
            await Promise.resolve();
            const concurrent = count;
            release();
            await Promise.all([firstRead, ...reads]);
            return [concurrent, document.querySelector('#alert-count').textContent.trim()];
          } finally { release(); V.api.call = call; view.load = load; }
        })()`);
        assert.deepEqual(polls, [1, '2 need you']);
        // A dialog that opened during a read keeps the page below it, and an older read never replaces a newer one, as an answer or as a failure.
        assert.deepEqual(await page.eval(`(async () => {
          const V = window.Vernimp, view = V.views[V.current.name], load = view.load, now = V.current.data, open = [];
          view.load = () => new Promise((resolve, reject) => open.push({ resolve, reject }));
          try {
            const below = V.app.reload();
            V.ui.openModal(V.ui.html\`<h2 id="modal-title">Review</h2>\`);
            open[0].resolve({ ...now, mark: 'below' }); await below;
            const kept = V.current.data.mark; V.ui.closeModal();
            const older = V.app.reload(), newer = V.app.reload();
            open[2].resolve({ ...now, mark: 'newer' }); await newer;
            open[1].resolve({ ...now, mark: 'older' }); await older;
            const answer = V.current.data.mark, failing = V.app.reload(), last = V.app.reload();
            open[4].resolve({ ...now, mark: 'last' }); await last;
            open[3].reject(new V.api.ApiError('', { unreachable: true })); await failing;
            return [kept ?? null, answer, V.current.data.mark, !!document.querySelector('#stale-banner')];
          } finally { view.load = load; await V.app.reload(); }
        })()`), [null, 'newer', 'last', false]);
      }
      await page.size(320, 740);
      await page.click('#open-alerts');
      await page.wait("document.querySelectorAll('#alerts-panel[open] [data-matter]').length === 2", 'what is not hidden', 4000);
      assert.match(await page.text('#alerts-preview'), /^shop\.example\.test: Delivery failed[^]*1 hidden by you\. Open the overview$/);
      assert.equal(await page.eval("document.querySelector('#alerts-panel a[data-matter]').hash"), '#alerts?alert=broken');
      assert.equal(await page.eval("document.querySelector('#alerts-panel').scrollWidth <= innerWidth"), true);
      await page.wait(`(() => {
        const bounds = ['refresh-alerts', 'close-alerts'].map(id => document.getElementById(id).getBoundingClientRect());
        return bounds.every((b, i) => b.top === bounds[0].top && b.right <= innerWidth && (!i || b.left >= bounds[i - 1].right));
      })()`, 'drawer actions stay aligned at 320 px after opening', 3000);
      assert.equal(await page.eval("document.querySelector('#open-alerts').getAttribute('aria-expanded')"), 'true');
      if (capture && role === 'admin') await page.shot('alert-panel', { viewport: true });
      await page.key('Escape', 27);
      await page.wait("!document.querySelector('#alerts-panel').open && document.activeElement.id === 'open-alerts'", 'restore alert button focus');
      assert.equal(await page.eval('location.hash'), here);
      await page.size(1280, 900);
      if (role === 'scoped') {
        const before = page.requests.length;
        await page.click('#open-alerts');
        await page.click('#alerts-panel a[data-matter="alert:warn"]');
        await page.wait("document.activeElement?.dataset.alertId === 'warn'", 'focused scoped alert');
        assert.equal(page.requests.slice(before).some((r) => /\/(connection-profiles|backup-status)$/.test(new URL(r.url).pathname)), false);
      }
      if (role !== 'scoped') {
        await setAnswers({ ...answers, 'notification-rules': { rules: [] }, 'notification-outbox': { messages: [] },
          'notification-channel-kinds': { kinds: [
            { id: 'smtp', name: 'Email', fields: [] },
            { id: 'teams', name: 'Microsoft Teams', fields: [{ id: 'url', label: 'Workflows webhook URL', secret: true, required: true }] },
          ] } });
        await page.click('#main-navigation [data-section="settings"]');
        await page.wait("location.hash === '#settings' && document.querySelector('#settings-search')", 'settings index', 4500);
        assert.equal(await page.exists('.settings-index a[href="#settings/users"]'), role === 'admin');
        const listed = await page.eval("[...document.querySelectorAll('.settings-index a')].map(a=>a.hash)");
        if (role !== 'admin') assert.deepEqual(settings.filter((hash) => !listed.includes(hash)), [], 'the search shows a ' + role + ' no setting that the settings page keeps from them');
        if (capture && role === 'admin') await page.shot('settings-index', { viewport: true });
        await page.fill('#settings-search', 'teams channel');
        await page.wait("document.querySelectorAll('.settings-index li:not([hidden])').length === 1", 'matching setting', 2500);
        await page.click('.settings-index a[href="#settings/notifications"]');
        await page.wait("document.querySelector('#main h1')?.textContent === 'Notifications'", 'notifications page', 4000);
        assert.ok(await page.exists('#page-back a[href="#settings"]'));
        assert.equal(await page.exists('[data-channel-kind="teams"]'), role === 'admin');
        if (role === 'admin') {
          await page.click('[data-channel-kind="teams"]');
          await page.wait("document.querySelector('#modal[open] [data-field=teams_url] input[type=password]')", 'Teams secret input', 3000);
          assert.equal(await page.eval("document.querySelector('#modal select').value"), 'teams');
          assert.match(await page.eval("document.querySelector('#modal').textContent"), /Workflows/);
          await page.key('Escape', 27);
        }
      }
      await setAnswers(answers);
    }
    for (const width of [768, 390, 320]) {
      await page.size(width, 844);
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), role + ' shell at ' + width);
      if (width > 700) continue;
      await page.click('#nav-toggle');
      assert.ok(await page.visible('#main-navigation'));
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), role + ' menu at ' + width);
      if (capture && role === 'admin' && width === 390) await page.shot('menu', { viewport: true });
      await page.key('Escape', 27);
      assert.equal(await page.eval("document.activeElement?.id === 'nav-toggle' && !document.querySelector('aside').classList.contains('nav-open')"), true);
    }
    if (role === 'admin') {
      const expanded = leafKeys.map((k) => k.value);
      const defaults = { id: 'default', name: 'CA defaults', keyPolicies: expanded, sanTypes: ['dns'] };
      const issuing = (source) => ({ id: source, name: source, source, environment: 'lab' });
      const acme = { ...issuing('acme'), status: 'ok', directoryUrl: 'https://acme.example.test/directory' };
      await setAnswers({ ...answers, 'ca-catalogue': { entries: [] }, 'ca-profiles': { caProfiles: [
        { ...acme, accountRegistered: false }, { ...acme, id: 'existing', name: 'Existing', accountRegistered: true },
        { ...acme, id: 'refused', name: 'Refused', accountRegistered: true, status: 'credential_rejected' },
      ] }, 'dns-providers': { providers: [] }, 'dns-profiles': { dnsProfiles: [
        { id: 'test', name: 'Lab DNS', zones: ['example.test'], status: 'ok', environment: 'lab' },
      ] } });
      await page.goto(dev.info.url + '/?fixture=registration#settings/ca');
      await page.wait("document.querySelectorAll('#main tbody tr').length === 3", 'CA account states', 5000);
      assert.match(await page.text('#main tbody'), /Configured[^]*Account registered[^]*Credential rejected/);
      await page.eval("location.hash='#settings/dns'");
      await page.wait("document.querySelector('#main tbody')?.textContent.includes('Lab DNS')", 'DNS configuration', 5000);
      assert.match(await page.text('#main tbody'), /Configured/);
      assert.doesNotMatch(await page.text('#main tbody'), /Working/);
      await page.size(1280, 900);
      await setAnswers({ ...answers, 'ca-profiles': { caProfiles: ['acme', 'vernimp'].map(issuing) },
        'dns-profiles': { dnsProfiles: ['DNS', 'Lab RFC 2136', 'Lab acme-dns', 'Production DNS'].map((name, i) => ({
          id: 'dns-' + i, name, zones: ['example.test'], environment: i === 3 ? 'production' : 'lab',
        })) },
        'ca-profiles/acme/templates': { templates: [defaults, { ...defaults, id: 'rsa', name: 'RSA only', keyPolicies: ['rsa-4096'] }] },
        'ca-profiles/vernimp/templates': { templates: [defaults] } });
      await page.goto(dev.info.url + '/?fixture=keys#certificates/new');
      await page.wait("document.querySelector('#certificate-form-caProfileId')", 'certificate issuer', 5000);
      await page.fill('#certificate-form-caProfileId', 'acme');
      await page.wait("document.querySelector('#certificate-form-templateId option[value=rsa]')", 'named ACME template', 4500);
      await page.fill('#certificate-form-name', 'Dialog example');
      await page.check('[name=dnsProfileIds][value=dns-0]');
      await page.fill('#certificate-form-names', '*.lab.example.test');
      await page.wait("document.querySelector('#plan-preview')?.textContent.includes('*.lab.example.test')", 'wildcard preview', 3500);
      const height = await page.eval(`(() => {
        const fields = document.querySelector('#certificate-form .editor-fields');
        return { providers: fields.querySelectorAll('[name=dnsProfileIds]').length, overflow: fields.scrollHeight - fields.clientHeight };
      })()`);
      assert.equal(height.providers, 4);
      assert.ok(height.overflow <= 1, 'four DNS profiles overflow the dialog by ' + height.overflow + 'px');
      if (capture) await page.shot('certificate-four-providers', { viewport: true });
      const keys = () => page.eval("[...document.querySelector('#certificate-form-keyPolicy').options].map(o=>o.value)");
      assert.deepEqual(await keys(), expanded);
      assert.equal(await page.eval("document.querySelector('#certificate-form-keyPolicy').value"), 'ecdsa-p256');
      await page.fill('#certificate-form-templateId', 'rsa');
      assert.deepEqual(await keys(), ['rsa-4096']);
      assert.equal(await page.eval("document.querySelector('#certificate-form-keyPolicy').value"), 'rsa-4096');
      const existing = '#certificate-form-acmePreauthorizedOnly';
      assert.equal(await page.eval(`document.querySelector('${existing}').checked`), false);
      await page.check(existing);
      assert.equal(await page.eval("document.querySelector('[data-field=dnsProfileIds]').hidden"), true);
      await page.fill('#certificate-form-caProfileId', 'vernimp');
      await page.wait("document.querySelector('#certificate-form-keyPolicy').options.length === 4", 'internal CA constraints', 3500);
      assert.deepEqual(await keys(), expanded);
      assert.equal(await page.eval("document.querySelector('[data-field=acmePreauthorizedOnly]').hidden"), true);
      await page.fill('#certificate-form-caProfileId', 'acme');
      assert.equal(await page.eval(`document.querySelector('${existing}').checked`), false, 'CA change resets the authorization choice');
      assert.equal(await page.eval("document.querySelector('[data-field=dnsProfileIds]').hidden"), false);

      // Without a DNS provider, both a return route and explicit existing proof are available.
      await setAnswers({ ...answers, 'ca-profiles': { caProfiles: [issuing('acme')] },
        'dns-profiles': { dnsProfiles: [] }, 'ca-profiles/acme/templates': { templates: [defaults] } });
      await page.goto(dev.info.url + '/?fixture=preauthorized#certificates/new');
      await page.wait("document.querySelector('#plan-preview a[href*=dns]')", 'add a DNS profile and return', 5000);
      assert.equal(await page.eval("document.querySelector('#plan-preview a').hash"), '#settings/dns/new?for=certificate');
      await page.eval(`(() => {
        const original = window.fetch;
        window.submitted = {};
        window.fetch = (url, opts) => {
          const path = new URL(url, location.href).pathname;
          if (opts?.method !== 'POST') return original(url, opts);
          window.submitted[path] = JSON.parse(opts.body);
          return Promise.resolve(path === '/api/v1/dns-plan'
            ? Response.json({ domains: [], cnamesChecked: false, acmePreauthorizedOnly: true })
            : Response.json({ error: 'Fixture ends before saving' }, {status: 400}));
        };
      })()`);
      await page.fill('#certificate-form-name', 'Already validated');
      await page.fill('#certificate-form [data-dns-name]', 'svc.example.test');
      await page.click('#certificate-form-submit');
      assert.equal(await page.eval("document.activeElement?.id"), 'certificate-form-acmePreauthorizedOnly');
      assert.deepEqual(await page.eval('window.submitted'), {});
      await page.check(existing);
      await page.wait("document.querySelector('[data-existing-proof]')", 'existing CA authorization preview', 4500);
      assert.doesNotMatch(await page.text('#plan-preview'), /CNAMEs were not checked|holds no plan/);
      assert.match(await page.text('#plan-preview'), /no DNS changes/);
      await page.click('#certificate-form-submit');
      await page.wait("window.submitted['/api/v1/certificates']", 'explicit authorization in draft', 3500);
      const submitted = await page.eval('window.submitted');
      for (const path of ['/api/v1/dns-plan', '/api/v1/certificates']) {
        assert.equal(submitted[path].caProfileId, 'acme');
        assert.equal(submitted[path].acmePreauthorizedOnly, true);
        assert.equal('dnsProfileIds' in submitted[path] || 'dnsProfileId' in submitted[path], false);
      }

      // acme-dns: the CNAME preview names the base domain of a wildcard, in lower case, and refuses a name it cannot delegate.
      await setAnswers({ ...answers, 'dns-profiles': { dnsProfiles: [] },
        'dns-providers': { providers: [{ id: 'acme-dns', displayName: 'acme-dns', labOnly: false, fields: [{ name: 'accounts', required: true }] }] } });
      await page.goto(dev.info.url + '/?fixture=wildcard#settings/dns/new');
      await page.wait("document.querySelector('#dns-form-provider')", 'DNS provider form', 5000);
      await page.fill('#dns-form-provider', 'acme-dns');
      await page.wait("document.querySelector('[data-account-row] [data-account-part=domain]')", 'acme-dns registration', 3000);
      const part = (n, v) => page.fill(`[data-account-row]:first-of-type [data-account-part=${n}]`, v);
      const preview = async () => page.eval(`(() => { const row = document.querySelector('[data-account-row]');
        return [row.querySelector('[data-cname]').textContent.trim(), row.querySelector('[data-copy-cname]').disabled]; })()`);
      // Exercise clipboard actions with synthetic values only.
      await page.eval(`(() => {
        const fixture = { subdomain: 'abc', fulldomain: 'abc.auth.example.test', username: 'test-user', password: 'fixture-only', allowfrom: [] };
        Object.defineProperty(navigator, 'clipboard', { value: {
          readText: async () => JSON.stringify(fixture), writeText: async text => { window.copiedRecord = text; },
        } });
      })()`);
      await part('domain', '*.Example.test.');
      await page.click('[data-paste-account]');
      const record = '_acme-challenge.example.test. CNAME abc.auth.example.test.';
      assert.deepEqual(await preview(), [record, false]);
      await page.click('[data-copy-cname]');
      assert.equal(await page.eval('window.copiedRecord'), record);
      assert.ok(await page.eval(`document.querySelector('[data-account-part=password]').type === 'password'
        && ![document.documentElement.outerHTML, JSON.stringify(localStorage), JSON.stringify(sessionStorage)].join('').includes('fixture-only')`));
      for (const width of [320, 1280]) {
        await page.size(width, 844);
        assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), 'DNS registration at ' + width);
        if (capture) await page.shot('dns-registration-' + width, { viewport: true });
      }
      await part('domain', '*.*.example.test');
      const [refused, copyOff] = await preview();
      assert.ok(!/CNAME|_acme-challenge/.test(refused), refused);
      assert.equal(copyOff, true);
      await part('domain', '*.example.test');
      await part('fulldomain', 'different.auth.example.test');
      assert.ok((await preview())[1], 'mismatched registration must not offer a CNAME');
      await part('fulldomain', 'k.auth.example.test');
      await part('subdomain', '\u212a');
      assert.ok((await preview())[1], 'Unicode lookalikes must be refused before case conversion');
      await part('subdomain', 'abc');
      await part('fulldomain', 'abc.auth.example.test');
      await page.fill('#dns-form-name', 'Test DNS');
      await page.fill('#dns-form-zones', 'example.test');
      await page.click('[data-add-account]');
      const second = '[data-account-row]:last-of-type ';
      await page.fill(second + '[data-account-part=domain]', 'EXAMPLE.TEST.');
      await page.click(second + '[data-paste-account]');
      const count = page.requests.length;
      await page.click('#dns-form-submit');
      assert.match(await page.text('#dns-form-credential_accounts-error'), /one registration.*wildcard/);
      const focusedPart = () => page.eval(`document.activeElement.closest('[data-account-row]') === document.querySelector('[data-account-row]:last-of-type')
        && document.activeElement.getAttribute('aria-invalid') === 'true' && document.activeElement.dataset.accountPart`);
      assert.equal(await focusedPart(), 'domain', 'focus the duplicate in the second row');
      await page.fill(second + '[data-account-part=domain]', 'shop.example.test');
      await page.click('#dns-form-submit');
      assert.match(await page.text('#dns-form-credential_accounts-error'), /own acme-dns account/);
      assert.equal(await focusedPart(), 'fulldomain', 'focus the reused target in the second row');
      assert.equal(await page.eval(`document.activeElement.getAttribute('aria-describedby')`), 'dns-form-credential_accounts-error');
      assert.match(await page.text('#dns-form-credential_accounts-error'), /Registration 2/);
      assert.equal(await page.eval(`document.querySelectorAll('[data-account-part][aria-invalid=true]').length`), 1);
      assert.ok(page.requests.slice(count).every(r => r.method === 'GET'));
      assert.equal(await page.text(second + '[data-remove-account]'), 'Remove row');
      await page.click(second + '[data-remove-account]');
      assert.equal(await page.text('[data-remove-account]'), 'Clear row');
      assert.equal(await page.text('#dns-form-credential_accounts-error'), '');
      await page.eval(`navigator.clipboard.readText = () => new Promise(resolve => { window.finishRead = resolve; }); true`);
      await page.click('[data-paste-account]');
      await page.click('[data-remove-account]');
      await page.eval(`window.finishRead(JSON.stringify({username:'late',password:'late',subdomain:'late',fulldomain:'late.example.test'})); true`);
      assert.equal(await page.eval(`document.querySelector('[data-account-part=password]').value`), '', 'a late paste cannot refill the last cleared row');
      await page.goto(dev.info.url + '/?fixture=handoff#overview');
      await page.wait("document.querySelector('#main h1') && !document.querySelector('#shell').hidden", 'back to overview', 5000);
      const endpoint = { host: 'shop.example.test', port: 444, protocol: 'tls' };
      const certificate = { id: 'cert', name: 'Shop', names: [endpoint.host], environment: 'lab', versions: [], currentVersion: 0,
        state: 'not_issued', actions: {}, destinations: [], dnsProfiles: [], caProfile: 'Lab' };
      const consumer = { id: 'target', name: 'Shop server', adapterType: 'test', adapter: 'Test server', environment: 'lab', bindings: [] };
      const sighting = { ...endpoint, id: 's1', sourceId: 'network_scan', presentedCerts: 1, names: certificate.names, findings: [],
        place: 'Shop server', fingerprint: 'a'.repeat(64), spkiFingerprint: 'b'.repeat(64), match: { status: 'candidate' },
        claim: { certificateId: certificate.id, draft: { ...endpoint, mode: 'adapter', consumerId: consumer.id,
          kind: 'service', params: { site: 'Example & Co' } } } };
      Object.assign(answers, {
        'discovery/sightings/s1': sighting, 'discovery/sources': { items: [] }, 'discovery/monitored-endpoints': { endpoints: [] }, 'certificates-elsewhere': { choices: [] },
        'consumers/target': consumer, consumers: { consumers: [consumer] }, 'certificates/cert': certificate,
        certificates: { certificates: [{ ...certificate, id: 'other', name: 'Other' }, certificate] },
        adapters: { adapters: [{ type: 'test', capabilities: {}, binding_kinds: [
          { kind: 'other', description: 'Other' }, { kind: 'service', description: 'Website', params: ['site'] },
        ] }] }, jobs: { jobs: [] }, users: { users: [] },
      });
      const delivered = { ...certificate, state: 'valid', currentVersion: 1, renewalSource: 'ari', notAfter: '2027-02-20T08:00:00Z',
        status: { level: 'grey', code: 'cannot_see' }, next: { kind: 'renew', at: '2027-01-21T09:00:00Z' },
        places: [{ bindingId: 'site', label: 'Site', certificate: { id: certificate.id, name: certificate.name }, system: { id: 'gateway', name: 'Shop server' }, consumerId: consumer.id,
          seen: 'cannot', currentVersion: 1, servedVersion: 0, servedNotAfter: null, checkedAt: null, attemptedAt: null, installed: 'version', installedVersion: 1, installedAt: '2026-12-01T09:00:00Z' }],
        renewalStartsAt: '2027-01-21T09:00:00Z',
        renewalWindow: { startAt: '2027-01-21T00:00:00Z', endAt: '2027-01-22T00:00:00Z' },
        destinations: [{ ...consumer, bindings: [{ id: 'site', label: 'Site', certificateId: certificate.id,
          endpoints: [], versions: [{ id: 'version', number: 1 }],
          deployment: { id: 'initial', versionNumber: 1, state: 'succeeded', bindings: [{ bindingId: 'site' }] } }] }] };
      const current = { ...delivered, notAfter: '2027-02-20T08:00:00Z', totalBindings: 1, verifiedBindings: 1, bindingIds: ['site'] };
      const readiness = { ...answers, session: { ...answers.session, user: { ...answers.session.user, source: 'local' } },
        'certificates/cert': delivered, 'setup-guide': { finished: true }, certificates: { certificates: [
        { ...current, id: 'other', name: 'Customer portal', bindingIds: ['other-site'], systems: [], status: { level: 'green', code: 'ok' }, renewal: 'renew', next: { kind: 'renew', at: current.renewalStartsAt } },
        { ...current, pausedBindings: 1, approvalGap: 'deliver', approvalNeededBy: current.renewalStartsAt, environment: 'production', systems: [], status: { level: 'amber', code: 'act' }, renewal: 'approve', next: { kind: 'approve', at: current.renewalStartsAt } },
      ] }, incidents: { incidents: [{ id: 'certificate:cert:approval', level: 'amber', failed: false, title: 'Approval due', summary: 'Automatic delivery needs an approval.', cause: { code: 'approval_due', summary: 'Automatic delivery needs an approval.', severity: 'warning', evidence: { action: 'deliver' } },
        nextStep: 'Give the approval.', page: 'certificates/cert', pageName: 'certificate', object: { type: 'certificate', id: 'cert', name: 'Shop' }, certificates: [{ id: 'cert', name: 'Shop', endsAt: current.notAfter, failed: false }], systems: [], firstEnd: current.notAfter,
        since: null, nextAttemptAt: null, alerts: [{ id: 'due', condition: 'approval_due' }], jobs: [] }] } };
      await setAnswers(readiness);
      await page.goto(dev.info.url + '/?fixture=readiness#overview');
      await page.wait("document.querySelector('#panel-renews')", 'renewal summary', 5000);
      assert.equal(await page.text('#renews-itself'), '1 of 2 renews by itself');
      assert.match(await page.text('.work-rows'), /Shop waits for an approval/);
      assert.equal(await page.text('[data-action=standing-approval]'), 'Approve delivery…');
      const apps = Array.from({ length: 14 }, (_, i) => ({
        id: 'bnd_' + i, consumerId: 'proxy', consumerName: 'Entra Application Proxy', receivesPrivateKey: true,
        publishedApplication: { objectId: 'app-' + i, connectionProfileId: 'directory', inventoryKey: 'key-' + i,
          origin: i ? 'https://site-' + i + '.example.test' : undefined },
      }));
      const standing = { certificateName: 'Shop', certificateNames: ['*.example.test'], caProfileName: 'Example CA', enrollmentAgents: [{ id: 'one', name: 'one.example.test' }, { id: 'two', name: 'two.example.test' }],
        environment: 'production', actions: ['renew', 'deliver'], scopeHash: 'first',
        bindings: [{ id: 'rd', consumerId: 'gateway', consumerName: 'Gateway', endpoints: [{ host: 'rd.example.test', port: 443 }] }, ...apps],
        previous: { actions: ['renew', 'deliver'], bindingIds: ['rd', 'bnd_1', 'deleted'], scopeChanged: true } };
      const inventory = { partial: true, inventory: { places: [
        { binding: 'key-1', external_url: 'https://billing.example.test/app' },
        { binding: 'key-0', external_url: 'https://shop.example.test/' },
        { binding: 'key-2', external_url: 'https://duplicate.example.test/' },
        { binding: 'key-2', external_url: 'https://other.example.test/' },
      ] } };
      const inventoryPath = '/api/v1/connection-profiles/directory/inventory';
      const hits = () => page.requests.filter((r) => new URL(r.url).pathname === inventoryPath).length;
      const before = hits();
      await page.rules([
        ...Object.entries(readiness).map(([path, body]) => ({
          match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/' + path,
          fulfill: { body },
        })),
        { match: (url, method) => method === 'POST' && new URL(url).pathname === '/api/v1/approvals/preview', fulfill: { body: standing } },
        { match: (url, method) => method === 'POST' && new URL(url).pathname === inventoryPath, fulfill: { body: inventory } },
      ]);
      await page.click('[data-action=standing-approval]');
      await page.wait("document.querySelector('[data-read-urls]')", 'published apps in standing approval', 5000);
      assert.equal(hits(), before);
      assert.equal(await page.eval("document.querySelectorAll('.standing-system').length"), 2);
      assert.match(await page.text('#modal'), /Requests sent by\s*one\.example\.test\s*two\.example\.test/);
      assert.equal(await page.text('[data-address="0"]'), 'rd.example.test:443');
      assert.match(await page.text('[data-address="1"]'), /No URL recorded.*app-0/);
      assert.equal(await page.text('[data-address="2"]'), 'https://site-1.example.test');
      assert.equal(await page.visible('[data-binding-id]'), false);
      const selection = () => page.eval("[...document.querySelectorAll('#standing-form [name=bindingIds]:checked')].map(e=>e.value)");
      assert.deepEqual(await selection(), ['rd', 'bnd_1']);
      for (const width of [1280, 390]) {
        await page.size(width, 900);
        assert.ok(await page.eval("['#modal', '[data-choices=bindingIds]'].every(s => {const e=document.querySelector(s);return e.scrollWidth<=e.clientWidth+1})"));
        if (capture) await page.shot('standing-destinations-' + width, { viewport: true });
      }
      await page.check('[name=bindingIds][value=bnd_0]');
      await page.click('[data-read-urls]');
      await page.wait("document.querySelector('[data-url-status]').textContent.includes('2 of 14')", 'partial publication list', 4000);
      assert.equal(hits(), before + 1);
      assert.equal(await page.text('[data-address="1"]'), 'https://shop.example.test/');
      assert.equal(await page.text('[data-address="2"]'), 'https://billing.example.test/app');
      assert.match(await page.text('[data-address="3"]'), /site-2.example.test.*Last plan only/);
      assert.deepEqual(await selection(), ['rd', 'bnd_0', 'bnd_1']);
      await page.click('.standing-ids');
      assert.ok(await page.visible('[data-binding-id]'));
      // An unavailable historical ID and a still-incomplete selection are
      // visible, but neither was removed by the person editing the grant.
      assert.match(await page.text('#standing-difference'), /2 kept · 1 added · 0 removed/);
      assert.match(await page.text('#standing-difference'), /no longer available/);
      assert.match(await page.text('[data-field=actions]'), /Still needs approval/);
      assert.equal(await page.visible('#standing-reduction'), false);
      await page.check('[name=bindingIds][value=rd]', false);
      assert.ok(await page.visible('#standing-reduction'));
      assert.match(await page.text('#standing-losses'), /rd.example.test/);
      const beforeConfirm = page.requests.length;
      await page.fill('#standing-form-ownPassword', 'test-only');
      await page.click('#standing-form-submit');
      await page.wait("document.querySelector('#standing-reduction').getAttribute('aria-invalid') === 'true'", 'missing confirmation at checkbox', 3000);
      assert.equal(await page.eval('document.activeElement.id'), 'standing-reduction');
      assert.equal(await page.eval("document.querySelector('#standing-form-ownPassword').value"), '');
      assert.ok(page.requests.slice(beforeConfirm).every(r => r.method === 'GET'));
      await page.check('#standing-reduction');
      assert.equal(await page.text('#standing-loss-error'), '');
      assert.equal(await page.text('#standing-form-error'), '');
      await page.check('[name=actions][value=deliver]', false);
      assert.equal(await page.eval("document.querySelector('#standing-reduction').checked"), false);
      await page.check('[name=bindingIds][value=rd]');
      assert.ok(await page.visible('#standing-reduction'), 'dropping an action needs confirmation');
      await page.check('[name=actions][value=deliver]');
      assert.equal(await page.visible('#standing-reduction'), false);
      await page.key('Escape', 27);
      await page.wait("!document.querySelector('#modal').open", 'closed standing approval', 4000);
      // Only a new binding remains. The old ID must not select it by name
      // and the new approval must contain precisely the current selection.
      const replacement = { ...standing, bindings: [standing.bindings[0]],
        previous: { ...standing.previous, bindingIds: ['deleted'] } };
      await setAnswers(readiness, [
        { match: (url, method) => method === 'POST' && new URL(url).pathname === '/api/v1/approvals/preview', fulfill: { body: replacement } },
        { match: (url, method) => method === 'POST' && new URL(url).pathname === '/api/v1/approvals', fulfill: { body: { id: 'renewal' } } },
      ]);
      await page.click('[data-action=standing-approval]');
      await page.wait("document.querySelector('#standing-form')", 'replacement for a previous destination', 4000);
      assert.deepEqual(await selection(), []);
      await page.check('[name=bindingIds][value=rd]');
      assert.match(await page.text('#standing-difference'), /0 kept · 1 added · 0 removed/);
      assert.equal(await page.visible('#standing-reduction'), false);
      await page.eval(`(() => {const e=document.querySelector('#standing-form-endDate'); e.value='2099-12-01T10:00'; e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
      assert.ok(await page.visible('#standing-reduction'), 'shortening unlimited coverage needs confirmation');
      await page.eval(`(() => {const e=document.querySelector('#standing-form-endDate'); e.value=''; e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
      assert.equal(await page.visible('#standing-reduction'), false);
      await page.fill('#standing-form-ownPassword', 'test-only');
      await page.click('#standing-form-submit');
      await page.wait("!document.querySelector('#modal').open && document.querySelector('.overview')", 'saved standing approval', 4000);
      const grants = page.requests.slice(beforeConfirm).filter(r => r.method === 'POST' && new URL(r.url).pathname === '/api/v1/approvals');
      assert.equal(grants.length, 1);
      const grant = JSON.parse(grants[0].body);
      assert.deepEqual(grant.bindingIds, ['rd']);
      assert.deepEqual(grant.actions, ['renew', 'deliver']);
      assert.equal(grant.scopeHash, replacement.scopeHash);
      await setAnswers({ ...answers, 'certificates/cert': delivered });
      for (const width of [1280, 390]) {
        await page.size(width, 900);
        assert.ok(await page.eval(`document.documentElement.scrollWidth <= innerWidth &&
          [...document.querySelectorAll('.work-rows, .feed')].every(e => e.scrollWidth <= e.clientWidth + 1)`), 'overview at ' + width);
        if (capture) await page.shot('renewal-readiness-' + width, { viewport: true });
      }
      await page.size(1280, 900);
      await setAnswers({ ...answers, 'certificates/cert': delivered });
      await page.eval("location.hash = '#certificates/cert'");
      await page.wait("document.querySelector('#certificate-more [data-action=redeploy]')", 'existing delivery', 5000);
      assert.ok(await page.exists('#certificate-more [data-action=show-renewal]'));
      assert.equal(await page.eval(`document.querySelector('#certificate-more a[href="#secure?certificate=cert"]').textContent`), 'Add to a system…');
      assert.match(await page.text('#main'), /The right certificate is installed on Shop server/);
      for (const width of [1280, 390]) {
        await page.size(width, 900);
        assert.deepEqual((await page.eval(SPACING)).tight, [], 'certificate action spacing at ' + width);
      }
      // A failed download can be the only safe next action even on an
      // unissued certificate and outside the global job feed.
      const order = { id: 'older', kind: 'issue', subjectType: 'certificate', subjectId: 'recover',
        state: 'failed', issueRecovery: 'collect', createdAt: answers.session.serverTime, error: 'Download interrupted.' };
      const recover = { ...certificate, id: 'recover', latestIssueJob: order, actions: { forceRenew: { allowed: true }, retryOrder: { allowed: true } } };
      await setAnswers({ ...answers, 'certificates/recover': recover });
      await page.eval("location.hash='#certificates/recover'");
      await page.wait("document.querySelector('[data-action=retry-job][data-job=older]:enabled')", 'collect original order', 5000);
      assert.match(await page.text('#main'), /Retry original order/);
      assert.equal(await page.exists('#main [data-action=issue], #main [data-action=force-renew]:enabled'), false);
      assert.ok(await page.exists('#main a[href="#jobs/older"]'));
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), 'mobile order recovery');
      await page.size(1280, 900);
      await setAnswers({ ...answers, 'system-setups': { systemSetups: [] } });
      const start = page.requests.length;
      await page.eval("location.hash='#discovery/sightings/s1'");
      const review = 'a[href="#consumers/target/bind?certificate=cert&sighting=s1"]';
      await page.wait(`document.querySelector('${review}')`, 'saved discovery plan', 5000);
      await page.click(review);
      await page.wait("document.querySelector('#binding-form-endpoints-0-host')", 'binding review', 5000);
      assert.deepEqual(await page.eval(`['certificateId', 'kind', 'param.site', 'endpoints-0-host', 'endpoints-0-port'].map(
        key => document.getElementById('binding-form-' + key).value)`), ['cert', 'service', 'Example & Co', endpoint.host, '444']);
      for (const width of [320, 768, 1280]) {
        await page.size(width, 900);
        assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), 'draft at ' + width);
        if (capture) await page.shot('binding-review-' + width, { viewport: true });
      }
      await page.clickText('Cancel', '#form-host');
      await page.wait(`document.querySelector('${review}')`, 'back to sighting', 5000);
      await page.click('a[href="#certificates/cert"]');
      await page.wait(`document.querySelector('a[href="#secure?certificate=cert"]')`, 'certificate without a destination', 5000);
      assert.match(await page.text('#main'), /No certificate has been issued yet/);
      assert.ok(await page.exists('#main [data-action=issue]'));
      await page.click('[popovertarget=certificate-more]');
      await page.click('#certificate-more:popover-open a[href="#secure?certificate=cert"]');
      await page.wait("/Add a certificate/.test(document.querySelector('#main h1')?.textContent)", 'the choice of the system', 5000);
      assert.ok(page.requests.slice(start).every((r) => r.method === 'GET'), 'review does not write or probe');

      // Force expiry with a draft open. A different role must start with its own view.
      const changed = { ...answers.session, user: { ...answers.session.user, role: 'requester' } };
      await setAnswers({ ...answers, session: changed });
      const signInAgain = async () => {
        await page.eval(`(() => {
          const original = window.fetch;
          window.fetch = (url, opts) => {
            const path = new URL(url, location.href).pathname;
            if (path === '/api/v1/hosts') return Promise.resolve(Response.json({}, {status: 401}));
            if (path === '/api/v1/session') return Promise.resolve(Response.json(opts?.method === 'POST'
              ? ${JSON.stringify(changed)} : {}, {status: opts?.method === 'POST' ? 200 : 401}));
            if (path === '/api/v1/auth/options') return Promise.resolve(Response.json({}));
            return original(url, opts);
          };
          window.Vernimp.api.call('hosts').catch(() => {});
        })()`);
        await page.wait("document.querySelector('#sign-in-form input[name=password]') && !document.querySelector('#gate').hidden", 'sign in again', 4500);
        await page.eval(`(() => {
          const form = document.querySelector('#sign-in-form');
          form.username.value = 'local-fixture';
          form.password.value = crypto.randomUUID();
          form.requestSubmit();
        })()`);
      };
      await signInAgain();
      await page.wait("location.hash === '#requests' && !document.querySelector('#shell').hidden", 'changed role home', 4500);
      assert.equal(await page.exists('#binding-form'), false);
      assert.equal(await page.visible('#open-alerts'), false);
      // The same person signs in again: the page stays, and the keyboard goes on in it.
      await signInAgain();
      await page.wait("!document.querySelector('#shell').hidden && document.activeElement?.id === 'main'", 'the focus after signing in again', 4500);
    }
    phase(role);
  }
  await page.size(1280, 900);
  await settingsWalk(page, dev.info.url, capture);
  phase('settings');
  await consoleTLSWalk(page, dev.info.url, capture);
  phase('consoleTLS');
  await operator027Walk(page, dev.info.url, capture);
  phase('operator027');
  await deliveryMaintenanceWalk(page, dev.info.url);
  phase('deliveryMaintenance');
  await page.rules([]);
  await page.goto(dev.info.url + '/?sample#overview');
  await page.wait("document.querySelector('.work-row')", 'populated overview', 5000);
  for (const scheme of ['light', 'dark']) {
    await page.scheme(scheme);
    if (capture) await page.shot('inventory-' + scheme, { viewport: true });
    await page.click('#find-task');
    assert.equal(await page.exists('#task-results a[href="#hosts?show=downloads"]'), false);
    assert.equal(await page.exists('#task-results a[href="#settings/setup"]'), false);
    await page.key('Escape', 27);
  }
  phase('overview');
}));
