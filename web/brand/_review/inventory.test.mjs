// Load only the files on disk and synthetic responses. No devserver or account is needed.
import assert from 'node:assert/strict';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { launch } from './browser.mjs';

test('inventory search, role limits, local filters, progressive rows and keyboard menus', async t => {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage();
  const go = async (route, selector) => {
    await page.eval(`location.hash=${JSON.stringify('#' + route)}`);
    await page.wait(`document.querySelector(${JSON.stringify(selector)})`, selector, 5000);
  };
  const open = async () => {
    await page.eval("document.querySelector('#find-task').focus()");
    await page.cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'k', code: 'KeyK', modifiers: 2, windowsVirtualKeyCode: 75 });
    await page.wait("document.activeElement?.id === 'task-query'", 'finder focus', 3000);
  };
  const rows = () => page.eval("document.querySelectorAll('.inventory-rows tbody tr').length");
  await page.goto(new URL('../../static/index.html?sample#certificates', import.meta.url).href);
  await page.wait("document.querySelector('#certificate-filter')", 'initial inventory', 5000);
  assert.equal(await page.exists('[data-action=archive-certificate]'), false);
  await page.eval(`(async () => {
    const V = window.Vernimp;
    const demo = V.api.call;
    const sample = (await demo('certificates')).certificates[0];
    const certificates = Array.from({length: 105}, (_, i) => ({...sample, name: 'Device ' + (i + 1),
      id: 'item' + i, environment: i === 104 ? 'lab' : 'staging', names: [i === 104 ? 'needle.example.test' : 'device' + i + '.example.test'],
      totalBindings:0, state: i === 104 ? 'expired' : 'valid'}));
    certificates[0].name='X'.repeat(90);
    const hosts = [{id:'h', hostname:'needle-host.example.test', display_name:'Needle host', state:'active', address:'192.0.2.1', agent_version:'1', mode:'deliver', environment:'lab'},
      {id:'z',hostname:'other.example.test', state:'suspended', environment:'staging'}];
    const consumers = (await demo('consumers')).consumers;
    consumers[0].paused = true;
    consumers[0].name = 'Needle <img>';
    const connectionProfiles = (await demo('connectionProfiles')).connectionProfiles;
    connectionProfiles[0].name = 'Needle gateway';
    window.changedConnection = connectionProfiles[1];
    window.calls = [];
    V.api.call = async (method, opts) => {
      window.calls.push(method);
      if (method === 'certificateInventory' || method === 'certificates') return {certificates};
      if (method === 'teamAccess') return {teams: window.noTeams ? [] : [{id:'test'}]};
      if (method === 'hosts' && window.slow) return new Promise(resolve => { window.complete = () => resolve({hosts}); });
      if (method === 'hosts') return {hosts};
      if (method === 'consumers') return {consumers};
      if (method === 'connectionProfiles' && window.fail) throw new Error('private error');
      if (method === 'connectionProfiles') return {connectionProfiles};
      return demo(method,opts);
    };
    V.api.isSample = () => false;
    await V.app.redraw();
  })()`);
  assert.equal(await rows(), 50);
  await page.click('#certificate-more');
  assert.equal(await rows(), 100);
  assert.equal(await page.eval("document.activeElement.closest('tr').sectionRowIndex"), 50);
  await page.fill('#certificate-filter', 'NEEDLE lab');
  assert.equal(await rows(), 1);
  assert.match(await page.text('#certificate-rows'), /Device 105/);
  await page.fill('#certificate-environment', 'staging');
  assert.equal(await rows(), 0);
  assert.match(await page.text('#certificate-rows'), /Nothing matches/);
  await page.click('#certificate-reset');
  assert.equal(await page.eval('document.activeElement.id'), 'certificate-filter');
  await page.fill('#certificate-order', '-name');
  assert.match(await page.text('#certificate-rows tbody tr:nth-child(2)'), /Device 105/);
  await page.fill('#certificate-state', 'Expired');
  await page.eval('Vernimp.app.redraw()');
  assert.equal(await rows(), 1);
  assert.match(await page.text('#certificate-rows'), /Device 105/);
  const more = '[popovertarget="certificate-actions-item104"]';
  await page.eval(`document.querySelector('${more}').focus()`);
  await page.key('Enter', 13, '\r');
  assert.ok(await page.visible('#certificate-actions-item104:popover-open [data-action=archive-certificate]:last-child'));
  await page.key('Escape', 27);
  assert.equal(await page.eval(`document.activeElement.matches('${more}')`), true);
  await page.click(more);
  await page.click('#certificate-actions-item104 [data-action=archive-certificate]');
  assert.ok(await page.visible('#archive-confirmName'));
  await page.key('Escape', 27);
  assert.equal(await page.eval(`document.activeElement.matches('${more}')`), true);
  await page.click('#certificate-reset');

  for (const [route, key] of [['certificates', 'certificate'], ['consumers', 'consumer'], ['hosts', 'host'], ['consumers/connections', 'connection']]) {
    await go(route, '#' + key + '-filter');
    for (const width of [1280, 805, 320]) {
      await page.size(width, 900);
      assert.ok(await page.eval(`(() => {
        const wrap = document.querySelector('.inventory-rows .table-wrap');
        const trigger = wrap.querySelector('[popovertarget]');
        trigger.scrollIntoView({block:'center'});
        trigger.click();
        const menu = wrap.querySelector(':popover-open');
        const box = menu.getBoundingClientRect();
        menu.hidePopover();
        return document.documentElement.scrollWidth <= innerWidth && wrap.scrollWidth <= wrap.clientWidth + 1 &&
          box.left >= 0 && box.right <= innerWidth + 1 && box.width > 0;
      })()`), route + ' fits at ' + width);
    }
    await page.size(1280, 900);
    if (key === 'consumer') {
      await page.fill('#consumer-state', 'active');
      assert.equal(await rows(), 1);
      await page.fill('#consumer-state', 'Paused');
      assert.match(await page.text('#consumer-rows'), /Needle/);
      assert.ok(await page.exists('#consumer-actions-cns_fw a:last-child[href$="review=removal"]'));
    }
    if (key === 'host') {
      await page.fill('#host-filter', '192.0.2.1');
      assert.equal(await rows(), 1);
      await page.click('#host-reset');
      for (const id of ['h', 'z']) assert.ok(await page.exists(`#host-actions-${id} [data-action=revoke-host]:last-child`));
    }
    if (key === 'connection') {
      await page.fill('#connection-state', 'Credential rejected');
      assert.equal(await rows(), 1);
      assert.ok(await page.visible('[data-action=replace-connection]'));
      await page.click('#connection-rows [popovertarget]');
      const review = '#connection-rows [popover] a:last-child[href$="review=removal"]';
      assert.ok(await page.visible(review));
      await page.eval('window.changedConnection.inUse = true');
      await page.click(review);
      await page.wait("document.querySelector('.page-title [role=status]')", 'connection rechecked', 3000);
      assert.match(await page.text('.page-title'), /now in use/);
      assert.equal(await page.exists('[data-action=delete-connection]'), false);
    }
  }

  await page.eval(`(() => {
    const lists = Vernimp.api.call;
    const group = (kind, results) => ({kind, total: results.length, results});
    Vernimp.api.call = async (method, opts) => {
      if (method !== 'search') return lists(method, opts);
      window.calls.push(method);
      if (window.slow) await new Promise(resolve => { window.complete = resolve; });
      if (window.fail) throw new Error('private error');
      const named = (kind, results) => group(kind, results.filter(r => r.name.toLowerCase().includes(opts.params.q)));
      return {searched: ['certificate', 'consumer', 'host'], groups: [named('consumer', [{id:'c', name:'Needle <img>', environment:'lab'}]),
        named('host', [{id:'h', name:'needle-host.example.test', environment:'lab'}])].filter(g => g.total)};
    };
    window.calls = [];
  })()`);
  const idle = () => page.wait("!document.querySelector('#task-objects').inert", 'the answer', 3000);
  const asked = () => page.wait("window.calls.includes('search')", 'the question', 3000);
  await open();
  assert.deepEqual(await page.eval('window.calls'), []);
  await page.fill('#task-query', 'needle');
  await asked();
  await idle();
  assert.equal(await page.eval("document.querySelectorAll('#task-results a').length"), 2);
  assert.equal(await page.exists('#task-results img'), false);
  assert.match(await page.text('#task-results'), /Needle <img>/);
  assert.deepEqual(await page.eval('window.calls'), ['search']);
  await page.key('Escape', 27);

  // A late answer keeps the focus on the page it was moved to, and a failure shows no server text.
  await page.eval('window.slow = true; window.calls = []');
  await open();
  await page.fill('#task-query', 'host');
  await asked();
  await page.key('ArrowDown', 40);
  const focused = await page.eval('document.activeElement.hash');
  assert.ok(focused);
  await page.eval('window.fail = true; window.complete()');
  await page.wait("!document.querySelector('#task-retry').hidden", 'the failure', 3000);
  assert.equal(await page.eval('document.activeElement.hash'), focused);
  assert.match(await page.text('.task-finder'), /could not be searched/);
  assert.doesNotMatch(await page.text('.task-finder'), /private error/);
  await page.key('Escape', 27);

  // An answer for the person who was signed in before is not shown to the next one.
  await page.eval('window.calls = []');
  await open();
  await page.fill('#task-query', 'needle');
  await asked();
  await page.eval(`window.late = window.complete; window.fail = window.slow = false; Vernimp.app.session = {user:{role:'scoped',id:'team'}}; window.late()`);
  await page.eval('new Promise(done => setTimeout(done, 100))');
  assert.equal(await page.exists('#task-objects a'), false);
  await page.key('Escape', 27);
  await open();
  await page.fill('#task-query', 'needle-host');
  await page.key('Enter', 13, '\r');
  await page.wait("location.hash === '#hosts?host=h' && document.querySelector('#main tbody tr')", 'team host summary', 3000);
  assert.match(await page.text('#main'), /needle-host/);
  assert.doesNotMatch(await page.text('#main'), /other\.example|192\.0\.2\.1|Inspect host/);
  await go('consumers', '#consumer-filter');
  assert.equal(await page.eval("document.querySelector('#consumer-state').value"), '', 'new session gets no prior filters');
  assert.deepEqual(page.problems, []);
  assert.ok(page.requests.every(req => req.method === 'GET' && req.url.startsWith('file:')));
});
