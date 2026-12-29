// Load only the files on disk and synthetic responses. No devserver or account is needed.
import assert from 'node:assert/strict';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { launch } from './browser.mjs';
import { readsFile, serveConsole } from './static-console.mjs';

const origin = await serveConsole();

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
  await page.goto(origin + '/?sample#certificates');
  await page.wait("document.querySelector('#certificate-filter')", 'initial inventory', 5000);
  assert.equal(await page.exists('[data-action=archive-certificate]'), false);
  await page.eval(`(async () => {
    const V = window.Vernimp;
    const demo = V.api.call;
    const sample = (await demo('certificates')).certificates[0];
    const certificates = Array.from({length: 165}, (_, i) => ({...sample, name: 'Device ' + (i + 1),
      id: 'item' + i, environment: i === 104 ? 'lab' : 'staging', names: [i === 104 ? 'needle.example.test' : 'device' + i + '.example.test'],
      totalBindings:0, state: i === 104 ? 'expired' : 'valid', trouble: null,
      status: i === 104 ? {level: 'grey', code: 'ended'} : {level: 'green', code: 'ok'}, next: {kind: 'none', at: null}}));
    certificates[25].name = 'A'.repeat(25);
    certificates[75].name = 'A'.repeat(29);
    certificates[150].name = 'X'.repeat(90);
    const hosts = [{id:'h', hostname:'needle-host.example.test', display_name:'Needle host', state:'active', address:'192.0.2.1', agent_version:'1', mode:'deliver', environment:'lab'},
      {id:'z',hostname:'other.example.test', state:'suspended', environment:'staging'}];
    const consumers = (await demo('consumers')).consumers;
    consumers[0].paused = true;
    consumers[0].name = 'Needle <img>';
    const connectionProfiles = (await demo('connectionProfiles')).connectionProfiles;
    connectionProfiles[0].name = 'Needle gateway';
    const systems = (await demo('systems')).systems;
    const needle = systems.find((s) => s.consumers.some((c) => c.id === consumers[0].id));
    Object.assign(needle, {name: 'Needle <img>', status: {level: 'grey', code: 'paused'}});
    window.calls = [];
    V.api.call = async (method, opts) => {
      window.calls.push(method);
      if (/^certificate(sOf|InventoryOf|s)$/.test(method)) return {certificates};
      if (method === 'teamAccess') return {teams: window.noTeams ? [] : [{id:'test'}]};
      if (method === 'hosts' && window.slow) return new Promise(resolve => { window.complete = () => resolve({hosts}); });
      if (method === 'hosts') return {hosts};
      if (method === 'systems') return {systems};
      if (method === 'consumers') return {consumers};
      if (method === 'connectionProfiles' && window.fail) throw new Error('private error');
      if (method === 'connectionProfiles') return {connectionProfiles};
      return demo(method,opts);
    };
    V.api.isSample = () => false;
    await V.app.redraw();
  })()`);
  assert.equal(await rows(), 50);
  assert.equal(await page.visible('#certificate-more'), false);
  await page.size(1440, 900);
  const fit = async (id) => {
    await page.eval("document.querySelector('#certificate-width-name').focus()");
    await page.key('Enter', 13, '\r');
    assert.equal(await page.eval(`document.querySelector('#certificate-rows [data-id="item${id}"][data-action=copy-value]').closest('td').querySelector('a').getClientRects().length`), 1);
  };
  const refresh = async () => {
    await page.eval("Vernimp.app.mode = 'live'; Vernimp.app.reload()");
    await page.eval("Vernimp.app.mode = 'sample'");
  };
  await page.click('#certificate-columns');
  await page.fill('[aria-label="Add column"]', 'serial');
  await page.click('[data-field=name] [data-edit=fit]');
  const fitted = await page.eval("document.querySelector('[data-field=name] input').valueAsNumber");
  await page.eval("document.querySelector('#certificate-rows').dataset.old = '1'");
  await refresh();
  assert.ok(await page.visible('#modal[open] [data-field=serial]'));
  assert.equal(await page.exists('#certificate-rows[data-old]'), false);
  assert.equal(await page.eval("document.querySelector('[data-field=name] input').valueAsNumber"), fitted);
  await page.click('.column-editor .primary');
  assert.ok(await page.exists('#certificate-rows td[data-label="Serial number"]'));
  assert.equal(await page.eval('document.activeElement.id'), 'certificate-columns');
  await page.click('#certificate-columns');
  await page.click('[data-table-columns-reset]');
  await page.click('.column-editor .primary');
  await fit(25);
  await page.eval("document.querySelector('#certificate-skip').focus()");
  await page.key('Enter', 13, '\r');
  for (const reload of [false, true]) {
    if (reload) await refresh();
    await page.idle();
    assert.equal(await rows(), 50);
    assert.ok(await page.eval(`(() => {
      const end = document.activeElement, box = end.getBoundingClientRect();
      return end.id === 'certificate-filter-count' && box.top >= 0 && box.bottom <= innerHeight;
    })()`), 'skip destination stays focused and visible');
  }
  await page.eval("document.querySelector('#certificate-filter').focus()");
  await page.idle();
  for (const n of [100, 150, 165]) {
    const y = await page.eval("scrollTo(0, document.documentElement.scrollHeight); scrollY");
    await page.wait(`document.querySelectorAll('#certificate-rows tbody tr').length === ${n}`, 'next batch', 3000);
    assert.equal(await page.eval('scrollY'), y);
    assert.equal(await page.eval('document.activeElement.id'), 'certificate-filter');
    assert.equal(await page.eval("document.querySelector('#certificate-rows thead').getBoundingClientRect().top"), 0);
    assert.deepEqual(await page.eval("[...document.querySelectorAll('#certificate-rows tbody tr')].map(r => r.querySelector('[popovertarget]').getAttribute('popovertarget'))"),
      await page.eval(`Vernimp.tables.matching('certificate').slice(0, ${n}).map(c => 'certificate-actions-' + c.id)`));
    if (n === 100) {
      await refresh();
      assert.equal(await rows(), n);
      assert.equal(await page.eval('scrollY'), y);
      assert.equal(await page.eval('document.activeElement.id'), 'certificate-filter');
    }
    if (n === 150) {
      await fit(75);
      await page.eval("document.querySelector('#certificate-filter').focus()");
    }
  }
  assert.equal(await page.text('#certificate-filter-count'), '165 in total');
  await page.eval('scrollTo(0, 0)');
  await page.fill('#certificate-filter', 'NEEDLE lab');
  assert.equal(await rows(), 1);
  assert.match(await page.text('#certificate-rows'), /Device 105/);
  await page.click('#certificate-add');
  await page.fill('#certificate-field', 'environment');
  await page.fill('#certificate-value', 'staging');
  await page.click('#certificate-apply');
  assert.equal(await rows(), 0);
  assert.match(await page.text('#certificate-rows'), /Nothing matches/);
  await page.click('#certificate-reset');
  assert.equal(await page.eval('document.activeElement.id'), 'certificate-filter');
  await page.click('#certificate-sort-name');
  await page.click('#certificate-sort-name');
  assert.match(await page.text('#certificate-rows tbody tr:nth-child(2)'), /Device 165/);
  await page.click('#certificate-scope-ended');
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

  for (const [route, key] of [['certificates', 'certificate'], ['consumers', 'system'], ['systems?show=agents', 'agent']]) {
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
    if (key === 'system') {
      const all = await rows();
      await page.fill('#system-filter', 'paused');
      assert.equal(await rows(), 1);
      assert.match(await page.text('#system-rows'), /Needle <img>/);
      assert.equal(await page.exists('#system-rows img'), false);
      assert.ok(await page.exists('#system-rows [popover] [data-action=pause-consumer]'));
      await page.click('#system-reset');
      assert.equal(await rows(), all);
    }
    if (key === 'agent') {
      await page.fill('#agent-filter', '192.0.2.1');
      assert.equal(await rows(), 1);
      await page.click('#agent-reset');
      for (const id of ['h', 'z']) assert.ok(await page.exists(`#agent-${id} [data-action=revoke-host]:last-child`));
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
  assert.equal(await page.eval("document.querySelectorAll('#task-results [data-kind] a').length"), 2);
  assert.match(await page.text('[aria-labelledby=found-actions]'), /Add a certificate to Needle <img>…/, 'the one system found offers its action');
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
  await page.idle();
  assert.equal(await page.exists('#task-objects a'), false);
  await page.key('Escape', 27);
  await open();
  await page.fill('#task-query', 'needle-host');
  await page.key('Enter', 13, '\r');
  await page.wait("location.hash === '#systems?show=hosts&host=h' && document.querySelector('#main tbody tr')", 'team host summary', 3000);
  assert.match(await page.text('#main'), /needle-host/);
  assert.doesNotMatch(await page.text('#main'), /other\.example|192\.0\.2\.1|Inspect now/);
  await go('consumers', '#system-filter');
  assert.equal(await page.eval("document.querySelector('#system-scope [aria-pressed=true]').dataset.tableScope"), '', 'new session gets no prior filters');
  assert.deepEqual(page.problems, []);
  assert.ok(page.requests.every((request) => readsFile(request, origin)));
});
