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
      assert.equal(await page.eval("document.querySelector('#system-rows [data-action=copy-value]').dataset.value"), 'Needle <img>');
      await page.click('#system-rows [data-entry]');
      assert.match(await page.text('#modal-title'), /Needle <img>/);
      assert.ok(await page.exists('.entry-drawer [data-action=pause-consumer]'));
      assert.equal(await page.eval("document.querySelector('.entry-drawer .column-actions a').hash"), await page.eval("document.querySelector('#system-rows [data-entry]').hash"));
      await page.key('Escape', 27);
      await page.wait("document.activeElement.matches('#system-rows [data-entry]')", 'system focus', 3000);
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

async function detailPage(t, hash = '#certificates', base = origin) {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage({ width: 1440, height: 900 });
  await page.goto(base + '/?sample' + hash);
  await page.wait("document.querySelector('#certificate-filter')", 'inventory', 5000);
  return page;
}

test('entry links keep list state through history, reload and a filtered-out deep link', async t => {
  const page = await detailPage(t, '#certificates?q=example&sort=name');
  const links = await page.eval("[...document.querySelectorAll('#certificate-rows a[data-entry]')].map(a=>a.dataset.entry)");
  assert.ok(links.length >= 2);
  const original = await page.eval('location.hash');
  await page.click('#certificate-rows td:nth-child(2)');
  assert.equal(await page.eval('location.hash'), original + '&entry=' + links[0]);
  await page.click('[aria-label="Next entry"]');
  const hash = original + '&entry=' + links[1];
  assert.equal(await page.eval('location.hash'), hash);
  await page.key('ArrowUp', 38);
  assert.equal(await page.eval('location.hash'), original + '&entry=' + links[0]);
  await page.key('ArrowDown', 40);
  await page.eval('history.back()');
  await page.wait("!document.querySelector('#modal').open", 'back to list', 3000);
  assert.equal(await page.eval('document.activeElement.dataset.entry'), links[1]);
  await page.eval('history.forward()');
  await page.wait("document.querySelector('#modal[open] .entry-drawer')", 'forward to drawer', 3000);
  assert.equal(await page.eval('location.hash'), hash);
  await page.cdp('Page.reload');
  await page.wait("document.querySelector('#modal[open] .entry-drawer')", 'reload drawer', 5000);
  await page.key('Escape', 27);
  assert.equal(await page.eval('location.hash'), original);
  await page.eval("location.hash='#certificates?q=nothing-matches&entry=crt_vpn'");
  await page.wait("document.querySelector('#modal[open] .entry-drawer .facts')", 'direct entry', 5000);
  assert.match(await page.text('#modal-title'), /vpn.example.test/);
  assert.match(await page.text('#certificate-rows'), /Nothing matches/);
  assert.equal(await page.visible('.entry-nav'), false);
  await page.click('.entry-drawer .column-actions a');
  await page.wait("document.querySelector('#main .certificate-next')", 'full page', 5000);
  assert.equal(await page.eval('location.hash'), '#certificates/crt_vpn');
  assert.deepEqual(page.problems, []);
});

test('detail requests ignore late answers, handle errors, preserve refresh state and clear revoked access', async t => {
  const page = await detailPage(t);
  await page.eval(`(() => {
    const view = Vernimp.views.certificate, load = view.load;
    window.mode = 'wait';
    view.load = async p => {
      if (mode === 'wait') await new Promise(resolve => window.finish = resolve);
      if (typeof mode === 'number') throw {status: mode};
      return load(p);
    };
  })()`);
  await page.click('#certificate-rows td');
  assert.match(await page.text('#modal-body'), /Loading details/);
  await page.eval('mode=500');
  await page.click('.entry-nav button:last-child');
  assert.ok(await page.visible('[data-retry]'));
  await page.eval("mode='ok';finish()");
  await page.click('[data-retry]');
  await page.wait("document.querySelector('.entry-drawer [popovertarget]')", 'details loaded', 3000);
  assert.doesNotMatch(await page.text('#modal-title'), /vpn.example.test/);
  await page.size(390, 520);
  await page.click('.entry-drawer [popovertarget]');
  await page.eval(`document.querySelector('.entry-drawer :popover-open :is(button:enabled,a)').focus();
    window.before = document.activeElement.textContent;
    window.topBefore = document.querySelector('.entry-drawer .column-scroll').scrollTop;
    Vernimp.app.mode='live'; Vernimp.app.reload()`);
  await page.idle();
  assert.ok(await page.visible('.entry-drawer :popover-open'));
  assert.ok(await page.eval("before === document.activeElement.textContent && topBefore === document.querySelector('.entry-drawer .column-scroll').scrollTop"));
  await page.eval("mode=403; Vernimp.app.reload()");
  await page.wait("!document.querySelector('.entry-drawer')", 'access withdrawn', 3000);
  assert.ok(await page.eval('!!document.activeElement.dataset.entry'));
  await page.click('#certificate-rows td');
  assert.match(await page.text('#modal-body'), /permission/);
  assert.equal(await page.exists('.entry-drawer .facts'), false);
  await page.click('#close-modal');
  assert.deepEqual(page.problems, []);
});

test('agent drawer retains the original link and uses the existing comparison dialog', async t => {
  const page = await detailPage(t);
  await page.eval(`(() => {
    const api = Vernimp.api, demo = api.call;
    const host = {id:'h', hostname:'new.example.test', state:'pending', environment:'lab', address:'192.0.2.1', fingerprint:'a'.repeat(64), created:new Date().toISOString()};
    api.call = (m,o) => m === 'hosts' ? {hosts:[host]} : m === 'host' ? host : demo(m,o);
    location.hash = '#systems?show=agents';
  })()`);
  await page.wait("document.querySelector('#agent-rows td')", 'agent', 3000);
  assert.ok(await page.exists('#agent-rows a[href="#systems/h"]'));
  await page.eval("document.querySelector('#agent-rows td').dispatchEvent(new MouseEvent('click',{bubbles:true,ctrlKey:true}))");
  assert.equal(await page.visible('#modal'), false);
  await page.eval("document.querySelector('#agent-rows a').focus()");
  await page.key('Enter', 13, '\r');
  await page.wait("document.querySelector('.entry-drawer [data-action=review-host]')", 'compare', 3000);
  await page.cdp('Emulation.setEmulatedMedia', { features: [{name:'forced-colors',value:'active'}, {name:'prefers-reduced-motion',value:'reduce'}] });
  for (const width of [1440, 900, 390, 320]) {
    await page.size(width, 600);
    assert.ok(await page.eval(`(() => {
      const area = document.querySelector('.entry-drawer .column-scroll');
      return area.scrollWidth <= area.clientWidth && document.documentElement.scrollWidth <= innerWidth &&
        (innerWidth > 390 || [...document.querySelectorAll('#modal :is(a,button)')].filter(e => e.offsetWidth).every(e=>e.offsetWidth>=44 && e.offsetHeight>=44));
    })()`), String(width));
  }
  assert.equal(await page.exists('.entry-drawer .column-actions .primary'), false);
  await page.click('.entry-drawer [data-action=review-host]');
  assert.ok(await page.visible('#host-review'));
  assert.match(await page.text('#modal-title'), /Compare and confirm new.example.test/);
  assert.equal(await page.eval('location.hash'), '#systems?show=agents');
  assert.deepEqual(page.problems, []);
});

test('selecting text leaves the row alone and certificate actions open the existing editor', async t => {
  const page = await detailPage(t);
  await page.eval("getSelection().selectAllChildren(document.querySelector('#certificate-rows strong'))");
  await page.click('#certificate-rows td');
  assert.equal(await page.visible('#modal'), false);
  await page.eval('getSelection().removeAllRanges()');
  await page.click('#certificate-rows td');
  await page.wait("document.querySelector('.entry-drawer [popovertarget]')", 'certificate menu', 3000);
  await page.click('.entry-drawer [popovertarget]');
  await page.click('.entry-drawer :popover-open [data-action=show-renewal]');
  await page.wait("document.querySelector('#modal[open] h2')?.textContent.includes('Edit automatic renewal')", 'renewal editor', 3000);
  assert.equal(await page.eval('location.hash'), '#certificates/crt_vpn');
  assert.deepEqual(page.problems, []);
});

test('adoption keeps the compared agent through rejection and confirmation', async t => {
  const page = await detailPage(t);
  await page.eval(`(() => {
    const {api, approvals} = Vernimp, demo = api.call;
    const host = {id:'h', hostname:'new.example.test', state:'pending', environment:'lab', address:'192.0.2.1',
      enrollmentMethod:'adoption', fingerprint:'a'.repeat(64), created:new Date().toISOString()};
    api.call = (m,o) => m === 'hosts' ? {hosts:[{...host, hostname:'old.example.test', fingerprint:'b'.repeat(64)}]} : m === 'host' ? host : demo(m,o);
    approvals.perform = spec => { window.approval = [spec.heading, spec.request()]; };
    location.hash = '#systems?show=agents&entry=h';
  })()`);
  await page.wait("document.querySelector('.entry-drawer [data-action=adopt-host]')", 'adoption', 3000);
  await page.click('.entry-drawer [data-action=adopt-host]');
  assert.match(await page.text('#modal-title'), /new.example.test/);
  await page.click('#host-adopt [data-action=reject-host]');
  assert.deepEqual(await page.eval('approval'), ['Reject new.example.test', ['rejectHost', {params:{id:'h'}}]]);
  await page.click('#adopt-matched');
  await page.click('#adopt-confirm');
  assert.deepEqual(await page.eval('approval'), ['Confirm new.example.test', ['confirmHost', {params:{id:'h'},body:{environment:'lab',fingerprint:'a'.repeat(64)}}]]);
});

test('the drawer distinguishes the newest expiry from a lifetime seen in service', async t => {
  const page = await detailPage(t);
  await page.eval(`(() => {
    const view = Vernimp.views.certificate, load = view.load;
    view.load = async p => {
      const c = await load(p);
      return {...c, servedNotAfter:null, places:c.places.map(place=>({...place,seen:'never',servedNotAfter:null}))};
    };
  })()`);
  await page.click('#certificate-rows td');
  await page.wait("document.querySelector('.entry-drawer .facts') && !document.querySelector('.entry-drawer [role=status]')", 'expiry', 3000);
  assert.match(await page.text('.entry-state'), /Newest ends/);
});

test('only the entry request can report deletion, a missing dependency is retryable', async t => {
  const page = await detailPage(t);
  await page.eval(`(() => {
    const api = Vernimp.api, demo = api.call;
    window.missing = 'adapters';
    api.call = async (m,o) => {
      if (m === missing) throw {status:404, missing:!window.proxy};
      if (m === 'host') return {id:'h', hostname:'new.example.test', state:'pending', environment:'lab'};
      return demo(m,o);
    };
  })()`);
  await page.click('#certificate-rows td');
  assert.ok(await page.exists('.entry-drawer [data-retry]'));
  await page.eval("missing = 'certificateWithDestinations'; proxy = true");
  await page.click('[data-retry]');
  await page.wait("document.querySelector('.entry-drawer [data-retry]:not(:disabled)')", 'bare 404 from a proxy', 3000);
  assert.doesNotMatch(await page.text('.entry-drawer'), /no longer exists/);
  await page.eval('proxy = false');
  await page.click('[data-retry]');
  assert.match(await page.text('.entry-drawer'), /no longer exists/);
  assert.equal(await page.exists('[data-retry]'), false);
  assert.ok(await page.exists('.entry-drawer .column-actions a.primary'));
  await page.eval(`missing='consumers'; location.hash='#systems?show=agents&entry=h'`);
  await page.wait("document.querySelector('.entry-drawer [data-retry]')", 'agent dependency', 3000);
  await page.eval("missing='host'");
  await page.click('[data-retry]');
  assert.match(await page.text('.entry-drawer'), /no longer exists/);
});

test('Forward waits for the Columns draft to close before restoring details', async t => {
  const page = await detailPage(t);
  await page.click('#certificate-rows td');
  await page.eval('history.back()');
  await page.wait("!document.querySelector('#modal').open", 'list', 3000);
  await page.click('#certificate-columns');
  await page.eval('history.forward()');
  await page.wait("Vernimp.current.hash.includes('entry=')", 'entry address', 3000);
  assert.ok(await page.visible('.column-editor'));
  await page.key('Escape', 27);
  await page.wait("document.querySelector('#modal[open] .entry-drawer')", 'deferred entry', 3000);
  assert.match(await page.text('#modal-title'), /vpn.example.test/);
});

async function longList(page) {
  await page.eval(`(async () => {
    const {api,app} = Vernimp, demo = api.call;
    const sample = (await demo('certificates')).certificates[0];
    window.items = Array.from({length:48}, (_,i)=>({...sample, id:'item'+i, name:'item'+i}));
    api.call = async (m,o) => {
      if (/^certificate(sOf|InventoryOf|s)$/.test(m)) return {certificates:items};
      if (m !== 'certificateWithDestinations') return demo(m,o);
      const item = items.find(c=>c.id===o.params.id);
      if (!item) throw {status:404, missing:true};
      return {...await demo(m,{params:{id:'crt_vpn'}}), ...item};
    };
    app.mode='live';
    await app.reload();
  })()`);
  await page.wait("document.querySelector('[data-entry=item39]')", 'large list', 3000);
}

test('removing a row during refresh keeps focus and scroll at its neighbour', async t => {
  const page = await detailPage(t);
  await longList(page);
  await page.eval("document.querySelector('[data-entry=item39]').scrollIntoView({block:'center'}); window.before = scrollY");
  await page.click('[data-entry=item39]');
  await page.eval("items = items.filter(c=>c.id!=='item39'); Vernimp.app.reload()");
  await page.wait("!document.querySelector('[data-entry=item39]')", 'removed row', 3000);
  await page.key('Escape', 27);
  assert.match(await page.eval('document.activeElement.dataset.entry'), /^item(38|40)$/);
  assert.ok(await page.eval('before > 1000 && Math.abs(scrollY-before)<100'));
});

test('closing after stepping through entries shows the last one in the list', async t => {
  const page = await detailPage(t);
  await longList(page);
  for (const [steps, last] of [[10, 'item29'], [34, 'item5']]) {
    await page.eval("document.querySelector('[data-entry=item39]').scrollIntoView({block:'center'})");
    await page.click('[data-entry=item39]');
    for (let i = 0; i < steps; i++) await page.key('ArrowUp', 38);
    await page.click('.entry-drawer .column-actions button');
    await page.wait("location.hash==='#certificates'", 'closed list', 3000);
    await page.eval('new Promise(done => setTimeout(done, 300))');
    assert.equal(await page.eval('document.activeElement.dataset.entry'), last);
    assert.ok(await page.eval("(({top,bottom}) => top >= 0 && bottom <= innerHeight)(document.activeElement.getBoundingClientRect())"), last);
  }
});

test('closing repeated visits leaves one list step and direct links close in place', async t => {
  const page = await detailPage(t);
  await page.eval("location.hash='#certificates?q=vpn'");
  await page.wait("document.querySelector('#certificate-filter').value==='vpn'", 'filtered list', 3000);
  for (const selector of ['.entry-drawer .column-actions button', '#close-modal']) {
    await page.click('#certificate-rows td');
    await page.click(selector);
    await page.wait("location.hash==='#certificates?q=vpn'", 'closed list', 3000);
  }
  await page.eval('history.back()');
  await page.wait("location.hash==='#certificates'", 'previous list', 3000);
  await page.eval("location.hash='#certificates?q=vpn&entry=crt_vpn'");
  await page.wait("document.querySelector('.entry-drawer')", 'direct link', 3000);
  await page.key('Escape', 27);
  assert.equal(await page.eval('location.hash'), '#certificates?q=vpn');
});

test('only one drawer action is primary', async t => {
  const page = await detailPage(t);
  await page.click('#certificate-rows td');
  await page.wait("document.querySelector('.entry-content .primary')", 'review delivery', 3000);
  assert.equal(await page.eval("document.querySelectorAll('.entry-drawer .primary').length"), 1);
  await page.click('[aria-label="Next entry"]');
  await page.wait("document.querySelector('.entry-drawer [popovertarget]')", 'next record', 3000);
  assert.equal(await page.eval("document.querySelectorAll('.entry-drawer .primary').length"), 1);
});

const exportButton = '[popovertarget=certificate-export]';

test('certificate exports respect report access, sample mode and the active list', async t => {
  const page = await detailPage(t);
  await page.click(exportButton);
  assert.match(await page.text('#certificate-export'), /Downloads are available on a signed-in instance/);
  assert.equal(await page.eval("document.querySelectorAll('#certificate-export button:disabled').length"), 2);
  assert.equal(await page.exists('#certificate-export :is(a,[data-action])'), false);
  await page.key('Escape', 27);
  await page.eval(`(() => {
    const V = Vernimp, data = V.current.data;
    window.asRole = async (role, teams, directory) => {
      Object.assign(V.app.session, {user:{role, id:'reader'}, tenantDirectoryReadOnly:directory});
      V.views.certificates.load = async () => ({...data, teams});
      await V.app.redraw();
    };
  })()`);
  for (const [role, teams, directory, allowed] of [
    ['viewer', [], false, true], ['operator', [], false, true], ['admin', [], false, true],
    ['scoped', [{access:'read'}], false, true], ['scoped', [], false, false],
    ['admin', [], true, false], ['viewer', [], true, false], ['requester', [], false, false],
  ]) {
    await page.eval(`asRole(${JSON.stringify(role)},${JSON.stringify(teams)},${directory})`);
    assert.equal(await page.exists(exportButton), allowed, role);
    assert.equal(await page.exists('#certificate-export'), allowed, role);
  }
  await page.eval("Vernimp.app.session.user.role='admin'; location.hash='#systems?show=agents'");
  await page.wait("Vernimp.current.name==='agents' && Vernimp.current.data", 'agents', 3000);
  assert.equal(await page.exists(exportButton), false);
  assert.doesNotMatch(await page.text('.page-title'), /Export/);
  assert.deepEqual(page.problems, []);
});

test('Export uses the Reports routes once, without filters, and keeps split files tenant-bound', async t => {
  const requests = [];
  let finish;
  const base = await serveConsole((req, res) => {
    if (!req.url.startsWith('/api/v1/reports/')) return false;
    const tenant = req.headers['x-vernimp-tenant'];
    requests.push([req.method, req.url, tenant]);
    // Never save a file. Native links receive no content and split mode gets a synthetic attachment.
    if (!tenant) res.writeHead(204).end();
    else finish = (valid = true) => res.writeHead(200, {
      'Content-Type': !valid ? 'text/html' : req.url.endsWith('csv') ? 'text/csv' : 'application/json',
      'Content-Disposition': 'attachment; filename="example"',
    }).end('[]');
    return true;
  });
  const page = await detailPage(t, '#certificates', base);
  await page.eval(`(() => {
    const V = Vernimp, data = V.current.data, api = V.api, call = api.call, sample = V.sample(Date.now());
    V.app.mode = 'live';
    api.useSample(null);
    api.call = (name, opts={}) => name==='tenantFile' ? call(name,opts) : sample.handler(name,opts.params || {},opts.query);
    V.views.certificates.load = async () => ({...data, counts:{devices:0}});
    window.saved = [];
    const click = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function() {
      if (this.protocol === 'blob:') saved.push(this.download);
      else click.call(this);
    };
    return V.app.redraw();
  })()`);
  await page.eval("document.querySelector('[popovertarget=certificate-export]').focus()");
  await page.key('Enter', 13, '\r');
  assert.ok(await page.visible('#certificate-export:popover-open'));
  assert.equal(await page.visible('#export-scope'), false);
  await page.key('Tab', 9);
  assert.equal(await page.eval('document.activeElement.textContent'), 'All certificates, CSV');
  await page.key('Escape', 27);
  assert.ok(await page.eval("document.activeElement.matches('[popovertarget=certificate-export]')"));
  await page.click('#certificate-scope-open');
  await page.click(exportButton);
  assert.ok(await page.visible('#export-scope'));
  await page.key('Escape', 27);
  await page.click('#certificate-scope-all');
  await page.fill('#certificate-filter', 'vpn');
  await page.eval("document.querySelector('[popovertarget=certificate-export]').focus()");
  await page.click(exportButton);
  assert.match(await page.text('#export-scope'), /Search and filters do not limit the file/);
  assert.ok(await page.visible('#export-scope'));
  for (const width of [1440,390,320]) {
    await page.size(width, 844);
    assert.ok(await page.eval(`(() => {
      const menu = document.querySelector('#certificate-export').getBoundingClientRect();
      const action = document.querySelector('.page-title-actions .primary').getBoundingClientRect();
      return menu.left >= 0 && menu.right <= innerWidth && menu.top >= action.bottom &&
        action.right <= innerWidth && document.documentElement.scrollWidth <= innerWidth;
    })()`), String(width));
  }
  await page.key('Escape', 27);
  for (const tenant of [undefined, 'north']) {
    if (tenant) await page.eval("Vernimp.app.session.activeTenantId='north'; Vernimp.app.redraw()");
    for (const format of ['csv', 'json']) {
      const url = '/api/v1/reports/certificates?format=' + format;
      await page.click(exportButton);
      assert.equal(await page.exists('#certificate-export a'), !tenant);
      const selector = tenant ? `#certificate-export [data-kind=inventory${format.toUpperCase()}]` : `#certificate-export a[download][href="${url}"]`;
      assert.equal(await page.text(selector), 'All certificates, ' + format.toUpperCase());
      if (tenant) {
        await page.eval(`document.querySelector('${selector}').click()`);
        await page.wait("document.querySelector('#certificate-export button:disabled')", 'busy download', 3000);
        assert.ok(await page.exists(exportButton + '[aria-busy=true]'));
      } else {
        await page.eval(`document.querySelector('${selector}').focus()`);
        await page.key('Enter', 13, '\r');
      }
      for (let i=0; !requests.length && i<100; i++) await new Promise(resolve => setTimeout(resolve, 20));
      assert.deepEqual(requests.splice(0), [['GET', url, tenant]]);
      if (tenant) {
        finish();
        await page.wait("!document.querySelector('#certificate-export button:disabled')", 'download complete', 3000);
      }
    }
  }
  await page.click(exportButton);
  await page.eval("document.querySelector('#certificate-export [data-kind=inventoryCSV]').click()");
  for (let i=0; !requests.length && i<100; i++) await new Promise(resolve => setTimeout(resolve, 20));
  assert.deepEqual(requests.splice(0), [['GET', '/api/v1/reports/certificates?format=csv', 'north']]);
  finish(false);
  await page.wait("document.querySelector('#toast').textContent.includes('Could not download')", 'download error', 3000);
  assert.equal(await page.exists(exportButton + '[aria-busy]'), false);
  assert.deepEqual(await page.eval('saved'), ['vernimp-north-certificates.csv','vernimp-north-certificates.json']);
  assert.deepEqual(requests, []);
  assert.deepEqual(page.problems, []);
});

test('Discovery asks the server once per change or page and opens unloaded sightings by ID', async t => {
  const page = await detailPage(t);
  await page.eval(`(() => {
    const V = Vernimp, demo = V.api.call;
    const row = i => ({ id: 's'+i, host: 'server'+i+'.example.test', place: 'tls://server'+i+'.example.test:443',
      names: ['server'+i+'.example.test'], issuer: window.refreshed ? 'CN=New issuer' : 'CN=Issuer', sourceId: 'network_scan', port: 443, protocol: 'tls',
      findings: [], match: { status: 'unmanaged' }, lastSeen: '2026-01-01T00:00:00Z', presentedCerts: 1 });
    window.queries = [];
    window.lookups = [];
    let fail = true;
    V.api.call = async (method, opts = {}) => {
      if (method === 'discoverySighting') {
        lookups.push(opts.params.id);
        return row(opts.params.id.slice(1));
      }
      if (method !== 'discoverySightings') return demo(method, opts);
      const q = opts.query;
      queries.push(q);
      if (q.q === 'old') await new Promise(resolve => window.finishOld = resolve);
      if (q.after && fail) { fail = false; throw Error('Retry'); }
      const total = ['old','absent'].includes(q.q) ? 0 : 80;
      const start = q.after ? 50 : 0, length = Math.min(total - start, Number(q.limit));
      return { total, all: 150, next: start + length < total ? 'cursor' : '',
        items: Array.from({ length }, (_,i) => row(start + i)) };
    };
    V.app.session.user.role = 'viewer';
    location.hash = '#discovery';
  })()`);
  const ready = n => page.wait(`queries.length >= ${n} && document.querySelector('#discovery-rows:not([aria-busy])')`, 'query ' + n, 4000);
  await ready(1);
  assert.equal(await page.exists('#discovery-scope span'), false);
  await page.fill('#discovery-filter', 'old');
  await page.wait('!!window.finishOld', 'pending request', 3000);
  await page.fill('#discovery-filter', 'current');
  await ready(3);
  await page.eval('finishOld()');
  await page.idle();
  assert.equal(await page.text('#discovery-filter-count'), '50 of 80 matching, 150 in total');
  await page.click('#discovery-scope-unmanaged');
  await ready(4);
  await page.click('#discovery-add');
  await page.fill('#discovery-field', 'finding');
  await page.fill('#discovery-value', 'discovery_expired');
  await page.click('#discovery-apply');
  await ready(5);
  await page.click('#discovery-sort-name');
  await ready(6);
  await page.eval("document.querySelector('#discovery-filter-count').scrollIntoView()");
  await page.wait("document.querySelector('#discovery-more').textContent === 'Try again'", 'failed page', 4000);
  assert.match(await page.text('#discovery-filter-count'), /More rows could not be loaded/);
  await page.click('#discovery-columns');
  await page.click('.column-editor .primary');
  assert.match(await page.text('#discovery-filter-count'), /More rows could not be loaded/);
  await page.eval("document.querySelector('#discovery-filter-count').scrollIntoView()");
  await page.eval("Vernimp.app.mode = 'live'; Vernimp.app.reload()");
  await page.eval("Vernimp.app.mode = 'sample'");
  await page.idle();
  assert.match(await page.text('#discovery-filter-count'), /More rows could not be loaded/);
  assert.equal(await page.text('#discovery-more'), 'Try again');
  assert.equal(await page.eval('queries.length'), 8);
  await page.click('#discovery-more');
  await ready(9);
  assert.equal(await page.eval("document.querySelectorAll('#discovery-rows tbody tr').length"), 80);
  const initial = { sort: '-seen', limit: '50' }, current = { ...initial, q: 'current' };
  const scope = { ...current, match: 'unmanaged' }, filtered = { ...scope, finding: 'discovery_expired' };
  const ordered = { ...filtered, sort: 'name' }, more = { ...ordered, after: 'cursor' };
  assert.deepEqual(await page.eval('queries'), [initial, { ...initial, q: 'old' }, current, scope, filtered, ordered, more, ordered, more]);
  const list = await page.eval('location.hash');
  await page.eval("document.querySelector('[data-entry=s0]').focus()");
  await page.key('Enter', 13, '\r');
  await page.wait("document.querySelector('.entry-drawer .facts')", 'sighting', 3000);
  assert.equal(await page.exists('.entry-drawer .actions [data-action]'), false);
  await page.key('ArrowDown', 40);
  await page.wait("location.hash.endsWith('entry=s1')", 'next sighting', 3000);
  await page.eval("window.refreshed = true; Vernimp.app.mode = 'live'; Vernimp.app.reload()");
  await page.eval("Vernimp.app.mode = 'sample'");
  assert.match(await page.text('#modal-title'), /server1/);
  assert.match(await page.text('.entry-drawer .facts'), /New issuer/);
  assert.deepEqual(await page.eval('queries.slice(9)'), [{ ...ordered, limit: '100' }]);
  assert.deepEqual(await page.eval('lookups'), []);
  await page.eval('history.back()');
  await page.wait(`location.hash === ${JSON.stringify(list)} && !document.querySelector('#modal[open]')`, 'list restored', 3000);
  await page.eval("location.hash = '#discovery?q=other&entry=s79'");
  await page.wait("document.querySelector('#modal-title')?.textContent.includes('server79')", 'off-page sighting', 3000);
  assert.deepEqual(await page.eval('lookups'), ['s79']);
  assert.equal(await page.visible('.entry-nav'), false);
  await page.eval("location.hash = '#discovery?q=other&entry=s49'");
  await page.wait("document.querySelector('#modal-title')?.textContent.includes('server49')", 'last loaded row', 3000);
  const before = await page.eval('queries.length');
  await page.key('ArrowDown', 40);
  await page.wait("document.querySelector('#modal-title')?.textContent.includes('server50')", 'next server page', 3000);
  assert.equal(await page.eval('queries.length'), before + 1);
  assert.deepEqual(await page.eval('lookups'), ['s79']);
  await page.key('Escape', 27);
  await page.fill('#discovery-filter', 'absent');
  await page.wait("document.querySelector('#discovery-rows .empty')", 'empty results', 3000);
  assert.equal(await page.text('#discovery-filter-count'), '0 matching, 150 in total');
  assert.deepEqual(page.problems, []);
});

test('Discovery rereads a moving result once and offers refresh if the count still disagrees', async t => {
  const page = await detailPage(t);
  await page.eval(`(() => {
    const V = Vernimp, demo = V.api.call;
    window.pages = [];
    V.api.call = async (method, opts) => {
      const row = i => ({ id:'s'+i, host:'host'+i, sourceId:'network_scan', names:['host'+i], findings:[],
        lastSeen:'2026-01-01T00:00:00Z', match:{status:'unmanaged'} });
      if (method === 'discoverySighting') return row(opts.params.id.slice(1));
      if (method !== 'discoverySightings') return demo(method, opts);
      const { limit, after, q } = opts.query;
      pages.push(after || limit);
      const first = limit === '50' && !after;
      const ids = Array.from({length:80}, (_,i) => i);
      if (q === 'moving') ids.push(ids.shift());
      else if (q === 'changing' && !window.stable) ids.pop();
      const part = first ? Array.from({length:50}, (_,i) => i) : after ? ids.slice(q === 'moving' ? 49 : 50) : ids;
      return { next:first ? 'cursor' : '', total:80, all:80, items:part.map(row) };
    };
    location.hash = '#discovery?q=moving';
  })()`);
  const ids = "[...document.querySelectorAll('#discovery-rows [data-entry]')].map(e=>e.dataset.entry)";
  for (const q of ['moving', 'changing']) {
    if (q === 'changing') await page.eval("scrollTo(0,0); pages=[]; location.hash='#discovery?q=changing'");
    await page.wait(ids + '.length === 50', 'first page', 5000);
    const top = await page.eval("document.querySelector('[data-entry=s47]').focus(); document.querySelector('#discovery-filter-count').scrollIntoView(); scrollY");
    await page.wait("pages.length >= 3 && !document.querySelector('#discovery-rows[aria-busy]')", 'reread', 5000);
    await page.idle();
    assert.deepEqual(await page.eval('pages'), ['50', 'cursor', '100']);
    assert.equal(await page.eval('document.activeElement.dataset.entry'), 's47');
    assert.equal(await page.eval('scrollY'), top);
    const shown = await page.eval(ids);
    assert.equal(new Set(shown).size, shown.length);
    if (q === 'moving') {
      assert.equal(shown.length, 80);
      assert.equal(shown.at(-1), 's0');
    } else {
      assert.equal(shown.length, 79);
      assert.match(await page.text('#discovery-filter-count'), /79 shown/);
      assert.equal(await page.text('#discovery-more'), 'Refresh');
      await page.eval('window.stable=true');
      await page.click('#discovery-more');
      await page.wait(ids + '.length === 80', 'stable results', 3000);
      assert.deepEqual(await page.eval('pages'), ['50', 'cursor', '100', '100']);
    }
  }
  // Next follows the order after the reread, not the place the open entry had before.
  await page.eval("scrollTo(0,0); pages=[]; location.hash='#discovery?q=moving&entry=s49'");
  await page.wait("document.querySelector('.entry-drawer .facts') && document.querySelector('.entry-nav')?.innerText.includes('50 of 80')", 'last loaded entry', 5000);
  assert.deepEqual(await page.eval('pages'), ['50']);
  await page.key('ArrowDown', 40);
  await page.wait("!location.hash.includes('entry=s49')", 'next entry', 5000);
  assert.match(await page.eval('location.hash'), /entry=s50$/);
  assert.deepEqual(await page.eval('pages'), ['50', 'cursor', '100']);
  assert.deepEqual(page.problems, []);
});
