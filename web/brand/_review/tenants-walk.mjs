// Walks Settings, Tenants in a real headless browser against tenants-server.mjs: the list with 1, 3 and 40 tenants,
// switching, suspending, undoing, reactivating, deleting, restoring and creating, and what a lost answer shows.
//   node web/brand/_review/tenants-walk.mjs <screenshot folder>
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { launch } from './browser.mjs';
import { tenantServer } from './tenants-server.mjs';

const shots = resolve(process.argv[2] || join(tmpdir(), 'vernimp-tenants-walk'));
mkdirSync(shots, { recursive: true });
const profileRoot = mkdtempSync(join(tmpdir(), 'vernimp-tenants-'));
const only = process.argv[3];
process.env.VERNIMP_LOCAL_QA_FAST = '1'; // wait for the page itself, not for a fixed time
const browser = await launch({ spki: 'unused', shots, profileRoot });
let failed = 0;

async function shot(page, name) {
  const { data } = await page.cdp('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(shots, `${name}.png`), Buffer.from(data, 'base64'));
}
/** One view in every size and appearance that has to work. Nothing may be cut off sideways. */
async function views(page, name, sizes = [[390, 844], [1280, 900], [1920, 1080]]) {
  for (const [width, height] of sizes)
    for (const scheme of ['light', 'dark']) {
      await page.size(width, height);
      await page.scheme(scheme);
      const cut = await page.eval(`(() => { const d = document.querySelector('#modal[open]'); const r = [];
        if (document.documentElement.scrollWidth > innerWidth) r.push('page ' + document.documentElement.scrollWidth);
        if (d && d.scrollWidth > d.clientWidth + 1) r.push('dialog ' + d.scrollWidth + '/' + d.clientWidth);
        for (const t of d ? [] : document.querySelectorAll('main .table-wrap')) {
          const last = t.querySelector('tbody tr td:last-child')?.getBoundingClientRect(), frame = t.getBoundingClientRect();
          if (last && last.right > frame.right + 1) r.push('actions ' + Math.round(last.right) + '/' + Math.round(frame.right));
        }
        for (const e of (d || document.querySelector('main')).querySelectorAll('button, td, h1, h2, p, label')) { const b = e.getBoundingClientRect(); if (b.width && !e.closest('[popover], thead') && (b.right > innerWidth + 1 || b.left < -1)) r.push(e.textContent.trim().slice(0, 40)); }
        return r.join('; '); })()`);
      assert.equal(cut, '', `${name} at ${width} ${scheme} is cut off`);
      await shot(page, `${name}-${width}-${scheme}`);
    }
  await page.size(1280, 900);
  await page.scheme('light');
}
const walks = [];
const add = (...args) => { if (!only || args[0].includes(only)) walks.push(args); };
async function walk(name, count, run) {
  const began = performance.now();
  const say = (word, more = '') => console.log(`${word}  ${name} (${((performance.now() - began) / 1000).toFixed(1)} s)${more}`);
  const server = await tenantServer(count);
  server.state.url = server.url;
  const page = await browser.newPage({ width: 1280, height: 900, scheme: 'light', newWindow: true });
  const open = async (hash = '#settings/tenants') => {
    await page.goto(`${server.url}/${hash}`);
    await page.wait(`document.querySelector('.tenant-registry table')`, 'the list of tenants');
  };
  const menu = async (tenant, item) => {
    await page.eval(`(() => { const row = [...document.querySelectorAll('.tenant-registry tbody tr')].find((r) => r.querySelector('strong').textContent === ${JSON.stringify(tenant)});
      [...row.querySelectorAll('[popover] button')].find((b) => b.textContent.trim() === ${JSON.stringify(item)}).click(); })()`);
    await page.wait(`!document.querySelector('#modal').innerText.includes('Reading what')`, 'the contents of the tenant');
    await page.settle();
  };
  const row = (tenant) => page.eval(`[...document.querySelectorAll('.tenant-registry tbody tr')].find((r) => r.querySelector('strong').textContent === ${JSON.stringify(tenant)})?.innerText.replace(/\\s+/g, ' ') || ''`);
  const until = (tenant, words) => page.wait(`[...document.querySelectorAll('.tenant-registry tbody tr')].find((r) => r.querySelector('strong').textContent === ${JSON.stringify(tenant)})?.innerText.includes(${JSON.stringify(words)})`, `${tenant}: ${words}`, 15000);
  const press = (tenant, label) => page.eval(`document.querySelector(${JSON.stringify(`button[aria-label="${label} ${tenant}"]`)}).click()`);
  try {
    await run({ page, server: server.state, open, menu, row, until, press });
    const problems = page.problems.filter((p) => !/404|409|403|Failed to load/.test(p));
    assert.deepEqual(problems, [], 'the browser reported problems');
    say('ok  ');
  } catch (error) {
    failed++;
    say('FAIL', `: ${error.message}`);
    await shot(page, `failed-${name.replace(/\W+/g, '-')}`).catch(() => {});
  } finally {
    server.stop();
    await page.close?.();
  }
}
const dialogText = (page) => page.eval(`document.querySelector('#modal').innerText.replace(/\\s+/g, ' ')`);
/** A switch loads the page anew, which can end the wait of the key or click that started it. The next wait is the check. */
const leaving = (action) => action.catch((error) => { if (!/navigated/.test(error.message)) throw error; });
const isOpen = (page) => page.eval(`document.querySelector('#modal').open`);

try {
  add('one tenant', 1, async ({ page, open }) => {
    await open();
    await views(page, 'one');
    assert.match(await page.text('main'), /1 active tenant/);
  });
  add('three tenants', 3, async ({ page, open }) => {
    await open();
    await views(page, 'three');
  });
  add('forty tenants', 40, async ({ page, open, row }) => {
    await open();
    await views(page, 'forty', [[390, 844], [768, 1024], [1024, 900], [1120, 900], [1280, 900], [1440, 900], [1920, 1080]]);
    assert.match(await row('Aldermoor Logistics'), /1 expired, 3 due/);
    await page.clickText('8 need attention');
    await page.wait(`document.querySelectorAll('.tenant-registry .inventory-rows tbody tr').length < 10`, 'the filtered list');
    await shot(page, 'forty-attention-1280-light');
    assert.equal(await page.eval(`/ten_[0-9a-f]/.test(document.querySelector('main').innerText)`), false, 'the list shows a tenant ID');
  });
  add('limits', 500, async ({ page, open, server }) => {
    await open();
    await page.wait(`document.body.innerText.includes('500 tenants')`, 'the summary');
    await shot(page, 'five-hundred-1280-light');
    const typed = await page.eval(`(() => { const e = document.querySelector('.tenant-registry input[type=search]'); const t = performance.now(); e.value = 'customer 49'; e.dispatchEvent(new Event('input', { bubbles: true })); return new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(() => r(performance.now() - t)))); })()`);
    console.log(`      a search in 500 tenants takes ${Math.round(typed)} ms`);
    const long = 'Inverdale Fishing Cooperative and Harbour Authority of the Northern Islands';
    await page.click('#tenant-context button');
    await page.fill('#tenant-query', 'harbour');
    await leaving(page.key('Enter', 13, '\r'));
    await page.wait(`document.title.includes('Harbour')`, 'the switch');
    await open();
    await views(page, 'long-name', [[390, 844], [640, 450], [1280, 900]]);
    assert.ok((await page.text('#tenant-context')).includes(long));
    server.fail = 'tenants';
    await page.goto('about:blank');
    await page.goto((await server.url) + '/#settings/tenants');
    await page.wait(`document.body.innerText.includes('Try again')`, 'the error');
    await views(page, 'error', [[390, 844], [1280, 900]]);
  });
  add('switching', 40, async ({ page, open, server }) => {
    await open();
    await page.click('#tenant-context button');
    await page.wait(`document.querySelector('#modal').open`, 'the switcher');
    await views(page, 'switch');
    await page.fill('#tenant-query', 'silver');
    await page.settle();
    assert.equal(await page.eval(`[...document.querySelectorAll('.tenant-options button')].filter((b) => b.getClientRects().length).length`), 1);
    await shot(page, 'switch-search-1280-light');
    await leaving(page.key('Enter', 13, '\r'));
    await page.wait(`document.querySelector('#tenant-context').innerText.includes('Silverdale Care')`, 'the new tenant in the header');
    assert.equal(server.sent.filter((s) => s.name === 'session/switch').length, 1);
    assert.match(await page.eval('document.title'), /Silverdale Care/);
  });
  add('suspension', 40, async ({ page, open, menu, row, until, press, server }) => {
    await open();
    await menu('Eastvale Schools', 'Suspend tenant');
    await views(page, 'suspend');
    await page.clickText('Suspend tenant', '#modal');
    await until('Eastvale Schools', 'Suspending');
    await page.eval(`document.querySelector('button[aria-label="Undo Eastvale Schools"]').scrollIntoView({ block: 'center' })`);
    await shot(page, 'suspending-1280-light');
    await press('Eastvale Schools', 'Undo');
    await until('Eastvale Schools', 'Active');
    await menu('Eastvale Schools', 'Suspend tenant');
    await page.clickText('Suspend tenant', '#modal');
    await until('Eastvale Schools', 'Suspended');
    assert.match(await row('Eastvale Schools'), /Since/);
    await press('Birchwood Clinic', 'Reactivate');
    await page.wait(`document.querySelector('#tenant-result')`, 'the result of the reactivation');
    assert.match(await page.text('#tenant-result'), /2 certificates have expired and 3 are due/);
    await page.wait(`[...document.querySelectorAll('#tenant-result button')].some((b) => b.textContent.includes('Show its certificates'))`, 'the next step');
    await page.eval('scrollTo(0, 0)');
    await views(page, 'reactivated');
    assert.equal(server.sent.filter((s) => s.name === 'tenants/state').length, 4);
  });
  add('lost answer', 40, async ({ page, open, menu, until, server }) => {
    await open();
    server.lose = 'tenants/state';
    await menu('Eastvale Schools', 'Suspend tenant');
    await page.clickText('Suspend tenant', '#modal');
    await until('Eastvale Schools', 'Suspending');
    assert.match(await page.eval('document.body.innerText'), /outcome is unknown/);
    await shot(page, 'lost-answer-1280-light');
    assert.equal(server.sent.length, 1, 'the change was sent again');
  });
  add('own tenant', 3, async ({ page, open, menu }) => {
    await open('#settings/tenants');
    await page.click('#tenant-context button');
    await leaving(page.clickText('Aldermoor Logistics', '#modal'));
    await page.wait(`document.querySelector('#tenant-context').innerText.includes('Aldermoor')`, 'the new tenant');
    await open();
    await menu('Aldermoor Logistics', 'Suspend tenant');
    assert.match(await dialogText(page), /You are working in Aldermoor Logistics/);
    await shot(page, 'own-tenant-1280-light');
  });
  add('deletion', 40, async ({ page, open, menu, row, until, press }) => {
    await open();
    await menu('Eastvale Schools', 'Delete tenant');
    assert.match(await dialogText(page), /Suspend Eastvale Schools before you delete it/);
    await page.clickText('Cancel', '#modal');
    await menu('Birchwood Clinic', 'Delete tenant');
    await views(page, 'delete');
    await page.fill('#modal input[name="name"]', 'Birchwood');
    await page.fill('#modal input[type="password"]', 'review-password');
    await page.clickText('Delete tenant', '#modal');
    assert.equal(await isOpen(page), true, 'a wrong name was accepted');
    await shot(page, 'delete-wrong-name-1280-light');
    await page.fill('#modal input[name="name"]', 'Birchwood Clinic');
    await page.fill('#modal input[type="password"]', 'wrong');
    await page.clickText('Delete tenant', '#modal');
    await page.wait(`document.querySelector('#modal').innerText.includes('The password is wrong')`, 'the refusal');
    await shot(page, 'delete-wrong-password-1280-light');
    await page.fill('#modal input[type="password"]', 'review-password');
    await page.clickText('Delete tenant', '#modal');
    await until('Birchwood Clinic', 'Will be erased on');
    await press('Birchwood Clinic', 'Restore');
    await until('Birchwood Clinic', 'Suspended');
    await page.eval(`document.querySelector('[data-detail="deleted-tenants"]').open = true; document.querySelector('[data-detail="deleted-tenants"]').scrollIntoView()`);
    await page.settle();
    await views(page, 'deleted-list');
    assert.match(await page.text('[data-detail="deleted-tenants"]'), /Oldbridge Catering/);
  });
  add('dialogs', 40, async ({ page, open, menu, until }) => {
    await open();
    for (const [item, file] of [['Details', 'details'], ['Rename', 'rename'], ['Private networks', 'networks'], ['Backup retention', 'retention']]) {
      await menu('Aldermoor Logistics', item);
      await page.wait(`document.querySelector('#modal').open`, item);
      await views(page, file);
      await page.key('Escape', 27);
      assert.equal(await isOpen(page), false, `${item} does not close with Escape`);
    }
    await menu('Aldermoor Logistics', 'Rename');
    await page.fill('#modal input', 'Aldermoor Freight');
    await page.clickText('Rename tenant', '#modal');
    await until('Aldermoor Freight', 'Active');
    await page.eval(`document.querySelector('[data-action="tenant-wait"]').click()`);
    await page.settle();
    await views(page, 'waiting-time');
  });
  add('creation', 3, async ({ page, open, until }) => {
    await open();
    await page.clickText('Create tenant');
    await views(page, 'create');
    await page.fill('#create-name', 'Aldermoor Logistics');
    await page.clickText('Create tenant', '#modal');
    await page.wait(`document.querySelector('#modal [role=alert]').innerText.includes('exists already')`, 'the refusal of a used name');
    await page.fill('#create-name', 'Osprey Marine');
    await page.clickText('Create tenant', '#modal');
    await until('Osprey Marine', 'Active');
    await page.wait(`[...document.querySelectorAll('#tenant-result button')].length`, 'the next step');
    await page.eval('scrollTo(0, 0)');
    await views(page, 'created');
  });
  add('people', 3, async ({ page, open }) => {
    await open();
    await page.goto((await page.eval('location.origin')) + '/#settings/users');
    await page.wait(`document.body.innerText.includes('Platform administrators')`, 'the platform administrators of a tenant');
    await page.eval(`document.querySelector('[aria-labelledby="panel-platform-administrators"]').scrollIntoView({ block: 'center' })`);
    await views(page, 'users');
  });
  // Every walk has its own server and window, so four can run side by side.
  await Promise.all(Array.from({ length: 4 }, async () => { for (let next; (next = walks.shift());) await walk(...next); }));
} finally {
  await browser.close();
  // Edge can hold its profile for a moment after it has ended.
  try { rmSync(profileRoot, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }); } catch { console.log(`left ${profileRoot}`); }
}
process.exitCode = failed ? 1 : 0;
