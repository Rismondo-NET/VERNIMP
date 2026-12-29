// Settings, Tenants and the switcher in a real headless browser against an invented installation (tenants-server.mjs).
// What must hold: a change is sent once and never repeated, an unknown outcome is not called a success, a stale list
// cannot write, and nothing irreversible happens without the typed name and a fresh confirmation.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { launch } from './browser.mjs';
import { tenantServer } from './tenants-server.mjs';

const dir = mkdtempSync(join(tmpdir(), 'vernimp-tenant-registry-'));
let browser;
before(async () => { browser = await launch({ spki: 'unused', shots: dir, profileRoot: dir }); });
after(async () => {
  await browser?.close();
  try { rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }); } catch { /* Edge still holds it */ }
});

/** One page on the list of `count` tenants, in its own window. */
const on = (name, count, run) => test(name, async () => {
  const { url, state, stop } = await tenantServer(count);
  const page = await browser.newPage({ width: 1440, height: 1000, scheme: 'light', newWindow: true });
  const q = JSON.stringify;
  const row = `(name) => [...document.querySelectorAll('.tenant-registry tbody tr')].find((r) => r.querySelector('strong')?.textContent === name)`;
  const t = {
    page, server: state,
    posts: (path) => state.sent.filter((s) => !path || s.name === path),
    tenant: (name) => state.tenants.find((x) => x.name === name),
    row: (name) => page.eval(`(${row})(${q(name)})?.innerText.replace(/\\s+/g, ' ') || ''`),
    until: (name, words) => page.wait(`(${row})(${q(name)})?.innerText.includes(${q(words)})`, `${name}: ${words}`, 12000),
    items: (name) => page.eval(`[...(${row})(${q(name)}).querySelectorAll('button')].map((b) => b.textContent.trim() || b.getAttribute('aria-label').replace(${q(name)}, 'NAME'))`),
    menu: async (name, item) => {
      await page.eval(`[...(${row})(${q(name)}).querySelectorAll('button')].find((b) => b.textContent.trim() === ${q(item)}).click()`);
      await page.wait(`!document.querySelector('#modal').innerText.includes('Reading what')`, 'the contents of the tenant', 8000);
    },
    dialog: () => page.eval(`document.querySelector('#modal').open ? document.querySelector('#modal').innerText.replace(/\\s+/g, ' ') : ''`),
    dialogSays: (words) => page.wait(`document.querySelector('#modal').open && document.querySelector('#modal').innerText.replace(/\\s+/g, ' ').includes(${q(words)})`, `the dialog: ${words}`, 8000),
    submit: (label) => page.clickText(label, '#modal'),
    // A click that does not wait for the answer, for what must hold until it comes.
    press: (label) => page.eval(`[...document.querySelectorAll('#modal button')].find((b) => b.textContent.trim() === ${q(label)}).click()`),
    says: (words) => page.wait(`document.body.innerText.includes(${q(words)})`, words, 8000),
    closed: () => page.wait(`!document.querySelector('#modal').open`, 'the dialog to close', 8000),
    open: async () => {
      await page.goto('about:blank'); // the same address again would keep the old document
      await page.goto(`${url}/#settings/tenants`);
      await page.wait(`document.querySelector('.tenant-registry')`, 'the list of tenants');
    },
  };
  try {
    await t.open();
    await run(t);
  } finally {
    stop();
  }
});

on('the list answers in one look and never shows an identifier', 40, async ({ page, row, says }) => {
  await says('40 tenants: 37 active, 1 closed, 1 suspended and 1 being deleted. 8 need attention');
  assert.match(await row('Aldermoor Logistics'), /Active tess\.holm, Directory administrators \d+ 1 expired, 3 due in 19 days .* 2 \d+ MB 6 h ago/);
  assert.match(await row('Fenwick Print'), /None .*None yet/);
  assert.match(await row('Calder & Finch'), /Closed Its database could not be verified\. .*— — —/);
  assert.match(await row('Dunmore Foods'), /Being deleted Will be erased on/);
  assert.equal(await page.eval(`/ten_[0-9a-f]/.test(document.body.innerText)`), false);
  await page.fill('.tenant-registry input[type=search]', 'harbour');
  await page.wait(`document.querySelector('.tenant-registry .inventory-rows').querySelectorAll('tbody tr').length === 1`, 'the search', 5000);
  assert.match(await row('Inverdale Fishing Cooperative and Harbour Authority of the Northern Islands'), /Active/);
});

on('every column fits from the narrowest table to the full page', 40, async ({ page }) => {
  for (const width of [1081, 1099, 1100, 1120, 1139, 1140, 1280, 1339, 1340, 1400, 1440, 1480, 1499, 1500]) {
    await page.size(width, 900);
    assert.equal(await page.eval(`(() => { const box = document.querySelector('.tenant-registry .table-wrap'); return box.scrollWidth - box.clientWidth; })()`), 0, width + ' px');
  }
});

on('each state offers only what is possible in it', 40, async ({ items }) => {
  assert.deepEqual(await items('Hallam Managed Services'), ['More actions for NAME', 'Details', 'Rename', 'Backup retention']);
  assert.deepEqual(await items('Aldermoor Logistics'), ['Open', 'More actions for NAME', 'Details', 'Rename', 'Private networks', 'Backup retention', 'Suspend tenant', 'Delete tenant']);
  assert.deepEqual(await items('Birchwood Clinic'), ['Reactivate', 'More actions for NAME', 'Details', 'Rename', 'Private networks', 'Backup retention', 'Delete tenant']);
  assert.deepEqual(await items('Dunmore Foods'), ['Restore', 'More actions for NAME', 'Details', 'Backup retention']);
});

on('a suspension says what it stops, shows its progress and can be undone until it is done', 40, async (t) => {
  await t.menu('Eastvale Schools', 'Suspend tenant');
  assert.match(await t.dialog(), /No certificate of Eastvale Schools is renewed until you reactivate it\. The next one expires on \d+ \w+ \d{4}\./);
  const lists = 'revocation lists are not published while it is suspended. Systems that check them can refuse certificates that are still valid.';
  assert.ok((await t.dialog()).includes(`Its ${lists}`));
  for (const [holds, words] of [[{ authorities: 0 }, ''], [null, `If it has issuing authorities, their ${lists}`]]) {
    await t.submit('Cancel');
    t.server.contents = holds;
    await t.menu('Eastvale Schools', 'Suspend tenant');
    assert.ok(words ? (await t.dialog()).includes(words) : !(await t.dialog()).includes('revocation'), words);
  }
  await t.submit('Suspend tenant');
  await t.until('Eastvale Schools', 'still running');
  assert.match(await t.row('Eastvale Schools'), /Suspending 1 request and 2 jobs still running\. VERNIMP cancels this work in/);
  await t.menu('Eastvale Schools', 'Undo');
  await t.until('Eastvale Schools', 'Active');
  await t.says('Eastvale Schools was not suspended. It works as before.');
  t.server.suspendFor = 100;
  await t.menu('Eastvale Schools', 'Suspend tenant');
  await t.submit('Suspend tenant');
  await t.until('Eastvale Schools', 'Suspended');
  assert.deepEqual(t.posts().map(({ body }) => [body.previousState, body.state]), [['active', 'suspended'], ['suspending', 'active'], ['active', 'suspended']]);
  assert.ok(t.posts().every(({ body }) => body.id === t.tenant('Eastvale Schools').id));
});

on('work that does not stop at once and a deletion without a date are called what they are', 40, async (t) => {
  t.server.suspendFor = 60e3;
  const change = (values) => { Object.assign(t.tenant('Eastvale Schools'), { open: false, began: Date.now(), ...values }); return t.open(); };
  await change({ change: { kind: 'suspending', endsAt: new Date(Date.now() - 1000).toISOString() } });
  assert.match(await t.row('Eastvale Schools'), /still running\. VERNIMP has cancelled this work and waits until it stops\./);
  await change({ state: 'deleting', change: { kind: 'deleting', endsAt: new Date(Date.now() - 1000).toISOString() } });
  assert.match(await t.row('Eastvale Schools'), /Being deleted Will be erased within the next hour .*Restore/);
  await change({ state: 'deleting', change: undefined });
  assert.match(await t.row('Eastvale Schools'), /It has no date, so it is never erased\. Restore it, then delete it again\./);
  await t.menu('Eastvale Schools', 'Restore');
  await t.until('Eastvale Schools', 'Suspended');
});

on('a reactivation says which certificates wait and leads to them', 40, async (t) => {
  await t.menu('Birchwood Clinic', 'Reactivate');
  await t.says('Birchwood Clinic is active again');
  await t.says('2 certificates have expired and 3 are due for renewal. Renewals start again now.');
  await t.page.wait(`document.querySelector('[data-action="tenant-certificates"]')`, 'the next step', 12000);
  await t.page.click('[data-action="tenant-certificates"]');
  await t.page.wait(`location.hash.startsWith('#certificates') && document.querySelector('#tenant-context').innerText.includes('Birchwood Clinic')`, 'its certificates', 8000);
  assert.equal(await t.page.eval('location.hash'), '#certificates?sort=expires');
});

on('a refused, lost or odd answer is never called a success and nothing is sent twice', 40, async (t) => {
  for (const [reply, words] of [['lost', 'The server did not answer, so the outcome is unknown'], [[200, { id: 'other', state: 'suspending' }], 'The server did not answer, so the outcome is unknown'], [[200, {}], 'The server did not answer, so the outcome is unknown']]) {
    await t.open();
    t.server.sent.length = 0;
    if (reply === 'lost') t.server.lose = 'tenants/state'; else t.server.refuse = { 'tenants/state': reply };
    await t.menu('Foxglove Travel', 'Suspend tenant');
    await t.submit('Suspend tenant');
    await t.closed();
    await t.says(words);
    assert.equal(t.posts('tenants/state').length, 1);
    assert.equal(await t.page.eval(`document.body.innerText.includes('Foxglove Travel is being suspended')`), false);
    t.server.refuse = null;
    delete t.tenant('Foxglove Travel').change;
    Object.assign(t.tenant('Foxglove Travel'), { state: 'active', open: true });
  }
  // A refusal keeps the dialog with the reason; the person decides.
  await t.open();
  t.server.sent.length = 0;
  t.server.refuse = { 'tenants/state': [409, { error: 'The state of this tenant changed in the meantime. Look at the list again.' }] };
  await t.menu('Foxglove Travel', 'Suspend tenant');
  await t.submit('Suspend tenant');
  await t.dialogSays('changed in the meantime');
  assert.equal(t.posts('tenants/state').length, 1);
});

on('a double click sends one change', 40, async (t) => {
  t.server.slow = 300;
  await t.page.eval(`(() => { const b = document.querySelector('button[aria-label="Reactivate Birchwood Clinic"]'); b.click(); b.click(); })()`);
  await t.says('Birchwood Clinic is active again');
  assert.equal(t.posts('tenants/state').length, 1);
});

on('deleting needs a suspended tenant, its exact name and the own password, and can be taken back', 40, async (t) => {
  await t.menu('Aldermoor Logistics', 'Delete tenant');
  assert.match(await t.dialog(), /Suspend Aldermoor Logistics before you delete it .*Nothing is deleted yet/);
  await t.submit('Cancel');
  await t.menu('Birchwood Clinic', 'Delete tenant');
  await t.dialogSays('48 certificates with their private keys, 12 hosts, 21 systems, 4 connections, 1 issuing authority and 2 enrollment profiles');
  const text = await t.dialog();
  for (const words of ['You can restore Birchwood Clinic until', 'Remove the agents from its 12 hosts first. Afterwards this server no longer answers them, and those that still run keep trusting the old root.', 'None is revoked', 'Nothing is removed from computers and devices', 'The devices stay reserved', 'backup archives', 'Archives made for an update go with later updates', 'have not been published since the suspension'])
    assert.ok(text.includes(words), words);
  const fill = async (name, password) => {
    await t.page.fill('#modal input[name="name"]', name);
    await t.page.fill('#modal input[type="password"]', password);
    await t.submit('Delete tenant');
  };
  await fill('birchwood clinic', 'review-password');
  await t.dialogSays('Type the name exactly: Birchwood Clinic');
  assert.equal(t.posts().length, 0);
  await fill('Birchwood Clinic', 'wrong');
  await t.dialogSays('The password is wrong');
  assert.equal(await t.page.eval(`document.querySelector('#modal input[type="password"]').value`), '');
  await fill('Birchwood Clinic', 'review-password');
  await t.until('Birchwood Clinic', 'Being deleted');
  assert.deepEqual(t.posts('tenants/delete').map(({ body }) => Object.keys(body).sort()), [['id', 'name', 'ownPassword'], ['id', 'name', 'ownPassword']]);
  await t.menu('Birchwood Clinic', 'Restore');
  await t.until('Birchwood Clinic', 'Suspended');
  await t.says('Birchwood Clinic is restored. It stays suspended until you reactivate it.');
  assert.equal(await t.page.eval(`document.documentElement.outerHTML.includes('review-password')`), false);
});

on('the tenant a person works in is left first', 3, async (t) => {
  await t.menu('Aldermoor Logistics', 'Open');
  await t.page.wait(`document.querySelector('#tenant-context').innerText.includes('Aldermoor Logistics')`, 'the switch', 8000);
  await t.open();
  t.server.sent.length = 0;
  for (const [item, verb] of [['Suspend tenant', 'suspend'], ['Delete tenant', 'delete']]) {
    await t.menu('Aldermoor Logistics', item);
    assert.match(await t.dialog(), new RegExp(`You are working in Aldermoor Logistics .*Then ${verb} Aldermoor Logistics`));
    await t.submit('Cancel');
  }
  assert.equal(t.posts().length, 0);
});

on('a dialog over a list that changed, or in a session that changed, cannot write', 40, async (t) => {
  for (const change of [`V.current.data = { ...V.current.data, tenants: [] }`, `V.app.session.platformAdmin = false`, `V.app.session = { ...V.app.session }`]) {
    await t.open();
    await t.menu('Foxglove Travel', 'Suspend tenant');
    await t.page.eval(`(() => { const V = window.Vernimp; ${change}; })()`);
    await t.submit('Suspend tenant');
    await t.dialogSays('This list changed. Close the dialog and open it again.');
  }
  assert.equal(t.posts().length, 0);
});

on('a rename shows everywhere without a new sign-in', 3, async (t) => {
  await t.menu('Hallam Managed Services', 'Rename');
  await t.page.fill('#modal input', 'Aldermoor Logistics');
  await t.submit('Rename tenant');
  await t.dialogSays('name is in use');
  await t.page.fill('#modal input', 'Hallam Group');
  await t.submit('Rename tenant');
  await t.until('Hallam Group', 'Active');
  await t.page.wait(`document.querySelector('#tenant-context').innerText.includes('Hallam Group') && document.title.includes('Hallam Group')`, 'the new name in the header and the title', 8000);
  assert.deepEqual(t.posts('tenants/rename').at(-1).body, { id: 'main', previousName: 'Hallam Managed Services', name: 'Hallam Group' });
});

on('retention and the time to restore are saved with the value they replace', 3, async (t) => {
  await t.menu('Aldermoor Logistics', 'Backup retention');
  await t.page.fill('#modal input:not([type=radio])', '45');
  await t.submit('Save retention');
  await t.closed();
  assert.deepEqual(t.posts('tenants/retention')[0].body, { id: t.tenant('Aldermoor Logistics').id, previousDays: 30, days: 45 });
  await t.page.click('[data-action="tenant-wait"]');
  for (const wrong of ['0', '3651', '1.5']) {
    await t.page.fill('#modal input', wrong);
    await t.submit('Save time');
    assert.notEqual(await t.dialog(), '', wrong);
  }
  await t.page.fill('#modal input', '14');
  await t.submit('Save time');
  await t.says('A deleted tenant can be restored for 14 days.');
  assert.deepEqual(t.posts('tenants/deletion-wait').map(({ body }) => body), [{ previousDays: 30, days: 14 }]);
});

on('networks are reviewed with their effect and saved once with that revision', 3, async (t) => {
  t.server.refuse = { 'tenants/networks/review': [200, { revision: 'seen', stops: '2 connections', narrows: '', othersNarrow: '', unresolved: 1, othersUnresolved: 0, installation: 0, unchecked: false, removed: { networks: [], dnsServers: [] } }] };
  await t.menu('Aldermoor Logistics', 'Private networks');
  await t.page.fill('#modal [data-network-field="network"]', '10.77.0.0/24');
  await t.submit('Review networks');
  await t.dialogSays('Stops working in this tenant: 2 connections');
  assert.match(await t.dialog(), /1 saved name in this tenant gave no DNS answer.*10\.77\.0\.0\/24 · Production/);
  assert.equal(t.posts('tenants/networks').length, 0);
  await t.submit('Back');
  assert.equal(await t.page.eval(`document.querySelector('#modal [data-network-field="network"]').value`), '10.77.0.0/24');
  await t.submit('Review networks');
  await t.dialogSays('Stops working');
  await t.submit('Save networks');
  await t.closed();
  const [save, ...more] = t.posts('tenants/networks');
  assert.equal(more.length, 0);
  assert.deepEqual(save.body.networks, [{ network: '10.77.0.0/24', environment: 'production', connections: true }]);
  assert.equal(save.body.networksRevision ?? save.body.revision, 'seen');
});

const answered = async (t, n) => { while (t.server.answered < n) await new Promise((done) => setTimeout(done, 20)); await t.page.eval('new Promise((done) => setTimeout(done, 150))'); };
const network = (t) => t.page.eval(`document.querySelector('#modal [data-network-field="network"]')?.value`);

on('damaged networks are named and can be replaced, also with none', 3, async (t) => {
  const fault = 'The saved networks of this tenant are damaged. None is in force.';
  Object.assign(t.tenant('Aldermoor Logistics'), { networks: [], dnsServers: [], networksFault: fault });
  await t.open();
  assert.match(await t.row('Aldermoor Logistics'), /Private networks are damaged/);
  await t.menu('Aldermoor Logistics', 'Private networks');
  await t.dialogSays(fault);
  await t.submit('Review networks');
  await t.dialogSays('None. The tenant reaches public addresses only.');
  await t.submit('Save networks');
  await t.closed();
  assert.deepEqual(t.posts('tenants/networks').map(({ body }) => [body.networks, body.dnsServers]), [[[], []]]);
});

on('networks that somebody else changed meanwhile are shown next to the entries, and nothing is saved', 3, async (t) => {
  const words = 'The networks of this tenant changed after you opened them.';
  await t.menu('Aldermoor Logistics', 'Private networks');
  await t.page.fill('#modal [data-network-field="network"]', '10.77.0.0/24');
  Object.assign(t.tenant('Aldermoor Logistics'), { networks: [{ network: '10.88.0.0/24', environment: 'lab', connections: false }], assignmentRevision: 'later' });
  t.server.refuse = { 'tenants/networks/review': [409, { error: words, code: 'networks_changed' }] };
  await t.submit('Review networks');
  await t.dialogSays('Your entries');
  assert.match(await t.dialog(), /Assigned now 10\.88\.0\.0\/24 · Lab · Agents only Your entries/);
  assert.ok((await t.dialog()).includes(words));
  assert.equal(await network(t), '10.77.0.0/24');
  assert.deepEqual([t.posts('tenants/networks/review').length, t.posts('tenants/networks').length], [1, 0]);
  t.server.refuse = null;
  await t.submit('Review networks');
  await t.dialogSays('Assigned after saving');
  assert.equal(t.posts('tenants/networks/review').at(-1).body.assignmentRevision, 'later');
});

on('entries are locked while the server checks them and come back with a refusal', 3, async (t) => {
  await t.menu('Aldermoor Logistics', 'Private networks');
  await t.page.fill('#modal [data-network-field="network"]', '10.77.0.0/24');
  t.server.slow = 700;
  t.server.refuse = { 'tenants/networks/review': [409, { error: 'Another tenant has this network.' }] };
  const locked = () => t.page.eval(`[...document.querySelectorAll('#modal input, #modal select, #modal [type=submit], #modal [data-add-network], #modal [data-remove-network]')].map((e) => e.disabled)`);
  await t.press('Review networks');
  assert.ok((await locked()).every(Boolean));
  assert.equal(await t.page.eval(`document.querySelector('#modal .dialog-footer [data-action="cancel-editor"]').disabled`), false);
  await t.dialogSays('Another tenant has this network.');
  assert.ok((await locked()).every((off) => !off));
  assert.equal(await network(t), '10.77.0.0/24');
});

on('a lost or odd answer to a retention without a limit is not called saved', 3, async (t) => {
  const { id } = t.tenant('Birchwood Clinic');
  for (const [i, odd] of [null, { id, backupRetentionDays: 31 }].entries()) {
    t.tenant('Birchwood Clinic').backupRetentionDays = 0;
    await t.open();
    if (odd) t.server.refuse = { 'tenants/retention': [200, odd] }; else t.server.lose = 'tenants/retention';
    await t.menu('Birchwood Clinic', 'Backup retention');
    await t.page.click('#modal input[type=radio]:not(:checked)');
    await t.page.fill('#modal input:not([type=radio])', '45');
    await t.submit('Save retention');
    await t.says('The server did not answer, so the outcome is unknown. The list shows what is stored now.');
    assert.equal(t.posts('tenants/retention').length, i + 1);
    assert.deepEqual(t.posts('tenants/retention')[i].body, { id, previousDays: 0, days: 45 });
  }
});

on('a late answer changes nothing on another page, without the grant or over a newer list', 3, async (t) => {
  const says = () => t.page.eval(`document.body.innerText.includes('is now called')`);
  t.server.slow = 400;
  for (const [i, leave] of [`location.hash = '#settings/users'`, `window.Vernimp.app.session.platformAdmin = false`].entries()) {
    await t.open();
    await t.menu('Aldermoor Logistics', 'Rename');
    await t.page.fill('#modal input', `Osprey ${i}`);
    await t.press('Rename tenant');
    const reads = t.server.reads;
    await t.page.eval(`(() => { ${leave}; })()`);
    await answered(t, i + 1);
    assert.equal(await says(), false);
    assert.equal(t.server.reads, reads, 'the list was read again');
    t.server.tenants[1].name = 'Aldermoor Logistics';
  }
  t.server.slow = 0;
  await t.open();
  let release;
  t.server.hold = new Promise((done) => { release = done; });
  const reads = t.server.reads;
  await t.page.eval(`(() => { window.Vernimp.app.reload(); })()`);
  while (t.server.reads === reads) await new Promise((done) => setTimeout(done, 20));
  t.server.tenants[1].name = 'Osprey Marine';
  await t.page.eval(`(() => { window.Vernimp.app.reload(); })()`);
  await t.until('Osprey Marine', 'Active');
  release();
  await t.page.eval('new Promise((done) => setTimeout(done, 300))');
  assert.match(await t.row('Osprey Marine'), /Active/);
  assert.equal(await t.row('Aldermoor Logistics'), '');
});

on('a tenant is created with its first administrator, and a used name keeps the entries', 3, async (t) => {
  await t.page.clickText('Create tenant');
  assert.equal(await t.page.eval(`document.querySelector('#create-admin').value`), 'mara.lind');
  for (const [field, value, words] of [['#create-name', '-bad', 'letter or number'], ['#create-days', '1.5', 'whole number'], ['#create-admin', ' ', 'administrator account']]) {
    await t.page.fill('#create-name', 'Osprey Marine');
    await t.page.fill('#create-days', '60');
    await t.page.fill('#create-admin', 'mara.lind');
    await t.page.fill(field, value);
    await t.submit('Create tenant');
    assert.match(await t.page.eval(`document.querySelector('#modal [role=alert]').innerText`), new RegExp(words, 'i'));
  }
  assert.equal(t.posts().length, 0);
  await t.page.fill('#create-admin', 'mara.lind');
  await t.page.fill('#create-name', 'Birchwood Clinic');
  await t.submit('Create tenant');
  await t.dialogSays('The tenant was not created.');
  assert.equal(await t.page.eval(`document.querySelector('#create-days').value`), '60');
  await t.page.fill('#create-name', 'Osprey Marine');
  await t.submit('Create tenant');
  await t.says('Osprey Marine is created');
  await t.until('Osprey Marine', 'Active');
  assert.deepEqual(t.posts('tenants/create').at(-1).body, { name: 'Osprey Marine', adminUsername: 'mara.lind', backupRetentionDays: 60 });
  // An answer that got lost is not a tenant, and not a reason to send it again.
  t.server.lose = 'tenants/create';
  await t.page.clickText('Create tenant');
  await t.page.fill('#create-name', 'Heron Dairy');
  await t.submit('Create tenant');
  await t.says('it is unknown whether Heron Dairy was created');
  assert.equal(t.posts('tenants/create').filter(({ body }) => body.name === 'Heron Dairy').length, 1);
});

on('a creation counts only with its own answer', 3, async (t) => {
  for (const [i, answer] of [[200, { id: 'ten_x', name: 'Heron 0', state: 'active', backupRetentionDays: 90 }], [201, { id: 'ten_x', name: 'Other', state: 'active', backupRetentionDays: 90 }], [201, {}]].entries()) {
    await t.open();
    t.server.refuse = { 'tenants/create': answer };
    await t.page.clickText('Create tenant');
    await t.page.fill('#create-name', `Heron ${i}`);
    await t.submit('Create tenant');
    await t.says(`it is unknown whether Heron ${i} was created`);
    assert.equal(t.posts('tenants/create').length, i + 1);
  }
});

on('a change of the tenant in another tab ends this page and is not read back', 40, async (t) => {
  t.server.refuse = { 'tenants/state': [409, { code: 'tenant_changed' }] };
  await t.menu('Foxglove Travel', 'Suspend tenant');
  const before = t.server.reads;
  await t.submit('Suspend tenant');
  await t.page.wait(`document.querySelector('#shell').hidden`, 'the page to end', 8000);
  await t.says('The active tenant changed');
  assert.equal(t.server.reads, before);
  assert.equal(t.posts().length, 1);
});

on('the switcher finds a tenant by name and works with the keyboard alone', 40, async (t) => {
  await t.page.click('#tenant-context button');
  await t.page.fill('#tenant-query', 'nobody');
  await t.dialogSays('No tenant has this name.');
  await t.page.fill('#tenant-query', 'care sil');
  assert.deepEqual(await t.page.eval(`[...document.querySelectorAll('#tenant-options button')].map((b) => b.innerText.trim())`), ['Silverdale Care']);
  await t.page.fill('#tenant-query', '');
  assert.match(await t.page.eval(`document.querySelector('#tenant-options [aria-current]').innerText`), /Hallam Managed Services\s+You are here/);
  await t.page.key('ArrowDown', 40);
  assert.equal(await t.page.eval(`document.activeElement.innerText.trim()`), 'Aldermoor Logistics');
  // The switch loads the page anew, which can end the wait of the key press. The next wait is the check.
  await t.page.key('Enter', 13, '\r').catch((error) => { if (!/navigated/.test(error.message)) throw error; });
  await t.page.wait(`document.title.includes('Aldermoor Logistics')`, 'the switch', 8000);
  assert.deepEqual(t.posts().map(({ name, body }) => [name, body]), [['session/switch', { tenantId: t.tenant('Aldermoor Logistics').id }]]);
});

on('the people of a tenant see who enters it', 3, async (t) => {
  await t.page.eval(`location.hash = '#settings/users'`);
  await t.says('They are administrators in every active tenant, so also in this one.');
  assert.match(await t.page.eval(`document.querySelector('[aria-labelledby="panel-platform-administrators"]').innerText.replace(/\\s+/g, ' ')`), /mara\.lind .*joel\.voss/);
});

test('the stand-in answers with exactly the fields of the API', async () => {
  const api = readFileSync(new URL('../../../api/openapi.yaml', import.meta.url), 'utf8').replace(/\r/g, '');
  const operation = (path) => api.split(`\n  /api/v1/${path}:\n`)[1].split(/\n  \S/)[0];
  const fields = (text) => new Set([...text.matchAll(/^ +(\w+):/gm)].map(([, name]) => name));
  const { url, state, stop } = await tenantServer(40);
  try {
    const { tenants, ...rest } = await (await fetch(`${url}/api/v1/tenants`)).json();
    const known = fields(operation('tenants'));
    for (const name of [rest, ...tenants, ...tenants.map((t) => t.change || {})].flatMap(Object.keys)) assert.ok(known.has(name), `GET tenants has no ${name}`);
    const id = state.tenants[2].id, name = state.tenants[2].name;
    for (const [path, body] of [['delete', { id, name, ownPassword: 'review-password' }], ['deletion-wait', { days: 7 }], ['retention', { id, days: 7 }], ['rename', { id: 'main', previousName: 'Hallam Managed Services', name: 'Hallam' }],
      ['state', { id, previousState: 'deleting', state: 'suspended' }]]) {
      const response = await fetch(`${url}/api/v1/tenants/${path}`, { method: 'POST', body: JSON.stringify(body) });
      assert.equal(response.status, 200, path);
      const required = operation(`tenants/${path}`).split("'200':")[1].match(/required: \[(.*?)\]/)[1].split(', ');
      assert.deepEqual(Object.keys(await response.json()).sort(), required.sort(), path);
    }
  } finally {
    stop();
  }
});
