import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';

async function fits(page) {
  assert.equal(await page.eval('document.documentElement.scrollWidth <= innerWidth'), true);
}

// The console starts at 87.5% of the browser default.
const doubleText = (page) => page.eval("document.documentElement.style.fontSize = '175%'");

async function screens(page, name) {
  if (!process.env.VERNIMP_CHECK_SHOTS) return;
  for (const width of [390, 800, 1280]) {
    await page.size(width, 960);
    for (const theme of ['light', 'dark']) {
      await page.scheme(theme);
      await fits(page);
      await page.shot(`${name}-${width}-${theme}`);
    }
  }
}

function outcomes() {
  const values = new Set();
  for (const file of ['sshfiles/reader', 'sshfiles/sftp', 'discovery/ssh_jobs', 'discovery/ssh_hosts', 'discovery/monitor_address']) {
    const source = readFileSync(new URL(`../../../internal/${file}.go`, import.meta.url), 'utf8');
    for (const [, value] of source.matchAll(/(?:fail\(|Result\{(?:Outcome: )?|return (?:nil|0), |(?:invalid|ChecksOff|ChecksOnHold) = |outcome=)["']([a-z_]+)["']/g)) values.add(value);
  }
  assert.ok(values.size >= 22);
  return [...values];
}

/** One path for each file name ending that the server refuses. */
function refusedEndings() {
  const source = readFileSync(new URL('../../../internal/sshfiles/reader.go', import.meta.url), 'utf8');
  const endings = [...source.match(/suffix := range \[\]string\{([^}]*)\}/)[1].matchAll(/"([^"]+)"/g)].map(([, ending]) => '/etc/server' + ending);
  assert.ok(endings.length >= 10);
  return endings;
}

const list = '#discovery/ssh-hosts', endpoint = 'discovery/ssh-hosts';
const command = 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256';
const line = 'restrict,command="internal-sftp -R" ssh-ed25519 AAAAexample';
const pin = 'SHA256:' + 'A'.repeat(43), presented = 'SHA256:' + 'B'.repeat(42) + 'A';
const at = '2026-12-15T12:00:00Z';
const details = { name: 'Web <img src=x>', host: 'web.example.test', username: 'inventory', port: 22,
  paths: ['/etc/web/chain.pem', '/srv/<svg onload=alert(1)>.pem'], intervalSeconds: 3600, hostKey: pin, paused: true };
const host = { ...details, id: 'ssh_web', revision: 1, authorizedKey: line, files: details.paths.map((path) => ({ path, outcome: 'pending' })) };
const job = { kind: 'discovery_ssh', subjectId: host.id, id: 'job_1', state: 'running' };

test('SSH inventory shows public files, enforces roles and preserves a conflicting draft', () => runConsoleWalk('ssh-inventory', async ({ page, dev }) => {
  const session = { user: { id: 'u', role: 'admin', name: 'Administrator', source: 'local' }, version: 'test', serverTime: at };
  const get = { health: { status: 'ok', bootstrapRequired: false }, session, 'console/names': { names: [] }, 'setup-guide': { finished: true },
    updates: { hold: { active: false }, installedVersion: 'test' }, 'team-access': { teams: [] }, alerts: { alerts: [] }, jobs: { jobs: [] }, certificates: { certificates: [] },
    [endpoint]: { items: [] }, 'jobs/job_1': job, hosts: { hosts: [] }, consumers: { consumers: [] }, deployments: { deployments: [] },
    audit: { entries: ['create', 'replace'].map((action, seq) => ({ seq, at, outcome: 'ok', action: 'discovery.ssh.' + action, objectType: 'discovery_ssh_host' })) } };
  const path = (u) => new URL(u).pathname.slice('/api/v1/'.length);
  let reply, fail = false, runReply = { code: 202, body: job };
  await page.rules([
    { match: (u, m) => path(u) === endpoint + '/ssh_web/run' && m === 'POST', get fulfill() { return runReply; } },
    { match: (u, m) => path(u).startsWith(endpoint) && m !== 'GET', get fulfill() { return reply; } },
    ...[...Object.keys(get), 'discovery/sources', 'discovery/sightings/old'].map((key) => ({ match: (u, m) => m === 'GET' && path(u) === key,
      get fulfill() { return fail && key === endpoint ? { code: 500, body: { error: 'Inventory unavailable' } } : { body: get[key] }; } })),
    { match: (u, m) => m === 'GET' && new URL(u).pathname.startsWith('/api/v1/'), fulfill: { body: {} } },
  ]);
  const show = (h) => { get[endpoint].items = h ? [h] : []; };
  let visit = 0;
  const open = (hash, role = 'admin') => {
    session.user.role = role;
    return page.goto(dev.info.url + '/?fixture=ssh&n=' + ++visit + '&role=' + role + hash);
  };
  const wait = (text) => page.wait(`document.querySelector('#main').textContent.includes(${JSON.stringify(text)})`, text, 8000);
  const control = (name) => '[data-action="ssh-' + name + '"]';
  const click = (name) => page.click(control(name));
  const field = (name) => '#discovery-edit-' + name;
  const submit = () => page.click(field('submit'));
  const writes = () => page.requests.filter((r) => path(r.url).startsWith(endpoint) && r.method !== 'GET').map((r) => ({
    url: new URL(r.url).pathname + new URL(r.url).search, method: r.method, key: new Headers(r.headers).get('Idempotency-Key'),
    body: r.body && JSON.parse(r.body),
  }));
  const current = list + '/' + host.id;
  fail = true;
  await open(list);
  await page.wait("!!document.querySelector('#main [data-action=reload-view]')", 'retry on load failure', 8000);
  fail = false;
  await page.click('#main [data-action=reload-view]');
  await wait('No SSH hosts yet');
  await page.eval(`document.querySelector('${control('edit')}').focus()`);
  await page.key('Enter', 13, '\r');
  await page.wait("document.activeElement.id === 'discovery-edit-name'", 'first field focused');
  assert.ok((await page.text('#modal')).includes(command));
  await page.key('Escape', 27);
  await page.wait(`document.activeElement.matches('${control('edit')}')`, 'keyboard focus returned');
  await click('edit');
  for (const [k, v] of Object.entries(details)) if (k !== 'paused') await page.fill(field(k), Array.isArray(v) ? v.join('\n') : String(v));
  await submit();
  assert.equal(writes().length, 0);
  assert.match(await page.text('#modal'), /Check the key on the host/);
  assert.match(await page.text('#modal'), /ECDSA or RSA.*Copy only the part that starts with SHA256:/);
  for (const [k, v] of [['host', 'new.example.test'], ['port', '2222'], ['hostKey', presented]]) {
    await page.check(field('confirmed'));
    await page.fill(field(k), v);
    assert.equal(await page.eval("document.querySelector('#discovery-edit-confirmed').checked"), false, k);
    await page.fill(field(k), String(details[k]));
  }
  for (const [k, vals] of Object.entries({ name: ['ü'.repeat(41)], username: ['u'.repeat(129)], host: ['host:22', 'root@web', '[::1]', 'fe80::1%eth0'],
    hostKey: [pin.slice(0, -1) + 'B', 'garbage AAAA'], intervalSeconds: ['1', '59', '2592001'] })) {
    for (const v of vals) {
      await page.fill(field(k), v);
      await page.check(field('confirmed'));
      await submit();
      assert.ok(await page.text(field(k + '-error')), k);
      assert.equal(writes().length, 0);
    }
    await page.fill(field(k), String(details[k]));
  }
  await page.check(field('confirmed'));
  for (const bad of ['/', '/a/*.pem', '/a//b', '/a/', '/a/../b', '/etc/key.pem', ...refusedEndings(), '/privkey.pem', '/etc/id_card/x', '/proc/x', '/' + 'ü'.repeat(224)]) {
    await page.fill(field('paths'), '/ok.pem\n' + bad);
    await submit();
    assert.ok((await page.text(field('paths-error'))).includes('Path 2 (' + bad + '):'), bad);
    assert.equal(writes().length, 0);
  }
  for (const paths of ['relative.pem', '/a\n/a', Array.from({ length: 33 }, (_, i) => '/' + i).join('\n')]) {
    await page.fill(field('paths'), paths);
    await submit();
    assert.equal(writes().length, 0);
  }
  await page.fill(field('paths'), details.paths.join('\n'));
  show(host);
  reply = { code: 201, body: host };
  await submit();
  await wait('Activate and check now');
  if (process.env.VERNIMP_CHECK_SHOTS) await page.shot('ssh-login-key');
  assert.deepEqual(writes()[0].body, details);
  assert.equal(await page.eval("document.querySelector('#main [data-action=copy-value]').dataset.value"), line);
  assert.equal(await page.exists('#main img[src=x], #main svg[onload]'), false);
  let saved = { ...host, paused: false, revision: 2, lastJob: job.id, lastJobState: 'running' };
  show(saved);
  // The update and run are separate writes. The run response identifies the job to follow.
  reply = { body: saved };
  await page.eval("const activate = document.querySelector('[data-action=ssh-activate]'); activate.click(); activate.click()");

  await wait('Check in progress');
  assert.equal(writes().length, 3);
  const [, update, run] = writes();
  assert.deepEqual(update.body, { ...details, paused: false, revision: 1 });
  assert.equal(update.method, 'PUT');
  assert.equal(run.url, '/api/v1/' + endpoint + '/ssh_web/run');
  assert.ok(run.key);
  job.state = 'succeeded';
  saved = { ...saved, lastJob: job.id, lastJobState: 'succeeded', presented, files: [{ path: details.paths[0], outcome: 'host_key_changed', stale: true, sightingId: 'old', lastSuccess: at, checked: at }] };
  show(saved);
  await page.eval('Vernimp.app.reload()');
  await wait('Sign-in stopped');
  if (process.env.VERNIMP_CHECK_SHOTS) await page.shot('ssh-key-changed');
  const main = await page.text('#main');
  for (const word of [pin, presented, command, 'Last known certificate']) assert.ok(main.includes(word), word);
  assert.doesNotMatch(main, /Trust this|Accept key/);
  const fingerprints = async () => assert.deepEqual(await page.eval(`[...document.querySelectorAll('#main [role=alert] dt')].map(e => [e.textContent,e.nextElementSibling.textContent.trim()])`),
    [['Saved fingerprint', pin], ['Presented fingerprint', presented]]);
  await fingerprints();
  assert.match(main, /ECDSA or RSA/);
  const refresh = async (h) => { show(h); await page.eval('Vernimp.app.reload()'); };
  await refresh({ ...saved, presented: '' });
  assert.match(await page.text('#main [role=alert]'), /Not recorded/);
  await refresh({ ...saved, files: [{ ...saved.files[0], outcome: 'unavailable' }] });
  await fingerprints();
  await refresh({ ...saved, paused: true, files: host.files });
  await fingerprints();
  assert.match(await page.text('#main'), /Verify the host key.*before activating.*Activate and check now/);
  await screens(page, 'paused');
  // An edit during a check stops the job. The check itself did not fail.
  await refresh({ ...saved, presented: '', lastJob: 'job_8', lastJobState: 'needs_attention', files: [{ ...saved.files[0], outcome: 'pending' }] });
  await page.wait(`!!document.querySelector('#main a[href="#jobs/job_8"]')`, 'the stopped job');
  assert.doesNotMatch(await page.text('#main'), /latest check failed/i);
  await refresh({ ...saved, presented: '', lastJob: 'job_9', lastJobState: 'needs_attention', files: [{ ...saved.files[0], outcome: 'check_failed' }] });
  assert.equal(await page.text('#main a[href="#jobs/job_9"]'), 'Needs attention');
  assert.match(await page.text('#main'), /Stopped.*older than this failed check.*Certificate files.*Stale.*VERNIMP could not run.*administrator edits.*manual check succeeds/);
  assert.doesNotMatch(await page.text('#main'), /Host key changed/);
  await screens(page, 'failed');
  const codes = outcomes();
  await refresh({ ...saved, files: codes.map((outcome) => ({ path: '/' + outcome, outcome })) });
  const rows = await page.eval(`[...document.querySelectorAll('#main tbody tr')].map(r=>[r.cells[1].textContent.trim(),r.cells[3].textContent.trim()])`);
  for (const [i, outcome] of codes.entries()) {
    const expected = { pending: 'Pending', observed: 'Observed', host_key_changed: 'Host key changed' }[outcome]
      || (['refused', 'refused_path', 'contains_private_key'].includes(outcome) ? 'Refused' : 'Not read');
    assert.equal(rows[i][0], expected, outcome);
    assert.ok(rows[i][1] && !rows[i][1].includes('No result.'), outcome);
  }
  await refresh(saved);
  await page.click('#main details summary');
  await refresh({ ...saved, revision: 3, name: 'Updated host' });
  assert.equal(await page.text('#main h1'), 'Updated host');
  assert.ok(await page.exists('#main details[open] [data-action=copy-value]'));
  await refresh(saved);
  await click('edit');
  assert.equal(await page.eval("document.querySelector('#discovery-edit-hostKey').value"), pin);
  await page.fill(field('hostKey'), presented);
  await submit();
  assert.equal(writes().length, 3);
  await page.check(field('confirmed'));
  await page.fill(field('name'), 'My changes');
  reply = { code: 409, body: { error: 'Conflict' } };
  saved = { ...saved, revision: 3, name: 'Their changes' };
  show(saved);
  await submit();
  await page.wait("document.querySelector('#ssh-review')?.textContent.includes('Their changes')", 'server revision');
  assert.equal(await page.eval("document.querySelector('#discovery-edit-name').value"), 'My changes');
  assert.equal(await page.eval("document.querySelector('#discovery-edit-confirmed').checked"), false);
  await page.check(field('confirmed'));
  await submit();
  assert.equal(writes().length, 4);
  assert.match(await page.text('#modal'), /Review the current settings and confirm/);
  await page.check('#ssh-review input');
  saved = { ...saved, name: 'My changes', hostKey: presented, presented: '', revision: 4, files: host.files };
  show(saved);
  reply = { body: saved };
  await submit();
  await wait('My changes');
  assert.equal(writes().at(-1).body.revision, 3);
  await click('replace');
  saved = { ...saved, revision: 5, authorizedKey: line + 'new' };
  show(saved);
  reply = { body: saved };
  await submit();
  await wait(line + 'new');
  assert.equal(await page.visible('#main details [data-action=copy-value]'), true);
  assert.deepEqual(writes().at(-1).body, { revision: 4 });
  await click('pause');
  saved = { ...saved, paused: true, revision: 6 };
  show(saved);
  reply = { body: saved };
  await submit();
  await wait('Activate and check now');
  assert.deepEqual(writes().at(-1).body, { ...details, name: saved.name, hostKey: presented, revision: 5 });
  await click('delete');
  show(null);
  reply = { code: 204, text: '' };
  await submit();
  await wait('No SSH hosts yet');
  assert.equal(writes().at(-1).url, '/api/v1/' + endpoint + '/ssh_web?revision=6');
  await open(current);
  await wait('SSH host not found or removed');
  const longHost = ['a'.repeat(60), 'b'.repeat(60), 'example.test'].join('.');
  const longPath = '/' + 'c'.repeat(205) + '/' + 'd'.repeat(205) + '.pem';
  show({ ...saved, paused: false, host: longHost, name: 'W'.repeat(80), paths: [longPath], files: [{ path: longPath, outcome: 'missing' }] });
  await open(current);
  await wait(longPath);
  for (const width of [390, 800, 1280]) {
    await page.size(width, 960);
    await doubleText(page);
    await page.idle();
    await fits(page);
  }
  get['discovery/sources'] = { items: [] };
  get['discovery/sightings/old'] = { id: 'old', sourceId: 'ssh_files', fileState: 'history', host: longHost, place: 'ssh-file://ssh_web' + longPath,
    names: ['archive.example.test'], findings: [], match: { status: 'unmanaged' }, fingerprint: 'a'.repeat(64), spkiFingerprint: 'b'.repeat(64) };
  await open('#discovery/sightings/old?manage=1');
  await wait('This earlier observation is no longer current.');
  assert.equal(await page.exists('#modal[open]'), false);
  assert.match(await page.text('#main'), /History/);
  assert.doesNotMatch(await page.text('#main'), /served|in use|delivered|verified|public log/i);
  await open(current);
  await wait('Certificate files');
  await click('edit');
  await page.fill(field('paths'), '/' + 'a'.repeat(447));
  await page.fill(field('hostKey'), 'ssh-ed25519  AAAAexample\tcomment');
  await page.check(field('confirmed'));
  await page.fill(field('intervalSeconds'), '60');
  reply = { code: 404, body: { error: 'Not found' } };
  await submit();
  assert.match(await page.text('#modal'), /This host was removed. Your entries are still here to copy/);
  assert.equal(writes().at(-1).body.paths[0].length, 448);
  assert.equal(writes().at(-1).body.hostKey, 'ssh-ed25519 AAAAexample\tcomment');
  fail = true;
  reply = { code: 409, body: { error: 'Conflict' } };
  await submit();
  await page.wait("document.querySelector('#modal').textContent.includes('Conflict. Nothing was saved.')", 'conflict with failed refresh', 3000);
  fail = false;
  show(host);
  await open(current);
  await wait('Activate and check now');
  reply = { body: { ...host, paused: false } };
  runReply = { code: 500, body: { error: 'Cannot start check' } };
  // Hold the activation answer across navigation. The check still belongs to this host.
  await page.eval(`(() => {
    const original = window.fetch;
    window.fetch = async (...args) => {
      const result = await original(...args);
      if (args[1]?.method === 'PUT') await new Promise(resolve => { window.releaseUpdate = resolve; });
      return result;
    };
    document.querySelector('[data-action=ssh-activate]').click();
  })()`);
  await page.wait('!!window.releaseUpdate', 'activation sent');
  show({ ...host, paused: false });
  await page.eval(`location.hash = '${list}'`);
  await wait('What to do');
  await page.eval('window.releaseUpdate()');
  await page.wait("document.querySelector('#toast').textContent.includes('Cannot start check')", 'failed run toast', 3000);
  assert.match(await page.text('#toast'), /Host activated.*Cannot start check/);
  assert.equal(await page.eval('location.hash'), list);
  const failed = writes().at(-1);
  assert.equal(failed.url, run.url);
  await page.click('a[href="#discovery/ssh-hosts/ssh_web"]');
  await page.click('.entry-drawer .column-actions a');
  await wait('Certificate files');
  runReply = { code: 202, body: job };
  await click('check');
  await page.wait("location.hash.endsWith('?job=job_1')", 'retry');
  assert.equal(writes().at(-1).key, failed.key);
  await wait('Certificate files');
  await click('check');
  assert.notEqual(writes().at(-1).key, failed.key);
  show({ ...saved, paused: false });
  get.jobs.jobs = [{ ...job, subjectType: 'discovery_ssh_host', createdAt: at }];
  await open('#activity?show=jobs');
  await wait('Read certificate files over SSH');
  assert.equal(await page.text('#main a[href="#discovery/ssh-hosts/ssh_web"]'), saved.name);
  await open('#activity?show=history');
  await wait('SSH host created');
  assert.match(await page.text('#main'), /SSH login key replaced/);
  for (const role of ['viewer', 'operator']) {
    await open(current, role);
    await wait('Certificate files');
    for (const name of ['edit', 'pause', 'delete', 'replace', 'activate']) assert.equal(await page.exists(control(name)), false);
    assert.equal(await page.exists(control('check')), role === 'operator');
    if (role === 'operator') {
      await click('check');
      await page.wait("location.hash.endsWith('?job=job_1')", 'operator check');
    }
  }
}));

test('SSH sample files are read-only and legible at phone, rail and desktop widths', () => runConsoleWalk('ssh-sample', async ({ page, dev }) => {
  await page.goto(dev.info.url + '/?sample' + list);
  await page.wait("document.querySelector('#main').textContent.includes('Backup server')", 'SSH files');
  assert.equal(await page.eval("document.querySelector('#ssh-files-rows [data-action=copy-value]').dataset.value"), await page.text('#ssh-files-rows [data-entry]'));
  const main = await page.text('#main');
  for (const word of ['Observed', 'Stale', 'Refused', 'private key', 'Permission denied', 'Watched services']) assert.ok(main.includes(word), word);

  for (const width of [390, 800, 1280]) {
    await page.size(width, 960);
    for (const theme of ['light', 'dark']) {
      await page.scheme(theme);
      await fits(page);
      if (process.env.VERNIMP_CHECK_SHOTS) await page.shot('ssh-' + width + '-' + theme);
    }
    await doubleText(page);
    await page.idle();
    await fits(page);
    await page.eval("document.documentElement.style.fontSize = ''");
  }
  await page.click('a[href="#discovery/ssh-hosts/ssh_backup"]');
  await page.click('.entry-drawer .column-actions a');
  await page.wait("document.querySelector('#main').textContent.includes('Certificate files')", 'sample details');
  assert.equal(await page.exists('#main [data-action^=ssh-]'), false);
  await page.click('a[href="#discovery/sightings/sight_file_backup"]');
  await page.wait("document.querySelector('#main').textContent.includes('File on backup.example.test: /srv/backup/archive.pem')", 'file location');
  assert.match(await page.text('#main'), /Stale.*last known certificate.*Watched services/);
  assert.doesNotMatch(await page.text('#main'), /served|in use|delivered|verified|public log/i);
  await page.clickText('All found certificates');
  await page.wait("document.querySelector('#main').textContent.includes('File on archive.example.test: /etc/archive/fullchain.pem')", 'file list');
  assert.equal(await page.exists('a[href*="sight_file_"][href*="manage"]'), false);
  assert.doesNotMatch(await page.eval(`[...document.querySelectorAll('tr')].filter(r=>r.textContent.includes('File on ')).map(r=>r.textContent).join(' ')`), /Let VERNIMP manage|in use|served|verified|delivered/i);
  await page.click('a[href="#discovery/sightings/sight_file_archive"]');
  await page.click('.entry-drawer .column-actions a');
  await page.wait("document.querySelector('#main').textContent.includes('This certificate was in the file at the last successful check.')", 'current file', 3000);
  assert.doesNotMatch(await page.text('#main'), /served|in use|delivered|verified|public log/i);
  assert.match(await page.text('#main'), /Current/);
}));
