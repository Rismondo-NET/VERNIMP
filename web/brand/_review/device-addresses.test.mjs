// Settings → Device addresses against the real loopback server: one list of addresses and networks, the
// review that offers corrections, and what a change affects. The addresses are saved, never contacted.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

test('device addresses', () => runConsoleWalk('device addresses', async ({ page, dev, capture, phase }) => {
  const admin = { username: 'admin', password: randomUUID() };
  const client = dev.client();
  const request = async (path, body) => {
    const { status, body: result } = await client.call(body ? 'POST' : 'GET', '/api/v1/' + path, body);
    assert.ok(status < 300, `${path} returned ${status} ${JSON.stringify(result)}`);
    return result;
  };
  await request('bootstrap', { ...admin, token: dev.info.bootstrapToken });
  await request('session', admin);
  await page.size(1280, 900);
  await page.goto(dev.info.url + '/#settings/devices');
  await page.wait(`document.querySelector('#signin-username')`, 'the sign-in page', 8000);
  await page.fill('#signin-username', admin.username);
  await page.fill('#signin-password', admin.password);
  await page.click('#sign-in-submit');
  await page.wait(`!document.querySelector('#shell').hidden`, 'the shell', 8000);
  await page.eval(`location.hash = '#settings/devices'`);
  await page.wait(`document.querySelector('#main h1')?.textContent === 'Device addresses' && document.querySelector('[data-add-devices]')`, 'the page', 8000);
  phase('sign-in');

  const form = '#device-add-form';
  const text = (selector) => page.text(selector);
  const seen = (expression, what) => page.wait(expression, what, 8000);
  const row = (address, environment) => `[data-device-change][data-address="${address}"][data-environment="${environment}"]`;
  const act = (kind, address, environment) => page.click(`[data-device-change="${kind}"][data-address="${address}"][data-environment="${environment}"]`);
  const reviewed = () => seen(`document.querySelector('#modal [data-device-confirm]')`, 'the review');
  const closed = () => seen(`!document.querySelector('#modal').open`, 'the dialog to close');
  const confirm = async () => {
    assert.match(await text('#modal [data-confirmed]'), /when you signed in|with your password/);
    await page.click('#modal [data-save-address]');
    await closed();
  };
  const listed = (address, environment) => seen(`document.querySelector(${JSON.stringify(row(address, environment))})`, `${address} in ${environment}`);
  const enter = async (environment, lines) => {
    await page.fill(`${form}-environment`, environment);
    await page.fill(`${form}-addresses`, lines.join('\n'));
    await page.click(`${form}-submit`);
  };
  const open = async () => {
    await page.click('[data-add-devices]');
    await seen(`document.querySelector('${form}')`, 'the add dialog');
  };
  const entered = () => page.eval(`document.querySelector('${form}-addresses').value`);
  const looks = async (name) => {
    for (const width of [1280, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval(`(() => { const d = document.querySelector('#modal'); return document.documentElement.scrollWidth <= innerWidth && (!d.open || d.scrollWidth <= d.clientWidth + 1); })()`), `${name} fits at ${width}`);
      assert.deepEqual((await page.eval(SPACING)).tight, [], `${name} at ${width}: button spacing`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
      }
    }
    await page.size(1280, 900);
  };

  // ---- adding, with every correction the review offers ----
  await looks('devices-start');
  await open();
  assert.equal(await page.eval('document.activeElement.id'), 'device-add-form-environment');
  await page.click(`${form}-submit`);
  assert.match(await text(form), /Choose an environment\..*Enter at least one address or network\./);
  await enter('production', ['10.30.7.4/16', '10.31.0.10-17', 'fw.example.test', '10.32.0.4']);
  await seen(`document.querySelectorAll('[data-device-line]').length === 2`, 'two lines to correct');
  assert.match(await text('[data-device-lines]'), /2 lines need attention/);
  assert.match(await text('[data-device-line="3"]'), /host name cannot be listed/);
  assert.equal(await page.eval(`document.activeElement.getAttribute('role')`), 'alert');
  await looks('devices-corrections');
  await page.clickText('Use the network 10.30.0.0/16', '#modal');
  assert.equal(await entered(), '10.30.0.0/16\n10.31.0.10-17\nfw.example.test\n10.32.0.4', 'the correction changes only its line');
  assert.match(await text('[data-device-lines]'), /1 line needs attention/);
  await page.fill(`${form}-addresses`, '10.30.0.0/16\n10.31.0.10-17\n10.32.0.4');
  assert.equal(await page.exists('[data-device-lines]'), false, 'typing clears the old answer');
  await page.click(`${form}-submit`);
  await reviewed();
  assert.equal(await text('#modal-title'), 'Add to Production');
  assert.deepEqual(await page.eval(`[...document.querySelectorAll('.device-entries li')].map(li => li.textContent.trim())`),
    ['10.30.0.0/16', '10.31.0.10/31', '10.31.0.12/30', '10.31.0.16/31', '10.32.0.4']);
  assert.match(await text('#modal'), /10\.31\.0\.10-17 is entered as 3 entries\..*approves no delivery/);
  await looks('devices-review');
  await page.click('#modal [data-back-address]');
  assert.equal(await entered(), '10.30.0.0/16\n10.31.0.10-17\n10.32.0.4', 'Back keeps the entries');
  await page.click(`${form}-submit`);
  await reviewed();
  assert.equal(await page.exists('#modal input[type=password]'), false);
  await confirm();
  await listed('10.30.0.0/16', 'production');
  phase('add');

  // ---- what uses an entry ----
  await request('connection-profiles', { name: 'Edge firewall', adapter: dev.info.adapterType, host: '10.30.4.4', port: 443, environment: 'production', pins: ['a'.repeat(64)], token: randomUUID() });
  await page.goto(dev.info.url + '/?again#settings/devices');
  await listed('10.30.0.0/16', 'production');
  assert.match(await page.eval(`document.querySelector('${row('10.30.0.0/16', 'production')}').closest('tr').textContent`), /Edge firewall/);

  // ---- a network that overlaps another environment, then the rest of it ----
  await open();
  await enter('staging', ['10.30.0.0/15']);
  await seen(`document.querySelector('[data-device-choice]')`, 'the rest of the network');
  assert.match(await text('[data-device-line="1"]'), /10\.30\.0\.0\/16 belongs to Production\./);
  await page.click('[data-device-choice]');
  assert.equal((await entered()).includes('10.30.0.0/16'), false);
  assert.ok(await page.eval(`document.activeElement.id === 'device-add-form-submit'`), 'focus goes on to Review');
  await page.fill(`${form}-addresses`, '10.33.0.0/16\n10.34.0.0/16');
  await page.click(`${form}-submit`);
  await reviewed();
  assert.equal(await page.exists('#modal [data-device-wide]'), false);
  await confirm();
  await listed('10.33.0.0/16', 'staging');

  // ---- a whole private block carries a warning ----
  await open();
  await enter('lab', ['172.16.0.0/12']);
  await reviewed();
  assert.match(await text('#modal [data-device-wide]'), /172\.16\.0\.0\/12 is 1,048,576 addresses\..*assigned to Lab/);
  await looks('devices-wide');
  await page.click('#modal [data-cancel-address]');
  await closed();

  // ---- a selection stays in one environment and moves together ----
  const pick = (address) => `[data-device-pick][value="${address}"]`;
  await page.check(pick('10.33.0.0/16'));
  assert.ok(await page.eval(`document.querySelector('${pick('10.30.0.0/16')}').disabled`), 'one environment at a time');
  await page.click('[data-selected-all]');
  assert.match(await text('[data-selected-count]'), /2 selected in Staging/);
  await looks('devices-list');
  // With "Every time" the dialog has its password field.
  const askAgain = async (body) => assert.equal((await client.call('PUT', '/api/v1/settings/confirm-again', body)).status, 200);
  await askAgain({ value: 'always' });
  await page.click('[data-selected-change=move]');
  await page.fill('#device-move-form-environment', 'lab');
  await page.click('#device-move-form-submit');
  await reviewed();
  assert.equal(await text('#modal-title'), 'Move from Staging to Lab');
  // The dialog stays until the change settles: no Back, no × and no Escape, however often.
  const locked = async (what) => {
    for (let i = 0; i < 3; i++) await page.key('Escape', 27);
    assert.deepEqual(await page.eval(`[document.querySelector('#modal').open, document.querySelector('#close-modal').disabled,
      ...['back', 'cancel', 'save'].map((name) => document.querySelector('#modal [data-' + name + '-address]')?.disabled)]`), [true, true, true, true, true], what);
  };
  const unlocked = async () => assert.deepEqual(await page.eval(`['#close-modal', '#modal [data-back-address]', '#modal [data-cancel-address]', '#modal [data-save-address]']
    .map((selector) => document.querySelector(selector).disabled)`), [false, false, false, false]);
  // A directory confirmation ends at Stop waiting, and nothing was sent.
  await page.rules([
    { match: (url, method) => method === 'POST' && url.endsWith('/device-addresses/reauth'), fulfill: { body: { reauthId: 'flow-1', url: 'about:blank#directory' } } },
    { match: (url) => url.includes('/auth/flows/'), fulfill: { body: { id: 'flow-1', status: 'pending' } } },
  ]);
  const source = await page.eval(`(() => { const { user } = Vernimp.app.session; const { source } = user; user.source = 'entra'; return source; })()`);
  await page.fill('#modal [data-address-password]', admin.password);
  await page.click('#modal [data-save-address]');
  await seen(`document.querySelector('#modal [data-stop]')`, 'the directory confirmation');
  await locked('a pending directory confirmation');
  await page.click('#modal [data-stop]');
  await seen(`!document.querySelector('#modal [data-stop]')`, 'the end of the confirmation');
  await unlocked();
  await page.eval(`Vernimp.app.session.user.source = ${JSON.stringify(source)}`);
  await page.rules([]);
  // The reviewed change stays fixed until the server answers.
  const hold = async () => {
    let release;
    const holdResponse = new Promise((resolve) => { release = resolve; });
    await page.rules([{ match: (url, method) => method === 'PUT' && url.endsWith('/settings/device-addresses'), holdResponse }]);
    return release;
  };
  let release = await hold();
  try {
    await page.fill('#modal [data-address-password]', admin.password);
    await page.click('#modal [data-save-address]');
    await seen(`document.querySelector('#modal [data-device-confirm][aria-busy]')`, 'the pending change');
    assert.ok(await page.eval(`[...document.querySelectorAll('#modal [data-device-confirm] :is(button, input)')].every((control) => control.disabled)`), 'controls stay locked');
    await locked('a pending change');
  } finally {
    release();
  }
  await closed();
  await askAgain({ value: '1h', ownPassword: admin.password });
  await page.rules([]);
  await listed('10.33.0.0/16', 'lab');
  await listed('10.34.0.0/16', 'lab');
  assert.equal(await page.eval(`document.querySelector('#close-modal').disabled`), false);

  await page.eval(`document.querySelector('[data-add-devices]').focus()`);
  // ---- a move that became impossible since the review says why ----
  await open();
  await enter('lab', ['10.32.0.4', '10.35.0.0/16']);
  await seen(`document.querySelector('[data-device-choice]')`, 'the offered move');
  await request('connection-profiles', { name: 'Late service', adapter: dev.info.adapterType, host: '10.32.0.4', port: 443, environment: 'production', pins: ['b'.repeat(64)], token: randomUUID() });
  await page.clickText('Move it from Production to Lab…', '#modal');
  await seen(`document.querySelector('[data-device-line="1"]')?.textContent.includes('Late service')`, 'the reason');
  assert.match(await text('[data-device-line="1"]'), /The connection "Late service" uses 10\.32\.0\.4 in Production\. Update it before moving/);
  assert.equal(await page.exists('[data-device-choice]'), false, 'the move is not offered again');
  assert.equal(await entered(), '10.32.0.4\n10.35.0.0/16');
  assert.equal(await page.eval(`document.querySelector('${form}-environment').value`), 'lab');
  assert.equal(await page.eval(`document.activeElement.getAttribute('role')`), 'alert');
  assert.equal(await page.eval(`document.querySelector('${form}-submit').disabled`), false);
  await page.key('Escape', 27);
  await closed();
  assert.ok(await page.eval(`document.activeElement.matches('[data-add-devices]')`), 'focus returns to the button');

  // ---- an entry in use says so, does not move, and is reserved after its removal ----
  await act('move', '10.30.0.0/16', 'production');
  await page.fill('#device-move-form-environment', 'lab');
  await page.click('#device-move-form-submit');
  await seen(`document.querySelector('#modal [data-device-lines]')`, 'the refusal');
  assert.match(await text('#modal [data-device-lines]'), /The connection "Edge firewall" uses 10\.30\.4\.4 in Production\./);
  assert.equal(await page.eval(`document.activeElement.getAttribute('role')`), 'alert');
  await page.fill('#device-move-form-environment', 'staging');
  assert.equal(await page.exists('#modal [data-device-lines]'), false, 'another environment clears the refusal');
  await page.key('Escape', 27);
  await closed();
  await act('remove', '10.30.0.0/16', 'production');
  await reviewed();
  assert.match(await text('#modal [data-device-affected]'), /These lose access \(1\).*Edge firewall/);
  await looks('devices-remove');

  // A lost reply never invites a second submit.
  await page.rules([{ match: (url, method) => method === 'PUT' && url.endsWith('/settings/device-addresses'), fulfill: { code: 502, body: { error: 'No confirmed answer' } } }]);
  await page.click('#modal [data-save-address]');
  await seen(`document.querySelector('#modal [data-address-error]').textContent.includes('History')`, 'the unconfirmed change');
  assert.ok(await page.eval(`document.querySelector('#modal [data-save-address]').disabled && !document.querySelector('#modal [data-back-address]')`));
  await page.rules([]);
  await page.click('#modal [data-cancel-address]');
  await closed();
  page.clear();

  await act('remove', '10.30.0.0/16', 'production');
  await reviewed();
  await confirm();
  await seen(`document.querySelector('[data-device-change=release][data-address="10.30.0.0/16"]')`, 'the reservation');
  await looks('devices-reserved');
  await open();
  await enter('lab', ['10.30.9.0/24']);
  await seen(`document.querySelector('[data-device-line]')`, 'the reserved network');
  assert.match(await text('[data-device-line="1"]'), /was removed from Production and stays reserved there/);
  await page.key('Escape', 27);
  await closed();
  await act('release', '10.30.0.0/16', 'production');
  await reviewed();
  // The list is current even if the console took the dialog away meanwhile.
  release = await hold();
  try {
    await page.click('#modal [data-save-address]');
    await seen(`document.querySelector('#modal [data-device-confirm][aria-busy]')`, 'the pending release');
    await page.eval('Vernimp.ui.closeModal()');
  } finally {
    release();
  }
  await seen(`!document.querySelector('[data-device-change=release]')`, 'the end of the reservation');
  await page.rules([]);

  // ---- a paused entry has no access to lose ----
  const words = await page.eval(`(() => {
    const host = document.createElement('div');
    const use = { kind: 'agent', name: 'edge', host: '10.36.0.4', environment: 'lab' };
    const result = { addresses: ['10.36.0.0/16'], entries: [{ address: '10.36.0.0/16', environment: 'lab', state: 'held' }], lines: [], wide: [], replaces: [], remaining: [], affected: [use], names: [] };
    Vernimp.ui.put(host, Vernimp.devices.effect(result, 'remove', 'lab'));
    return host.textContent;
  })()`);
  assert.match(words, /Lab has no access to this entry now, because it is paused\./);
  assert.doesNotMatch(words, /lose access|loses access/);

  // ---- a name without an address: nobody knows, and the page says so where it says who loses access ----
  const unknown = await page.eval(`(() => {
    const names = (count) => Array.from({ length: count }, (_, i) => ({ kind: 'connection', name: 'edge-' + i, host: 'edge-' + i + '.example.test', environment: 'lab' }));
    const say = (action, state, count) => {
      const host = document.createElement('div');
      Vernimp.ui.put(host, Vernimp.devices.effect({ addresses: ['10.36.0.0/16'], entries: [{ address: '10.36.0.0/16', environment: 'lab', state }], lines: [], wide: [], replaces: [], remaining: [], affected: [], names: names(count) }, action, 'lab', 'staging'));
      return { words: host.textContent.replace(/\\s+/g, ' '), folded: !!host.querySelector('details') };
    };
    return { remove: say('remove', 'allowed', 2), move: say('move', 'allowed', 6), allow: say('allow', 'allowed', 1), none: say('remove', 'allowed', 0) };
  })()`);
  assert.match(unknown.remove.words, /Apart from the names below, no saved connection, check or agent loses access\..*Unknown whether these lose access \(2\).*edge-1/);
  assert.equal(unknown.remove.folded, false, 'two names are not hidden');
  assert.match(unknown.move.words, /Apart from the names below.*Unknown whether these lose access \(6\)/);
  assert.equal(unknown.move.folded, true);
  assert.match(unknown.allow.words, /Apart from the names below, no saved connection, check or agent uses one of these addresses\..*Unknown whether these use the addresses \(1\)/);
  assert.match(unknown.none.words, /No saved connection, check or agent loses access\./);
  assert.doesNotMatch(unknown.none.words, /Unknown/);
  phase('change');
}));
