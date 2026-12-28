// Systems: one list and one page instead of the pages Consumers, Connections and Hosts. The files on disk, synthetic
// answers, no server and no account. The server's own rules are tested in internal/httpapi/incidents_test.go.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { launch } from './browser.mjs';

/** Runs in the page: a small server that remembers what was removed. `world` is what it has. */
function install() {
  const V = window.Vernimp, demo = V.api.call, day = 864e5, at = (ms) => new Date(Date.now() + ms).toISOString();
  V.api.isSample = () => false;
  const hostAdapter = { type: 'hostagent', display_name: 'Host agent', config_schema: [], binding_kinds: [{ kind: 'iis', params: [{ name: 'site', type: 'string' }], description: 'Certificate of the IIS site' }],
    capabilities: { async_external_actor: true, supports_dry_run: true, can_rollback: true } };
  window.make = async (change = {}) => {
    const w = window.world = { calls: [], fail: {}, removed: new Set(), approvals: [], ...change };
    w.consumer = structuredClone(await demo('consumer', { params: { id: 'cns_fw' } }));
    // This test double models one place. Tests with more add matching bindings and places together.
    w.consumer.bindings = [w.consumer.bindings[0]];
    w.profile = { ...(await demo('connectionProfiles')).connectionProfiles[0], name: w.consumer.name, ...change.profile };
    w.adapters = [...(await demo('adapters')).adapters, hostAdapter];
    const b = w.consumer.bindings[0], v = b.versions[0];
    if (change.binding) Object.assign(b, change.binding);
    Object.assign(w.consumer, { actions: { ...w.consumer.actions, remove: { allowed: true } } }, change.consumer);
    if (change.host) {
      w.host = { id: 'h1', hostname: 'web01.example.test', address: '192.0.2.44', environment: 'staging', state: 'active', mode: 'deliver', agent_version: '1.1.0', last_seen: at(-60000), not_after: at(60 * day), created: at(-day),
        connection_profile_id: w.profile.id, fingerprint: 'ab'.repeat(32), agent_update_supported: true, agent_update_policy: 'manual', windows_role_report: 'managed:iis', windows_roles: 'iis', agent_updates: { available_version: '1.2.0', available_sha256: 'cd'.repeat(32), latest: null },
        observations: { inventory: { observed_at: at(-day), job_id: 'job_i', result: { certificates: [] } }, bindings: [] }, ...change.host };
      Object.assign(w.profile, { adapter: 'hostagent', host: 'web01.vernimp.invalid', deviceIdentity: '' });
      Object.assign(w.consumer, { adapterType: 'hostagent', connection: 'web01.vernimp.invalid:443' });
      if (!change.binding) Object.assign(b, { kind: 'iis', params: { site: 'Default Web Site' } });
    }
    w.place = { bindingId: b.id, label: b.label, endpoint: 'fw.example.test:443', serverName: 'fw.example.test', certificate: { id: b.certificateId, name: b.certificateName }, system: { id: w.profile.id, name: 'Edge firewall' }, consumerId: w.consumer.id,
      seen: 'right', currentVersion: v.number, servedVersion: v.number, servedNotAfter: v.notAfter, checkedAt: at(-3600e3), attemptedAt: at(-3600e3), chainResult: 'trusted', nameMatch: true, installedVersion: 0, installedAt: null, ...change.place };
    return w;
  };
  const view = () => { const w = window.world, has = (id) => !w.removed.has(id), places = w.empty || !has(w.place.bindingId) || !has(w.consumer.id) ? [] : [w.place, ...(w.more || [])], agent = w.host && has(w.host.id);
    if (!has(w.profile.id) || (w.host && !agent && !has(w.consumer.id))) return null;
    return { id: w.profile.id, name: 'Edge firewall', type: 'FortiGate (FortiOS REST API)', via: w.via || (w.host ? 'agent' : 'direct'), address: 'fw.example.test:443', environment: 'staging', paused: !!w.consumer.paused, seen: places[0]?.seen, certificates: places.length,
      status: w.status || { level: places.length ? 'green' : 'grey', code: places.length ? 'ok' : 'unused' },
      // The server names the place or the reason that its status speaks of.
      ...(['not_right', 'not_accepted', 'not_seen', 'undelivered', 'ended', 'ends_soon'].includes(w.status?.code) && { place: places[0] }), ...(w.reason && { reason: w.reason }), servedNotAfter: places[0]?.servedNotAfter || null, lastCheckedAt: places[0]?.checkedAt || null,
      consumers: w.alone || !has(w.consumer.id) ? [] : [{ id: w.consumer.id, name: w.consumer.name }, ...(w.group ? [{ id: w.group.id, name: w.group.name }] : [])], connectionId: w.profile.id, ...(w.host ? { hostId: w.host.id, agent: { state: agent ? w.host.state : 'revoked', lastSeenAt: w.host.last_seen, version: w.host.agent_version } } : {}), places, incidents: w.incidents || [] }; };
  const missing = () => { throw new V.api.ApiError('Not found.', { status: 404 }); };
  const answers = {
    system: () => view() || missing(), systems: () => ({ systems: [view()].filter(Boolean).map((s) => ({ ...s, incident: s.incidents[0] })) }),
    consumer: ({ id }) => world.group?.id === id ? world.group : world.removed.has(id) ? missing() : { ...structuredClone(world.consumer), bindings: world.empty ? [] : world.consumer.bindings.filter((b) => !world.removed.has(b.id)) },
    consumers: () => ({ consumers: world.removed.has(world.consumer.id) ? [] : [world.consumer] }), connectionProfiles: () => ({ connectionProfiles: [world.profile] }), adapters: () => ({ adapters: world.adapters }),
    host: () => world.host, hosts: () => ({ hosts: world.host ? [world.host] : [] , updates: {}, enrollmentCodes: { items: [] } }), alerts: () => ({ alerts: [] }), jobs: () => ({ jobs: [] }), deployments: () => ({ deployments: [] }), teamAccess: () => ({ teams: world.teams || [] }), approvals: () => ({ approvals: world.approvals }),
    certificates: () => ({ certificates: [{ id: world.place.certificate.id, name: world.place.certificate.name, ownerTeamId: 't1', systems: [{ id: world.profile.id }], bindings: [] }] }),
    probeBinding: (place) => { (world.probes ||= []).push(place.id + '/' + place.bindingId); return { verified: true }; },
    removeBinding: ({ bindingId }) => gone(bindingId), removeConsumer: ({ id }) => gone(id), archiveConsumer: ({ id }) => gone(id), revokeHost: ({ id }) => gone(id), deleteConnectionProfile: ({ id }) => gone(id),
    retireDeployment: () => { world.consumer.retireDeliveryId = ''; return {}; },
  };
  const gone = (id) => { if (world.removed.has(id)) missing(); world.removed.add(id); return {}; };
  V.api.call = async (name, options = {}) => {
    const w = window.world; w.calls.push(name);
    const fail = w.fail[name];
    if (fail === 'offline') throw new V.api.ApiError('', { unreachable: true });
    if (fail === 'refused') throw new V.api.ApiError('An update holds changes for now.', { status: 409 });
    const answer = Object.hasOwn(answers, name) ? answers[name](options.params || {}, options.body) : await demo(name, options);
    // The server did it and its answer was lost.
    if (fail === 'lost') { w.fail = {}; throw new V.api.ApiError('', { unreachable: true }); }
    return answer;
  };
  window.show = async (params = {}) => {
    const data = await V.views.system.load({ id: world.profile.id, ...params });
    Object.assign(V.current, { name: 'system', params, data });
    const main = document.querySelector('#main');
    V.ui.put(main, V.views.system.render(data, params));
    return main;
  };
  window.nextIn = async () => { const list = document.createElement('div'); V.ui.put(list, V.views.systems.render(await V.views.systems.load({}), {})); const a = list.querySelector('a.next'); return a ? [words(a), a.getAttribute('href'), [...a.attributes].map((x) => x.name).join()] : [words(list.querySelector('td[data-label=Next]'))]; };
  window.words = (e) => e?.textContent.replace(/\s+/g, ' ').trim() || '';
  window.buttons = (e) => [...e.querySelectorAll('button,a')].map((b) => (b.classList.contains('primary') ? '*' : '') + words(b));
}

test('systems', async (t) => {
  const browser = await launch({ spki: '', shots: tmpdir() });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.goto(new URL('../../static/index.html?sample#overview', import.meta.url).href);
  await page.wait("document.querySelector('#main h1')", 'the console', 8000);
  await page.eval(`(${install})()`);
  // The server puts the files under causes/ into causes.js. This page has no server.
  await page.eval(readFileSync(new URL('../../static/causes/generic.js', import.meta.url), 'utf8'));
  const run = async (body) => JSON.parse(await page.eval(`(async()=>{${body}})().then((x) => JSON.stringify(x ?? null))`));

  await t.test('the agent menu names the change and the system removal names the whole system', async () => {
    const labels = await run(`await make({ host: {} });
      const main = await show(), action = (name) => words(main.querySelector('#agent-more [data-action=' + name + ']'));
      return [action('host-mode'), action('update-host-agent'), action('host-agent-update-policy'),
        words(main.querySelector('.system-settings [data-action=remove-system]'))]`);
    assert.deepEqual(labels, ['Switch to inspect only…', 'Update the agent to 1.2.0…', 'How the agent is updated…', 'Remove this system…']);
    const state = await run("await make({ host: { mode: 'inspect' } }); return words((await show()).querySelector('.system-access'))");
    assert.match(state, /May do *Inspect only/);
  });

  await t.test('a pending computer opens the same comparison from Systems as from Agents', async () => {
    for (const [method, action] of [['bulk', 'review-host'], ['adoption', 'adopt-host']]) {
      const got = await run(`await make({ host: { state: 'pending', enrollmentMethod: '${method}' }, alone: true, empty: true,
        status: { level: 'amber', code: 'act' }, reason: { text: 'New computer', decision: true } });
        const V = Vernimp, main = document.querySelector('#main');
        V.current.data = await V.views.systems.load({});
        V.ui.put(main, V.views.systems.render(V.current.data));
        const button = main.querySelector('td[data-label=Next] button');
        button?.click();
        const result = [button?.dataset.action, button?.dataset.id, words(document.querySelector('#modal-title'))];
        V.ui.closeModal();
        return result;`);
      assert.deepEqual(got, [action, 'h1', 'Compare and confirm web01.example.test']);
    }
  });

  await t.test('a leaked key leads to its own incident even when another service came first', async () => {
    const got = await run(`const sql = { id: 'other', title: 'SQL Server', level: 'amber', summary: 'SQL Server needs attention.',
        object: {}, certificates: [], alerts: [], jobs: [], page: 'alerts' };
      const leak = { ...sql, id: 'leak', title: 'Key leaked', summary: 'Replace the leaked key.', alerts: [{ condition: 'leaked_key' }],
        page: 'certificates/crt_fw', pageName: 'the certificate' };
      await make({ status: { level: 'red', code: 'leaked' }, incidents: [sql, leak] });
      const result = async () => { const main = await show(); return [main.querySelector('.answer-next .primary')?.getAttribute('href'),
        words(main.querySelector('.system-others'))]; };
      const both = await result();
      world.incidents = [sql];
      return [both, await result()];`);
    assert.equal(got[0][0], '#certificates/crt_fw');
    assert.match(got[0][1], /SQL Server/);
    assert.equal(got[1][0], null, 'the unrelated alert must not become the main action');
    assert.match(got[1][1], /SQL Server/);
  });

  await t.test('one verdict for a place: shape, words and why', async () => {
    const cases = [
      [{}, null, 'green', 'Right certificate', null],
      [{ chainResult: '', nameMatch: undefined }, null, 'green', 'Right certificate', null],
      [{ chainResult: 'incomplete' }, null, 'amber', 'Clients can refuse it', 'incomplete'],
      [{ chainResult: 'untrusted' }, null, 'amber', 'Clients can refuse it', 'untrusted'],
      [{ chainResult: 'not_yet_valid' }, null, 'amber', 'Clients can refuse it', 'not_yet_valid'],
      [{ nameMatch: false }, null, 'amber', 'Clients can refuse it', 'name'],
      [{ seen: 'old' }, null, 'amber', 'Older version served', null],
      [{ seen: 'old', chainResult: 'incomplete' }, { level: 'red', code: 'failed' }, 'red', 'Older version served', null],
      [{ seen: 'other' }, null, 'amber', 'Another certificate served', null],
      [{ seen: 'stale', chainResult: 'incomplete' }, null, 'grey', 'Not known now', null],
      [{ seen: 'never', checkedAt: null }, null, 'grey', 'Not seen yet', null],
      [{ seen: 'cannot', checkedAt: null }, null, 'grey', 'Cannot be seen live', null],
      // Without a live check and without a finished delivery nothing is installed, whatever the plan says.
      [{ seen: 'cannot', installed: 'undelivered', checkedAt: null }, null, 'grey', 'Nothing was delivered here yet', null],
      [{ seen: 'cannot', installed: 'undelivered', nextBy: 'person', checkedAt: null }, { level: 'amber', code: 'undelivered' }, 'amber', 'Nothing was delivered here yet', null],
      [{ seen: 'cannot', installed: 'undelivered', nextBy: 'person', checkedAt: null }, { level: 'grey', code: 'paused' }, 'grey', 'Nothing was delivered here yet', null],
      [{ servedNotAfter: '2020-01-01T00:00:00Z', chainResult: 'expired' }, { level: 'red', code: 'ended' }, 'red', 'Certificate has ended', null],
    ];
    for (const [place, status, level, words, code] of cases) {
      const got = await run(`await make({ place: ${JSON.stringify(place)} }); const v = Vernimp.parts.verdict(world.place, ${JSON.stringify(status)}); return [v.level, v.words, v.refusal?.code || null]`);
      assert.deepEqual(got, [level, words, code], JSON.stringify(place));
    }
    // That it is the right certificate, that its chain is complete and that it covers the name are three facts.
    assert.deepEqual(await run(`await make({ place: { chainResult: 'incomplete', nameMatch: false } }); return Vernimp.parts.checks(world.place)`),
      [['green', 'It is the right certificate'], ['amber', 'Its chain is incomplete'], ['amber', 'It does not cover fw.example.test']]);
  });

  await t.test('the list and the page say the state of the server with the same shape and words', async () => {
    const states = [['ended', 'red', { servedNotAfter: '2020-01-01T00:00:00Z' }], ['failed', 'red', { seen: 'old' }], ['revoked', 'red', {}], ['ends_soon', 'red', {}], ['act', 'amber', {}, { text: 'Approval needed', decision: true }, 'Approval needed'], ['act', 'amber', {}, { text: 'Delivery failed', decision: false }, 'Delivery failed'], ['running', 'running', {}],
      ['not_accepted', 'amber', { chainResult: 'incomplete' }], ['not_accepted', 'amber', { nameMatch: false }], ['running', 'running', { chainResult: 'incomplete' }], ['paused', 'grey', {}], ['not_right', 'amber', { seen: 'other' }],
      ['not_seen', 'grey', { seen: 'stale' }], ['not_seen', 'grey', { seen: 'never', checkedAt: null }], ['cannot_see', 'grey', { seen: 'cannot', checkedAt: null }],
      ['undelivered', 'amber', { seen: 'cannot', installed: 'undelivered', checkedAt: null }], ['undelivered', 'grey', { seen: 'cannot', installed: 'undelivered', checkedAt: null }], ['ok', 'green', {}]];
    for (const [code, level, place, reason, expected] of states) {
      const got = await run(`await make({ place: ${JSON.stringify(place)}, status: { level: '${level}', code: '${code}' }, reason: ${JSON.stringify(reason)},
          incidents: ${JSON.stringify(reason ? [{ id: 'i1', level: 'amber', title: reason.text, summary: 'It says more.', cause: null, nextStep: '', page: '', object: { type: 'system', id: 'x', name: '' }, certificates: [], systems: [], alerts: [], jobs: [] }] : [])} });
        const list = document.createElement('div'); Vernimp.ui.put(list, Vernimp.views.systems.render(await Vernimp.views.systems.load({}), {}));
        const state = list.querySelector('tbody .state'), main = await show();
        return [state.className, words(state), main.querySelector('.answer').className, words(main), words(state.closest('td'))]`);
      assert.equal(got[0], 'state is-' + level, code);
      assert.equal(got[2], 'answer is-' + level, code);
      assert.doesNotMatch(got[1], /^$|undefined/, code);
      // The list gives the reason that the page gives.
      if (['not_right', 'not_accepted', 'not_seen'].includes(code)) assert.ok(got[3].includes(got[1]), `${code}: ${got[1]} | ${got[3]}`);
      if (reason) assert.deepEqual([got[1], got[3].includes(reason.text), got[4].includes(reason.text)], [expected, true, true], `${got[4]} | ${got[3]}`);
    }
  });

  await t.test('a system without a certificate leads to one, in the list and on its page', async () => {
    const next = (change) => run(`await make(${JSON.stringify({ empty: true, ...change })}); const list = document.createElement('div');
      Vernimp.ui.put(list, Vernimp.views.systems.render(await Vernimp.views.systems.load({}), {})); const link = list.querySelector('tbody a.next');
      return [link ? words(link) : '', link?.getAttribute('href') || '', buttons((await show()).querySelector('.answer'))]`);
    assert.deepEqual(await next({}), ['Add a certificate…', '#secure/system/con_s1', ['*Add a certificate…']]);
    assert.deepEqual((await next({ via: 'this_server' })).slice(0, 1), ['Choose a certificate…']);
  });

  await t.test('a restore names the end of what is used here, not the first end of the whole installation', async () => {
    const restored = (change) => run(`await make({ ...${JSON.stringify(change)}, status: { level: 'amber', code: 'act' }, incidents: [{ id: 'i1', level: 'amber', failed: false, title: 'VERNIMP was restored', summary: 'Renewals wait.', cause: { code: 'restored', summary: '', severity: 'warning', evidence: {} },
        nextStep: '', page: '', object: { type: 'system', id: 'restore', name: '' }, firstEnd: '2041-02-03T00:00:00Z', certificates: [{ id: 'crt_elsewhere', name: 'elsewhere.example.test', endsAt: '2041-02-03T00:00:00Z' }, { id: 'crt_fw', name: 'fw.example.test', endsAt: '2042-05-06T00:00:00Z' }], systems: [], alerts: [], jobs: [] }] });
      return words((await show()).querySelector('.answer'))`);
    const none = await restored({ empty: true });
    assert.match(none, /VERNIMP manages no certificate here/);
    assert.doesNotMatch(none, /If nobody acts/);
    assert.match(await restored({ place: { servedNotAfter: null } }), /If nobody acts, the certificate ends on 6 May 2042/);
    // The cause names the first end of a certificate, which can be at another system that still serves the version before.
    assert.match(await restored({ place: { servedNotAfter: '2043-07-08T00:00:00Z' } }), /If nobody acts, the certificate ends on 8 July? 2043/);
  });

  await t.test('the button of a window alert opens the window that the alert is about', async () => {
    const own = { days: 'daily', startUtc: '01:00', endUtc: '02:00', state: 'outside_window', opensAt: '2042-01-01T01:00:00Z', revision: 'own' };
    // The page: place b1 of the certificate, sibling b2 of another one, and a second group with b3.
    const target = (code, evidence, { cause = code, objectId = 'cns_fw', named = '', change = '' } = {}) => run(`await make({ status: { level: 'amber', code: 'act' } });
      const [b] = world.consumer.bindings; b.id = world.place.bindingId = 'b1';
      world.consumer.bindings = [b, { ...structuredClone(b), id: 'b2', certificateId: 'crt_2' }];
      world.group = { ...structuredClone(world.consumer), id: 'cns_b', name: 'Night group', bindings: [{ ...structuredClone(b), id: 'b3', certificateId: 'crt_3' }] };
      world.more = [{ ...world.place, bindingId: 'b2', certificate: { id: 'crt_2', name: 'two' } }, { ...world.place, bindingId: 'b3', consumerId: 'cns_b', certificate: { id: 'crt_3', name: 'three' } }];
      const own = ${JSON.stringify(own)}, first = b, second = world.consumer.bindings[1], other = world.group.bindings[0]; ${change};
      world.incidents = [{ id: 'i1', level: 'amber', failed: false, title: 'T', summary: 'S', cause: { code: '${cause}', summary: '', severity: 'warning', evidence: ${JSON.stringify(evidence)} }, nextStep: '', page: 'consumers/cns_fw',
        object: { type: 'consumer', id: 'cns_fw', name: 'Edge firewall' }, certificates: [{ id: 'crt_fw', name: 'one' }, { id: 'crt_2', name: 'two' }, { id: 'crt_3', name: 'three' }], systems: [], jobs: [],
        alerts: [{ id: 'a1', condition: '${code}${named && ':' + named}', objectType: 'consumer', objectId: '${objectId}' }] }];
      const next = (await show()).querySelector('.answer-next'), e = next.querySelector('button.primary,a.primary');
      return [e?.getAttribute('href') || e?.dataset.action || '', e?.dataset.id || '', e?.dataset.place || '', words(next)]`);
    const editor = (place) => ['delivery-window', 'cns_fw', place];
    const [expiry, invalid] = ['delivery_window_expiry', 'delivery_window_invalid'];
    // The next opening of a place counts with the window that applies there.
    assert.deepEqual((await target(expiry, { consumerId: 'cns_fw', bindingId: 'b2' }, { change: 'second.deliveryWindow = own' })).slice(0, 3), editor('b2'));
    assert.deepEqual((await target(expiry, { consumerId: 'cns_fw', bindingId: 'b2' }, { change: 'first.deliveryWindow = own' })).slice(0, 3), editor(''), 'b2 follows the system');
    assert.deepEqual((await target(expiry, { consumerId: 'cns_b', bindingId: 'b3' }, { change: 'other.deliveryWindow = own' })).slice(0, 1), ['#consumers/cns_b?binding=b3']);
    assert.deepEqual((await target(expiry, { consumerId: 'cns_fw', bindingId: 'gone' })).slice(0, 3), ['reload-view', '', '']);
    // An invalid own window is that of a certificate, an invalid window of the system is the system's.
    assert.deepEqual((await target(invalid, { consumerId: 'cns_fw', certificateId: 'crt_2' }, { change: 'second.deliveryWindow = own' })).slice(0, 3), editor('b2'));
    assert.deepEqual((await target(invalid, { consumerId: 'cns_b', certificateId: 'crt_3' }, { change: 'other.deliveryWindow = own' })).slice(0, 1), ['#consumers/cns_b?binding=b3']);
    assert.deepEqual((await target(invalid, { consumerId: 'cns_fw', certificateId: 'crt_gone' })).slice(0, 3), ['reload-view', '', '']);
    const other = await target(invalid, { consumerId: 'cns_b' });
    assert.equal(other[0], '#consumers/cns_b');
    assert.match(other[3], /This is the window of Night group\. Nothing is delivered/);
    const some = await target(invalid, { consumerId: 'cns_fw' }, { change: 'second.deliveryWindow = own' });
    assert.deepEqual(some.slice(0, 3), editor(''));
    assert.match(some[3], /The places that follow this window get nothing by themselves until it is correct\. Those with a window of their own are not affected/);
    assert.match((await target(invalid, { consumerId: 'cns_fw' }, { change: 'first.deliveryWindow = second.deliveryWindow = own' }))[3], /holds none of them now/);
    // The row speaks of another cause first: the alert itself still says which window it means.
    assert.deepEqual((await target(invalid, {}, { cause: 'something_else', named: 'crt_2', change: 'second.deliveryWindow = own' })).slice(0, 3), editor('b2'));
    assert.deepEqual((await target(expiry, {}, { cause: 'something_else', named: 'gone' })).slice(0, 3), ['reload-view', '', '']);
    // The group from the link is the one whose window opens.
    const there = await run(`const data = await Vernimp.views.system.load({ id: 'cns_b', binding: 'b3' }); return data.id`);
    assert.equal(there, 'cns_b');
  });

  await t.test('no window says what holds for the places that have their own', async () => {
    const words = (change) => run(`await make(); const [b] = world.consumer.bindings, own = { days: 'off', state: 'open', revision: 'off' }; delete world.consumer.deliveryWindow; ${change};
      return [...(await show()).querySelectorAll('.system-settings li')].map(window.words).find((x) => x.startsWith('Maintenance window'))`);
    assert.match(await words(''), /None\. New versions are delivered at any time\./);
    assert.match(await words("world.consumer.bindings.push({ ...structuredClone(b), id: 'b2', deliveryWindow: own })"), /None\. New versions are delivered at any time where a place has no window of its own\./);
    assert.match(await words('b.deliveryWindow = own; world.consumer.bindings = [b]'), /None\. Every place here has a window of its own\./);
    assert.match(await words("world.consumer.deliveriesHeld = { until: '2042-01-01T00:00:00Z', blackout: { name: 'Year end' } }"), /None\. Blackout period “Year end”\. Nothing new is delivered until/);
  });

  await t.test('viewers and team managers see a blocked place without instructions to edit its window', async () => {
    const { inside } = JSON.parse(readFileSync(new URL('./one-minute-window.json', import.meta.url), 'utf8'));
    for (const role of ['viewer', 'scoped']) {
      const result = await run(`const user = Vernimp.app.session.user, was = user.role;
        try {
          user.role = '${role}';
          const teams = user.role === 'viewer' ? [] : [{ id: 't1', name: 'Web', access: 'manage' }];
          await make({ teams, consumer: { ownerTeamId: 't1' }, binding: ${JSON.stringify(inside.place)} });
          const main = await show({ binding: world.place.bindingId, open: 'settings' });
          return [words(main.querySelector('#place-' + world.place.bindingId)), words(main.querySelector('#system-settings')), !!main.querySelector('[data-action=delivery-window]')];
        } finally { user.role = was; }`);
      assert.match(result[0], /12:00 to 12:01 UTC.*Automatic delivery blocked/);
      assert.match(result[1], /12:00 to 12:01 UTC, has to be corrected/);
      assert.doesNotMatch(result[1], /Change it at the place|As soon as a certificate is renewed/);
      assert.equal(result[2], false);
    }
  });

  await t.test('the main button is what removes the cause', async () => {
    const incident = (code, more = {}) => ({ id: 'i1', level: 'amber', failed: false, title: 'T', summary: 'Something is wrong.', cause: { code, summary: '', severity: 'error', evidence: {} }, nextStep: 'The step of the server.',
      page: 'consumers/cns_fw', object: { type: 'consumer', id: 'cns_fw', name: 'Edge firewall' }, certificates: [{ id: 'crt_fw', name: 'fw.example.test', endsAt: null, failed: false }], systems: [], alerts: [{ id: 'a1', condition: code + (code.startsWith('host_') ? '' : ':crt_fw') }], jobs: [], ...more });
    const host = {}, amber = { level: 'amber', code: 'act' };
    // [cause, what there is, the buttons of the answer (* is the main one), a word of the step]
    const causes = [
      ['chain_problem', { place: { chainResult: 'incomplete' } }, ['*Deliver again…'], /full chain/],
      ['chain_problem', { place: { chainResult: 'untrusted' } }, ['*Open the CA settings'], /root certificate/],
      ['chain_problem', { place: { chainResult: 'not_yet_valid' } }, [], /clock/],
      ['name_mismatch', { place: { nameMatch: false } }, ['*Correct the name…'], /covers it/],
      ['credential_rejected', { profile: { status: 'credential_rejected' }, about: { type: 'connection_profile', id: 'con_s1', name: 'Edge firewall' } }, ['*Replace credential…'], /Replace the credential/],
      ['device_identity', {}, ['*This is the replacement…'], /device was replaced/],
      ['device_identity_changed', {}, ['*This is the replacement…'], /device was replaced/],
      ['connection_certificate_expiry', {}, ['*Open the sign-in certificate'], /new certificate for the sign-in/],
      ['connection_certificate_registration_unconfirmed', {}, ['*Test connection…'], /registered/],
      ['restored', {}, ['*Review the restore'], /step of the server/],
      ['not_contacted_since_restore', {}, ['*Test connection…'], /restore/],
      ['host_silent', { host: { trouble: 'silent' } }, [], /its agent run/],
      ['host_identity_expiring', { host }, [], /agent service runs/],
      ['host_identity_expired', { host: { trouble: 'setup', identity_ended: true } }, ['*Install an agent… web01.example.test'], /Run the current setup/],
      ['host_identity_expired', { host: { trouble: 'reinstate', identity_ended: true } }, ['*Compare and resume… web01.example.test'], /compare it and resume it/],
      ['host_identity_expired', { host: { trouble: 'returns', identity_ended: true } }, [], /by itself/],
      ['host_identity_copied', { host: { trouble: 'copied' } }, ['Compare and resume… web01.example.test'], /switch the other off/],
      ['host_inspect_only', { host: { mode: 'inspect' } }, ['*Allow delivery…'], /until you allow it/],
      ['host_suspended_after_restore', { host: { state: 'suspended', trouble: 'restore' } }, ['*Compare and resume… web01.example.test'], /Compare the computer/],
      ['agent_update_retries_exhausted', { host }, ['*Update the agent to 1.2.0…'], /last result/],
      ['delivery_window_expiry', { evidence: { consumerId: 'cns_fw' } }, ['*Change the maintenance window…'], /deliver now/],
      // The period is the one of the alert, although another one comes first at this system.
      ['delivery_window_expiry', { consumer: { blackouts: [{ id: 'p1', name: 'Stocktaking', reason: 'x', startsAt: '2041-01-01T00:00:00Z', endsAt: '2041-01-02T00:00:00Z' }] }, evidence: { blackout: 'Year end', startsAt: '2042-02-03T10:00:00Z', opensAt: '2042-02-05T10:00:00Z', endsAt: '2042-02-04T10:00:00Z' } },
        ['*Open the certificate'], /^(?!.*Stocktaking).*in time for a delivery before the blackout period “Year end” starts, .*3 Feb 2042/],
      ['delivery_window_expiry', { evidence: { blackout: 'Year end', startsAt: '2026-01-01T00:00:00Z' } }, ['*Open the certificate'], /During the blackout period “Year end” nothing new is delivered by itself.*choose Deliver now/],
      ['delivery_window_expiry', { evidence: { blackout: 'Year end', startsAt: '2026-01-01T00:00:00Z' }, consumer: { deliveriesHeld: { until: '2042-02-05T10:00:00Z', blackout: { name: 'Year end' } } },
        binding: { id: 'b9', versions: [{ id: 'v9', number: 9, notAfter: '2043-01-01T00:00:00Z' }, { id: 'v8', number: 8, notAfter: '2042-02-04T10:00:00Z' }], deployment: { id: 'd8', state: 'succeeded', mode: 'deploy', versionNumber: 8, endpoints: [], bindings: [{ bindingId: 'b9' }] } } },
        ['*Deliver now…'], /Version 9 is ready and waits.*The one in use ends/],
      ['delivery_window_invalid', { evidence: { consumerId: 'cns_fw' } }, ['*Change the maintenance window…'], /delivered by itself until the window is correct/],
      ['delivery_window_invalid', { evidence: { consumerId: 'cns_fw', certificateId: 'crt_fw' } }, ['*Change the maintenance window…'], /own window of this certificate cannot be used/],
      ['live_stale', { place: { seen: 'stale' } }, ['*Check live'], /can be reached/],
      ['not_serving', { place: { seen: 'other' } }, ['*Deliver the right one…'], /changed it on the system/],
      ['not_serving', { place: { seen: 'stale', error: 'timeout' } }, [], /service runs/],
      ['live_expiring', { place: { seen: 'old', servedVersion: 2 } }, ['*Deliver the right one…'], /newer version/],
      ['live_expiring', {}, ['*Open the certificate'], /not renewed in time/],
      ['approval_missing', { evidence: { first: true, action: 'deliver', consumerId: 'cns_fw', certificateId: 'crt_fw' } }, ['*Approve the first delivery…'], /Read what is delivered/],
      // What this page has no repair for leads to the page the server names.
      ['approval_due', { page: 'certificates/crt_fw', pageName: 'certificate' }, ['*Open certificate'], /step of the server/],
    ];
    for (const [code, { page: at, pageName, about, evidence, ...change }, expected, step] of causes) {
      const row = incident(code, { ...(at && { page: at, pageName }), ...(about && { object: about }) });
      if (evidence) row.cause.evidence = evidence;
      const got = await run(`await make(${JSON.stringify({ ...change, status: amber, incidents: [row] })}); const next = (await show()).querySelector('.answer-next'); return [buttons(next), words(next)]`);
      assert.deepEqual(got[0], expected, `${code} ${JSON.stringify(change)}`);
      assert.match(got[1], step, code);
      // The row is a plain link. It names the button of the page where the server's facts name it, and nothing else.
      const main = expected.find((b) => b.startsWith('*'))?.slice(1).replace(/ web01.*/, '');
      const named = ['credential_rejected', 'host_identity_expired', 'host_suspended_after_restore', 'approval_missing'].includes(code) && main;
      assert.deepEqual(await run('return nextIn()'), [named || 'See what to do', '#systems/con_s1', 'class,href'], `${code} ${JSON.stringify(change)}`);
      assert.doesNotMatch(got[1], /\bhosts?\b|\bworker|\bconsumer|\bbinding|\bendpoint|\benroll|[{}]/i, code);
    }
    // Without an incident the page finds the same step itself.
    for (const [place, expected] of [[{ chainResult: 'incomplete' }, ['*Deliver again…']], [{ chainResult: 'not_yet_valid' }, []], [{ seen: 'other' }, ['*Deliver the right one…']], [{ seen: 'stale' }, ['*Check live']], [{}, []]])
      assert.deepEqual(await run(`await make({ place: ${JSON.stringify(place)} }); const next = (await show()).querySelector('.answer-next'); return next ? buttons(next) : []`), expected, JSON.stringify(place));
    // Nothing was delivered yet: a person starts it from the list and from the page with the same words, or VERNIMP does it by itself.
    for (const [level, words, main] of [['amber', 'Deliver it', ['*Deliver…']], ['grey', 'Delivers it by itself', null]]) {
      const got = await run(`await make({ place: { seen: 'cannot', installed: 'undelivered', nextBy: '${level === 'amber' ? 'person' : 'vernimp'}', checkedAt: null, servedVersion: 0, servedNotAfter: null }, status: { level: '${level}', code: 'undelivered' }, binding: { deployment: null } });
        const div = document.createElement('div'); Vernimp.ui.put(div, Vernimp.views.systems.render(await Vernimp.views.systems.load({}), {})); const page = await show();
        return [words(div.querySelector('td[data-label=Next]')), words(page.querySelector('.answer-says')), buttons(page.querySelector('.answer-next') || document.createElement('i')), words(page)]`);
      assert.deepEqual(got.slice(0, 2), [words, 'Nothing was delivered here yet.']);
      if (main) assert.deepEqual(got[2], main);
      assert.doesNotMatch(got[3], /is installed here|Right certificate/);
    }
    // It was requested and nobody approved it. The page asks for exactly that, also before any alert is there.
    const unapproved = await run(`await make({ place: { seen: 'cannot', installed: 'undelivered', nextBy: 'person', checkedAt: null, servedVersion: 0, servedNotAfter: null }, status: { level: 'amber', code: 'undelivered' },
      binding: { deployment: null, firstDelivery: 'automatic', waiting: { state: 'person', action: 'approve', problem: { code: 'first_delivery_approval', message: 'The first delivery needs an approval.' } } } });
      const next = (await show()).querySelector('.answer-next'); return [buttons(next), words(next)]`);
    assert.deepEqual(unapproved[0], ['*Approve the first delivery…']);
    assert.match(unapproved[1], /needs an approval/);
    // While VERNIMP tries again by itself, the page says when and offers not to wait. It never says what happens if nobody acts.
    const end = new Date(Date.now() + 5 * 864e5).toISOString(), due = new Date(Date.now() + 36e5).toISOString();
    for (const planned of [true, false]) {
      const redelivery = { state: planned ? 'scheduled' : 'exhausted', restored: true, attempts: 1, limit: 10, nextAttemptAt: planned ? due : null, note: 'No further attempt follows.' };
      const row = { ...incident('rejected', { failed: true, firstEnd: end, certificates: [{ id: 'crt_fw', name: 'fw.example.test', endsAt: end, failed: true }], nextAttemptAt: redelivery.nextAttemptAt, jobs: [{ id: 'job_back', kind: 'deploy' }] }), level: 'red' };
      row.cause.evidence = { redelivery };
      const got = await run(`await make({ place: { seen: 'old' }, status: { level: 'red', code: 'failed' }, incidents: [${JSON.stringify(row)}], binding: { redelivery: ${JSON.stringify(redelivery)} } });
        Object.assign(world.consumer.bindings[0].deployment, { jobId: 'job_back', state: 'rolled_back', failure: ${JSON.stringify(row.cause)} });
        const div = document.createElement('div'); Vernimp.ui.put(div, Vernimp.views.systems.render(await Vernimp.views.systems.load({}), {})); const answer = (await show()).querySelector('.answer');
        return [words(div.querySelector('td[data-label=Next]')), buttons(answer.querySelector('.answer-next')), words(answer)]`);
      assert.deepEqual(got.slice(0, 2), ['See why it failed', ['*Deliver again…']], redelivery.state);
      assert.equal(/VERNIMP tries again by itself/.test(got[2]), planned, got[2]);
      assert.equal(/If nobody acts/.test(got[2]), !planned, got[2]);
    }
    // A row of the bell opens the page with the repair: the system for a delivery to it, the order for an order.
    const stopped = { ...incident('credential_rejected'), id: 'connection_profile:c1:credential', page: 'jobs/j1', systems: [{ id: 's1', name: 'Edge firewall' }], jobs: [{ id: 'j1', kind: 'deploy' }] };
    assert.deepEqual(await run(`const m = Vernimp.parts.matter, i = ${JSON.stringify(stopped)}; return [m(i).title, m(i).href, m({ ...i, jobs: [{ id: 'j1', kind: 'issue' }] }).href, m({ ...i, systems: [...i.systems, { id: 's2', name: 'B' }] }).href, m({ ...i, page: 'alerts' }).href]`),
      ['Edge firewall rejects its credential', '#systems/s1', '#jobs/j1', '#jobs/j1', '#alerts?alert=a1']);
    // A certificate near its end that renews as planned was not forgotten.
    const near = await run(`await make({ place: { servedNotAfter: '${end}' }, status: { level: 'red', code: 'ends_soon' } }); const call = Vernimp.api.call;
      Vernimp.api.call = async (name, options) => ({ ...(await call(name, options)), ...(name === 'certificate' && { servedNotAfter: '${end}', next: { kind: 'renew', at: '${due}' } }) });
      try { return words((await show()).querySelector('.answer-next')); } finally { Vernimp.api.call = call; }`);
    assert.match(near, /^Nothing to do\. Renews \d+ \w+ \d{4}\.$/);
    // A viewer sees what is wrong and gets no button that the server would refuse.
    assert.deepEqual(await run(`await make(${JSON.stringify({ profile: { status: 'credential_rejected' }, status: amber, incidents: [incident('credential_rejected')] })});
      const user = Vernimp.app.session.user, was = user.role; user.role = 'viewer'; try { const main = await show(); return [buttons(main.querySelector('.answer-next')), !!main.querySelector('[data-action=remove-system],[data-action=deliver],[data-action=redeploy]:not(:disabled)')] } finally { user.role = was }`), [[], false]);
  });

  await t.test('a renewal belongs to the certificate that the answer speaks about, and an old check asks for a new one', async () => {
    const day = 864e5, at = (ms) => new Date(Date.now() + ms).toISOString();
    // Two certificates on one system. The first one is the reason of the state, the other one is seen live and healthy.
    const other = { bindingId: 'bnd_other', label: 'Second listener', endpoint: 'fw.example.test:8443', serverName: 'fw.example.test', certificate: { id: 'crt_other', name: 'other.example.test' }, system: { id: 'con_s1', name: 'Edge firewall' }, consumerId: 'cns_fw',
      seen: 'right', currentVersion: 1, servedVersion: 1, servedNotAfter: at(2 * day), checkedAt: at(-3600e3), attemptedAt: at(-3600e3), chainResult: 'trusted', nameMatch: true, installed: 'unknown', installedVersion: 0, installedAt: null };
    const seen = (place, code, more = '') => run(`await make({ place: ${JSON.stringify(place)}, more: [${JSON.stringify(other)}], status: { level: 'red', code: '${code}' }${more} }); const asked = [], call = Vernimp.api.call;
      Vernimp.api.call = async (name, o) => { if (name !== 'certificateWithDestinations') return call(name, o); asked.push(o.params.id); return { ...(await call(name, { params: { id: 'crt_fw' } })), id: o.params.id, notAfter: '${at(-day)}', servedNotAfter: '${at(-day)}', actions: { forceRenew: { allowed: true } } }; };
      try { const answer = (await show()).querySelector('.answer'), renew = answer.querySelector('[data-action=reissue-deliver]'); return { asked, renew: renew?.dataset.id || '', buttons: buttons(answer.querySelector('.answer-next')), says: words(answer.querySelector('.answer-says')), next: await nextIn() }; } finally { Vernimp.api.call = call; }`);
    const ended = at(-3600e3), link = '#systems/con_s1?place=bnd_fw_admin';
    const live = await seen({ servedNotAfter: ended }, 'ended');
    assert.deepEqual([live.asked, live.renew, live.next.slice(0, 2)], [['crt_fw'], 'crt_fw', ['See what to do', link]]);
    assert.match(live.says, /served here ended on/);
    // Seen two days ago with an older version that has ended since. That proves nothing about now, so nothing is renewed.
    const stale = await seen({ seen: 'stale', servedVersion: 2, checkedAt: at(-2 * day), attemptedAt: at(-2 * day), servedNotAfter: ended }, 'ended');
    assert.deepEqual([stale.asked, stale.renew, stale.buttons, stale.next.slice(0, 2)], [[], '', ['*Check live'], ['Check live', link]]);
    assert.match(stale.says, /^An older version was served on .* It ended on .* Now it is not known\.$/);
    // Also when something else waits here: that stays below, with its own button.
    const beside = await seen({ seen: 'stale', checkedAt: at(-2 * day), attemptedAt: at(-2 * day), servedNotAfter: ended }, 'ended', `, incidents: [{ id: 'certificate:crt_other:approval', level: 'amber', title: 'Approval needed', summary: 'It waits.', cause: null, nextStep: '', page: '', object: {}, certificates: [{ id: 'crt_other' }], systems: [], alerts: [], jobs: [] }]`);
    assert.deepEqual([beside.buttons, beside.renew, beside.next[0]], [['*Check live', 'Approve renewal…'], '', 'Check live']);
    // What ends soon is said first, not the other place that is wrong too.
    const soon = await seen({ servedNotAfter: at(3 * day) }, 'ends_soon', `, get more() { return [${JSON.stringify({ ...other, seen: 'other', servedNotAfter: at(90 * day) })}]; }`);
    assert.deepEqual([soon.asked, soon.renew], [['crt_fw'], 'crt_fw']);
    assert.match(soon.says, /^The certificate that is served here ends on/);
    // An older version needs its delivery, not a renewal.
    assert.deepEqual((await seen({ seen: 'old', servedVersion: 2, servedNotAfter: at(day) }, 'ends_soon')).asked, []);
  });

  await t.test('the check covers every group of the page, and its result counts all of them', async () => {
    const got = await run(`await make(); world.group = { ...JSON.parse(JSON.stringify(world.consumer).replaceAll('bnd_fw_admin', 'bnd_two')), id: 'cns_two', name: 'Second group' }; world.group.bindings.length = 1;
      world.more = [{ ...world.place, bindingId: 'bnd_two', consumerId: 'cns_two' }]; const main = await show(); Vernimp.app.reload = () => {};
      await Vernimp.actions.run('check-system', main.querySelector('[data-action=check-system]')); return [world.probes, words(document.querySelector('#toast'))]`);
    assert.deepEqual(got[0], ['cns_fw/bnd_fw_admin', 'cns_two/bnd_two']);
    assert.match(got[1], /The check passed/);
  });

  await t.test('the time of the next attempt names its delivery, and a past one is due', async () => {
    const end = new Date(Date.now() + 5 * 864e5).toISOString();
    const row = (more) => ({ id: 'connection_profile:con_s1:unreachable', level: 'red', title: 'T', summary: 'It does not answer.', cause: { code: 'x', evidence: {} }, nextStep: '', page: '', object: { type: 'connection_profile', id: 'con_s1', name: 'Edge firewall' }, certificates: [{ id: 'crt_fw', name: 'fw.example.test', endsAt: end, failed: false }], systems: [], alerts: [], jobs: [], firstEnd: end, ...more });
    const says = (ms, system) => run(`await make({ status: { level: 'red', code: 'failed' }, incidents: [${JSON.stringify(row({ nextAttemptAt: new Date(Date.now() + ms).toISOString(), nextAttemptOf: { certificate: { id: 'c', name: 'mail.example.test' }, system } }))}] }); return words((await show()).querySelector('.answer'))`);
    const here = { id: 'con_s1', name: 'Edge firewall' }, there = { id: 's2', name: 'Mail relay' };
    const later = await says(36e5, here), due = await says(-6e4, here), elsewhere = await says(36e5, there);
    assert.match(later, /VERNIMP tries again by itself .* for mail\.example\.test on Edge firewall\./);
    assert.match(due, /The next attempt for mail\.example\.test on Edge firewall is due\./);
    assert.doesNotMatch(later + due, /If nobody acts/);
    // Another system is tried again. Here nothing happens by itself.
    assert.match(elsewhere, /on Mail relay\./); assert.match(elsewhere, /If nobody acts/);
    assert.equal(await run(`const d = document.createElement('div'); Vernimp.ui.put(d, Vernimp.parts.planned({ kind: 'attempt', at: '2020-01-01T00:00:00Z' })); return words(d)`), 'Its next attempt is due');
  });

  await t.test('the list and the page ask for the same permission', async () => {
    // A manager of the team adds the first certificate. Whoever only reads gets no step.
    const as = (role, change, more = '') => run(`await make(${JSON.stringify(change)}); const user = Vernimp.app.session.user, was = user.role; user.role = '${role}'; ${more}
      try { const next = (await show()).querySelector('.answer-next'); return [await nextIn(), next ? buttons(next) : [], next?.querySelector('a')?.getAttribute('href') || ''] } finally { user.role = was; delete Vernimp.app.session.activeTenantId; delete Vernimp.app.session.platformAdmin; }`);
    const team = { empty: true, teams: [{ id: 't1', name: 'Web', access: 'manage', connections: [{ id: 'con_s1', name: 'Edge connection' }] }], consumer: { ownerTeamId: 't1', connection: 'Edge connection', connectionProfileId: '' } };
    const [listed, page, to] = await as('scoped', team);
    assert.deepEqual([listed.slice(0, 2), page], [['Add a certificate…', '#systems/con_s1'], ['*Add a certificate…']]);
    // The button opens the guided steps for the connection of the team.
    assert.match(to, /^#secure\/system\/con_s1\?/); assert.match(to, /team=t1/);
    assert.deepEqual((await as('scoped', { ...team, teams: [{ ...team.teams[0], access: 'read' }] })).slice(0, 2), [['—'], []]);
    // The console itself belongs to all tenants.
    const own = { via: 'this_server', empty: true };
    assert.deepEqual((await as('admin', own))[1], ['*Choose a certificate…']);
    assert.deepEqual((await as('admin', { ...own, consumer: { platformAdminNeeded: true } }, `Vernimp.app.session.activeTenantId = 't';`)).slice(0, 2), [['—'], []]);
  });

  await t.test('the certificate that is served is one row with its three checks', async () => {
    const got = await run(`await make({ place: { chainResult: 'incomplete' }, status: { level: 'amber', code: 'not_accepted' } }); const box = (await show({ binding: world.place.bindingId })).querySelector('.place-rows > li');
      return [[...box.querySelectorAll(':scope > .fold > .fold-body > .definition dt')].map(words), [...box.querySelectorAll('.place-checks li')].map(words), (words(document.querySelector('#main')).match(/right certificate/gi) || []).length]`);
    assert.deepEqual(got, [['Should be served', 'Is served', 'Since', 'Maintenance window', 'Last delivery'], ['It is the right certificate', 'Its chain is incomplete', 'It covers fw.example.test'], 1]);
  });

  await t.test('an administrator reads computer and system, never the words of the parts behind them', async () => {
    for (const [change, params] of [[{}, { binding: 'bnd_fw_admin' }], [{ profile: { status: 'credential_rejected' } }, {}], [{ empty: true }, {}], [{ alone: true, empty: true }, {}]]) {
      const text = await run(`await make(${JSON.stringify(change)}); return words(await show(${JSON.stringify(params)}))`);
      assert.doesNotMatch(text, /.{0,40}\b(hosts?|workers?|consumers?|bindings?|endpoints?|enroll\w*)\b.{0,30}/i, JSON.stringify(change));
    }
  });

  await t.test('whoever may only read gets no button that never works, and an opened place takes the focus', async () => {
    const seen = JSON.parse(await page.eval(`(async () => { const user = Vernimp.app.session.user, was = user.role, out = {};
      for (const role of ['admin', 'viewer']) { user.role = role; await make(); const main = await show({ binding: world.place.bindingId });
        out[role] = { check: main.querySelectorAll('[data-action="probe-binding"]').length, off: main.querySelectorAll('button:disabled').length, folds: [...main.querySelectorAll('.system-folds summary')].map(words).pop(), match: [...main.querySelectorAll('[data-match]')].map((e) => e.parentElement.id + e.parentElement.open) }; }
      user.role = was; return JSON.stringify(out); })()`));
    assert.ok(seen.admin.check > 0); assert.match(seen.admin.folds, /^Settings and removal/);
    assert.deepEqual([seen.viewer.check, seen.viewer.off], [0, 0]); assert.match(seen.viewer.folds, /^Settings(?! and removal)/);
    assert.deepEqual(seen.admin.match, ['place-bnd_fw_admintrue']);
  });
  await t.test('nothing the old pages could do is lost', async () => {
    const has = (selector) => `[...document.querySelectorAll('#main ${selector}, #modal ${selector}')].length > 0`;
    const act = (name, more = '') => `[data-action="${name}"]${more}`, to = (part) => `a[href*="${part}"]`;
    // [the old page and action, where it is now]
    const pages = {
      'a system behind a connection': [{}, { binding: 'bnd_fw_admin' }, [
        ['Consumer: pause and resume', act('pause-consumer')], ['Consumer: maintenance window', act('delivery-window')], ['Consumer: rename', act('rename-consumer')], ['Consumer: add a binding', to('#secure')],
        ['Consumer: remove or archive', act('remove-system')], ['Consumer: move to another connection', act('move-consumer')], ['Consumer: review old versions', to('consumers/retention?consumer=')],
        ['Binding: check live', act('probe-binding')], ['Binding: preview', act('preview')], ['Binding: redeploy', act('redeploy')], ['Binding: import only', act('import')], ['Binding: roll back', act('rollback')],
        ['Binding: switch certificate', act('switch-binding')], ['Binding: edit endpoints', act('edit-endpoints')], ['Binding: remove', act('remove-binding')], ['Binding: its certificate', to('#certificates/crt_fw')], ['Binding: its delivery', to('#deployments/')],
        ['Connection: test', act('test-connection')], ['Connection: replace credential', act('replace-connection')], ['Connection: change the port', act('replace-connection', '[data-port]')], ['Connection: connect another device', act('change-management-address')],
        ['Connection: pinned keys', to('/pins')], ['Connection: edit', to('/edit')], ['Connection: delete', act('remove-system')]]],
      'a rejected credential': [{ profile: { status: 'credential_rejected' } }, {}, [['Connection: test the stored credential again', act('test-connection', '[data-stored="yes"]')], ['Connection: replace credential', act('replace-connection')]]],
      'a computer with an agent': [{ host: {} }, {}, [
        ['Host: inspect now', act('inspect-host')], ['Host: only inspect', act('host-mode', '[data-mode=inspect]')], ['Host: update the agent', act('update-host-agent')], ['Host: update policy', act('host-agent-update-policy')],
        ['Host: request a certificate', to('#requests?host=')], ['Host: rename', act('rename-host')], ['Host: remove', act('revoke-host')], ['Host: service roles', act('review-host-roles')], ['Host: add a service', to('#secure')]]],
      'a computer that only inspects': [{ host: { mode: 'inspect' } }, {}, [['Host: allow delivery', act('host-mode', '[data-mode=deliver]')]]],
      'a new computer': [{ host: { state: 'pending', mode: 'inspect' }, alone: true, empty: true }, {}, [['Host: review and confirm', act('review-host')]]],
      'a new computer without a code': [{ host: { state: 'pending', mode: 'inspect', enrollmentMethod: 'adoption' }, alone: true, empty: true }, {}, [['Host: adopt', act('adopt-host')]]],
      'a computer after a restore': [{ host: { state: 'suspended', trouble: 'restore' } }, {}, [['Host: reinstate', act('reinstate-host')]]],
      'the console itself': [{ via: 'this_server' }, {}, [['Consumer: add a binding', to('#consumers/cns_fw/bind')]]],
      'the console itself without a certificate': [{ via: 'this_server', empty: true }, {}, [['Consumer: add the first binding', to('#consumers/cns_fw/bind')]]],
      'a removed computer': [{ host: { state: 'revoked' } }, {}, [['Host: delete permanently', act('delete-host')]]],
    };
    const lost = [];
    for (const [what, [change, params, list]] of Object.entries(pages)) {
      await run(`await make(${JSON.stringify(change)}); await show(${JSON.stringify(params)})`);
      for (const [was, selector] of list) if (!await page.eval(has(selector))) lost.push(`${what}: ${was}`);
    }
    // The two lists and their dialogs.
    const lists = {
      systems: [['Consumers: add', to('#secure')], ['Consumers: pause', act('pause-consumer')], ['Consumers: rename', act('rename-consumer')], ['Consumers: retention', to('#consumers/retention')], ['Connections: add', to('#consumers/connections/new')]],
      agents: [['Hosts: downloads', act('agent-downloads')], ['Hosts: LDAPS overview', to('show=ldaps')], ['Hosts: codes for many', act('agent-codes')], ['Hosts: inspect', act('inspect-host')], ['Hosts: agent address', to('#settings/address')]],
    };
    for (const [name, list] of Object.entries(lists)) {
      await run(`await make(${JSON.stringify(name === 'agents' ? { host: {} } : {})}); const d = await Vernimp.views.${name}.load({}); Object.assign(Vernimp.current, { name: '${name}', params: {}, data: d }); Vernimp.ui.put(document.querySelector('#main'), Vernimp.views.${name}.render(d, {}))`);
      for (const [was, selector] of list) if (!await page.eval(has(selector))) lost.push(`${name}: ${was}`);
    }
    assert.deepEqual(lost, []);
  });

  await t.test('a removal that stops says what is left, and the same button finishes it', async () => {
    const press = `const wait = async (done) => { for (let i = 0; i < 100 && !done(); i++) await new Promise((r) => setTimeout(r, 10)); };
      const open = async () => { await show(); Vernimp.app.reload = () => { window.reloads = (window.reloads || 0) + 1; }; await Vernimp.actions.run('remove-system', { dataset: { id: world.profile.id } }); };
      const type = () => { const i = document.querySelector('#remove-system-name'); i.value = 'Edge firewall'; i.dispatchEvent(new Event('input', { bubbles: true })); };
      const send = async () => { const b = document.querySelector('#remove-system-submit'); b.click(); await wait(() => !b.isConnected || b.textContent === 'Remove system' || !document.querySelector('#modal').open); };
      const result = () => words(document.querySelector('#remove-system-result'));`;
    const direct = [['removeBinding', 'the place Administrative HTTPS listener, its settings for deliveries, the connection'], ['removeConsumer', 'its settings for deliveries, the connection'], ['deleteConnectionProfile', 'the connection']];
    const agent = [['removeBinding', /^the place .*, its settings for deliveries, the access of the agent$/], ['removeConsumer', 'its settings for deliveries, the access of the agent'], ['revokeHost', 'the access of the agent']];
    for (const [change, steps] of [[{}, direct], [{ host: {} }, agent]]) for (const [step, left] of steps) for (const how of ['offline', 'refused', 'lost']) {
      const what = `${change.host ? 'agent' : 'direct'}: ${step} ${how}`;
      const got = await run(`${press} await make(${JSON.stringify(change)}); await open(); type(); world.fail = { ${step}: '${how}' }; await send();
        const first = result(), enabled = document.querySelector('#remove-system-submit')?.disabled === false; world.fail = {}; world.calls = [];
        if (document.querySelector('#modal').open) await send();
        return { first, enabled, open: document.querySelector('#modal').open, removed: [...world.removed].sort(), again: world.calls.filter((c) => /^(remove|delete|revoke)/.test(c)), hash: location.hash }`);
      assert.equal(got.open, false, what);
      assert.equal(got.hash, '#systems', what);
      assert.deepEqual(got.removed, ['bnd_fw_admin', 'cns_fw', change.host ? 'h1' : 'con_s1'].sort(), what);
      const index = steps.findIndex(([name]) => name === step);
      // Nothing is done twice: a step whose answer was lost is seen as done.
      assert.deepEqual(got.again, steps.slice(how === 'lost' ? index + 1 : index).map(([name]) => name), what);
      if (how === 'lost' && index === steps.length - 1) continue; // it was the last one, so the system is gone
      assert.ok(got.enabled, what);
      const said = /Still here: (.*?)\. “Remove system”/.exec(got.first)?.[1];
      const expected = how === 'lost' ? steps[index + 1][1] : left;
      if (expected instanceof RegExp) assert.match(said, expected, what); else assert.equal(said, expected, what);
      assert.match(got.first, how === 'refused' ? /An update holds changes for now/ : /The server did not answer/, what);
      assert.match(got.first, index === 0 && how !== 'lost' ? /was not removed\./ : /was not removed completely\./, what);
    }
    // Without any connection nothing is claimed about what is left.
    assert.match(await run(`${press} await make(); await open(); type(); world.fail = { removeConsumer: 'offline', get system() { return world.calls.includes('removeConsumer') && 'offline'; } }; await send(); return result()`), /What is left is not known until the server answers/);
    // Reload after each step: the page says what is there, and its removal starts from there.
    for (const [removed, says, list] of [[['bnd_fw_admin'], /manages no certificate here/, ['Its settings for deliveries', 'The connection and its stored credential']], [['bnd_fw_admin', 'cns_fw'], /manages no certificate here/, ['The connection and its stored credential']]]) {
      const got = await run(`${press} await make(); world.removed = new Set(${JSON.stringify(removed)}); await open(); const page = words(document.querySelector('.answer-says')), list = [...document.querySelectorAll('#modal .spaced-list li')].map(words); type(); await send(); return { page, list, removed: world.removed.size }`);
      assert.match(got.page, says);
      assert.deepEqual(got.list, list);
      assert.equal(got.removed, 3);
    }
    // Something that nobody reviewed is not removed, and closing the dialog stops the rest.
    const added = await run(`${press} await make(); await open(); type(); world.consumer.bindings.push({ ...world.consumer.bindings[0], id: 'new' }); await send(); return [result(), world.removed.size, document.querySelector('#remove-system-submit').disabled]`);
    assert.match(added[0], /added here after you opened/);
    assert.doesNotMatch(added[0], /goes on where it stopped/); // the list in the dialog is not the whole one any more
    assert.deepEqual(added.slice(1), [0, true]);
    const closed = await run(`${press} await make(); await open(); type(); const answer = Vernimp.api.call; Vernimp.api.call = async (n, o) => { const r = await answer(n, o); if (n === 'removeBinding') Vernimp.ui.closeModal(); return r; };
      const b = document.querySelector('#remove-system-submit'); window.reloads = 0; b.click(); await wait(() => window.reloads); Vernimp.api.call = answer; return [[...world.removed], words(document.querySelector('#toast'))]`);
    assert.deepEqual(closed[0], ['bnd_fw_admin']);
    assert.match(closed[1], /not removed completely\. Still here: its settings for deliveries, the connection/);
    // A late answer does not move or reload the page that somebody opened meanwhile.
    for (const fail of ['', 'offline']) {
      const late = await run(`${press} await make(); await open(); type(); const answer = Vernimp.api.call, token = Vernimp.current.token; location.hash = '#activity-elsewhere'; await wait(() => Vernimp.current.token !== token); const here = location.hash; await open(); type(); window.reloads = 0;
        Vernimp.api.call = async (n, o) => { if (n !== 'deleteConnectionProfile') return answer(n, o); Vernimp.ui.closeModal(); Vernimp.current.token++; if ('${fail}') throw new Vernimp.api.ApiError('', { unreachable: true }); return answer(n, o); };
        document.querySelector('#remove-system-submit').click(); await wait(() => /was (not )?removed/.test(words(document.querySelector('#toast'))) && !document.querySelector('#modal').open); await new Promise((r) => setTimeout(r, 50)); Vernimp.api.call = answer; return [location.hash === here, window.reloads]`);
      assert.deepEqual(late, [true, 0], fail || 'done');
    }
    // As strict as before: the name has to be typed, and only somebody who manages can open it.
    assert.deepEqual(await run(`${press} await make(); await open(); const b = document.querySelector('#remove-system-submit'), i = document.querySelector('#remove-system-name'); const before = b.disabled; i.value = 'Edge'; i.dispatchEvent(new Event('input', { bubbles: true })); const part = b.disabled; Vernimp.ui.closeModal();
      const user = Vernimp.app.session.user, was = user.role, seen = []; for (const role of ['viewer', 'operator', 'scoped']) { user.role = role; world.teams = []; await open().catch(() => {}); seen.push(document.querySelector('#modal').open); } user.role = was; return [before, part, seen, world.removed.size]`), [true, true, [false, false, false], 0]);
  });

  await t.test('a hold is named with the page that settles it, and nothing can be removed', async () => {
    const holds = [
      [{ consumer: { actions: { remove: { allowed: false, reason: '2 open certificate requests name it.' } } } }, /certificate request/, '#requests'],
      [{ approvals: [{ state: 'active', objects: [{ type: 'consumer', id: 'cns_fw' }] }] }, /approval names this system/, '#approvals'],
      [{ consumer: { discoveryDrafts: [{ certificateName: 'x.example.test', sightingId: 's1' }], actions: { remove: { allowed: true } } } }, /draft plans/, '#discovery/sightings/s1'],
    ];
    for (const [change, words, href] of holds) {
      const got = await run(`await make(${JSON.stringify(change)}); await show(); await Vernimp.actions.run('remove-system', { dataset: { id: world.profile.id } }); const m = document.querySelector('#modal'); const r = [words(m), !!m.querySelector('form'), !!m.querySelector('a[href="${href}"]')]; Vernimp.ui.closeModal(); return r`);
      assert.match(got[0], words);
      assert.deepEqual(got.slice(1), [false, true], href);
    }
  });
});
