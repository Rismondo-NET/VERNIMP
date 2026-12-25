import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const now = Date.parse('2026-02-02T00:00:00Z');
const versions = [2, 1].map(number => ({ id: 'v' + number, number, fingerprint: String(number).repeat(64),
  notBefore: '2026-01-01T00:00:00Z', notAfter: '2027-01-01T00:00:00Z' }));

function fixture(role = 'admin') {
  const elements = new Map();
  const get = selector => {
    if (!elements.has(selector)) elements.set(selector, { querySelector: get, focus() {}, querySelectorAll: () => [] });
    return elements.get(selector);
  };
  const V = {
    views: {}, current: {}, app: { session: { user: { role } }, reload() {} },
    api: { isSample: () => false, ApiError: class extends Error {} },
    approvals: { certificatePanel: () => '' }, connections: { identitySummary: () => '' },
    monitor: { versionTrust: () => '' }, templates: { certificateTemplateDetail: () => '' },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, document: { querySelector: get }, URL, URLSearchParams });
  for (const script of ['ui', 'model', 'pieces', 'causes', 'views-teams', 'views-certs']) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
    if (script === 'ui') Object.assign(V.ui, { openEditor: () => get('root'), closeModal() {} });
  }
  V.ui.clock.now = () => now;
  const rows = [];
  const c = V.current.data = { id: 'cert', name: 'Login', names: ['login.test'], actions: {}, dnsProfiles: [],
    environment: 'lab', state: 'valid', currentVersion: 2, totalBindings: 3, rows, versions };
  const deliver = (consumer, v) => {
    const d = { id: consumer.id + v.id, versionNumber: v.number, versionFingerprint: v.fingerprint, versionId: v.id,
      consumerId: consumer.id, certificateId: c.id, mode: 'deploy', state: 'succeeded', stage: 'verified',
      jobId: 'job-' + consumer.id + v.id, bindings: [] };
    for (const b of consumer.bindings) {
      b.deployment = d;
      d.bindings.push({ bindingId: b.id, state: 'verified', verifiable: true });
      b.endpoints = [{ host: b.id + '.test', port: 443, checkedAt: '2026-02-01T12:00:00Z',
        configuredReadAt: '2026-02-01T11:00:00Z', configuredFingerprint: v.fingerprint,
        servedFingerprint: v.fingerprint, fingerprintMatch: true, chainResult: 'trusted', nameMatch: true }];
    }
    return d;
  };
  for (const id of ['east', 'west']) {
    const consumer = { id, name: id + ' <proxy>', environment: 'lab', bindings: [], manifest: { capabilities: {} } };
    for (const name of id === 'east' ? ['one', 'two'] : ['three']) {
      const binding = { id: name, certificateId: c.id, certificateName: c.name, kind: 'service', label: name, reviewToken: name, versions };
      consumer.bindings.push(binding);
      rows.push({ consumer, binding, next: { kind: 'none' } });
    }
    deliver(consumer, versions[1]);
  }
  const run = (action, consumer = 'east') => V.actions.run(action, { dataset: { id: c.id, consumer } });
  const plan = () => {
    get('#change-version').value = 'v2';
    get('#change-targets').querySelectorAll = () => [{ value: 'east' }, { value: 'west' }];
    run('plan-version-change');
    get('#change-review').onclick();
  };
  V.views.certificate.load = async () => c;
  const page = () => V.views.certificate.render(c).text;
  return { V, c, get, run, plan, page, deliver, ctx };
}

test('one approval and pinned job per system, then live proof and an exact rollback link', async () => {
  const { V, c, get, plan, page, run, deliver } = fixture();
  assert.match(page(), /Change version…/);
  plan();
  const selection = get('#change-targets').innerHTML;
  assert.equal(selection.match(/type="checkbox"/g).length, 2);
  assert.match(selection, /one.test:443[\s\S]*two.test:443/);
  assert.match(selection, /Version 1 → 2/);
  assert.doesNotMatch(selection, /<proxy>/);
  assert.match(page(), /Review east &lt;proxy&gt;…/);
  assert.doesNotMatch(page(), /Review west &lt;proxy&gt;…/);
  const calls = [];
  V.api.call = async (name, options) => {
    if (name === 'policy') return {};
    assert.equal(name, 'preview');
    assert.equal(options.body.versionNumber, 2);
    return { changes: [], notes: [] };
  };
  V.approvals.perform = async spec => {
    assert.equal(spec.question.versionId, 'v2');
    assert.equal(spec.question.action, 'deliver');
    assert.equal(spec.detailsRequired, true);
    assert.doesNotMatch(spec.body.text, /version-select/);
    await spec.details();
    const [name, options] = spec.request(get('root'));
    assert.equal(name, 'redeploy');
    assert.throws(() => spec.request(get('root')), /no longer current/);
    calls.push(options);
    const id = options.params.id;
    return { deploymentId: id + 'v2', jobId: 'job-' + id + 'v2', created: true };
  };
  await run('change-version-step', 'west');
  await Promise.all([run('change-version-step'), run('change-version-step')]);
  assert.equal(calls.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(calls[0])), { params: { id: 'east' }, body: { bindingId: 'one', versionNumber: 2,
    review: { versionId: 'v2', bindings: ['one', 'two'], previousDeploymentId: 'eastv1' } } });
  assert.match(page(), /Delivery not confirmed/);
  await run('change-version-step', 'west');
  assert.equal(calls.length, 1);
  const d = deliver(c.rows[0].consumer, versions[0]);
  assert.match(page(), /1 of 2 systems verified/);
  assert.match(page(), /#deployments\/eastv2">Review delivery and rollback/);
  assert.match(page(), /Review west &lt;proxy&gt;…/);
  await run('change-version-step', 'west');
  assert.equal(calls.length, 2);
  deliver(c.rows[2].consumer, versions[0]);
  assert.match(page(), /2 of 2 systems verified/);
  d.state = 'rolled_back';
  assert.match(page(), /Rolled back. Review the restored services/);
  assert.doesNotMatch(page(), /All selected services passed/);
  V.current.data = { ...d, state: 'succeeded', actions: { rollback: { allowed: true } } };
  V.approvals.perform = spec => {
    assert.equal(spec.question.deploymentId, 'eastv2');
    assert.equal(spec.request()[0], 'rollbackDeployment');
    assert.equal(spec.request()[1].params.id, 'eastv2');
  };
  run('rollback-delivery');
});

test('one unverified, superseded or unhealthy service stops the next system', async () => {
  const { V, c, plan, page, run, deliver } = fixture();
  plan();
  V.approvals.perform = spec => {
    spec.request({});
    return { deploymentId: 'eastv2', jobId: 'job-eastv2', created: true };
  };
  await run('change-version-step');
  const b = c.rows[1].binding;
  for (const alter of [
    d => d.state = 'running', d => d.state = 'needs_attention', d => d.state = 'rolling_back',
    d => d.jobId = 'another', d => d.bindings[1].state = 'bound', d => d.bindings[1].readBackOnly = true,
    d => d.bindings[0].supersededBy = 'later', d => d.versionId = 'other', d => d.bindings.pop(),
    () => b.endpoints = [], () => b.endpoints[0].chainResult = 'unknown', () => b.endpoints[0].nameMatch = false,
    () => b.endpoints[0].checkedAt = '2026-01-31T12:00:00Z', () => b.endpoints[0].servedFingerprint = versions[1].fingerprint,
    () => b.endpoints[0].configuredFingerprint = versions[1].fingerprint, () => b.reviewToken = 'changed',
  ]) {
    alter(deliver(c.rows[0].consumer, versions[0]));
    assert.doesNotMatch(page(), /Review west &lt;proxy&gt;…/, String(alter));
  }
});

test('only submitted steps need a recent probe on every endpoint, and Check live can restore progress', async () => {
  const { V, c, plan, run, page, deliver } = fixture();
  const old = '2026-01-28T12:00:00Z';
  for (const { binding } of c.rows) Object.assign(binding.endpoints[0], { configuredReadAt: old, checkedAt: old });
  plan();
  assert.match(page(), /Review east &lt;proxy&gt;…/);
  V.approvals.perform = spec => {
    spec.request({});
    return { deploymentId: 'eastv2', jobId: 'job-eastv2', created: true };
  };
  await run('change-version-step');
  deliver(c.rows[0].consumer, versions[0]);
  const endpoints = c.rows[1].binding.endpoints;
  const probe = { ...endpoints[0], host: 'second.test', configuredReadAt: old, checkedAt: '2026-01-31T23:59:59.999Z' };
  endpoints.push(probe);
  assert.match(page(), /older than 24 hours.*Check live/);
  assert.doesNotMatch(page(), /Review west &lt;proxy&gt;…/);
  probe.checkedAt = '2026-02-01T00:00:00Z';
  assert.match(page(), /Review west &lt;proxy&gt;…/);
  probe.checkedAt = '2026-02-02T00:00:00.001Z';
  assert.doesNotMatch(page(), /Review west &lt;proxy&gt;…/);
});

test('forward confirmation checks the latest server results and the current list before sending', async () => {
  for (const scenario of ['pause', 'failed probe', 'expired probe', 'changed binding', 'read error', 'local change', 'ok']) {
    const { V, c, plan, run, deliver } = fixture();
    plan();
    V.approvals.perform = spec => {
      spec.request({});
      return { deploymentId: 'eastv2', jobId: 'job-eastv2', created: true };
    };
    await run('change-version-step');
    deliver(c.rows[0].consumer, versions[0]);
    let checked = false, writes = 0;
    V.approvals.perform = async spec => {
      const fresh = structuredClone(c);
      V.views.certificate.load = async () => {
        checked = true;
        if (scenario === 'read error') throw new Error('test read failed');
        return fresh;
      };
      if (scenario === 'pause') fresh.rows[2].consumer.paused = true;
      if (scenario === 'failed probe') fresh.rows[0].binding.endpoints[0].nameMatch = false;
      if (scenario === 'expired probe') V.ui.clock.now = () => now + 13 * 3600e3;
      if (scenario === 'changed binding') fresh.rows[2].binding.reviewToken = 'changed';
      await spec.revalidate();
      if (scenario === 'local change') c.rows[0].binding.endpoints[0].nameMatch = false;
      spec.request({});
      writes++;
    };
    await run('change-version-step', 'west');
    assert.ok(checked || scenario === 'expired probe', scenario);
    assert.equal(writes, Number(scenario === 'ok'), scenario);
  }
});

test('approval dialog checks the list before a new grant and again before dispatch, respecting cancellation', async () => {
  for (const cancelAt of [1, 2, 0]) {
    const { V, get, ctx } = fixture();
    const order = [];
    const modal = get('#modal');
    Object.assign(modal, { addEventListener() {}, removeEventListener() {} });
    get('#action-form').isConnected = true;
    const selectors = new Set(['#modal', '#modal-body', '#action-cancel', '#action-form', '#action-submit', '#action-error', '[data-confirmed]']);
    Object.assign(V.ui, { $: selector => selectors.has(selector) ? get(selector) : null,
      openModal() { modal.open = true; }, closeModal() { modal.open = false; } });
    get('#modal-body').querySelector = () => null;
    ctx.document.getElementById = get;
    V.forms = { CANCELLED: Symbol(), explain: error => error.message };
    V.confirm = { rule: () => ({}), recent: () => true, recentNote: () => '', microsoft: () => false, guarded: (at, send) => send({}) };
    V.api.keyed = () => () => 'synthetic';
    V.api.call = async name => {
      if (['createApproval', 'redeploy'].includes(name)) order.push(name);
      return {};
    };
    vm.runInContext(readFileSync(new URL('../../static/approvals.js', import.meta.url), 'utf8'), ctx);
    const outcome = V.approvals.perform({
      heading: 'Review', confirm: 'Redeploy', declaredNeed: { action: 'deliver', required: 'single_use', named: [] },
      revalidate: async () => {
        order.push('check');
        if (order.filter(x => x === 'check').length === cancelAt) get('#action-cancel').onclick();
      },
      request: () => ['redeploy', { params: {}, body: {} }],
    });
    await new Promise(resolve => setImmediate(resolve));
    get('#action-form').onsubmit({ preventDefault() {} });
    await new Promise(resolve => setImmediate(resolve));
    const expected = ['check', 'createApproval', 'check', 'redeploy'];
    assert.deepEqual(order, expected.slice(0, cancelAt === 1 ? 1 : cancelAt === 2 ? 3 : 4));
    await outcome;
  }
});

test('cancel is safe, lost reply stops the list and navigation cannot resubmit', async () => {
  const { V, plan, run, page } = fixture();
  plan();
  V.approvals.perform = () => null;
  await run('change-version-step');
  assert.match(page(), /Review east &lt;proxy&gt;…/);
  let attempts = 0;
  V.approvals.perform = spec => {
    spec.request({});
    attempts++;
    assert.throws(() => spec.details(), /check Jobs/);
    return null;
  };
  await run('change-version-step');
  await run('change-version-step');
  await run('change-version-step', 'west');
  assert.equal(attempts, 1);
  assert.match(page(), /Outcome unknown/);
  assert.doesNotMatch(page(), /data-action="change-version-step"/);
  V.app.session = { user: { role: 'admin' } };
  assert.doesNotMatch(page(), /Outcome unknown/);
});

test('preview must agree, rollback acknowledgements stay with the reviewed job and a refusal stops the list', async () => {
  const { V, c, plan, run, page } = fixture();
  c.rows[0].consumer.manifest.capabilities.lossy_rollback_notice = 'Check the previous selection';
  plan();
  let review;
  V.approvals.perform = async spec => {
    review = spec;
    V.api.call = async name => name === 'policy' ? {} : { changes: [{ to: versions[1].fingerprint }], notes: [] };
    await spec.details();
  };
  await run('change-version-step');
  assert.ok(review.detailsRequired);
  await assert.rejects(review.details(), /does not match/);
  assert.match(page(), /Review east &lt;proxy&gt;…/);
  let body;
  V.approvals.perform = async spec => {
    // An expired certificate needs no acknowledgement, and it does not come back either.
    V.api.call = async name => name === 'policy' ? { autoRollback: true } : { change: { from: 'a'.repeat(64), to: versions[0].fingerprint },
      changes: [{ to: versions[0].fingerprint }], notes: ['place: Check the previous selection'] };
    const expired = await spec.details();
    assert.match(expired.text, /<dt>Rollback<\/dt><dd>Check the previous selection/);
    assert.doesNotMatch(expired.text, /data-lossy-rollback|back by itself/);
    V.api.call = async name => name === 'policy' ? {} : { changes: [{ to: versions[0].fingerprint }], notes: [],
      lossyRollbackAcknowledgements: { two: 'receipt' } };
    const markup = await spec.details();
    assert.match(markup.text, /data-lossy-rollback="two"/);
    body = spec.request({ querySelectorAll: () => [{ dataset: { lossyRollback: 'two' }, value: 'receipt' }] })[1].body;
    spec.recover({ status: 409 });
  };
  await run('change-version-step');
  assert.equal(body.lossyRollbackAcknowledgements.two, 'receipt');
  assert.match(page(), /Request refused/);
  assert.doesNotMatch(page(), /data-action="change-version-step"/);
});

test('viewer, incomplete inventory, missing grant, paused system, changed scope and expired versions', async () => {
  assert.doesNotMatch(fixture('viewer').page(), /plan-version-change/);
  assert.doesNotMatch(fixture('scoped').page(), /plan-version-change/);
  const { V, c, plan, run, page } = fixture();
  const reason = () => V.model.versionTargets(c, versions[0], now).get('east').reason;
  c.totalBindings++;
  assert.match(reason(), /list of places is incomplete/);
  c.totalBindings--;
  c.rows[0].consumer.paused = true;
  assert.match(reason(), /paused/);
  c.rows[0].consumer.paused = false;
  assert.match(V.model.versionTargets(c, versions[0], Date.parse('2028-01-01')).get('east').reason, /unavailable/);
  plan();
  let called = false;
  V.approvals.perform = () => { called = true; };
  V.views.certificate.load = async () => {
    c.rows[1].binding.reviewToken = 'different';
    return c;
  };
  await run('change-version-step');
  assert.equal(called, false);
  assert.match(page(), /Places changed/);
});

async function changedList(westReply = true) {
  const f = fixture();
  const { V, c, run, plan, deliver } = f;
  const calls = [];
  plan();
  V.approvals.perform = spec => {
    const id = spec.request({})[1].params.id;
    if (id === 'west' && westReply === null) return null;
    return { created: id === 'east' || westReply, deploymentId: id + 'v2', jobId: 'job-' + id + 'v2' };
  };
  const deliveries = {};
  for (const consumer of [c.rows[0].consumer, c.rows[2].consumer]) {
    if (consumer.id === 'west' && westReply === 'not started') break;
    await run('change-version-step', consumer.id);
    const d = deliveries[consumer.id] = deliver(consumer, versions[0]);
    Object.assign(d, { updatedAt: '2026-02-01T12:05:00Z', objectName: 'new', consumerName: consumer.name,
      certificateName: c.name, actions: { rollback: { allowed: true }, checkUpload: { allowed: false } }, rollbackEndpoints: [] });
    for (const b of consumer.bindings) {
      b.rollback = { allowed: true };
      b.endpoints[0].bindingId = b.id;
      Object.assign(V.model.placeOf(d, b.id), { previous: ['old'], kind: b.kind, replaces: 'old' });
    }
  }
  V.api.call = async (name, { params }) => {
    calls.push(name);
    assert.equal(name, 'deployment');
    return structuredClone(Object.values(deliveries).find(d => d.id === params.id));
  };
  const preview = d => {
    const places = d.bindings.filter(p => p.state !== 'planned' && !p.previous.includes(d.objectName))
      .map(p => ({ bindingId: p.bindingId, current: d.objectName, restores: p.replaces }));
    return { action: 'rollback', places, named: [{ type: 'deployment', id: d.id }, ...places.map(p => ({ type: 'binding', id: p.bindingId }))] };
  };
  const writes = [];
  V.approvals.perform = spec => {
    const d = Object.values(deliveries).find(d => d.id === spec.question.deploymentId);
    assert.equal(spec.question.action, 'rollback');
    assert.equal(spec.confirm, 'Roll back');
    assert.ok(spec.noDefault && spec.detailsRequired);
    assert.throws(() => spec.request(), /Review the previous/);
    spec.details(null, preview(d));
    const [name, options] = spec.request();
    assert.equal(name, 'rollbackDeployment');
    assert.equal(options.params.id, d.id);
    writes.push(JSON.parse(JSON.stringify(options.body)));
    assert.throws(() => spec.request(), /check Jobs/);
    return { created: true, jobId: 'restore-' + d.id, deploymentId: d.id };
  };
  function restore(d) {
    d.state = 'rolled_back';
    d.rollbackJobId = 'restore-' + d.id;
    d.updatedAt = '2026-02-01T14:05:00Z';
    d.rollbackEndpoints = [];
    for (const { binding: b } of c.rows.filter(r => r.binding.deployment === d)) {
      const p = V.model.placeOf(d, b.id);
      if (p.state === 'planned' || p.previous.includes('new')) continue;
      p.state = 'restored';
      Object.assign(b.endpoints[0], { configuredFingerprint: versions[1].fingerprint, configuredReadAt: '2026-02-01T13:00:00Z' });
      d.rollbackEndpoints.push({ ...b.endpoints[0], checkedAt: '2026-02-01T14:00:00Z', servedFingerprint: versions[1].fingerprint });
    }
  }
  await run('review-version-rollback');
  return { ...f, ...deliveries, calls, writes, preview, restore };
}

test('reverse delivery order, fresh approval per system and only the places actually changed', async () => {
  const { c, run, page, calls, writes, east, west, restore } = await changedList();
  east.bindings[1].previous = ['new'];
  assert.match(page(), /Next, review west &lt;proxy&gt;/);
  assert.doesNotMatch(page(), /Review rollback for east|<proxy>/);
  await run('rollback-version-step', 'east');
  await run('change-version-step');
  assert.equal(calls.length, 0);
  await Promise.all([run('rollback-version-step', 'west'), run('rollback-version-step', 'west')]);
  assert.deepEqual(writes, [{ jobId: west.jobId, versionId: 'v2', updatedAt: west.updatedAt, bindings: ['three'], restoreBindings: ['three'] }]);
  assert.match(page(), /Rollback job not confirmed/);
  assert.match(page(), /#jobs\/restore-westv2/);
  west.state = 'rolling_back';
  west.rollbackJobId = 'restore-westv2';
  assert.match(page(), /Rollback in progress/);
  await run('review-version-rollback');
  assert.doesNotMatch(page(), /Back to version change|data-action="rollback-version-step"/);
  restore(west);
  assert.match(page(), /Review rollback for east/);
  await run('rollback-version-step');
  assert.deepEqual(writes[1].restoreBindings, ['one']);
  assert.deepEqual(writes[1].bindings, ['one', 'two']);
  restore(east);
  assert.match(page(), /2 of 2 systems restored and checked live/);
  assert.doesNotMatch(page(), /data-action="rollback-version-step"/);
  c.rows[2].binding.reviewToken = 're-paired';
  assert.doesNotMatch(page(), /All changed services passed/);
});

test('a partial list excludes unsent systems and a cancelled rollback review can return to delivery', async () => {
  const { get, run, calls, page } = await changedList('not started');
  const panel = get('#version-change').innerHTML;
  assert.match(panel, /Review rollback for east/);
  assert.doesNotMatch(panel, /west/);
  await run('change-version-step', 'west');
  await run('rollback-version-step', 'west');
  assert.equal(calls.length, 0);
  await run('review-version-rollback');
  assert.match(page(), /Review west &lt;proxy&gt;…/);
  assert.doesNotMatch(page(), /rollback-version-step/);
});

test('uncertain, replayed and refused replies never allow a second write or a jump to an older delivery', async () => {
  for (const reply of [false, null]) {
    const f = await changedList(reply);
    await f.run('rollback-version-step');
    assert.match(f.page(), /Delivery outcome unknown/);
    assert.equal(f.calls.length, 0);
  }
  for (const reply of [null, 'refused', { created: false, deploymentId: 'westv2', jobId: 'existing' },
    { created: true, deploymentId: 'other', jobId: 'other' }, { created: true, deploymentId: 'westv2', jobId: 'job-westv2' }]) {
    const { V, run, page, preview, west, restore, calls } = await changedList();
    V.approvals.perform = spec => {
      spec.details(null, preview(west));
      spec.request();
      if (reply === 'refused') spec.recover({ status: 409 });
      return reply;
    };
    await run('rollback-version-step', 'west');
    restore(west);
    await run('rollback-version-step', 'west');
    await run('rollback-version-step');
    assert.equal(calls.length, 1);
    assert.match(page(), reply === 'refused' ? /Rollback refused/ : /Rollback outcome unknown/);
    assert.match(page(), /href="#jobs"[^>]*>Check jobs/);
    assert.doesNotMatch(page(), /data-action="rollback-version-step"/);
  }
});

test('rollback stops on other jobs, unavailable services, missing permission and a changed review', async () => {
  const f = await changedList();
  const { V, run, page, west, c, calls, writes } = f;
  const b = c.rows[2].binding;
  for (const alter of [
    () => west.id = 'later', () => west.jobId = 'other', () => west.versionId = 'other', () => west.consumerId = 'east',
    () => west.certificateId = 'other', () => west.retired = true, () => west.state = 'running', () => west.mode = 'import',
    () => west.bindings[0].state = 'binding', () => west.bindings[0].supersededBy = 'later', () => west.bindings.pop(),
    () => b.rollback.allowed = false, () => b.reviewToken = 'changed', () => c.totalBindings++,
    () => c.rows[2].consumer.paused = true, () => V.app.session.user.role = 'operator',
  ]) {
    const saved = structuredClone(west);
    alter();
    await run('rollback-version-step', 'west');
    await run('rollback-version-step');
    assert.equal(calls.length, 0, String(alter));
    Object.assign(west, saved);
    west.retired = false;
    b.rollback.allowed = true;
    b.reviewToken = 'three';
    c.totalBindings = 3;
    c.rows[2].consumer.paused = false;
    V.app.session.user.role = 'admin';
  }
  for (const alter of [d => d.actions.rollback.allowed = false, d => d.actions.checkUpload.allowed = true,
    d => d.jobId = 'different', d => d.bindings[0].replaces = 'different', d => d.updatedAt = '2026-02-01T13:00:00Z']) {
    V.api.call = async () => { const d = structuredClone(west); alter(d); return d; };
    await run('rollback-version-step', 'west');
    assert.match(page(), /Rollback unavailable/);
  }
  V.views.certificate.load = async () => { b.reviewToken = 'changed'; return c; };
  V.api.call = async () => west;
  await run('rollback-version-step', 'west');
  assert.equal(writes.length, 0);
  assert.match(page(), /Places changed/);
});

test('cancel, stale preview and loss of permission during confirmation leave no request', async () => {
  const { V, run, page, preview, west } = await changedList();
  let reviewed = 0;
  V.approvals.perform = spec => {
    reviewed++;
    const need = preview(west);
    assert.throws(() => spec.details(null, { ...need, named: [{ type: 'deployment', id: 'foreign' }] }), /selections changed/);
    assert.throws(() => spec.details(null, { ...need, places: [] }), /selections changed/);
    assert.throws(() => spec.details(null, { ...need, places: [{ ...need.places[0], restores: 'other' }] }), /selections changed/);
    assert.throws(() => spec.request(), /Review the previous/);
    spec.details(null, need);
    if (reviewed === 2) {
      V.app.session.user.role = 'operator';
      assert.throws(() => spec.request(), /check Jobs/);
    }
    return null;
  };
  await run('rollback-version-step', 'west');
  assert.match(page(), /Review rollback for west/);
  await run('rollback-version-step', 'west');
  assert.equal(reviewed, 2);
  assert.doesNotMatch(page(), /data-action="rollback-version-step"/);
  V.app.session = { user: { role: 'admin' } };
  assert.doesNotMatch(page(), /Rollback in reverse delivery order/);
});

test('a later read-back, old or conflicting probe, or incomplete inventory blocks the first rollback', async () => {
  const { c, run, page, calls } = await changedList();
  const e = c.rows[2].binding.endpoints[0];
  const saved = { ...e };
  for (const alter of [
    () => e.configuredReadAt = '2026-02-01T12:06:00Z', () => e.configuredFingerprint = versions[1].fingerprint,
    () => e.checkedAt = '2026-02-02T03:00:00Z', () => e.servedFingerprint = versions[1].fingerprint,
    () => { e.checkedAt = '2026-01-30T12:00:00Z'; e.configuredReadAt = '2026-01-30T11:00:00Z'; },
    () => c.bindingIds = ['one', 'one', 'three'],
  ]) {
    Object.assign(e, saved);
    alter();
    assert.doesNotMatch(page(), /data-action="rollback-version-step"/);
    await run('rollback-version-step', 'west');
    assert.equal(calls.length, 0);
  }
});

test('only current rollback probes for every service unlock the next review', async () => {
  const { V, c, west, run, page, restore, writes } = await changedList();
  await run('rollback-version-step', 'west');
  const b = c.rows[2].binding;
  for (const alter of [
    () => west.rollbackJobId = 'other', () => west.rollbackJobId = '', () => west.state = 'needs_attention',
    () => west.rollbackEndpoints.pop(), () => west.rollbackEndpoints.push(west.rollbackEndpoints[0]),
    e => e.bindingId = 'one', e => e.host = 'other', e => e.port++, e => e.sni = 'other',
    e => e.checkedAt = '2026-02-01T12:01:00Z', e => e.checkedAt = '2026-02-03T00:00:00Z',
    e => e.configuredReadAt = '2026-02-01T14:01:00Z', e => e.configuredFingerprint = versions[0].fingerprint,
    e => e.servedFingerprint = versions[0].fingerprint, e => e.fingerprintMatch = false,
    e => e.chainResult = 'unknown', e => e.nameMatch = false, e => e.error = 'failed',
    () => west.bindings[0].restoredUnverified = true, () => b.endpoints[0].checkedAt = '2026-02-01T15:00:00Z',
    () => V.ui.clock.now = () => now + 24 * 3600e3,
  ]) {
    restore(west);
    west.bindings[0].restoredUnverified = false;
    b.endpoints[0].checkedAt = '2026-02-01T12:00:00Z';
    V.ui.clock.now = () => now;
    assert.match(page(), /Review rollback for east/);
    alter(west.rollbackEndpoints[0]);
    assert.doesNotMatch(page(), /Review rollback for east/, String(alter));
    await run('rollback-version-step');
    assert.equal(writes.length, 1);
  }
});

test('no-op, untouched and already restored services never trigger a new rollback', async () => {
  const { west, page, restore, run, calls } = await changedList();
  west.bindings[0].previous = ['new'];
  assert.match(page(), /No service selection changed/);
  assert.match(page(), /Next, review east/);
  west.bindings[0].previous = ['old'];
  west.state = 'needs_attention';
  west.bindings[0].state = 'planned';
  assert.match(page(), /Next, review east/);
  west.bindings[0].state = 'bound';
  assert.match(page(), /Next, review west/);
  restore(west);
  assert.match(page(), /Already restored and checked live/);
  await run('rollback-version-step', 'west');
  assert.equal(calls.length, 0);
});
