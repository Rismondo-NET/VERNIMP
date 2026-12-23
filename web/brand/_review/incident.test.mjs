import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const now = Date.parse('2026-02-02T00:00:00Z');
const version = (id, number) => ({ id: id + number, number, fingerprint: String(number).repeat(64),
  notBefore: '2026-01-01T00:00:00Z', notAfter: '2027-01-01T00:00:00Z' });

function deliver(c, consumer, number) {
  const v = version(c.id, number);
  const id = consumer.id + '-' + v.id;
  const bindings = consumer.bindings.map(b => ({ bindingId: b.id, state: 'verified', verifiable: true }));
  for (const b of consumer.bindings) {
    b.versions = c.versions;
    b.endpoints = [{ bindingId: b.id, host: b.id + '.test', port: 443, checkedAt: '2026-02-01T17:00:00Z',
      fingerprintMatch: true, servedFingerprint: v.fingerprint, chainResult: 'trusted', nameMatch: true }];
    b.deployment = { id, consumerId: consumer.id, certificateId: c.id, versionId: v.id, versionNumber: number,
      versionFingerprint: v.fingerprint, jobId: 'job-' + id, state: 'succeeded', stage: 'verified', mode: 'deploy',
      endpoints: structuredClone(b.endpoints), boundAt: '2026-02-01T16:00:00Z', bindings };
  }
  return { created: true, deploymentId: id, jobId: 'job-' + id };
}

function certificate(id, consumers, currentVersion) {
  const c = { id, currentVersion, name: id + ' <edge>', names: [id + '.test'], actions: { forceRenew: { allowed: true } },
    caProfile: 'Lab', environment: 'lab', totalBindings: 0, destinations: [],
    versions: Array.from({ length: currentVersion }, (_, i) => version(id, i + 1)) };
  for (const site of consumers) {
    const consumer = { id: site, name: site, environment: 'lab', adapterType: 'direct', connectionProfileId: 'con-' + site, bindings: [] };
    c.destinations.push(consumer);
    for (const suffix of site === 'east' ? ['a', 'b'] : ['a']) {
      const key = site + suffix;
      consumer.bindings.push({ id: key, label: key, kind: 'service', verification: 'probe', reviewToken: key,
        certificateId: id, certificateName: c.name });
      c.totalBindings++;
    }
    deliver(c, consumer, 1);
  }
  return c;
}

async function fixture() {
  const elements = new Map();
  const get = selector => {
    if (!elements.has(selector)) elements.set(selector, { querySelector: get, focus() {} });
    return elements.get(selector);
  };
  const main = get('main');
  const a = certificate('main', ['west'], 2);
  const b = certificate('pilot', ['east', 'north'], 1);
  const inventory = [a, b, certificate('excluded', ['south'], 1)];
  const radios = inventory.map(c => ({ value: c.id }));
  const choices = inventory.map(c => ({ dataset: { incident: c.id }, value: '' }));
  const host = get('#incident-selection');
  host.querySelectorAll = selector => selector === '[data-incident]' ? choices : radios;
  const review = get('#incident-review');
  const calls = [];
  const reads = [];
  const adapters = [{ type: 'direct', capabilities: {} }, { type: 'agent', capabilities: { async_external_actor: true } }];
  const hosts = [];
  const V = {
    views: {}, current: { name: 'incident', token: 1 }, app: { session: { user: { role: 'admin' } } },
    api: { isSample: () => false, ApiError: class extends Error {}, async call(name, options) {
      reads.push(name);
      if (name === 'adapters') return { adapters: structuredClone(adapters) };
      if (name === 'hosts') return { hosts: structuredClone(hosts) };
      if (name === 'connectionProfiles') return { connectionProfiles: inventory.flatMap(c =>
        c.destinations.map(d => ({ id: d.connectionProfileId, adapter: d.adapterType }))) };
      if (name === 'certificateInventory') return { certificates: structuredClone(inventory) };
      if (name === 'certificateWithDestinations') return structuredClone(inventory.find(c => c.id === options.params.id));
      throw new Error('Unexpected request ' + name);
    } },
    approvals: {}, connections: { identitySummary: () => '' },
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, document: { querySelector: get }, URL, URLSearchParams });
  for (const file of ['ui', 'model', 'pieces', 'views-certs', 'views-incident'])
    vm.runInContext(readFileSync(new URL(`../../static/${file}.js`, import.meta.url), 'utf8'), ctx);
  V.ui.clock.now = () => now;
  const view = V.views.incident;
  const page = () => view.render(V.current.data).text;
  const reload = V.app.redraw = V.app.reload = async () => {
    V.current.data = await view.load();
    view.bind(main, V.current.data);
  };
  await reload();
  async function select() {
    choices[0].value = 'stored';
    choices[1].value = 'order';
    host.onchange();
    radios[1].checked = true;
    host.onchange();
    await review.onclick();
  }
  const run = (c = b, consumer = '') => V.actions.run('incident-step', { dataset: {
    id: c.id, consumer, version: version(c.id, c.currentVersion).id,
  } });
  function issued() {
    b.latestIssueJob = { id: 'order', subjectType: 'certificate', subjectId: b.id, kind: 'issue', state: 'succeeded' };
    b.reissueDelivery = 'later';
    b.reissueJobId = 'order';
    b.currentVersion = 2;
    b.versions.push(version(b.id, 2));
    for (const consumer of b.destinations) for (const binding of consumer.bindings) binding.versions = b.versions;
  }
  V.approvals.perform = async spec => {
    await spec.revalidate();
    const [name, options] = spec.request({});
    calls.push({ name, options, question: spec.question });
    assert.throws(() => spec.request({}), /no longer current/);
    if (name === 'forceRenew') {
      assert.equal(spec.alternative, undefined);
      return { created: true, jobId: 'order' };
    }
    assert.equal(name, 'redeploy');
    assert.equal(spec.detailsRequired, true);
    const c = inventory.find(row => row.id === spec.question.certificateId);
    return deliver(c, c.destinations.find(site => site.id === options.params.id), c.currentVersion);
  };
  return { V, a, b, calls, reads, hosts, page, run, select, radios, choices, host, review, reload, issued };
}

test('all stages share one host check and an inspect-only later stage blocks the canary', async () => {
  const { V, a, b, calls, reads, hosts, page, run, select, reload } = await fixture();
  for (const consumer of [a.destinations[0], b.destinations[0]]) {
    consumer.adapterType = 'agent';
    hosts.push({ id: consumer.id, state: 'active', hostname: consumer.id + '.test', connection_profile_id: consumer.connectionProfileId, mode: 'deliver' });
  }
  hosts[0].mode = 'inspect';
  await select();
  assert.equal(reads.filter(r => r === 'hosts').length, 1);
  assert.match(page(), /west\.test.*[Ii]nspect only/);
  assert.doesNotMatch(page(), /Review reissue/);
  await run();
  assert.equal(calls.length, 0);
  hosts[0].mode = 'deliver';
  await reload();
  assert.match(page(), /Review reissue/);
  let blocked = false;
  V.approvals.perform = async spec => {
    await spec.revalidate();
    hosts[0].mode = 'inspect';
    await assert.rejects(spec.revalidate(), /verification changed/);
    blocked = true;
  };
  await run();
  assert.ok(blocked);
  assert.match(page(), /west\.test.*[Ii]nspect only/);
  assert.doesNotMatch(page(), /Review reissue/);
});

test('a missing, ambiguous or inactive host cannot pass as a direct target', async () => {
  const { a, calls, hosts, page, run, select, reload } = await fixture();
  a.destinations[0].adapterType = 'agent';
  await select();
  const h = { id: 'west', state: 'active', hostname: 'west.test', connection_profile_id: 'con-west', mode: 'deliver' };
  for (const entries of [[], [h, { ...h, id: 'other' }], [{ ...h, state: 'suspended' }], [{ ...h, mode: '' }]]) {
    hosts.splice(0, hosts.length, ...entries);
    await reload();
    assert.match(page(), /Check Agents/);
    assert.doesNotMatch(page(), /Review reissue/);
    await run();
    assert.equal(calls.length, 0);
  }
});

test('a failed host or adapter read clears readiness until the next successful check', async () => {
  const { V, a, calls, hosts, page, run, select, reload } = await fixture();
  a.destinations[0].adapterType = 'agent';
  hosts.push({ id: 'west', state: 'active', hostname: 'west.test', connection_profile_id: 'con-west', mode: 'deliver' });
  await select();
  assert.match(page(), /Review reissue/);
  const read = V.api.call;
  for (const route of ['hosts', 'adapters']) {
    V.api.call = async (name, options) => {
      if (name === route) throw new Error('test server unavailable');
      return read(name, options);
    };
    await run();
    assert.equal(calls.length, 0);
    assert.doesNotMatch(page(), /Review reissue/);
    assert.match(page(), route === 'hosts' ? /Check Agents/ : /Adapter unavailable/);
    V.api.call = read;
    await reload();
    assert.match(page(), /Review reissue/);
  }
  hosts[0].id = 'replacement';
  await reload();
  assert.doesNotMatch(page(), /Review reissue/);
});

test('explicit canary and two actions required, selection and refresh never submit', async () => {
  const { V, a, b, calls, reads, page, run, select, choices, radios, host, review, reload } = await fixture();
  assert.match(page(), /pilot &lt;edge&gt;/);
  assert.doesNotMatch(page(), /<edge>/);
  assert.ok(review.disabled);
  choices[1].value = 'order';
  radios[1].checked = true;
  host.onchange();
  assert.ok(review.disabled);
  radios[1].checked = false;
  choices[0].value = 'stored';
  host.onchange();
  assert.ok(review.disabled);
  await select();
  await reload();
  assert.ok(!reads.includes('hosts'));
  assert.match(page(), /1 · Canary[\s\S]*pilot[\s\S]*easta.test[\s\S]*eastb.test[\s\S]*2[\s\S]*main/);
  assert.doesNotMatch(page(), /excluded|Review delivery/);
  await run(a, 'west');
  await run(b, 'north');
  assert.equal(calls.length, 0);
  V.app.session = { user: { role: 'admin' } };
  await reload();
  assert.match(page(), /Choose certificates/);
  V.app.session.user.role = 'operator';
  await reload();
  assert.doesNotMatch(page(), /Review rollout/);
});

test('one deferred order, exact order link, confirmed deliveries and live proof before later stages', async () => {
  const { a, b, calls, page, run, select, reload, issued } = await fixture();
  await select();
  await Promise.all([run(), run()]);
  assert.equal(calls.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(calls[0])), { name: 'forceRenew',
    question: { action: 'force_renew', certificateId: 'pilot' }, options: { params: { id: 'pilot' }, body: { delivery: 'later' } } });
  assert.match(page(), /Order could not be confirmed/);
  issued();
  b.reissueJobId = 'other';
  await reload();
  assert.match(page(), /could not be linked/);
  b.reissueJobId = 'order';
  b.latestIssueJob.state = 'running';
  await reload();
  assert.match(page(), /Waiting for the order/);
  b.latestIssueJob.state = 'succeeded';
  await reload();
  assert.match(page(), /Review delivery/);
  await run(b, 'north');
  await run(b, 'east');
  assert.equal(calls.length, 2);
  assert.deepEqual(JSON.parse(JSON.stringify(calls[1].options.body.review)), {
    previousDeploymentId: 'east-pilot1', versionId: 'pilot2', bindings: ['easta', 'eastb'],
  });
  assert.equal(calls[1].question.action, 'deliver');
  assert.match(page(), /Ready to deliver to north/);
  await run(a, 'west');
  assert.equal(calls.length, 2);
  await run(b, 'north');
  assert.match(page(), /1 of 2 certificates verified/);
  await run(a, 'west');
  assert.match(page(), /2 of 2 certificates verified/);
  assert.match(page(), /#deployments\/east-pilot2/);
  assert.deepEqual(calls.map(x => x.name), ['forceRenew', 'redeploy', 'redeploy', 'redeploy']);
});

test('uncertain responses stop both orders and deliveries without replay', async () => {
  for (const kind of ['order', 'delivery']) for (const lost of [false, true]) {
    const { V, b, run, page, select, issued, reload } = await fixture();
    await select();
    if (kind === 'delivery') {
      await run();
      issued();
      await reload();
    }
    let attempts = 0;
    V.approvals.perform = async spec => {
      await spec.revalidate();
      spec.request({});
      attempts++;
      if (lost) throw new Error('No response');
      return { created: false, jobId: 'old', deploymentId: 'old' };
    };
    const target = kind === 'delivery' ? 'east' : '';
    await run(b, target);
    await run(b, target);
    assert.equal(attempts, 1);
    assert.match(page(), /outcome unknown/i);
    assert.doesNotMatch(page(), /Review delivery|Review reissue/);
  }
});

test('missing, stale, inconsistent or uncertain evidence blocks before and after the canary', async () => {
  const { V, b, a, page, run, select, reload, issued, calls } = await fixture();
  await select();
  const east = b.destinations[0];
  const old = structuredClone(east.bindings[1]);
  east.bindings[1].endpoints = [];
  await run();
  assert.equal(calls.length, 0);
  assert.doesNotMatch(page(), /Review reissue/);
  east.bindings[1] = old;
  await reload();
  await run();
  issued();
  await reload();
  await run(b, 'east');
  await run(b, 'north');
  const verified = structuredClone(east.bindings[1]);
  assert.match(page(), /1 of 2 certificates verified/);
  for (const change of [
    x => x.deployment.rollbackJobId = 'rollback', x => x.deployment.stage = 'bound',
    x => x.endpoints[0].checkedAt = '2026-01-30T00:00:00Z', x => x.deployment.boundAt = null,
    x => x.endpoints[0].chainResult = 'unknown', x => x.endpoints[0].nameMatch = null,
    x => x.endpoints[0].servedFingerprint = 'other', x => x.deployment.endpoints[0].port = 8443,
    x => x.endpoints[0].fingerprintMatch = null, x => x.deployment.jobId = 'other',
    x => x.reviewToken = 'changed', x => x.endpoints = [], x => x.verification = 'none',
  ]) {
    east.bindings[1] = structuredClone(verified);
    change(east.bindings[1]);
    await reload();
    assert.doesNotMatch(page(), /Review delivery/, String(change));
    await run(a, 'west');
  }
  assert.equal(calls.length, 3);
  east.bindings[1] = verified;
  await reload();
  let blocked = false;
  V.approvals.perform = async spec => {
    await spec.revalidate();
    east.bindings[1].endpoints[0].nameMatch = false;
    await assert.rejects(spec.revalidate(), /verification changed/);
    blocked = true;
  };
  await run(a, 'west');
  assert.ok(blocked);
  assert.doesNotMatch(page(), /Review delivery/);
});

test('a cancelled review can reopen, changed scope and expired sign-in stop an open approval', async () => {
  const { V, a, run, select, page } = await fixture();
  await select();
  V.approvals.perform = async () => undefined;
  await run();
  assert.match(page(), /Review reissue/);
  let checked = false;
  V.approvals.perform = async spec => {
    await spec.revalidate();
    a.totalBindings++;
    await assert.rejects(spec.revalidate(), /verification changed/);
    V.app.expired = true;
    assert.throws(() => spec.request({}), /no longer current/);
    checked = true;
  };
  await run();
  assert.ok(checked);
});
