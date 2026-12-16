import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function fixture(role = 'admin', size = 1) {
  const calls = [];
  const handlers = new Map();
  const at = '2026-01-03T08:30:00Z';
  const scoped = role === 'scoped';
  const actor = scoped ? {} : { createdBy: 'usr_admin', createdByName: 'Alex & Kim', reason: 'Maintenance <window>' };
  const standing = { id: 'apv_a', kind: 'standing', state: 'active', action: '', actions: ['renew', 'deliver'],
    certificateId: 'crt_site', caProfileId: scoped ? '' : 'ca_lab', objects: [], bindingIds: [], createdAt: at, ...actor };
  const single = { id: 'apv_b', kind: 'single_use', state: 'used', action: 'issue', actions: [], bindingIds: [],
    objects: [{ type: 'certificate', id: 'crt_site' }], createdAt: at, ...actor,
    ...scoped ? {} : { usedAt: at, usedBy: 'job_order', reason: 'Issue this certificate' } };
  const objectLabels = { 'certificate:crt_site': 'Site <public>' };
  if (!scoped) objectLabels['ca_profile:ca_lab'] = 'Test CA';
  for (let i = 0; i < size; i++) {
    standing.bindingIds.push('b_' + i);
    objectLabels['binding:b_' + i] = 'Server ' + i + ': HTTPS';
  }
  const lists = {
    approvals: { approvals: [standing, single], objectLabels },
    jobs: { jobs: [{ id: 'job_order', kind: 'issue', approvalId: 'apv_b', createdAt: at }] },
    certificate: { name: 'Site', names: ['site.example.test'], environment: 'lab' },
  };
  const V = {
    app: { session: { user: { role } }, reload: () => assert.fail('Unexpected reload') },
    actions: { register: (name, fn) => handlers.set(name, fn) },
    confirm: { dialog: (spec) => spec.body },
    api: { keyed: () => ({}), isSample: () => false, call: async (name) => {
      calls.push(name);
      if (!lists[name]) throw new Error('Unexpected request ' + name);
      return lists[name];
    } },
    views: { job: { title: () => 'Order a certificate' } },
  };
  const context = vm.createContext({ window: { Vernimp: V }, Intl });
  for (const script of ['ui', 'approvals'])
    vm.runInContext(readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8'), context);
  return { view: V.views.approvals, calls, handlers, lists, standing, single };
}

for (const role of ['admin', 'scoped']) {
  test(role + ' loads two lists at either fleet size and filters without replacing either select', async () => {
    for (const size of [1, 100]) {
      const { view, calls } = fixture(role, size);
      const data = await view.load();
      const markup = view.render(data).text;
      assert.deepEqual(calls, ['approvals', 'jobs']);
      assert.ok(markup.includes('Server ' + (size - 1) + ': HTTPS'));
      assert.match(markup, /id="approval-count" role="status">2 of 2 approvals/);
      const state = { value: '' }, kind = { value: '' }, rows = {}, count = {};
      const nodes = { '#approval-filter': state, '#approval-kind-filter': kind, '#approval-rows': rows, '#approval-count': count };
      view.bind({ querySelector: (key) => nodes[key] }, data);
      state.value = 'active';
      state.onchange();
      assert.equal(count.textContent, '1 of 2 approvals');
      assert.match(rows.innerHTML, /Unattended renewal/);
      assert.doesNotMatch(rows.innerHTML, /<select|apv_b/);
      kind.value = 'single_use';
      kind.onchange();
      assert.match(rows.innerHTML, /No matching approvals/);
      state.value = '';
      state.onchange();
      assert.match(rows.innerHTML, /apv_b/);
      assert.doesNotMatch(rows.innerHTML, /apv_a|<select/);
      assert.match(view.render(data).text, /value="single_use" selected/);
      assert.deepEqual(calls, ['approvals', 'jobs']);
    }
  });
}

test('Replaced is a readable, filterable state even when a team cannot see the successor', async () => {
  for (const role of ['admin', 'scoped']) {
    const { view, standing, calls } = fixture(role);
    standing.state = 'superseded';
    if (role === 'admin') standing.supersededBy = 'apv_next';
    const data = await view.load();
    assert.match(view.render(data).text, /value="superseded"[^>]*>Replaced<\/option>/);
    const state = { value: 'superseded' }, rows = {}, count = {};
    const nodes = { '#approval-filter': state, '#approval-kind-filter': { value: '' }, '#approval-rows': rows, '#approval-count': count };
    view.bind({ querySelector: key => nodes[key] }, data);
    state.onchange();
    assert.equal(count.textContent, '1 of 2 approvals');
    assert.match(rows.innerHTML, />Replaced</);
    assert.doesNotMatch(rows.innerHTML, /superseded|apv_b/);
    assert.equal(rows.innerHTML.includes('apv_next'), role === 'admin');
    assert.deepEqual(calls, ['approvals', 'jobs']);
  }
});

test('names, reasons and job links are readable and escaped, IDs stay in disclosures', async () => {
  const { view } = fixture();
  const markup = view.render(await view.load()).text;
  assert.match(markup, /data-detail="approval-apv_a">\s*<summary>References<\/summary>/);
  assert.match(markup, /Recorded reason<\/dt><dd>Issue this certificate/);
  const visible = markup.replace(/<details.*?<\/details>/gs, '').replace(/<[^>]*>/g, '');
  assert.match(visible, /Alex &amp; Kim/);
  assert.match(visible, /Reason Maintenance &lt;window&gt;/);
  assert.match(visible, /Unattended renewal of Site &lt;public&gt;/);
  assert.match(markup, /href="#jobs\/job_order">Order a certificate/);
  assert.doesNotMatch(visible, /job_order|crt_site|apv_a|usr_admin|Issue this certificate/);
});

test('team access never recovers withheld data through other routes or enables management', async () => {
  const { view, calls } = fixture('scoped');
  const markup = view.render(await view.load()).text;
  assert.match(markup, /Hidden for team access/);
  assert.match(markup, /disabled [^>]+data-action="revoke-approval"/);
  assert.doesNotMatch(markup, /Test CA|Alex|Maintenance|job_order|approval-reason/);
  assert.deepEqual(calls, ['approvals', 'jobs']);
});

test('a missing name leaves a reference and failed reads propagate without a detail fallback', async () => {
  const { view, lists, calls } = fixture();
  delete lists.approvals.objectLabels['binding:b_0'];
  const markup = view.render(await view.load()).text;
  assert.match(markup, /May deliver to: Name unavailable/);
  assert.match(markup, /<code class="break">b_0<\/code>/);
  delete lists.approvals;
  await assert.rejects(view.load(), /Unexpected request approvals/);
  assert.deepEqual(calls, ['approvals', 'jobs', 'approvals', 'jobs']);
});

test('the shell can detect a rename and new jobs during its ordinary JSON comparison', async () => {
  const { view, lists } = fixture();
  const first = JSON.stringify(await view.load());
  lists.approvals.objectLabels['certificate:crt_site'] = 'Renamed site';
  const renamed = JSON.stringify(await view.load());
  assert.notEqual(renamed, first);
  lists.jobs.jobs.push({ id: 'job_next', kind: 'issue', approvalId: 'apv_a' });
  const data = await view.load();
  assert.notEqual(JSON.stringify(data), renamed);
  assert.match(view.render(data).text, /href="#jobs\/job_next"/);
});

test('re-confirmation reads a fresh scope and one certificate, refusing an inactive grant', async () => {
  const { calls, handlers, standing } = fixture('admin', 100);
  const confirm = () => handlers.get('confirm-standing-approval')({ dataset: { id: standing.id } });
  const body = await confirm();
  assert.match(body.text, /Server 99: HTTPS/);
  assert.match(body.text, /Test CA/);
  assert.deepEqual(calls, ['approvals', 'certificate']);
  standing.state = 'revoked';
  await assert.rejects(confirm(), /no longer active/);
  assert.deepEqual(calls, ['approvals', 'certificate', 'approvals']);
});
