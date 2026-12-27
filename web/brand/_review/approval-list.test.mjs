import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function fixture(role = 'admin', size = 1, hash = '') {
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
    systemSetups: { systemSetups: [] },
    incidents: { incidents: [] },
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
  const context = vm.createContext({ window: { Vernimp: V }, Intl, URLSearchParams, location: { hash } });
  for (const script of ['ui', 'parts', 'tables', 'approvals'])
    vm.runInContext(readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8'), context);
  return { view: V.views.approvals, calls, handlers, lists, standing, single };
}

// Only an administrator can give an approval, so only their page asks what waits for one.
const READS = { scoped: ['approvals', 'jobs', 'systemSetups'], admin: ['approvals', 'jobs', 'systemSetups', 'incidents'] };

for (const role of ['admin', 'scoped']) {
  test(role + ' loads the same lists at either fleet size and filters without replacing either select', async () => {
    for (const size of [1, 100]) {
      const { view, calls } = fixture(role, size);
      const data = await view.load();
      const markup = view.render(data).text;
      assert.deepEqual(calls, READS[role]);
      assert.ok(markup.includes('Server ' + (size - 1) + ': HTTPS'));
      assert.match(markup, /id="approval-filter-count">2 in total</);
      const shown = async (query) => {
        const { view } = fixture(role, size, '#approvals?' + query);
        const text = view.render(await view.load()).text;
        return { text, count: /id="approval-filter-count">([^<]*)</.exec(text)[1], ids: ['apv_a', 'apv_b'].filter((id) => text.includes('data-detail="approval-' + id)).join() };
      };
      for (const [query, ids] of [['state=active', 'apv_a'], ['state=active&kind=single_use', ''], ['kind=single_use', 'apv_b'], ['action=standing_renewal', 'apv_a'],
        ['action=issue', 'apv_b'], ['q=site+itself', 'apv_a'], ['q=ORDER+used', 'apv_b'], ['q=server+0', 'apv_a'], ['q=crt_site', 'apv_a,apv_b'], ['q=crt', ''], ['sort=ends', 'apv_a,apv_b']])
        assert.equal((await shown(query)).ids, ids, query);
      const none = await shown('state=active&kind=single_use');
      assert.equal(none.count, '0 matching, 2 in total');
      assert.match(none.text, /None of the 2 approvals match/);
      assert.match(none.text, /value="single_use" selected/);
      // A search never tells a team member what the list withholds.
      for (const query of ['q=alex', 'q=maintenance', 'q=job_order']) assert.equal((await shown(query)).ids, role === 'admin' ? query === 'q=job_order' ? 'apv_b' : query === 'q=maintenance' ? 'apv_a' : 'apv_a,apv_b' : '', role + query);
      assert.deepEqual(calls, READS[role]);
    }
  });
}

test('Replaced is a readable, filterable state even when a team cannot see the successor', async () => {
  for (const role of ['admin', 'scoped']) {
    const { view, standing, calls } = fixture(role, 1, '#approvals?state=superseded');
    standing.state = 'superseded';
    if (role === 'admin') standing.supersededBy = 'apv_next';
    const markup = view.render(await view.load()).text;
    assert.match(markup, /data-table-scope="superseded"[^>]*>Replaced/);
    assert.match(markup, /id="approval-filter-count">1 matching, 2 in total</);
    const rows = markup.slice(markup.indexOf('id="approval-rows"'));
    assert.match(rows, />Replaced</);
    assert.doesNotMatch(rows, /superseded|apv_b/);
    assert.equal(rows.includes('apv_next'), role === 'admin');
    assert.deepEqual(calls, READS[role]);
  }
});

test('names, reasons and job links are readable and escaped, IDs stay in disclosures', async () => {
  const { view } = fixture();
  const markup = view.render(await view.load()).text;
  assert.match(markup, /data-detail="approval-apv_a">\s*<summary>Details<\/summary>/);
  assert.match(markup, /Recorded reason<\/dt><dd>Issue this certificate/);
  const visible = markup.replace(/<details.*?<\/details>/gs, '').replace(/<[^>]*>/g, '');
  assert.match(visible, /Alex &amp; Kim/);
  assert.match(markup, /Reason<\/dt><dd>Maintenance &lt;window&gt;/);
  assert.match(visible, /VERNIMP may renew Site &lt;public&gt; by itself/);
  assert.match(markup, /href="#jobs\/job_order">Order a certificate/);
  assert.doesNotMatch(visible, /job_order|crt_site|apv_a|usr_admin|Issue this certificate/);
});

test('team access never recovers withheld data through other routes or enables management', async () => {
  const { view, calls } = fixture('scoped');
  const markup = view.render(await view.load()).text;
  assert.match(markup, /Hidden for team access/);
  assert.doesNotMatch(markup, /revoke-approval/);
  assert.doesNotMatch(markup, /Test CA|Alex|Maintenance|job_order|approval-reason/);
  assert.deepEqual(calls, READS.scoped);
});

test('a missing name leaves a reference and failed reads propagate without a detail fallback', async () => {
  const { view, lists, calls } = fixture();
  delete lists.approvals.objectLabels['binding:b_0'];
  const markup = view.render(await view.load()).text;
  assert.match(markup, /And install it on Name not available/);
  assert.match(markup, /<code class="break">b_0<\/code>/);
  delete lists.approvals;
  await assert.rejects(view.load(), /Unexpected request approvals/);
  assert.deepEqual(calls, [...READS.admin, ...READS.admin]);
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

test('re-confirmation shows notices only for approved destinations and refuses an inactive grant', async () => {
  const { calls, handlers, standing, lists } = fixture('admin', 100);
  lists.approvalPreview = { certificateName: 'Site', certificateNames: ['site.example.test'], environment: 'lab', bindings: [
    { id: 'b_0', consumerName: 'Web', deliveryNotice: 'Exchange may use this certificate.' },
    { id: 'extra', consumerName: 'Other', deliveryNotice: 'Outside the grant.' },
  ] };
  const confirm = () => handlers.get('confirm-standing-approval')({ dataset: { id: standing.id } });
  const body = await confirm();
  assert.match(body.text, /Server 99: HTTPS/);
  assert.match(body.text, /Test CA/);
  assert.match(body.text, /Web — Exchange may use this certificate/);
  assert.doesNotMatch(body.text, /Outside the grant/);
  assert.deepEqual(calls, ['approvals', 'approvalPreview']);
  standing.state = 'revoked';
  await assert.rejects(confirm(), /no longer active/);
  assert.deepEqual(calls, ['approvals', 'approvalPreview', 'approvals']);
});

test('a standing approval lists the Windows agents that may send its requests', async () => {
  const { view, standing, lists } = fixture();
  assert.doesNotMatch(view.render(await view.load()).text, /Requests sent by/);
  standing.enrollmentAgentIds = ['one', 'two'];
  Object.assign(lists.approvals.objectLabels, { 'worker_host:one': 'one.example.test', 'worker_host:two': 'two.example.test' });
  assert.match(view.render(await view.load()).text, /Requests sent by<\/dt><dd>one\.example\.test; two\.example\.test/);
});

test('a setup that waits stands first, with the person, the system and the certificate', async () => {
  const { view, lists } = fixture('admin');
  const setup = { id: 'sup_a', needs: 'approval', connectionName: 'Branch <firewall>', certificateName: 'fw.example.test', author: 'Kim', mayApprove: true, updatedAt: '2026-01-03T08:30:00Z', plan: { names: [] } };
  lists.systemSetups = { systemSetups: [setup, { ...setup, id: 'sup_b', needs: 'repair' }] };
  const { text } = view.render(await view.load());
  assert.match(text, /Needs you[\s\S]*Branch &lt;firewall&gt;[\s\S]*Kim waits for an approval to install fw\.example\.test[\s\S]*class="button primary" href="#secure\/sup_a"[\s\S]*Review and approve[\s\S]*All approvals/);
  assert.doesNotMatch(text, /sup_b/);
});

test('an approval whose giver cannot sign in any more stands first, for an administrator only', async () => {
  for (const role of ['admin', 'scoped']) {
    const { view, standing } = fixture(role);
    standing.approverDisabled = true;
    const { text } = view.render(await view.load());
    const first = text.split('All approvals')[0];
    if (role === 'admin') assert.match(first, /Needs you[^]*VERNIMP may renew Site &lt;public&gt; by itself[^]*cannot sign in any more[^]*data-action="confirm-standing-approval"[^>]*>Re-confirm…/);
    else assert.doesNotMatch(first, /Needs you|cannot sign in/);
  }
});

test('what cannot be used any more offers nothing, and a team sees no action at all', async () => {
  const { view, standing } = fixture();
  assert.match(view.render(await view.load()).text, /approval-more-apv_a[^]*data-action="revoke-approval"/);
  standing.state = 'expired';
  assert.doesNotMatch(view.render(await view.load()).text, /revoke-approval|confirm-standing-approval/);
});
