// Real controls, local fixtures. Capture the method, scope and exact write count,
// including refusals, cancellation and a lost answer.
import assert from 'node:assert/strict';
import { systemRule } from './system-answer.mjs';

export async function deliveryMaintenanceWalk(page, url) {
  const first = page.requests.length;
  const writes = () => page.requests.slice(first).filter((request) => request.method !== 'GET');
  const route = (method, path, body, code = 200) => ({
    match: (target, verb) => verb === method && new URL(target).pathname === '/api/v1/' + path,
    ...(code ? { fulfill: { code, body } } : { fail: true }),
  });
  const read = (path, body) => route('GET', path, body);
  const plain = (method, path, text) => ({ ...route(method, path), fulfill: { code: 200, text } });
  const wait = (selector) => page.wait(`document.querySelector(${JSON.stringify(selector)})`, selector, 6000);
  const closed = () => page.wait("!document.querySelector('#modal').open", 'closed confirmation', 5000);
  const given = (...rules) => page.rules([systemRule(rules), ...rules,
    read('health', { status: 'ok', bootstrapRequired: false }),
    read('session', { user: { id: 'one', name: 'Lab administrator', role: 'admin', source: 'local' },
      version: 'test', csrfToken: 'fixture-only', serverTime: '2026-12-15T10:00:00Z' }),
    read('auth/options', {}), read('setup-guide', { finished: true }), read('console/names', { names: [] }),
    read('team-access', { teams: [] }), read('alerts', { alerts: [] }), read('backup-status', { lastBackup: null }),
    read('connection-profiles', { connectionProfiles: [] }), read('notification-channels', { channels: [] }),
    read('discovery/summary', { total: 0, byFinding: {} }), read('blackouts', { blackouts: [] }), read('updates', { hold: { active: false } }),
    { match: (target) => new URL(target).pathname.startsWith('/api/'), fulfill: { code: 404, body: { error: 'Unexpected request' } } },
  ]);
  const place = { id: 'portal', kind: 'service', label: 'Portal', certificateName: 'Web', certificateId: 'web', versions: [],
    endpoints: [{ host: 'web.lab.test', port: 443, sni: 'portal.lab.test', bindingId: 'portal', checkedAt: null }] };
  const consumer = { id: 'site', name: 'Lab site', adapterType: 'local', capabilities: [], environment: 'lab', bindings: [place] };
  const service = (...kinds) => read('adapters', { adapters: [{ type: 'local', capabilities: {}, binding_kinds: kinds }] });
  const dep = { id: 'attempt', certificateId: 'web', certificateName: 'Web', consumerId: 'site', consumerName: consumer.name,
    versionNumber: 3, mode: 'deploy', state: 'failed', stage: 'issued', jobId: 'job', objectName: '', bindings: [], endpoints: [],
    observations: [], failure: null, actions: { retire: { allowed: false }, stop: { allowed: true } } };
  // A failed job read leaves the independent delivery evidence accessible.
  const history = [
    read('deployments/attempt', { ...dep, observations: [{ host: 'web.lab.test', port: 443, fingerprintMatch: false }] }),
    read('consumers/site', consumer), read('certificates/web', { id: 'web', name: 'Web', versions: [] }),
    read('adapters', { adapters: [{ type: 'local', capabilities: { verification_propagation_delay_ns: 1 } }] }),
  ];
  await given(...history, route('GET', 'jobs/job', { error: 'Job read failed' }, 500));
  await page.goto(url + '/?fixture=history-only#deployments/attempt');
  const reload = '.next-step [data-action=reload-view]';
  await wait(reload);
  assert.match(await page.text('main'), /web\.lab\.test:443/);
  assert.equal(await page.exists('[data-action=stop-delivery], [data-action=retry-delivery], a[href="#jobs/job"]'), false);
  await given(...history, read('jobs/job', { id: 'job', state: 'failed' }));
  await page.click(reload);
  await wait('[data-action=stop-delivery]');
  assert.equal(await page.exists(reload), false);
  assert.equal(writes().length, 0);

  const stop = 'deployments/attempt/stop';
  const openStop = async (label, result) => {
    await given(result, read('deployments/attempt', dep), read('consumers/site', consumer),
      read('certificates/web', { id: 'web', name: 'Web', versions: [] }), service({ kind: 'service' }));
    await page.goto(url + '/?fixture=' + label + '#deployments/attempt');
    await wait('[data-action=stop-delivery]');
    await page.click('[data-action=stop-delivery]');
    await wait('#retire-submit');
    assert.equal(await page.eval('document.activeElement.id'), 'retire-cancel');
    assert.match(await page.text('#modal-body'), /Web, version 3.*Lab site.*All places are kept/);
  };
  await page.size(1280, 900);
  await openStop('stop-refused', route('POST', stop, { error: 'A job started. Review the job.' }, 409));
  await page.click('#retire-cancel');
  await closed();
  assert.equal(writes().length, 0);
  await page.click('[data-action=stop-delivery]');
  await page.click('#retire-submit');
  await wait('#retire-reload');
  assert.match(await page.text('#retire-outcome'), /Review the job/);
  assert.equal(await page.exists('#retire-submit'), false);
  const confirmed = { deploymentId: dep.id, jobId: dep.jobId, state: 'failed', alertClosed: true };
  const unknown = [
    route('POST', stop, null, 0), plain('POST', stop, 'Bad reply'), plain('POST', stop, ''),
    route('POST', stop, { alertClosed: true }), route('POST', stop, { ...confirmed, deploymentId: 'other' }),
    route('POST', stop, { ...confirmed, jobId: 'other' }), route('POST', stop, { ...confirmed, state: 'running' }),
    route('POST', stop, { ...confirmed, alertClosed: 'false' }), route('POST', stop, confirmed, 202),
  ];
  for (const [index, response] of unknown.entries()) {
    await openStop('stop-unknown-' + index, response);
    await page.click('#retire-submit');
    await wait('#retire-reload');
    assert.match(await page.text('#retire-outcome'), /outcome is unknown/);
    assert.equal(await page.exists('#retire-submit'), false);
  }
  await openStop('stop-ok', route('POST', stop, confirmed));
  await given(route('POST', stop, confirmed), read('deployments/attempt', { ...dep, retired: true }));
  await page.eval("document.querySelector('#retire-submit').click(); document.querySelector('#retire-submit')?.click()");
  await closed();
  await page.wait("document.querySelector('main').innerText.includes('Delivery retired')", 'closed delivery history', 5000);
  assert.equal(await page.exists('[data-action=retry-delivery]'), false);
  const stopCount = unknown.length + 2;
  assert.equal(writes().length, stopCount);

  const put = 'consumers/site/bindings/portal/endpoints';
  const consumerRules = [read('consumers/site', { ...consumer, bindings: [place,
    { ...place, id: 'target', kind: 'derived' }, { ...place, id: 'read', kind: 'read', endpoints: [] },
    { ...place, id: 'optional', kind: 'optional' }] }),
    service({ kind: 'service' }, { kind: 'derived', endpoint_from_target: true },
      { kind: 'read', read_back_only: true }, { kind: 'optional', endpoint_optional: true })];
  await given(...consumerRules, route('PUT', put, { error: 'Wait for the delivery to finish.' }, 409));
  await page.goto(url + '/?fixture=checks#consumers/site');
  const edit = '[data-action=edit-endpoints][data-binding=portal]';
  // What can be done at a place is in the menu of its details.
  const details = async (id) => {
    await page.eval(`location.hash = '#consumers/site?binding=${id}'`);
    await page.wait(`document.querySelector('#place-${id}[open]') && Vernimp.current.data?.binding === '${id}'`, 'the details of ' + id, 5000);
  };
  const change = async (selector) => { await page.click(`.place-rows [popovertarget="place-more-${await page.eval('Vernimp.current.data.binding')}"]`); await page.click(selector); };
  await details('target');
  assert.equal(await page.exists('[data-action=edit-endpoints][data-binding=target]'), false);
  assert.match(await page.eval("document.querySelector('#place-more-target').textContent"), /The target supplies the verification endpoint/);
  await details('read');
  assert.equal(await page.exists('[data-action=edit-endpoints][data-binding=read]'), false);
  await details('portal');
  await change(edit);
  await wait('#binding-endpoints');
  assert.equal(await page.eval("document.querySelector('[data-part=sni]').value"), 'portal.lab.test');
  await page.click('#binding-endpoints-cancel');
  await closed();
  await change(edit);
  await page.click('[data-remove-endpoint]');
  await page.click('#binding-endpoints-submit');
  assert.match(await page.text('#binding-endpoints'), /Enter at least one endpoint/);
  assert.equal(writes().length, stopCount);
  await page.fill('[data-part=host]', 'new.lab.test');
  await page.fill('[data-part=port]', '8443');
  await page.fill('[data-part=sni]', 'front.lab.test');
  await page.click('#binding-endpoints-submit');
  await page.wait("document.querySelector('.form-error').textContent.includes('Wait for the delivery')", 'save refused', 5000);
  assert.equal(await page.eval("document.querySelector('[data-part=host]').value"), 'new.lab.test');
  await given(...consumerRules, route('PUT', put, {}));
  await page.click('#binding-endpoints-submit');
  await page.wait("document.querySelector('.form-error').textContent.includes('did not confirm')", 'unconfirmed save', 5000);
  assert.equal(await page.eval("document.querySelector('[data-part=host]').value"), 'new.lab.test');
  await given(...consumerRules, route('PUT', put, null, 204), route('PUT', 'consumers/site/bindings/optional/endpoints', null, 204));
  await page.click('#binding-endpoints-submit');
  await closed();
  assert.deepEqual(JSON.parse(writes().at(-1).body), { endpoints: [{ host: 'new.lab.test', port: 8443, sni: 'front.lab.test' }] });
  await details('optional');
  await change('[data-action=edit-endpoints][data-binding=optional]');
  await page.click('[data-remove-endpoint]');
  await page.click('#binding-endpoints-submit');
  await closed();
  assert.deepEqual(JSON.parse(writes().at(-1).body), { endpoints: [] });

  const ca = { id: 'lab', name: 'Lab CA', source: 'acme', environment: 'lab', status: 'ok' };
  const row = { id: 'unused', name: 'Unused', version: 1, assignedCount: 0, sanTypes: ['dns'] };
  const defaults = { ...row, id: 'default', name: 'CA defaults' };
  const templates = 'ca-profiles/lab/templates';
  const remove = templates + '/unused';
  await given(read('ca-profiles', { caProfiles: [ca] }), read('ca-catalogue', { entries: [] }),
    read(templates, { templates: [defaults, row, { ...row, id: 'assigned', name: 'Assigned', assignedCount: 1 }] }),
    route('DELETE', remove, { error: 'Change the assigned certificates first.' }, 409));
  await page.goto(url + '/?fixture=delete-template#settings/ca');
  await wait('[data-action=certificate-templates]');
  await page.click('[data-action=certificate-templates]');
  await wait('[data-delete-template=unused]');
  assert.equal(await page.eval("document.querySelectorAll('[data-delete-template]').length"), 1);
  await page.click('[data-delete-template=unused]');
  assert.equal(await page.eval('document.activeElement.id'), 'delete-template-cancel');
  assert.match(await page.text('#modal-body'), /Unused.*all its versions.*Lab CA/);
  await page.click('#delete-template-cancel');
  await wait('[data-delete-template=unused]');
  assert.equal(writes().length, stopCount + 4);
  await page.click('[data-delete-template=unused]');
  await page.click('#delete-template-submit');
  await page.wait("document.querySelector('#delete-template-error').textContent.includes('assigned certificates')", 'assignment conflict', 5000);
  const unconfirmedDeletes = [plain('DELETE', remove, 'Bad reply'), route('DELETE', remove, {}), plain('DELETE', remove, '')];
  for (const response of unconfirmedDeletes) {
    await given(response, read(templates, { templates: [defaults, row] }));
    await page.click('#delete-template-cancel');
    await wait('[data-delete-template=unused]');
    await page.click('[data-delete-template=unused]');
    await page.click('#delete-template-submit');
    await page.wait("document.querySelector('#delete-template-error').textContent.includes('could not be confirmed')", 'unconfirmed deletion', 5000);
    assert.equal(await page.visible('#delete-template-submit'), false);
  }
  await page.click('#delete-template-cancel');
  await wait('[data-delete-template=unused]');
  await page.click('[data-delete-template=unused]');
  await given(route('DELETE', remove, null, 204), read(templates, { templates: [defaults] }));
  await page.eval("document.querySelector('#delete-template-submit').click(); document.querySelector('#delete-template-submit')?.click()");
  await wait('[data-close-templates]');
  assert.equal(await page.exists('[data-delete-template]'), false);
  assert.deepEqual(writes().map((r) => r.method + ' ' + new URL(r.url).pathname.slice('/api/v1/'.length)),
    [...Array(stopCount).fill('POST ' + stop), 'PUT ' + put, 'PUT ' + put, 'PUT ' + put,
      'PUT consumers/site/bindings/optional/endpoints', ...Array(unconfirmedDeletes.length + 2).fill('DELETE ' + remove)]);
  assert.deepEqual(await page.external(), []);
}
