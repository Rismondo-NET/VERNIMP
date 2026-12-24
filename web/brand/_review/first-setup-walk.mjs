// Real console in headless Edge, SIMULATED server answers only (loopback fixtures: no agent, no host,
// no CA, no approval store). Walks the first setup of one LDAPS binding end to end as an administrator
// does it: the section on the binding, the read-only check and its bounded wait, the result in words,
// the review with what stands in the way, the start with a reason and a fresh password, a refusal
// between review and start, the job's progress, closing mid-way, and the same at phone width.
// What it proves is the console's side of ui-contract.md; the server's side is proven by its own tests.
import assert from 'node:assert/strict';
import { systemAnswer } from './system-answer.mjs';

const SERVER_TIME = '2026-12-14T09:00:00Z';
const fp = (c) => c.repeat(64);
const IDS = /\b(?:wrk|bnd|ver|cns|crt|job|op|dep|apr)_[A-Za-z0-9]{6,}\b/;

export async function firstSetupWalk(page, url, capture, phase) {
  const session = { user: { id: 'one', name: 'Lab administrator', role: 'admin', source: 'local' }, version: 'test', csrfToken: 'fixture-only', serverTime: SERVER_TIME,
    confirmationRules: { initialize_binding: {} } };
  const host = { id: 'wrk_0123456789abcdef', hostname: 'dc01.lab.example.test', state: 'active', mode: 'deliver', environment: 'lab', connection_profile_id: 'cp_dc0000000001', agent_version: '1.1.31' };
  const versions = [{ id: 'ver_newest000001', number: 3, fingerprint: fp('c'), notAfter: '2027-06-01T00:00:00Z' },
    { id: 'ver_served000001', number: 2, fingerprint: fp('b'), notAfter: '2027-03-01T00:00:00Z' }];
  const binding = { id: 'bnd_ldaps0000001', kind: 'ldaps', label: 'LDAPS', certificateId: 'crt_dc0000000001', certificateName: 'DC certificate',
    params: { dc_fqdn: host.hostname }, versions, endpoints: [{ host: host.hostname, port: 636 }], deployment: null };
  const consumer = { id: 'cns_dc0000000001', name: 'DC01', adapter: 'VERNIMP agent', adapterType: 'hostagent', environment: 'lab', connectionProfileId: 'cp_dc0000000001',
    connection: 'cp_dc0000000001:0', capabilities: [], verificationNote: 'Checked on port 636.', bindings: [binding], removable: false, removalBlockedReason: 'has_bindings' };
  const manifest = { type: 'hostagent', display_name: 'VERNIMP agent', connection: true, capabilities: { async_external_actor: true }, binding_kinds: [{ kind: 'ldaps', initialization: true }] };
  const base = `consumers/${consumer.id}/bindings/${binding.id}`;
  const preflightBase = { jobId: 'job_preflight01', consumerId: consumer.id, bindingId: binding.id, hostId: host.id, superseded: false, stale: false };
  const waitingView = { ...preflightBase, jobState: 'queued', status: 'waiting' };
  const adoptView = { ...preflightBase, jobState: 'succeeded', status: 'observed', versionId: 'ver_served000001', target: fp('b'), preflight: 'op_preflight0001', observedAt: '2026-12-14T08:59:30Z',
    assessment: { state: 'adopt_served', baseline: fp('b'), needsImport: false, localConsent: true },
    facts: { probe: { outcome: 'certificate', fingerprint: fp('b') }, ntds: { state: 'read', count: 0 }, machine: { state: 'read', count: 1, candidates: [{ fingerprint: fp('b') }] },
      served: { fingerprint: fp('b'), present: true, has_key: true }, consent: true },
    offer: { preflight: 'op_preflight0001', mode: 'adopt_served', baseline: fp('b'), target: fp('b'), versionId: 'ver_served000001' } };
  const preview = (blockers) => ({ ready: !blockers.length, consumerId: consumer.id, bindingId: binding.id, hostId: host.id, preflight: 'op_preflight0001', versionId: 'ver_served000001',
    certificateId: binding.certificateId, mode: 'adopt_served', baseline: fp('b'), target: fp('b'), pins: fp('b'), needsImport: false, localConsent: true, observedAt: adoptView.observedAt,
    endpoints: [{ host: host.hostname, port: 636 }], production: false, productionObjects: [], named: [], blockers,
    steps: [`Give a single-use approval for this first setup of binding ${binding.id} on host ${host.hostname} and spend it on the job that carries it out.`] });

  // Answers that change as the walk goes on. Every unanswered API call is recorded and refused.
  const live = { preflight: [{ ...waitingView, waitStage: 'collected' }, adoptView], preview: preview([{ code: '', message: `worker host ${host.id} only inspects; let it deliver first` },
    { code: '', message: `preflight op_preflight0001 is older than 1h0m0s; run the preflight again` }]), start: null, job: [], consumer, host };
  const unexpected = [];
  const json = (method, path, answer) => ({ match: (target, verb) => verb === method && new URL(target).pathname === '/api/v1/' + path, get fulfill() { return answer(); } });
  const fixed = (method, path, body, code = 200) => json(method, path, () => ({ code, body }));
  const pop = (list) => (list.length > 1 ? list.shift() : list[0]);
  let preflightGets = 0;
  let current = null;
  const rules = () => [
    fixed('GET', 'health', { status: 'ok', bootstrapRequired: false }), fixed('GET', 'session', session), fixed('GET', 'auth/options', {}),
    fixed('GET', 'console/names', { names: [] }), fixed('GET', 'setup-guide', { finished: true }), fixed('GET', 'alerts', { alerts: [] }), fixed('GET', 'incidents', { incidents: [], count: 0 }),
    fixed('GET', 'backup-status', { lastBackup: null }), fixed('GET', 'notification-channels', { channels: [] }), fixed('GET', 'discovery/summary', { total: 0, byFinding: {} }), fixed('GET', 'blackouts', { blackouts: [] }),
    fixed('GET', 'updates', { hold: { active: false }, installedVersion: 'test' }), fixed('GET', 'team-access', { teams: [] }), fixed('GET', 'approvals', { approvals: [] }),
    json('GET', 'hosts', () => ({ code: 200, body: { hosts: [live.host], worker_names: [], worker_port: '9443', agent_packages: [] } })), fixed('GET', 'jobs', { jobs: [] }),
    fixed('GET', `hosts/${host.id}`, { ...host, observations: { inventory: { result: { certificates: [
      { fingerprint: fp('a'), details: { name: 'Another eligible certificate', dns_names: [host.hostname] } },
      { fingerprint: fp('b'), details: { name: 'Existing directory certificate', dns_names: [host.hostname] } },
      { fingerprint: fp('c'), details: { friendly_name: 'Directory listener', common_name: host.hostname, dns_names: [host.hostname] } },
    ] } } } }),
    // What a confirmation dialog reads to name its objects, and the server's answer that a lab action needs no approval.
    fixed('GET', 'certificates', { certificates: [{ id: binding.certificateId, name: binding.certificateName, environment: 'lab' }] }),
    fixed('GET', 'consumers', { consumers: [{ id: consumer.id, name: consumer.name, environment: 'lab' }] }),
    fixed('GET', 'ca-profiles', { caProfiles: [] }), fixed('GET', 'dns-profiles', { dnsProfiles: [] }),
    fixed('POST', 'approvals/preview', { required: 'none', named: [], covered: false }),
    fixed('GET', 'connection-profiles', { connectionProfiles: [{ id: 'cp_dc0000000001', adapter: 'hostagent', name: 'dc01', host: host.hostname, port: 0, environment: 'lab' }] }),
    fixed('GET', 'adapters', { adapters: [manifest] }), json('GET', `consumers/${consumer.id}`, () => ({ code: 200, body: live.consumer })),
    json('GET', `systems/${consumer.id}`, () => ({ code: 200, body: systemAnswer(live.host, live.consumer) })), fixed('GET', 'deployments', { deployments: [] }),
    { match: (target, verb) => {
      const path = new URL(target).pathname;
      if (verb === 'GET' && path === `/api/v1/${base}/preflights/job_preflight01`) { preflightGets++; current = { code: 200, body: pop(live.preflight) }; return true; }
      if (verb === 'POST' && path === `/api/v1/${base}/preflights`) { current = { code: 202, body: live.immediate ? pop(live.preflight) : { ...waitingView, waitStage: 'queued' } }; return true; }
      if (verb === 'POST' && path === `/api/v1/${base}/initialization/preview`) { current = live.previewAnswer || { code: 200, body: live.preview }; return true; }
      if (verb === 'POST' && path === `/api/v1/${base}/initialization`) { current = live.start; return true; }
      if (verb === 'GET' && path === '/api/v1/jobs/job_initialize01') { current = { code: 200, body: pop(live.job) }; return true; }
      return false;
    }, get fulfill() { return current; } },
    { match: (target) => {
      const path = new URL(target).pathname;
      if (!path.startsWith('/api/v1/')) return false;
      unexpected.push(path);
      return true;
    }, fulfill: { code: 404, body: { error: 'not found' } } },
  ];
  const posts = (path) => page.requests.filter((r) => r.method === 'POST' && new URL(r.url).pathname === '/api/v1/' + path);
  const body = (path) => JSON.parse(posts(path).at(-1)?.body || 'null');
  const wait = (expression, what, timeout = 8000) => page.wait(expression, what, timeout);
  const modalText = () => page.text('#modal-body');
  const waitForResume = () => wait("document.querySelector('#modal #action-submit:not(:disabled)')?.textContent.trim() === 'Resume delivery'", 'ready to resume after checking the approval');
  const fits = () => page.eval("document.documentElement.scrollWidth <= innerWidth && [...document.querySelectorAll('#modal-body *')].every((e) => e.getBoundingClientRect().right <= innerWidth + 1)");
  const footerVisible = () => page.eval("(() => { const f = document.querySelector('#modal .dialog-footer'); if (!f) return false; const r = f.getBoundingClientRect(); return r.bottom <= innerHeight + 1 && r.top >= 0; })()");

  await page.size(1280, 900);
  await page.rules(rules());
  await page.goto(`${url}/?fixture=first-setup#consumers/${consumer.id}?binding=${binding.id}&setup=1`);
  await wait("document.querySelector('[data-first-setup] [data-action=first-setup-check]')", 'the first-setup section on the binding');
  const section = await page.text('[data-first-setup]');
  assert.match(section, /LDAPS first setup/);
  assert.match(section, /The check only reads/);
  assert.equal(await page.eval("document.querySelector('[data-action=first-setup-check]').className"), 'primary', 'a link from a cause makes the check the primary action');
  assert.equal(posts(`${base}/preflights`).length, 0, 'opening the page starts no check');

  // 1. The check is its own explicit, read-only step.
  await page.click('[data-action=first-setup-check]');
  await wait("document.querySelector('#modal').open && /Check LDAPS setup on/.test(document.querySelector('#modal-title')?.textContent || '')", 'the check sheet');
  assert.match(await modalText(), /It writes nothing\./);
  assert.match(await modalText(), /Version to evaluate/);
  assert.equal(posts(`${base}/preflights`).length, 0, 'opening the sheet starts no check either');
  if (capture) await page.shot('first-setup-intro', { viewport: true });
  await page.check('input[name="first-setup-version"][value="ver_served000001"]');
  await page.clickText('Check now', '#modal');
  await wait("/Queued on the server/.test(document.querySelector('#modal-body').textContent)", 'queued before the agent collects the check');
  await wait("/picked up this check/.test(document.querySelector('#modal-body').textContent)", 'agent collected this check');
  const sent = body(`${base}/preflights`);
  assert.equal(sent.versionId, 'ver_served000001');
  assert.ok(/^[A-Za-z0-9._-]{1,128}$/.test(sent.requestKey), 'an idempotency key goes with the check');
  assert.deepEqual(Object.keys(sent).sort(), ['requestKey', 'versionId']);
  await wait("/Port 636 already serves a certificate that VERNIMP can adopt/.test(document.querySelector('#modal-body').textContent)", 'the adoption result', 10000);
  const resultText = await modalText();
  assert.match(resultText, /This is not a first activation\./);
  assert.match(resultText, /Version 3 is newer\. Adopting does not switch to it/);
  assert.match(resultText, /Observed by the agent, not verified\./);
  assert.doesNotMatch(resultText, IDS, 'no raw ID in the result');
  assert.match(await page.eval('location.hash'), /check=job_preflight01/, 'the check is remembered in the address, nothing else');
  if (capture) await page.shot('first-setup-result-adopt', { viewport: true });
  phase('check');

  // 2. Review: every check of the start, read only; what stands in the way has its own way out.
  await page.clickText('Review adoption…', '#modal');
  await wait("/Adopt the served certificate on dc01/.test(document.querySelector('#modal-title')?.textContent || '')", 'the review');
  assert.deepEqual(body(`${base}/initialization/preview`), { preflight: 'op_preflight0001', versionId: 'ver_served000001', mode: 'adopt_served', baseline: fp('b') });
  const blocked = await modalText();
  assert.match(blocked, /2 things stand in the way/);
  assert.match(blocked, /dc01\.lab\.example\.test is in inspect-only mode\. Allow delivery on the computer first\./);
  assert.match(blocked, /This check is out of date or no longer matches the place\. Check again\./);
  assert.match(blocked, /A first setup has no rollback\./);
  assert.match(blocked, /Effect on clients: none expected/);
  assert.doesNotMatch(blocked.replace(/The server’s plan in full.*$/s, ''), IDS, 'no raw ID outside the collapsed server plan');
  assert.ok(await page.exists('#modal [data-action=host-mode][data-mode=deliver]'), 'Allow Delivery… is offered in place');
  assert.ok(await page.exists('#modal [data-role=check-again]'));
  assert.equal(await page.eval("document.querySelector('#modal [data-role=start]').disabled"), true, 'no start while something stands in the way');
  if (capture) await page.shot('first-setup-review-blocked', { viewport: true });

  // Check again → a fresh check → a clean review.
  live.preflight = [adoptView];
  live.preview = preview([]);
  await page.click('#modal [data-role=check-again]');
  await wait("/Port 636 already serves/.test(document.querySelector('#modal-body').textContent)", 'the result of the second check');
  assert.equal(posts(`${base}/preflights`).length, 2);
  assert.notEqual(body(`${base}/preflights`).requestKey, sent.requestKey, 'a second check is a new request');
  await page.clickText('Review adoption…', '#modal');
  await wait("document.querySelector('#modal [data-role=start]') && !document.querySelector('#modal [data-role=start]').disabled", 'a review that is ready');
  assert.match(await modalText(), /Nothing stands in the way\./);
  phase('review');

  // 3. Start: reason and password, because this session has no confirmation that still counts.
  await page.click('#modal [data-role=start]');
  await wait("document.querySelector('#first-setup-start-form-ownPassword')", 'the start form with a password field');
  assert.match(await modalText(), /Your password, to confirm[^]*It is sent once, never stored, and never shown\./);
  assert.equal(await page.eval("document.querySelector('#first-setup-start-form-ownPassword').type"), 'password');
  // Back and the start sit in the same footer as every earlier step: Back first, the start last.
  assert.deepEqual(await page.eval("[...document.querySelectorAll('#first-setup-start-form .dialog-footer button')].map((b) => b.textContent.trim())"), ['Back', 'Adopt certificate']);
  // A wrong password: said once, at the cleared password field, with the focus back in it; the reason stays.
  live.start = { code: 403, body: { error: 'the password is wrong' } };
  await page.fill('#first-setup-start-form-reason', 'Adopt the served LDAPS certificate on DC01 for renewal.');
  await page.eval("document.querySelector('#first-setup-start-form-ownPassword').value = crypto.randomUUID()");
  await page.click('#first-setup-start-form-submit');
  await wait("/password is wrong/i.test(document.querySelector('[data-field=ownPassword] .field-error')?.textContent || '')", 'the wrong password at its field');
  assert.equal(await page.text('[data-field=ownPassword] .field-error'), 'The password is wrong. Type it again.');
  assert.equal(await page.eval('document.activeElement?.id'), 'first-setup-start-form-ownPassword', 'the focus is back in the password field');
  assert.equal(await page.eval("document.querySelector('#first-setup-start-form-ownPassword').value"), '', 'the refused password is cleared');
  assert.equal(await page.eval("document.querySelector('#first-setup-start-form-ownPassword').getAttribute('aria-invalid')"), 'true');
  assert.equal(await page.text('#first-setup-start-form-error'), '', 'said once: not again above the form');
  assert.equal(await page.eval("document.querySelector('#first-setup-start-form-reason').value"), 'Adopt the served LDAPS certificate on DC01 for renewal.', 'the reason survives');
  assert.doesNotMatch(await modalText(), /Nothing was started\./, 'a wrong password is not a refusal of the start');
  await page.fill('#first-setup-start-form-ownPassword', 'typed-again');
  assert.equal(await page.text('[data-field=ownPassword] .field-error'), '', 'typing again clears the error');
  if (capture) await page.shot('first-setup-wrong-password', { viewport: true });
  // Refused between review and start: said, nothing started, Check again offered, password cleared.
  live.start = { code: 409, body: { error: 'conflict: the binding changed while the first setup was being started; review it again', cause: { code: 'binding_initialize_state_changed', summary: 'A fresh read of the binding no longer shows what the approval names.', severity: 'warning', evidence: { binding: binding.id } } } };
  await page.fill('#first-setup-start-form-reason', 'Adopt the served LDAPS certificate on DC01 for renewal.');
  await page.eval("document.querySelector('#first-setup-start-form-ownPassword').value = crypto.randomUUID()");
  await page.click('#first-setup-start-form-submit');
  await wait("/Nothing was started\\./.test(document.querySelector('#modal-body').textContent)", 'the refusal');
  const refused = body(`${base}/initialization`);
  assert.equal(typeof refused.password, 'string');
  assert.equal(refused.password.length > 0, true);
  assert.equal(refused.reason, 'Adopt the served LDAPS certificate on DC01 for renewal.');
  assert.deepEqual([refused.preflight, refused.versionId, refused.mode, refused.baseline], ['op_preflight0001', 'ver_served000001', 'adopt_served', fp('b')]);
  assert.ok(refused.requestKey);
  assert.equal(await page.eval("document.querySelector('#first-setup-start-form-ownPassword').value"), '', 'the password never survives an attempt');
  assert.doesNotMatch(await page.text('#first-setup-problem'), IDS);
  assert.ok(await page.exists('#first-setup-problem [data-role=check-again]'));

  // Accepted: the job is followed until it settles; "verified" is left to the live check.
  live.start = { code: 201, body: { approvalId: 'apr_fixture00001', deployment: { id: 'dep_initialize01' }, job: { id: 'job_initialize01', state: 'queued', steps: [] } } };
  live.job = [{ id: 'job_initialize01', state: 'running', steps: [{ name: 'check', state: 'succeeded' }, { name: 'initialize', state: 'running' }] },
    { id: 'job_initialize01', state: 'succeeded', steps: [{ name: 'check', state: 'succeeded' }, { name: 'initialize', state: 'succeeded' }, { name: 'verify', state: 'succeeded' }] }];
  await page.eval("document.querySelector('#first-setup-start-form-ownPassword').value = crypto.randomUUID()");
  await page.click('#first-setup-start-form-submit');
  await wait("/First setup on dc01/.test(document.querySelector('#modal-title')?.textContent || '')", 'the progress sheet');
  await wait("/The job finished/.test(document.querySelector('#modal-body').textContent)", 'the finished job', 15000);
  const done = await modalText();
  // The server's binding shows no live observation yet: the sheet says so and gives the one next step.
  assert.match(done, /Not verified yet/);
  assert.match(done, /this server has not yet seen port 636 on dc01\.lab\.example\.test serve the certificate/);
  assert.doesNotMatch(done, /\bVerified\b/, 'a finished job alone is never called verified');
  assert.match(done, /Next step\. Close this window\. The place shows what this server observes next\./, 'no Check live where the binding has none');
  assert.ok(await page.exists('#modal .dialog-footer button.primary'), 'Done is the single default once the job settled');
  assert.equal(await page.text('#modal .dialog-footer button.primary'), 'Done');
  assert.ok(await page.exists('#modal a[href="#jobs/job_initialize01"]'));
  assert.ok(await page.exists('#modal a[href="#deployments/dep_initialize01"]'));
  await page.clickText('Done', '#modal');
  await wait("!document.querySelector('#modal').open", 'closed');
  phase('start');

  // 4. Closing during the wait stops watching: no more reads after the window is gone.
  live.preflight = [waitingView];
  // Closing the sheet starts an asynchronous refresh of the binding.
  const lastCheck = `[data-first-setup="${binding.id}"] [data-action=first-setup-show][data-job="${waitingView.jobId}"]`;
  await wait(`document.querySelector(${JSON.stringify(lastCheck)})`, 'the saved LDAPS check on the refreshed binding');
  await page.click(lastCheck);
  await wait("/Queued on the server|Waiting for dc01/.test(document.querySelector('#modal-body')?.textContent || '')", 'the wait for a remembered check');
  await page.clickText('Close', '#modal');
  await wait("!document.querySelector('#modal').open", 'closed during the wait');
  const after = preflightGets;
  await new Promise((done) => setTimeout(done, 4500));
  assert.equal(preflightGets, after, 'a closed window polls no more');
  phase('closeWhileWaiting');

  // 5. Phone width: the sheet fits, its footer stays on screen.
  await page.size(390, 760);
  live.preflight = [adoptView];
  live.preview = preview([{ code: 'worker_initialize_consent_required', message: 'local consent is missing' }]);
  await page.click('[data-action=first-setup-check]');
  await wait("document.querySelector('#modal').open && document.querySelector('#modal .dialog-footer')", 'the sheet on a phone');
  assert.ok(await fits(), 'no horizontal overflow at 390 px');
  assert.ok(await footerVisible(), 'the footer is on screen at 390 px');
  await page.clickText('Check now', '#modal');
  await wait("/Review adoption…/.test(document.querySelector('#modal-body').textContent)", 'the result on a phone', 10000);
  await page.clickText('Review adoption…', '#modal');
  await wait("/Local consent is missing on dc01/.test(document.querySelector('#modal-body').textContent)", 'the consent blocker');
  assert.ok(await fits(), 'the review fits at 390 px');
  assert.ok(await footerVisible(), 'the review footer is on screen at 390 px');
  if (capture) await page.shot('first-setup-review-phone', { viewport: true });
  await page.key('Escape', 27);
  await wait("!document.querySelector('#modal').open", 'closed with Escape');
  await page.size(1280, 900);
  phase('phone');

  // 6. A first setup that this server then saw on the wire: the sheet says Verified with the version, the binding
  //    stops asking for a setup, and setup=/check= leave the address, also on a reload of an old link.
  const observed = { bindingId: binding.id, host: host.hostname, port: 636, sni: host.hostname, servedFingerprint: fp('b'), configuredFingerprint: fp('b'),
    fingerprintMatch: true, chainResult: 'trusted', nameMatch: true, checkedAt: '2026-12-14T08:59:50Z', configuredReadAt: '2026-12-14T08:59:40Z' };
  const verifiedBinding = { ...binding, endpoints: [observed], rollback: { allowed: false, reason: 'No earlier version to return to.' },
    deployment: { id: 'dep_initialize02', consumerId: consumer.id, certificateId: binding.certificateId, mode: 'deploy', state: 'succeeded', stage: 'verified',
      versionNumber: 2, versionFingerprint: fp('b'), jobId: 'job_initialize01', bindings: [{ bindingId: binding.id, kind: 'ldaps', state: 'verified', verifiable: true }],
      endpoints: [{ ...observed }] } };
  live.preflight = [adoptView];
  live.preview = preview([]);
  await page.goto(`${url}/?fixture=first-setup-again#consumers/${consumer.id}?binding=${binding.id}&setup=1`);
  await wait("document.querySelector('[data-first-setup] [data-action=first-setup-check]')", 'the section before the second first setup');
  await page.click('[data-action=first-setup-check]');
  await wait("document.querySelector('#modal').open && /Check LDAPS setup on/.test(document.querySelector('#modal-title')?.textContent || '')", 'the check sheet again');
  await page.check('input[name="first-setup-version"][value="ver_served000001"]');
  await page.clickText('Check now', '#modal');
  await wait("/Review adoption…/.test(document.querySelector('#modal-body').textContent)", 'the adoption result again', 10000);
  // A first setup of this binding already runs (an earlier start whose answer was lost): the review and the start
  // both lead to that job, say that nothing second was started, and do not send the person to another check.
  const running = { code: 409, body: { error: 'conflict: job job_initialize01 is already setting up this binding. Open that job to follow its progress. No second setup was started.' } };
  live.previewAnswer = running;
  await page.clickText('Review adoption…', '#modal');
  await wait("document.querySelector('#modal [data-first-setup-running]')", 'the running job instead of a review');
  assert.match(await modalText(), /No second setup was started\. A first setup of this place is already running as its own job\. Open that job to follow its progress\./);
  assert.ok(await page.exists('#modal .dialog-footer a.primary[href="#jobs/job_initialize01"]'), 'Open job is the way on');
  assert.equal(await page.exists('#modal [data-role=check-again]'), false, 'no new check is suggested');
  assert.doesNotMatch(await modalText(), IDS, 'the job is linked, not named by its ID');
  assert.equal(await page.eval('document.activeElement?.getAttribute("href")'), '#jobs/job_initialize01');
  await page.clickText('Close', '#modal');
  await wait("!document.querySelector('#modal').open", 'closed after the running job');
  live.previewAnswer = null;
  await page.click('[data-action=first-setup-check]');
  await wait("document.querySelector('#modal').open && /Check LDAPS setup on/.test(document.querySelector('#modal-title')?.textContent || '')", 'the check sheet once more');
  await page.check('input[name="first-setup-version"][value="ver_served000001"]');
  await page.clickText('Check now', '#modal');
  await wait("/Review adoption…/.test(document.querySelector('#modal-body').textContent)", 'the adoption result once more', 10000);
  await page.clickText('Review adoption…', '#modal');
  await wait("document.querySelector('#modal [data-role=start]') && !document.querySelector('#modal [data-role=start]').disabled", 'a clean review');
  await page.click('#modal [data-role=start]');
  await wait("document.querySelector('#first-setup-start-form-ownPassword')", 'the start form again');
  live.start = running;
  await page.fill('#first-setup-start-form-reason', 'Adopt the served LDAPS certificate on DC01 for renewal.');
  await page.eval("document.querySelector('#first-setup-start-form-ownPassword').value = crypto.randomUUID()");
  const startsBefore = posts(`${base}/initialization`).length;
  await page.click('#first-setup-start-form-submit');
  await wait("document.querySelector('#first-setup-problem [data-first-setup-running]')", 'the running job instead of a second start');
  assert.equal(posts(`${base}/initialization`).length, startsBefore + 1, 'one start was sent and refused');
  assert.ok(await page.exists('#first-setup-problem a.primary[href="#jobs/job_initialize01"]'));
  assert.equal(await page.exists('#first-setup-problem [data-role=check-again]'), false, 'no new check is suggested');
  assert.equal(await page.visible('#first-setup-start-form'), false, 'the start cannot be sent again from here');
  assert.equal(await page.eval("document.querySelector('#first-setup-start-form-ownPassword').value"), '', 'the password never survives an attempt');
  if (capture) await page.shot('first-setup-already-running', { viewport: true });
  await page.key('Escape', 27);
  await wait("!document.querySelector('#modal').open", 'closed after the refused second start');
  await page.click('[data-action=first-setup-check]');
  await wait("document.querySelector('#modal').open && /Check LDAPS setup on/.test(document.querySelector('#modal-title')?.textContent || '')", 'the check sheet for the real start');
  await page.check('input[name="first-setup-version"][value="ver_served000001"]');
  await page.clickText('Check now', '#modal');
  await wait("/Review adoption…/.test(document.querySelector('#modal-body').textContent)", 'the adoption result for the real start', 10000);
  await page.clickText('Review adoption…', '#modal');
  await wait("document.querySelector('#modal [data-role=start]') && !document.querySelector('#modal [data-role=start]').disabled", 'a clean review for the real start');
  await page.click('#modal [data-role=start]');
  await wait("document.querySelector('#first-setup-start-form-ownPassword')", 'the start form for the real start');
  await page.fill('#first-setup-start-form-reason', 'Adopt the served LDAPS certificate on DC01 for renewal.');
  await page.eval("document.querySelector('#first-setup-start-form-ownPassword').value = crypto.randomUUID()");
  live.start = { code: 201, body: { approvalId: 'apr_fixture00002', deployment: { id: 'dep_initialize02' }, job: { id: 'job_initialize01', state: 'queued', steps: [] } } };
  live.job = [{ id: 'job_initialize01', state: 'succeeded', steps: [{ name: 'check', state: 'succeeded' }, { name: 'import', state: 'skipped' }, { name: 'initialize', state: 'succeeded' }, { name: 'verify', state: 'succeeded' }] }];
  live.consumer = { ...consumer, bindings: [verifiedBinding] };
  await page.click('#first-setup-start-form-submit');
  await wait("/This server checked it live/.test(document.querySelector('#modal-body')?.textContent || '')", 'the verified outcome', 15000);
  const verifiedText = await modalText();
  assert.match(verifiedText, /Verified Port 636 on dc01\.lab\.example\.test serves version 2\. This server checked it live\./);
  assert.doesNotMatch(verifiedText, /Not verified yet/);
  assert.match(verifiedText, /Import · Nothing to import: the served certificate and its key stay as they are/);
  assert.doesNotMatch(verifiedText, /\bskipped\b|\bretry\b|_/, 'no raw step state or code word');
  assert.doesNotMatch(await page.eval('location.hash'), /setup=|check=/, 'a verified setup leaves no setup prompt in the address');
  if (capture) await page.shot('first-setup-verified', { viewport: true });
  await page.clickText('Done', '#modal');
  await wait("!document.querySelector('#modal').open && !document.querySelector('[data-first-setup]') && document.querySelector('[data-action=redeploy]')", 'the binding after the verified setup');
  // An old link with setup=1 asks for nothing once the binding is verified.
  await page.goto(`${url}/?fixture=first-setup-done#consumers/${consumer.id}?binding=${binding.id}&setup=1&check=job_preflight01`);
  await wait("document.querySelector('[data-action=redeploy]') && !/setup=|check=/.test(location.hash)", 'the verified binding from an old link');
  assert.equal(await page.exists('[data-first-setup]'), false, 'no first-setup section once verified');
  assert.equal(await page.exists('[data-action=first-setup-check]'), false);
  phase('verification');

  // 7. Sending keys needs a deliberate press: Enter right after opening Redeploy or Allow delivery confirms nothing.
  const focusId = () => page.eval('document.activeElement?.id || document.activeElement?.tagName');
  const footer = () => page.eval("[...document.querySelectorAll('#modal .dialog-footer button')].filter((b) => b.getClientRects().length).map((b) => b.textContent.trim())");
  await page.click('[data-action=redeploy]');
  await wait("document.querySelector('#action-submit') && !document.querySelector('#action-submit').disabled", 'the Redeploy dialog, ready');
  assert.equal(await focusId(), 'modal-title', 'the focus starts on the heading, not on Redeploy');
  assert.equal(await page.eval("document.querySelector('#version-select').value"), '2', 'the installed version is preselected');
  assert.match(await modalText(), /Version 2 is already installed here\. Redeploying it installs the same version again; nothing is ordered\./);
  assert.deepEqual(await footer(), ['Cancel', 'Redeploy'], 'Tab reaches Cancel before Redeploy');
  await page.key('Enter', 13, '\r');
  await new Promise((done) => setTimeout(done, 600));
  assert.equal(await page.eval("document.querySelector('#modal').open"), true, 'Enter did not confirm');
  assert.equal(posts(`consumers/${consumer.id}/redeploy`).length, 0, 'nothing was sent by Enter');
  if (capture) await page.shot('redeploy-no-default', { viewport: true });
  await page.key('Escape', 27);
  await wait("!document.querySelector('#modal').open", 'Redeploy closed');

  live.host = { ...host, mode: 'inspect' };
  await page.goto(`${url}/?fixture=first-setup-inspect#consumers/${consumer.id}`);
  await wait("document.querySelector('[data-action=host-mode][data-mode=deliver]')", 'Allow delivery on the page of the system');
  await page.click('[data-action=host-mode][data-mode=deliver]');
  await wait("document.querySelector('#action-submit') && !document.querySelector('#action-submit').disabled", 'the Allow delivery dialog, ready');
  assert.equal(await focusId(), 'modal-title', 'the focus starts on the heading, not on Allow delivery');
  assert.match(await modalText(), /can start delivering right away/);
  assert.deepEqual(await footer(), ['Cancel', 'Allow delivery']);
  await page.key('Enter', 13, '\r');
  await new Promise((done) => setTimeout(done, 600));
  assert.equal(await page.eval("document.querySelector('#modal').open"), true, 'Enter did not allow delivery');
  assert.equal(posts(`hosts/${host.id}/mode`).length, 0, 'nothing was sent by Enter');
  if (capture) await page.shot('allow-delivery-no-default', { viewport: true });
  await page.key('Escape', 27);
  await wait("!document.querySelector('#modal').open", 'Allow delivery closed');
  live.host = host;
  live.consumer = consumer;

  // Walk the interrupted delivery from the certificate without navigating via a job or another inventory.
  const stopped = { id: 'dep_stopped00001', jobId: 'job_stopped00001', state: 'needs_attention', stage: 'issued', mode: 'deploy',
    consumerId: consumer.id, consumerName: consumer.name, certificateId: binding.certificateId, certificateName: binding.certificateName,
    versionId: versions[0].id, versionNumber: 3, versionFingerprint: fp('c'), failure: { code: 'binding_ldaps_store_empty' }, bindings: [], endpoints: [], observations: [] };
  const dc = { ...consumer, bindings: [{ ...binding, reviewToken: fp('d'), versions: [versions[0]], deployment: stopped }] };
  const certificate = { id: binding.certificateId, name: binding.certificateName, names: [host.hostname], environment: 'lab', state: 'valid',
    currentVersion: 3, versions: [versions[0]], destinations: [dc], latestIssueJob: null, notAfter: versions[0].notAfter,
    dnsProfiles: [], actions: { issue: { allowed: true } } };
  // A legacy wildcard pairing fails before a plan exists. Walk the way out
  // from that delivery, including the actual request made on confirmation.
  const wildcard = { ...stopped, state: 'failed', failure: { code: 'binding_ldaps_certificate_name_missing',
    severity: 'error', summary: 'The exact DNS name is missing.', evidence: { dcFqdn: host.hostname, wildcardOnly: true } } };
  live.consumer = { ...dc, bindings: [{ ...binding, deployment: wildcard }] };
  const beforeRemoval = page.requests.length;
  await page.rules([fixed('GET', `certificates/${certificate.id}`, { ...certificate, names: ['*.lab.example.test'], destinations: [live.consumer] }),
    fixed('GET', `deployments/${wildcard.id}`, wildcard),
    fixed('GET', `jobs/${wildcard.jobId}`, { id: wildcard.jobId, kind: 'deploy', state: 'failed', steps: [] }),
    json('DELETE', base, () => { live.consumer = { ...dc, bindings: [] }; return { code: 204, text: '' }; }),
    fixed('GET', 'users', { users: [] }), ...rules()]);
  await page.goto(`${url}/?fixture=wildcard#deployments/${wildcard.id}`);
  await wait("document.querySelector('#delivery-next-step')", 'legacy name mismatch');
  assert.equal(await page.exists('[data-action=retry-delivery]'), false);
  await page.clickText('Review LDAPS place');
  await wait("document.querySelector('[data-action=remove-binding]')", 'the matching binding');
  assert.equal(await page.eval('location.hash'), `#consumers/${consumer.id}?binding=${binding.id}`);
  await page.click('[data-action=remove-binding]');
  await wait("document.querySelector('#modal').open", 'review removal');
  assert.match(await modalText(), /without retrying/);
  assert.equal(page.requests.slice(beforeRemoval).some(r => r.method === 'DELETE'), false);
  await page.clickText('Remove place', '#modal');
  await wait("!document.querySelector('#modal').open && /manages no certificate here/.test(document.body.textContent)", 'removed legacy pairing');
  assert.deepEqual(page.requests.slice(beforeRemoval).filter(r => ['DELETE', 'PUT', 'POST'].includes(r.method)).map(r => [r.method, new URL(r.url).pathname]),
    [['DELETE', '/api/v1/' + base]], 'remove just this binding without a retry, approval or new order');
  live.consumer = dc;
  const foreign = { ...adoptView, offer: null, versionId: versions[0].id, target: fp('c'),
    assessment: { state: 'refused', reason: 'binding_ldaps_served_not_target' },
    facts: { ...adoptView.facts, consent: false, ntds: { state: 'absent', count: 0 },
      served: { ...adoptView.facts.served, key_usable: true, names_dc: true, valid_now: true, usage: 'server_auth', managed: false },
      machine: { state: 'read', count: 2, candidates: [{ fingerprint: fp('a') }, { fingerprint: fp('b') }] },
      served_names: { friendly_name: 'Current directory service', common_name: host.hostname, issuer: 'Lab issuer',
        dns_names: [host.hostname, 'directory.lab.example.test'], windows_thumbprint: 'D'.repeat(40) } } };
  const selected = (hasKey) => ({ ...foreign,
    assessment: hasKey ? { state: 'rotation', baseline: fp('b') } : { state: 'refused', reason: 'binding_ldaps_ntds_key_missing' },
    facts: { ...foreign.facts, served_names: undefined, ntds: { state: 'read', count: 1, entries: [{ fingerprint: fp('b'), has_key: hasKey }] } } });
  live.preflight = [foreign, selected(false), selected(true)];
  const before = page.requests.length;
  let resumed = false;
  const verified = { ...verifiedBinding, versions: [{ ...versions[0], leafNames: { commonName: host.hostname, dnsNames: [host.hostname] } }],
    endpoints: [{ ...observed, servedFingerprint: fp('c'), configuredFingerprint: fp('c') }],
    deployment: { ...stopped, failure: null, stage: 'verified', state: 'succeeded', bindings: verifiedBinding.deployment.bindings.map(p => ({ ...p, binding: 'LDAPS' })),
      endpoints: [{ ...observed, servedFingerprint: fp('c'), configuredFingerprint: fp('c') }] } };
  await page.rules([json('GET', `certificates/${certificate.id}`, () => ({ code: 200, body: resumed
    ? { ...certificate, destinations: [{ ...dc, bindings: [verified] }], status: { level: 'green', code: 'ok' }, next: { kind: 'none', at: null },
      places: [{ bindingId: binding.id, label: 'LDAPS', endpoint: host.hostname + ':636', certificate: { id: certificate.id, name: certificate.name }, system: { id: consumer.id, name: consumer.name }, consumerId: consumer.id,
        seen: 'right', currentVersion: 3, servedVersion: 3, servedNotAfter: certificate.notAfter, checkedAt: observed.checkedAt, attemptedAt: observed.checkedAt, chainResult: 'trusted', nameMatch: true, installed: 'version', installedVersion: 3, installedAt: observed.checkedAt }] } : certificate })),
    json('POST', `deployments/${stopped.id}/retry`, () => { resumed = true; return { code: 202, body: { id: stopped.jobId } }; }),
    fixed('GET', `deployments/${stopped.id}`, stopped),
    fixed('GET', `jobs/${stopped.jobId}`, { id: stopped.jobId, kind: 'deploy', state: 'needs_attention', steps: [] }),
    fixed('GET', 'users', { users: [] }), ...rules()]);
  await page.size(1280, 800);
  const checkButton = '[data-action=first-setup-check]';
  await page.goto(`${url}/?fixture=setup-delivery#deployments/${stopped.id}`);
  await wait(`document.querySelector('${checkButton}')`, 'empty store on the delivery');
  assert.equal(await page.exists('[data-action=retry-delivery]'), false);
  await page.goto(`${url}/?fixture=setup-certificate#certificates/${certificate.id}`);
  await wait(`document.querySelector('${checkButton}')`, 'empty store on the certificate');
  assert.equal(await page.eval(`document.querySelectorAll('${checkButton}').length`), 1);
  assert.equal(await page.exists('[data-action=retry-delivery]'), false);
  assert.equal(page.requests.slice(before).some((r) => r.method === 'POST'), false);
  await page.click(checkButton);
  await wait("/Check NTDS selection/.test(document.querySelector('#modal-body').textContent)", 'one version goes straight to the agent check');
  assert.match(await modalText(), /NTDS Personal does not exist/);
  assert.match(await modalText(), /Copy only that certificate/);
  for (const word of ['Friendly name', 'Current directory service', 'Common name (CN)', 'DNS names (SAN)', 'directory.lab.example.test', 'Lab issuer'])
    assert.ok((await modalText()).includes(word), word);
  assert.doesNotMatch(await modalText(), /Another eligible certificate|Existing directory certificate/);
  assert.match((await modalText()).replace(/\s/g, ''), new RegExp(fp('b')));
  assert.doesNotMatch(await modalText(), /adopt|approval|consent|Retry delivery/i);
  assert.equal(await page.exists('#modal [data-action=retry-delivery]'), false);
  assert.equal(await fits(), true);
  if (capture) await page.shot('first-setup-current-selection', { viewport: true });
  await page.size(390, 844);
  await page.click('#modal .first-setup-result summary');
  const identity = await page.text('#modal .first-setup-result details');
  assert.ok(identity.includes('D'.repeat(40)) && identity.replace(/\s/g, '').includes(fp('b')) && !identity.includes(fp('a')), 'only the served leaf');
  assert.equal(await page.exists('[data-lookup]'), false, 'no PowerShell needed with a current worker');
  assert.equal(await fits(), true, 'Windows instructions fit at phone width');
  await page.click('#modal .first-setup-result summary');
  await page.size(1280, 800);
  await page.clickText('Check NTDS selection', '#modal');
  await wait("/Check the NTDS private key link/.test(document.querySelector('#modal-body').textContent)", 'a matching fingerprint alone is insufficient');
  assert.match(await modalText(), /fingerprint matches/);
  assert.doesNotMatch(await modalText(), /Review delivery|Review adoption|Copy only/);
  assert.equal(await page.exists('#modal [data-action=retry-delivery], #modal [data-action=deliver]'), false);
  await page.clickText('Check NTDS selection', '#modal');
  await wait("document.querySelector('#modal [data-action=retry-delivery]')", 'rotation offers the original job');
  assert.match(await modalText(), /Review delivery of version 3/);
  await wait("/Existing directory certificate/.test(document.querySelector('#modal-body').textContent)", 'older agent falls back to inventory by digest');
  assert.doesNotMatch(await modalText(), /Another eligible certificate|Friendly name|Common name \(CN\)/);
  await page.click('#modal [data-action=retry-delivery]');
  await wait("/Resume delivery to DC01/.test(document.querySelector('#modal-body').textContent)", 'ordinary retry review');
  assert.match(await modalText(), /version 3/);
  assert.doesNotMatch(await modalText(), /NTDS Personal is empty|Check LDAPS setup/);
  await waitForResume();
  assert.deepEqual(page.requests.slice(before).filter((r) => r.method === 'POST').map((r) => new URL(r.url).pathname),
    [`/api/v1/${base}/preflights`, `/api/v1/${base}/preflights`, `/api/v1/${base}/preflights`, '/api/v1/approvals/preview'], 'three reads and a review, no write or new approval');
  await page.clickText('Resume delivery', '#modal');
  await wait("!document.querySelector('#modal').open && /DC01 serves the right certificate/.test(document.body.textContent)", 'server verified the resumed version');
  assert.equal(posts(`deployments/${stopped.id}/retry`).length, 1, 'only the existing delivery resumes');
  assert.deepEqual(body(`deployments/${stopped.id}/retry`), { reviewedBindings: [fp('d')] });
  assert.equal(await page.exists(checkButton), false, 'no setup loop after live verification');

  live.consumer = { ...dc, bindings: [verified] };
  await page.goto(`${url}/?fixture=setup-proof#consumers/${consumer.id}?binding=${binding.id}`);
  await wait("document.querySelector('.place-rows .leaf-identity')", 'three sources on the resumed binding');
  await page.eval("document.querySelector('.place-rows .leaf-identity').closest('details').open = true");
  const columns = await page.eval("[...document.querySelectorAll('.place-rows dl > div')].filter(e => e.querySelector('.leaf-identity')).map(e => e.innerText)");
  assert.equal(columns.length, 3);
  for (const column of columns) {
    for (const word of ['Directory listener', 'CN', host.hostname, 'DNS SAN']) assert.ok(column.includes(word), column);
  }
  if (capture) await page.shot('binding-certificate-comparison', { viewport: false });
  await page.size(390, 844);
  assert.equal(await page.eval('document.documentElement.scrollWidth <= innerWidth'), true, 'three certificate identities fit on a phone');
  await page.size(1280, 800);

  // A server that can prepare LDAPS offers the current certificate and keeps
  // the waiting version separate. A second service joins the ordinary review.
  const pin = { ...foreign, assessment: { state: 'pin_current', baseline: fp('b'), localConsent: false, needsImport: false },
    facts: { ...foreign.facts, consent: false, can_select_served: true, target: { present: false, fingerprint: fp('c') } },
    offer: { preflight: foreign.preflight, mode: 'pin_current', baseline: fp('b'), target: fp('c'), versionId: versions[0].id } };
  const noConsent = { ...pin, facts: { ...pin.facts } };
  delete noConsent.facts.can_select_served;
  const readBack = { ...selected(true), jobId: 'job_readback0001', preflight: 'op_readback0001' };
  const pinInput = { preflight: pin.preflight, mode: 'pin_current', baseline: fp('b'), versionId: versions[0].id };
  const pinPreview = { ...preview([]), ...pinInput, localConsent: false, canSelectServed: true, pins: fp('b'), target: fp('c'), steps: [
    'Cancel stopped preparation job_stopped00001. The agent has no open write for it.',
    `Pin only the certificate currently served (${fp('b')}) using its existing local key. No key is sent.`] };
  const job = { id: 'job_initialize01', kind: 'initialize_binding', subjectId: binding.id, subjectType: 'binding', approvalId: 'apr_fixture00001', state: 'queued' };
  const start = { code: 201, body: { approvalId: job.approvalId, job } };
  const succeeded = { ...job, state: 'succeeded', steps: ['check', 'initialize'].map(name => ({ name, state: 'succeeded' })) };
  const first = { ...dc.bindings[0], versions: verified.versions };
  const second = { ...first, kind: 'windows_store', id: 'bnd_store000001', label: 'Windows Certificate Store', params: {}, endpoints: [], reviewToken: fp('e') };
  live.consumer = { ...dc, bindings: [first] };
  live.immediate = true;
  live.preview = pinPreview;
  const retryPath = `deployments/${stopped.id}/retry`;
  const retriesBefore = posts(retryPath).length;
  await page.rules([fixed('GET', `certificates/${certificate.id}`, certificate),
    fixed('GET', `deployments/${stopped.id}`, stopped),
    fixed('GET', `jobs/${stopped.jobId}`, { id: stopped.jobId, kind: 'deploy', state: 'needs_attention', steps: [] }),
    fixed('POST', retryPath, { id: stopped.jobId }, 202),
    fixed('GET', 'users', { users: [] }), ...rules()]);
  await page.goto(`${url}/?fixture=pin-current#deployments/${stopped.id}`);
  const openPin = async () => {
    await wait(`document.querySelector('${checkButton}')`, 'the waiting delivery');
    live.preflight = [pin];
    await page.click(checkButton);
    await wait("/Review selection…/.test(document.querySelector('#modal-body').textContent)", 'the current certificate');
  };
  const reviewPin = async () => {
    await page.clickText('Review selection…', '#modal');
    await wait("document.querySelector('#modal [data-role=start]')", 'review the selection only');
  };
  const confirmPin = async () => {
    await page.click('#modal [data-role=start]');
    await wait("document.querySelector('#first-setup-start-form-ownPassword')", 'reason and fresh confirmation');
    assert.equal(await page.text('#first-setup-start-form-submit'), 'Select current certificate');
    await page.fill('#first-setup-start-form-reason', 'Keep the current certificate for the directory service.');
    await page.eval("document.querySelector('#first-setup-start-form-ownPassword').value = crypto.randomUUID()");
    await page.click('#first-setup-start-form-submit');
  };
  const exitPin = async () => {
    await page.key('Escape', 27);
    await wait("!document.querySelector('#modal').open", 'closed the selection');
  };
  const pinBefore = page.requests.length;
  await wait(`document.querySelector('${checkButton}')`, 'delivery with a capable agent');
  live.preflight = [noConsent, pin];
  await page.size(390, 844);
  await page.click(checkButton);
  await wait("/Check again after consent/.test(document.querySelector('#modal-body').textContent)", 'one-time Windows permission');
  assert.match(await modalText(), /VERNIMP-Setup\.exe.*INITIALIZE.*Allow for 24 hours/s);
  assert.doesNotMatch(await modalText(), /MMC|Review selection|Review delivery|PowerShell/);
  assert.ok(await fits() && await footerVisible());
  if (capture) await page.shot('first-setup-pin-permission', { viewport: true });
  await page.clickText('Check again after consent', '#modal');
  await wait("/Review selection…/.test(document.querySelector('#modal-body').textContent)", 'selection offered after permission');
  const pair = await modalText();
  assert.doesNotMatch(pair, /INITIALIZE|VERNIMP-Setup|Local consent|Allow for 24 hours/);
  assert.match(pair, /Current directory service.*Lab issuer.*DC certificate · Version 3/s);
  assert.doesNotMatch(pair, /MMC|Another eligible certificate|first activation|Review delivery|Review adoption/);
  assert.doesNotMatch(pair, IDS);
  await page.click('#modal .first-setup-result summary');
  const hashes = await page.eval("[...document.querySelectorAll('#modal .first-setup-result details .fingerprint')].map(e => e.textContent.trim())");
  assert.deepEqual(hashes, [fp('b'), fp('c')]);
  assert.ok(await fits() && await footerVisible());
  await page.size(1280, 800);
  await page.click('#modal .first-setup-result summary');
  if (capture) await page.shot('first-setup-pin-current', { viewport: true });
  assert.deepEqual(page.requests.slice(pinBefore).filter(r => r.method === 'POST').map(r => new URL(r.url).pathname),
    [`/api/v1/${base}/preflights`, `/api/v1/${base}/preflights`]);

  live.preview = { ...pinPreview, pins: fp('c') };
  await page.clickText('Review selection…', '#modal');
  await wait("/does not confirm the same selection/.test(document.querySelector('#modal-body').textContent)", 'a changed review blocks the start');
  assert.equal(await page.exists('#modal [data-role=start]'), false);
  await exitPin();
  await openPin();
  live.preview = { ...pinPreview, ready: false, blockers: [{ message: 'Job job_initialize01 is already setting up this binding.' }] };
  await reviewPin();
  assert.ok(await page.exists('#modal a[href="#jobs/job_initialize01"]'));
  assert.ok(await page.eval("document.querySelector('#modal [data-role=start]').disabled"));
  await exitPin();
  await openPin();
  live.preview = pinPreview;
  await reviewPin();
  live.start = { code: 502, body: { error: 'unavailable' } };
  await confirmPin();
  await wait("/Check Jobs before starting again/.test(document.querySelector('#modal-body').textContent)", 'lost start result');
  assert.ok(await page.exists('#modal a[href="#jobs"]'));
  assert.equal(await page.exists('#modal form'), false);
  assert.equal(posts(retryPath).length, retriesBefore);
  await exitPin();
  await openPin();
  await reviewPin();
  live.start = { ...start, body: { ...start.body, job: { ...job, state: 'needs_attention', cause: {
    code: 'binding_ldaps_initialize_write_failed', summary: 'The write could not be confirmed.', severity: 'warning' } } } };
  const readsAtFailure = posts(`${base}/preflights`).length;
  await confirmPin();
  await wait("/Delivery remains on hold/.test(document.querySelector('#modal-body').textContent)", 'stopped preparation');
  assert.ok(await page.exists('#modal a[href="#jobs/job_initialize01"]'));
  assert.equal(await page.exists('#modal [data-action=retry-delivery], #modal [data-action=deliver]'), false);
  assert.equal(posts(`${base}/preflights`).length, readsAtFailure);
  await exitPin();
  await openPin();
  await reviewPin();
  live.start = { ...start, body: { ...start.body, job: { ...job, state: 'needs_attention', cause: {
    code: 'approval_missing', summary: 'The approval no longer applies.', severity: 'warning' } } } };
  await confirmPin();
  await wait("/Delivery remains on hold/.test(document.querySelector('#modal-body').textContent)", 'stopped selection after an approval change');
  assert.doesNotMatch(await modalText(), /An administrator gives the approval/);
  assert.ok(await page.exists('#modal a[href="#jobs/job_initialize01"]'));
  await exitPin();
  await openPin();
  await reviewPin();
  live.start = start;
  live.job = [{ ...job, state: 'running' }];
  await confirmPin();
  await wait("/LDAPS selection on/.test(document.querySelector('#modal-title').textContent)", 'watch the running selection');
  // Advance only this test page's clock past the five-minute observation window.
  await page.eval('window.realSetupNow = Date.now; Date.now = () => window.realSetupNow() + 301000');
  try {
    await wait("/Still running/.test(document.querySelector('#modal-body').textContent)", 'offer the job when the watch ends');
    assert.doesNotMatch(await modalText(), /Keep this window open/);
    assert.ok(await page.exists('#modal a[href="#jobs/job_initialize01"]'));
    assert.equal(posts(retryPath).length, retriesBefore);
  } finally {
    await page.eval('Date.now = window.realSetupNow; delete window.realSetupNow');
  }
  await exitPin();
  await openPin();
  await reviewPin();
  assert.deepEqual(body(`${base}/initialization/preview`), pinInput);
  assert.match(await modalText(), /cancels the stopped preparation.*No key is sent/s);
  assert.doesNotMatch(await modalText(), /first activation|Activate version|Check live|Open delivery/);
  assert.doesNotMatch(await modalText(), IDS);
  if (capture) await page.shot('first-setup-pin-review', { viewport: true });
  live.start = start;
  live.job = [succeeded];
  live.consumer = { ...dc, bindings: [first, second] };
  live.preflight = [{ ...readBack, stale: true }, { ...readBack, preflight: 'op_confirm00001', jobId: 'job_confirm00001' }];
  const startCount = posts(`${base}/initialization`).length;
  const checksBefore = posts(`${base}/preflights`).length;
  const earlierKey = body(`${base}/preflights`).requestKey;
  await confirmPin();
  await wait("/LDAPS selection on/.test(document.querySelector('#modal-title').textContent)", 'job in progress');
  assert.equal(await page.exists('#modal a[href^="#deployments/"]'), false);
  const sentPin = body(`${base}/initialization`);
  for (const [k, v] of Object.entries(pinInput)) assert.equal(sentPin[k], v);
  assert.ok(sentPin.password && sentPin.requestKey && sentPin.reason);
  assert.deepEqual(Object.keys(sentPin).sort(), ['baseline', 'mode', 'password', 'preflight', 'reason', 'requestKey', 'versionId']);
  await wait("/out of date/.test(document.querySelector('#modal-body').textContent)", 'fresh read after success refuses stale evidence');
  assert.equal(posts(`${base}/preflights`).length, checksBefore + 1);
  assert.equal(body(`${base}/preflights`).versionId, versions[0].id);
  assert.notEqual(body(`${base}/preflights`).requestKey, earlierKey);
  assert.equal(await page.exists('#modal [data-action=retry-delivery]'), false);
  await page.clickText('Check again', '#modal');
  await wait("document.querySelector('#modal [data-action=retry-delivery]')", 'fresh selection permits the original review');
  assert.match(await modalText(), /Current certificate selected.*Version 3 still needs delivery/s);
  assert.doesNotMatch(await modalText(), /\bVerified\b|Open delivery|Check live|Review adoption/);
  assert.equal(posts(`${base}/initialization`).length, startCount + 1);
  assert.equal(posts(retryPath).length, retriesBefore);
  if (capture) await page.shot('first-setup-pin-ready', { viewport: true });
  await page.clickText('Review delivery…', '#modal');
  await wait("/Resume delivery to DC01/.test(document.querySelector('#modal-body').textContent)", 'delivery review after selection');
  await waitForResume();
  assert.match(await modalText(), /All 2 places are included/);
  assert.equal(posts(retryPath).length, retriesBefore);
  await page.clickText('Resume delivery', '#modal');
  await wait("!document.querySelector('#modal').open", 'resume completed');
  assert.equal(posts(retryPath).length, retriesBefore + 1);
  assert.deepEqual(body(`deployments/${stopped.id}/retry`), { reviewedBindings: [fp('d'), fp('e')] });

  // With no earlier delivery the same preparation leads to a fresh review
  // for the original version. Success triggers only an automatic read.
  live.consumer = { ...dc, bindings: [{ ...first, deployment: null }] };
  live.start = { ...start, body: { ...start.body, job: succeeded } };
  await page.goto(`${url}/?fixture=pin-new#consumers/${consumer.id}?binding=${binding.id}&setup=1`);
  await openPin();
  live.preview = { ...pinPreview, steps: [] };
  await reviewPin();
  live.preflight = [readBack];
  const beforeSuccess = page.requests.length;
  await confirmPin();
  await wait("document.querySelector('#modal [data-action=deliver]')", 'automatic check leads to first delivery review');
  assert.match(await modalText(), /Current certificate selected.*Current directory service/s);
  assert.deepEqual(page.requests.slice(beforeSuccess).filter(r => r.method === 'POST').map(r => new URL(r.url).pathname),
    [`/api/v1/${base}/initialization`, `/api/v1/${base}/preflights`], 'no implicit approval, order or delivery');
  await exitPin();

  // A stopped setup can only resume on the approval that started it.
  // Never send a generic retry approval request, even for production.
  const resumeSetup = `jobs/${job.id}/retry`;
  live.job = [{ ...job, state: 'needs_attention', steps: [], error: 'The current selection needs checking.',
    cause: { code: 'approval_missing', severity: 'warning', summary: 'Check the original approval.' } }];
  await page.rules([
    fixed('GET', 'approvals', { approvals: [{ id: job.approvalId, action: 'initialize_binding', usedBy: job.id, usedAt: SERVER_TIME,
      objects: [{ type: 'binding', id: job.subjectId }, { type: 'consumer', id: consumer.id }] }] }),
    fixed('POST', resumeSetup, { id: job.id }, 202), ...rules()]);
  await page.goto(`${url}/?fixture=pin-resume#jobs/${job.id}`);
  await wait("document.querySelector('[data-action=retry-job]')", 'resume the existing setup job');
  assert.doesNotMatch(await page.text('#main'), /An administrator gives the approval/);
  const beforeResume = page.requests.length;
  await page.click('[data-action=retry-job]');
  await wait("document.querySelector('#modal[open] .dialog-footer .primary:not(:disabled)')", 'confirm the existing job');
  assert.match(await modalText(), /original approval/);
  assert.deepEqual(page.requests.slice(beforeResume).filter(r => r.method === 'POST').map(r => new URL(r.url).pathname), []);
  await page.click('#modal .dialog-footer .primary');
  await wait("!document.querySelector('#modal').open", 'setup retry accepted');
  assert.deepEqual(page.requests.slice(beforeResume).filter(r => r.method === 'POST').map(r => new URL(r.url).pathname),
    [`/api/v1/${resumeSetup}`], 'resume the same job once without a new approval or a delivery');


  assert.deepEqual(unexpected.filter((p) => !/\/(notifications|reports|teams|users|discovery|acme|scep)/.test(p)), [], 'the walk made no call outside the contract');
  await page.rules([]);
}
