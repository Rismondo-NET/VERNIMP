import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function consoleFor(role, scripts, origin = 'https://console.example.test') {
  const handlers = new Map();
  const V = {
    views: {}, current: { data: {} }, api: { isSample: () => false, keyed: () => ({}) },
    actions: { register: (key, fn) => handlers.set(key, fn) },
    app: { session: { user: { role } } }, settingsTitle: () => '',
    confirm: { note: () => '' }, handlers,
  };
  const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin }, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'tables', ...scripts]) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
    if (script === 'ui') V.ui.openModal = (html) => {
      V.modal = html.text;
      return { querySelector: () => ({ focus() {} }) };
    };
  }
  return V;
}

const renewalAt = '2026-03-01T10:15:00Z';

test('Add consumer suggests installed adapter kinds and respects host scope without proposing a binding', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'views-certs']);
  let form;
  V.forms = { mount: (_, spec) => { form = spec; } };
  V.connections = { nameField: () => ({}), identitySummary: () => '', address: () => '', setupHelp: () => '' };
  const adapters = [
    { type: 'system', display_name: 'Appliance', capabilities: {}, binding_kinds: [
      { kind: 'listener', description: 'Administrative HTTPS', affects_control_channel: true },
      { kind: 'profile', description: 'Inspect <profile>' },
    ] },
    { type: 'agent', capabilities: { async_external_actor: true }, binding_kinds: [
      { kind: 'iis', agent_platform: 'windows' },
      { kind: 'pkcs12_unit', params: ['unit'], agent_platform: 'linux' },
      { kind: 'openclaw_gateway', params: ['unit'], agent_platform: 'linux' },
      { kind: 'pem_files', agent_platform: 'linux' },
    ] },
  ];
  const host = { connection_profile_id: 'p', state: 'active', hostname: 'test.example' };
  const connectionProfiles = [{ adapter: 'agent', id: 'p' }, { adapter: 'system', id: 's' }];
  V.views['consumer-new'].bind({}, { adapters, connectionProfiles, hosts: [host] }, {}, { host: {}, onCancel() {} });
  const render = adapter => form.summary({ adapter }).text;
  assert.match(render('system'), /Administrative HTTPS.*management connection.*Inspect &lt;profile&gt;/s);
  assert.doesNotMatch(render('system'), /<profile>|IIS|service that reads|<input|<button/i);
  assert.match(render('agent'), /once the agent reports/);
  host.agent_version = '1';
  assert.match(render('agent'), /IIS website/);
  assert.doesNotMatch(render('agent'), /OpenClaw|PKCS|PEM/);
  host.linux = { units: ['allowed'], pkcs12_units: ['allowed'], openclaw_units: ['other'] };
  assert.match(render('agent'), /PKCS.*PEM/s);
  assert.doesNotMatch(render('agent'), /IIS|OpenClaw/);
  host.state = 'disabled';
  assert.doesNotMatch(render('agent'), /IIS|OpenClaw|PKCS|PEM/);
});

test('delivery preview distinguishes remaining selectors, unsupported uses and limited reads without duplicating notes', async () => {
  const V = consoleFor('admin', ['model', 'pieces', 'views-certs']);
  const binding = { id: 'b', label: 'Admin', kind: 'admin', certificateId: 'c', certificateName: 'Site', versions: [{ number: 2 }] };
  V.current.data = { id: 'd', name: 'Device', bindings: [binding], manifest: { capabilities: {},
    binding_kinds: [{ kind: 'profile', description: 'Inspection profile' }] } };
  V.connections = { identitySummary: () => '' };
  let spec;
  V.pieces.confirmAction = s => { spec = s; };
  V.actions.run('deliver', { dataset: { consumer: 'd', binding: 'b' } });
  const note = 'Unrecognized <entry>';
  const p = { objectName: 'next', notes: [note, 'Kept note'], changes: [], coverage: {
    partialSelectors: true, truncated: true, reportLimit: 64, objects: [
      { object: 'old <name>', report: 'limited', replaced: true, bindings: ['profile?entry=branch+office'], other: [note] },
      { object: 'older', report: 'incomplete', replaced: false },
      { object: 'unknown', report: 'unavailable', replaced: false },
    ],
  } };
  V.api.call = async name => name === 'preview' ? p : {};
  const rendered = (await spec.details()).text;
  assert.match(rendered, /missing, ambiguous.*Only part.*old &lt;name&gt;.*Supported selections.*Inspection profile.*branch office.*Unsupported or unrecognized/s);
  assert.match(rendered, /64 usage reports.*Another stored version.*incomplete.*No usage report.*Kept note/s);
  assert.equal(rendered.match(/Unrecognized &lt;entry&gt;/g).length, 1);
  assert.doesNotMatch(rendered, /<entry>|<name>/);
  p.coverage = { objects: [{ object: 'old', replaced: true, report: 'incomplete' }] };
  const surplus = (await spec.details()).text;
  assert.match(surplus, /usage report was incomplete/);
  assert.doesNotMatch(surplus, /No other uses/);
  p.coverage.objects[0].report = 'read';
  assert.match((await spec.details()).text, /No other uses/);
  p.coverage.partialSelectors = true;
  assert.doesNotMatch((await spec.details()).text, /No other uses/);
  delete p.coverage;
  const legacy = (await spec.details()).text;
  assert.match(legacy, /Unrecognized &lt;entry&gt;/);
  assert.doesNotMatch(legacy, /What may still use/);
});
const expires = '2026-03-24T11:00:00Z';
const renewalCertificate = {
  id: 'cert', name: 'Site', names: ['site.example.test'], caProfile: 'CA', caProfileId: 'ca', environment: 'staging',
  currentVersion: 1, versions: [{ number: 1, notAfter: expires }], notAfter: expires,
  state: 'renewal_due', renewalSource: 'fraction', renewalStartsAt: renewalAt, dnsProfiles: [], destinations: [],
  totalBindings: 0, actions: { forceRenew: { allowed: true } },
};
const renewalJob = {
  id: 'order', subjectType: 'certificate', subjectId: 'cert', kind: 'issue', state: 'needs_attention',
  createdAt: renewalAt, error: 'Order stopped.',
};
function renewalConsole(role = 'admin') {
  const V = consoleFor(role, ['model', 'pieces', 'causes', 'causes/generic', 'causes/renewal', 'approvals',
    'views-teams', 'views-monitor', 'views-certs', 'views-ops', 'views-overview']);
  V.ui.clock.now = () => Date.parse('2026-03-02T10:15:00Z');
  V.templates = { certificateTemplateDetail: () => '' };
  const answers = { users: { users: [] }, approvals: { approvals: [] }, adapters: { adapters: [] },
    jobs: { jobs: [] }, caProfiles: { caProfiles: [] }, teamAccess: { teams: [] } };
  const calls = [];
  V.api.call = async (name) => {
    calls.push(name);
    assert.ok(Object.hasOwn(answers, name), 'unexpected read ' + name);
    return answers[name];
  };
  const detail = async (fields = {}) => {
    answers.certificateWithDestinations = { ...renewalCertificate, ...fields };
    V.current.data = await V.views.certificate.load({ id: 'cert' });
    return V.views.certificate.render(V.current.data).text;
  };
  const overview = (fields = {}, extra = {}) => {
    V.current.data = { caProfiles: [], dnsProfiles: [], connectionProfiles: [], consumers: [], deployments: [], alerts: [],
      certificates: [{ ...renewalCertificate, ...fields }], ...extra };
    return V.views.overview.render(V.current.data).text;
  };
  // What the Renewal options button of the page last rendered shows.
  const renewalOptions = () => {
    V.modal = '';
    V.actions.run('show-renewal', { dataset: { id: 'cert' }, focus() {} });
    return V.modal;
  };
  return { V, answers, calls, detail, overview, renewalOptions };
}

test('certificate removal is discoverable in Overview, inventory and certificate details without bypassing bindings', async () => {
  const { V, detail, overview } = renewalConsole();
  const inventory = fields => V.views.certificates.render({ certificates: [{ ...renewalCertificate, ...fields }] }).text;
  for (const render of [overview, inventory, detail]) {
    assert.match(await render({}), /data-action="archive-certificate"/);
    const bound = await render({ totalBindings: 2 });
    assert.match(bound, /href="#certificates\/cert\?remove=1"[^>]*>Remove/);
    assert.doesNotMatch(bound, /data-action="archive-certificate"/);
    for (const source of ['csr', 'acme_server']) {
      assert.doesNotMatch(await render({ source }), /archive-certificate|\?remove=1/);
    }
  }
  const missing = V.views.certificate.render({ ...V.current.data, source: '', totalBindings: 1, rows: [] }, { remove: true }).text;
  assert.match(missing, /reload/i);
  assert.doesNotMatch(missing, /data-action="(?:archive-certificate|remove-binding)"/);
});

test('a removal link cannot give viewers, operators or a sample session archive actions', async () => {
  for (const role of ['viewer', 'operator', 'admin']) {
    const { V, detail, overview } = renewalConsole(role);
    V.api.isSample = () => role === 'admin';
    const hidden = /archive-certificate|\?remove=1|data-action="remove-binding"/;
    assert.doesNotMatch(overview(), hidden);
    assert.doesNotMatch(await detail({ totalBindings: 1 }), hidden);
    assert.doesNotMatch(V.views.certificate.render(V.current.data, { remove: true }).text, hidden);
    assert.doesNotMatch(V.views.certificates.render({ certificates: [renewalCertificate] }).text, hidden);
  }
});

test('one endpoint alert links directly to the failed binding and keeps future delivery approval separate', async () => {
  const { overview } = renewalConsole();
  const alerts = [{ id: 'notice', state: 'open', severity: 'error', title: 'No certificate observed',
    condition: 'not_serving:cert', objectType: 'consumer', objectId: 'target', objectName: 'Published services',
    cause: { code: 'endpoint_not_observable', evidence: { bindingId: 'endpoint', endpoint: 'site.example.test:443' } } }];
  const fields = { state: 'valid', totalBindings: 2, failedBindings: 1, approvalGap: 'deliver',
    renewalStartsAt: '2026-03-19T10:15:00Z', approvalNeededBy: '2026-03-15T10:15:00Z' };
  const page = overview(fields, { alerts });
  assert.match(page, /#consumers\/target\?binding=endpoint/);
  // One queue and one count: the failure first, then the delivery approval that is still ahead.
  assert.match(page, /Needs attention <span class="panel-count">2<\/span>[\s\S]*data-alert="not_serving"[\s\S]*Site: delivery approval needed[\s\S]*Renewal is covered\. Automatic delivery still needs approval/);
  assert.match(page, /<h2 id="status-heading">2 items need attention<\/h2>/);
  assert.doesNotMatch(page, /Upcoming approvals/);
  assert.doesNotMatch(page, /Site: 1 binding failed|The next renewal is not covered/);
  assert.match(overview({ ...fields, failedBindings: 2 }, { alerts }), /Site: 2 bindings failed/);
  assert.match(overview(fields, { alerts: [{ ...alerts[0], condition: 'not_serving:other' }] }), /Site: 1 binding failed/);
});

test('certificate follows its own order beyond the 500 newest jobs, including queued retries with a valid version', async () => {
  const { V, answers, calls, detail, renewalOptions } = renewalConsole();
  answers.jobs.jobs = Array.from({ length: 500 }, (_, i) => ({ ...renewalJob, id: 'other' + i, subjectId: 'other' }));
  const nextRunAt = '2026-03-03T08:30:00Z';
  const queued = await detail({ latestIssueJob: { ...renewalJob, state: 'queued', nextRunAt } });
  assert.ok(V.views.certificate.busy(V.current.data));
  assert.match(queued, /In progress\./);
  assert.match(queued, /href="#jobs\/order"/);
  assert.match(queued, /Next attempt[\s\S]*datetime="2026-03-03T08:30:00Z"/);
  assert.doesNotMatch(queued, /data-action="force-renew"/, 'Reissue is in the Renewal options dialog');
  assert.match(renewalOptions(), /disabled[^>]*data-action="force-renew"[\s\S]*An order is already in progress\./);
  assert.doesNotMatch(queued, /data-action="retry-job"|Choose a destination/);
  assert.ok(!calls.includes('jobs'), 'certificate detail already identified the order');
  answers.jobs.jobs = [renewalJob];
  assert.match(await detail(), /data-action="retry-job" data-job="order"/, 'legacy certificate response');
  const success = await detail({ latestIssueJob: { ...renewalJob, state: 'succeeded', error: '' } });
  assert.doesNotMatch(success, /data-action="retry-job"|Order stopped/);
  assert.match(success, /Choose a destination/);
});

test('a refused ACME name points directly to the affected certificate and keeps the account usable', async () => {
  const { V, detail } = renewalConsole();
  const cause = { code: 'ca_name_refused', summary: 'The certificate authority refused one or more requested names.' };
  const failed = { ...renewalJob, state: 'failed', cause };
  const page = V.views.job.render({ ...failed, names: new Map(), steps: [] }).text;
  assert.match(page, /requested names.*wildcard.*issuing policy/s);
  assert.match(page, /href="#certificates\/cert"[^>]*>Open certificate</);
  assert.doesNotMatch(page, /replace.*credential|device|#consumers/i);
  const certificate = await detail({ latestIssueJob: failed });
  assert.match(certificate, /requested names.*wildcard.*issuing policy/s);
  assert.doesNotMatch(certificate, />Open certificates?</);
  const closed = V.views.job.render({ ...failed, names: new Map(), steps: [], issueRecovery: 'closed' }).text;
  assert.doesNotMatch(closed, /If Retry is available|data-action="retry-job"/);
});

test('fresh validation links to the certificate and keeps CAA visible without a DNS profile', async () => {
  const { V, answers, calls, detail } = renewalConsole();
  const cause = { code: 'ca_authorization_required', summary: 'The certificate authority needs fresh validation.' };
  const failed = { ...renewalJob, state: 'failed', cause };
  const job = V.views.job.render({ ...failed, names: new Map(), steps: [] }).text;
  assert.match(job, /Validate every name in the CA account, including wildcards/);
  assert.match(job, /href="#certificates\/cert"[^>]*>Open certificate</);
  answers.dnsPlan = { acmePreauthorizedOnly: true, cnamesChecked: false, domains: [],
    caa: [{ name: 'svc.example.test', status: 'forbidden', message: 'A different issuer is allowed.' }] };
  const certificate = await detail({ acmePreauthorizedOnly: true, dnsProfiles: [], latestIssueJob: failed });
  assert.ok(calls.includes('dnsPlan'));
  assert.match(certificate, /Validation by the CA.*no DNS changes.*CAA pre-flight.*A different issuer is allowed/s);
  assert.doesNotMatch(certificate, /CNAMEs were not checked|holds no plan|>Open certificates?</);
});

test('a refused signing request explains the CA policy alongside original order recovery', async () => {
  const { V, detail } = renewalConsole();
  const cause = { code: 'ca_csr_refused', summary: 'The certificate authority refused the certificate signing request.' };
  const failed = { ...renewalJob, state: 'failed', issueRecovery: 'collect', cause };
  for (const page of [V.views.job.render({ ...failed, names: new Map(), steps: [] }).text, await detail({ latestIssueJob: failed })]) {
    assert.match(page, /refused the signing request.*requested names, key type and key size/s);
    assert.match(page, /check the submitted order/);
    assert.match(page, /collect the certificate if issued or resubmit the request if the order is ready/);
    assert.match(page, /Retry original order/);
    assert.doesNotMatch(page, /data-action="issue"|replace.*credential|device/i);
  }
});

test('a stalled first order can be resumed before any version exists, even after it leaves the recent list', async () => {
  const { detail, calls } = renewalConsole();
  const unissued = { versions: [], currentVersion: 0, notAfter: null, state: 'not_issued', renewalStartsAt: null,
    actions: { issue: { allowed: true }, forceRenew: { allowed: true } } };
  const stalled = await detail({ ...unissued, latestIssueJob: renewalJob });
  assert.match(stalled, /data-action="retry-job" data-job="order"/);
  assert.doesNotMatch(stalled, /data-action="issue"|No certificate has been issued yet/);
  assert.ok(!calls.includes('jobs'));
  const fresh = await detail(unissued);
  assert.match(fresh, /data-action="issue"/);
  assert.doesNotMatch(fresh, /data-action="retry-job"/);
});

test('a parked order uses its named approval, preserves role limits, and keeps recovery separate from reissue', async () => {
  const { V, detail } = renewalConsole();
  const retry = { ...renewalJob, approvalQuestion: { action: 'retry', jobId: 'order' }, cause: { code: 'approval_missing' } };
  const page = await detail({ latestIssueJob: retry });
  assert.match(page, /Approve and retry…/);
  assert.equal((page.match(/data-action="retry-job"/g) || []).length, 1);
  let dialog;
  V.pieces.confirmAction = (spec) => { dialog = spec; };
  V.actions.run('retry-job', { dataset: { job: 'order', kind: 'issue' } });
  assert.deepEqual({ ...dialog.question }, retry.approvalQuestion);
  assert.equal(dialog.request()[0], 'retryJob');
  const standing = { ...retry, approvalQuestion: { action: 'standing', certificateId: 'cert' } };
  const waiting = await detail({ latestIssueJob: standing, approvalNeededBy: renewalAt });
  assert.match(waiting, /Approve unattended renewal…/);
  assert.match(waiting, /data-action="renew-once"/);
  assert.doesNotMatch(page, /data-action="renew-once"/);
  const paused = await detail({ latestIssueJob: standing, paused: true });
  assert.doesNotMatch(paused, /data-action="renew-once"/);
  assert.doesNotMatch(waiting, /Retry issuing|Approve and retry…/);
  assert.match(V.views.job.render({ ...standing, names: new Map(), steps: [] }).text, /Approve unattended renewal…/);
  const scoped = renewalConsole('scoped');
  const restricted = await scoped.detail({ latestIssueJob: standing, approvalNeededBy: renewalAt });
  assert.doesNotMatch(restricted, /data-action="renew-once"/);
  assert.doesNotMatch(restricted, /<button (?![^>]*disabled)[^>]*data-action="(?:retry-job|standing-approval)"/);
  const recover = await detail({ latestIssueJob: renewalJob, adcsRequest: { jobId: 'order', state: 'unknown', canRecover: true } });
  assert.match(recover, /Recover the existing request/);
  assert.doesNotMatch(recover, /data-action="retry-job"/);
  assert.match(recover, /data-action="adcs-resubmit"/);
  const device = await detail({ latestIssueJob: renewalJob, adcsRequest: { jobId: 'order', state: 'unknown', canRecover: true, device: true, closeCase: 'outcome_unknown' } });
  assert.match(device, /data-action="adcs-read-back"/);
  assert.match(device, /data-action="adcs-close"/);
  assert.doesNotMatch(device, /adcs-resubmit|Resubmission/, 'the request of a device is never sent a second time');
  V.actions.run('adcs-close', { dataset: { job: 'order' } });
  assert.equal(dialog.question, undefined);
  assert.deepEqual(JSON.parse(JSON.stringify(dialog.request())), ['recoverAdcsRequest', { params: { id: 'order' }, body: { decision: 'close' } }]);
  assert.match(dialog.acknowledge, /found no request/);
  for (const [request, seen, text, acknowledge] of [
    [{ state: 'pending', requestId: 73, closeCase: 'request_known' }, /The CA knows this request/, /request 73\. If it still waits there, deny it first/, /request 73 at the CA/],
    [{ state: 'not_sent', closeCase: 'not_sent' }, /Not sent to the CA[\s\S]*did not receive this request/, /new challenge or secret/, undefined],
  ]) {
    const out = await detail({ latestIssueJob: renewalJob, adcsRequest: { jobId: 'order', device: true, ...request } });
    assert.match(out, seen);
    assert.match(out, /data-action="adcs-close"/);
    assert.doesNotMatch(out, /adcs-resubmit|adcs-read-back/);
    V.actions.run('adcs-close', { dataset: { job: 'order', case: request.closeCase, request: request.requestId || '' } });
    assert.match(dialog.body.text ?? String(dialog.body), text);
    if (acknowledge) assert.match(dialog.acknowledge, acknowledge); else assert.equal(dialog.acknowledge, undefined);
  }
});

test('job retry follows the certificate permission across all destinations and refuses clock holds and terminal AD CS requests', async () => {
  const { V, answers, detail, renewalOptions } = renewalConsole('scoped');
  Object.assign(answers, { certificates: { certificates: [renewalCertificate] }, consumers: { consumers: [] },
    deployments: { deployments: [] }, certificate: renewalCertificate, job: { ...renewalJob, steps: [] } });
  const jobPage = async () => V.views.job.render(await V.views.job.load({ id: 'order' })).text;
  const retry = /<button (?![^>]*disabled)[^>]*data-action="retry-job"/;
  assert.match(await jobPage(), retry);
  answers.certificate = { ...renewalCertificate, actions: { forceRenew: { allowed: false, reason: 'Missing target access.' } } };
  assert.doesNotMatch(await jobPage(), retry);
  assert.match(await jobPage(), /Missing target access/);
  answers.certificate = renewalCertificate;
  answers.job.approvalQuestion = { action: 'retry', jobId: 'order' };
  assert.doesNotMatch(await jobPage(), retry);
  delete answers.job.approvalQuestion;
  answers.job.cause = { code: 'clock_offset', summary: 'Clock held.' };
  assert.doesNotMatch(await jobPage(), /data-action="retry-job"/);
  delete answers.job.cause;
  for (const state of ['denied', 'refused', 'failed']) {
    const adcsRequest = { state, jobId: 'order' };
    answers.certificate = { ...renewalCertificate, adcsRequest };
    assert.doesNotMatch(await jobPage(), /data-action="retry-job"/);
    assert.doesNotMatch(await detail({ adcsRequest, latestIssueJob: renewalJob }), /data-action="retry-job"/);
    adcsRequest.jobId = 'older';
    assert.match(await jobPage(), retry);
    assert.match(await detail({ adcsRequest, latestIssueJob: renewalJob }), retry);
  }
  answers.teamAccess = { teams: [{ id: 'team', access: 'manage' }] };
  const old = await detail({ ownerTeamId: 'team', latestIssueJob: renewalJob, adcsRequest: { state: 'unknown', canRecover: true, jobId: 'older' } });
  assert.match(old, retry);
  const blocked = renewalOptions();
  assert.match(blocked, /data-action="force-renew"/);
  assert.doesNotMatch(blocked, /disabled[^>]*data-action="force-renew"/);
});

test('certificate, job and alert agree on collecting submitted orders and closed orders', async () => {
  const { V, detail, renewalOptions } = renewalConsole();
  const alert = { id: 'a', objectType: 'certificate', objectId: 'cert', state: 'open', condition: 'approval_missing' };
  const alerts = (jobs, condition = alert.condition) => V.views.alerts.render({
    certificates: [renewalCertificate], jobs, alerts: [{ ...alert, condition }] }).text;
  for (const condition of ['approval_missing', 'approval_due']) {
    assert.doesNotMatch(alerts([], condition), /standing-approval|approve-alert-job/);
    assert.match(alerts([], condition), /href="#certificates\/cert"/);
  }
  const standing = { ...renewalJob, approvalQuestion: { action: 'standing', certificateId: 'cert' } };
  assert.match(alerts([standing]), /renew-once/);
  const deliveryAlert = V.views.alerts.render({ certificates: [renewalCertificate], jobs: [standing],
    alerts: [{ ...alert, objectType: 'consumer', objectId: 'site', certificateId: 'cert' }] }).text;
  assert.doesNotMatch(deliveryAlert, /renew-once/);
  assert.match(deliveryAlert, /standing-approval/);
  assert.doesNotMatch(alerts([{ ...renewalJob, state: 'succeeded' }, standing]), /standing-approval|renew-once/);
  for (const issueRecovery of ['collect', 'closed']) {
    const job = { ...renewalJob, issueRecovery };
    const page = await detail({ latestIssueJob: job });
    const jobPage = V.views.job.render({ ...job, names: new Map(), steps: [] }).text;
    const list = V.views.jobs.render({ jobs: [job], names: new Map() }).text;
    assert.match(list, issueRecovery === 'collect' ? /collect the certificate/ : /cannot be retried/);
    const approvalAlert = alerts([{ ...job, approvalQuestion: { action: 'retry', jobId: job.id } }]);
    for (const markup of [page, jobPage, approvalAlert]) {
      assert.match(markup, issueRecovery === 'collect' ? /collect the certificate/ : /cannot be retried/);
      assert.equal(/data-action="(?:retry-job|approve-alert-job)"/.test(markup), issueRecovery === 'collect');
    }
    if (issueRecovery === 'collect') {
      assert.match(renewalOptions(), /disabled[^>]*data-action="force-renew"[\s\S]*Collect the submitted order first\./);
      let spec;
      V.pieces.confirmAction = (s) => { spec = s; };
      V.actions.run('retry-job', { dataset: { job: 'order', kind: 'issue' } });
      assert.match(spec.body.text, /No new order is placed/);
      assert.equal(spec.request()[0], 'retryJob');
    }
  }
});

test('renewal options and Rename follow the rights to the certificate, and generated names keep theirs', async () => {
  const actions = /show-renewal|force-renew|pause-certificate|rename-certificate/;
  for (const role of ['viewer', 'operator']) {
    const { detail, renewalOptions } = renewalConsole(role);
    const page = await detail();
    assert.match(page, /Renewal starts/, role);
    assert.doesNotMatch(page, actions, role);
    assert.equal(renewalOptions(), '', role + ' cannot open the dialog');
  }
  const admin = renewalConsole();
  const page = await admin.detail();
  assert.match(page, /data-action="show-renewal" data-id="cert"/);
  assert.match(page, /page-title-actions[\s\S]*data-action="rename-certificate" data-id="cert">Rename…/);
  assert.doesNotMatch(page, /force-renew|pause-certificate|admin-zone/, 'the old section is gone');
  const options = admin.renewalOptions();
  assert.match(options, /id="modal-title"[^>]*>Renewal options<[\s\S]*Site[\s\S]*Admin only[\s\S]*Renewal starts[\s\S]*datetime="2026-03-01T10:15:00Z"/);
  assert.match(options, /counts against the CA’s rate limits[\s\S]*data-action="force-renew"[^>]*>Reissue…[\s\S]*data-action="renewal-timing"[^>]*>Change timing…[\s\S]*data-paused="true">Pause renewal/);
  assert.doesNotMatch(options, /disabled/);

  await admin.detail({ versions: [], currentVersion: 0 });
  assert.match(admin.renewalOptions(), /disabled aria-describedby="[^"]+" data-action="force-renew"[\s\S]*class="reason"[^>]*>Issue the certificate first\./);
  await admin.detail({ actions: { forceRenew: { allowed: false, reason: 'The order limit is reached.' } } });
  assert.match(admin.renewalOptions(), /disabled[^>]*data-action="force-renew"[\s\S]*The order limit is reached\./);
  await admin.detail({ renewalSource: 'override', renewBeforeDays: 30 });
  assert.match(admin.renewalOptions(), /Set to 30 days before expiry\./);
  await admin.detail({ renewalSource: 'default', renewalSharePercent: 25 });
  assert.match(admin.renewalOptions(), /Set by the <a href="#settings\/policy">default renewal time<\/a> \(25% of the lifetime left\)\./);
  await admin.detail({ renewalSource: 'ari', renewalSharePercent: 25 });
  assert.match(admin.renewalOptions(), /The CA recommended this window\. It is earlier than the default renewal time\./);
  // The page already shows this note under its own id.
  await admin.detail({ renewalProblem: 'renewal_too_soon' });
  assert.doesNotMatch(admin.renewalOptions(), /renewal-plan-note/);
  await admin.detail({ renewalSource: 'held', renewalStartsAt: undefined });
  assert.match(admin.renewalOptions(), /On hold[\s\S]*Automatic orders are on hold/);
  for (const source of ['csr', 'acme_server']) {
    assert.doesNotMatch(await admin.detail({ source }), actions, source);
    assert.equal(admin.renewalOptions(), '', source);
  }
  const archived = await admin.detail({ archived: true });
  assert.match(archived, /rename-certificate/);
  assert.doesNotMatch(archived, /show-renewal/);

  const manager = renewalConsole('scoped');
  manager.answers.teamAccess = { teams: [{ id: 'team', access: 'manage' }] };
  assert.match(await manager.detail({ ownerTeamId: 'team' }), /show-renewal[\s\S]*/);
  assert.match(manager.V.views.certificate.render(manager.V.current.data).text, /rename-certificate/);
  const owned = manager.renewalOptions();
  assert.match(owned, /force-renew[\s\S]*pause-certificate/);
  assert.doesNotMatch(owned, /Admin only|disabled/);
  manager.answers.teamAccess = { teams: [{ id: 'team', access: 'read' }] };
  assert.doesNotMatch(await manager.detail({ ownerTeamId: 'team' }), actions);
});

test('overview reads jobs for first orders and early reissues before renewal is due', async () => {
  const { V, answers, calls } = renewalConsole();
  V.discovery = { summary: async () => null };
  Object.assign(answers, { deployments: { deployments: [] }, consumers: { consumers: [] }, alerts: { alerts: [] },
    hosts: { hosts: [] }, connectionProfiles: { connectionProfiles: [] }, dnsProfiles: { dnsProfiles: [] },
    backupStatus: {}, notificationChannels: { channels: [] }, setupGuide: { finished: false }, jobs: { jobs: [renewalJob] } });
  for (const state of ['not_issued', 'valid']) {
    answers.jobs.jobs = [renewalJob];
    answers.reportCertificates = { certificates: [{ ...renewalCertificate, state, currentVersion: state === 'valid' ? 1 : 0, bindingIds: [] }] };
    calls.length = 0;
    const data = await V.views.overview.load();
    assert.ok(calls.includes('jobs'));
    assert.match(V.views.overview.render(data).text, /data-alert="order-stopped"/);
    answers.jobs.jobs = [{ ...renewalJob, state: 'running' }];
    const active = await V.views.overview.load();
    assert.ok(V.views.overview.busy(active));
    assert.match(V.views.overview.render(active).text, /Certificate order in progress/);
  }
});

test('manual renewal gives the current CSR priority and never offers automatic issuance to a scoped reader', async () => {
  const { answers, detail, renewalOptions } = renewalConsole();
  const manual = { renewalSource: 'manual', renewBeforeDays: 23 };
  answers.caProfiles.caProfiles = [{ id: 'ca', name: 'CA', source: 'manual' }];
  answers.manualCertificate = { pending: { id: 'request', createdAt: renewalAt } };
  const page = await detail(manual);
  assert.ok(page.indexOf('Awaiting signature') < page.indexOf('Where it is delivered'));
  assert.match(page, /data-action="manual-csr-upload"/);
  assert.doesNotMatch(page, /data-action="force-renew"|A fresh CSR is prepared/);
  const options = renewalOptions();
  assert.match(options, /CSR preparation[\s\S]*The CSR is ready for signing\.[\s\S]*data-action="pause-certificate"/);
  assert.doesNotMatch(options, /Reissue|force-renew/);
  answers.manualCertificate = { renewalCSRCancelled: true };
  const cancelled = await detail(manual);
  assert.match(cancelled, /Generate CSR/);
  assert.doesNotMatch(cancelled, /Upload due|A fresh CSR is prepared/);
  const scoped = renewalConsole('scoped');
  const restricted = await scoped.detail({ ...manual, environment: 'production' });
  assert.match(restricted, /Ask an administrator/);
  assert.doesNotMatch(restricted, /force-renew"|data-action="issue"|standing-approval|Recheck CAA|manual-csr-upload/);
  assert.ok(!scoped.calls.includes('manualCertificate') && !scoped.calls.includes('caProfiles'));
});

test('overdue approval takes precedence over an active but incomplete grant, with the exact server deadline', async () => {
  const { V, answers, detail, overview, renewalOptions } = renewalConsole();
  const overdue = { environment: 'production', approvalNeededBy: '2026-03-01T09:30:00Z' };
  answers.approvals.approvals = [{ id: 'grant', certificateId: 'cert', kind: 'standing', state: 'active',
    bindingIds: [], actions: ['deliver'], createdAt: renewalAt }];
  const page = await detail(overdue);
  assert.match(page, /Approval overdue/);
  assert.match(page, /datetime="2026-03-01T09:30:00Z"/);
  assert.doesNotMatch(page, /Give an approval by|Unattended renewal is approved\.|The next renewal is covered/);
  const work = overview(overdue);
  assert.match(work, /Warning[\s\S]*The approval deadline was/);
  assert.ok(work.includes(V.ui.dateTime(overdue.approvalNeededBy)));
  assert.match(V.causes.approvalDueSentence({ evidence: { neededBy: overdue.approvalNeededBy } }), /deadline was/);
  assert.equal((work.match(/data-action="standing-approval"/g) || []).length, 1);
  const paused = await detail({ ...overdue, state: 'paused', paused: true });
  assert.match(renewalOptions(), /Paused[\s\S]*already queued[\s\S]*data-paused="false">Resume renewal/);
  assert.match(paused, /already queued/);
  assert.doesNotMatch(paused, /Approval overdue|Give an approval by/);
});

test('a standing approval that ends at or before renewal never promises the next order', async () => {
  const { answers, detail } = renewalConsole();
  const next = '2026-03-19T10:15:00Z';
  const cert = { environment: 'production', renewalStartsAt: next, approvalNeededBy: next, state: 'valid' };
  const grant = { id: 'grant', certificateId: 'cert', kind: 'standing', state: 'active',
    bindingIds: [], actions: ['renew'], createdAt: renewalAt };
  for (const expiresAt of ['2026-03-05T10:15:00Z', next]) {
    answers.approvals.approvals = [{ ...grant, expiresAt }];
    const page = await detail(cert);
    assert.match(page, /Ends too early/);
    assert.match(page, /A standing approval is active until/);
    assert.match(page, /This approval will not cover work at that time/);
    assert.doesNotMatch(page, /Unattended renewal is approved|The next renewal is covered/);
  }
  answers.approvals.approvals = [{ ...grant, expiresAt: expires }];
  const valid = await detail({ ...cert, approvalNeededBy: undefined });
  assert.match(valid, /The next renewal is covered/);
  assert.doesNotMatch(valid, /Ends too early/);
  const held = await detail({ ...cert, renewalSource: 'held', renewalProblem: 'renewal_not_extended',
    renewalStartsAt: undefined, approvalNeededBy: undefined });
  assert.match(held, /Approval active/);
  answers.approvals.approvals = [{ ...grant, actions: ['retry'], expiresAt: '2026-03-05T10:15:00Z' }];
  const first = await detail({ ...cert, state: 'not_issued', currentVersion: 0, versions: [],
    renewalStartsAt: undefined, approvalNeededBy: undefined });
  assert.match(first, /Approval active/);
  assert.doesNotMatch(first, /Unattended renewal is approved/);
  const delivery = await detail({ ...cert, environment: 'staging', approvalGap: 'deliver' });
  assert.match(delivery, /Renewal is covered\. Automatic delivery still needs approval/);
  assert.doesNotMatch(delivery, /That renewal will wait for a new approval/);
  assert.doesNotMatch(held, /Unattended renewal is approved|The next renewal is covered|Ends too early/);
});

test('an admitted single renewal is distinct from future standing coverage and delivery gaps', async () => {
  const { V, answers, detail, overview } = renewalConsole();
  const parked = { ...renewalJob, approvalQuestion: { action: 'standing', certificateId: 'cert' } };
  const cert = { ...renewalCertificate, environment: 'production', approvalNeededBy: renewalAt };
  const grant = { id: 'grant', action: 'renew', kind: 'single_use', state: 'used', usedBy: parked.id };
  const active = { ...renewalJob, state: 'queued', approvalId: grant.id };
  const data = { jobs: [active], approvals: [grant] };
  assert.match(overview(cert, { jobs: [parked] }), /data-action="renew-once"/);
  assert.match(V.views.job.render({ ...parked, names: new Map(), steps: [], renewalCertificate: cert }).text, /data-action="renew-once"/);
  answers.approvals.approvals = [{ ...grant, state: 'active', usedBy: '',
    objects: [{ type: 'certificate', id: cert.id }, { type: 'renewal_job', id: parked.id }] }];
  const awaiting = await detail({ ...cert, latestIssueJob: parked });
  assert.match(awaiting, /Waiting for the scheduler/);
  assert.doesNotMatch(awaiting, /Approval overdue|data-action="renew-once"/);
  assert.doesNotMatch(overview(cert, { jobs: [parked], approvals: answers.approvals.approvals }), /data-action="renew-once"/);
  answers.approvals.approvals = [grant];
  const html = await detail({ ...cert, latestIssueJob: active });
  assert.match(html, /Approved once/);
  assert.doesNotMatch(html, /Approval overdue|data-action="renew-once"/);
  assert.doesNotMatch(overview(cert, data), /The next renewal is not covered/);
  assert.match(overview({ ...cert, totalBindings: 1 }, data), /Review delivery approval/);
  assert.match(overview(cert, { ...data, approvals: [{ ...grant, usedBy: 'other' }] }), /The next renewal is not covered/);
});

test('overview surfaces due renewals without alerts and distinguishes a retry from a standing grant', () => {
  const { V, overview } = renewalConsole();
  assert.match(overview(), /data-alert="renewal-due"/);
  assert.match(overview({ renewalSource: 'manual' }), /Review the CSR/);
  assert.doesNotMatch(overview({ state: 'paused', paused: true }), /data-alert="renewal-due"/);
  const alert = { id: 'a', condition: 'approval_missing', state: 'open', objectType: 'certificate',
    objectId: 'cert', objectName: 'Site', title: 'Approval missing', severity: 'warning' };
  const job = { ...renewalJob, approvalQuestion: { action: 'retry', jobId: 'order' } };
  const page = overview({}, { jobs: [job], alerts: [alert] });
  assert.match(page, /data-action="approve-alert-job" data-id="a"/);
  assert.doesNotMatch(page, /data-action="standing-approval"|data-alert="renewal-due"/);
  assert.doesNotMatch(renewalConsole('viewer').overview({}, { jobs: [job], alerts: [alert] }), /approve-alert-job|standing-approval/);
  const current = { ...renewalJob, id: 'later', state: 'succeeded' };
  assert.doesNotMatch(overview({}, { jobs: [current, job], alerts: [alert] }), /approve-alert-job|standing-approval/);
  V.model.setupSteps = () => ({ done: true });
  const running = overview({}, { jobs: [{ ...current, state: 'running' }] });
  assert.match(running, /Certificate order in progress[\s\S]*href="#jobs\/later"/);
  assert.doesNotMatch(running, /No open work items|data-alert="renewal-due"/);
  assert.ok(V.views.overview.busy(V.current.data));
});

test('active orders precede the oldest submitted order, then the newest stopped order on Overview and Alerts', () => {
  const { V, overview } = renewalConsole();
  const alert = { id: 'a', condition: 'approval_missing', state: 'open', objectType: 'certificate',
    objectId: 'cert', objectName: 'Site', title: 'Approval missing', severity: 'warning' };
  const retry = (id, issueRecovery) => ({ ...renewalJob, id, issueRecovery, approvalQuestion: { action: 'retry', jobId: id } });
  const stopped = [retry('newest'), retry('newer-submission', 'collect'), retry('original', 'collect'), retry('prior')];
  const chosen = [];
  V.actions.register('retry-job', ({ dataset }) => chosen.push(dataset.job));
  const check = (jobs, expected) => {
    const data = { jobs, alerts: [alert], certificates: [renewalCertificate] };
    const alerts = V.views.alerts.render(data).text;
    const work = overview({}, data);
    for (const html of [alerts, work]) assert.equal(html.includes('approve-alert-job'), !!expected);
    if (expected === 'original') assert.match(alerts, /href="#jobs\/original"/);
    else assert.doesNotMatch(alerts, /collect the certificate/);
    V.actions.run('approve-alert-job', { dataset: { id: 'a' } });
  };
  for (const state of ['running', 'queued']) check([...stopped, { ...renewalJob, id: 'active', state }], '');
  check(stopped, 'original');
  check([stopped[0], stopped[3]], 'newest');
  assert.deepEqual(chosen, ['original', 'newest']);
});

test('manual file replacement clears old consent and stale data, including an out-of-order read', async () => {
  const V = consoleFor('admin', []);
  const file = {}, error = {}, consent = {}, field = { focus() {}, addEventListener(name, fn) { this[name] = fn; } };
  const host = { isConnected: true, parentElement: {} };
  const nodes = { '#monitor-form-host': host, '#manual-certificate-file': file, '#manual-file-error': error,
    '#manual-upload-form-acknowledgeUntrusted': consent, '#manual-upload-form-certificatePem': field, '.form-actions': { append() {} } };
  let form;
  V.forms = { mount: (_, spec) => { form = spec; } };
  V.ui.$ = (id) => nodes[id];
  V.ui.openModal = () => ({});
  vm.runInNewContext(readFileSync(new URL('../../static/views-monitor.js', import.meta.url), 'utf8'),
    { window: { Vernimp: V }, document: { createElement: () => ({}) }, URLSearchParams });
  V.handlers.get('manual-csr-upload')({ dataset: { environment: 'production' } });
  const a = '-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----';
  const b = a.replace('QUJD', 'REVG');
  const select = (...parts) => {
    file.files = parts.map((p) => ({ size: 64, text: () => p }));
    return file.onchange();
  };
  await select(a, b);
  assert.equal(field.value, a + '\n' + b);
  consent.checked = true;
  let finish;
  const slow = select(new Promise((resolve) => { finish = resolve; }));
  assert.equal(field.value, '');
  assert.equal(consent.checked, false);
  await select('unexpected file');
  assert.match(error.textContent, /PEM certificates only/);
  finish(a);
  await slow;
  assert.equal(field.value, '');
  assert.equal(form.fields[0].validate(b), '');
  assert.ok(form.fields[0].validate(a + '\nunrelated data'));
  consent.checked = true;
  field.input();
  assert.equal(consent.checked, false);
});

test('CA setup separates HTTPS trust from issuer trust and handles a withheld key ID', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'views-settings']);
  V.templates = { templateButton: () => '' };
  const profile = { id: 'ca', name: 'External CA', status: 'ok', eabConfigured: true, accountRegistered: true };
  const list = (eabKid) => V.views['settings-ca'].render({ caProfiles: [{ ...profile, eabKid }], entries: [] }).text;
  assert.match(list(), /EAB credential stored/);
  assert.doesNotMatch(list(), /key ID/);
  assert.match(list('sample-id'), /key ID .*sample-id/);
  const retry = (directoryUrl, registered = false) => V.views['settings-ca'].render({
    caProfiles: [{ ...profile, catalogueId: 'private', eabConfigured: false, accountRegistered: registered, status: 'credential_rejected' }],
    entries: [{ id: 'private', name: 'Private CA', eab: 'none', directoryUrl }],
  }).text;
  assert.match(retry(''), /Add EAB credential/);
  assert.doesNotMatch(retry('https://fixed.example/directory'), /Add EAB credential/);
  assert.doesNotMatch(retry('', true), /Add EAB credential/);
  let fields;
  V.forms = { mount: (_, form) => { fields = form.fields({}); } };
  const host = { addEventListener() {}, querySelector: () => null };
  V.views['settings-ca-new'].bind(null, { entries: [] }, {}, { host });
  const hint = (name) => fields.find((f) => f.name === name).hint;
  assert.match(hint('tlsRootsPem'), /verify its HTTPS server/);
  assert.match(hint('issuerRootsPem'), /verify the issued certificates.*both fields/);
});

test('AD CS only offers confirmed Windows agents able to deliver and keeps the agents of a profile', () => {
  const V = consoleFor('admin', ['model', 'views-settings', 'views-adcs']);
  const base = { state: 'active', mode: 'deliver', connection_profile_id: 'p', agent_version: '1', environment: 'lab', not_after: '2027-01-01T00:00:00Z' };
  V.ui.clock.sync('2026-04-04T00:00:00Z');
  const hosts = [{}, { linux: {} }, { mode: 'inspect' }, { state: 'suspended' }, { agent_version: '' },
    { connection_profile_id: '' }, { not_after: '2026-04-04T00:00:00Z' }].map((h, i) => ({ ...base, id: 'h' + i, hostname: 'host' + i, ...h }));
  assert.deepEqual(Array.from(V.adcs.usable(hosts), (h) => h.id), ['h0']);
  assert.deepEqual(Array.from(V.adcs.agentList({ hosts, chosen: ['h3', 'h0'] }).agents(), (a) => a.name), ['host3', 'host0']);
  hosts.shift();
  const host = { innerHTML: '' };
  V.views['settings-ca-adcs'].bind(null, { hosts }, {}, { host });
  assert.match(host.innerHTML, /allow delivery.*check-in/);
});

test('DNS credential replacement uses the provider schema and sends only the chosen fields', async () => {
  const V = consoleFor('admin', ['model', 'views-settings']);
  let form, call;
  V.ui.openEditor = () => ({ querySelector: () => ({ querySelector: () => null }) });
  V.ui.focusEditor = () => {};
  V.forms = { mount: (_, spec) => { form = spec; } };
  V.api.call = (name, spec) => { call = { name, ...spec }; };
  const provider = { id: 'example', displayName: 'Example', fields: [
    { name: 'token', secret: true, required: true },
    { name: 'delay', number: { min: 0, max: 60 } },
  ] };
  const profile = { id: 'p', provider: provider.id, zones: ['example.test'] };
  V.current.data = { providers: [provider], dnsProfiles: [profile] };
  const open = () => V.handlers.get('replace-dns')({ dataset: { id: profile.id } });
  open();
  assert.equal(form.clearSecrets, true);
  assert.equal(form.fields[0].type, 'secret');
  assert.equal(form.fields[0].value, undefined);
  assert.equal(form.fields[1].type, 'number');
  await form.onSubmit({ credential_token: 'fixture', credential_delay: 0, credential_other: 'ignored' }, {});
  assert.deepEqual(JSON.parse(JSON.stringify(call)), { name: 'setDnsCredential', params: { id: 'p' }, body: { credential: { token: 'fixture', delay: 0 } } });
  profile.provider = provider.id = 'acme-dns';
  provider.fields = [{ name: 'accounts' }];
  open();
  assert.equal(form.fields[0].type, 'accountRows');
  await form.onSubmit({ credential_accounts: [{ domain: 'example.test', subdomain: 'record' }] }, {});
  assert.deepEqual(JSON.parse(JSON.stringify(call.body.credential)), { accounts: { 'example.test': { subdomain: 'record' } } });
});

test('renewal holds surface the missing extension without prompting for an unrelated approval', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'views-certs']);
  const cert = { ...renewalCertificate, renewalSource: 'held', renewalProblem: 'renewal_not_extended', renewalStartsAt: null };
  assert.equal(V.ui.certificateSchedule(cert), 'On hold');
  assert.equal(V.ui.certificateSchedule({ ...cert, paused: true }), 'Paused');
  const table = V.certificateTable([cert], [], false).text;
  assert.match(table, /did not extend the expiry date/);
  assert.doesNotMatch(table, /Not scheduled|Approval needed/);
  const { overview } = renewalConsole();
  const alert = { id: 'alert', state: 'open', objectType: 'certificate', objectId: cert.id, severity: 'warning' };
  const page = condition => overview(cert, { alerts: [{ ...alert, condition, title: 'CA warning' }] });
  assert.match(page('expiring'), /Renewal on hold/);
  assert.match(page('approval_due'), /Renewal on hold/);
  assert.doesNotMatch(page('renewal_not_extended'), /Renewal on hold/);
});

test('manual-only inventories offer a signing path instead of an empty issuer selector', () => {
  const view = consoleFor('admin', ['model', 'views-certs']).views['certificate-new'];
  const help = (source, dnsProfiles = []) => view.unavailable({ caProfiles: [{ source }], dnsProfiles });
  assert.match(help('manual').text, /#certificates\/manual\/new/);
  assert.match(help('manual').text, /#settings\/ca\/adcs\/new/);
  const target = { consumer: 'system', kind: 'app', place: 'app?name=Public+portal' };
  const page = view.unavailable({ caProfiles: [], dnsProfiles: [] }, target).text;
  for (const path of ['#settings/ca/new', '#settings/ca/adcs/new', '#settings/ca/vernimp/new', '#certificates/manual/new']) {
    assert.ok(page.includes(path + '?consumer=system&amp;kind=app&amp;place=app%3Fname%3DPublic%2Bportal'));
  }
  assert.equal(view.setupQuery({ consumer: 'system', host: 'agent.test' }), 'consumer=system&for=certificate&host=agent.test');
  assert.equal(view.pairing({ ...target, place: 'other?name=Hidden' }), '?consumer=system');
  assert.equal(help('acme'), '', 'an administrator can use existing CA authorizations without a DNS profile');
  const scoped = consoleFor('scoped', ['model', 'views-certs']).views['certificate-new'];
  assert.match(scoped.unavailable({ caProfiles: [{ source: 'acme' }], dnsProfiles: [] }).text, /#settings\/dns\/new/);
  assert.equal(help('acme', [{}]), '');
  assert.equal(help('adcs-agent'), '');
});

test('service activation is only offered for the current host’s allowed PKCS#12 units', async () => {
  const V = consoleFor('admin', ['model', 'views-certs']);
  const view = V.views['binding-new'];
  const host = { state: 'active', connection_profile_id: 'p', linux: { units: ['web.service'] } };
  const manifest = { type: 'worker', capabilities: { async_external_actor: true }, binding_kinds: [
    { kind: 'pkcs12_file' }, { kind: 'pkcs12_unit', params: ['unit', 'pkcs12_path', 'password_secret_id'] },
  ] };
  const replies = { consumer: { id: 'target', adapterType: 'worker', connectionProfileId: 'p' }, certificates: { certificates: [{ id: 'cert' }] },
    adapters: { adapters: [manifest] }, hosts: { hosts: [host, { ...host, connection_profile_id: 'other', linux: { units: ['other.service'], pkcs12_units: ['other.service'] } }] } };
  V.api.call = async (name) => replies[name];
  const fields = async () => {
    const data = await view.load({ id: 'target' });
    let items;
    V.forms = { mount: (_, form) => { items = form.fields({ kind: 'pkcs12_unit' }); } };
    view.bind({ querySelector: () => ({}) }, data, {});
    return Object.fromEntries(items.map((item) => [item.name, item]));
  };
  assert.equal((await fields()).kind.options.length, 1);
  host.linux.pkcs12_units = ['web.service'];
  const granted = await fields();
  assert.equal(granted.kind.options.length, 2);
  assert.equal(granted['param.unit'].options.length, 1);
  assert.equal(granted['param.unit'].options[0].value, 'web.service');
  assert.equal(granted.endpoints.required, true);
  assert.doesNotMatch(granted.kind.hint.text, /PEM path/);
  host.state = 'suspended';
  assert.equal((await fields()).kind.options.length, 1);
});

test('OpenClaw uses only an approved gateway on the active Linux host and requires direct TLS', async () => {
  const V = consoleFor('admin', ['model', 'views-certs']);
  const view = V.views['binding-new'];
  const host = { state: 'active', connection_profile_id: 'p', linux: { units: ['web.service', 'gateway.service'], pkcs12_units: ['web.service'] } };
  const consumer = { id: 'target', adapterType: 'worker', agentPlatform: 'linux', connectionProfileId: 'p' };
  const manifest = { type: 'worker', capabilities: { async_external_actor: true }, binding_kinds: [
    { kind: 'openclaw_gateway', agent_platform: 'linux', params: ['unit', 'fullchain_path', 'key_path', 'key_uid'], optional_params: ['key_uid'] },
    { kind: 'pem_files' },
  ] };
  const replies = { consumer, certificates: { certificates: [{ id: 'cert' }] }, adapters: { adapters: [manifest] }, hosts: { hosts: [host] } };
  V.api.call = async (name) => replies[name];
  const fields = async () => {
    let items;
    V.forms = { mount: (_, form) => { items = form.fields({ kind: 'openclaw_gateway' }); } };
    view.bind({ querySelector: () => ({}) }, await view.load({ id: consumer.id }), {});
    return Object.fromEntries(items.map((item) => [item.name, item]));
  };
  assert.equal((await fields())['param.unit'], undefined);
  host.linux.openclaw_units = ['gateway.service', 'missing.service'];
  const granted = await fields();
  assert.equal(granted['param.unit'].options.length, 1);
  assert.equal(granted['param.unit'].options[0].value, 'gateway.service');
  assert.equal(granted['param.unit'].value, 'gateway.service');
  assert.equal(granted['param.fullchain_path'].advanced, false);
  assert.equal(granted['param.key_path'].advanced, false);
  assert.equal(granted['param.key_uid'].advanced, true);
  assert.match(granted['param.fullchain_path'].hint, /gateway.tls.certPath/);
  assert.match(granted['param.key_path'].hint, /gateway.tls.keyPath/);
  assert.match(granted['param.key_uid'].hint, /service account/);
  assert.equal(granted.endpoints.required, true);
  assert.match(granted.endpoints.hint, /18789/);
  consumer.agentPlatform = 'windows';
  assert.equal((await fields())['param.unit'], undefined);
  consumer.agentPlatform = 'linux';
  host.state = 'suspended';
  assert.equal((await fields())['param.unit'], undefined);
});

function pemBindingFixture() {
  const V = consoleFor('admin', ['model', 'views-certs']);
  const consumer = { id: 'target', name: 'Lab', adapterType: 'worker', agentPlatform: 'linux', connectionProfileId: 'p' };
  const scope = { paths: ['/etc/tls', '/etc/tls/direct'], direct_paths: ['/etc/tls/direct'], units: ['caddy.service', 'dovecot.service'] };
  const host = { id: 'h', state: 'active', hostname: 'host.example.test', connection_profile_id: 'p', linux: scope };
  const kind = { kind: 'generic_unit', agent_platform: 'linux', params: ['unit', 'fullchain_path', 'key_path', 'key_uid', 'combined_path'],
    optional_params: ['fullchain_path', 'key_path', 'key_uid', 'combined_path'], pem_templates: [
      { label: 'Caddy HTTPS', unit: 'caddy.service', port: 443, key_owner: 'service', guidance: 'Check the Caddyfile.' },
      { label: 'Dovecot IMAPS', unit: 'dovecot.service', port: 993, key_owner: 'root', guidance: 'No STARTTLS.' },
    ] };
  const manifest = { type: 'worker', capabilities: { async_external_actor: true }, binding_kinds: [kind] };
  const answers = { consumer, certificates: { certificates: [{ id: 'cert', name: 'Site' }] }, adapters: { adapters: [manifest] },
    hosts: { hosts: [host] }, approvals: { approvals: [] } };
  V.api.call = async (name) => {
    assert.ok(Object.hasOwn(answers, name), 'unexpected read ' + name);
    return answers[name];
  };
  V.api.ApiError = Error;
  V.approvals = { standingOf: () => [], perform: spec => spec };
  const bind = async () => {
    const view = V.views['binding-new'];
    let form;
    V.forms = { mount: (_, spec) => { form = spec; } };
    view.bind({ querySelector: () => ({}) }, await view.load({ id: consumer.id }), {});
    return { form, fields: (values = {}) => Object.fromEntries(form.fields({ kind: kind.kind, ...values }).map(f => [f.name, f])) };
  };
  return { bind, scope, host, kind, consumer, manifest, V };
}

test('PEM suggestions need manifest metadata and matching scope from the active Linux host', async () => {
  const { bind, scope, host, kind, consumer } = pemBindingFixture();
  const choices = async () => (await bind()).fields().pemTemplate?.options.map(o => o.value).join(',');
  assert.equal(await choices(), 'caddy.service,dovecot.service');
  scope.pkcs12_units = ['caddy.service'];
  assert.equal(await choices(), 'dovecot.service');
  scope.openclaw_units = ['dovecot.service'];
  assert.equal(await choices(), undefined);
  scope.openclaw_units = [];
  scope.units = ['other.service'];
  assert.equal(await choices(), undefined);
  scope.units = ['dovecot.service'];
  scope.paths = [];
  assert.equal(await choices(), undefined);
  scope.paths = ['/etc/tls'];
  host.state = 'suspended';
  assert.equal(await choices(), undefined);
  host.state = 'active';
  consumer.agentPlatform = 'windows';
  assert.equal(await choices(), undefined);
  consumer.agentPlatform = 'linux';
  delete kind.pem_templates;
  const { form, fields } = await bind();
  assert.equal(fields().pemTemplate, undefined);
  assert.ok(fields()['param.unit'].required);
  await assert.rejects(form.onSubmit({ kind: kind.kind, pemTemplate: 'caddy.service' }), /unavailable/);
});

test('PEM templates isolate drafts, validate paths and direct TLS, and pair only generic selectors', async () => {
  const { bind, kind } = pemBindingFixture();
  const { form, fields } = await bind();
  assert.ok(form.redrawOn.includes('pemTemplate'));
  for (const t of kind.pem_templates) {
    const prefix = 'pem.' + t.unit + '.';
    const values = { kind: kind.kind, certificateId: 'cert', pemTemplate: t.unit, 'param.combined_path': '/etc/tls/stale.pem',
      'param.test': 'unused', endpoints: [{ host: 'other.example.test', port: 25 }] };
    const f = fields(values);
    assert.equal(f['param.combined_path'], undefined);
    assert.equal(f.pemTemplate.hint, t.guidance);
    assert.ok(f[prefix + 'fullchain_path'].required && f[prefix + 'key_path'].required);
    const key = f[prefix + 'key_path'];
    values[prefix + 'fullchain_path'] = '/etc/tls/direct/fullchain.pem';
    for (const bad of ['/etc/tls/direct/fullchain.pem', '/etc/tls/direct/sub/file.pem', '/etc/tls/../other.key', '/etc/tls2/server.key', '/etc/tls/config.json'])
      assert.ok(key.validate(bad, values), bad);
    values[prefix + 'key_path'] = '/etc/tls/private/server.key';
    assert.equal(key.validate(values[prefix + 'key_path'], values), '');
    const uid = f[prefix + 'key_uid'];
    if (t.key_owner === 'service') {
      assert.ok(uid.required);
      for (const bad of ['0', '04', '-1', 'root', '2147483648']) assert.ok(uid.validate(bad));
      assert.equal(uid.validate('1234'), '');
      values[prefix + 'key_uid'] = '1234';
    } else assert.equal(uid, undefined);
    const check = f[prefix + 'endpoints'];
    assert.ok(check.required);
    assert.equal(check.value[0].port, t.port);
    assert.equal(check.value[0].host, '');
    assert.ok(check.validate([{ port: t.port }, { port: 143 }]));
    const endpoints = [{ host: 'host.example.test', port: t.port, sni: 'site.example.test' }];
    assert.equal(check.validate(endpoints), '');
    values[prefix + 'endpoints'] = endpoints;
    const other = kind.pem_templates.find(item => item !== t);
    assert.equal(fields({ ...values, pemTemplate: other.unit })[prefix + 'key_path'], undefined);
    const approval = await form.onSubmit(values);
    const [action, { body }] = approval.request();
    assert.equal(action, 'createBinding');
    assert.equal(approval.question.bindingKind, 'generic_unit');
    assert.equal(approval.question.bindingParams, body.params);
    assert.deepEqual(JSON.parse(JSON.stringify(body)), { kind: 'generic_unit', certificateId: 'cert', endpoints,
      params: { unit: t.unit, fullchain_path: '/etc/tls/direct/fullchain.pem', key_path: '/etc/tls/private/server.key',
        ...(t.key_owner === 'service' ? { key_uid: '1234' } : {}) } });
  }
});

function proxyBindingFixture() {
  const fixture = pemBindingFixture();
  const { kind, scope } = fixture;
  fixture.manifest.capabilities.receives_private_key = true;
  kind.endpoint_optional = false;
  kind.pem_templates = ['Envoy', 'Traefik'].map(name => ({
    label: name + ' HTTPS', unit: name.toLowerCase() + '.service', port: 443, key_owner: 'service',
    proxy_listener: true, guidance: 'Check the local configuration for ' + name + '.',
  }));
  scope.units = kind.pem_templates.map(t => t.unit);
  return fixture;
}

test('Add consumer and the binding editor suggest only matching proxy templates', async () => {
  const { kind, host, scope, bind, manifest } = proxyBindingFixture();
  const V = consoleFor('admin', ['model', 'views-certs']);
  let form;
  V.forms = { mount: (_, spec) => { form = spec; } };
  const adapters = [manifest];
  const connectionProfiles = [{ adapter: 'worker', id: 'p' }];
  V.views['consumer-new'].bind({}, { adapters, connectionProfiles, hosts: [host] }, {}, { host: {} });
  const summary = () => form.summary({ adapter: 'worker' }).text ?? '';
  const offered = async () => (await bind()).fields().pemTemplate?.options.map(o => o.value).join(',');
  assert.match(summary(), /Other systemd service.*Service template.*Envoy HTTPS, Traefik HTTPS/s);
  assert.equal(await offered(), 'envoy.service,traefik.service');
  scope.pkcs12_units = ['envoy.service'];
  assert.doesNotMatch(summary(), /Envoy/);
  assert.equal(await offered(), 'traefik.service');
  scope.openclaw_units = ['traefik.service'];
  assert.doesNotMatch(summary(), /Envoy|Traefik/);
  assert.equal(await offered(), undefined);
  scope.pkcs12_units = scope.openclaw_units = [];
  for (const [object, key, value] of [
    [manifest.capabilities, 'receives_private_key', false], [manifest.capabilities, 'async_external_actor', false],
    [host, 'state', 'suspended'], [host, 'connection_profile_id', 'other'], [scope, 'paths', []],
    [scope, 'units', ['other.service', 'envoy-alt.service']], [kind, 'agent_platform', 'windows'],
    [kind, 'endpoint_optional', true], [kind, 'endpoint_optional', undefined], [kind, 'read_back_only', true],
    [kind, 'endpoint_from_target', true], [kind, 'pem_templates', undefined],
    ...['unit', 'fullchain_path', 'key_path', 'key_uid'].map(p => [kind, 'params', kind.params.filter(name => name !== p)]),
  ]) {
    const saved = object[key];
    object[key] = value;
    assert.doesNotMatch(summary(), /Envoy|Traefik/, key);
    assert.equal(await offered(), undefined, key);
    object[key] = saved;
  }
  scope.paths = [];
  assert.match((await bind()).fields().kind.hint, /No matching service template.*Hosts/);
});

test('proxy templates preserve the chosen TLS listeners and SNI without copying a manual or previous endpoint', async () => {
  const { kind, bind, scope, V } = proxyBindingFixture();
  const { form, fields } = await bind();
  const v = { kind: kind.kind, certificateId: 'cert', 'param.unit': 'other.service', 'param.test': 'unused',
    endpoints: [{ host: 'backend.example.test', port: 25 }], 'choice-option-probe_protocol': 'smtp_starttls' };
  for (const t of kind.pem_templates) {
    v.pemTemplate = t.unit;
    const prefix = 'pem.' + t.unit + '.';
    const f = fields(v);
    assert.equal(f.pemTemplate.hint, t.guidance);
    assert.equal(f['param.unit'], undefined);
    for (const key of ['fullchain_path', 'key_path', 'key_uid']) {
      assert.ok(f[prefix + key].required);
      assert.equal(f[prefix + key].value, undefined);
    }
    assert.ok(f[prefix + 'key_uid'].validate('0'));
    const check = f[prefix + 'endpoints'];
    assert.ok(check.required);
    assert.match(check.hint, /client-facing.*direct TLS.*SNI.*live check/);
    assert.deepEqual(JSON.parse(JSON.stringify(check.value)), [{ host: '', port: 443 }]);
    const name = t.unit.split('.')[0];
    const endpoints = [{ host: name + '.example.test', port: 8443, sni: 'site.example.test' },
      { host: 'site.example.test', port: 443 }];
    assert.equal(check.validate(endpoints), '');
    v[prefix + 'endpoints'] = endpoints;
    v[prefix + 'key_uid'] = '1234';
    v[prefix + 'fullchain_path'] = '/etc/tls/' + name + '.pem';
    v[prefix + 'key_path'] = '/etc/tls/' + name + '.key';
    const approval = await form.onSubmit(v);
    const [action, { body }] = approval.request();
    assert.equal(action, 'createBinding');
    assert.equal(approval.question.bindingParams, body.params);
    assert.deepEqual(JSON.parse(JSON.stringify(body)), { kind: 'generic_unit', certificateId: 'cert', endpoints,
      params: { unit: t.unit, fullchain_path: v[prefix + 'fullchain_path'], key_path: v[prefix + 'key_path'], key_uid: '1234' } });
    let confirmation;
    V.forms.created = (_, message) => { confirmation = message; };
    form.onSuccess({ id: 'binding' }, v);
    assert.match(confirmation, /Inspect the host.*preview.*Check live.*fingerprint.*trust/);
  }
  scope.units = [];
  await assert.rejects(form.onSubmit(v), /unavailable/);
});

test('Postfix explicitly pairs SMTP STARTTLS only for an available service template', async () => {
  const { bind, scope, kind } = pemBindingFixture();
  const unit = 'postfix.service', prefix = 'pem.' + unit + '.';
  const option = 'option.probe_protocol';
  kind.pem_templates.push({ label: 'Postfix SMTP STARTTLS', unit, port: 25, key_owner: 'root',
    probe_protocol: 'smtp_starttls', guidance: 'No sign-in or mail.' });
  const offered = async () => (await bind()).fields().pemTemplate.options.some(o => o.value === unit);
  assert.equal(await offered(), false);
  scope.units.push(unit);
  assert.equal(await offered(), false);
  kind.options = [{ name: option, default: 'tls', values: ['tls', 'smtp_starttls'] }];
  assert.equal(await offered(), true);
  const { form, fields } = await bind();
  const endpoints = [{ host: 'host.example.test', port: 25, sni: 'mail.example.test' }];
  const v = { kind: kind.kind, certificateId: 'cert', pemTemplate: unit, [prefix + 'endpoints']: endpoints,
    [prefix + 'fullchain_path']: '/etc/tls/mail.pem', [prefix + 'key_path']: '/etc/tls/mail.key',
    'param.unit': unit, endpoints, 'choice-option-probe_protocol': 'smtp_starttls' };
  const f = fields(v);
  assert.equal(f[prefix + 'key_uid'], undefined);
  const check = f[prefix + 'endpoints'];
  assert.deepEqual(JSON.parse(JSON.stringify(check.value)), [{ host: '', port: 25 }]);
  assert.match(check.hint, /SMTP STARTTLS/);
  assert.match(check.validate([...endpoints, { port: 465 }]), /SMTP STARTTLS on port 25/);
  assert.equal(check.validate(endpoints), '');
  const approval = await form.onSubmit(v);
  const [, { body }] = approval.request();
  assert.equal(approval.question.bindingParams, body.params);
  assert.deepEqual(JSON.parse(JSON.stringify(body)), { kind: kind.kind, certificateId: 'cert', endpoints,
    params: { unit, fullchain_path: '/etc/tls/mail.pem', key_path: '/etc/tls/mail.key', [option]: 'smtp_starttls' } });
  const manual = { ...v, pemTemplate: '' };
  assert.equal(fields(manual)['choice-option-probe_protocol'], undefined);
  assert.equal((await form.onSubmit(manual)).request()[1].body.params[option], undefined);
  scope.pkcs12_units = [unit];
  await assert.rejects(form.onSubmit(v), /unavailable/);
});

test('editing Postfix endpoints preserves the live check protocol and requires port 25 on every row', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'views-certs']);
  const option = 'option.probe_protocol';
  const kind = { kind: 'generic_unit', options: [{ name: option, label: 'Live check protocol', default: 'tls' }] };
  const b = { id: 'mail', label: 'Mail', kind: kind.kind, certificateId: 'cert', certificateName: 'Site', versions: [],
    params: { unit: 'postfix.service', [option]: 'smtp_starttls' }, endpoints: [{ host: 'mail.example.test', port: 25 }] };
  V.current.data = { id: 'target', name: 'Lab', bindings: [b], capabilities: [], manifest: { capabilities: {}, binding_kinds: [kind] } };
  let form;
  V.forms = { mount: (_, spec) => { form = spec; } };
  V.ui.openEditor = () => ({ querySelector: () => ({}) });
  V.ui.focusEditor = () => {};
  const edit = () => V.actions.run('edit-endpoints', { dataset: { consumer: 'target', binding: 'mail' } });
  assert.match(V.views.consumer.render(V.current.data).text, /Live check protocol: SMTP STARTTLS/);
  edit();
  const field = form.fields[0];
  assert.ok(field.required);
  assert.match(field.hint, /SMTP STARTTLS/);
  assert.equal(field.validate(b.endpoints), '');
  assert.match(field.validate([...b.endpoints, { port: 465 }]), /port 25/);
  delete b.params[option];
  edit();
  assert.equal(form.fields[0].validate([{ port: 465 }]), '');
  assert.match(V.views.consumer.render(V.current.data).text, /Live check protocol: Direct TLS/);
});

test('switching back to manual PEM settings preserves the original selectors and endpoint', async () => {
  const { bind, kind } = pemBindingFixture();
  const { form, fields } = await bind();
  const values = { kind: kind.kind, certificateId: 'cert', pemTemplate: '', 'param.unit': 'custom.service',
    'param.combined_path': '/etc/tls/custom.pem', 'param.key_uid': '', 'pem.caddy.service.key_uid': '1234',
    'pem.caddy.service.endpoints': [{ host: 'stale.example.test', port: 443 }], endpoints: [{ host: 'custom.example.test', port: 8443 }] };
  const manual = fields(values);
  assert.ok(manual['param.unit'].required && manual.endpoints.required);
  assert.equal(manual['pem.caddy.service.key_uid'], undefined);
  const approval = await form.onSubmit(values);
  const [, { body }] = approval.request();
  assert.deepEqual(JSON.parse(JSON.stringify(body)), { kind: 'generic_unit', certificateId: 'cert', endpoints: values.endpoints,
    params: { unit: 'custom.service', combined_path: '/etc/tls/custom.pem' } });
});

test('binding review restores the saved plan only for its intended certificate, service and supported kind', async () => {
  const V = consoleFor('admin', ['model', 'views-certs']);
  const route = { id: 'target', certificate: 'cert', sighting: 's1', place: '', kind: '' };
  const draft = { mode: 'adapter', consumerId: 'target', kind: 'service', params: { site: 'Sample & Co' },
    host: 'web.example.test', port: 444, protocol: 'tls' };
  const answers = {
    consumer: { id: 'target', name: 'Web', adapterType: 'test' },
    adapters: { adapters: [{ type: 'test', binding_kinds: [{ kind: 'other' }, { kind: 'service', params: ['site'] }] }] },
    certificates: { certificates: [{ id: 'other' }, { id: 'cert', name: 'Site' }] },
    discoverySighting: { id: 's1', claim: { certificateId: 'cert', draft } },
  };
  V.api.call = async (name, { params }) => {
    if (name === 'discoverySighting') assert.equal(params.id, 's1');
    assert.ok(Object.hasOwn(answers, name), 'only read the saved plan and normal binding inputs');
    return answers[name];
  };
  const view = V.views['binding-new'];
  const values = async () => {
    const data = await view.load(route);
    assert.match(view.render(data, route).text, /web\.example\.test/);
    let fields;
    V.forms = { mount: (_, form) => { fields = form.fields({}); } };
    view.bind({ querySelector: () => ({}) }, data, route);
    return Object.fromEntries(fields.map((f) => [f.name, f.value]));
  };
  const fields = await values();
  assert.equal(fields.certificateId, 'cert');
  assert.equal(fields.kind, 'service');
  assert.equal(fields['param.site'], 'Sample & Co');
  assert.equal(fields.endpoints[0].host, draft.host);
  assert.equal(fields.endpoints[0].port, draft.port);
  draft.protocol = 'smtp_starttls';
  assert.equal((await values()).endpoints, undefined, 'never turn STARTTLS into a direct TLS endpoint');
  draft.protocol = 'tls';
  for (const change of [{ consumerId: 'another' }, { kind: 'missing' }, { mode: 'monitor_only' }]) {
    answers.discoverySighting.claim.draft = { ...draft, ...change };
    const page = view.render(await view.load(route), route).text;
    assert.match(page, /Review the sighting/);
    assert.doesNotMatch(page, /id="form-host"/);
  }
  answers.discoverySighting.claim.draft = draft;
  for (const certificate of ['other', 'missing', '']) {
    const altered = { ...route, certificate };
    assert.doesNotMatch(view.render(await view.load(altered), altered).text, /id="form-host"/);
  }
});

test('current endpoint evidence takes precedence over a successful delivery to an older endpoint', () => {
  const V = consoleFor('viewer', ['model', 'pieces', 'views-certs']);
  V.ui.clock.now = () => Date.parse('2026-01-02T00:00:00Z');
  V.connections = { identitySummary: () => '' };
  V.monitor = { versionTrust: () => '' };
  V.approvals = { certificatePanel: () => '' };
  V.templates = { certificateTemplateDetail: () => '' };
  const versions = [{ number: 2, notAfter: '2026-03-01T00:00:00Z', fingerprint: 'abc' }];
  const endpoint = { bindingId: 'site', host: 'old.example.test', port: 443, checkedAt: '2026-01-01T00:00:00Z',
    servedFingerprint: 'abc', fingerprintMatch: true, nameMatch: true, chainResult: 'trusted' };
  const place = { bindingId: 'site', state: 'verified', verifiable: true };
  const deployment = { id: 'd', jobId: 'j', mode: 'deploy', state: 'succeeded', stage: 'verified', versionNumber: 2,
    versionFingerprint: 'abc', bindings: [place], endpoints: [endpoint] };
  const binding = { id: 'site', label: 'Site', certificateId: 'cert', versions, deployment };
  const consumer = { id: 'web', name: 'Web', capabilities: [], bindings: [binding] };
  for (const endpoints of [null, undefined, []]) {
    binding.endpoints = endpoints;
    assert.equal(V.model.bindingVerified(binding), false);
    assert.equal(V.model.bindingLabel(binding)[1], 'Awaiting live check');
    const screen = V.views.consumer.render(consumer).text;
    assert.doesNotMatch(screen, /Serves version 2|old\.example\.test|class="status-chip[^"]*">Verified</);
    assert.match(screen, /Awaiting live check/);
  }
  for (const [current, label, matched = false] of [
    [{ host: 'new.example.test', checkedAt: null, servedFingerprint: null }, 'Awaiting live check'],
    [{ servedFingerprint: null, fingerprintMatch: false, nameMatch: false, error: 'timeout' }, 'Live check failed'],
    [{ servedFingerprint: 'def', fingerprintMatch: false }, 'Serves a different certificate'],
    [{ configuredReadAt: '2026-01-01T04:00:00Z' }, 'Awaiting live check'],
    [{ chainResult: 'untrusted' }, 'Check the chain', true],
    [{ nameMatch: false }, 'Name mismatch', true],
  ]) {
    binding.endpoints = [{ ...endpoint, ...current }];
    const next = V.model.nextStep(binding);
    assert.equal(next.kind, 'review');
    const certificate = { names: [], dnsProfiles: [], actions: {}, currentVersion: 2, versions, state: 'valid',
      rows: [{ binding, consumer, next }] };
    const page = V.views.certificate.render(certificate).text;
    assert.ok(page.includes(`${matched ? 1 : 0} of 1 verified on the current version by fingerprint`));
    if (current.configuredReadAt) {
      const result = V.views.consumer.render(consumer).text;
      assert.match(result, /Prior check only/);
      assert.doesNotMatch(result, /Serves version 2/);
    }
    for (const screen of [page, V.views.consumer.render(consumer).text]) {
      assert.ok(screen.includes(label), label);
      assert.match(screen, /href="#deployments\/d"/);
      assert.doesNotMatch(screen, /All good\.|No problems|class="status-chip[^"]*">Verified</);
    }
  }
  binding.versions = [];
  assert.doesNotMatch(V.views.consumer.render(consumer).text, /All good\./);
});

test('a stopped renewal cannot relabel a previous binding check as proof of the new version', () => {
  const V = consoleFor('viewer', ['model', 'pieces', 'causes', 'views-certs', 'views-ops']);
  V.ui.clock.now = () => Date.parse('2026-01-03T00:00:00Z');
  V.connections = { identitySummary: () => '' };
  const versions = [2, 1].map(number => ({ number, fingerprint: String(number).repeat(64), notAfter: '2026-03-01T00:00:00Z' }));
  const probe = Object.freeze({ bindingId: 'site', host: 'login.example.test', port: 443,
    configuredReadAt: '2026-01-01T10:00:00Z', checkedAt: '2026-01-01T10:01:00Z',
    configuredFingerprint: versions[1].fingerprint, servedFingerprint: versions[1].fingerprint,
    fingerprintMatch: true, nameMatch: true, chainResult: 'trusted' });
  const deployment = { id: 'renewal', jobId: 'job', mode: 'deploy', state: 'failed', stage: 'issued',
    versionNumber: 2, versionFingerprint: versions[0].fingerprint, issuedAt: '2026-01-02T10:00:00Z',
    bindings: [], endpoints: [], error: 'Credential rejected' };
  const binding = { id: 'site', label: 'Site', certificateId: 'cert', versions, deployment, endpoints: [probe] };
  const consumer = { id: 'web', name: 'Web', capabilities: [], bindings: [binding] };
  const render = () => V.views.consumer.render(consumer).text;
  const prior = render();
  assert.match(prior, /Served on the wire[\s\S]*Version 1\. Seen by this server/);
  assert.match(prior, /status-chip neutral">Prior check only/);
  assert.doesNotMatch(prior, /Serves version 2/);
  assert.equal(V.model.bindingVerified(binding), false);

  // Even a new probe of the previous plan cannot prove this unplanned delivery.
  const later = { ...probe, checkedAt: '2026-01-02T10:01:00Z' };
  binding.endpoints = [later];
  assert.match(render(), /Prior check only/);
  deployment.bindings = [{ bindingId: 'site', verifiable: true }];
  binding.endpoints = [probe];
  assert.match(render(), /Prior check only/);
  binding.endpoints = [later];
  const details = V.views.deployment.render({ ...deployment, versions, endpoints: [later], observations: [] }).text;
  for (const screen of [render(), details]) {
    assert.match(screen, /Does not serve version 2/);
    assert.doesNotMatch(screen, /Serves version 2/);
  }
  const live = { ...later, servedFingerprint: versions[0].fingerprint, chainResult: 'untrusted' };
  binding.endpoints = [live];
  assert.match(render(), /status-chip success">Serves version 2[\s\S]*Not trusted/);
  for (const change of [{ servedFingerprint: null }, { checkedAt: null }, { error: 'timeout' }, { fingerprintMatch: false }, { fingerprintMatch: null }]) {
    binding.endpoints = [{ ...live, ...change }];
    assert.doesNotMatch(render(), /Serves version 2/);
  }
  binding.endpoints = [live];
  deployment.versionFingerprint = '';
  assert.doesNotMatch(render(), /Serves version 2/);
});

test('a stopped delivery links to the affected binding and job without offering an unsafe retry', async () => {
  const run = async (role, { access = 'read', owner = 'team', mode = 'deploy', failure, supersededBy } = {}) => {
    const V = consoleFor(role, ['model', 'pieces', 'causes', 'causes/binding', 'views-teams', 'views-ops']);
    const calls = [];
    const answers = {
      deployment: { id: 'd', consumerId: 'web', certificateId: 'cert', jobId: 'j', state: 'needs_attention', stage: 'issued',
        mode, failure, bindings: [{ bindingId: 'b', binding: 'Site', supersededBy }], endpoints: [], observations: [] },
      certificate: { ownerTeamId: owner, versions: [] },
      consumer: { id: 'web', adapterType: 'worker', ownerTeamId: 'team', connection: 'Web', connectionProfileId: 'p2' },
      adapters: { adapters: [{ type: 'worker', capabilities: { async_external_actor: true } }] },
      teamAccess: { teams: [{ id: 'team', access }] }, job: { id: 'j' },
      connectionProfiles: { connectionProfiles: ['p1', 'p2'].map((id) => ({ id, adapter: 'worker', host: 'web', port: 443 })) },
      hosts: { hosts: [{ id: 'other', connection_profile_id: 'p1' }, { id: 'right', hostname: 'Web host', connection_profile_id: 'p2' }] },
    };
    V.api.call = async (name) => {
      calls.push(name);
      assert.ok(Object.hasOwn(answers, name), name);
      return answers[name];
    };
    const data = await V.views.deployment.load({ id: 'd' });
    const page = V.views.deployment.render(data).text;
    assert.match(page, /#consumers\/web\?binding=b/);
    assert.match(page, /#jobs\/j/);
    if (role === 'scoped') {
      assert.ok(!calls.includes('connectionProfiles') && !calls.includes('hosts'));
      assert.doesNotMatch(page, /#hosts\/|Last host contact/);
    } else assert.match(page, /#hosts\/right/);
    return page;
  };
  const retry = /<button [^>]*data-action="retry-delivery"[^>]*>/;
  assert.match((await run('operator')).match(retry)[0], /class="primary"/);
  assert.match((await run('operator', { mode: 'import' })).match(retry)[0], /disabled/);
  assert.match((await run('viewer')).match(retry)[0], /disabled/);
  assert.match(await run('scoped'), /Manage access/);
  assert.doesNotMatch((await run('scoped', { access: 'manage' })).match(retry)[0], /disabled/);
  assert.match((await run('scoped', { access: 'manage', owner: 'other' })).match(retry)[0], /disabled/);
  assert.doesNotMatch(await run('admin', { supersededBy: 'earlier' }), retry);
  assert.doesNotMatch(await run('admin', { failure: { code: 'service_apply_unknown', evidence: { applyIntent: 'intent' } } }), retry);
});

test('a scoped preview preserves the server approval question and never requests installation policy', async () => {
  const V = consoleFor('scoped', ['model', 'pieces', 'causes', 'causes/generic', 'views-teams', 'views-certs']);
  V.connections = { identitySummary: () => '' };
  const versions = [{ id: 'v1', number: 1 }];
  const own = { id: 'b1', label: 'Site', certificateId: 'site', versions, endpoints: [] };
  const other = { ...own, id: 'b2', certificateId: 'other' };
  const answers = {
    consumer: { id: 'web', adapterType: 'test', name: 'Web', ownerTeamId: 'team', connection: 'Connection', capabilities: [], bindings: [own, other] },
    adapters: { adapters: [{ type: 'test', capabilities: {}, binding_kinds: [] }] },
    teamAccess: { teams: [{ id: 'team', access: 'manage' }] },
    certificates: { certificates: [{ id: 'site', ownerTeamId: 'team' }, { id: 'other', ownerTeamId: 'second' }] },
    preview: { change: { from: 'a'.repeat(64), to: 'b'.repeat(64) }, notes: [] },
  };
  V.api.call = async (name) => {
    assert.ok(Object.hasOwn(answers, name), 'unexpected scoped call ' + name);
    return answers[name];
  };
  V.current.data = await V.views.consumer.load({ id: 'web' });
  const action = (id) => V.views.consumer.render(V.current.data, { binding: id }).text.match(/<button [^>]*data-action="deliver"[^>]*>/)[0];
  assert.doesNotMatch(action('b1'), /disabled/);
  assert.match(action('b2'), /disabled/);
  let dialog;
  V.pieces.confirmAction = (spec) => { dialog = spec; };
  V.actions.run('deliver', { dataset: { binding: 'b1', consumer: 'web' } });
  assert.deepEqual({ ...dialog.question }, { action: 'deliver', consumerId: 'web', certificateId: 'site', versionId: 'v1' });
  assert.match((await dialog.details()).text, /does not include the automatic rollback policy/);
  const refused = V.causes.block({ code: 'credential_rejected', summary: 'Credential rejected.' }).text;
  assert.match(refused, /Ask an administrator/);
  assert.doesNotMatch(refused, /#consumers\/connections/);
});

test('alerts and jobs agree about withdrawals and uncertain activation', async () => {
  const V = consoleFor('admin', ['model', 'pieces', 'causes', 'causes/generic', 'views-teams', 'views-ops', 'views-overview']);
  V.ui.clock.now = () => Date.parse('2026-01-02T00:00:00Z');
  const alert = { id: 'a', objectType: 'deployment', objectId: 'd', objectName: 'Web', certificateId: 'site',
    state: 'open', condition: 'approval_missing', openedAt: '2026-01-01T00:00:00Z' };
  const job = { id: 'j', subjectType: 'deployment', subjectId: 'd', kind: 'deploy', state: 'needs_attention', steps: [],
    approvalQuestion: { action: 'retry', jobId: 'j' } };
  const delivery = { id: 'd', mode: 'deploy', bindings: [], consumerId: 'web', certificateId: 'site' };
  const answers = { certificates: { certificates: [] }, consumers: { consumers: [] }, deployments: { deployments: [delivery] },
    job, hosts: { hosts: [] }, teamAccess: { teams: [] } };
  V.api.call = async (name) => answers[name];
  const check = async (allowed) => {
    const alerts = V.views.alerts.render({ alerts: [alert], certificates: [], jobs: [job], deployments: answers.deployments.deployments }).text;
    const detail = V.views.job.render(await V.views.job.load({ id: job.id })).text;
    assert.equal(alerts.includes('approve-alert-job'), allowed, 'alert retry');
    assert.equal(detail.includes('data-action="retry-job"'), allowed, 'job retry');
  };
  await check(true);
  delivery.bindings = [{ supersededBy: 'newer' }];
  await check(false);
  job.kind = 'rollback';
  await check(false);
  delivery.bindings = [];
  await check(true);
  answers.deployments.deployments = [];
  await check(false);
  answers.deployments.deployments = [delivery];
  job.kind = 'deploy';
  job.cause = { code: 'service_apply_unknown' };
  await check(false);
  job.cause = null;
  job.state = 'succeeded';
  await check(false);
});

test('retry describes the actual operation and target', () => {
  const V = consoleFor('admin', ['model', 'pieces', 'views-certs']);
  let result;
  V.pieces.confirmAction = (options) => { result = options; };
  for (const [kind, mode, action] of [['deploy', 'import', /import/i], ['rollback', '', /roll back|rollback/i], ['retire_import', '', /remov/i]]) {
    V.actions.run('retry-job', { dataset: { job: 'job-id', kind, mode, label: 'Site on Web' } });
    assert.match(result.body.text, action);
    assert.doesNotMatch(result.body.text, /Resumes the delivery/);
    assert.ok(JSON.stringify(result.subjects).includes('Site on Web'));
  }
});

test('delivery job recovery follows the original action, team and approval role', async () => {
  const page = async (role, mode, owner = 'team', kind = 'deploy', connections) => {
    const V = consoleFor(role, ['model', 'pieces', 'causes', 'causes/generic', 'views-teams', 'views-ops']);
    const answers = {
      certificates: { certificates: [{ id: 'site', ownerTeamId: owner }] },
      consumers: { consumers: [{ id: 'web', ownerTeamId: 'team', connection: 'Site', connectionProfileId: role === 'scoped' ? undefined : 'reg' }] },
      deployments: { deployments: [{ id: 'd', mode, bindings: [], consumerId: 'web', certificateId: 'site' }] },
      job: { id: 'j', subjectType: 'deployment', subjectId: 'd', kind, state: 'needs_attention', steps: [],
        approvalQuestion: { action: 'retry', jobId: 'j' } },
      hosts: { hosts: [] }, teamAccess: { teams: role === 'scoped' || connections ? [{ id: 'team', access: 'manage', connections }] : [] },
    };
    V.api.call = async (name) => answers[name];
    return V.views.job.render(await V.views.job.load({ id: 'j' })).text;
  };
  for (const role of ['operator', 'viewer']) {
    const mixed = (connections) => page(role, 'deploy', 'team', 'rollback', connections);
    assert.match(await mixed([{ id: 'other' }]), /disabled[^>]*data-action="retry-job"/);
    assert.doesNotMatch(await mixed([{ id: 'reg' }]), /disabled[^>]*data-action="retry-job"/);
  }
  const operator = await page('operator', 'import');
  assert.match(operator, /disabled[^>]*data-action="retry-job"/);
  assert.doesNotMatch(operator, /Approve and retry/);
  assert.match(await page('admin', 'deploy'), /Approve and retry/);
  assert.doesNotMatch(await page('scoped', 'deploy'), /disabled[^>]*data-action="retry-job"|Approve and retry/);
  assert.match(await page('scoped', 'deploy', 'other'), /disabled[^>]*data-action="retry-job"/);
  for (const [role, owner, allowed] of [['admin', 'team', true], ['operator', 'team', false], ['scoped', 'team', true], ['scoped', 'other', false]]) {
    const rollback = await page(role, 'deploy', owner, 'rollback');
    assert.match(rollback, /data-action="retry-job"/);
    assert.equal(/disabled[^>]*data-action="retry-job"/.test(rollback), !allowed, role + ' rollback on ' + owner);
  }
});

test('the host page says whether the computer allows AD CS requests, and a certificate names the agent that sent one', async () => {
  const V = consoleFor('viewer', ['model', 'pieces', 'views-hosts', 'views-adcs']);
  const page = (permission) => V.views.host.render({ host: { id: 'host', hostname: 'server.test', state: 'active', mode: 'deliver', adcs_permission: permission },
    alerts: [], connectionProfiles: [], consumers: [], services: [] }).text;
  assert.match(page('on'), /AD CS certificate requests[^]*Allowed on this computer/);
  assert.match(page('file'), /Limited by a local file[^]*adcs-operations\.json/);
  assert.match(page('off'), /Not allowed on this computer/);
  assert.match(page('invalid'), /Local file cannot be used/);
  assert.doesNotMatch(page(undefined), /AD CS certificate requests/);
  const { detail } = renewalConsole();
  assert.match(await detail({ latestIssueJob: renewalJob, adcsRequest: { jobId: 'order', state: 'pending', hostId: 'h2', hostName: 'two.example.test' } }),
    /Windows agent<\/dt><dd><a href="#hosts\/h2">two\.example\.test/);
});

test('a host distinguishes its local selection from the latest binding check and links to the stopped delivery', () => {
  const V = consoleFor('viewer', ['model', 'pieces', 'views-hosts']);
  const binding = { id: 'b', label: 'Site', certificateId: 'site', certificateName: 'Web', endpoints: [{ host: 'web.test', port: 444 }],
    deployment: { id: 'd', mode: 'deploy', state: 'failed', bindings: [{ bindingId: 'b' }], versionNumber: 3 } };
  const data = {
    host: { id: 'host', hostname: 'server.test', state: 'active', mode: 'inspect', connection_profile_id: 'p',
      observations: { bindings: [{ binding: 'test', result: { fingerprint: 'a'.repeat(64) } }] } },
    alerts: [], connectionProfiles: [{ id: 'p' }], consumers: [], services: [{ id: 'web', name: 'Web', bindings: [binding] }],
  };
  const page = V.views.host.render(data).text;
  for (const phrase of ['#consumers/web?binding=b', '#certificates/site', '#deployments/d', 'Failed', 'web.test:444', 'Reported selection'])
    assert.ok(page.includes(phrase), phrase);
  binding.endpoints = null;
  data.host.windows_payload_version = '1.1.29';
  assert.match(V.views.host.render(data).text, /1\.1\.29/);
  binding.id = 'new';
  const changed = V.views.host.render(data).text;
  assert.match(changed, /Not in latest delivery/);
  assert.doesNotMatch(changed, /#deployments\/d/);
});

test('new certificates keep the consumer, including through credential registration', async () => {
  const V = consoleFor('admin', ['model', 'pieces', 'views-certs', 'views-settings']);
  const consumer = { id: 'target', name: 'Site', connectionProfileId: 'reg' };
  const page = V.views['binding-new'].render({ consumer, certificates: [] }).text;
  assert.match(page, /#certificates\/new\?consumer=target/);
  const bind = '#consumers/target/bind?certificate=cert';
  const empty = { consumer: { ...consumer, adapterType: 'app' }, certificates: [],
    adapters: [{ type: 'app', binding_kinds: [{ kind: 'publication', params: ['application_id'] }] }] };
  const pairing = { kind: 'publication', place: 'publication?application_id=selected' };
  const create = (route) => V.views['binding-new'].render(empty, route).text;
  const nextURL = create(pairing).match(/href="(#certificates\/new[^"]+)"/)[1].replaceAll('&amp;', '&');
  const manualURL = create(pairing).match(/href="(#certificates\/manual\/new[^"]+)"/)[1].replaceAll('&amp;', '&');
  assert.equal(manualURL, nextURL.replace('/new?', '/manual/new?'));
  const route = Object.fromEntries(new URLSearchParams(nextURL.split('?')[1]));
  assert.deepEqual(route, { consumer: 'target', ...pairing });
  assert.equal(V.views['certificate-new'].destination({ id: 'cert' }, route), bind + '&' + new URLSearchParams(pairing));
  assert.doesNotMatch(create({ ...pairing, kind: 'other' }), /selected/);
  assert.doesNotMatch(create({ kind: 'other', place: 'other?application_id=selected' }), /selected/);
  assert.equal(V.views['certificate-new'].destination({ id: 'cert' }, { consumer: 'target' }), bind);
  assert.equal(V.views['certificate-new'].destination({ id: 'cert' }), '#certificates/cert');
  const next = V.views['consumer-new'].destination({ ...consumer, binding: '?certificate=cert', setupConnection: 'reg' });
  assert.equal(next, '#consumers/connections/reg?certificate=cert&consumer=target');
  const profile = { id: 'reg', adapter: 'app', status: 'ok', deviceIdentity: 'id' };
  const answers = { connectionProfiles: { connectionProfiles: [profile] },
    adapters: { adapters: [{ type: 'app', capabilities: {}, connection: { credential_kind: 'certificate_assertion' } }] },
    consumer };
  V.api.call = async (name) => answers[name];
  const load = () => V.views.connection.load({ id: 'reg', consumer: 'target', certificate: 'cert' });
  assert.equal((await load()).continueBinding, bind);
  profile.notContactedSinceRestore = true;
  assert.ok(!(await load()).continueBinding);
  profile.notContactedSinceRestore = false;
  consumer.connectionProfileId = 'different';
  assert.ok(!(await load()).continueBinding);
});

test('installer links come from the running release and are separate from one-time enrollment', () => {
  const admin = consoleFor('admin', ['views-hosts']);
  const list = { hosts: [], updates: {}, alerts: [], connectionProfiles: [] };
  assert.match(admin.views.hosts.render(list).text, /Download agent/);
  const viewer = consoleFor('viewer', ['views-hosts']);
  assert.doesNotMatch(viewer.views.hosts.render(list).text, /Download agent/);
  admin.handlers.get('agent-downloads')();
  assert.match(admin.modal, /no installed agent packages/);
  admin.current.data = { workerPort: '9443', packages: [
    { platform: 'windows-amd64', binary: 'vernimp-agent.exe', binary_sha256: 'a'.repeat(64), version: '1.2.3' },
    { platform: 'linux-arm64', binary: 'vernimp-agent-linux-arm64', binary_sha256: 'b'.repeat(64), version: '1.2.3' },
  ] };
  admin.handlers.get('agent-downloads')();
  for (const s of ['9443', '/agent-packages/windows-amd64', '/agent-packages/linux-arm64', 'Setup-Agent.ps1', '-HostName', '-UseWindowsDnsName', 'vernimp-agent enroll']) {
    assert.ok(admin.modal.includes(s), s);
  }
  admin.current.data.workerNames = ['worker.lab.test'];
  admin.handlers.get('agent-downloads')();
  assert.match(admin.modal, /https:\/\/worker\.lab\.test:9443/);
  assert.doesNotMatch(admin.modal, /id="enrollment-code"/);
  assert.match(admin.modal, /vernimp-agent-linux-arm64 install/);
  assert.match(admin.modal, /format=configured(?:&amp;|&)workerName=worker\.lab\.test/);
  assert.match(admin.modal, /install --setup \.\/vernimp-setup\.json/);
  assert.doesNotMatch(admin.modal, /--root(?:\s|=)|--server/);
  assert.match(admin.modal, /--silent --root-sha256 HEX/);
  assert.match(admin.modal, /enroll --adopt/);
  admin.current.data.packages[0].setup_sha256 = 'f'.repeat(64);
  admin.handlers.get('agent-downloads')();
  assert.match(admin.modal, /windows-amd64\?format=configured/);
  assert.match(admin.modal, /VERNIMP-Setup\.exe/);
  assert.doesNotMatch(admin.modal, /choose the root PEM/);
  delete admin.current.data.packages[0].setup_sha256;
  assert.doesNotMatch(admin.modal, /vernimp-agent-linux-amd64 install/);
  assert.doesNotMatch(admin.modal, /worker\.example\.test/);
  assert.match(admin.modal, /sudo vernimp-agent status/);
  assert.match(admin.modal, /pending/i);
  assert.match(admin.modal, /inspect mode/i);
  admin.app.internalCaFingerprint = 'c'.repeat(64);
  admin.current.data = { values: { hosts: { agent_packages: admin.current.data.packages, worker_port: '8443' } } };
  admin.handlers.get('agent-downloads')();
  assert.ok(admin.modal.includes('8443') && admin.modal.includes('Setup-Agent.ps1'));
  assert.ok(admin.modal.includes(admin.app.internalCaFingerprint));
  assert.doesNotMatch(admin.modal, /no installed agent packages/);
});

test('same-address profiles cannot substitute for a different connection', () => {
  const { model } = consoleFor('admin', ['model']);
  const profiles = ['a', 'b'].map((id) => ({ id, adapter: 'test', host: 'shared.example.test', port: 443 }));
  const c = { adapterType: 'test', connection: 'shared.example.test:443', connectionProfileId: 'b' };
  assert.equal(model.connectionFor(c, {}, profiles).id, 'b');
  assert.equal(model.connectionFor({ ...c, connectionProfileId: 'c' }, {}, profiles), undefined);
});

test('later observations override historical delivery success only for the affected binding', () => {
  const { model } = consoleFor('admin', ['model']);
  const good = { bindingId: 'a', checkedAt: '2026-01-02T00:00:00Z', fingerprintMatch: true, servedFingerprint: 'abc', nameMatch: true, chainResult: 'trusted' };
  const d = { state: 'succeeded', stage: 'verified', endpoints: [good, { ...good, bindingId: 'b', chainResult: 'untrusted' }] };
  assert.equal(model.deliveryLabel(d, { bindingId: 'a' })[1], 'Verified');
  assert.equal(model.deliveryLabel(d, { bindingId: 'b' })[1], 'Check the chain');
  d.endpoints[1].error = 'timeout';
  assert.equal(model.deliveryLabel(d, { bindingId: 'b' })[1], 'Live check failed');
  d.endpoints[1].fingerprintMatch = false;
  assert.equal(model.deliveryLabel(d, { bindingId: 'b' })[1], 'Serves a different certificate');
});

test('removal names one exact target, respects team access and warns about shared rollback', () => {
  const b = { id: 'active-slot', label: 'PEM files', versions: [], certificateId: 'test', certificateName: 'Test',
    params: { certificate_path: '/etc/server/certificate.pem', fullchain_path: '/etc/server/chain.pem', password_secret_id: 'hidden-ref' }, deployment: { state: 'pending', id: 'planned' } };
  for (const [role, teamManaged] of [['admin', false], ['viewer', false], ['scoped', true], ['scoped', false]]) {
    const V = consoleFor(role, ['model', 'pieces', 'views-certs']);
    const consumer = V.current.data = { id: 'site', name: 'Web', capabilities: [], bindings: [b, { ...b, id: 'other' }], teamManaged };
    let spec;
    V.pieces.confirmAction = s => { spec = s; };
    const screen = V.views.consumer.render(consumer).text;
    V.actions.run('remove-binding', { dataset: { consumer: 'site', binding: 'active-slot' } });
    assert.equal(screen.includes('data-action="remove-binding"'), role === 'admin' || teamManaged);
    assert.equal(!!spec, role === 'admin' || teamManaged);
    if (!spec) continue;
    assert.match(spec.body.text, /active-slot/);
    assert.match(spec.body.text, /chain.pem/);
    assert.match(spec.body.text, /certificate.pem/);
    assert.doesNotMatch(screen, /hidden-ref/);
    assert.match(spec.body.text, /prevent rollback/);
    assert.doesNotMatch(spec.body.text, /hidden-ref/);
    assert.deepEqual(JSON.parse(JSON.stringify(spec.request())), ['removeBinding', { params: { id: 'site', bindingId: 'active-slot' } }]);
  }
});

test('agent platform filtering leaves ordinary adapters and unreported hosts unchanged', () => {
  const { model } = consoleFor('admin', ['model']);
  const kinds = [{ kind: 'one', agent_platform: 'windows' }, { kind: 'two', agent_platform: 'linux' }, { kind: 'any' }];
  const filter = agentPlatform => model.bindingKinds({ agentPlatform }, { binding_kinds: kinds }).map(k => k.kind);
  assert.deepEqual(filter('windows'), ['one', 'any']);
  assert.deepEqual(filter('linux'), ['two', 'any']);
  assert.deepEqual(filter(undefined), ['one', 'two', 'any']);
});

test('a newly added binding cannot inherit a different binding’s verified delivery', () => {
  const V = consoleFor('viewer', ['model', 'pieces', 'views-certs', 'views-ops']);
  V.ui.clock.now = () => Date.parse('2026-01-02T00:00:00Z');
  V.connections = { identitySummary: () => '' };
  V.monitor = { versionTrust: () => '' };
  V.approvals = { certificatePanel: () => '' };
  V.templates = { certificateTemplateDetail: () => '' };
  const versions = [{ number: 1, notAfter: '2026-03-01T00:00:00Z', fingerprint: 'abc' }];
  const place = { bindingId: 'old', state: 'verified', verifiable: true };
  const delivery = { id: 'delivery', mode: 'deploy', state: 'succeeded', stage: 'verified', versionNumber: 1,
    versionFingerprint: 'abc', bindings: [place], endpoints: [] };
  const binding = { id: 'new', label: 'New service', certificateId: 'cert', versions, deployment: delivery, rollback: { allowed: true },
    endpoints: [{ bindingId: 'new', host: 'new.example.test', port: 443, checkedAt: null }] };
  const consumer = { id: 'web', name: 'Web', capabilities: [], bindings: [binding] };
  const next = V.model.nextStep(binding);
  const certificate = { names: [], dnsProfiles: [], actions: {}, currentVersion: 1, versions, state: 'valid',
    rows: [{ binding, consumer, next }] };
  for (const screen of [V.views.consumer.render(consumer), V.views.certificate.render(certificate)]) {
    assert.match(screen.text, /Not in latest delivery/);
    assert.doesNotMatch(screen.text, />Verified<|All good\.|version 1 on the system|The newest version is delivered|Delivery stages of version/);
  }
  assert.equal(next.kind, 'deliver');
  assert.equal(next.version, 1);
  assert.match(V.views.consumer.render(consumer).text, /Choose a binding included in that delivery/);
  for (const state of ['failed', 'needs_attention', 'rolled_back', 'running']) {
    const other = { ...binding, deployment: { ...delivery, state } };
    assert.equal(V.model.nextStep(other).kind, state === 'running' ? 'wait' : 'deliver');
    const page = V.views.consumer.render({ ...consumer, bindings: [other] }).text;
    assert.doesNotMatch(page, /Retry delivery|Rolled back|Delivery stages of version/);
    assert.match(page, /Not in latest delivery/);
  }
  const collapsed = V.views.consumer.render({ ...consumer, bindings: [binding, { ...binding, id: 'two' }, { ...binding, id: 'three' }] });
  assert.doesNotMatch(collapsed.text, />Verified<|Check live/);
  const seen = { ...binding.endpoints[0], bindingId: 'old', checkedAt: '2026-01-01T00:00:00Z',
    servedFingerprint: 'abc', fingerprintMatch: true, nameMatch: true, chainResult: 'trusted' };
  const original = { ...binding, id: 'old', deployment: { ...delivery, endpoints: [seen] }, endpoints: [seen] };
  assert.match(V.views.consumer.render({ ...consumer, bindings: [original] }).text, />Verified</);
  assert.equal(V.model.nextStep(original).kind, 'none');
  const matching = { ...certificate, rows: [{ binding: original, consumer, next: V.model.nextStep(original) }] };
  const page = () => V.views.certificate.render(matching).text;
  assert.match(page(), /1 of 1 verified on the current version/);
  assert.doesNotMatch(page(), /data-action="redeploy"/);
  V.app.session.user.role = 'admin';
  assert.match(page(), /data-action="redeploy"[^>]*data-consumer="web"[^>]*data-binding="old"/);
  original.unresolvedImport = true;
  assert.doesNotMatch(page(), /data-action="redeploy"/);
  original.unresolvedImport = false;
  const aggregate = { ...original.deployment, bindings: [place, { ...place, bindingId: 'other' }],
    endpoints: [seen, { ...seen, bindingId: 'other' }] };
  assert.match(V.views.deployments.render({ deployments: [aggregate] }).text, />Verified</);
});

test('an unplanned delivery still waits and an import still offers delivery', () => {
  const V = consoleFor('viewer', ['model', 'pieces', 'views-certs']);
  for (const [mode, state, action, label] of [
    ['deploy', 'pending', 'wait', 'In progress'], ['import', 'succeeded', 'deliver', 'Imported, not selected'],
  ]) {
    const deployment = { mode, state, stage: mode === 'import' ? 'imported' : 'issued', bindings: [], versionNumber: 1 };
    const binding = { id: 'site', versions: [{ number: 1 }], deployment, endpoints: [] };
    assert.equal(V.model.nextStep(binding).kind, action);
    const screen = V.views.consumer.render({ bindings: [binding], capabilities: [] });
    assert.ok(screen.text.includes(label));
  }
});

test('an expired Microsoft sign-in certificate points to the right recovery step', () => {
  const V = consoleFor('admin', ['views-signin']);
  V.ui.clock.now = () => Date.parse(expires);
  const c = { tenantId: 'tenant', clientId: 'app', redirectUri: 'https://console.example.test/auth/callback',
    redirectUriHostAllowed: true, canActivate: false, certificate: { notAfter: expires } };
  const page = (config) => V.views['settings-signin'].render(config).text;
  assert.match(page(c), /Prepare a replacement/);
  const expired = page({ ...c, active: true, prepared: { notAfter: expires } });
  assert.match(expired, /Discard the expired/);
  assert.match(expired, /disabled[^>]*data-action="signin-test"/);
  assert.match(expired, /disabled[^>]*data-action="signin-activate"/);
  assert.doesNotMatch(expired, /Test the sign-in first/);
  const ready = page({ ...c, prepared: { notAfter: '2026-03-25T11:00:00Z' } });
  assert.doesNotMatch(ready, /disabled[^>]*data-action="signin-test"/);
});

test('DNS tests distinguish visibility, changed credentials and confirmed cleanup', () => {
  const V = consoleFor('admin', ['model', 'views-settings']);
  V.actions.context = () => null;
  V.approvals = { perform: (opts) => opts };
  const dialog = V.handlers.get('test-dns')({ dataset: { zones: 'example.test', name: 'Lab' } });
  const result = (ok, ...steps) => dialog.showResult({ zone: 'example.test', record: '_acme-challenge.example.test', ok, steps }).text;
  const seen = { name: 'look for record', ok: true, detail: 'every name server serves it' };
  const removed = { name: 'remove record', ok: true, detail: 'the test record was removed' };
  assert.match(result(true, seen, removed), /Test passed/);
  assert.match(result(true, { ...seen, ok: false }, removed), /Not observed during test/);
  assert.match(result(true, { ...seen, detail: 'not checked: no resolver' }, removed), /Visibility unchecked/);
  assert.match(result(true, seen, { ...removed, detail: 'not removed: retained' }), /Record retained/);
  assert.match(result(false, { ...removed, ok: false }, { name: 'check credential', ok: false, detail: 'Test again.' }), /Cleanup incomplete.*Credential changed/);
  assert.match(result(false, removed, { name: 'check credential', ok: false, detail: 'Test again.' }), /Credential changed/);
  assert.doesNotMatch(result(false, removed, { name: 'record result', ok: false, detail: 'Save failed' }), /Test passed/);
});

test('the current hostname is a suggestion and the configured callback remains visible', () => {
  const V = consoleFor('admin', ['views-signin']);
  const c = { redirectUri: 'https://192.0.2.1/auth/callback', redirectUriIsIpAddress: true, redirectUriHostAllowed: true };
  const screen = V.views['settings-signin'].render(c, { embedded: true }).text;
  assert.ok(screen.includes(c.redirectUri));
  assert.ok(screen.includes('https://console.example.test/auth/callback'));
  assert.match(screen, /public_url/);
  assert.match(screen, /allowed_hosts/);
  assert.match(screen, /Choose a protocol/);
  const oidc = V.views['settings-signin'].render({ ...c, protocol: 'oidc', tenantId: 'tenant', clientId: 'app' }, { embedded: true }).text;
  assert.match(oidc, /openid/);
  assert.match(oidc, /profile/);
  assert.match(oidc, /Microsoft Graph/);
  assert.match(oidc, /single tenant/i);
  assert.match(screen, /Copy redirect URI/);
  const mismatch = { ...c, tenantId: 'tenant', clientId: 'app', prepared: {}, canActivate: true };
  const wrongOrigin = V.views['settings-signin'].render(mismatch).text;
  assert.match(wrongOrigin, /disabled[^>]*data-action="signin-test"/);
  assert.match(wrongOrigin, /disabled[^>]*data-action="signin-activate"/);
  assert.match(wrongOrigin, /Open the registered address/);
  const ready = V.views['settings-signin'].render({ ...mismatch, redirectUri: 'https://console.example.test/auth/callback', redirectUriIsIpAddress: false }).text;
  assert.doesNotMatch(ready, /disabled[^>]*data-action="signin-(test|activate)"/);
  assert.match(ready, /Review the test result/);
  assert.match(screen, /Application Proxy.*separate registration.*href="#consumers\/connections"/);
  assert.doesNotMatch(V.views['settings-signin'].render({ ...c, redirectUri: 'https://console.example.test/auth/callback', redirectUriIsIpAddress: false }, { embedded: true }).text, /signin-other-address/);
});

test('a certificate loads only its destinations without requesting individual consumers', async () => {
  const V = consoleFor('viewer', ['model', 'views-teams', 'views-certs']);
  const calls = [];
  const consumer = {
    id: 'target', adapterType: 'test', name: 'Destination',
    bindings: [{ id: 'binding', certificateId: 'cert', versions: [], deployment: null }],
  };
  V.teamAccess = async () => ({ teams: [] });
  const answers = {
    certificateWithDestinations: { id: 'cert', destinations: [consumer], dnsProfiles: [] },
    jobs: { jobs: [] }, approvals: { approvals: [] }, caProfiles: { caProfiles: [] },
    adapters: { adapters: [{ type: 'test', capabilities: {} }] }, connectionProfiles: { connectionProfiles: [] },
  };
  V.api.call = async (name, { params }) => {
    calls.push(name);
    if (name === 'certificateWithDestinations') assert.equal(params.id, 'cert');
    assert.ok(Object.hasOwn(answers, name), 'unexpected read ' + name);
    return answers[name];
  };
  const page = await V.views.certificate.load({ id: 'cert' });
  assert.equal(page.rows.length, 1);
  assert.equal(page.rows[0].binding.id, 'binding');
  assert.equal(page.rows[0].consumer.id, 'target');
  assert.equal(calls.filter((name) => name === 'certificateWithDestinations').length, 1);
  answers.certificateWithDestinations.destinations = [];
  calls.length = 0;
  assert.equal((await V.views.certificate.load({ id: 'cert' })).rows.length, 0);
  assert.equal(calls.includes('connectionProfiles'), false);
});

test('endpoint comparison labels the three exact leaves and keeps the host nickname separate from the TLS name', () => {
  const V = consoleFor('viewer', ['model', 'pieces']);
  const [a, b, c] = ['a', 'b', 'c'].map(x => x.repeat(64));
  const d = { versionFingerprint: a, versionNumber: 3, certificateName: 'Expected gateway' };
  const versions = [{ fingerprint: a, number: 3, leafNames: { commonName: 'new.example.test', dnsNames: ['www.example.test'] } },
    { fingerprint: b, number: 2, leafNames: { commonName: 'old.example.test' } }];
  const worker = { observations: { inventory: { result: { certificates: [
    { fingerprint: b.toUpperCase(), details: { friendly_name: 'Local listener', common_name: 'old.example.test' } },
    { fingerprint: a, details: { friendly_name: 'New listener' } }] } } } };
  const ep = { host: 'www.example.test', port: 443, configuredFingerprint: b, servedFingerprint: c, checkedAt: '2026-01-01T10:00:00Z',
    servedNames: { commonName: 'other.example.test', dnsNames: ['other.example.test', '<script>'] }, fingerprintMatch: false };
  const render = e => V.pieces.endpointBlock(e, d, versions, worker).text;
  const sections = render(ep).split(/Intended|Configured on the system|Served on the wire/);
  assert.match(sections[1], /New listener[\s\S]*new\.example[\s\S]*www\.example/);
  assert.match(sections[2], /Local listener[\s\S]*old\.example/);
  assert.match(sections[3], /other\.example[\s\S]*Does not serve version 3/);
  assert.doesNotMatch(sections[3], /Local listener|New listener|Expected gateway|<script>/);
  const same = render({ ...ep, configuredFingerprint: a, servedFingerprint: a, servedNames: null, fingerprintMatch: true });
  assert.match(same, /status-chip success">Serves version 3/);
  assert.equal(same.split('New listener').length - 1, 3);
  assert.equal(same.split('new.example.test').length - 1, 3);
  assert.match(render({ ...ep, servedNames: undefined }), /Name not recorded/);
  assert.doesNotMatch(render({ ...ep, servedFingerprint: null }), /other\.example/);
});

test('an unreachable listener is distinct from a measured mismatch in delivery history', () => {
  const V = consoleFor('viewer', ['model', 'pieces', 'views-ops']);
  V.ui.clock.now = () => Date.parse('2026-01-02T00:00:00Z');
  V.causes = { wants: () => '' };
  const entry = { host: 'web.example.test', port: 443, checkedAt: '2026-01-01T22:00:00Z',
    fingerprintMatch: false, nameMatch: false, chainResult: 'unreachable', servedFingerprint: '' };
  const render = (observation) => V.views.deployment.render({
    id: 'check', state: 'succeeded', mode: 'deploy', stage: 'verified', versionNumber: 1,
    bindings: [], endpoints: [], observations: [observation],
  }).text.split('Every check made').at(-1);
  const timeout = render(entry);
  assert.match(timeout, /Not observed/);
  assert.equal((timeout.match(/Not checked/g) || []).length, 2);
  assert.doesNotMatch(timeout, /Differs|Does not cover the name/);
  assert.doesNotMatch(timeout, /Leaf expires/);
  const served = { ...entry, servedFingerprint: 'ab'.repeat(32), chainResult: 'trusted', servedNotAfter: '2026-01-12T11:00:00Z' };
  const mismatch = render(served);
  assert.match(mismatch, /Leaf expires/);
  assert.match(V.pieces.endpointBlock(served, { bindings: [] }, []).text, /Leaf expires/);
  assert.doesNotMatch(render({ ...served, servedNotAfter: undefined }), /Leaf expires/);
  assert.doesNotMatch(render({ ...served, servedFingerprint: null }), /Leaf expires/);
  assert.match(mismatch, /Differs/);
  assert.match(mismatch, /Does not cover the name/);
});
