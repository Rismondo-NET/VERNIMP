// The decision to deliver is asked once, and what still waits says for what and has the button for it.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const NOW = '2026-12-23T10:00:00Z';
const dir = new URL('../../static/', import.meta.url);
const plain = (value) => JSON.parse(JSON.stringify(value));

function consoleFor(scripts) {
  const body = { innerHTML: '', firstElementChild: {}, closest: () => ({ open: true }), querySelector: () => ({}), append() {} };
  const V = {
    views: {}, current: { data: {} }, api: { isSample: () => false, keyed: () => ({}), on() {} }, actions: { register() {} }, body,
    app: { session: { user: { role: 'admin', source: 'local' } }, reload() {} }, settingsTitle: () => '', confirm: { note: () => '', microsoft: () => false, recent: () => null, passwordName: () => 'Password' },
  };
  const document = { querySelector: () => null, querySelectorAll: () => [], createElement: () => ({ setAttribute() {}, append() {} }), addEventListener() {} };
  const ctx = vm.createContext({ window: { Vernimp: V, addEventListener() {}, matchMedia: () => ({ addEventListener() {} }) }, location: { origin: 'https://console.example.test', hash: '' }, URL, URLSearchParams, Intl, document,
    localStorage: { getItem: () => null, setItem() {} } });
  for (const script of ['ui', 'tables', 'model', 'pieces', 'parts', 'causes', ...readdirSync(new URL('causes/', dir)).map((f) => 'causes/' + f.slice(0, -3)), ...scripts]) {
    vm.runInContext(readFileSync(new URL(script + '.js', dir), 'utf8').replace('async function enter(session)', 'V.parseRoute = parseRoute; async function enter(session)'), ctx);
    if (script === 'ui') V.ui.openModal = (markup) => { body.innerHTML = markup.text; return body; };
  }
  V.ui.clock.now = () => Date.parse(NOW);
  V.api.ApiError = class extends Error { constructor(message, more) { super(message); Object.assign(this, more); } };
  return V;
}

// Everything the server can answer for a requested first delivery (lifecycle.FirstDeliveryStep), and what the page offers.
const REASONS = [
  ['first_delivery_approval', 'approve', 'secure'],
  ['first_delivery_not_ordered', 'order', 'link'],
  ['setup_delivery_paused', 'resume', 'link'],
  ['discovery_import_restricted', 'order', 'link'],
  ['host_inspect_only', 'deliver', 'deliver'],
  ['binding_prior_upload_unresolved', 'deliver', 'deliver'],
  ['setup_delivery_not_started', 'deliver', 'deliver'],
  ['first_delivery_held', '', 'link'],
  ['service_apply_blocked', '', 'link'],
];

test('no first delivery waits without a time, a button or a link to where it is solved', () => {
  const server = readFileSync(new URL('../../../internal/lifecycle/first_delivery.go', import.meta.url), 'utf8');
  const causes = new URL('../../../internal/cause/', import.meta.url);
  const codes = readdirSync(causes).filter((f) => f.endsWith('.go')).map((f) => readFileSync(new URL(f, causes), 'utf8')).join('\n');
  const named = new Set([...server.matchAll(/st\.person\("\w*", causes\.(\w+)/g)].map((m) => codes.match(new RegExp(`\\b${m[1]}\\s+(?:Code\\s+)?= *"([a-z_]+)"`))?.[1]));
  for (const code of named) assert.ok(REASONS.some(([c]) => c === code), `${code} is not in this table`);
  const { model } = consoleFor([]);
  const evidence = { consumerId: 'cns_1', certificateId: 'crt_1', connectionProfileId: 'con_1', jobId: 'job_1' };
  const next = (waiting, consumer = {}) => plain(model.nextStep({ id: 'b', kind: 'site', params: {}, endpoints: [], firstDelivery: 'automatic', waiting, versions: [{ number: 3 }] },
    { id: 'cns_1', connectionProfileId: 'con_1', manifest: { capabilities: {} }, ...consumer }));
  for (const [code, action, want] of REASONS) {
    const message = `Sentence of the server for ${code}.`;
    const step = next({ key: 'place', state: 'person', action, problem: { code, message, evidence } });
    assert.ok(step.note.startsWith(message), `${code}: ${step.note}`);
    if (want === 'link') assert.ok(step.href && step.label, `${code} has nowhere to go: ${JSON.stringify(step)}`);
    else assert.deepEqual([step.kind, step.primary], [want, true], code);
    assert.doesNotMatch(step.note, /scheduler|\b(?:crt|cns|con|job)_/, code);
  }
  assert.match(next({ state: 'waiting', opensAt: '2026-12-24T01:00:00Z' }).note, /delivery window, which opens .*24/);
  assert.match(next({ state: 'waiting' }).note, /starts by itself/);
});

const row = (id, name) => ({ id, consumerId: 'c_' + id, consumerName: name, kind: 'site', params: {}, endpoints: [] });
async function standing({ bindings, previous = null, gap = '' }) {
  const V = consoleFor(['confirm', 'approvals']);
  let form;
  const answers = {
    certificate: { id: 'crt_1', name: 'Shop', approvalGap: gap }, session: { user: { source: 'local' } }, adapters: { adapters: [] },
    approvalPreview: { certificateName: 'Shop', certificateNames: ['shop.example.test'], bindings, previous, actions: ['issue', 'renew', 'deliver'], scopeHash: 'h', objects: [], reached: [] },
  };
  V.api.call = async (name) => answers[name] ?? {};
  const mounted = new Error('mounted');
  V.forms = { mount: (_, spec) => { form = spec; throw mounted; }, CANCELLED: {} };
  await V.approvals.standingDialog('crt_1').catch((e) => { if (e !== mounted) throw e; });
  const field = (name) => plain(form.fields.find((f) => f.name === name));
  return { V, form, title: V.body.innerHTML.match(/<h2[^>]*>([^<]+)/)[1], chosen: field('bindingIds').value, actions: field('actions').value, offered: field('actions').options.map((o) => o.value) };
}

test('an approval of delivery starts with every place, and is never saved without one', async () => {
  const bindings = [row('b1', 'Portal'), row('b2', 'Branch')];
  let d = await standing({ bindings });
  assert.deepEqual([d.chosen, d.actions], [['b1', 'b2'], ['issue', 'renew', 'deliver']]);
  await assert.rejects(d.form.onSubmit({ actions: ['renew', 'deliver'], bindingIds: [] }, { keyFor: () => '' }), /Choose at least one destination, or clear “/);

  // The case of 0.1.42: a place was added after the approval, and the dialog opened with it not chosen.
  d = await standing({ bindings, gap: 'deliver', previous: { bindingIds: ['b1'], actions: ['issue', 'renew', 'deliver'] } });
  assert.deepEqual([d.title, d.form.submit, d.chosen], ['Approve delivery of Shop', 'Approve delivery', ['b1', 'b2']]);

  // Any other edit does not widen what was approved.
  d = await standing({ bindings, previous: { bindingIds: ['b1'], actions: ['renew', 'deliver'] } });
  assert.deepEqual([d.title, d.chosen], ['Approve renewal of Shop', ['b1']]);

  d = await standing({ bindings: [] });
  assert.deepEqual([d.offered, d.actions], [['issue', 'renew'], ['issue', 'renew']], 'delivery is not offered without a place');
  // An approval of 0.1.42 that said "deliver" for no place keeps only what it can do.
  d = await standing({ bindings: [], previous: { bindingIds: [], actions: ['issue', 'renew', 'deliver'] } });
  assert.deepEqual(d.actions, ['issue', 'renew']);
});

test('the standing approval names the effect once next to the affected destinations', async () => {
  const deliveryNotice = 'Exchange may use this certificate after each renewal. <label>';
  const bindings = ['iis', 'rdp'].map((id) => ({ ...row(id, 'Web'), consumerId: 'web', deliveryNotice }));
  const { form } = await standing({ bindings: [...bindings, row('b3', 'Other')] });
  const [web, other] = form.fields.find((f) => f.name === 'bindingIds').groupChoices(['A', 'B', 'C']);
  assert.equal(web.text.match(/Exchange may use/g)?.length, 1);
  assert.match(web.text, /class="notice[^"]*"[^>]*>Exchange may use this certificate after each renewal\. &lt;label&gt;/);
  assert.doesNotMatch(other.text, /Exchange/);
});

test('who approved renewal alone keeps that until a delivery is what it is about', async () => {
  const previous = { bindingIds: [], actions: ['issue', 'renew'] };
  let d = await standing({ bindings: [row('b1', 'Portal')], previous });
  assert.deepEqual([d.chosen, d.actions], [[], ['issue', 'renew']]);
  d = await standing({ bindings: [row('b1', 'Portal')], previous, gap: 'deliver' });
  assert.deepEqual([d.chosen, d.actions], [['b1'], ['issue', 'renew', 'deliver']]);
});

test('the overview gives a first delivery that waits the button for its place, and other approvals theirs', () => {
  const V = consoleFor(['approvals', 'views-teams', 'views-settings', 'views-certs', 'views-replacements', 'views-ops', 'views-overview']);
  V.secure = { href: () => '#secure' };
  const page = (evidence, approvalNeededBy = null) => {
    const certificate = { id: 'crt_1', name: 'Shop', endsAt: '2027-03-01T00:00:00Z' };
    const cause = { code: 'approval_missing', severity: 'warning', summary: 'Shop waits for its first delivery to Portal.', evidence: { consumerId: 'cns_1', certificateId: 'crt_1', action: 'deliver', ...evidence } };
    return V.views.overview.render({ certificates: [{ ...certificate, approvalNeededBy, currentVersion: 1, notAfter: certificate.endsAt, systems: [], status: { level: 'yellow', code: 'attention' }, next: { kind: 'approve', at: null } }],
      incidents: [{ id: 'certificate:crt_1:approval', level: 'yellow', title: 'Approval missing', summary: cause.summary, cause, nextStep: '', page: 'certificates/crt_1', pageName: 'certificate',
        object: { type: 'certificate', id: 'crt_1', name: 'Shop' }, certificates: [certificate], systems: [{ id: 's', name: 'Portal' }], firstEnd: certificate.endsAt, since: null, nextAttemptAt: null, jobs: [], alerts: [] }],
      alerts: [], approvals: [], jobs: [], deployments: [], connectionProfiles: [], consumers: [], caProfiles: [], dnsProfiles: [], hosts: [], count: 1, silent: [] }).text;
  };
  const buttons = (text) => [...text.matchAll(/<button[^>]*data-action="(secure-place|standing-approval)"[^>]*>([^<]+)/g)].map((m) => [m[1], m[2]]);
  assert.deepEqual(buttons(page({ first: true })), [['secure-place', 'Approve the first delivery…']]);
  assert.match(page({ first: true }), /data-action="secure-place"[^>]*data-consumer="cns_1"[^>]*data-certificate="crt_1"|data-consumer="cns_1"[^>]*data-certificate="crt_1"[^>]*data-action="secure-place"/);
  assert.deepEqual(buttons(page({}, NOW)), [['standing-approval', 'Approve delivery…']]);
});

test('every address that added a place leads into "Add a certificate" with what it knew', () => {
  const V = consoleFor(['discovery-takeover', 'views-discovery', 'secure-model', 'views-secure', 'app']);
  V.app.session = { user: { role: 'admin' } };
  const to = (hash) => V.parseRoute(hash).redirect || '';
  assert.equal(to('#consumers?certificate=crt_1'), '#secure?certificate=crt_1');
  assert.equal(to('#consumers/new'), '#secure');
  assert.equal(to('#consumers/new?certificate=crt_1'), '#secure?certificate=crt_1');
  assert.match(to('#consumers/new?connection=con_1&place=console&certificate=crt_1'), /^#secure\/system\/con_1\?(?=.*place=console)(?=.*certificate=crt_1)/);
  assert.equal(V.parseRoute('#consumers/cns_1/bind?certificate=crt_1').params.guided, true);
  // Only what already names its place and its certificate elsewhere opens the form of a binding.
  assert.match(to('#consumers/new?hand=1&connection=con_1'), /^#secure\/system\/con_1/);
  assert.equal(V.parseRoute('#consumers/cns_1/bind?hand=1').params.guided, true);
  for (const more of ['request=r', 'sighting=s', 'name=console.example.test']) assert.equal(V.parseRoute('#consumers/cns_1/bind?' + more).params.guided, false, more);
});

test('a delivery that stopped for the agreement has a button to it, and never a retry', () => {
  const V = consoleFor([]);
  const stopped = (evidence) => ({ id: 'b', kind: 'site', params: {}, endpoints: [], versions: [{ number: 3 }], deployment: { id: 'd', jobId: 'j', state: 'needs_attention', mode: 'deploy', versionNumber: 3, bindings: [],
    failure: { code: 'lossy_rollback_acknowledgement_required', summary: 'Nobody agreed.', evidence } } });
  const evidence = { binding: 'b', consumerId: 'cns_1' };
  const next = V.model.nextStep(stopped(evidence), null);
  assert.deepEqual([next.kind, next.label, next.version], ['deliver', 'Review and deliver…', 3]);
  // On its own page the block of the cause has the button, once.
  assert.deepEqual(plain(V.model.nextStep(stopped(evidence), null, { causeShown: true })), { kind: 'recover', note: '' });
  assert.equal(V.model.nextStep(stopped({ binding: 'b' }), null, { causeShown: true }).kind, 'deliver');
  const block = V.causes.block(stopped(evidence).deployment.failure, { retry: 'RETRY' }).text;
  assert.match(block, /data-action="deliver"/);
  assert.match(block, /data-consumer="cns_1"[^>]*data-binding="b"|data-binding="b"[^>]*data-consumer="cns_1"/);
  assert.doesNotMatch(block, /RETRY/);
});

test('the certificate page leads a first delivery that waits to the review, like every other page', async () => {
  const V = consoleFor(['approvals', 'views-certs']);
  const binding = { id: 'b', kind: 'site', certificateId: 'crt_1', params: {}, endpoints: [], versions: [{ number: 1 }], firstDelivery: 'automatic',
    waiting: { state: 'person', action: 'approve', problem: { code: 'first_delivery_approval', message: 'It waits for an approval.' } } };
  const certificate = { id: 'crt_1', name: 'Shop', source: 'csr', dnsProfiles: [{}], versions: [{ number: 1 }], destinations: [{ id: 'cns_1', name: 'Portal', adapterType: 'site', connectionProfileId: 'con_1', bindings: [binding] }] };
  V.ui.role = () => 'scoped';
  V.teamAccess = async () => ({ teams: [] });
  V.teamCanManage = V.teamCanManageConsumer = () => false;
  V.approvals.loadPeople = async () => null;
  const answers = { certificateWithDestinations: certificate, approvals: { approvals: [] }, adapters: { adapters: [{ type: 'site', capabilities: {} }] }, dnsPlan: {} };
  V.api.call = async (name) => answers[name] ?? {};
  const { rows } = await V.views.certificate.load({ id: 'crt_1' });
  assert.deepEqual(plain(rows.map((r) => [r.next.kind, r.next.label])), [['secure', 'Approve the first delivery…']]);
});
