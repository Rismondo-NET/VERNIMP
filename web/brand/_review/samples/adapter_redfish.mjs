import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = (name) => readFileSync(new URL(`../../../static/${name}`, import.meta.url), 'utf8');
const html = (strings, ...values) => strings.reduce((result, part, index) => result + part + (values[index] ?? ''), '');

export async function checkBindingOptions(adapters) {
  for (const [type, field, option, preferred, alternate, params] of [
    ['redfish', 'choice-option-profile', 'option.profile', 'dmtf', 'dmtf-reset', { 'param.manager': 'BMC' }],
    ['azure-key-vault', 'choice-option-pfx_encryption', 'option.pfx_encryption', 'modern', 'compatible', { 'param.certificate_name': 'review-leaf' }],
  ]) {
    const adapter = adapters.find((item) => item.type === type);
    const binding = adapter?.binding_kinds?.[0];
    assert.ok(binding, `${type} binding in manifest`);
    const formElement = { querySelector: () => null, querySelectorAll: () => [], addEventListener() {} };
    const host = { querySelector: () => formElement };
    let markup;
    let form;
    const V = {
      ui: {
        html,
        put: (_, rendered) => { markup = rendered; },
        ENVIRONMENTS: { lab: 'Lab' },
        may: (level) => level === 'manage',
      },
      api: {
        keyed: () => () => 'review',
        async call(name) {
          assert.equal(name, 'approvals');
          return { approvals: [] };
        },
      },
      actions: { register() {} },
      approvals: {
        standingOf(approvals, certificateId) {
          assert.deepEqual(approvals, []);
          assert.equal(certificateId, 'leaf');
          return [];
        },
        perform: ({ request }) => request(),
      },
    };
    const context = vm.createContext({ window: { Vernimp: V }, URLSearchParams });
    vm.runInContext(source('picker.js'), context);
    vm.runInContext(source('forms.js'), context);
    vm.runInContext(source('model.js'), context);
    vm.runInContext(source('views-certs.js'), context);
    const renderForm = V.forms.mount;
    V.forms.mount = (root, spec) => {
      form = spec;
      return renderForm(root, spec);
    };
    const consumer = { id: 'target', name: 'Target', adapterType: type, environment: 'lab' };
    const certificates = [{ id: 'leaf', name: 'Leaf', environment: 'lab' }];
    // Neither target has a Linux service panel. Its empty state must not overwrite the captured form.
    const root = { querySelector: (selector) => selector === '#form-host' ? host : null };
    V.views['binding-new'].bind(root, { consumer, certificates, adapters }, { place: '' });
    const choice = markup.match(new RegExp(`<select id="binding-form-${field}"[^>]*>([\\s\\S]*?)</select>`));
    assert.ok(choice, `${type} choice renders as a select`);
    assert.match(choice[1], new RegExp(`<option value="${preferred}" selected`), `${type} renders its declared default`);
    assert.match(choice[1], new RegExp(`<option value="${alternate}"`), `${type} offers an alternate choice`);
    const [call, { body }] = await form.onSubmit(
      { certificateId: 'leaf', kind: binding.kind, ...params, [field]: alternate }, { keyFor: V.api.keyed() },
    );
    assert.equal(call, 'createBinding');
    assert.equal(body.params[option], alternate, `${type} stores the selected value under the manifest parameter name`);
  }
}

export function checkServiceApplyOptions() {
  const handlers = new Map();
  const V = {
    parts: { toned: () => '', state: () => '', moment: () => '', next: () => '', fold: () => '' }, api: { keyed: () => () => 'review' },
    ui: {
      html, button: (label, { data }) => `<button data-decision="${data.decision}">${label}</button>`,
      may: () => true, roleReason: () => '', when: () => '', facts: () => '', chip: () => '',
      title: (label, _, action) => label + (action || ''), panel: (_, body) => body, empty: () => '',
      durationWords: (text) => text, localTimes: (text) => text,
      clock: { now: () => Date.parse('2026-01-02T03:04:05Z') },
      $: (selector, root) => root.querySelector(selector),
    },
    actions: { register: (name, handler) => handlers.set(name, handler) },
    pieces: { storePlace: () => false, placeParams: () => ({}), serviceOf: () => ({}), confirmAction: (dialog) => dialog, deliveryChip: () => '', deliveryBody: () => '', deliveryAccess: () => ({ allowed: true }) },
  };
  const context = vm.createContext({ window: { Vernimp: V } });
  for (const script of ['causes.js', 'causes/binding.js', 'model.js', 'views-ops.js']) {
    vm.runInContext(source(script), context);
  }
  const job = {
    id: 'apply-job', kind: 'deploy', state: 'needs_attention', steps: [], names: new Map(),
    cause: { code: 'service_apply_unknown', evidence: { applyIntent: 'apply-intent' } },
  };
  const restart = V.views.job.render(job);
  assert.match(restart, /Confirm the service was restarted/);
  assert.match(restart, /Restart again/);
  assert.match(restart, /authorize another restart/);
  assert.doesNotMatch(restart, /Check again/);
  assert.doesNotMatch(restart, /Stop waiting/);
  job.cause.evidence.observeOnly = true;
  job.cause.evidence.observeNote = 'Some controllers only switch after a manual BMC reset.';
  const observe = V.views.job.render(job);
  assert.match(observe, /data-decision="check_again">Check again/);
  assert.match(observe, /Use Check again to read the selected and served certificates/);
  assert.match(observe, /Some controllers only switch after a manual BMC reset/);
  assert.match(observe, /data-decision="stop_waiting">Stop waiting for activation/);
  assert.doesNotMatch(observe, /Confirm the service was restarted|Restart again|authorize another restart/);
  const queued = V.views.job.render({ ...job, state: 'queued' });
  assert.match(queued, /data-decision="stop_waiting"/);
  assert.doesNotMatch(queued, /data-decision="check_again"/);
  const delivery = { state: 'needs_attention', mode: 'deploy', bindings: [], observations: [] };
  const parked = { ...job, cause: undefined, subjectType: 'deployment', subjectId: 'apply-delivery', delivery: { mode: delivery.mode, deployment: delivery } };
  assert.doesNotMatch(V.views.job.render({ ...parked, delivery: undefined }), /Retry job/);
  assert.match(V.views.job.render(parked), /Retry job/);
  assert.match(V.views.deployment.render(delivery), /Retry delivery/);
  for (const code of ['service_apply_not_activated', 'service_apply_wait_stopped']) {
    const cause = { code };
    assert.doesNotMatch(V.views.job.render({ ...parked, cause }), /Retry job/);
    assert.doesNotMatch(V.views.deployment.render({ ...delivery, failure: cause }), /Retry delivery/);
    assert.equal(V.model.nextStep({ deployment: { state: 'needs_attention', failure: cause } }).kind, 'recover');
  }
  const stop = handlers.get('resolve-service-apply')({ dataset: { job: job.id, intent: 'apply-intent', decision: 'stop_waiting' } });
  assert.match(stop.body, /id="activation-stop-reason"[^>]+required/);
  assert.equal(stop.question, undefined, 'stopping observation skips the approval dialog');
  const [stopCall, stopRequest] = stop.request({ querySelector: () => ({ value: ' Controller held the old leaf ' }) });
  assert.equal(stopCall, 'retryJob');
  assert.equal(stopRequest.body.reason, 'Controller held the old leaf');
  for (const [decision, label] of [
    ['check_again', 'Check again'], ['restart_again', 'Restart again'], ['confirm_restarted', 'Confirm restart'],
  ]) {
    const dialog = handlers.get('resolve-service-apply')({ dataset: { job: job.id, intent: 'apply-intent', decision, note: job.cause.evidence.observeNote } });
    if (decision === 'check_again') assert.match(dialog.body, /Some controllers only switch after a manual BMC reset/);
    assert.equal(dialog.confirm, label);
    const [call, { params, body }] = dialog.request();
    assert.equal(call, 'retryJob');
    assert.equal(params.id, job.id);
    assert.equal(body.applyResolution, decision);
    assert.equal(body.applyIntent, 'apply-intent');
  }
}

export async function liveRoutes({ get }) {
  const { adapters } = await get('/api/v1/adapters');
  const adapter = adapters.find(({ type }) => type === 'redfish');
  const binding = adapter?.binding_kinds?.[0];
  const profile = binding?.options?.find(({ name }) => name === 'option.profile');
  const expected = ['dmtf', 'dmtf-reset', 'ilo', 'xclarity'];
  if (adapter?.display_name !== 'Redfish BMC' || binding?.kind !== 'bmc-https'
    || !binding.endpoint_from_target || !binding.affects_control_channel
    || binding.params?.[0] !== 'manager' || profile?.default !== 'dmtf'
    || profile?.values?.length !== expected.length || !expected.every((value) => profile.values.includes(value))) {
    throw new Error('The Redfish manifest does not describe the HTTPS binding and profile picker.');
  }
  await checkBindingOptions(adapters);
  checkServiceApplyOptions();
  return [];
}
