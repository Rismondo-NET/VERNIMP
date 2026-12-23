import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

// Services that a computer holds, and certificates that services use without VERNIMP managing them.
const SCRIPTS = ['ui', 'parts', 'tables', 'model', 'pieces', 'causes', 'causes/windows_targets', 'causes/host_certificates', 'views-overview', 'views-hosts', 'views-ops'];
function consoleFor(role = 'admin') {
  const calls = [], toasts = [];
  const V = { current: { data: {} }, views: {}, settingsTitle: () => '', confirm: { note: () => '' },
    app: { session: { user: { role } }, reload() {} },
    api: { isSample: () => false, ApiError: class extends Error {}, keyed: () => ({}), call: async (name, options) => { calls.push([name, JSON.parse(JSON.stringify(options))]); return {}; } } };
  const location = { origin: 'https://console.example.test', hash: '' };
  V.secure ??= { href: (id, { place, certificate, consumer } = {}) => `#secure/system/${id}?${new URLSearchParams({ ...(place && { place }), ...(certificate && { certificate }), ...(consumer && { consumer }) })}`.replace(/\?$/, '') };
  const context = vm.createContext({ window: { Vernimp: V, location }, location, URL, URLSearchParams, Intl });
  for (const script of SCRIPTS) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), context, { filename: script });
    if (script !== 'ui') continue;
    V.forms = { mount: (_host, spec) => { V.form = spec; } };
    Object.assign(V.ui, { openModal: (markup) => { V.modal = markup.text; return {}; }, closeModal: () => { V.modal = null; }, $: () => ({}), toast: (text) => toasts.push(text) });
  }
  return { V, calls, toasts, act: (name, dataset) => V.actions.run(name, { dataset }) };
}
const plain = (text) => text.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');

const FP = 'c4'.repeat(32);
const alert = (evidence, more) => ({ id: 'a1', state: 'open', condition: `unmanaged_expiring:${FP}`, objectType: 'worker_host', objectId: 'wrk_1', objectName: 'nps01.example.test', title: 'Certificate outside VERNIMP expires soon',
  cause: { code: 'unmanaged_expiring', summary: 'Server words.', severity: 'warning', evidence: { hostId: 'wrk_1', fingerprint: FP, inspection: 'job_1', certificateName: 'radius.example.test', notAfter: '2027-01-04T10:00:00Z',
    observedAt: '2026-12-22T10:00:00Z', places: [{ service: 'rdp_listener', label: 'Remote Desktop', place: 'RDP-Tcp', kind: 'rdp' }], canManage: true, ...evidence } }, ...more });

test('a certificate outside VERNIMP has one main button where VERNIMP can manage it, and the exact steps where it cannot', () => {
  const { V } = consoleFor();
  let buttons = V.hostCertificates.alertButtons(alert()).text;
  assert.match(buttons, new RegExp(`class="button primary" href="#hosts/wrk_1/certificates/${FP}\\?inspection=job_1">Let VERNIMP manage it…`));
  assert.match(buttons, /Handled elsewhere…<span class="visually-hidden"> for radius\.example\.test/);
  assert.match(plain(V.hostCertificates.alertExtra(alert()).text), /Next step\. Let VERNIMP manage it/);

  const nps = alert({ canManage: false, connection: 'cp_1', places: [{ service: 'nps', label: 'Network Policy Server', place: 'policy 1' }, { service: 'nps', label: 'Network Policy Server', place: 'policy 2' }] });
  buttons = V.hostCertificates.alertButtons(nps).text;
  assert.doesNotMatch(buttons, /Let VERNIMP manage/, 'nothing is offered that cannot work');
  const steps = V.hostCertificates.alertExtra(nps).text;
  assert.equal(steps.match(/<summary>Replace it in Network Policy Server<\/summary>/g).length, 1, 'two policies are one service');
  assert.match(steps, /<details[^>]* open>[^]*nps\.msc[^]*Restart-Service -Name IAS[^]*Inspect now/);
  assert.match(steps, /href="#secure\/system\/cp_1\?place=windows_store"/);
  // Another service that VERNIMP only sees keeps the sentence of the computer page.
  assert.match(V.hostCertificates.alertExtra(alert({ canManage: false, places: [{ service: 'hyperv_replica', label: 'Hyper-V Replica', place: 'x' }] })).text, /replication settings/);
  // Replaced since: no step for a certificate that nothing uses.
  assert.match(V.hostCertificates.alertExtra(alert({ places: [], canManage: false })).text, /no longer finds this certificate in use/);
  // Who cannot change it gets no button, and a closed alert has nothing to do. Another alert is not touched.
  assert.equal(String(consoleFor('viewer').V.hostCertificates.alertButtons(alert())), '');
  assert.equal(String(V.hostCertificates.alertButtons(alert({}, { state: 'closed' }))), '');
  assert.equal(V.hostCertificates.evidenceOf({ condition: 'host_silent' }), null);
});

test('the alert page shows the certificate once, with its own buttons', () => {
  const { V } = consoleFor();
  const page = V.views.alerts.render({ alerts: [alert()], certificates: [], deployments: [], connectionProfiles: [], jobs: [], hosts: [{ id: 'wrk_1', hostname: 'nps01.example.test' }] }).text;
  assert.equal(page.match(/Let VERNIMP manage it…/g).length, 1);
  assert.match(page, /Handled elsewhere…/);
  assert.doesNotMatch(plain(page), /unmanaged_expiring|\[object/);
});

test('an alert about one held service names it and opens its delivery', () => {
  const { V } = consoleFor();
  const failed = { id: 'a2', state: 'open', severity: 'error', condition: 'deploy_failed:c', objectType: 'consumer', objectId: 'con', objectName: 'Branch services', title: 'Delivery failed', message: 'Server words.', page: 'consumers/con', pageName: 'system',
    place: { deliveryId: 'd2', hostId: 'wrk_1', hostname: 'app01.example.test', kind: 'sql_server', params: { instance: 'PROD01' } },
    cause: { code: 'binding_service_changed', summary: 'Server words.', severity: 'error', evidence: { hostReason: 'binding_service_changed' } } };
  const render = (a) => V.views.alerts.render({ alerts: [a], certificates: [], deployments: [], connectionProfiles: [], jobs: [], hosts: [] }).text;
  assert.match(plain(render(failed)), /PROD01.* on app01\.example\.test: somebody else changed its certificate settings\./);
  assert.match(render(failed), /href="#deployments\/d2">Open delivery</);
  assert.match(render({ ...failed, place: undefined }), /Open system</);
});

test('handled elsewhere names what stops, and asks the server for exactly that', async () => {
  const f = consoleFor();
  f.act('host-certificate-elsewhere', { id: 'wrk_1', host: 'nps01.example.test', fingerprint: FP, name: 'radius.example.test' });
  assert.match(plain(f.V.modal), /Handled elsewhere\?.*radius\.example\.test on nps01\.example\.test.*Your name and the date/);
  assert.equal(f.V.form.submit, 'Stop warning');
  await f.V.form.onSubmit();
  f.act('host-certificate-elsewhere', { id: 'wrk_1', host: 'nps01.example.test', fingerprint: '', name: '' });
  assert.match(plain(f.V.modal), /Turn off warnings for nps01\.example\.test\?.*new ones included.*keep their warnings/);
  await f.V.form.onSubmit();
  await f.act('host-certificate-watch', { id: 'wrk_1', fingerprint: FP });
  assert.deepEqual(f.calls, [[FP, true], ['', true], [FP, false]].map(([fingerprint, elsewhere]) => ['setHostCertificatesElsewhere', { params: { id: 'wrk_1' }, body: { fingerprint, elsewhere } }]));
});

test('a delivery that a held service left is partly delivered until that service is done', () => {
  const { V } = consoleFor();
  const label = (state, more) => V.model.deliveryLabel({ state: 'succeeded', separated: [{ kind: 'mssql', deliveryId: 'd2', state, ...more }] }, null).join('|');
  assert.equal(label('needs_attention'), 'warning|Partly delivered');
  assert.equal(label('pending'), 'info|Partly delivered');
  assert.doesNotMatch(label('succeeded'), /Partly/);
  assert.doesNotMatch(label('needs_attention', { supersededBy: 'd3' }), /Partly/, 'a newer delivery took it over');
});

test('a service refused for another server of the farm, and a closed window, say what to do', () => {
  const { V } = consoleFor();
  const block = (code, evidence, more) => V.causes.block({ code, summary: 'Server words.', severity: 'warning', evidence: { hostReason: code, ...evidence } },
    { service: 'AD FS', kind: 'adfs', host: { hostname: 'fs1.example.test', href: '#hosts/h1' }, ...more }).text;
  assert.match(plain(block('binding_adfs_node_short_name', { servers: 'fs2.example.test' })), /short name may be fs2\.example\.test.*complete DNS name/);
  assert.match(plain(block('binding_adfs_node_restricted', { servers: 'fs2.example.test' })), /fs2\.example\.test may not be changed through this computer/);
  assert.match(plain(block('delivery_window_closed', { opensAt: '2026-12-24T01:00:00Z' }, { queued: true })), /maintenance window closed before the change/);
  const short = plain(block('delivery_window_closed', { windowTooShort: true }, { queued: true, consumerHref: '#consumers/c1' }));
  assert.match(short, /window is too short.*shorter than 15 minutes, so this change does not fit\. Make it longer\./);
  assert.doesNotMatch(short, /opens|cannot be read|windowTooShort|Window too short/, 'no opening and no raw fact');
  assert.match(block('delivery_window_closed', { windowTooShort: true }, { queued: true, consumerHref: '#consumers/c1' }), /href="#consumers\/c1"/);
  assert.match(plain(block('binding_service_changed', { windowTooShort: true }, { again: 'x' })), /It does not check by itself\. The maintenance window is shorter than 15 minutes/);
  const held = plain(block('binding_service_changed', { opensAt: '2026-12-24T01:00:00Z' }, { again: 'x' }));
  assert.match(held, /Then check again\..*It does not check by itself before the maintenance window opens, .*24/);
  assert.doesNotMatch(held, /opens ?at|2026-12-24T/i, 'the time is not repeated as a raw fact');
  assert.doesNotMatch(plain(block('binding_service_changed', {}, { again: 'x' })), /maintenance window/);
  assert.doesNotMatch(plain(block('binding_service_changed', {}, { host: null, again: 'x' })), /undefined|null/, 'a team that may not see the computer');
});
