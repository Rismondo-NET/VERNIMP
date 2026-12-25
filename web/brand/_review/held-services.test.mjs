import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

// Services that a computer holds, and certificates that services use without VERNIMP managing them.
const SCRIPTS = ['ui', 'parts', 'tables', 'model', 'pieces', 'causes', 'causes/windows_targets', 'causes/host_certificates', 'views-overview', 'views-hosts', 'views-ops'];
function consoleFor(role = 'admin', scripts = SCRIPTS) {
  const calls = [], toasts = [];
  const V = { current: { data: {} }, views: {}, settingsTitle: () => '', confirm: { note: () => '' },
    app: { session: { user: { role } }, reload() {} },
    api: { isSample: () => false, ApiError: class extends Error {}, keyed: () => ({}), call: async (name, options) => { calls.push([name, JSON.parse(JSON.stringify(options))]); return {}; } } };
  const location = { origin: 'https://console.example.test', hash: '' };
  V.secure ??= { href: (id, { place, certificate, consumer } = {}) => `#secure/system/${id}?${new URLSearchParams({ ...(place && { place }), ...(certificate && { certificate }), ...(consumer && { consumer }) })}`.replace(/\?$/, '') };
  const context = vm.createContext({ window: { Vernimp: V, location }, location, URL, URLSearchParams, Intl });
  for (const script of scripts) {
    vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), context, { filename: script });
    if (script !== 'ui') continue;
    V.forms = { mount: (_host, spec) => { V.form = spec; } };
    Object.assign(V.ui, { openModal: (markup) => { V.modal = markup.text; return { querySelector: () => ({}) }; }, closeModal: () => { V.modal = null; }, $: () => ({}), toast: (text) => toasts.push(text) });
  }
  return { V, calls, toasts, act: (name, dataset) => V.actions.run(name, { dataset }) };
}

test('the buttons of a warning work in the order in which the page loads its scripts', () => {
  const page = readFileSync(new URL('../../static/index.html', import.meta.url), 'utf8');
  const order = [...page.matchAll(/<script src="([\w-]+)\.js"/g)].map((m) => m[1]).filter((name) => name === 'cause-labels' || SCRIPTS.includes(name));
  // The server sends the files under causes/ as cause-labels.js.
  const { V } = consoleFor('admin', order.flatMap((name) => name === 'cause-labels' ? SCRIPTS.filter((s) => s.startsWith('causes/')) : [name]));
  for (const action of ['host-certificate-elsewhere', 'host-certificate-watch']) assert.ok(V.actions.has(action), action);
});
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
  assert.match(steps, /<details[^>]* open>[^]*nps\.msc[^]*Test a sign-in[^]*also stops Remote Desktop Gateway[^]*Inspect now/);
  assert.doesNotMatch(steps, /Restart-Service/, 'a restart takes Remote Desktop Gateway with it');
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

const OPTIONS = [{ covers: 'service', value: 'nps', name: 'Network Policy Server', here: { ends: 0, remains: ['Hyper-V Replica'] }, everywhere: { ends: 2, remains: ['Hyper-V Replica'] } },
  { covers: 'service', value: 'hyperv_replica', name: 'Hyper-V Replica', here: { ends: 0, remains: ['Network Policy Server'] }, everywhere: { ends: 0, remains: ['Network Policy Server'] } },
  { covers: 'issuer', value: 'Example CA', name: 'Example CA', here: { ends: 1, services: ['Hyper-V Replica', 'Network Policy Server'] }, everywhere: { ends: 9, services: ['Hyper-V Replica', 'IIS', 'Network Policy Server'] } },
  { covers: 'certificate', value: FP, name: 'radius.example.test', here: { ends: 1 }, everywhere: { ends: 1 } }];
test('handled elsewhere says before saving what will be quiet, and asks the server for exactly that', async () => {
  const f = consoleFor(), asked = f.V.api.call;
  f.V.api.call = async (name, options) => { const answer = await asked(name, options); return name === 'hostCertificateElsewhereOptions' ? { options: OPTIONS } : answer; };
  await f.act('host-certificate-elsewhere', { id: 'wrk_1', host: 'nps01.example.test', fingerprint: FP, name: 'radius.example.test' });
  const { form } = f.V, [what, where, effect] = form.fields;
  assert.equal(form.submit, 'Stop warning');
  assert.deepEqual([...what.options.map((o) => plain(o.label.text).trim().replace(/ SHA.*/, ''))], ['Each certificate of Network Policy Server', 'Each certificate of Hyper-V Replica', 'Each certificate from Example CA', 'Only this certificate: radius.example.test']);
  assert.deepEqual([...where.options.map((o) => o.label)], ['Only nps01.example.test', 'All computers']);
  // The choice that ends the warning is the first one, not a service beside which another one still warns.
  assert.equal(what.value, '3');
  assert.equal(effect.value, 'One warning ends on nps01.example.test. Its replacement is another certificate, so VERNIMP warns about that one again.');
  let shown;
  f.V.ui.put = (_at, text) => { shown = text; };
  const says = (v) => { form.onChange(v); return shown; };
  assert.equal(says({ what: '0', where: 'here' }), 'No open warning ends. Hyper-V Replica on nps01.example.test uses the same certificate and still warns about it. Later ones are quiet too, also when nobody renews them.');
  assert.match(says({ what: '0', where: 'all' }), /^2 warnings end on all computers\. Hyper-V Replica on nps01.* A computer with a choice of its own keeps it\./);
  assert.match(says({ what: '2', where: 'all' }), /^9 warnings end on all computers\. Quiet on all computers: Hyper-V Replica, IIS and Network Policy Server\. Later ones/);
  await form.onSubmit({ what: '0', where: 'here' });
  await form.onSubmit({ what: '2', where: 'all' });
  await f.act('host-certificate-elsewhere', { id: 'wrk_1', host: 'nps01.example.test', fingerprint: '', name: '' });
  assert.match(plain(f.V.modal), /Turn off warnings for nps01\.example\.test\?.*new ones included.*keep their warnings/);
  await f.V.form.onSubmit();
  await f.act('host-certificate-watch', { id: 'wrk_1', covers: 'certificate', value: FP });
  assert.deepEqual(f.calls, [['hostCertificateElsewhereOptions', { params: { id: 'wrk_1' }, query: { fingerprint: FP } }],
    ...[{ hostId: 'wrk_1', covers: 'service', value: 'nps', elsewhere: true }, { covers: 'issuer', value: 'Example CA', elsewhere: true }, { hostId: 'wrk_1', covers: 'computer', value: '', elsewhere: true },
      { hostId: 'wrk_1', covers: 'certificate', value: FP, elsewhere: false }].map((body) => ['setCertificatesElsewhere', { body }])]);
});

test('a certificate that is quiet already says so instead of an empty dialog', async () => {
  const f = consoleFor();
  f.V.api.call = async () => ({ options: [] });
  await f.act('host-certificate-elsewhere', { id: 'wrk_1', host: 'nps01.example.test', fingerprint: FP, name: '' });
  assert.equal(f.V.form, undefined);
  assert.match(f.toasts[0], /There is nothing to turn off/);
});

test('one list says what is quiet, where, since when and by whom, and ends it', async () => {
  const quiet = { choices: [{ covers: 'service', value: 'nps', name: 'Network Policy Server', by: 'Alex Example', at: '2026-12-20T10:00:00Z', count: 3 },
    { hostId: 'wrk_1', host: 'nps01.example.test', covers: 'certificate', value: FP, by: 'Alex Example', at: '2026-12-20T10:00:00Z', count: 0 }] };
  const list = consoleFor().V.hostCertificates.list(quiet).text;
  assert.match(plain(list), /Each certificate of Network Policy Server All computers 3 certificates Alex Example .* Warn again/);
  assert.match(plain(list), /Only this certificate SHA-256 .* nps01\.example\.test None Alex Example/);
  assert.doesNotMatch(consoleFor('viewer').V.hostCertificates.list(quiet).text, /<button/, 'a viewer reads the list');
  assert.match(plain(consoleFor().V.hostCertificates.list({ choices: [] }).text), /Nothing yet\./);
  // A service that renews itself has its own way back, which says whether a warning comes.
  const overlap = {
    choices: [
      { hostId: 'wrk_1', host: 'app01.example.test', covers: 'certificate', value: FP, by: 'Alex', at: '2026-12-20T10:00:00Z', count: 1 },
      { covers: 'certificate', value: FP, by: 'Alex', at: '2026-12-20T10:00:00Z', count: 1 },
      { hostId: 'wrk_1', host: 'app01.example.test', covers: 'issuer', value: 'Example CA', by: 'Alex', at: '2026-12-20T10:00:00Z', count: 1 },
      { hostId: 'wrk_1', host: 'app01.example.test', covers: 'service', value: 'entra_connector', name: 'Microsoft Entra private network connector', by: 'Alex', at: '2026-12-20T10:00:00Z', count: 1 },
    ],
    selfRenewing: [{ id: 'entra_connector', name: 'Microsoft Entra private network connector', quietOn: [] }],
  };
  const overlapHTML = consoleFor().V.hostCertificates.list(overlap).text;
  assert.match(overlapHTML, /data-action="host-certificate-watch"[^>]*data-id="wrk_1"[^>]*data-covers="certificate"/);
  assert.match(overlapHTML, /data-action="host-certificate-watch"[^>]*data-id="wrk_1"[^>]*data-covers="issuer"/);
  assert.match(overlapHTML, /data-action="service-watch"[^>]*data-id="wrk_1"[^>]*data-service="entra_connector"/);
});

test('the computer page says which certificate is left over or cannot be judged', () => {
  const { V } = consoleFor(), old = '2025-12-13T05:30:00Z';
  const page = (place, state, version = '1.1.44') => {
    const h = { id: 'wrk_1', hostname: 'app01.example.test', state: 'active', windows_payload_version: version, certificatesElsewhere: [], certificateStates: state ? [{ fingerprint: FP, state }] : [],
      observations: { inventory: { result: { certificates: [] } } } };
    return plain(V.hostInventory.usageReport({ coverage: {}, uses: [], services: [{ service: 'entra_connector', state: 'read', uses: [{ place, fingerprint: FP, not_after: old }] }] }, h).text);
  };
  assert.match(page('Replaced certificate'), /The connector does not use it any more\./);
  assert.doesNotMatch(page('Replaced certificate'), /Expired|Handled elsewhere|delete/);
  assert.match(page('Connector certificate'), /Expired.*Handled elsewhere/);
  assert.match(page('Connector identity', 'unsure', '1.1.43'), /Unknown whether it is still used\. Update the agent/);
  assert.match(page('Connector identity', 'unsure'), /could not read everything about the service/);
});

test('a time in a sentence is shown in local time, and an impossible one stays as it is', () => {
  const { localTimes } = consoleFor().V.ui;
  assert.doesNotMatch(localTimes('It ends on 2027-01-04T10:00:00Z.'), /T10:00/);
  for (const text of ['It ends on 2027-02-30T10:00:00Z.', 'It ends on 2027-13-01T10:00:00Z.', 'It ends on 2027-01-04T25:61:00Z.']) assert.equal(localTimes(text), text);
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

test('an alert about a found certificate opens it, and the choice there covers no computer', async () => {
  const { V, calls, toasts, act } = consoleFor('admin', [...SCRIPTS, 'discovery-takeover', 'views-discovery']);
  const found = { id: 'a3', state: 'open', severity: 'warning', condition: 'found_expiring', objectType: 'found_certificate', objectId: FP, objectName: 'wiki.example.test', title: 'Found certificate expires soon', page: 'discovery/sightings/sight_1', pageName: 'found certificate',
    message: 'The certificate wiki.example.test ends on 2027-01-02T09:00:00Z.', cause: { code: 'found_expiring', summary: 'The certificate wiki.example.test ends on 2027-01-02T09:00:00Z.', severity: 'warning', nextStep: 'Open the found certificate.', page: 'discovery/sightings/sight_1', pageName: 'found certificate', evidence: { fingerprint: FP } } };
  const page = V.views.alerts.render({ alerts: [found], certificates: [], deployments: [], connectionProfiles: [], jobs: [], hosts: [] }).text;
  assert.equal(page.match(/href="#discovery\/sightings\/sight_1"/g).length, 1, 'one way on');
  assert.match(plain(page), /Found certificate expires soon: wiki\.example\.test/);
  assert.doesNotMatch(plain(page), /found_expiring|2027-01-02T/);

  V.current.data = { sighting: { id: 'sight_1', names: ['wiki.example.test'], fingerprint: FP, issuerName: 'Example CA' } };
  await act('found-certificate-elsewhere', { id: 'sight_1' });
  assert.match(plain(V.modal), /Handled elsewhere Choose what somebody else renews/);
  assert.equal(V.form.submit, 'Stop warning');
  assert.match(plain(V.form.fields[0].options[0].label.text), /^Only this certificate: wiki\.example\.test/);
  assert.match(plain(V.form.fields[0].options[1].label.text), /^Each certificate from Example CA/);
  await V.form.onSubmit({ what: '0' });
  await V.form.onSubmit({ what: '1' });
  assert.deepEqual(calls, [{ covers: 'certificate', value: FP, elsewhere: true }, { covers: 'issuer', value: 'Example CA', elsewhere: true }].map((body) => ['setCertificatesElsewhere', { body }]));
  V.form.onSuccess();
  assert.match(toasts[0], /Renewal policy lists what is quiet/);
  // Another choice can still keep it quiet, so this says only what was done.
  await act('host-certificate-watch', { id: '', covers: 'certificate', value: FP });
  assert.deepEqual(toasts.slice(1), ['Choice removed.']);
});

test('whoever has to run a script of the agent gets the complete command to copy', () => {
  const { V } = consoleFor('admin', [...SCRIPTS.filter((s) => !s.startsWith('views-')), 'causes/worker', 'causes/binding_initialization', 'views-hosts']);
  const start = 'powershell -ExecutionPolicy Bypass -File "C:\\ProgramData\\VERNIMP-Worker\\agent-code\\';
  const cases = {
    binding_service_down: '-ServiceChange', binding_adfs_record_missing: '-ServiceChange', binding_http_sys_app_unsettled: '-HttpSysApp',
    binding_http_sys_extended_changed: '-HttpSysApp', binding_ldaps_initialize_pending: '-LdapsSetup',
    binding_nps_differs: '-ServiceChange', binding_nps_held: '-ServiceChange', binding_nps_record_missing: '-ServiceChange',
  };
  for (const [code, option] of Object.entries(cases)) {
    const cause = { code, summary: 'Server words.', severity: 'error', evidence: {} };
    const block = V.causes.block(cause, {}).text.replaceAll('&quot;', '"');
    assert.ok(block.includes(`${start}Clear-WorkerHold.ps1" ${option}</pre><button type="button" data-action="copy-snippet">`), code);
    assert.match(plain(block), /elevated console/, code);
  }
  const held = V.causes.block({ code: 'worker_refused_by_host', summary: 'Server words.', severity: 'error', evidence: { hostReason: 'binding_iis_write_held' } }, {}).text.replaceAll('&quot;', '"');
  assert.ok(held.includes(`${start}Clear-WorkerHold.ps1"</pre>`));
  assert.doesNotMatch(V.causes.block({ code: 'worker_refused_by_host', summary: 'Server words.', severity: 'error', evidence: { hostReason: 'binding_shared' } }, {}).text, /Clear-WorkerHold/);
  // Without the file, only the setup helps: the console refuses its update while a change is held. It does not update a scheduled task.
  const missing = V.causes.commands([V.causes.releaseCommand('Release', '-ServiceChange'), V.causes.releaseCommand('Release', '-HttpSysApp')], 'k').text;
  const hint = plain(missing);
  assert.equal(hint.split('If the file is missing').length, 2, 'said once for all commands');
  assert.match(missing, /href="#hosts\?show=downloads"/);
  assert.match(hint, /run it on the computer and choose Update agent\s?\. That works while a change is held\. An update from the console may not/);
  assert.match(hint, /scheduled task, leave out agent-code\\ in the path/);
  // Only an administrator can open the download.
  for (const role of ['operator', 'viewer']) {
    const other = consoleFor(role, SCRIPTS.filter((s) => !s.startsWith('views-'))).V;
    const words = other.causes.commands([other.causes.releaseCommand('Release')], 'k').text;
    assert.doesNotMatch(words, /href=/, role);
    assert.match(plain(words), /Ask an administrator for the current VERNIMP setup, run it on the computer and choose Update agent/, role);
  }
  assert.doesNotMatch(V.causes.commands([{ title: 'Other', text: 'netsh http show sslcert' }]).text, /file is missing/);
  assert.doesNotMatch(hint, /update the agent first/);
  // No cause names a script outside such a command.
  for (const [code, entry] of Object.entries(V.causes.CODES)) {
    let step;
    try { step = entry.step?.({ code, evidence: {} }, {}); } catch { continue; } // needs parts of a page that this test does not load
    if (!step) continue;
    assert.doesNotMatch(String(step.text?.text ?? step.text ?? ''), /-Worker(Hold)?\.ps1/, code);
    for (const { text } of step.commands || []) if (/-Worker(Hold)?\.ps1/.test(text)) assert.ok(text.startsWith(start), `${code}: ${text}`);
  }
  // The page of a computer: a scheduled task runs from the folder of the setup, and is told apart by its version.
  const host = (more) => V.views.host.render({ host: { id: 'h', hostname: 'app01.example.test', state: 'active', mode: 'deliver', connection_profile_id: 'p', ...more },
    alerts: [], connectionProfiles: [{ id: 'p' }], consumers: [], services: [] }).text.replaceAll('&quot;', '"');
  const service = host({ agent_version: '0.1.46', windows_payload_version: '1.1.46' }), task = host({ agent_version: '1.1.46+0a1b2c3d' });
  for (const name of ['Status-Worker', 'Clear-WorkerHold']) {
    assert.ok(service.includes(`<pre class="update-command">${start}${name}.ps1"</pre>`), name);
    assert.ok(task.includes(`<pre class="update-command">${start.replace('agent-code\\', '')}${name}.ps1"</pre>`), name);
    assert.doesNotMatch(task, /If the file is missing/);
  }
});
