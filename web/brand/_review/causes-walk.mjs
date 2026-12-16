// Review tool: the part of the console's behaviour check about causes, device identity, the internal
// CA and idempotency keys (used by check.mjs, after the production walk).
//
// The server decides what a cause is: its code, its severity, its evidence. This walk puts the
// development server's doubles into the situation, then looks at what the console says about it and
// compares that with what the API holds. The independent API client is only a witness and a way to
// start a delivery; every page is read the way a person reads it.
import { X509Certificate } from 'node:crypto';
import { sleep } from './browser.mjs';
import { openReissue } from './renewal-dialog.mjs';

/** @param {object} c everything check.mjs hands over (see walkContext there), plus api, consumerId and certificateId */
export async function causesWalk(c) {
  const { page, server, api, get, check, info, hash, control, wait, selectLabel, confirmDialog, submitDialog, approve, dialogGone, submitForm, OVERFLOW, CONTRAST, consumerId, certificateId } = c;
  const text = (selector) => page.text(selector);
  const exists = (selector) => page.exists(selector);

  /** Every changed screen in both themes at 1280 and 390, as the brief asks. */
  const shots = async (name) => {
    for (const width of [1280, 390]) {
      await page.size(width, width === 390 ? 844 : 900);
      for (const scheme of ['dark', 'light']) {
        await page.scheme(scheme);
        await page.shot(`${name}-${scheme}-${width}`);
      }
      const o = await page.eval(OVERFLOW);
      check(`${name} at ${width} px: nothing scrolls sideways`, o.scroll <= 0, JSON.stringify(o));
    }
    await page.size(1280, 900);
    await page.scheme('dark');
  };
  const contrastHere = async (name) => {
    for (const scheme of ['dark', 'light']) {
      await page.scheme(scheme);
      const r = await page.eval(CONTRAST);
      check(`${name}: contrast meets WCAG AA in the ${scheme} theme (${r.judged} texts judged)`, r.bad.length === 0, r.bad.join('; '));
    }
    await page.scheme('dark');
  };
  const newestDeployment = async () => (await get('/api/v1/deployments')).deployments[0];
  const openAlerts = async (condition) => (await get('/api/v1/alerts')).alerts.filter((a) => a.state === 'open' && String(a.condition).split(':')[0] === condition);
  const versionOf = async () => Math.max(...(await get(`/api/v1/certificates/${certificateId}`)).versions.map((v) => v.number));

  // ===========================================================================================
  // A. The address answers as another device.
  // ===========================================================================================
  console.log('\n-- another device at the address --');
  const consumerNow = await get(`/api/v1/consumers/${consumerId}`);
  const adminBinding = consumerNow.bindings[0];
  const connection = (await get('/api/v1/connection-profiles')).connectionProfiles.find((p) => p.name === 'Lab firewall');
  check('device identity: the server recorded the first device at first contact', !!connection?.deviceIdentity, JSON.stringify(connection));
  await control('other-device');
  const start = await api.call('POST', `/api/v1/consumers/${consumerId}/deploy`, { bindingId: adminBinding.id, versionNumber: await versionOf() });
  check('another device: the delivery was accepted to start', start.status < 300, JSON.stringify(start));
  await wait(async () => (await newestDeployment())?.failure?.code === 'device_identity_changed', 'the delivery to stop because another device answers', 90000);
  const stopped = await newestDeployment();
  info(`identity evidence: ${JSON.stringify(stopped.failure.evidence)}`);
  check('another device: the server holds it as a cause with its evidence, not only as text', stopped.failure.severity === 'error' && !!stopped.failure.summary && !!stopped.error, JSON.stringify(stopped.failure));
  await wait(async () => (await openAlerts('device_identity')).length === 1, 'the identity alert to open');
  const alert = (await openAlerts('device_identity'))[0];

  await hash(page, 'alerts');
  check('alert: the screen explains it: what was expected, what answered, that nothing was written', await page.eval(`(()=>{const e=document.querySelector('#identity-explainer'); const t=e?e.textContent:''; return /What happened/.test(t) && /Expected/.test(t) && /What answered/.test(t) && /Nothing/.test(t) && t.includes(${JSON.stringify(connection.deviceIdentity)})})()`), await text('#main'));
  check('alert: it names the device that answered when the server says which', !stopped.failure.evidence?.device || (await text('#identity-explainer')).includes(String(stopped.failure.evidence.device)), await text('#identity-explainer'));
  check('alert: it offers the two ways out in words', /The address is wrong/.test(await text('#identity-explainer')) && /really is a replacement device/.test(await text('#identity-explainer')));
  check('alert: it says plainly that this console has no action to accept a replacement, and links to what can be done', /no action that accepts another one/.test(await text('#identity-explainer')) && (await page.eval(`[...document.querySelectorAll('#identity-explainer a.button')].map(a=>a.getAttribute('href')).join()`)) === '#consumers/connections,#consumers/connections/new');
  check('alert: the cause is the server\'s own sentence, in an error block', await page.eval(`(()=>{const c=document.querySelector('[data-alert=device_identity] .cause[data-cause=device_identity_changed]'); return !!c && c.classList.contains('is-error') && !!c.querySelector('.cause-summary')})()`));
  check('alert: the page offers no button that pretends to accept the new device', !(await page.eval(`[...document.querySelectorAll('#main button')].some(b=>/accept|trust the new|replace the device/i.test(b.textContent))`)));
  await shots('alerts-identity');
  await contrastHere('alerts with the identity explanation');

  await hash(page, 'overview');
  check('overview: the identity alert is an item with the cause, and it leads to the alert screen', await page.eval(`(()=>{const rows=[...document.querySelectorAll('#main .worklist-row')].filter(r=>r.querySelector('.cause[data-cause=device_identity_changed]')); return rows.some(r=>!!r.querySelector('a[href="#alerts"]'))})()`), await text('#main .worklist'));
  check('overview: an error cause has an Error chip in the work list', await exists('.worklist-row .status-chip.error') && !(await exists('.status-banner')));
  await shots('overview-identity');

  await hash(page, 'consumers/connections');
  check('connections: the table shortens the device identity and offers its full value', await page.eval(`Array.from(document.querySelectorAll('#main table .device-identity')).some((node) =>
    node.title === ${JSON.stringify(connection.deviceIdentity)} && node.textContent.length <= 13)`), await text('#main table'));
  await shots('settings-connections-device');
  await hash(page, `consumers/connections/${connection.id}/pins`);
  check('connection page: shows the device it is tied to and since when it is known', (await text('#pins-device')).includes(connection.deviceIdentity), await text('#pins-device'));

  await hash(page, `deployments/${stopped.id}`);
  check('delivery page: the cause is one block with the server\'s sentence, labelled facts and a next step', await page.eval(`(()=>{const c=document.querySelector('#main .cause[data-cause=device_identity_changed]'); return !!c && c.textContent.includes(${JSON.stringify(stopped.failure.summary)}) && !!c.querySelector('.cause-step')})()`), await text('#main'));
  check('delivery page: the old free text is not shown as a second paragraph', !(await exists('#main .delivery-error')));
  await shots('deployment-identity');
  await hash(page, `jobs/${stopped.jobId}`);
  check('job page: cause and next step are one block, not three paragraphs', (await page.eval(`document.querySelectorAll('#main .cause').length`)) === 1 && !(await exists('#main .next-step')) && !(await exists('#main .delivery-error')));
  await shots('job-identity');
  await hash(page, 'deployments');
  check('deliveries list: the stopped delivery is told in the cause\'s sentence', (await text('#main table')).includes(stopped.failure.summary.slice(0, 40)), await text('#main table'));
  await hash(page, 'jobs');
  check('jobs list: the stopped job is told in the cause\'s sentence', (await text('#main table')).includes(stopped.failure.summary.slice(0, 40)), await text('#main table'));
  await hash(page, `consumers/${consumerId}`);
  check('consumer: the stopped delivery shows the cause block and the consumer says it needs attention', await exists(`#main .cause[data-cause=device_identity_changed]`) && /Attention/.test(await text('#main')));

  // The way out the console does offer: put the device back, retry from the delivery page, the alert closes.
  await control('healthy');
  await hash(page, `deployments/${stopped.id}`);
  await page.clickText('Retry delivery', '#main');
  await confirmDialog(page, 'Retry the delivery');
  await submitDialog(page);
  await page.wait(`document.querySelector('#modal')?.open===false`, 'the dialog to close');
  await wait(async () => (await newestDeployment()).state === 'succeeded' && (await newestDeployment()).stage === 'verified', 'the retried delivery to be verified', 120000);
  await wait(async () => (await openAlerts('device_identity')).length === 0, 'the identity alert to close once the device answers as itself');
  check('another device: once the device answers as itself again the alert closes by itself', (await openAlerts('device_identity')).length === 0 && !!alert);

  // ===========================================================================================
  // B. A rollback that was put back and checked is a warning; one that cannot be proved is an error.
  // ===========================================================================================
  console.log('\n-- rollback: checked and unproved --');
  await hash(page, `consumers/${consumerId}/bind`);
  await selectLabel(page, '#binding-form-certificateId', 'Lab wildcard');
  await selectLabel(page, '#binding-form-kind', 'inspection');
  await page.fill('#binding-form-param\\.entry', 'protecting SSL Server');
  await page.click('#binding-form-submit');
  await confirmDialog(page, 'Approve: Pair');
  await approve(page);
  await dialogGone(page);
  const added = (await get(`/api/v1/consumers/${consumerId}`)).bindings.filter((b) => !consumerNow.bindings.some((old) => old.id === b.id));
  if (added.length !== 1) throw new Error('Expected exactly one new inspection binding');
  const [paired] = added;
  await page.wait(`location.hash==='#consumers/${consumerId}?binding=${paired.id}'`, 'the selected service after the second binding');
  await control('rolled-back-unverified');
  const before = await newestDeployment();
  // A renewal makes a new version, which is delivered to every place of the certificate on the consumer.
  await hash(page, `certificates/${certificateId}`);
  await openReissue(page);
  await confirmDialog(page, 'Reissue');
  await submitDialog(page);
  await page.wait(`document.querySelector('#modal')?.open===false`, 'the force-renewal dialog to close');
  try {
    await wait(async () => { const d = await newestDeployment(); return d.id !== before.id && d.state === 'rolled_back'; }, 'the delivery to be rolled back', 150000);
  } catch (error) {
    const d = await newestDeployment();
    throw new Error(`${error.message} :: ${JSON.stringify({ before: before.id, id: d.id, state: d.state, stage: d.stage, failure: d.failure, error: d.error, places: d.bindings.map((p) => [p.kind, p.state]) })}`);
  }
  const unproved = await newestDeployment();
  info(`unproved: ${JSON.stringify({ state: unproved.state, failure: unproved.failure, places: unproved.bindings.map((p) => [p.kind, p.state, p.restoredUnverified]) })}`);
  check('unproved rollback: the server holds one place as restored without proof, and calls the cause an error', unproved.bindings.some((p) => p.restoredUnverified) && unproved.failure?.severity === 'error', JSON.stringify(unproved.failure));
  await hash(page, `consumers/${consumerId}`);
  check('unproved rollback: the consumer page shows an error cause, not a warning, and says nothing proves what it serves', await page.eval(`(()=>{const c=document.querySelector('#main .cause[data-cause]'); return !!c && c.classList.contains('is-error')})()`) && /nothing proves/i.test(await text('#main')), await text('#main'));
  await hash(page, 'overview');
  check('unproved rollback: the overview work list shows an Error chip', await exists('.worklist-row .status-chip.error') && !(await exists('.status-banner')));
  await shots('overview-rollback-unproved');
  await shots('deployment-rollback-unproved');
  await control('healthy');

  // ===========================================================================================
  // C. What the console does not know: unknown codes and no cause at all.
  // ===========================================================================================
  console.log('\n-- unknown cause codes --');
  const latest = await newestDeployment();
  const guarded = (rewrite) => [{ match: (u) => new RegExp(`/api/v1/deployments/${latest.id}$`).test(u), rewrite }];
  await page.rules(guarded((d) => ({ ...d, state: 'needs_attention', stage: 'bound', error: 'made-up failure text', failure: { code: 'a_code_this_console_never_heard_of', summary: 'The system said something new.', severity: 'warning', evidence: { reason: 'A new kind of fact.' } } })));
  await hash(page, `deployments/${latest.id}`);
  check('unknown code: the summary is shown as it is, as a warning, with its facts and no invented next step', await page.eval(`(()=>{const c=document.querySelector('#main .cause'); return !!c && c.classList.contains('is-warning') && /The system said something new\\./.test(c.textContent) && !c.querySelector('.cause-step')})()`), await text('#main'));
  await page.rules(guarded((d) => ({ ...d, state: 'needs_attention', stage: 'bound', error: 'the old text only', cause: 'the old text only', failure: null })));
  await hash(page, `deployments/${latest.id}`);
  check('no cause from the server: the old text is the fallback', await page.eval(`(()=>{const c=document.querySelector('#main .cause[data-cause=none]'); return !!c && /the old text only/.test(c.textContent)})()`), await text('#main'));
  await page.rules([]);

  // ===========================================================================================
  // D. Trust this server: the internal CA.
  // ===========================================================================================
  console.log('\n-- trust this server --');
  const health = await get('/api/v1/health');
  check('health: the server sends the fingerprint of its internal CA', /^[0-9a-f]{64}$/.test(health.internalCaFingerprint || ''), JSON.stringify(health));
  await hash(page, 'settings/trust');
  const pem = await page.eval(`fetch('/api/v1/internal-ca').then(r=>r.text())`);
  const certFingerprint = new X509Certificate(pem).fingerprint256.replace(/:/g, '').toLowerCase();
  check('trust: the certificate the page offers has the fingerprint the page shows', certFingerprint === health.internalCaFingerprint, `${certFingerprint} against ${health.internalCaFingerprint}`);
  const shown = (await text('#main')).replace(/\s+/g, '').toLowerCase();
  check('trust: the fingerprint is shown in full, as blocks and as `vernimpd init` prints it', shown.includes(health.internalCaFingerprint) && (await text('.ca-fingerprint-form')).includes(health.internalCaFingerprint.toUpperCase().match(/.{2}/g).join(':')), await text('.ca-fingerprint-form'));
  check('trust: the download is the server\'s own file, for the public certificate only', (await page.eval(`document.querySelector('#ca-download')?.getAttribute('href')`)) === '/api/v1/internal-ca' && (await page.eval(`document.querySelector('#ca-download')?.getAttribute('download')`)) === 'vernimp-internal-ca.pem');
  check('trust: it says plainly to compare with the fingerprint `vernimpd init` printed, through another channel', /vernimpd init/.test(await text('#ca-compare')) && /another channel/.test(await text('#ca-compare')), await text('#ca-compare'));
  check('trust: it has steps for Windows, macOS and Firefox', (await page.eval(`['trust-windows','trust-macos','trust-firefox'].every(id=>!!document.getElementById(id))`)));
  check('trust: the private key is said to stay on the server', /key of the CA never leaves the server/.test(await text('#main')));
  await shots('settings-trust');
  await contrastHere('settings, trust this server');

  // ===========================================================================================
  // E. Every create carries an Idempotency-Key; a repeat is the same answer; other values are refused.
  // ===========================================================================================
  console.log('\n-- idempotency keys on creates --');
  const keyOf = (r) => Object.entries(r.headers || {}).find(([k]) => k.toLowerCase() === 'idempotency-key')?.[1] || '';
  const creates = page.requests.filter((r) => r.method === 'POST' && /\/api\/v1\/(ca-profiles|dns-profiles|connection-profiles|certificates|consumers|consumers\/[^/]+\/bindings|approvals)$/.test(r.url));
  const kinds = new Set(creates.map((r) => r.url.replace(/^.*\/api\/v1\//, '').replace(/consumers\/[^/]+\/bindings/, 'bindings')));
  check('creates: the console made creates of every kind it offers in this run', ['ca-profiles', 'dns-profiles', 'connection-profiles', 'certificates', 'consumers', 'bindings', 'approvals'].every((k) => kinds.has(k)), [...kinds].join(', '));
  check('creates: every one of them carried an Idempotency-Key', creates.length >= 7 && creates.every((r) => /^[0-9a-f]{16,}$/.test(keyOf(r))), creates.filter((r) => !keyOf(r)).map((r) => r.url).join(', '));

  const fillCa = async (name) => {
    await page.fill('#ca-form-name', name);
    await page.fill('#ca-form-directoryUrl', server.ca.directoryUrl);
    await page.fill('#ca-form-contactEmail', 'pki@example.test');
    await page.fill('#ca-form-environment', 'lab');
    await page.fill('#ca-form-tlsRootsPem', server.ca.tlsRootsPem);
    await page.fill('#ca-form-issuerRootsPem', server.ca.issuerRootsPem);
    await page.check('#ca-form-allowLoopback');
  };
  const caCount = async () => (await get('/api/v1/ca-profiles')).caProfiles.filter((p) => /^Key probe/.test(p.name)).length;
  const base = page.requests.length;
  const caPosts = () => page.requests.slice(base).filter((r) => r.method === 'POST' && /\/api\/v1\/ca-profiles$/.test(r.url));
  const sent = (after) => caPosts().slice(after);

  await hash(page, 'settings/ca/new');
  await fillCa('Key probe CA');
  // The first attempt gets no answer. The outcome is unknown, so a repeat must be the same request.
  await page.rules([{ match: (u, m) => m === 'POST' && /\/api\/v1\/ca-profiles$/.test(u), fail: true }]);
  await page.click('#ca-form-submit');
  await page.wait(`/No answer from the server/.test(document.querySelector('#ca-form-error')?.textContent||'')`, 'the unknown outcome to be said');
  await page.fill('#ca-form-name', 'Key probe CA other');
  await page.click('#ca-form-submit');
  await sleep(700);
  await page.fill('#ca-form-name', 'Key probe CA');
  await page.click('#ca-form-submit');
  await sleep(700);
  const attempts = sent(0);
  info(`attempts: ${attempts.length}, keys: ${attempts.map((r) => keyOf(r).slice(0, 8)).join(' ')}`);
  check('key: the same values sent again after a lost answer carry the same key', attempts.length === 3 && keyOf(attempts[0]) !== '' && keyOf(attempts[0]) === keyOf(attempts[2]), attempts.map((r) => keyOf(r)).join(' | '));
  check('key: other values carry another key', attempts.length === 3 && keyOf(attempts[1]) !== keyOf(attempts[0]));
  check('key: nothing was created while no answer came', (await caCount()) === 0);
  const probeKey = keyOf(attempts[0]);
  await page.rules([]);
  await submitForm(page, 'ca-form', 'settings/ca');
  const real = sent(3);
  check('key: the attempt that went through used the same key as the first', real.length === 1 && keyOf(real[0]) === probeKey, real.map((r) => keyOf(r)).join(' | '));
  check('key: exactly one CA profile was created', (await caCount()) === 1);
  check('key: the first answer says "added", once', /CA added/.test(await text('#toast')));

  // The same key and the same values again: the server answers as it did the first time. That is a success
  // and the page does not say "added" a second time.
  await hash(page, 'settings/ca/new');
  await fillCa('Key probe CA');
  await page.eval(`document.querySelector('#toast').hidden=true; document.querySelector('#toast').textContent=''`);
  const postsBefore = caPosts().length;
  await page.rules([{ match: (u, m) => m === 'POST' && /\/api\/v1\/ca-profiles$/.test(u), requestHeaders: { 'Idempotency-Key': probeKey } }]);
  await page.click('#ca-form-submit');
  await page.wait(`location.hash==='#settings/ca' && document.querySelector('#main h1')`, 'the replayed create to be taken as done');
  await sleep(400);
  const replay = caPosts().slice(postsBefore);
  check('replay: the same key and values were sent again and the page treats the answer as a success', replay.length === 1 && (await page.eval(`location.hash`)) === '#settings/ca');
  check('replay: no second "added" message', (await text('#toast')) === '' || (await page.eval(`document.querySelector('#toast').hidden`)), await text('#toast'));
  check('replay: the server made no second profile', (await caCount()) === 1);

  // The same key with other values: the server refuses, and the console says what that means.
  await hash(page, 'settings/ca/new');
  await fillCa('Key probe CA changed after sending');
  await page.rules([{ match: (u, m) => m === 'POST' && /\/api\/v1\/ca-profiles$/.test(u), requestHeaders: { 'Idempotency-Key': probeKey } }]);
  await page.click('#ca-form-submit');
  await page.wait(`/already sent once with other values/.test(document.querySelector('#ca-form-error')?.textContent||'')`, 'the explanation of the refused key');
  check('conflict: the console explains that the first submission differs, that nothing was created, and what to do', /Nothing was created by this attempt/.test(await text('#ca-form-error')) && /reload the page/.test(await text('#ca-form-error')), await text('#ca-form-error'));
  check('conflict: what was typed is still there', (await page.eval(`document.querySelector('#ca-form-name').value`)) === 'Key probe CA changed after sending');
  check('conflict: the server made no second profile', (await caCount()) === 1);
  await page.rules([]);
  await shots('form-ca-conflict');

  // ===========================================================================================
  // F. The approvals list: no repeated heading as the reason, and a filter for the kind.
  // ===========================================================================================
  console.log('\n-- approvals list --');
  await hash(page, 'approvals');
  const rowCount = () => page.eval(`document.querySelectorAll('#main table tbody tr').length`);
  const all = await rowCount();
  check('approvals list: no row repeats the heading of the dialog as its reason', all > 0 && !(await page.eval(`[...document.querySelectorAll('#main .approval-reason')].some(e=>/^(Pair |Deliver version|Redeploy|Import only|Roll back|Retry |Issue this|Force renewal|Test |Replace the pinned)/.test(e.textContent.trim()))`)));
  const chooseKind = async (value) => {
    await page.eval(`(()=>{const s=document.querySelector('#approval-kind-filter'); s.value=${JSON.stringify(value)}; s.dispatchEvent(new Event('change',{bubbles:true}))})()`);
    await page.wait(`document.querySelector('#approval-kind-filter')?.value===${JSON.stringify(value)} && document.querySelector('#main table, #main .empty')`, 'the list to be filtered');
    await sleep(300);
  };
  await chooseKind('standing');
  const standing = await rowCount();
  check('approvals list: the kind filter shows standing approvals only', standing > 0 && standing < all && (await page.eval(`[...document.querySelectorAll('#main table tbody tr')].every(r=>/Standing/.test(r.cells[0].textContent))`)), `${standing} of ${all}`);
  await chooseKind('single_use');
  check('approvals list: and single-use approvals only', (await rowCount()) === all - standing && (await page.eval(`[...document.querySelectorAll('#main table tbody tr')].every(r=>/Single-use/.test(r.cells[0].textContent))`)));
  await shots('approvals-kind-filter');
  await chooseKind('');
  check('approvals list: clearing the filter shows every approval again', (await rowCount()) === all);
}
