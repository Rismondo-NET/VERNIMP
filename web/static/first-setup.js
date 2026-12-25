// The first setup of one binding, as an administrator runs it (ui-contract.md). Today only LDAPS on a
// domain controller has one: VERNIMP renews LDAPS only from a certificate selected in NTDS Personal, and a
// controller whose NTDS Personal is empty needs a separate, approved first setup before that works.
//
//   1. Check (read only): the agent reads port 636, NTDS Personal and Local Computer Personal. Nothing is written.
//   2. Result: what the check established, in words, and the one next step that fits it.
//   3. Review (read only): every check of the start, what it would do, what stands in the way.
//   4. Start: one named job for exactly this binding, given with a reason and a confirmation made now.
//
// After selecting a different current certificate, one fresh read leads to a separate delivery review.
// No write starts without an explicit confirmation. Waiting is bounded and a wait
// that ends without an answer concludes nothing. The server decides what is allowed and what is verified;
// this file only says it. Which bindings have a first setup is the server's answer (manifest binding kind
// `initialization: true`), never a guess from a type name.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, openModal, closeModal, $, button, linkButton, fingerprint, when, may, chip } = V.ui;
  const { api } = V;

  const POLL_MS = 2000;
  const WAIT_MS = 90 * 1000;
  const JOB_POLL_MS = 3000;
  const JOB_WAIT_MS = 5 * 60 * 1000;
  const SETTLED_JOB = ['succeeded', 'failed', 'needs_attention', 'cancelled'];

  // Causes that send a person here from a stopped delivery or job.
  // A first setup that stopped on a fact of the host (something selectable, the served certificate, the
  // consent, the agent's own undo) is answered by checking again here, so the panel keeps that way open.
  const SETUP_CAUSES = new Set(['binding_ldaps_store_empty', 'binding_review_changed', 'binding_ldaps_selection_uncertain', 'binding_ldaps_ntds_key_missing', 'binding_initialize_state_changed',
    'binding_initialize_prestate_changed', 'binding_ldaps_initialize_reverted', 'binding_initialize_not_confirmed', 'binding_initialize_no_rollback',
    'binding_ldaps_initialize_return_unproven', 'binding_ldaps_candidates_present', 'binding_ldaps_machine_store_unavailable',
    'binding_ldaps_served_not_local', 'binding_ldaps_served_key_unusable', 'binding_ldaps_served_not_eligible', 'binding_ldaps_served_not_target',
    'binding_initialize_target_unusable', 'binding_initialize_adopt_other_leaf', 'worker_initialize_consent_required']);

  const wait = (ms) => new Promise((done) => setTimeout(done, ms));
  const isAdmin = () => may('manage') && V.ui.role() !== 'scoped';
  const kindOf = (consumer, b) => consumer?.manifest?.binding_kinds?.find((k) => k.kind === b?.kind);
  /** Whether the server says this binding has a first setup. */
  const supported = (consumer, b) => kindOf(consumer, b)?.initialization === true;
  const needsUpdate = (consumer) => consumer?.worker?.supportsBindingInitialization === false;
  const waitingCause = (code) => code === 'binding_ldaps_store_empty' || code === 'binding_review_changed';
  const canCheck = () => isAdmin() && !api.isSample();
  /** Where the binding's check is, for links from causes, jobs and deliveries. */
  const href = (consumerId, bindingId) => consumerId && bindingId
    ? `#consumers/${encodeURIComponent(consumerId)}?${new URLSearchParams({ binding: bindingId, setup: '1' })}` : '';

  /**
   * Whether the binding page shows the first-setup section: the person asked for it (setup=1), nothing was
   * ever delivered there, or the last delivery stopped for a reason a first setup addresses. A binding that
   * renews normally shows nothing: ordinary delivery is not held up or wrapped in this.
   */
  function relevant(b, route = {}) {
    // Port 636 was seen serving the delivered version: the setup is done, whatever the address still asks for.
    if (V.model.bindingVerified(b)) return false;
    if (route.setup && route.binding === b.id) return true;
    const d = V.model.bindingDelivery(b);
    if (!d) return true;
    return SETUP_CAUSES.has(d.failure?.code) && d.state !== 'succeeded';
  }
  /** Whether the person asked for the setup (setup=1) on a binding that is already set up and verified. */
  const askedAfterVerified = (b, route = {}) => !!route.setup && route.binding === b.id && V.model.bindingVerified(b);

  /**
   * Once this server has verified the binding live, setup= and check= in the address are leftovers: a reload or a
   * shared link must not ask for a setup that is done. Only the address changes; nothing is sent.
   */
  function forget(bindingId) {
    try {
      const [path, query = ''] = location.hash.split('?');
      if (!/^#(consumers|systems)\//.test(path)) return;
      const q = new URLSearchParams(query);
      if (q.get('binding') && q.get('binding') !== bindingId) return;
      if (!q.has('setup') && !q.has('check')) return;
      q.delete('setup');
      q.delete('check');
      const rest = q.toString();
      history.replaceState(history.state, '', rest ? `${path}?${rest}` : path);
      if (['consumer', 'system'].includes(V.current?.name) && V.current.params) {
        const { setup, check, ...kept } = V.current.params;
        V.current.params = kept;
        V.current.hash = location.hash;
      }
    } catch { /* the address is a convenience */ }
  }

  /**
   * Why a stopped delivery of this binding is answered by its first setup, or null. Only where the server says the
   * binding has one and the delivery stopped for a reason a first setup addresses. An empty NTDS Personal is the
   * expected state of a domain controller before its first setup: it waits for the setup and is not called a failure
   * (waiting: true). Every other reason is a real stop and keeps its cause.
   */
  function stoppedFor(consumer, b) {
    if (!supported(consumer, b)) return null;
    const d = V.model.bindingDelivery(b);
    const code = d?.failure?.code;
    if (!d || d.state === 'succeeded' || !SETUP_CAUSES.has(code)) return null;
    if (needsUpdate(consumer))
      return { waiting: true, update: true, note: `Delivery is on hold. Update the Windows agent on ${hostOf(consumer)} before checking LDAPS.` };
    if (code === 'binding_review_changed')
      return { waiting: true, note: 'The places changed after review. Nothing was written. Check LDAPS again and review all destinations.' };
    if (code === 'binding_ldaps_store_empty')
      return { waiting: true, note: `NTDS Personal is empty on ${hostOf(consumer)}. Check which certificate port 636 serves before delivering version ${d.versionNumber}.` };
    const short = V.causes.CODES[code]?.short;
    return { waiting: false, note: `The ${code.startsWith('binding_initialize') || code.includes('initialize') ? 'first setup' : 'delivery'} stopped${short ? `: ${short}` : ''}. Check LDAPS setup again before anything else; the check only reads.` };
  }
  const hostOf = (consumer) => consumer?.worker?.hostname || 'this domain controller';

  // ---- words for what the check observed --------------------------------------------------------
  function versionWords(flow, fp) {
    const v = fp && flow.versions.find((x) => x.fingerprint === fp);
    return v ? `version ${v.number} of ${flow.certificateName}` : '';
  }
  const fpLine = (flow, fp) => html`${fingerprint(fp)}${versionWords(flow, fp) ? html`<small>${versionWords(flow, fp)}</small>` : html`<small>Not a version VERNIMP holds for this certificate</small>`}`;

  // Names identify the certificate to the reader. Only the exact digest joins
  // an older host inventory to the report, never a similar name or a SAN.
  function servedNames(details, inventory = false) {
    if (!details) return '';
    const text = (value) => typeof value === 'string' ? value.trim() : '';
    const friendly = text(details.friendly_name);
    const cn = text(details.common_name);
    const name = cn || (inventory && text(details.name));
    const issuer = text(details.issuer);
    const dns = Array.isArray(details.dns_names) ? details.dns_names.map(text).filter(Boolean) : [];
    if (!friendly && !name && !issuer && !dns.length) return '';
    return html`<dl class="cause-facts first-setup-facts">
      ${friendly && html`<div><dt>Friendly name</dt><dd class="break"><strong>${friendly}</strong></dd></div>`}
      ${name && html`<div><dt>${cn ? 'Common name (CN)' : 'Subject name'}</dt><dd class="break">${name}</dd></div>`}
      ${dns.length > 0 && html`<div><dt>DNS names (SAN)</dt><dd class="break">${dns.join(', ')}${details.more_dns_names === true && ' and more'}</dd></div>`}
      ${issuer && html`<div><dt>Issuer</dt><dd class="break">${issuer}</dd></div>`}
    </dl>${inventory && html`<small>From the last inspection of the computer</small>`}`;
  }

  function servedLabel(view) {
    const f = view.facts;
    if (f?.probe?.outcome !== 'certificate') return '';
    const direct = f.served?.present && f.served.fingerprint === f.probe.fingerprint && servedNames(f.served_names);
    return direct || html`<div data-inventory-names></div>`;
  }

  async function fillInventoryNames(flow, view, slot) {
    const digest = view.facts?.probe?.fingerprint;
    if (!slot || !view.hostId || view.hostId !== flow.host.id || !/^[a-f0-9]{64}$/i.test(digest)) return;
    try {
      const host = await api.call('host', { params: { id: view.hostId } });
      if (!alive(flow) || flow.view !== view || !slot.isConnected || host.id !== view.hostId) return;
      const leaf = host.observations?.inventory?.result?.certificates?.find((c) => c.fingerprint?.toLowerCase() === digest.toLowerCase());
      if (leaf) put(slot, servedNames(leaf.details, true));
    } catch { /* Missing display names never change the result of a preflight. */ }
  }

  function singleEntry(ntds) {
    return ntds?.state === 'read' && ntds.count === 1 && ntds.entries?.length === 1 ? ntds.entries[0] : null;
  }

  function observedFacts(flow, view) {
    const f = view.facts || {};
    const probe = f.probe || {};
    const ntds = f.ntds || {};
    const entry = singleEntry(ntds);
    const machine = f.machine || {};
    const port = probe.outcome === 'certificate' ? html`Serves a certificate${fpLine(flow, probe.fingerprint || f.served?.fingerprint)}`
      : probe.outcome === 'closed_without_certificate' ? 'Answered, then closed the connection without presenting a certificate'
        : html`Not determined<small>The local handshake timed out or failed. Nothing is concluded from that.</small>`;
    const store = ntds.state === 'unavailable' ? 'Could not be read'
      : ntds.state === 'absent' ? 'Does not exist, so it selects nothing'
        : !ntds.count ? 'Empty' : ntds.count === 1 ? html`One certificate${entry?.fingerprint ? fpLine(flow, entry.fingerprint) : ''}` : `${ntds.count} certificates`;
    const candidates = machine.candidates?.length || 0;
    const local = machine.state !== 'read' ? 'Could not be read'
      : !machine.count ? 'No certificate the domain controller could select'
        : `${machine.count} ${machine.count === 1 ? 'certificate' : 'certificates'}${candidates ? `, ${candidates} of them selectable for LDAPS` : ', none selectable for LDAPS'}`;
    return html`<dl class="cause-facts first-setup-facts">
      <div><dt>Port 636</dt><dd>${port}</dd></div>
      <div><dt>NTDS Personal</dt><dd>${store}</dd></div>
      ${entry && html`<div><dt>NTDS private key</dt><dd>${entry.has_key === true ? 'Linked' : entry.has_key === false ? 'Not linked' : 'Not determined'}</dd></div>`}
      <div><dt>Local Computer Personal</dt><dd>${local}</dd></div>
      ${['adopt_served', 'first_activation', 'pin_current'].includes(view.assessment?.state) && f.can_select_served === undefined && html`<div><dt>Local consent on ${flow.hostName}</dt><dd>${f.consent ? 'Given' : 'Not given'}</dd></div>`}
      ${view.observedAt && html`<div><dt>Read</dt><dd>${when(view.observedAt)}</dd></div>`}
    </dl>`;
  }

  // ---- the next step for each refusal of the check -----------------------------------------------
  // settled: the same check gives the same answer until a person changes the host, so "Check again" is
  // offered only as a secondary button, after the change.
  const NEXT = {
    binding_ldaps_store_unavailable: { text: (f) => `Leave the store unchanged. Check that AD DS runs on ${f.hostName} and the agent can read NTDS Personal, then check again.` },
    binding_ldaps_probe_unavailable: { text: (f) => `The local LDAPS handshake did not finish, so VERNIMP cannot tell what port 636 serves. That does not mean LDAPS is off. Check that AD DS runs on ${f.hostName}, then check again.` },
    binding_ldaps_machine_store_unavailable: { text: () => 'Check that the agent can read Local Computer Personal on the computer, then check again.' },
    binding_ldaps_store_ambiguous: { settled: true, text: () => 'Leave exactly one LDAPS certificate in NTDS Personal on the computer. Then ordinary delivery can renew it; no first setup is needed.' },
    binding_ldaps_selection_uncertain: { settled: true, text: () => 'NTDS Personal holds a certificate but port 636 does not serve it. Settle NTDS Personal on the computer, then check again.' },
    binding_ldaps_served_not_local: { settled: true, text: () => 'Find where the served certificate comes from on the computer and settle it in Local Computer Personal, then check again.' },
    binding_ldaps_served_key_unusable: { settled: true, text: () => 'Repair the private key of the served certificate on the computer, or replace that certificate, then check again.' },
    binding_ldaps_served_not_eligible: { settled: true, text: (f) => `Replace the served certificate with one that names ${f.dcName || 'the domain controller'} exactly (a wildcard alone is not enough), allows server authentication and is valid now. Then check again.` },
    binding_ldaps_candidates_present: { settled: true, text: () => 'Windows has a certificate it can use. Check which certificate the domain controller serves on port 636 before changing its selection.' },
    binding_initialize_target_unusable: { settled: true, text: () => 'If Local Computer Personal on the computer holds a copy that VERNIMP did not import, remove it. Then check again. A first activation imports the version itself.' },
    binding_ldaps_initialize_pending: { settled: true, jobs: true, text: () => 'Do not start another first setup. Open the job of the earlier one and resume it, or let the agent finish its recovery.' },
    binding_ldaps_served_not_target: { served: true, text: () => 'Only what is served can be adopted. A newer version is delivered afterwards the normal way.' },
  };

  // ---- one flow per opened sheet -------------------------------------------------------------------
  function newFlow(consumer, b) {
    const host = consumer.worker || {};
    const delivery = V.model.bindingDelivery(b);
    const held = waitingCause(delivery?.failure?.code) && b.versions?.find((v) =>
      delivery.versionId === v.id && delivery.versionFingerprint === v.fingerprint && delivery.versionNumber === v.number);
    return {
      consumer, binding: b, consumerId: consumer.id, bindingId: b.id,
      hostName: host.hostname || 'the computer', host,
      dcName: b.params?.dc_fqdn || host.hostname || '',
      certificateId: b.certificateId, certificateName: b.certificateName || 'this certificate',
      versions: (b.versions || []).slice(), versionId: held?.id || b.versions?.[0]?.id || '',
      jobId: '', view: null, preview: null, checks: 0, token: Symbol('first-setup'),
      key: api.keyed(),
    };
  }
  const params = (flow) => ({ id: flow.consumerId, bindingId: flow.bindingId });
  let open = null; // the flow the dialog shows now
  const alive = (flow) => open === flow && $('#modal')?.open;

  function sheet(flow, markup) {
    if (!alive(flow)) return null;
    const root = openModal(html`<div class="first-setup-sheet" data-first-setup-sheet>${markup}</div>`);
    return root;
  }
  const on = (root, selector, handler) => root?.querySelectorAll(selector).forEach((el) => el.addEventListener('click', handler));
  const footer = (...buttons) => html`<div class="dialog-footer">${buttons}</div>`;
  const versionOf = (flow, id = flow.versionId) => flow.versions.find((v) => v.id === id);

  // The host and the intended version must agree on every screen. Names are
  // useful to the reader but never establish that two certificates are alike.
  function sameTarget(flow, report, version) {
    return !!version && !!flow.host.id && report.hostId === flow.host.id &&
      report.consumerId === flow.consumerId && report.bindingId === flow.bindingId &&
      report.versionId === version.id && report.target === version.fingerprint && /^[a-f0-9]{64}$/i.test(report.target);
  }

  function matchesSelection(offer, check) {
    return offer?.mode === 'pin_current' && !!check.preflight && offer.preflight === check.preflight &&
      offer.versionId === check.versionId && offer.target === check.target &&
      offer.baseline === check.assessment.baseline && offer.baseline.toLowerCase() !== offer.target.toLowerCase();
  }

  function certificatePair(flow, view) {
    const now = view.assessment.baseline;
    const names = view.facts.served?.fingerprint === now && view.facts.served?.present && view.facts.served_names ||
      (flow.prepared?.baseline === now && flow.prepared.servedNames);
    const version = versionOf(flow, view.versionId);
    const known = V.ui.namedVersion(flow.versions, now);
    const current = names?.friendly_name || names?.common_name || names?.dns_names?.[0] ||
      known?.leafNames?.commonName || versionWords(flow, now) || 'Certificate from Local Computer Personal';
    const intended = version.leafNames;
    return html`<dl class="cause-facts first-setup-facts">
      <div><dt>In use now on port 636</dt><dd><strong>${current}</strong>
        ${names?.issuer && html`<small>Issued by ${names.issuer}</small>`}</dd></div>
      <div><dt>For delivery later</dt><dd><strong>${flow.certificateName} · Version ${version.number}</strong>
        ${(intended?.commonName || intended?.dnsNames?.[0]) && html`<small>${intended.commonName || intended.dnsNames[0]}</small>`}
        ${version.notAfter && html`<small>Expires ${when(version.notAfter)}</small>`}</dd></div>
    </dl>
    <details class="first-setup-plan"><summary>Certificate details and fingerprints</summary>
      <h3 class="first-setup-subhead">Current certificate · SHA-256</h3>
      ${fingerprint(now)}${servedNames(names) || servedLabel(view)}
      <h3 class="first-setup-subhead">Version ${version.number} · SHA-256</h3>
      ${fingerprint(version.fingerprint)}
      ${servedNames({ common_name: intended?.commonName, dns_names: intended?.dnsNames, more_dns_names: intended?.moreDNSNames })}
    </details>`;
  }

  function consentInstructions(flow) {
    return html`On <strong>${flow.hostName}</strong>, run <strong>VERNIMP-Setup.exe</strong> as administrator.
      If it opens with <strong>Delivery to services on this computer</strong>, allow delivery there first. Under <strong>First LDAPS setup on this domain controller</strong>, type <code>INITIALIZE</code> and choose
      <strong>Allow for 24 hours</strong>. Return here and check again.`;
  }

  /** The text of a refusal, with IDs the console knows replaced by names. */
  function named(flow, text) {
    const names = new Map([[flow.bindingId, `this place`], [flow.consumerId, flow.consumer.name], [flow.certificateId, flow.certificateName]]);
    if (flow.host.id) names.set(flow.host.id, flow.hostName);
    for (const v of flow.versions) names.set(v.id, `version ${v.number}`);
    const replaced = String(text || '').replace(/\b[a-z]{2,8}_[A-Za-z0-9]{6,}\b/g, (id) => names.get(id) || '')
      .replace(/(?:binding\s+)?this binding/gi, 'this place').replace(/worker host /gi, 'computer ')
      // An ID the console has no name for is left out rather than replaced by a guess.
      .replace(/[ \t]{2,}/g, ' ').replace(/\s+([;:,.])/g, '$1');
    return V.forms.plain(replaced);
  }

  /**
   * The job that already carries out a first setup of this binding, when the server refused a second one for that
   * reason (409, "job <id> is already setting up this binding", for example after a start whose answer was lost). ''
   * otherwise. The way on is that job, not another check.
   */
  function runningJob(error) {
    const m = /\bjob\s+([A-Za-z0-9_.-]{1,128})\s+is already setting up this binding\b/i.exec(error?.message || '')
      || /already under way as job ([A-Za-z0-9_.-]{1,128});/i.exec(error?.message || '');
    return error?.status === 409 && m ? m[1] : '';
  }
  const runningWords = () => html`<div class="notice" role="status" data-first-setup-running><p><strong>No second setup was started.</strong> A first setup of this place is already running as its own job. Open that job to follow its progress.</p></div>`;

  /** A refusal of one of the calls, in words, with what to do next. */
  function problem(flow, error, { during } = {}) {
    if (error?.status === 403) return html`<p class="error-text" role="alert"><strong>Only a global administrator can ${during || 'do this'}.</strong> Nothing was changed.</p>`;
    if (error?.status === 404) return html`<p class="error-text" role="alert"><strong>This server cannot set up this place.</strong> Either the place was removed, or the server does not offer a first setup yet. Reload the page to see the place as it is now. Nothing was changed.</p>`;
    if (error?.cause) return V.causes.block(error.cause, { text: named(flow, error.message), key: 'first-setup-problem', setupHref: '', inSetup: true, hostHref: flow.host.id ? `#hosts/${encodeURIComponent(flow.host.id)}` : '', certificateHref: `#certificates/${encodeURIComponent(flow.certificateId)}` });
    return html`<p class="error-text" role="alert">${error instanceof api.ApiError ? named(flow, V.forms.explain(error)) : 'The console could not send this request.'}</p>`;
  }

  // ---- 1. before the check -------------------------------------------------------------------------
  function intro(flow, note = '') {
    const versions = flow.versions;
    const choose = versions.length > 1 && html`<fieldset class="first-setup-versions"><legend>Version to evaluate</legend>
      ${versions.map((v, i) => html`<label class="radio-row"><input type="radio" name="first-setup-version" value="${v.id}" ${v.id === flow.versionId ? 'checked' : ''}>
        <span>Version ${v.number}${i === 0 ? ' (newest)' : ''}<small>${fingerprint(v.fingerprint)}</small></span></label>`)}
      <p class="hint">Choose the version you want to deliver. To resume a waiting delivery, keep its version selected.</p></fieldset>`;
    const root = sheet(flow, html`<h2 id="modal-title">Check LDAPS setup on ${flow.hostName}</h2>
      <p>The agent on ${flow.hostName} reads what port 636 serves, what NTDS Personal holds and what Local Computer Personal could offer. <strong>It writes nothing.</strong></p>
      <p>You’ll see which certificate LDAPS uses and what to do next. You review and approve any change separately.</p>
      ${!versions.length && html`<p class="notice" role="status">This certificate has no valid version yet. The check still shows what the domain controller serves; a first setup needs a version. <a href="#certificates/${encodeURIComponent(flow.certificateId)}">Open the certificate</a> to issue one.</p>`}
      ${versions.length === 1 && html`<p class="muted">Version ${versions[0].number} is evaluated.</p>`}
      ${choose}
      ${note}
      <div id="first-setup-problem"></div>
      ${footer(button('Cancel', { action: '' }), button('Check now', { tone: 'primary' }))}`);
    if (!root) return;
    const [cancel, start] = root.querySelectorAll('.dialog-footer button');
    cancel.addEventListener('click', closeModal);
    start.addEventListener('click', () => {
      const chosen = root.querySelector('input[name="first-setup-version"]:checked');
      if (chosen) flow.versionId = chosen.value;
      runCheck(flow, start);
    });
    start.focus();
  }

  async function runCheck(flow, trigger, versionId = flow.versionId) {
    flow.versionId = versionId;
    const body = { ...(versionId ? { versionId } : {}) };
    const key = flow.key({ ...body, n: flow.checks });
    if (trigger) { trigger.disabled = true; trigger.textContent = 'Asking the agent…'; }
    try {
      const view = await api.call('bindingPreflight', { params: params(flow), body: { ...body, requestKey: key }, idempotencyKey: key });
      if (!alive(flow)) return;
      flow.checks++;
      flow.jobId = view.jobId;
      remember(flow);
      return follow(flow, view);
    } catch (error) {
      if (!alive(flow)) return;
      if (flow.prepared) return readProblem(flow);
      if (!trigger) return intro(flow, problem(flow, error, { during: 'check LDAPS setup' }));
      if (trigger.isConnected) { trigger.disabled = false; trigger.textContent = 'Check now'; }
      const slot = $('#first-setup-problem');
      if (slot) put(slot, problem(flow, error, { during: 'check LDAPS setup' }));
      else toast(V.forms.explain(error));
    }
  }
  const toast = (text) => V.ui.toast(text, { tone: 'error' });

  /** The check's job ID goes into the address, so a reload can show its result again. Never a secret. */
  function remember(flow) {
    try {
      const [path, query = ''] = location.hash.split('?');
      if (!/^#(consumers|systems)\//.test(path)) return;
      const q = new URLSearchParams(query);
      q.set('binding', flow.bindingId);
      q.set('check', flow.jobId);
      history.replaceState(history.state, '', `${path}?${q}`);
      if (['consumer', 'system'].includes(V.current?.name) && V.current.data?.id === flow.consumerId) {
        V.current.params = { ...V.current.params, binding: flow.bindingId, check: flow.jobId };
        V.current.hash = location.hash;
      }
    } catch { /* the address is a convenience */ }
  }

  // ---- 2. waiting, then the result ----------------------------------------------------------------
  // A failed agent attempt can still be followed by another read in the same job.
  // Keep following its ID until the server has facts or the job stops.
  function pendingCheckMessage(view, host) {
    if (view?.status === 'waiting') return checkProgress(view.waitStage, host);
    if (view?.status === 'failed' && ['queued', 'running'].includes(view.jobState))
      return 'The last attempt failed. The same check is still in progress.';
    return '';
  }

  async function follow(flow, view) {
    const began = Date.now();
    let current = view;
    for (;;) {
      if (!alive(flow)) return;
      flow.view = current;
      const message = pendingCheckMessage(current, flow.hostName);
      if (!message) return flow.prepared ? afterSelection(flow) : result(flow);
      const late = Date.now() - began >= WAIT_MS;
      waiting(flow, late, began, message);
      if (late) return;
      await wait(POLL_MS);
      if (!alive(flow)) return;
      try {
        current = await api.call('bindingPreflightResult', { params: { ...params(flow), jobId: flow.jobId } });
      } catch (error) {
        if (error.unreachable && Date.now() - began < WAIT_MS) continue;
        if (!alive(flow)) return;
        if (flow.prepared) return readProblem(flow);
        return put($('#first-setup-problem') || $('#modal-body'), problem(flow, error, { during: 'read the check' }));
      }
    }
  }

  function checkProgress(stage, host) {
    switch (stage) {
      case 'queued': return 'Queued on the server. Another task on this computer may need to finish first. The agent has not received this check yet.';
      case 'offered': return 'Ready for ' + host + '. The agent can collect this check at its next check-in.';
      case 'collected': return 'The agent on ' + host + ' picked up this check. Waiting for the result.';
      default: return 'Waiting for ' + host + ' to report.';
    }
  }

  function waiting(flow, late, began, message) {
    const seconds = Math.round((Date.now() - began) / 1000);
    const existing = $('[data-first-setup-wait]');
    if (existing && !late && alive(flow)) {
      const progress = existing.querySelector('[data-progress]');
      if (progress && progress.textContent !== message) progress.textContent = message;
      put(existing.querySelector('[data-elapsed]'), `${seconds} s`);
      return;
    }
    const saved = href(flow.consumerId, flow.bindingId) + '&check=' + encodeURIComponent(flow.jobId);
    const root = sheet(flow, html`<h2 id="modal-title">Check LDAPS setup on ${flow.hostName}</h2>
      ${flow.prepared && html`<p>Preparation finished. Checking the selection again before you review delivery. No delivery has started.</p>`}
      ${late
        ? html`<div class="notice" role="status"><p><strong>Check still pending.</strong> ${message} Use Check for the result to follow this same request.</p></div>`
        : html`<div class="first-setup-wait" data-first-setup-wait role="status" aria-live="polite">
            <span class="spinner" aria-hidden="true"></span>
            <p><strong data-progress>${message}</strong> Nothing is written on the computer. <span class="muted">Waiting <span data-elapsed>${seconds} s</span></span></p>
          </div>`}
      <div id="first-setup-problem"></div>
      <p class="hint">${location.hash === saved ? 'Close this window' : html`<a href="${saved}">Open the place for this check</a>`}
        and choose <strong>Show the last check</strong> to see the result.</p>
      ${footer(button('Close', {}), late ? button('Check for the result', { tone: 'primary' }) : '')}`);
    if (!root) return;
    const [close, again] = root.querySelectorAll('.dialog-footer button');
    close.addEventListener('click', closeModal);
    again?.addEventListener('click', async () => {
      again.disabled = true;
      try {
        const view = await api.call('bindingPreflightResult', { params: { ...params(flow), jobId: flow.jobId } });
        follow(flow, view);
      } catch (error) {
        if (!alive(flow)) return;
        again.disabled = false;
        put($('#first-setup-problem'), problem(flow, error, { during: 'read the check' }));
      }
    });
  }

  // MMC shows a different thumbprint. The only variable in the read-only lookup
  // is a validated SHA-256 digest, never a subject, host name or other free text.
  function windowsLookup(digest, thumbprint) {
    if (!/^[a-f0-9]{64}$/i.test(digest)) return '';
    if (/^[a-f0-9]{40}$/i.test(thumbprint)) {
      return html`<details><summary>Compare fingerprints</summary>
        <p>Windows → Details → Thumbprint</p><div class="break"><code>${thumbprint}</code></div>
        <p>Port 636 · SHA-256</p><div class="break">${fingerprint(digest)}</div></details>`;
    }
    const command = `Get-ChildItem Cert:\\LocalMachine\\My | Where-Object {
  [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($_.RawData)).Replace('-', '') -eq '${digest}'
} | Format-List FriendlyName, Subject, DnsNameList, Issuer, Thumbprint, NotAfter, HasPrivateKey`;
    return html`<div class="break">SHA-256 ${fingerprint(digest)}</div><details><summary>Find the Windows thumbprint</summary>
      <p>Run this read-only PowerShell command on the controller. Match the result to the Thumbprint on the certificate’s Details tab. Continue only with one match that has a private key.</p>
      <pre class="update-command" data-lookup>${command}</pre>
      ${button('Copy lookup command', { data: { role: 'copy-lookup' } })}</details>`;
  }

  /** What the result allows, as one decision: title, explanation, primary and secondary actions. */
  function decide(flow, view) {
    const a = view.assessment || {};
    const served = view.facts?.probe?.fingerprint || view.facts?.served?.fingerprint || a.baseline || '';
    const servedVersion = served && flow.versions.find((v) => v.fingerprint === served);
    const chosen = versionOf(flow, view.versionId) || versionOf(flow);
    const newest = flow.versions[0];
    const again = (label = 'Check again', tone = 'primary') => ({ label, tone, run: () => runCheck(flow, null, flow.versionId) });
    if (view.status === 'failed') {
      const next = NEXT[view.failure?.reason];
      return { tone: 'error', title: 'The check did not finish', body: html`<p>${view.failure?.sentence || 'Nothing was established.'}</p>${next && html`<p><strong>Next step.</strong> ${next.text(flow)}</p>`}`,
        primary: next?.settled ? null : again(), secondary: next?.settled ? again('Check again after the change', '') : null };
    }
    if (view.superseded || view.stale) return { tone: 'warning', title: 'This check is out of date',
      body: html`<p>${view.superseded ? `Later work on ${flow.hostName} replaced what this check read.` : 'It is more than an hour old.'} A first setup can be approved only on a recent check that nothing has replaced.</p>`,
      primary: again() };
    if (flow.prepared && (view.status !== 'observed' || !sameTarget(flow, view, versionOf(flow)) ||
        !view.preflight || view.preflight === flow.prepared.preflight || view.jobId !== flow.jobId ||
        a.state !== 'rotation' || a.baseline !== flow.prepared.baseline || served !== flow.prepared.baseline)) {
      return { tone: 'warning', title: 'The current selection could not be confirmed',
        body: html`<p>${a.sentence || 'This check did not find the certificate you selected in use on port 636 and in NTDS Personal.'} Delivery is still on hold.</p>
          <p>Check what the agent read. If the selection changed, reopen the place before choosing another certificate.</p>`,
        primary: again(), link: ['Open job', `#jobs/${encodeURIComponent(flow.prepared.jobId)}`] };
    }
    // The agent has already established that the served leaf is local, usable and eligible.
    // Never suggest a choice from the list of candidates, or infer one from a host name.
    const facts = view.facts;
    const ntds = facts?.ntds;
    const probed = facts?.probe?.outcome === 'certificate' && typeof facts.probe.fingerprint === 'string' && /^[a-f0-9]{64}$/i.test(facts.probe.fingerprint);
    // A saved check can refer to an older version or to no version at all.
    const recheck = { label: 'Check NTDS selection', tone: 'primary', run: () => runCheck(flow, null, view.versionId || '') };
    const unmanaged = (a.state === 'refused' && a.reason === 'binding_ldaps_served_not_target') ||
      (a.state === 'adopt_served' && !view.offer && !view.target);
    const local = facts?.served;
    const selectable = view.status === 'observed' && probed && !facts.pending &&
        ['read', 'absent'].includes(ntds?.state) && ntds.count === 0 && !ntds.entries?.length && facts.machine?.state === 'read' &&
        local?.present === true && local.fingerprint === served && local.has_key === true && local.key_usable === true &&
        local.names_dc === true && local.valid_now === true && local.usage === 'server_auth';
    if (selectable && ['pin_current', 'adopt_served'].includes(a.state) && facts.can_select_served === false) {
      return { tone: 'warning', title: 'The agent could not confirm LDAPS delivery permission',
        body: html`<p>Open <strong>${flow.hostName}</strong> and review <strong>Windows service roles</strong>. If you can edit the roles, select LDAPS and save. Check again here after the agent confirms.</p>`,
        link: flow.host?.id ? ['Open computer', `#hosts/${encodeURIComponent(flow.host.id)}`] : null,
        primary: canCheck() ? again() : null };
    }
    if (a.state === 'pin_current' || view.offer?.mode === 'pin_current') {
      if (!selectable || a.state !== 'pin_current' || a.needsImport !== false || a.baseline !== served ||
          !sameTarget(flow, view, versionOf(flow)) || !matchesSelection(view.offer, view) ||
          (facts.target && facts.target.fingerprint !== view.target) || !canCheck()) {
        return { tone: 'warning', title: 'Check the certificates again',
          body: html`<p>This check cannot confirm both certificates for this place. Leave the selection unchanged.</p>`,
          primary: canCheck() ? again() : null };
      }
      const delivery = V.model.bindingDelivery(flow.binding);
      if (delivery && waitingCause(delivery.failure?.code) && (delivery.versionId !== chosen.id ||
          delivery.versionFingerprint !== chosen.fingerprint || delivery.versionNumber !== chosen.number)) {
        const held = versionOf(flow, delivery.versionId);
        const same = held && held.fingerprint === delivery.versionFingerprint && held.number === delivery.versionNumber;
        return { tone: 'warning', title: 'The waiting delivery uses a different version',
          body: html`<p>Check version ${delivery.versionNumber} to continue the original delivery.</p>`,
          primary: same ? { label: `Check version ${held.number}`, run: () => runCheck(flow, null, held.id) } : null,
          link: !same && ['Open delivery', `#deployments/${encodeURIComponent(delivery.id)}`] };
      }
      const consent = facts.can_select_served === true || (facts.consent === true && a.localConsent === true);
      return { tone: consent ? 'info' : 'warning', title: consent ? 'Select the current certificate first' : 'Allow first setup on the domain controller',
        details: true,
        body: html`<p>The agent can select the certificate LDAPS uses now in NTDS Personal. Its private key stays on this computer.</p>
          ${certificatePair(flow, view)}
          <p>The current certificate stays in use during this step. After the check, you can replace it with version ${chosen.number} here.</p>
          ${!consent && html`<p><strong>One-time permission needed.</strong> ${consentInstructions(flow)}</p>`}`,
        primary: consent ? { label: 'Review selection…', tone: 'primary', run: () => review(flow) } : again('Check again after consent') };
    }
    if (selectable && unmanaged && !servedVersion) {
      return { tone: 'info', title: 'Select the current LDAPS certificate in Windows', details: true,
        body: html`<p>${ntds.state === 'absent' ? 'NTDS Personal does not exist yet.' : 'NTDS Personal is empty.'} LDAPS is running. Before you deliver ${flow.certificateName}, select the certificate that port 636 serves now.</p>
          ${servedLabel(view)}
          <ol class="spaced-list">
            <li>On <strong>${flow.hostName}</strong>, open MMC and add Certificates for the local computer. In <strong>Local Computer → Personal</strong>, match the fingerprint and confirm the certificate has a private key.
              ${windowsLookup(served, facts.served_names?.windows_thumbprint)}</li>
            <li>Add Certificates for the <strong>Active Directory Domain Services</strong> service account on the same computer. Open <strong>NTDS → Personal</strong>. If you cannot open it, ask the administrator of the computer to check access.</li>
            <li>Continue only if NTDS Personal is empty and the fingerprint still matches. Otherwise, stop and check again. Copy only that certificate with its key association to NTDS Personal. Leave the originals in place.</li>
          </ol>`,
        primary: recheck };
    }
    // Older servers can return rotation on a fingerprint match alone. Require
    // the NTDS entry's own key link, independent of the machine-store key.
    if (a.state === 'rotation' || a.reason === 'binding_ldaps_ntds_key_missing') {
      const entry = singleEntry(ntds);
      if (view.status !== 'observed' || !probed || facts.pending || entry?.fingerprint !== served ||
          (a.state === 'rotation' && a.baseline !== served)) {
        return { tone: 'warning', title: 'Check the NTDS selection again',
          body: html`<p>The report does not confirm one NTDS certificate matching port 636. Leave the store unchanged and check again.</p>`,
          primary: recheck };
      }
      if (entry.has_key !== true || a.reason === 'binding_ldaps_ntds_key_missing') {
        return { tone: 'warning', title: 'Check the NTDS private key link',
          body: html`<p>The fingerprint matches the certificate on port 636. ${entry.has_key === false
            ? 'The NTDS copy has no private key link.' : 'The agent could not confirm the private key link in NTDS Personal.'}</p>
            <p>On <strong>${flow.hostName}</strong>, open the certificate in MMC under <strong>NTDS → Personal</strong>. Ask the administrator of the computer to check its link to the existing private key, then check the selection again. Leave the original certificate in place.</p>`,
          primary: recheck };
      }
      const delivery = deliveryReview(flow, view, chosen);
      return { tone: 'success', title: flow.prepared ? 'Current certificate selected' : 'NTDS Personal matches port 636', details: true, delivery,
        body: html`${flow.prepared ? html`<p>The agent checked again. NTDS Personal and port 636 use the same certificate, with its existing key. Version ${chosen.number} still needs delivery.</p>${certificatePair(flow, view)}`
          : html`<p>The fingerprint matches the certificate on port 636. The NTDS copy is linked to a private key. No first setup is needed.</p>${servedLabel(view)}`}
          ${delivery ? html`<p>Review delivery of version ${chosen.number} to ${flow.hostName}. No new certificate will be ordered.</p>`
            : html`<p>Open the place to review its current delivery and check the live endpoint.</p>`}`,
        link: delivery ? null : ['Open place', `#consumers/${encodeURIComponent(flow.consumerId)}?binding=${encodeURIComponent(flow.bindingId)}`] };
    }
    const consentMissing = !view.facts?.consent && !(a.state === 'adopt_served' && view.facts?.can_select_served === true);
    const consentNote = consentMissing && html`<div class="notice" role="status"><p><strong>Local consent is missing.</strong> A first setup also needs the consent of an administrator on ${flow.hostName}: open the VERNIMP agent there and allow the LDAPS first setup. Then check again.</p></div>`;
    switch (a.state) {
      case 'adopt_served': {
        const newer = newest && servedVersion && newest.number > servedVersion.number;
        return { tone: 'info', title: 'Port 636 already serves a certificate that VERNIMP can adopt',
          body: html`<p>NTDS Personal is empty, but the domain controller already serves ${servedVersion ? `version ${servedVersion.number} of ${flow.certificateName}` : 'a certificate'}, which Windows picked from Local Computer Personal. <strong>This is not a first activation.</strong></p>
            <p>Adopting pins exactly this served certificate in NTDS Personal, so that later deliveries can renew it. Nothing is imported, no key changes, and port 636 keeps serving the same certificate.</p>
            ${newer && html`<p>Version ${newest.number} is newer. Adopting does not switch to it; deliver it the normal way afterwards.</p>`}${consentNote}`,
          primary: view.offer && !consentMissing ? { label: 'Review adoption…', tone: 'primary', run: () => review(flow) } : consentMissing ? again('Check again after consent') : null };
      }
      case 'first_activation': {
        const v = chosen;
        return { tone: 'info', title: 'Nothing is served or selected yet: this needs a first activation',
          body: html`<p>NTDS Personal is empty, port 636 closed the connection without presenting a certificate, and Local Computer Personal holds nothing the domain controller could select. <strong>There is no earlier LDAPS certificate to keep or to return to.</strong></p>
            <p>A first activation ${a.needsImport ? `imports version ${v?.number ?? ''} with its private key into Local Computer Personal and then pins it` : `pins version ${v?.number ?? ''}`} in NTDS Personal. Once AD DS picks it up, LDAPS clients on port 636 see this certificate.</p>${consentNote}`,
          primary: view.offer && !consentMissing ? { label: 'Review first activation…', tone: 'primary', run: () => review(flow) } : consentMissing ? again('Check again after consent') : null };
      }
      case 'no_certificate':
        return { tone: 'info', title: 'Nothing is served or selectable',
          body: html`<p>NTDS Personal is empty, port 636 presented no certificate, and Local Computer Personal holds nothing the domain controller could select. A first activation is possible, but this check named no version to activate.</p>
            ${!flow.versions.length && html`<p><a href="#certificates/${encodeURIComponent(flow.certificateId)}">Issue a version of ${flow.certificateName}</a>, then check again.</p>`}`,
          primary: newest ? { label: `Check with version ${newest.number}`, tone: 'primary', run: () => runCheck(flow, null, newest.id) } : null };
      case 'pending':
        return { tone: 'warning', title: 'An earlier first setup is unfinished on the computer',
          body: html`<p>${a.sentence || 'The agent records an initialization that did not finish.'}</p><p><strong>Next step.</strong> ${NEXT.binding_ldaps_initialize_pending.text(flow)}</p>`,
          link: ['Open jobs', '#jobs'] };
      default: {
        const next = NEXT[a.reason];
        const tryServed = next?.served && servedVersion && servedVersion.id !== flow.versionId;
        return { tone: a.state === 'unknown' ? 'warning' : 'error',
          title: a.state === 'unknown' ? 'The check could not establish enough to decide' : 'A first setup is not safe here yet',
          body: html`<p>${a.sentence || 'The check allows no first setup.'}</p>
            ${next && html`<p><strong>Next step.</strong> ${next.text(flow)}</p>`}
            ${next?.served && served && !servedVersion && html`<p>The served certificate is not a version VERNIMP holds for ${flow.certificateName}, so it cannot be adopted from here.</p>`}`,
          primary: tryServed ? { label: `Check with version ${servedVersion.number} (served now)`, tone: 'primary', run: () => runCheck(flow, null, servedVersion.id) }
            : next?.settled || next?.served ? null : again(),
          secondary: next?.settled || (next?.served && !tryServed) ? again('Check again after the change', '') : null,
          link: next?.jobs ? ['Open jobs', '#jobs'] : null };
      }
    }
  }

  // Keep the new binding snapshot on this review button only. Reusing the
  // page underneath the dialog could omit destinations added during setup.
  const reviews = new WeakMap();
  const reviewFor = (button) => reviews.get(button);

  function readProblem(flow, changed = false) {
    const root = sheet(flow, html`<h2 id="modal-title">Preparation finished on ${flow.hostName}</h2>
      <p role="alert">${changed ? 'The place or the delivery changed. Reopen the place and review its current status.'
        : 'The console could not confirm the selection and delivery details. Check again before continuing.'} Preparation did not deliver the new certificate.</p>
      ${footer(button('Close', {}), linkButton('Open job', `#jobs/${encodeURIComponent(flow.prepared.jobId)}`),
        changed ? linkButton('Open place', href(flow.consumerId, flow.bindingId), 'primary')
          : button('Check again', { tone: 'primary', data: { role: 'check-again' } }))}`);
    if (!root) return;
    root.querySelector('.dialog-footer button').addEventListener('click', closeModal);
    on(root, '[data-role="check-again"]', (e) => runCheck(flow, e.currentTarget));
  }

  async function afterSelection(flow) {
    const view = flow.view;
    flow.refreshed = null;
    if (view.status !== 'observed' || view.stale || view.superseded || view.assessment?.state !== 'rotation')
      return result(flow);
    let live, hosts;
    try {
      [live, { hosts }] = await Promise.all([api.call('consumer', { params: { id: flow.consumerId } }), api.call('hosts')]);
    } catch { return readProblem(flow); }
    if (!alive(flow) || view !== flow.view) return;
    const binding = live?.bindings?.find((b) => b.id === flow.bindingId);
    const worker = hosts?.find((h) => h.id === flow.host.id && h.connection_profile_id === live?.connectionProfileId);
    const version = binding?.versions?.find((v) => v.id === flow.versionId);
    const delivery = V.model.bindingDelivery(binding);
    const before = V.model.bindingDelivery(flow.binding);
    if (!worker || worker.hostname !== flow.hostName || worker.state !== 'active' || live.id !== flow.consumerId ||
        live.connectionProfileId !== flow.consumer.connectionProfileId || live.environment !== flow.consumer.environment ||
        !binding || binding.certificateId !== flow.certificateId || binding.reviewToken !== flow.binding.reviewToken ||
        binding.placeProblem || !sameTarget(flow, flow.prepared, version) || version.number !== versionOf(flow).number ||
        delivery?.id !== before?.id || delivery?.jobId !== before?.jobId || delivery?.state !== before?.state ||
        delivery?.failure?.code !== before?.failure?.code) return readProblem(flow, true);
    flow.refreshed = { consumer: { ...live, manifest: flow.consumer.manifest, worker }, binding, deployment: delivery };
    result(flow);
  }

  // Use the ordinary delivery review. A preflight never grants permission to write.
  function deliveryReview(flow, view, chosen) {
    if (flow.prepared && !flow.refreshed) return '';
    const { binding, consumer } = flow.refreshed || flow;
    const d = V.model.bindingDelivery(binding);
    if (!chosen || view.status !== 'observed' || view.versionId !== chosen.id || view.target !== chosen.fingerprint ||
        view.bindingId !== binding.id || view.consumerId !== consumer.id || (view.hostId && view.hostId !== consumer.worker?.id) ||
        !isAdmin() || api.isSample() || needsUpdate(consumer) || binding.placeProblem || binding.unresolvedImport ||
        consumer.paused || V.model.deliveryHold(consumer)) return '';
    const data = { consumer: consumer.id, binding: binding.id, version: chosen.number, checked: 'rotation' };
    if (d) {
      // Only a fresh rotation result resolves the earlier empty-store hold. All other
      // restrictions, including a superseded plan or a second failure, still apply.
      const evidence = d.failure?.evidence;
      if (d.mode !== 'deploy' || !d.jobId || !V.model.isParked(d) || V.model.superseded(d) ||
          !waitingCause(d.failure?.code) || evidence?.rollbackCode ||
          (evidence?.hostReason && evidence.hostReason !== d.failure.code) ||
          d.versionId !== chosen.id || d.versionNumber !== chosen.number || d.versionFingerprint !== chosen.fingerprint) return '';
      data.deployment = d.id;
    } else if (binding.deployment || chosen.id !== binding.versions?.[0]?.id) return '';
    return button('Review delivery…', { tone: 'primary', action: d ? 'retry-delivery' : 'deliver', data });
  }

  function result(flow) {
    const view = flow.view;
    const d = decide(flow, view);
    const root = sheet(flow, html`<h2 id="modal-title">LDAPS setup on ${flow.hostName}</h2>
      <section class="first-setup-result is-${d.tone}" aria-labelledby="first-setup-result-title">
        <h3 id="first-setup-result-title" tabindex="-1">${d.title}</h3>
        ${d.body}
      </section>
      ${view.status === 'observed' && !d.details && servedLabel(view)}
      ${view.status === 'observed' && (d.details
        ? html`<details><summary>What the agent read</summary>${observedFacts(flow, view)}</details>`
        : html`<h3 class="first-setup-subhead">What the agent read</h3>${observedFacts(flow, view)}`)}
      <p class="hint">${flow.prepared || view.assessment?.state === 'pin_current' ? 'Only a live check from this server can verify delivery.'
        : 'Observed by the agent, not verified. Only a live check from this server marks a place verified.'}</p>
      <div id="first-setup-problem"></div>
      ${footer(button('Close', {}), d.link && linkButton(d.link[0], d.link[1]), d.secondary && button(d.secondary.label, { data: { role: 'secondary' } }), d.primary && button(d.primary.label, { tone: 'primary', data: { role: 'primary' } }), d.delivery)}`);
    if (!root) return;
    if (d.delivery && flow.refreshed) reviews.set(root.querySelector('[data-checked="rotation"]'), flow.refreshed);
    root.querySelector('.dialog-footer button').addEventListener('click', closeModal);
    if (!view.stale && !view.superseded) void fillInventoryNames(flow, view, root.querySelector('[data-inventory-names]'));
    on(root, '[data-role="copy-lookup"]', async (e) => {
      const trigger = e.currentTarget;
      try {
        await navigator.clipboard.writeText(root.querySelector('[data-lookup]').textContent);
        trigger.textContent = 'Command copied';
      } catch {
        trigger.textContent = 'Select and copy the command above';
      }
    });
    on(root, '[data-role="primary"]', (e) => { e.currentTarget.disabled = true; d.primary.run(); });
    on(root, '[data-role="secondary"]', (e) => { e.currentTarget.disabled = true; d.secondary.run(); });
    (view.assessment?.state === 'pin_current' || flow.prepared ? root.querySelector('h3')
      : root.querySelector('[data-role="primary"]') || root.querySelector('h3'))?.focus?.();
  }

  // ---- 3. review ----------------------------------------------------------------------------------
  /** The server's words for a check that another, newer check of the same binding replaced. */
  const STALE_CHECK = /older than|superseded|is newer|did not evaluate|not a successful explicit preflight|did not read binding/i;
  const BLOCKERS = [
    [(b) => b.code === 'worker_initialize_consent_required', (f) => `Local consent is missing on ${f.hostName}. Open the VERNIMP agent there and allow the LDAPS first setup, then check again.`, 'check'],
    [(b) => b.code === 'binding_initialize_agent_unsupported', (f) => `The agent on ${f.hostName} is too old for a first setup. Update it, then check again.`, 'host'],
    [(b) => /only inspects/i.test(b.message), (f) => `${f.hostName} is in inspect-only mode. Allow delivery on the computer first.`, 'allow'],
    [(b) => /is not active/i.test(b.message), (f) => `${f.hostName} is not active. Open the computer to see why.`, 'host'],
    [(b) => STALE_CHECK.test(b.message), () => 'This check is out of date or no longer matches the place. Check again.', 'check'],
    [(b) => /^consumer .* is paused/i.test(b.message), (f) => `Scheduling on ${f.consumer.name} is paused. Resume it on this page first.`, ''],
    [(b) => /^certificate .* is paused/i.test(b.message), (f) => `${f.certificateName} is paused. Resume it first.`, 'cert'],
    [(b) => /has expired|has been revoked/i.test(b.message), () => 'This version can no longer be put in place. Issue a new version, then check again with it.', 'cert'],
    [(b) => b.code === 'binding_initialize_adopt_other_leaf', () => 'An adoption pins exactly what port 636 serves. Check again with the served version.', 'check'],
    [(b) => b.code === 'binding_initialize_already_selected', () => 'NTDS Personal already selects a certificate, so no first setup is needed. Deliver the normal way.', ''],
    [(b) => b.code === 'endpoint_not_allowed', (f) => `This server may not probe ${f.hostName} at its address, so the result could not be verified. Add the computer’s network to the device addresses of its environment, then check again.`, 'host'],
  ];
  function blockerItem(flow, b) {
    const job = runningJob({ status: 409, message: b.message });
    if (job) return html`<li><span>An earlier setup still holds this place. Open that job to check its status before continuing.</span>
      ${linkButton('Open job', `#jobs/${encodeURIComponent(job)}`)}</li>`;
    if (b.code === 'worker_initialize_consent_required' && flow.preview?.mode === 'pin_current')
      return html`<li><span>${consentInstructions(flow)}</span>${button('Check again', { data: { role: 'check-again' } })}</li>`;
    const match = BLOCKERS.find(([test]) => test(b));
    const text = match ? match[1](flow) : (b.code && V.causes.known(b.code) ? V.causes.sentence({ code: b.code, summary: named(flow, b.message) }) : named(flow, b.message));
    const act = match?.[2];
    const action = act === 'check' ? button('Check again', { data: { role: 'check-again' } })
      : act === 'allow' && flow.host.id ? button('Allow delivery…', { action: 'host-mode', data: { id: flow.host.id, mode: 'deliver' } })
        : act === 'host' && flow.host.id ? linkButton(`Open ${flow.hostName}`, `#hosts/${encodeURIComponent(flow.host.id)}`)
          : act === 'cert' ? linkButton('Open certificate', `#certificates/${encodeURIComponent(flow.certificateId)}`) : '';
    return html`<li><span>${text}</span>${action && html`<span class="actions">${action}</span>`}</li>`;
  }

  async function review(flow) {
    const offer = flow.view?.offer;
    if (!offer) return result(flow);
    sheet(flow, html`<h2 id="modal-title">Review the first setup on ${flow.hostName}</h2><p class="muted" role="status">Running every check of the start. Nothing is changed…</p>`);
    try {
      flow.preview = await api.call('bindingInitializationPreview', { params: params(flow),
        body: { preflight: offer.preflight, versionId: offer.versionId, mode: offer.mode, baseline: offer.baseline } });
    } catch (error) {
      if (!alive(flow)) return;
      const running = runningJob(error);
      if (running) {
        const root = sheet(flow, html`<h2 id="modal-title">Review the first setup on ${flow.hostName}</h2>${runningWords()}
          ${footer(button('Close', {}), linkButton('Open job', `#jobs/${encodeURIComponent(running)}`, 'primary'))}`);
        root?.querySelector('.dialog-footer button')?.addEventListener('click', closeModal);
        root?.querySelector('.dialog-footer a')?.focus();
        return;
      }
      const root = sheet(flow, html`<h2 id="modal-title">Review the first setup on ${flow.hostName}</h2>${problem(flow, error, { during: 'review a first setup' })}
        ${footer(button('Back', {}), button('Check again', { tone: 'primary' }))}`);
      const [back, again] = root.querySelectorAll('.dialog-footer button');
      back.addEventListener('click', () => result(flow));
      again.addEventListener('click', () => runCheck(flow, again, flow.versionId));
      return;
    }
    if (!alive(flow)) return;
    const p = flow.preview;
    if ((offer.mode === 'pin_current' || p?.mode === 'pin_current') &&
        (!p || offer.mode !== 'pin_current' || !sameTarget(flow, p, versionOf(flow)) ||
         !matchesSelection(p, flow.view) || p.certificateId !== flow.certificateId || p.pins !== offer.baseline ||
         p.needsImport !== false || !Array.isArray(p.blockers) || (!p.blockers.length && (p.ready !== true || !(p.localConsent === true || (p.canSelectServed === true && flow.view.facts?.can_select_served === true)))))) {
      const root = sheet(flow, html`<h2 id="modal-title">Check LDAPS again</h2>
        <p role="alert">This review does not confirm the same selection and delivery version. Nothing was started.</p>
        ${footer(button('Close', {}), button('Check again', { tone: 'primary', data: { role: 'check-again' } }))}`);
      root.querySelector('.dialog-footer button').addEventListener('click', closeModal);
      on(root, '[data-role="check-again"]', (e) => runCheck(flow, e.currentTarget));
      return;
    }
    reviewSheet(flow);
  }

  // The server lists cancellation only if it can safely release the earlier
  // job. Make that consequence visible before confirmation, outside details.
  const replacement = (p) => p.steps?.some((s) => /^Cancel stopped preparation /.test(s))
    ? html`<p class="notice">Starting also cancels the stopped preparation. The agent has no unfinished change for that job.</p>` : '';

  function reviewSheet(flow) {
    const p = flow.preview;
    const adopt = p.mode === 'adopt_served';
    const pin = p.mode === 'pin_current';
    const v = versionOf(flow, p.versionId);
    const vName = v ? `version ${v.number}` : 'the chosen version';
    const endpoints = (p.endpoints || []).map((e) => `${e.sni || e.host}:${e.port}`);
    const title = pin ? `Review LDAPS selection on ${flow.hostName}`
      : adopt ? `Adopt the served certificate on ${flow.hostName}` : `Activate ${vName} on ${flow.hostName}`;
    const steps = [
      `The agent reads the place again. If it no longer shows what the check showed, it stops without writing.`,
      !adopt && p.needsImport && `It imports ${vName} with its private key into Local Computer Personal.`,
      adopt ? 'It pins the served certificate in NTDS Personal. The served certificate and its key stay as they are.' : `It pins ${vName} in NTDS Personal.`,
      endpoints.length ? `This server then checks ${endpoints.join(', ')} live. Only that check marks the place verified.` : 'No endpoint is known, so nothing can be checked live and the place will not be shown as verified.',
    ].filter(Boolean);
    const blockers = p.blockers || [];
    const root = sheet(flow, html`<h2 id="modal-title" tabindex="-1">${title}</h2>
      ${blockers.length ? html`<section class="first-setup-blockers" aria-labelledby="first-setup-blockers-title">
          <h3 id="first-setup-blockers-title">${blockers.length === 1 ? 'One thing stands in the way' : `${blockers.length} things stand in the way`}</h3>
          <ul class="plain spaced">${blockers.map((b) => blockerItem(flow, b))}</ul></section>`
        : !pin && html`<p class="notice first-setup-ready" role="status">Nothing stands in the way. Starting asks for a reason and your password.</p>`}
      ${replacement(p)}
      ${pin ? html`<p>The agent will check ${flow.hostName} again. If the certificate or selection changed, it will stop.</p>
        ${certificatePair(flow, flow.view)}
        <p>The agent selects the current certificate in NTDS Personal and checks its link to the existing key. No key is sent. LDAPS clients should see the same certificate.</p>
        <p><strong>${p.production ? 'Production · ' : ''}One-time approval</strong> for this selection on ${flow.consumer.name} only. You’ll review delivery of ${vName} separately.</p>
        <p class="hint">If the agent can’t confirm the selection, it tries to remove its own entry. After success, only an administrator of the computer can undo the selection.</p>` : html`<dl class="cause-facts first-setup-facts">
        <div><dt>Pins in NTDS Personal</dt><dd>${fpLine(flow, p.pins || p.target)}</dd></div>
        <div><dt>Before</dt><dd>${adopt ? 'Port 636 serves this certificate. NTDS Personal is empty.' : 'No earlier selection: NTDS Personal is empty and port 636 served nothing.'}</dd></div>
        <div><dt>Import</dt><dd>${adopt ? 'Nothing is imported.' : p.needsImport ? `${vName} with its private key, into Local Computer Personal` : `None: ${vName} is already there as VERNIMP’s own import`}</dd></div>
        <div><dt>Approval</dt><dd>${p.production ? html`Production. Starting gives a single-use approval for exactly this first setup and spends it on this one job.${p.productionObjects?.length ? html`<small>Production objects: ${p.productionObjects.length}</small>` : ''}`
          : 'Starting records a single-use approval for exactly this first setup and spends it on this one job.'}<small>It cannot be reused for another place, version or retry by someone else.</small></dd></div>
        ${p.observedAt && html`<div><dt>Based on the check of</dt><dd>${when(p.observedAt)}</dd></div>`}
      </dl>
      <h3 class="first-setup-subhead">What happens</h3>
      <ol class="first-setup-steps">${steps.map((s) => html`<li>${s}</li>`)}</ol>
      <h3 class="first-setup-subhead">If something goes wrong</h3>
      <p>A first setup has no rollback. If the job cannot confirm the result, the agent removes its own entry from NTDS Personal again, and ${adopt ? 'the domain controller goes back to choosing from Local Computer Personal' : 'LDAPS goes back to serving nothing'}. Once the first setup has succeeded, VERNIMP does not undo it; removing the entry is done on the computer.</p>
      <p>${adopt ? 'Effect on clients: none expected. Port 636 keeps serving the same certificate.' : 'Effect on clients: LDAPS clients on port 636 start to see this certificate. Clients that do not trust its issuer fail to connect.'}</p>`}
      ${p.steps?.length > 0 && html`<details class="first-setup-plan break"><summary>The server’s plan in full</summary><ol>${p.steps.map((s) => html`<li>${named(flow, s)}</li>`)}</ol></details>`}
      ${footer(button('Back', {}), button(pin ? 'Select current certificate…' : adopt ? 'Adopt certificate…' : `Activate version ${v?.number ?? ''}…`.replace('  ', ' '), { tone: 'primary', data: { role: 'start' }, allowed: p.ready === true && blockers.length === 0, reason: 'Resolve what stands in the way first.' }))}`);
    if (!root) return;
    if (pin) void fillInventoryNames(flow, flow.view, root.querySelector('[data-inventory-names]'));
    root.querySelector('.dialog-footer button').addEventListener('click', () => result(flow));
    on(root, '[data-role="start"]', () => startSheet(flow));
    on(root, '[data-role="check-again"]', (e) => runCheck(flow, e.currentTarget, flow.versionId));
    if (pin) root.querySelector('h2').focus();
  }

  // ---- 4. start -----------------------------------------------------------------------------------
  async function startSheet(flow) {
    const p = flow.preview;
    const adopt = p.mode === 'adopt_served';
    const pin = p.mode === 'pin_current';
    const v = versionOf(flow, p.versionId);
    const heading = pin ? `Select the current certificate on ${flow.hostName}`
      : adopt ? `Adopt the served certificate on ${flow.hostName}` : `Activate version ${v?.number ?? ''} on ${flow.hostName}`;
    const root = sheet(flow, html`<h2 id="modal-title">${heading}</h2>
      ${replacement(p)}
      ${pin ? html`<p>${p.production && html`<strong>Production.</strong> `}Approve one change to LDAPS on ${flow.consumer.name}. Select the current certificate in NTDS Personal. Version ${v.number} waits for a separate delivery.</p>
        ${certificatePair(flow, flow.view)}` : html`<p>This starts one job: the first setup of LDAPS for ${flow.consumer.name} on ${flow.hostName}, ${adopt ? 'pinning the certificate port 636 serves now' : `pinning version ${v?.number ?? ''}`}.</p>`}
      <div id="first-setup-start"></div>
      <div id="first-setup-problem"></div>`);
    if (!root) return;
    if (pin) void fillInventoryNames(flow, flow.view, root.querySelector('[data-inventory-names]'));
    const host = $('#first-setup-start', root);
    const confirmed = await V.confirm.covering('initialize_binding');
    if (!alive(flow) || !host.isConnected) return;
    const base = { preflight: p.preflight, versionId: p.versionId, mode: p.mode, baseline: p.baseline || '' };
    V.forms.mount(host, {
      id: 'first-setup-start-form',
      outro: confirmed ? V.confirm.recentNote(confirmed) : V.confirm.note(),
      submit: pin ? 'Select current certificate' : adopt ? 'Adopt certificate' : `Activate version ${v?.number ?? ''}`,
      clearAfterAttempt: ['ownPassword'],
      fields: [
        { name: 'reason', label: pin ? 'Reason for this selection' : 'Why this first setup is made', type: 'textarea', required: true, rows: 2, hint: 'Recorded with the approval and in the audit log. Up to 500 characters.' },
        ...(confirmed ? [] : V.confirm.passwordFields()),
      ],
      async onSubmit(values) {
        const reason = String(values.reason || '').trim().slice(0, 500);
        const body = { ...base, reason };
        const requestKey = flow.key(body, 'start');
        let sent = false;
        try {
          return await V.confirm.guarded({ covered: !!confirmed, values, passwordAs: 'password', route: 'reauthBindingInitialization', params: params(flow), body, host }, (proof) => {
            if (!alive(flow) || !host.isConnected) return V.forms.CANCELLED;
            sent = true;
            return api.call('bindingInitialization', { params: params(flow), body: { ...body, requestKey, ...proof }, idempotencyKey: requestKey });
          });
        } catch (error) {
          if (!alive(flow) || !host.isConnected) return V.forms.CANCELLED;
          if (pin && sent && error?.outcomeUnknown) {
            uncertainStart(flow);
            return V.forms.CANCELLED;
          }
          // A first setup of this binding already runs (the answer to an earlier start may have been lost): that job is
          // the way on. Nothing new was started, and checking again would not change it.
          const running = runningJob(error);
          if (running) {
            put($('#first-setup-problem', root), html`${runningWords()}
              <div class="actions">${linkButton('Open job', `#jobs/${encodeURIComponent(running)}`, 'primary')}</div>`);
            host.hidden = true;
            $('#first-setup-problem a', root)?.focus();
            return V.forms.CANCELLED;
          }
          if (error?.status === 409 || error?.cause) {
            // A newer check replaced the one this review rests on: nothing failed, the review is out of date.
            // Said in plain words, not as a failed job.
            const stale = STALE_CHECK.test(error.message || '');
            put($('#first-setup-problem', root), html`${stale
              ? html`<p class="error-text" role="alert"><strong>Nothing was started.</strong> A newer check of this place exists, so this review is out of date. Check again and review what it shows now.</p>`
              : html`${problem(flow, error, { during: 'start a first setup' })}
                <p><strong>Nothing was started.</strong> The place or the computer changed after your review, or something else stands in the way now. Check again before anything else.</p>`}
              <div class="actions">${button('Check again', { data: { role: 'check-again' }, tone: 'primary' })}</div>`);
            // The same start on a replaced check can only be refused again: the form gives way to Check again.
            if (stale || pin) host.hidden = true;
            on(root, '[data-role="check-again"]', (e) => runCheck(flow, e.currentTarget, flow.versionId));
            root.querySelector('[data-role="check-again"]')?.focus?.();
            return V.forms.CANCELLED;
          }
          throw error;
        }
      },
      onSuccess(started) { progress(flow, started); },
    });
    const actions = $('#first-setup-start-form .form-actions', host);
    // The same footer as every earlier step: Back leading, the start trailing (alerts.md › Buttons).
    actions?.classList.add('dialog-footer');
    const back = document.createElement('button');
    back.type = 'button';
    back.textContent = 'Back';
    host.addEventListener('vernimp:form-busy', (event) => { back.disabled = event.detail; });
    back.addEventListener('click', () => reviewSheet(flow));
    actions?.prepend(back);
    ($('textarea', host) || $('input', host))?.focus();
  }

  // ---- 5. progress of the job --------------------------------------------------------------------
  const STEP_WORDS = { check: 'Read the place again', import: 'Import the version with its private key', initialize: 'Pin the certificate in NTDS Personal', verify: 'Check live from this server' };
  /** Whether this job adopts what is served: then nothing is imported, whatever the step list holds. */
  const adoptsServed = (flow, job) => [flow.preview?.mode, job?.params?.mode, job?.params?.initialize].includes('adopt_served');
  const STATE_WORDS = { queued: ['neutral', 'Queued'], running: ['info', 'Running'], succeeded: ['success', 'Finished'], failed: ['error', 'Failed'], needs_attention: ['error', 'Needs attention'], cancelled: ['neutral', 'Cancelled'],
    unknown: ['warning', 'Outcome unknown'], waiting: ['info', 'Waiting for the agent'], failed_terminal: ['error', 'Failed'], intended: ['info', 'In progress'],
    retry: ['warning', 'Will retry'], pending: ['neutral', 'Waiting'], skipped: ['neutral', 'Skipped'] };

  /**
   * What this server observed after the job finished. A finished job is not a verification: only the binding's
   * live check from this server (place verified, fingerprint observed) says Verified. Read once, never guessed.
   * verified: true | false | null (the binding could not be read).
   */
  async function liveOutcome(flow) {
    try {
      const c = await api.call('consumer', { params: { id: flow.consumerId } });
      const b = c?.bindings?.find((x) => x.id === flow.bindingId);
      if (!b) return { verified: null };
      const d = V.model.bindingDelivery(b);
      if (V.model.bindingVerified(b)) { forget(flow.bindingId); return { verified: true, version: d?.versionNumber }; }
      // Not verified: say what the binding shows now, and offer Check live only where the binding has one.
      const status = d ? V.model.deliveryLabel(d, V.model.placeOf(d, b.id), b.endpoints || [])[1] : '';
      const canCheck = !!d && d.mode !== 'import' && (b.endpoints?.length || 0) > 0 && !V.model.isActive(d);
      return { verified: false, version: d?.versionNumber, why: d ? V.model.whyText(d) || status : '', canCheck };
    } catch {
      return { verified: null };
    }
  }
  function outcomeWords(flow, outcome) {
    if (outcome?.verified === true) return html`<p role="status">${chip('success', 'Verified')} Port 636 on ${flow.hostName} serves version ${outcome.version}. This server checked it live.</p>`;
    if (outcome?.verified === false) {
      const why = outcome.why ? V.forms.plain(outcome.why) : '';
      return html`<p role="status">${chip('warning', 'Not verified yet')} The job finished, but this server has not yet seen port 636 on ${flow.hostName} serve ${outcome.version ? `version ${outcome.version}` : 'the certificate'}.${why ? ` Now: ${why}` : ''}</p>
        <p><strong>Next step.</strong> ${outcome.canCheck ? 'Close this window and choose Check live on the place. It only reads.' : 'Close this window. The place shows what this server observes next.'}</p>`;
    }
    return html`<p role="status">The job finished. The place could not be read just now, so whether port 636 serves the certificate is not known here. Close this window: the place shows the live check from this server.</p>`;
  }

  function uncertainStart(flow, jobId = '') {
    const root = sheet(flow, html`<h2 id="modal-title">Check the job on ${flow.hostName}</h2>
      <p role="alert">The console could not confirm the result. The agent may already be selecting the certificate. Check Jobs before starting again.</p>
      ${footer(button('Close', {}), jobId ? linkButton('Open job', `#jobs/${encodeURIComponent(jobId)}`, 'primary') : linkButton('Open jobs', '#jobs', 'primary'))}`);
    root?.querySelector('.dialog-footer button').addEventListener('click', closeModal);
    root?.querySelector('.dialog-footer a').focus();
  }

  async function progress(flow, started) {
    const pin = flow.preview?.mode === 'pin_current';
    const jobId = started?.job?.id;
    const deliveryId = started?.deployment?.id;
    const began = Date.now();
    let job = started?.job || {};
    let outcome;
    for (;;) {
      if (!alive(flow)) return;
      if (pin && (started?.deployment || !started?.approvalId || !jobId || job?.id !== jobId ||
          job.kind !== 'initialize_binding' || job.subjectType !== 'binding' || job.subjectId !== flow.bindingId ||
          job.approvalId !== started.approvalId || !SETTLED_JOB.includes(job.state) && !['queued', 'running'].includes(job.state)))
        return uncertainStart(flow);
      const settled = SETTLED_JOB.includes(job.state);
      const late = !settled && Date.now() - began >= JOB_WAIT_MS;
      if (pin && job.state === 'succeeded') {
        flow.prepared = { ...flow.preview, jobId, servedNames: flow.view.facts.served_names };
        sheet(flow, html`<h2 id="modal-title">Preparation finished on ${flow.hostName}</h2>
          <p role="status">Checking the selection again before you review delivery…</p>`);
        return runCheck(flow, null, flow.prepared.versionId);
      }
      if (job.state === 'succeeded' && outcome === undefined) {
        outcome = await liveOutcome(flow);
        if (!alive(flow)) return;
      }
      // The job's own state, never green on its own: the outcome sentence below says Verified or not.
      const [tone, label] = job.state === 'succeeded' ? ['neutral', 'Finished'] : STATE_WORDS[job.state] || ['neutral', job.state || 'Started'];
      const root = sheet(flow, html`<h2 id="modal-title" tabindex="-1">${pin ? 'LDAPS selection' : 'First setup'} on ${flow.hostName}</h2>
        <p role="status" aria-live="polite">${chip(tone, label)} ${settled ? '' : html`<span class="spinner" aria-hidden="true"></span>`}</p>
        ${job.steps?.length > 0 && html`<ol class="first-setup-steps">${job.steps.map((s) => html`<li>${adoptsServed(flow, job) && s.name === 'import'
          ? 'Import · Nothing to import: the served certificate and its key stay as they are'
          : html`${STEP_WORDS[s.name] || String(s.name).replace(/_/g, ' ')} · ${(STATE_WORDS[s.state] || ['', String(s.state).replace(/_/g, ' ')])[1]}`}</li>`)}</ol>`}
        ${job.state === 'succeeded' ? outcomeWords(flow, outcome)
          : settled ? html`${job.cause ? V.causes.block(job.cause, { text: named(flow, job.error), key: 'first-setup-job', setupHref: '', inSetup: true,
            step: job.cause.code !== 'approval_missing' }) : html`<p class="error-text">${named(flow, job.error) || 'The job stopped.'}</p>`}`
            : late ? html`<p class="notice" role="status">Still running. This window has stopped checking for updates. Open the job to follow its progress.</p>`
              : pin ? html`<p>This job selects the current certificate only. Keep this window open to review delivery afterwards.</p>`
                : html`<p class="muted">The agent carries out the steps at its next check-ins. You can close this window while the job runs.</p>`}
        ${pin && settled && html`<p>Delivery remains on hold. Open the job to see what happened and how to continue.</p>`}
        ${footer(button(settled && !pin ? 'Done' : 'Close', { tone: settled && !pin ? 'primary' : '' }), jobId && linkButton('Open job', `#jobs/${encodeURIComponent(jobId)}`, late || pin && settled ? 'primary' : ''), deliveryId && linkButton('Open delivery', `#deployments/${encodeURIComponent(deliveryId)}`))}`);
      if (!root) return;
      root.querySelector('.dialog-footer button').addEventListener('click', closeModal);
      if (settled || late || !jobId) return;
      await wait(JOB_POLL_MS);
      if (!alive(flow)) return;
      try {
        job = await api.call('job', { params: { id: jobId } });
      } catch (error) {
        if (error.unreachable) continue;
        if (pin) return uncertainStart(flow, jobId);
        return;
      }
    }
  }

  // ---- entry points -------------------------------------------------------------------------------
  function openFlow(consumer, b, { jobId = '' } = {}) {
    if (needsUpdate(consumer)) return;
    const flow = newFlow(consumer, b);
    open = flow;
    openModal(html`<div data-first-setup-sheet></div>`);
    const modal = $('#modal');
    modal.addEventListener('close', () => {
      if (open === flow) open = null;
      V.app?.reload?.();
    }, { once: true });
    if (!jobId && flow.versions.length === 1) {
      sheet(flow, html`<h2 id="modal-title">LDAPS setup on ${flow.hostName}</h2><p role="status">Checking port 636 and the certificate stores…</p>`);
      return runCheck(flow, null);
    }
    if (!jobId) return intro(flow);
    flow.jobId = jobId;
    sheet(flow, html`<h2 id="modal-title">LDAPS setup on ${flow.hostName}</h2><p class="muted" role="status">Reading the last check…</p><div id="first-setup-problem"></div>`);
    return api.call('bindingPreflightResult', { params: { ...params(flow), jobId } })
      .then((view) => {
        if (view.jobId === jobId && versionOf(flow, view.versionId)) flow.versionId = view.versionId;
        return follow(flow, view);
      }, (error) => {
        if (!alive(flow)) return;
        put($('#first-setup-problem'), problem(flow, error, { during: 'read the check' }));
      });
  }

  function control(consumer, b, primary = true) {
    if (needsUpdate(consumer))
      return linkButton('Update the Windows agent', `#hosts/${encodeURIComponent(consumer.worker.id)}`, primary ? 'primary' : '');
    return canCheck() ? button('Check LDAPS setup…', { action: 'first-setup-check',
      data: { consumer: consumer.id, binding: b.id }, tone: primary ? 'primary' : '' }) : '';
  }

  /** The section on the binding panel. Empty where the binding has no first setup or does not need one. */
  function section(consumer, b, route = {}, { next = null } = {}) {
    if (route.binding === b.id && (route.setup || route.check) && V.model.bindingVerified(b)) Promise.resolve().then(() => forget(b.id));
    if (!supported(consumer, b) || !relevant(b, route)) return '';
    if (needsUpdate(consumer)) return control(consumer, b, false);
    // The binding's next step already says why (an empty NTDS store, or a stopped first setup): the section then
    // carries only the button, so the reason is said once.
    const said = next?.kind === 'setup';
    const asked = !!route.setup && route.binding === b.id;
    const d = V.model.bindingDelivery(b);
    const failure = d?.failure?.code;
    const lastCheck = route.binding === b.id && /^[A-Za-z0-9_.-]{1,128}$/.test(route.check || '') ? route.check : '';
    const intro = failure === 'binding_ldaps_store_empty'
      ? 'The last delivery stopped because NTDS Personal is empty. Check which certificate the controller uses and how to continue delivery.'
      : failure && SETUP_CAUSES.has(failure)
        ? 'The last first setup or delivery stopped. Check the place again before anything else: the result shows what is in place now.'
        : 'VERNIMP renews LDAPS only from a certificate selected in NTDS Personal. Before the first delivery, check what this domain controller serves and selects.';
    const admin = isAdmin() && !api.isSample();
    return html`<section class="first-setup" id="first-setup-${b.id}" aria-labelledby="first-setup-title-${b.id}" data-first-setup="${b.id}">
      <h3 id="first-setup-title-${b.id}">LDAPS first setup</h3>
      <p>${said ? '' : `${intro} `}The check only reads. It changes nothing on the computer.</p>
      <div class="actions">
        ${admin ? html`${control(consumer, b, asked && !said)}
          ${lastCheck && button('Show the last check', { action: 'first-setup-show', data: { consumer: consumer.id, binding: b.id, job: lastCheck } })}`
          : html`<p class="muted">${api.isSample() ? 'Sample data: checks are not sent.' : 'A global administrator can check the LDAPS setup and start a first setup.'}</p>`}
      </div>
    </section>`;
  }

  const find = (el) => {
    const c = V.current?.data;
    const consumer = c?.id === el.dataset.consumer ? c : c?.setupConsumer?.id === el.dataset.consumer
      ? c.setupConsumer : c?.rows?.find((r) => r.consumer.id === el.dataset.consumer)?.consumer;
    return { consumer, binding: consumer?.bindings?.find((b) => b.id === el.dataset.binding) };
  };
  V.actions?.register('first-setup-check', (el) => {
    const { consumer, binding } = find(el);
    if (!consumer || !binding || !isAdmin() || !supported(consumer, binding)) return;
    openFlow(consumer, binding);
  });
  V.actions?.register('first-setup-show', (el) => {
    const { consumer, binding } = find(el);
    if (!consumer || !binding || !isAdmin() || !supported(consumer, binding)) return;
    openFlow(consumer, binding, { jobId: el.dataset.job });
  });

  V.firstSetup = { checkProgress, pendingCheckMessage, supported, canCheck, needsUpdate, waitingCause, relevant, stoppedFor, askedAfterVerified, forget, control, section, href, openFlow, decide, observedFacts, named, newFlow, liveOutcome, runningJob, reviewFor, SETUP_CAUSES, NEXT, BLOCKERS, WAIT_MS };
})();
