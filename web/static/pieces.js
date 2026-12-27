// Parts that several pages share: the proof chain of a delivery, endpoint evidence, confirmation
// dialogs and the registry of actions that buttons name with data-action.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, chip, when, ago, fingerprint, shortFp, namedVersion, leafIdentity } = V.ui;
  const { model, api } = V;

  // ---- actions --------------------------------------------------------------------------------
  const handlers = new Map();
  const actionContexts = new WeakMap();
  V.actions = {
    register(name, fn) {
      handlers.set(name, fn);
    },
    run(name, button) {
      return handlers.get(name)?.(button);
    },
    scope(root, context) {
      actionContexts.set(root, context);
    },
    context(button) {
      for (let root = button; root; root = root.parentElement) {
        if (actionContexts.has(root)) return actionContexts.get(root);
      }
      return null;
    },
    has: (name) => handlers.has(name),
  };

  // ---- delivery -------------------------------------------------------------------------------
  const STEP_WORDS = {
    done: ['✓', 'Done', 'is-complete'],
    current: ['…', 'In progress', 'is-current'],
    failed: ['×', 'Failed', 'is-failed'],
    pending: ['–', 'Not started', 'is-pending'],
    undone: ['↺', 'Taken back by the rollback', 'is-pending'],
    skipped: ['–', 'Not part of an import-only run', 'is-pending'],
    noendpoint: ['○', 'Cannot be seen live', 'is-noendpoint'],
  };

  // The stages of a certificate store place in its own terms: the key is installed, not selected.
  const STORE_STAGE_LABELS = { bound: 'Installed and read back', verified: 'Live check' };

  const CHAIN = {
    trusted: ['success', 'Trusted'],
    incomplete: ['warning', 'Incomplete: the intermediate is missing'],
    untrusted: ['warning', 'Not trusted'],
    expired: ['error', 'Expired'],
    not_yet_valid: ['error', 'Not yet valid'],
    unreachable: ['error', 'Unreachable'],
  };

  // Retrying an import or rollback requires the original management permission.
  function deliveryAccess(mode, teamManaged) {
    const level = mode === 'import' || mode === 'rollback' ? 'manage' : 'deploy';
    const allowed = V.ui.may(level) || !!teamManaged;
    const reason = V.ui.role() === 'scoped'
      ? 'Requires Manage access to the same team for the certificate and system, with the connection available to that team.'
      : V.ui.roleReason(level);
    return { allowed, reason };
  }

  // A certificate store place only holds the certificate: nothing is selected there and nothing is checked live.
  const storePlace = (place) => !!place && model.isStore({ kind: place.kind });

  function stageEvidence(key, d, place) {
    const store = storePlace(place);
    switch (key) {
      case 'issued':
        return html`Version ${d.versionNumber}, SHA-256 <code title="${d.versionFingerprint}">${shortFp(d.versionFingerprint)}…</code>`;
      case 'staged':
        return 'Certificate, chain and key prepared for this system.';
      case 'imported':
        return html`Certificate object <code>${d.objectName}</code> is on the system.`;
      case 'bound':
        if (store)
          return html`Installed with its private key and read back on the computer. The agent changed no service settings.
            ${place.configuredFingerprint && html`Read-back SHA-256 <code title="${place.configuredFingerprint}">${shortFp(place.configuredFingerprint)}…</code>.`}`;
        return place
          ? html`Selected in <code>${place.binding}</code>.
              ${place.configuredFingerprint && html`API read-back SHA-256 <code title="${place.configuredFingerprint}">${shortFp(place.configuredFingerprint)}…</code>.`}
              ${place.replaces ? html`Replaced <code>${place.replaces}</code>.` : 'Replaced nothing.'}
              ${place.previous?.length ? html`Previous selection: <code>${place.previous.join(', ')}</code>.` : ''}`
          : '';
      case 'verified': {
        const endpoints = d.endpoints?.filter((e) => !place || e.bindingId === place.bindingId) || [];
        if (store) return 'A certificate store has no live check. The read-back on the computer is the last step.';
        if (model.isUnchecked(place)) return 'VERNIMP cannot see over the network which certificate this service uses. The agent read the files back on the computer, which is the last step.';
        if (place?.readBackOnly) return 'VERNIMP confirms the selection through the target API. Wire verification is unavailable for this place.';
        if (!endpoints.length) return place && place.verifiable === false ? 'This place names no endpoint, so there is nothing to check on the wire.' : '';
        const checked = endpoints.filter((e) => e.checkedAt);
        return checked.length
          ? `${checked.length} of ${endpoints.length} endpoint${endpoints.length === 1 ? '' : 's'} checked live by this server for this delivery.`
          : 'Not checked yet.';
      }
      default:
        return '';
    }
  }

  /** The five stages of one delivery to one binding, each with its time and the evidence behind it. */
  function proofChain(d, place, { worker, propagation, job, waiting = false, said = false } = {}) {
    const rows = model.stages(d, place);
    const rolled = d.state === 'rolled_back' || d.state === 'rolling_back';
    return html`<ol class="track proof" aria-label="Delivery stages of version ${d.versionNumber}">
      ${rows.map((row) => {
        const store = storePlace(place);
        const [symbol, normal, css] = waiting && row.state === 'failed'
          // The expected state before a first setup (an empty NTDS store): it waits for that setup, it did not fail.
          ? ['○', 'Waiting for first setup', 'is-noendpoint']
          : row.state === 'noendpoint' && store
          ? ['○', 'No live check for a certificate store', 'is-noendpoint']
          : row.state === 'noendpoint' && model.isUnchecked(place)
            ? ['○', 'No live check for this service', 'is-noendpoint']
          : row.state === 'noendpoint' && place?.readBackOnly
            ? ['○', 'Cannot be seen live', 'is-noendpoint']
            : STEP_WORDS[row.state];
        // Until the server records a verification, the last stage is named by what it does: a stage
        // reading "Verified" next to "Failed" or "Not started" says the opposite of its state.
        const label = store && STORE_STAGE_LABELS[row.key] || (row.key === 'verified' ? 'Live check' : row.label);
        const isWaiting = row.state === 'current' && job?.state === 'queued';
        const text = isWaiting && worker && row.key !== 'issued' && row.key !== 'verified'
          ? 'Waiting for the computer to ask'
          : isWaiting && propagation && row.key === 'verified' && d.boundAt
            ? html`Waiting for the service to serve it${job.nextRunAt && html`, checking again at ${when(job.nextRunAt)}`}` : normal;
        return html`<li class="${css}" ${row.state === 'current' && html`aria-current="step"`}>
          <span class="track-icon" aria-hidden="true">${symbol}</span>
          <span class="track-copy"
            ><strong>${row.key === 'verified' && row.state === 'done' ? 'Verification recorded' : label}</strong><small>${text}</small>
            ${row.at && html`<span class="stage-time">${when(row.at, { utc: true })}</span>`}
            ${(row.state === 'done' || row.state === 'noendpoint' || (row.state === 'current' && row.key === 'verified')) &&
            html`<span class="evidence">${stageEvidence(row.key, d, place)}</span>`}
            ${row.state === 'failed' && !waiting && !said && model.whyText(d) && html`<span class="evidence evidence-error">${model.whyText(d)}</span>`}</span
          >
        </li>`;
      })}
      ${rolled &&
      html`<li class="is-rollback">
        <span class="track-icon" aria-hidden="true">↺</span>
        <span class="track-copy"
          ><strong>${d.state === 'rolling_back' ? 'Rolling back' : model.restoredUnverified(d, place) ? 'Rolled back, not seen live' : 'Rolled back'}</strong
          ><small>${d.state === 'rolling_back' ? 'Restoring the previous selection' : model.restoredUnverified(d, place) ? 'Written back, but not proven' : 'The previous selection was restored'}</small>
          ${place?.previous?.length ? html`<span class="evidence">Restores <code>${place.previous.join(', ')}</code> where <code>${d.objectName}</code> was selected.</span>` : ''}
          ${model.restoredUnverified(d, place) && html`<span class="evidence evidence-unverified">The previous selection was written back, but this place has no endpoint that could be probed, so nothing proves what it serves now. This is not a success and not a failure: check the system yourself.</span>`}</span
        >
      </li>`}
    </ol>`;
  }

  const emptySelectionLabel = (kind) => kind === 'rdp_listener'
    ? 'No certificate selected. The service uses its default'
    : 'Nothing selected';

  // Historical checks use false for both booleans when the probe saw no
  // certificate. Only a presented leaf can establish a match or mismatch.
  function leafCheck(observation, result, matches, differs) {
    if (!observation.servedFingerprint || typeof result !== 'boolean') return chip('neutral', 'Not checked');
    return result ? chip('success', matches) : chip('error', differs);
  }
  const nameCheck = (o) => leafCheck(o, o.nameMatch, 'Covers the name', 'Does not cover the name');

  const servedExpiry = (o) => o.servedFingerprint && o.servedNotAfter
    ? html`<small>Leaf expires ${when(o.servedNotAfter, { utc: true })}</small>` : '';

  // Only reuse an already authorized host inspection. Viewing a binding
  // never asks a host to inspect itself and never starts a live probe.
  async function inspectedWorker(worker) {
    if (!worker?.id || worker.observations || V.ui.role() === 'scoped') return worker;
    try {
      const host = await api.call('host', { params: { id: worker.id } });
      if (host.id === worker.id && host.observations?.inventory &&
          (!host.connection_profile_id || host.connection_profile_id === worker.connection_profile_id))
        return { ...worker, observations: { inventory: host.observations.inventory } };
    } catch { /* Optional labels must not hide a delivery. */ }
    return worker;
  }

  function endpointBlock(endpoint, d, versions, worker) {
    const number = (fp) => namedVersion(versions, fp)?.number;
    const label = (fp) => (number(fp) ? `Version ${number(fp)}. ` : '');
    const emptySelection = endpoint.configuredFingerprint === '';
    const binding = d.bindings?.find((p) => p.bindingId === endpoint.bindingId);
    // A stopped delivery can have no plan yet. The binding then still shows
    // the last planned delivery's observation, including its match flag.
    // An on-demand check instead names its own version and has no bindings array.
    // Non-management listeners are checked before the final management
    // binding sets boundAt. Use this listener's own read-back below.
    const checked = Date.parse(endpoint.checkedAt);
    const prior = endpoint.checkedAt && (
      (Array.isArray(d.bindings) && !binding) ||
      [d.issuedAt, d.stagedAt, d.importedAt].some(at => checked < Date.parse(at)));
    const beforeRead = endpoint.checkedAt && endpoint.configuredReadAt && !model.afterReadBack(endpoint);
    const comparable = Number.isFinite(checked) && !endpoint.error && d.versionFingerprint && typeof endpoint.fingerprintMatch === 'boolean';
    const matches = comparable ? endpoint.fingerprintMatch && V.ui.sameLeaf(endpoint.servedFingerprint, d.versionFingerprint) : null;
    const match = prior || beforeRead ? chip('neutral', 'Prior check only')
      : leafCheck(endpoint, matches, `Serves version ${d.versionNumber}`, `Does not serve version ${d.versionNumber}`);
    const [chainTone, chainText] = CHAIN[endpoint.chainResult] || ['neutral', 'Not checked'];
    const name = nameCheck(endpoint);
    return html`<div class="endpoint">
      <h4>
        ${endpoint.host}:${endpoint.port}
        <span class="muted">server name ${endpoint.sni}</span>
      </h4>
      <dl class="endpoint-facts">
        <div>
          <dt>Intended</dt>
          <dd>${leafIdentity(d.versionFingerprint, versions, endpoint, worker, undefined, d)}<small>Version ${d.versionNumber}, the certificate this delivery is meant to serve.</small></dd>
        </div>
        ${(endpoint.configuredReadAt || endpoint.configuredFingerprint || endpoint.checkedAt) && html`<div>
          <dt>Configured on the system</dt>
          <dd>
            ${leafIdentity(endpoint.configuredFingerprint, versions, endpoint, worker, emptySelection ? emptySelectionLabel(binding?.kind) : 'Not reported', d)}
            ${emptySelection
              ? html`<small>Read back ${when(endpoint.configuredReadAt)}.</small>`
              : html`<small>${label(endpoint.configuredFingerprint)}${endpoint.configuredReadAt ? html`Read back ${ago(endpoint.configuredReadAt)}. The fingerprint may be inferred from the selected certificate identifier.` : 'The server does not report what it read back from the system.'}</small>`}
          </dd>
        </div>`}
        ${endpoint.checkedAt && html`<div>
          <dt>Served on the wire</dt>
          <dd>
            ${leafIdentity(endpoint.servedFingerprint, versions, endpoint, worker, 'Not observed', d)}${servedExpiry(endpoint)}
            <small>${label(endpoint.servedFingerprint)}${endpoint.checkedAt ? html`${endpoint.servedFingerprint ? 'Seen by this server' : 'Check attempted'} ${when(endpoint.checkedAt, { utc: true })}` : ''}</small>
          </dd>
        </div>`}
      </dl>
      ${prior ? html`<p class="notice">This check does not confirm delivery of version ${d.versionNumber}. Check live after delivery.</p>`
        : beforeRead && html`<p class="notice">This check predates the configuration read. Check live again to confirm what the endpoint serves.</p>`}
      ${endpoint.checkedAt && html`<dl class="endpoint-results">
        <div><dt>Fingerprint</dt><dd>${match}</dd></div>
        <div><dt>Chain</dt><dd>${chip(chainTone, chainText)}</dd></div>
        <div><dt>Name</dt><dd>${name}</dd></div>
      </dl>`}
      ${systemSaid(endpoint.error)}
    </div>`;
  }
  /** The host page, with a way back to the page that sent the person there. */
  const hostHref = (host) => {
    const back = location.hash && !location.hash.startsWith('#hosts/') ? location.hash : '';
    const from = back ? String(V.current?.data?.name || '') : '';
    return '#hosts/' + encodeURIComponent(host.id) + (back ? '?' + new URLSearchParams({ back, ...(from && { from }) }) : '');
  };
  V.hostHref = hostHref;
  /** The endpoint's own error text (an OS or network message) stays available, folded, so it is not the headline. */
  const systemSaid = (text) => text ? html`<details class="system-said"><summary>What the system said</summary><p class="error-text">${text}</p></details>` : '';

  /** Everything the server knows about one delivery to one binding. */
  /** The check of the one binding a stopped delivery concerns, for the causes that lead there. */
  const setupHref = (d, place) => {
    const binding = place?.bindingId || (d.bindings?.length === 1 ? d.bindings[0].bindingId : '');
    return binding && V.firstSetup ? V.firstSetup.href(d.consumerId, binding) : '';
  };
  /** The Windows service and its host for the sentence of a cause; empty for every other delivery. */
  function serviceOf(kind, params, worker) {
    const service = V.causes.serviceName(kind, params);
    const href = worker?.id && V.ui.role() !== 'scoped' && V.hostHref(worker);
    return service ? { service, kind, instance: params?.instance, policy: params?.policy, host: worker?.hostname ? { hostname: worker.hostname, href } : null } : {};
  }
  /** The parameters in the server's name of a place (kind?name=value&…). */
  const placeParams = (place) => Object.fromEntries(new URLSearchParams(String(place?.binding || '').split('?')[1] || ''));
  function deliveryBody(d, { place = null, versions = [], endpoints, retry = '', again = '', rebind = '', prominent = true, binding = null, cause = true, repair = false, worker, propagation, job, waiting = false } = {}) {
    const why = d.failure || (job?.state === 'queued' && job.nextRunAt ? job.cause : null);
    // The block of the cause says why. The stage that failed does not say it again.
    const said = !!cause && !!(why || d.error || d.cause) && d.state !== 'succeeded';
    // A delivery that runs again keeps the failure of its earlier attempt. It is about now only while a cause or the
    // next automatic attempt waits; a retry by a person clears the error of the job.
    const resumed = !!d.failure && ['pending', 'running'].includes(d.state) && !V.causes.CODES[d.failure.code]?.waits &&
      !(job?.state === 'queued' && job.error);
    const list = (place ? endpoints : endpoints ?? d.endpoints) || [];
    const after = (d.rollbackEndpoints || []).filter((e) => !place || e.bindingId === place.bindingId);
    return html`${proofChain(d, place, { worker, propagation, job, waiting, said })}
    ${worker && html`<p class="muted">Last contact with the computer: ${when(worker.last_seen, { none: 'Not reported' })}.</p>`}
    ${said && resumed ? V.causes.earlier(d.failure) : said && V.causes.block(why, { wide: true, step: !repair, text: d.error || d.cause, queued: job?.state === 'queued', nextRunAt: job?.nextRunAt, stepRetry: why?.evidence?.stepRetry || job?.cause?.evidence?.stepRetry,
      again, rebind, prominent, ...serviceOf(binding?.kind || place?.kind, binding?.params || placeParams(place), worker), tone: d.state === 'rolled_back' ? 'warning' : 'error', retry, key: `${d.id}-${place?.bindingId || 'all'}`, certificateHref: `#certificates/${d.certificateId}`, consumerHref: `#consumers/${d.consumerId}`, setupHref: setupHref(d, place) })}
    ${list.map((e) => endpointBlock(e, d, versions, worker))}
    ${!list.length && place?.configuredFingerprint === '' && html`<p class="muted">${storePlace(place) ? 'Not found in the store' : emptySelectionLabel(place.kind)}. Read back ${when(place.configuredReadAt)}.</p>`}
    ${after.length
      ? html`<h3 class="subheading">After the rollback</h3>
          ${after.map(
            (e) =>
              html`<div class="endpoint">
                <h4>${e.host}:${e.port} <span class="muted">server name ${e.sni}</span></h4>
                <dl class="endpoint-facts">
                  <div><dt>Served on the wire</dt><dd>${leafIdentity(e.servedFingerprint, versions, e, worker, undefined, d)}${servedExpiry(e)}<small>${e.checkedAt ? when(e.checkedAt, { utc: true }) : ''}</small></dd></div>
                </dl>
                <dl class="endpoint-results">
                  <div><dt>Chain</dt><dd>${chip(...(CHAIN[e.chainResult] || ['neutral', 'Not checked']))}</dd></div>
                  <div><dt>Name</dt><dd>${nameCheck(e)}</dd></div>
                </dl>
                ${systemSaid(e.error)}
              </div>`,
          )}`
      : ''}`;
  }

  // ---- confirmation dialogs -------------------------------------------------------------------
  /**
   * A confirmation dialog around one request, which becomes an approval dialog when the server says the
   * action needs an approval nobody has given (approvals.js). The idempotency key belongs to the request
   * body: pressing the button again after an unclear answer sends the same key, so the work cannot start
   * twice, while a changed choice sends a new one.
   */
  const confirmAction = (spec) => V.approvals.perform(spec);

  V.pieces = { storePlace, serviceOf, placeParams, STEP_WORDS, CHAIN, leafCheck, nameCheck, deliveryAccess, proofChain, endpointBlock, inspectedWorker, servedExpiry, deliveryBody, confirmAction, stageEvidence };
  void put;
})();
