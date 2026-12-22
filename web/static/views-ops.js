// Deliveries, jobs and history: what happened, step by step, with the evidence.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, chip, when, ago, title, empty, panel, table, fit, facts, environment, date, may, roleReason, button, linkButton, utcText, $ } = V.ui;
  const { model, api, pieces } = V;
  const views = (V.views = V.views || {});
  const load = (name, params) => api.call(name, { params });

  // ---- deliveries -----------------------------------------------------------------------------
  const MODE_WORDS = { deploy: 'Deliver and select', import: 'Import only' };
  // A certificate store is installed and read back, never selected. A delivery to stores and services keeps both.
  const storeCount = (d) => (d.bindings || []).filter(pieces.storePlace).length;
  function modeWords(d) {
    const stores = d.mode === 'deploy' ? storeCount(d) : 0;
    if (!stores) return MODE_WORDS[d.mode] || d.mode;
    return stores === d.bindings.length ? 'Install in the certificate store' : 'Deliver and select (certificate store: install only)';
  }
  function noCheckYet(d) {
    const stores = storeCount(d);
    if (stores && stores === d.bindings.length) return empty('No live check', 'A certificate store has no live check. The agent reads the store back on the host instead.');
    if (d.bindings?.length && d.bindings.every(p => model.isUnchecked(p)))
      return empty('No live check', 'VERNIMP cannot see over the network which certificate this service uses. Connect a client to check it.');
    if (d.bindings?.length && d.bindings.every(p => p.readBackOnly))
      return empty('Read-back only', 'A TLS check cannot confirm this selection. Review the target’s configuration above.');
    return empty('No check yet', stores
      ? 'Endpoints are checked live after the certificate is selected. A certificate store has no live check.'
      : 'Endpoints are checked live after the certificate is selected.');
  }

  function consumerLink(d) {
    return d.consumerRemoved
      ? html`${d.consumerName} <span class="muted">(removed)</span>`
      : html`<a href="#consumers/${d.consumerId}">${d.consumerName}</a>`;
  }

  const deliveryPlace = (d) => (d.bindings?.length === 1 ? d.bindings[0] : null);
  const deliverySpec = (retired) => ({
    caption: retired ? 'Retired deliveries' : 'Deliveries', noun: 'deliveries', placeholder: 'Search certificate, consumer, state or cause', sort: '-changed',
    prefix: retired && 'retired',
    search: (d) => [d.certificateName, d.consumerName, `Version ${d.versionNumber}`, modeWords(d), model.deliveryLabel(d, deliveryPlace(d))[1], d.objectName, d.error, d.cause,
      d.failure?.summary, d.bindings?.map((b) => b.binding)],
    ids: (d) => [d.id, d.jobId, d.certificateId, d.consumerId],
    filters: [
      { id: 'state', label: 'Filter by state', all: 'All states', value: (d) => model.deliveryLabel(d, deliveryPlace(d))[1] },
      { id: 'mode', label: 'Filter by mode', all: 'All modes', value: modeWords },
    ],
    period: { label: 'Filter by last change', value: (d) => d.updatedAt },
    columns: [
      { id: 'certificate', label: 'Certificate', locked: true, value: (d) => d.certificateName, cell: (d) => html`<a href="#deployments/${d.id}"><strong>${d.certificateName}</strong></a>` },
      { id: 'consumer', label: 'Consumer', value: (d) => d.consumerName, cell: consumerLink },
      { id: 'version', label: 'Version', fit: true, type: 'number', value: (d) => d.versionNumber, cell: (d) => `Version ${d.versionNumber}` },
      { id: 'mode', label: 'Mode', fit: true, value: modeWords, cell: modeWords },
      { id: 'state', label: 'State', type: 'severity', value: (d) => V.tables.urgency(model.deliveryLabel(d, deliveryPlace(d))[0]),
        cell: (d) => html`${pieces.deliveryChip(d, deliveryPlace(d))}${(model.isParked(d) || d.state === 'rolled_back') && html`<small>${V.causes.sentence(d.failure, d.error || d.cause)}</small>`}
          ${may('manage') && !d.consumerRemoved && !d.retired && (model.isParked(d) || d.state === 'pending') &&
            html`<small><a href="#deployments/${d.id}">Review stop options<span class="visually-hidden"> for ${d.certificateName} on ${d.consumerName}, version ${d.versionNumber}</span></a></small>`}` },
      { id: 'changed', label: 'Last change', fit: true, type: 'date', value: (d) => d.updatedAt, cell: (d) => when(d.updatedAt) },
      { id: 'bindings', label: 'Bindings', optional: true, value: (d) => d.bindings?.map((b) => b.binding).join(', '),
        cell: (d) => html`${(d.bindings || []).map((b) => html`<small>${b.binding}</small>`)}` },
      V.tables.plain('object', 'Name on the target', (d) => d.objectName),
      V.tables.time('selected', 'Selected', (d) => d.boundAt, 'Not yet'),
      V.tables.time('verified', 'Verified', (d) => d.verifiedAt, 'Not yet'),
    ],
  });

  views.deployments = {
    section: 'deployments',
    title: 'Deliveries',
    load: () => load('deployments'),
    busy: ({ deployments }) => deployments.some((d) => model.isActive(d)),
    render({ deployments }) {
      const current = deployments.filter((d) => !d.retired);
      const retired = deployments.filter((d) => d.retired);
      const past = deliverySpec(true);
      const asked = retired.length > 0 && Object.keys(V.tables.params('retired-delivery', past)).some((name) => name !== 'sort');
      return html`${title('Deliveries', 'Open a delivery to see what happened at each stage.')}
        ${panel('Deliveries', current.length ? V.tables.list('delivery', current, deliverySpec(false))
          : retired.length ? empty('No current deliveries', 'Retired attempts are in the history below.')
          : empty('Nothing has been delivered yet', 'A delivery starts from a consumer, once a certificate is issued and bound.', linkButton('Open consumers', '#consumers')), { count: current.length })}
        ${retired.length > 0 && html`<details class="destination" data-detail="retired-deliveries" ${asked && html`open`}>
          <summary>Retired deliveries (${retired.length})</summary>${V.tables.list('retired-delivery', retired, past)}</details>`}`;
    },
  };

  views.deployment = {
    section: 'deployments',
    parent: ['deployments', 'Deliveries'],
    title: (d) => `${d.certificateName} on ${d.consumerName}`,
    async load({ id }) {
      const d = await load('deployment', { id });
      // Retired attempts and archived deliveries have self-contained history. The consumer may have
      // since left inventory or its name may now belong to a different ID.
      if (d.retired || d.consumerRemoved) return d;
      const [certificate, consumer, { adapters }, { teams }] = await Promise.all([
        load('certificate', { id: d.certificateId }), load('consumer', { id: d.consumerId }), load('adapters'), V.teamAccess(),
      ]);
      const manifest = adapters.find((a) => a.type === consumer.adapterType);
      const propagation = manifest?.capabilities.verification_propagation_delay_ns;
      const hasWorker = manifest?.capabilities.async_external_actor;
      const showWorker = hasWorker && V.ui.role() !== 'scoped';
      const successorIds = [...new Set([d.supersededBy, ...d.bindings.map((p) => p.supersededBy)].filter(Boolean))];
      // A broken job record must not hide the delivery's own observations.
      // Keep session, permission and maintenance errors on the normal error path.
      const needsJob = (propagation || hasWorker) && d.jobId;
      const [job, profiles, workers, successorNames] = await Promise.all([
        needsJob ? load('job', { id: d.jobId }).catch((error) => {
          if (error instanceof api.ApiError && error.status === 500) return null;
          throw error;
        }) : null,
        showWorker ? load('connectionProfiles') : null, showWorker ? load('hosts') : null,
        Promise.all(successorIds.map(async (id) => {
          const successor = await load('deployment', { id }).catch(() => null);
          return [id, successor && `${successor.certificateName}, version ${successor.versionNumber}`];
        })),
      ]);
      const profile = profiles && model.connectionFor(consumer, manifest, profiles.connectionProfiles);
      const host = profile && workers.hosts.find((h) => h.connection_profile_id === profile.id);
      const worker = host && (d.endpoints?.length || d.observations?.length || d.rollbackEndpoints?.length) ? await pieces.inspectedWorker(host) : host;
      const teamManaged = certificate.ownerTeamId === consumer.ownerTeamId && V.teamCanManageConsumer(teams, consumer);
      const setupConsumer = { ...consumer, manifest, worker, teamManaged };
      return { ...d, versions: certificate.versions, propagation, job, jobUnavailable: !!needsJob && !job, teamManaged, successorNames: Object.fromEntries(successorNames), worker, setupConsumer };
    },
    busy: (d) => model.isActive(d),
    render(d) {
      if (d.retired) {
        return html`${title(`${d.certificateName} on ${d.consumerName}`, `Version ${d.versionNumber}`,
          !d.consumerRemoved && may('manage') && linkButton('Review consumer', `#consumers/${d.consumerId}`))}
          <p class="next-step" role="status"><strong>Delivery retired.</strong> The job was cancelled before it changed the target. It will not run again.</p>
          ${facts([
            ['State', pieces.deliveryChip(d)],
            ['Certificate', html`<a href="#certificates/${d.certificateId}">${d.certificateName}</a>`],
            ['Consumer', consumerLink(d)],
            ['Job', html`<a href="#jobs/${d.jobId}">Open the job and its steps</a>`],
            ['Last change', when(d.updatedAt, { utc: true })],
          ])}
          ${d.bindings.length > 0 && panel('Original plan', html`<ul>${d.bindings.map((p) => html`<li>${p.binding}</li>`)}</ul>`)}
          ${(d.failure || d.error || d.cause) && html`<details><summary>Why the attempt stopped</summary><p>${V.causes.sentence(d.failure, d.error || d.cause)}</p></details>`}`;
      }
      // The server offers retirement only for a stopped delivery whose places were all removed before it
      // changed anything. Then a retry has nowhere to deliver, so Retire takes its place. Who may retire is
      // the server's answer for this person (a global administrator, or a team manager it admits): the
      // console adds no role check of its own and infers nothing from the delivery's state.
      const readOnly = d.consumerRemoved || d.jobUnavailable;
      const retirable = !readOnly && d.actions?.retire?.allowed === true;
      const retireButton = retirable ? button('Retire delivery…', { action: 'retire-delivery', data: { deployment: d.id }, tone: 'primary' }) : '';
      const stop = !readOnly && !retirable && (model.isActive(d) || model.isParked(d)) && d.actions?.stop;
      const stopButton = stop?.allowed === true ? button('Stop delivery…', { action: 'stop-delivery', data: { deployment: d.id } }) : '';
      const waiting = !readOnly && !retirable && model.isParked(d) && !model.superseded(d) && V.firstSetup?.waitingCause(d.failure?.code);
      const matches = waiting && d.setupConsumer?.bindings?.filter((b) => b.certificateId === d.certificateId &&
        model.bindingDelivery(b)?.id === d.id && V.firstSetup?.stoppedFor(d.setupConsumer, b)?.waiting);
      const setup = matches?.length === 1 && matches[0];
      const restriction = model.isParked(d) && model.retryRestriction(d);
      const replace = !retirable && restriction === 'replace';
      const affected = replace && d.setupConsumer?.bindings?.filter((b) => model.nameBlockedBinding(d, b));
      const pairing = affected?.length === 1 && affected[0];
      const retry = !readOnly && model.isParked(d) && d.mode && !restriction && !retirable && !waiting;
      const retryButton = retry ? button('Retry delivery', { action: 'retry-delivery', data: { consumer: d.consumerId, deployment: d.id }, tone: 'primary', ...pieces.deliveryAccess(d.mode, d.teamManaged) }) : '';
      const rollbackButton = !readOnly && may('manage') && d.actions?.rollback?.allowed && !d.actions?.checkUpload?.allowed
        ? button('Roll back delivery', { action: 'rollback-delivery' }) : '';
      const withCause = V.causes.wants(d.failure) === 'retry';
      const primary = readOnly ? '' : replace
        ? pairing ? linkButton('Review LDAPS binding', `#consumers/${d.consumerId}?binding=${encodeURIComponent(pairing.id)}`, 'primary')
          : linkButton('Review bindings', `#consumers/${d.consumerId}`, 'primary')
        : waiting
        ? (setup && V.firstSetup.control(d.setupConsumer, setup)) || linkButton('Open consumer', `#consumers/${d.consumerId}`, 'primary')
        : withCause ? '' : retryButton;
      const places = d.bindings.length ? d.bindings : [null];
      const successorLink = (id) => html`<a href="#deployments/${id}">${d.successorNames?.[id] || 'Open superseding delivery'}</a>`;
      return html`${title(`${d.certificateName} on ${d.consumerName}`, `Version ${d.versionNumber}, ${modeWords(d)}`,
        (primary || rollbackButton || retireButton || stopButton) && html`${primary}${rollbackButton}${retireButton}${stopButton}`)}
        ${facts([
          ['State', pieces.deliveryChip(d, d.bindings.length === 1 ? d.bindings[0] : null)],
          ...(stop ? [['Stop delivery', stop.allowed
            ? 'No write has started. Stopping ends this attempt and keeps all bindings.'
            : stop.reason]] : []),
          ...(d.supersededBy ? [['Superseded by', successorLink(d.supersededBy)]] : []),
          ['Certificate object on the system', html`<code>${d.objectName}</code>`],
          ['Certificate', html`<a href="#certificates/${d.certificateId}">${d.certificateName}</a>`, `Version ${d.versionNumber}`],
          ['Consumer', consumerLink(d)],
          ...(d.worker ? [['Host', html`<a href="#hosts/${d.worker.id}">${d.worker.hostname}</a>`]] : []),
          ['Job', d.jobUnavailable ? 'Details unavailable' : html`<a href="#jobs/${d.jobId}">Open the job and its steps</a>`, d.rollbackJobId ? html`Rollback job: <a href="#jobs/${d.rollbackJobId}">open</a>` : ''],
          ['Last change', when(d.updatedAt, { utc: true })],
        ])}
        ${model.isActive(d) && html`<p class="next-step" role="status"><strong>In progress.</strong> This page updates by itself.</p>`}
        ${d.jobUnavailable && html`<div class="next-step" role="status"><strong>Job details are unavailable.</strong>
          You can still review the recorded delivery and its checks. Reload to check whether actions are available again.
          ${button('Reload delivery', { action: 'reload-view' })}</div>`}
        ${!d.jobUnavailable && model.isParked(d) && html`<p class="next-step" role="status" id="delivery-next-step">${retirable
          ? html`<strong>Nothing is left to deliver.</strong> Retire this attempt to close the job. No approval or retry is needed. The history stays and nothing is sent to the target.`
          : waiting ? setup ? V.firstSetup.stoppedFor(d.setupConsumer, setup).note : 'Open the consumer to check the LDAPS binding before delivery.'
          : replace ? pairing && (may('manage') || d.teamManaged)
            ? html`To stop delivering this certificate, choose <strong>Remove binding…</strong> on the LDAPS binding. The service keeps its installed certificate.`
            : 'Review the LDAPS binding with its owner. Retrying this version cannot add the missing DNS name.'
          : d.failure?.code === 'service_apply_unknown'
          ? html`<a href="#jobs/${d.jobId}">Review activation in the job</a> before starting another delivery.`
          : retry ? html`Retry resumes this job with version ${d.versionNumber}. It never orders a certificate. ${d.bindings.length > 1 && `This job covers ${d.bindings.length} bindings.`}`
            : 'Review the job and the affected bindings before starting another delivery.'}
          ${!may('manage') && !waiting && !replace && ' An administrator must grant any missing production approval.'}</p>`}
        ${places.map((p, i) =>
          panel(p ? (pieces.storePlace(p) ? model.placeLabel({ kind: p.kind }) : p.binding) : 'Delivery', html`${p?.supersededBy && p.supersededBy !== d.supersededBy && html`<p>Superseded by ${successorLink(p.supersededBy)}.</p>`}
            ${pieces.deliveryBody(d, { retry: withCause ? retryButton : '', cause: !d.jobUnavailable && i === 0 && !retirable && !waiting, waiting, place: p, versions: d.versions, worker: d.worker, propagation: d.propagation, job: d.job, endpoints: p ? d.endpoints.filter((e) => e.bindingId === p.bindingId) : d.endpoints })}
            ${!readOnly && d.actions?.checkUpload?.allowed && p?.state === 'binding' && !p.supersededBy &&
              button('Check upload', { action: 'check-parked-upload', data: { binding: p.bindingId } })}`,
            { id: 'place-' + (p ? p.bindingId : 'none'), actions: p && !d.consumerRemoved && !retirable && linkButton('Open binding', `#consumers/${d.consumerId}?binding=${encodeURIComponent(p.bindingId)}`) }),
        )}
        ${panel('Every check made', d.observations.length
          ? table([fit('Time'), 'Endpoint', 'Served on the wire', fit('Fingerprint'), fit('Chain'), fit('Name')],
              d.observations.map((o) => [
                when(o.checkedAt, { utc: true }),
                html`<code>${o.host}:${o.port}</code>`,
                html`${V.ui.leafIdentity(o.servedFingerprint, d.versions, o, d.worker, 'Not observed', d)}${pieces.servedExpiry(o)}`,
                model.placeOf(d, o.bindingId)?.readBackOnly ? chip('neutral', 'Historical check only')
                  : pieces.leafCheck(o, o.fingerprintMatch, 'Matches', 'Differs'),
                pieces.CHAIN[o.chainResult] ? chip(...pieces.CHAIN[o.chainResult]) : chip('neutral', o.chainResult || 'Not checked'),
                pieces.nameCheck(o),
              ]), 'All endpoint checks of this delivery')
          : noCheckYet(d), { count: d.observations.length })}`;
    },
  };

  // ---- ending one delivery before a write -------------------------------------------------------
  // Offered only where the server's delivery view says it may. Shown once: the server
  // checks everything again, a refusal says why and is not offered again, and when no answer came the
  // delivery is read back before anything else is tried.
  const retireKey = api.keyed();
  /** The server's reason, without the delivery's internal ID it starts with. */
  const retireRefusal = (failure) => {
    const reason = V.forms.plain(String(failure?.message || '').replace(/^(conflict:\s*)?delivery \S+ was not retired:\s*/i, ''));
    return reason || 'The server refused without a reason.';
  };
  V.actions.register('retire-delivery', (el) => confirmClosure(el, 'retire'));
  V.actions.register('stop-delivery', (el) => confirmClosure(el, 'stop'));
  function confirmClosure(el, action) {
    const d = V.current?.data;
    if (!d || d.retired || d.id !== el.dataset.deployment || d.actions?.[action]?.allowed !== true) return;
    const stop = action === 'stop';
    const label = stop ? 'Stop delivery' : 'Retire delivery';
    const { openModal, closeModal, toast } = V.ui;
    const root = openModal(html`<h2 id="modal-title">${stop ? 'Stop this delivery?' : 'Retire this delivery?'}</h2>
      <p>Delivery of <strong class="break">${d.certificateName}</strong>, version ${d.versionNumber}, to <strong class="break">${d.consumerName}</strong>. ${stop ? 'No write has started.' : 'It stopped, and every place it planned was removed before it changed anything.'}</p>
      <ul class="spaced-list" id="retire-effects">
        ${stop && html`<li>This stops the entire attempt${d.bindings.length > 1 && ` across ${d.bindings.length} bindings`}. All bindings stay in place for future deliveries.</li>`}
        <li>Its record, plan and history stay in Deliveries and History.</li>
        <li>${stop ? 'The job is cancelled. You can’t retry it.' : 'It is not retried. Its job is cancelled.'}</li>
        <li>Nothing is sent to ${d.consumerName} and nothing on it changes.</li>
        <li>The delivery alert for this certificate on ${d.consumerName} closes if no other unresolved failure stands behind it.</li>
      </ul>
      <div id="retire-outcome" role="alert" tabindex="-1"></div>
      <div class="dialog-footer" id="retire-footer">
        <button type="button" id="retire-cancel">Cancel</button>
        <button type="button" class="${stop ? 'danger' : 'primary'}" id="retire-submit">${label}</button>
      </div>`);
    const outcome = $('#retire-outcome', root);
    const footer = $('#retire-footer', root);
    const submit = $('#retire-submit', root);
    $('#retire-cancel', root).onclick = closeModal;
    // After a refusal or an unknown outcome the only way on is to read the delivery again.
    const settleWith = (markup, label) => {
      put(outcome, markup);
      put(footer, html`<button type="button" class="primary" id="retire-reload">${label}</button>`);
      $('#retire-reload', root).onclick = () => {
        closeModal();
        V.app.reload();
      };
      outcome.focus();
    };
    const unknown = (reason) => settleWith(html`<div class="notice"><p><strong>The outcome is unknown.</strong> ${reason}</p>
      <p>The delivery may or may not have been ${stop ? 'stopped' : 'retired'}. Reload it to see its state before trying again.</p></div>`, 'Reload delivery');
    let sent = false;
    submit.onclick = async () => {
      if (sent) return;
      sent = true;
      submit.disabled = true;
      submit.textContent = stop ? 'Stopping…' : 'Retiring…';
      const params = { id: d.id };
      $('#retire-cancel', root).disabled = true;
      let result;
      try {
        result = await api.call(stop ? 'stopDeployment' : 'retireDeployment', { params, idempotencyKey: retireKey(params, action) });
      } catch (failure) {
        if (!submit.isConnected) return;
        if (failure?.status === 401) {
          // The shell asks for the sign-in; nothing was done, so the same request may be sent again.
          sent = false;
          submit.disabled = false;
          $('#retire-cancel', root).disabled = false;
          submit.textContent = label;
          return;
        }
        if (failure?.outcomeUnknown)
          return unknown(failure.unreachable ? 'No answer came from the server.' : V.forms.plain(failure.message));
        return settleWith(html`<div class="notice"><p><strong>The delivery was not ${stop ? 'stopped' : 'retired'}.</strong> ${retireRefusal(failure)}</p>
          <p>Nothing was changed. Reload the delivery to see what the server offers now.</p></div>`, 'Reload delivery');
      }
      if (!d.jobId || result?.deploymentId !== d.id || result.jobId !== d.jobId ||
          result.state !== 'failed' || typeof result.alertClosed !== 'boolean') {
        if (submit.isConnected) unknown('The reply did not confirm this delivery and job.');
        return;
      }
      retireKey.forget(params, action);
      if (!submit.isConnected) return;
      closeModal();
      toast(`${stop ? 'Delivery stopped. All bindings stay in place.' : 'Delivery retired.'} Its history is kept and nothing was sent to ${d.consumerName}.${result?.alertClosed === true ? ' Its delivery alert was closed.' : ''}`, { tone: 'success' });
      V.app.refreshAlerts?.();
      V.app.reload();
    };
    $('#retire-cancel', root).focus();
  }

  // ---- jobs -----------------------------------------------------------------------------------
  const KIND_WORDS = { discovery_ct_poll: 'Check public certificate logs', discovery_scan: 'Scan for certificates', retire_import: 'Remove a superseded certificate import', issue: 'Order a certificate', deploy: 'Deliver a certificate', initialize_binding: 'Set up a binding for the first time', preflight_binding: 'Check a binding before its first setup', rollback: 'Roll back a delivery', read_back_delivery: 'Read the selected certificate', inspect_host: 'Inspect a host', windows_dns_cleanup: 'Remove a Windows DNS challenge' };
  const JOB_STATE = {
    queued: ['neutral', 'Queued'],
    running: ['info', 'Running'],
    succeeded: ['success', 'Succeeded'],
    failed: ['error', 'Failed'],
    needs_attention: ['error', 'Needs attention'],
    cancelled: ['neutral', 'Cancelled'],
  };
  const jobChip = (state) => chip(...(JOB_STATE[state] || ['neutral', state]));
  const selection = (job) => job.kind === 'initialize_binding' && job.subjectType === 'binding';
  const jobTitle = (job) => selection(job) ? 'Select the current LDAPS certificate' : KIND_WORDS[job.kind] || job.kind;

  // A preparation has no delivery to link to. Only its spent approval
  // identifies the consumer, binding and the time allowed for a retry.
  async function selectionSubjects(names, jobs) {
    const marked = jobs.filter(selection);
    if (!marked.length || !V.firstSetup?.canCheck()) return;
    const { approvals } = await load('approvals').catch(() => ({ approvals: [] }));
    const byId = new Map(approvals.map((a) => [a.id, a]));
    for (const job of marked) {
      const approval = byId.get(job.approvalId);
      if (approval?.action !== 'initialize_binding' || approval.usedBy !== job.id) continue;
      const id = (type) => approval.objects?.find(o => o.type === type)?.id;
      if (id('binding') !== job.subjectId) continue;
      const consumer = names.get('consumer' + id('consumer'));
      if (!consumer) continue;
      const href = V.firstSetup.href(id('consumer'), job.subjectId);
      names.set('binding' + job.subjectId, { name: `LDAPS on ${consumer.name}`, href });
      job.retryUntil = Date.parse(approval.usedAt) + 24 * 60 * 60 * 1000;
    }
  }
  const STEP_STATE = {
    pending: ['neutral', 'Not started'],
    intended: ['info', 'Started, outcome not recorded yet'],
    unknown: ['warning', 'Outcome unknown. It is read back before anything is repeated'],
    retry: ['warning', 'Attempt failed'],
    waiting: ['info', 'Waiting for the other side'],
    succeeded: ['success', 'Done'],
    failed_terminal: ['error', 'Failed'],
  };

  async function jobSubjects() {
    const [c, k, d, w] = await Promise.all([load('certificates'), load('consumers'), load('deployments'),
      V.ui.role() === 'scoped' ? { hosts: [] } : load('hosts')]);
    const names = new Map();
    for (const x of c.certificates) names.set('certificate' + x.id, { name: x.name, href: `#certificates/${x.id}`, team: x.ownerTeamId });
    for (const x of k.consumers) names.set('consumer' + x.id, { name: x.name, href: `#consumers/${x.id}`, consumer: x });
    for (const x of d.deployments) {
      const team = names.get('certificate' + x.certificateId)?.team;
      names.set('deployment' + x.id, { name: `${x.certificateName} on ${x.consumerName}`, href: `#deployments/${x.id}`,
        mode: x.mode, team, consumer: names.get('consumer' + x.consumerId)?.consumer,
        deployment: x });
    }
    for (const x of w.hosts) names.set('worker_host' + x.id, { name: x.hostname, href: `#hosts/${x.id}` });
    return names;
  }
  /**
   * A delivery job can finish while the live check of what it delivered still found a problem. The job
   * row says so next to "Succeeded", in the words of the Deliveries page, so the two never disagree.
   */
  function liveCheckAfter(names, j) {
    if (j.kind !== 'deploy' || j.state !== 'succeeded' || j.subjectType !== 'deployment') return '';
    const subject = names.get('deployment' + j.subjectId);
    const d = subject?.deployment;
    if (!d || d.state !== 'succeeded') return '';
    const [tone, label] = model.deliveryLabel(d);
    if (tone !== 'warning' && tone !== 'error') return '';
    return html`<small><a href="${subject.href}">Delivered · Live check: ${label}</a></small>`;
  }
  const ctWaiting = (job) => job.kind === 'discovery_ct_poll' && job.state === 'queued' && job.nextRunAt &&
    job.cause?.code === 'discovery_ct_poll_failed';
  const ctScheduled = (job) => job.kind === 'discovery_ct_poll' && job.state === 'queued' && !job.cause;
  const discoveryRun = (job) => ['discovery_scan', 'discovery_ct_poll'].includes(job.kind);

  // An operator retry or cancellation can still carry the previous cause.
  // Only describe the phase when the job state agrees with that evidence.
  function stepRetryStatus(job) {
    const retry = job.cause?.evidence?.stepRetry;
    if (!retry || !['issue', 'deploy'].includes(job.kind)) return '';
    const { attempts, limit, phase } = retry;
    if (!Number.isSafeInteger(attempts) || !Number.isSafeInteger(limit) || attempts < 1 || attempts > limit) return '';
    if (job.state === 'needs_attention' && phase === 'exhausted' && attempts === limit)
      return `This step reached its limit of ${limit} ${limit === 1 ? 'attempt' : 'attempts'}.`;
    if (job.state !== 'queued' || !job.nextRunAt || attempts >= limit || !['quick', 'slow'].includes(phase)) return '';
    return `Automatic attempt ${attempts + 1} of ${limit} for this step.${phase === 'slow' ? ' VERNIMP is waiting longer between attempts.' : ''}`;
  }

  function retryLine(job) {
    const text = stepRetryStatus(job);
    return text && html`<small>${text}</small>`;
  }

  // Reuse labels for this visit, never across navigation or a change of session.
  const discoveryLabels = new WeakMap();
  async function discoverySubjects(names, jobs, route) {
    if (V.ui.role() === 'scoped') return;
    let labels = discoveryLabels.get(route);
    const now = V.ui.clock.now();
    if (!labels || labels.session !== V.app.session || now < labels.at || now - labels.at >= 30000) {
      labels = { session: V.app.session, at: now };
      discoveryLabels.set(route, labels);
    }
    await Promise.all([
      ['discovery_ct_poll', 'discovery_ct_watch', 'discoveryCTWatches'],
      ['discovery_scan', 'discovery_scan_job', 'discoveryScanJobs'],
    ].map(async ([kind, type, endpoint]) => {
      if (!jobs.some((j) => j.kind === kind)) return;
      // A deleted schedule or an unavailable name must not hide job history.
      labels[endpoint] ??= load(endpoint).then((list) => list.items || [], () => []);
      for (const x of await labels[endpoint]) names.set(type + x.id, {
        name: x.domain || x.name, href: x.domain ? `#discovery/ct-watches/${encodeURIComponent(x.id)}` : '#discovery/scan-jobs',
      });
    }));
  }

  function discoveryJobLinks(job) {
    const ct = job.kind === 'discovery_ct_poll';
    if (!ct && job.kind !== 'discovery_scan') return '';
    return html`<div class="actions">
      ${!ct && linkButton('Scan results', `#discovery/scan-runs/${encodeURIComponent(job.id)}`)}
      ${linkButton(ct ? 'Manage watches' : 'Scan jobs', ct ? '#discovery/ct-watches' : '#discovery/scan-jobs')}
    </div>`;
  }

  const subject = (names, job) => {
    const s = names.get(job.subjectType + job.subjectId);
    return s ? html`<a href="${s.href}">${s.name}</a>` : job.subjectName || html`<code>${job.subjectId}</code>`;
  };

  V.jobWords = Object.assign((kind) => KIND_WORDS[kind] || kind, { KIND_WORDS, jobSubjects, subject });

  // The server searches, filters and sorts: the list keeps growing and the page holds only a part of it.
  const jobSpec = (names, data = {}) => ({
    caption: 'Jobs', noun: 'jobs', placeholder: 'Search job, subject or cause', sort: '-created',
    filters: [
      { id: 'state', label: 'Filter by state', all: 'All states', options: Object.entries(JOB_STATE).map(([state, [, label]]) => [state, label]) },
      { id: 'kind', label: 'Filter by type', all: 'All types', options: Object.entries(KIND_WORDS).sort(([, a], [, b]) => a.localeCompare(b)) },
    ],
    period: { label: 'Filter by start' },
    columns: [
      { id: 'kind', label: 'Job', sort: true, locked: true, cell: (j) => html`<a href="#jobs/${j.id}"><strong>${jobTitle(j)}</strong></a>` },
      { id: 'subject', label: 'Subject', sort: true, cell: (j) => subject(names, j) },
      { id: 'state', label: 'State', sort: true, type: 'severity', cell: (j) => html`${jobChip(j.state)}${ctWaiting(j) ? html`<small>Waiting for the next attempt</small>` : !ctScheduled(j) && (j.cause || j.error) && !(discoveryRun(j) && j.state === 'cancelled') && html`<small>${V.causes.sentence(j.cause, j.error)}</small>`}
        ${retryLine(j)}
        ${j.issueRecovery && html`<small>${model.issueGuidance[model.issueRecovery(j)]}</small>`}
        ${liveCheckAfter(names, j)}` },
      { id: 'created', label: 'Started', sort: true, fit: true, type: 'date', cell: (j) => when(j.createdAt) },
      { id: 'next', label: 'Next attempt', sort: true, fit: true, type: 'date', first: 'asc',
        cell: (j) => (j.state === 'queued' && j.nextRunAt ? when(j.nextRunAt) : html`<span class="muted" aria-label="None scheduled">—</span>`) },
      { id: 'updated', label: 'Last change', sort: true, fit: true, type: 'date', optional: true, cell: (j) => when(j.updatedAt) },
      { id: 'approval', label: 'Runs under approval', optional: true, cell: (j) => (j.approvalId ? html`<code class="break">${j.approvalId}</code>` : html`<span class="muted">—</span>`) },
      { id: 'id', label: 'Job ID', optional: true, cell: (j) => html`<code class="break">${j.id}</code>` },
    ],
    remote: {
      total: data.total ?? data.jobs?.length, all: data.all ?? data.jobs?.length,
      // A search keeps the names the page has. The next automatic refresh reads them again.
      load: () => readJobs(jobsRoute, names),
      spec: (next) => [next.jobs, jobSpec(next.names, next)],
    },
  });
  let jobsRoute = {};
  async function readJobs(route, known) {
    const [page, names] = await Promise.all([V.tables.readPages('job', jobSpec(), (query) => api.call('jobs', { query }), 'jobs'), known || jobSubjects()]);
    await discoverySubjects(names, page.jobs, route);
    await selectionSubjects(names, page.jobs);
    return { ...page, names };
  }

  views.jobs = {
    section: 'jobs',
    title: 'Jobs',
    load(route = {}) {
      jobsRoute = route;
      return readJobs(route);
    },
    busy: ({ jobs }) => jobs.some((j) => ['queued', 'running'].includes(j.state)),
    render(data) {
      return html`${title('Jobs', 'The work VERNIMP does in the background: ordering, delivering, rolling back. A job that fails retries with growing waits and then stops here with its cause.')}
        ${panel('All jobs', data.all ?? data.jobs.length
          ? V.tables.list('job', data.jobs, jobSpec(data.names, data))
          : empty('No jobs yet', 'Jobs appear when a certificate is ordered or delivered.'))}`;
    },
  };

  /** The check of the one binding a stopped delivery or first setup concerns, for causes that lead there. */
  function setupHref(j) {
    if (selection(j)) return j.names.get('binding' + j.subjectId)?.href || '';
    const d = j.delivery?.deployment;
    const places = d?.bindings || [];
    if (!d || d.retired || model.superseded(d)) return '';
    if (places.length === 1 && V.firstSetup) return V.firstSetup.href(d.consumerId, places[0].bindingId);
    return d.consumerId ? `#consumers/${encodeURIComponent(d.consumerId)}` : '';
  }

  views.job = {
    section: 'jobs',
    parent: ['jobs', 'Jobs'],
    title: jobTitle,
    async load(route) {
      const { id } = route;
      const [job, names, { teams }] = await Promise.all([load('job', { id }), jobSubjects(), V.teamAccess()]);
      await discoverySubjects(names, [job], route);
      await selectionSubjects(names, [job]);
      const delivery = ['deploy', 'rollback', 'initialize_binding'].includes(job.kind) && job.subjectType === 'deployment' && names.get('deployment' + job.subjectId);
      // The order check includes every destination and connection. Team membership alone cannot prove it.
      const certificate = job.kind === 'issue' && job.subjectType === 'certificate' && model.isParked(job)
        ? await load(job.approvalQuestion?.action === 'standing' ? 'certificateWithDestinations' : 'certificate', { id: job.subjectId }) : null;
      return { ...job, names, delivery, renewalCertificate: certificate?.latestIssueJob?.id === job.id ? certificate : null, orderPermission: certificate?.actions?.forceRenew, adcsRequest: certificate?.adcsRequest,
        teamManaged: !!delivery?.team && delivery.team === delivery.consumer?.ownerTeamId && V.teamCanManageConsumer(teams, delivery.consumer) };
    },
    busy: (j) => ['queued', 'running'].includes(j.state),
    render(j) {
      const adminAction = ['issue', 'retire_import'].includes(j.kind);
      const recovery = model.issueRecovery(j, j.adcsRequest);
      // A first setup resumes only under its own approval and only by a global administrator; no team role stands in.
      const firstSetup = j.kind === 'initialize_binding';
      const { allowed: retryAllowed, reason: retryReason } = firstSetup ? { allowed: may('manage') && V.ui.role() !== 'scoped', reason: 'Only a global administrator can resume a first setup.' }
        : j.orderPermission && !j.approvalQuestion ? j.orderPermission : adminAction
        ? { allowed: may('manage'), reason: roleReason('manage') }
        : pieces.deliveryAccess(j.kind === 'rollback' ? 'rollback' : j.delivery?.mode, j.teamManaged);
      const applyIntent = j.cause?.code === 'service_apply_unknown' && j.cause.evidence?.applyIntent;
      const resolve = applyIntent && V.model.PARKED.includes(j.state) && !model.superseded(j.delivery?.deployment);
      const observeOnly = applyIntent && j.cause.evidence.observeOnly;
      const canStopWaiting = observeOnly && (resolve || j.state === 'queued');
      const waiting = V.model.PARKED.includes(j.state) && (!!j.approvalQuestion || /^needs approval/i.test(j.error || ''));
      const expired = selection(j) && model.isParked(j) && V.ui.clock.now() >= j.retryUntil;
      const showRetry = !expired && !V.firstSetup?.waitingCause(j.cause?.code) && model.canRetryJob(j, j.delivery?.deployment, j.adcsRequest);
      const retryLabel = firstSetup ? 'Resume first setup' : j.approvalQuestion?.action === 'standing' ? 'Approve unattended renewal…'
        : waiting && may('manage') ? 'Approve and retry…' : recovery === 'collect' ? 'Retry original order' : j.delivery?.mode === 'import' ? 'Retry import' : 'Retry job';
      const retryButton = showRetry ? button(retryLabel, { action: 'retry-job', data: { job: j.id, kind: j.kind, mode: j.delivery?.mode || '', label: `${jobTitle(j)}: ${(j.names.get(j.subjectType + j.subjectId) || {}).name || j.subjectId}` }, tone: 'primary', allowed: retryAllowed, reason: retryReason }) : '';
      const once = showRetry && j.renewalCertificate && V.approvals.renewalButton(j.renewalCertificate, j);
      const act = once ? html`${once}${retryButton}` : retryButton;
      // With a cause from the server, the cause, the next step and its button are one block; without, the old three lines.
      const pendingPoll = ctWaiting(j);
      const stopped = (discoveryRun(j) || j.delivery?.deployment?.retired) && j.state === 'cancelled';
      const joined = !!j.cause && !pendingPoll && !stopped;
      const stepRetry = stepRetryStatus(j);
      const showNext = !(stepRetry && j.state === 'queued') && (!recovery || !!V.causes.profileStep(j.cause)) && !expired && !(firstSetup && j.cause?.code === 'approval_missing');
      const inBlock = showNext && joined && ['retry', 'approve'].includes(V.causes.wants(j.cause, { approve: act }));
      return html`${title(jobTitle(j),
          j.kind === 'discovery_ct_poll' ? 'Check public logs for certificates issued for this domain and its subdomains. A log entry can’t tell you which certificate a server is using.' : '',
          discoveryRun(j) ? html`${discoveryJobLinks(j)}${inBlock ? '' : act}` : inBlock ? '' : act)}
        ${facts([
          ['State', jobChip(j.state)],
          ['Subject', subject(j.names, j)],
          ['Started', when(j.createdAt, { utc: true })],
          ['Last change', when(j.updatedAt, { utc: true })],
          j.state === 'queued' && j.nextRunAt ? ['Next attempt', when(j.nextRunAt, { utc: true })] : null,
          stepRetry ? ['Automatic retries', stepRetry] : null,
          j.approvalId ? ['Runs under approval', html`<a href="#approvals" title="${j.approvalId}">${j.approvalId.slice(0, 12)}…</a>`, 'Production work runs only under an approval that names it.'] : null,
        ].filter(Boolean))}
        ${selection(j) && html`<p class="notice" role="status">This job only selects the current certificate.
          ${j.state === 'succeeded' ? html`Check LDAPS again before reviewing delivery. ${setupHref(j) && html`<a href="${setupHref(j)}">Open binding</a>`}`
            : expired ? 'The 24-hour retry period has ended. Ask the host administrator to check the agent journal and LDAPS selection before a new review.'
              : showRetry ? 'You can resume this job for 24 hours after approval. Delivery needs a separate review.' : 'Delivery needs a separate review.'}</p>`}
        ${j.kind === 'discovery_ct_poll' && j.cause?.code === 'discovery_ct_poll_stopped' && html`<p class="notice">This attempt cannot resume.
          <a href="#discovery/ct-watches">Open CT watches</a>, check that the watch is active and start a new check with the current settings.</p>`}
        ${pendingPoll && html`<p class="notice" role="status">${j.cause?.evidence?.host || 'The log provider'} didn’t complete the last check.
          ${j.cause?.evidence?.status === 429 ? 'The provider asked us to slow down.' : j.cause?.evidence?.status >= 500 ? `The provider returned HTTP ${j.cause.evidence.status}.` : ''}
          VERNIMP will try again automatically at ${when(j.nextRunAt)}. Earlier results remain available.</p>`}
        ${stopped && html`<p>${j.error || 'The check was cancelled.'}</p>`}
        ${recovery && html`<p class="notice" role="status">${model.issueGuidance[recovery]} <a href="#certificates/${j.subjectId}">Open certificate</a></p>`}
        ${joined && V.causes.block(j.cause, { text: j.error, step: showNext, queued: j.state === 'queued', tone: waiting ? 'warning' : 'error', retry: act, approve: act, key: j.id, certificateHref: j.subjectType === 'certificate' ? `#certificates/${j.subjectId}` : '', consumerHref: j.subjectType === 'consumer' ? `#consumers/${j.subjectId}` : '', setupHref: setupHref(j) })}
        ${canStopWaiting && html`<div class="actions" role="group" aria-label="Certificate activation">
          ${resolve && button('Check again', { action: 'resolve-service-apply', data: { job: j.id, intent: applyIntent, decision: 'check_again', note: j.cause.evidence.observeNote || '' }, allowed: retryAllowed, reason: retryReason })}
          ${button('Stop waiting for activation…', { action: 'resolve-service-apply', data: { job: j.id, intent: applyIntent, decision: 'stop_waiting' }, allowed: may('manage'), reason: roleReason('manage') })}
        </div>`}
        ${resolve && !observeOnly && html`<div class="actions" role="group" aria-label="Resolve service restart">
          ${button('Confirm the service was restarted', { action: 'resolve-service-apply', data: { job: j.id, intent: applyIntent, decision: 'confirm_restarted' }, allowed: retryAllowed, reason: retryReason })}
          ${button('Restart again…', { action: 'resolve-service-apply', data: { job: j.id, intent: applyIntent, decision: 'restart_again' }, allowed: retryAllowed, reason: retryReason })}
        </div>`}
        ${!joined && waiting && showRetry && html`<p class="notice" id="job-waiting-approval" role="status"><strong>Waiting for an approval.</strong> An administrator must approve the named production action. Review the recorded steps before continuing.</p>`}
        ${!joined && !pendingPoll && !ctScheduled(j) && !stopped && j.error && html`<p class="delivery-error"><strong>Cause.</strong> ${j.error}</p>`}
        ${model.superseded(j.delivery?.deployment) && html`<p class="notice">Another delivery has replaced one or more bindings. Review the replacement on the delivery page.</p>`}
        ${!joined && !recovery && showRetry && html`<p class="next-step" role="status"><strong>Next step.</strong> ${waiting
          ? may('manage') ? 'Approve it, then it runs.' : 'Ask an administrator to review this job and its approval.'
          : retryAllowed ? 'Fix the cause, then retry.' : 'Share this job with someone who can resolve the cause and retry.'}
          ${j.kind === 'deploy' && 'Retrying resumes the same delivery without ordering a new certificate.'}</p>`}
        ${panel('Steps', j.steps.length
          ? table(['Step', 'State', fit('Attempts'), fit('Started'), fit('Finished')],
              j.steps.map((s) => {
                const [tone, text] = stopped && ['unknown', 'retry', 'waiting', 'pending'].includes(s.state)
                  ? ['neutral', 'Cancelled'] : j.kind === 'discovery_ct_poll' && ['unknown', 'retry'].includes(s.state)
                  ? ['warning', j.state === 'queued' ? 'Check incomplete · retry scheduled' : 'Check incomplete']
                  : s.state === 'retry' && j.state === 'queued' && j.nextRunAt
                  ? ['warning', 'Retry scheduled']
                  : s.outcome === 'observed' && ['waiting', 'failed_terminal'].includes(s.state)
                  ? ['info', 'Selection read back']
                  : STEP_STATE[s.state] || ['neutral', s.state];
                return [j.kind === 'discovery_ct_poll' && s.name === 'poll' ? 'Check log provider' : html`<code>${s.name}</code>`, html`${chip(tone, text)}${s.error && (!stopped || j.delivery?.deployment?.retired) && !pendingPoll && !ctScheduled(j) && html`<small>${s.error}</small>`}`, s.attempts, when(s.intentAt, { none: 'Not yet' }), when(s.finishedAt, { none: 'Not yet' })];
              }), 'Steps of this job')
          : empty('No step has started', 'The job has not run yet.'), { count: j.steps.length })}`;
    },
  };

  V.actions.register('resolve-service-apply', (element) => {
    const { job, intent, decision, note } = element.dataset;
    if (decision === 'stop_waiting') {
      return pieces.confirmAction({
        heading: 'Stop waiting for activation',
        body: html`<p>VERNIMP will check the configured certificate and the TLS endpoint before releasing the binding. If the expected certificate is already served, the job can continue to verification.</p>
          <div class="field"><label for="activation-stop-reason">Reason <span class="field-flag">required</span></label>
            <textarea id="activation-stop-reason" maxlength="500" rows="3" required aria-required="true"></textarea></div>`,
        confirm: 'Stop waiting for activation',
        done: 'Stopped waiting for activation.',
        request: (root) => ['retryJob', { params: { id: job },
          body: { applyIntent: intent, applyResolution: decision, reason: $('#activation-stop-reason', root).value.trim() } }],
        after: () => V.app.reload(),
        hasKey: false,
      });
    }
    if (decision === 'check_again') {
      return pieces.confirmAction({
        heading: 'Check certificate activation again',
        body: html`<p>VERNIMP will read the configured certificate and check what the endpoint serves.</p>${note && html`<p>${note}</p>`}`,
        confirm: 'Check again',
        done: 'Activation check queued.',
        question: { action: 'retry', jobId: job },
        subjects: [{ type: 'job', id: job, name: 'Certificate activation' }],
        request: () => ['retryJob', { params: { id: job }, body: { applyIntent: intent, applyResolution: decision } }],
        after: () => V.app.reload(),
        hasKey: false,
      });
    }
    const repeat = decision === 'restart_again';
    return pieces.confirmAction({
      heading: repeat ? 'Restart the affected service again' : 'Confirm the service was restarted',
      body: repeat
        ? html`<p>VERNIMP will send one more restart for this binding. The affected service may be briefly unavailable.</p>`
        : html`<p>Use this after checking the restart on the target. VERNIMP will continue with the normal verification for this binding.</p>`,
      confirm: repeat ? 'Restart again' : 'Confirm restart',
      done: repeat ? 'Restart queued.' : 'Restart confirmation recorded.',
      question: { action: 'retry', jobId: job },
      subjects: [{ type: 'job', id: job, name: 'Service restart' }],
      request: () => ['retryJob', { params: { id: job }, body: { applyIntent: intent, applyResolution: decision } }],
      after: () => V.app.reload(),
      hasKey: false,
    });
  });

  // ---- history --------------------------------------------------------------------------------
  // The audit log records an intent as `ok` before the side effect happens (for example
  // notification.send.intended). That entry says the action started, not that it succeeded; the
  // outcome follows in a later entry. The recorded value stays visible under Details.
  const RESULTS = [
    ['started', 'info', 'Started'],
    ['succeeded', 'success', 'Succeeded'],
    ['failed', 'error', 'Failed'],
    ['denied', 'warning', 'Denied'],
    ['unknown', 'warning', 'Outcome unknown'],
  ];
  const RESULT_OF = Object.fromEntries(RESULTS.map(([key, tone, label]) => [key, [tone, label]]));
  const intended = (e) => /\.intended$/.test(e.action || '') || e.detail?.state === 'intended';
  function resultKey(e) {
    const o = String(e.outcome || '');
    if (!o) return '';
    if (o === 'ok' || o === 'success' || o === 'succeeded') return intended(e) ? 'started' : 'succeeded';
    if (o === 'failed' || o === 'error' || o.startsWith('failed_')) return 'failed';
    if (o === 'denied') return 'denied';
    if (o === 'unknown' || o.endsWith('_unknown')) return 'unknown';
    return 'raw:' + o;
  }
  const resultLabel = (key) => (RESULT_OF[key] ? RESULT_OF[key][1] : key.startsWith('raw:') ? key.slice(4) : 'Not recorded');
  const resultChip = (key) => chip(...(RESULT_OF[key] || ['neutral', resultLabel(key)]));
  const detailText = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v));
  function auditDetail(e) {
    const entries = Object.entries(e.detail || {});
    return html`<details class="history-detail"><summary>Details</summary>
      <dl>
        <div><dt>Recorded result</dt><dd><code>${e.outcome || 'none'}</code></dd></div>
        ${e.objectId && html`<div><dt>Object ID</dt><dd><code class="break">${e.objectId}</code></dd></div>`}
        ${entries.map(([k, v]) => html`<div><dt>${k}</dt><dd><code class="break">${detailText(v)}</code></dd></div>`)}
      </dl></details>`;
  }

  // The server searches who, action, object, result and every recorded detail of the whole log.
  const auditSpec = (data = {}) => ({
    caption: 'History entries', noun: 'entries', placeholder: 'Search who, action, object or details', sort: '-time',
    filters: [{ id: 'result', label: 'Filter by result', all: 'Any result', words: resultLabel,
      options: (entries) => [...RESULTS.map(([key]) => key), ...[...new Set(entries.map(resultKey))].filter((key) => key.startsWith('raw:')).sort()].map((key) => [key, resultLabel(key)]) }],
    period: { label: 'Filter by time' },
    columns: [
      { id: 'time', label: 'Time', sort: true, locked: true, fit: true, type: 'date', cell: (e) => when(e.at, { utc: true }) },
      { id: 'actor', label: 'Who', sort: true, fit: true, cell: (e) => e.actor || 'System' },
      { id: 'action', label: 'Action', sort: true, locked: true, cell: (e) => html`<code>${e.action}</code>${auditDetail(e)}` },
      { id: 'object', label: 'Object', sort: true, cell: (e) => html`${e.objectType && html`<small>${e.objectType}</small>`}${e.objectName}` },
      { id: 'result', label: 'Result', sort: true, fit: true, type: 'severity', cell: (e) => {
        const key = resultKey(e);
        return html`${resultChip(key)}${key === 'started' && html`<small>Check later entries for the outcome.</small>`}`;
      } },
      { id: 'recorded', label: 'Recorded result', optional: true, cell: (e) => html`<code>${e.outcome || 'none'}</code>` },
      { id: 'objectid', label: 'Object ID', optional: true, cell: (e) => (e.objectId ? html`<code class="break">${e.objectId}</code>` : html`<span class="muted">—</span>`) },
      { id: 'entry', label: 'Entry', optional: true, fit: true, cell: (e) => e.seq },
    ],
    remote: {
      total: data.total ?? data.entries?.length, all: data.all ?? data.entries?.length,
      load: async () => {
        const next = await readAudit();
        const head = $('#chain-head');
        if (head) head.textContent = headWords(next.chainHead);
        return next;
      },
      spec: (next) => [next.entries, auditSpec(next)],
    },
  });
  const readAudit = () => V.tables.readPages('audit', auditSpec(), (query) => api.call('audit', { query }), 'entries');
  const headWords = (head) => (head ? String(head).slice(0, 16) + '…' : 'none yet');

  views.history = {
    section: 'history',
    title: 'History',
    load: readAudit,
    render(data) {
      return html`${title('History', 'Changes, who made them and what happened. An administrator can verify the chain to locate altered or missing entries.')}
        <section class="panel" aria-labelledby="verify-heading">
          <div class="panel-title"><h2 id="verify-heading">Is the history intact?</h2>${button('Verify the chain', { action: 'verify-audit', tone: 'primary', allowed: may('manage'), reason: roleReason('manage') })}</div>
          <p class="muted">Chain head: <code id="chain-head">${headWords(data.chainHead)}</code></p>
          <div id="verify-result" role="status" aria-live="polite"></div>
        </section>
        ${panel('Entries', data.all ?? data.entries.length ? V.tables.list('audit', data.entries, auditSpec(data))
          : empty('No entries yet', 'Every change and its outcome is recorded here.'))}`;
    },
  };
  V.history = { resultKey, resultLabel };

  V.actions.register('verify-audit', async (el) => {
    const target = $('#verify-result');
    if (!target) return;
    put(target, html`<p class="muted">Checking every entry…</p>`);
    el.disabled = true;
    try {
      const r = await api.call('auditVerify');
      put(target, r.ok
        ? html`<p class="verify-ok">${chip('success', 'Intact')} All ${r.rows} entries chain correctly up to entry ${r.headSeq}. Head <code>${String(r.head).slice(0, 16)}…</code></p>`
        : html`<p class="verify-bad">${chip('error', 'Broken')} The chain breaks at entry ${r.brokenAt}. Entries after it cannot be trusted. Do not edit anything: keep a copy of the database and tell the owner.</p>`);
    } catch (error) {
      put(target, html`<p class="error-text">${V.forms.explain(error, { write: false })}</p>`);
    } finally {
      el.disabled = false;
    }
  });

  void ago; void environment; void date; void utcText;
})();
