// Deliveries, jobs and history: what happened, step by step, with the evidence.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, chip, when, title, empty, panel, table, fit, facts, may, roleReason, button, linkButton, $ } = V.ui;
  const { model, api, pieces } = V;
  const views = (V.views = V.views || {});
  const load = (name, params) => api.call(name, { params });

  // ---- deliveries -----------------------------------------------------------------------------
  const MODE_WORDS = { deploy: 'Put into use', import: 'Copy only' };
  // A certificate store is installed and read back, never selected. A delivery to stores and services keeps both.
  const storeCount = (d) => (d.bindings || []).filter(pieces.storePlace).length;
  function modeWords(d) {
    const stores = d.mode === 'deploy' ? storeCount(d) : 0;
    if (!stores) return MODE_WORDS[d.mode] || d.mode;
    return stores === d.bindings.length ? 'Install in the certificate store' : 'Put into use (certificate store: install only)';
  }
  function systemLink(d) {
    return d.consumerRemoved
      ? html`${d.consumerName} <span class="muted">(removed)</span>`
      : html`<a href="#consumers/${d.consumerId}">${d.consumerName}</a>`;
  }

  const deliveryPlace = (d) => (d.bindings?.length === 1 && !model.openParts(d).length ? d.bindings[0] : null);
  const partName = (p) => V.causes.serviceName(p.kind, p.params) || model.placeLabel({ kind: p.kind, description: p.label });
  /** The other side of a delivery that a held service left, or that such a service has. */
  function partNote(d) {
    if (d.separatedFrom) return html`<div class="notice" role="note"><p>The computer held <strong>${partName(d.separatedService)}</strong>, so it continues here on its own.
      <a href="#deployments/${d.separatedFrom}">Open the delivery to the other services</a></p></div>`;
    const parts = (d.separated || []).filter((p) => !p.supersededBy);
    if (!parts.length) return '';
    return html`<div class="notice" role="note">${parts.map((p) => html`<p><strong>${partName(p)}</strong> was held on the computer and continues in a delivery of its own: ${V.parts.toned(model.deliveryLabel(p, p.state === 'succeeded' ? { state: 'verified' } : null))}
      <a href="#deployments/${p.deliveryId}">Open delivery<span class="visually-hidden"> to ${partName(p)}</span></a></p>`)}</div>`;
  }
  const labelOf = (d) => model.deliveryLabel(d, deliveryPlace(d));
  // Where on the system: the one place, or how many. What a held service left stands on the page of the delivery.
  const placesOf = (d) => d.separatedService ? `${partName(d.separatedService)} only` : d.bindings?.length > 1 ? `${d.bindings.length} places` : d.bindings?.length ? V.parts.placeName({ label: partName(d.bindings[0]) }) : '';
  const causeOf = (d) => (model.isParked(d) || d.state === 'rolled_back') && (V.causes.CODES[d.failure?.code]?.short?.replace(/^./, (c) => c.toUpperCase()) || V.causes.sentence(d.failure, d.error || d.cause));
  const DELIVERED = [['open', V.parts.NEEDS_YOU], ['running', 'In progress'], ['live', 'Seen live'], ['done', 'Not seen live'], ['back', 'Rolled back'], ['replaced', 'Replaced']];
  function groupOf(d) {
    const [tone, words] = labelOf(d);
    return words === 'Replaced' ? 'replaced' : ['error', 'warning'].includes(tone) ? 'open' : d.state === 'rolled_back' ? 'back' : tone === 'info' ? 'running' : tone === 'success' ? 'live' : 'done';
  }
  /** What a person does next, in the words of the system's page. The link leads there, to the place that is the reason. It starts nothing. */
  function nextOf(d) {
    if (d.retired || d.consumerRemoved) return {};
    const group = groupOf(d), words = labelOf(d)[1];
    if (group === 'running') return { words: V.parts.planned({ kind: 'running' }) };
    if (group !== 'open') return {};
    if (!may('deploy') && V.ui.role() !== 'scoped') return { words: 'Waits for an administrator' };
    const place = d.bindings?.length === 1 ? `?binding=${encodeURIComponent(d.bindings[0].bindingId)}` : '';
    return { words: V.repair?.step(d.failure)?.label || (model.isParked(d) && words === 'Failed' ? 'See why it failed' : ['Not seen yet', 'Live check failed'].includes(words) ? 'Check live' : 'See what to do'),
      href: `#consumers/${d.consumerId}${place}` };
  }
  const deliverySpec = (retired) => ({
    caption: retired ? 'Retired deliveries' : 'Deliveries', noun: 'deliveries', placeholder: 'Certificate, system, state or cause', sort: '-changed',
    prefix: retired && 'retired',
    search: (d) => [d.certificateName, d.consumerName, `Version ${d.versionNumber}`, modeWords(d), labelOf(d)[1], placesOf(d), d.objectName, d.error, d.cause,
      d.failure?.summary, d.bindings?.map((b) => b.binding)],
    ids: (d) => [d.id, d.jobId, d.certificateId, d.consumerId],
    filters: [
      ...(retired ? [] : [{ id: 'state', label: 'Show', all: 'All', value: groupOf, options: DELIVERED, scope: true }]),
      { id: 'mode', label: 'Filter by kind', all: 'All kinds', value: modeWords },
      { id: 'version', label: 'Filter by version', all: 'All versions', value: model.versionWords },
    ],
    period: { label: 'Filter by last change', value: (d) => d.updatedAt },
    columns: [
      { id: 'certificate', label: 'Certificate', locked: true, value: (d) => d.certificateName,
        cell: (d) => html`<div class="two-lines"><div><a href="#deployments/${d.id}"><strong>${d.certificateName}</strong></a></div><div class="muted">Version ${d.versionNumber}</div></div>` },
      { id: 'consumer', label: 'System', value: (d) => d.consumerName, cell: (d) => html`<div class="two-lines"><div>${systemLink(d)}</div>${placesOf(d) && html`<div class="muted">${placesOf(d)}</div>`}</div>` },
      { id: 'state', label: 'State', type: 'severity', value: (d) => V.tables.urgency(labelOf(d)[0]),
        cell: (d) => html`<div class="two-lines">${V.parts.toned(labelOf(d))}${causeOf(d) && html`<div class="muted">${causeOf(d)}</div>`}</div>` },
      { id: 'changed', label: 'When', fit: true, type: 'date', value: (d) => d.updatedAt, cell: (d) => V.parts.moment(d.updatedAt) },
      ...(retired ? [] : [{ id: 'next', label: 'Next', cell: (d) => V.parts.next(nextOf(d)) }]),
      { id: 'mode', label: 'Kind', optional: true, fit: true, value: modeWords, cell: modeWords },
      { id: 'bindings', label: 'Setting on the system', optional: true, value: (d) => d.bindings?.map((b) => b.binding).join(', '),
        cell: (d) => html`${(d.bindings || []).map((b) => html`<small>${b.binding}</small>`)}` },
      V.tables.plain('object', 'Name on the system', (d) => d.objectName),
      V.tables.time('selected', 'Put into use', (d) => d.boundAt, 'Not yet'),
      V.tables.time('verified', 'Seen live', (d) => d.verifiedAt, 'Not yet'),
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
      return html`${title('Deliveries')}
        ${current.length ? html`<section class="panel compact-list" aria-label="Deliveries">${V.tables.list('delivery', current, deliverySpec(false))}</section>`
          : panel('', retired.length ? empty('No current deliveries', 'The retired ones are below.')
          : empty('Nothing has been delivered yet', 'Choose a system and add a certificate. Its deliveries are then listed here.', linkButton('Open Systems', '#consumers', 'primary')))}
        ${retired.length > 0 && html`<section class="panel panel-flush folds compact-list">${V.parts.fold('retired-deliveries', 'Retired deliveries', String(retired.length), V.tables.list('retired-delivery', retired, past), asked)}</section>`}`;
    },
  };

  /** "IIS website: Default Web Site, port 9443". Two places of one kind differ in what follows. */
  const placeTitle = (p) => {
    const { site, hostname, port } = p.params || pieces.placeParams(p);
    // A stored key like "iis?port=9443&site=…" is no name. Its parts are.
    const name = V.parts.placeName({ label: p.label || (p.binding?.includes('?') ? '' : p.binding) }, p.label ? p.kind : '') || model.placeLabel({ kind: p.kind });
    return [name, [site, hostname, port && `port ${port}`].filter(Boolean).join(', ')].filter(Boolean).join(': ');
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
      const successorIds = [...new Set([d.supersededBy, ...d.bindings.map((p) => p.supersededBy)].filter((x) => x && x !== model.DEVICE_REPLACED))];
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
          !d.consumerRemoved && may('manage') && linkButton('Open system', `#consumers/${d.consumerId}`))}
          <p class="next-step" role="status"><strong>Delivery retired.</strong> The job was cancelled before it changed the target. It will not run again.</p>
          ${facts([
            ['State', V.parts.toned(labelOf(d))],
            ['Certificate', html`<a href="#certificates/${d.certificateId}">${d.certificateName}</a>`],
            ['System', systemLink(d)],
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
      // A delivery that already ended can only have left its job open: closing ends that job.
      const closable = retirable && !model.isParked(d);
      const retireButton = retirable ? button(closable ? 'Close delivery…' : 'Retire delivery…', { action: 'retire-delivery', data: { deployment: d.id }, tone: 'primary' }) : '';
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
      const held = model.heldText(model.ruleOf(d.setupConsumer, d.setupConsumer?.bindings?.find((b) => b.certificateId === d.certificateId)));
      // A delivery that waits for its time can start now, if it has not. There is no plan yet, so any place of the certificate leads there.
      const waits = held && model.waitsForTime(d);
      const waitsHere = !readOnly && waits === 'before' && d.setupConsumer.bindings.find((b) => b.certificateId === d.certificateId);
      const nowButton = waitsHere ? button('Deliver now…', { action: 'deliver', data: { consumer: d.consumerId, binding: waitsHere.id, version: d.versionNumber }, ...pieces.deliveryAccess(d.mode, d.teamManaged) }) : '';
      // After the repair, the same dialog continues it. Who may not repair keeps the retry.
      const continues = !readOnly && model.isParked(d) && !!d.failure?.evidence?.credentialReplaced && !!V.repair?.step(d.failure);
      const retry = !readOnly && !continues && model.isParked(d) && d.mode && !restriction && !retirable && !waiting && !V.causes.waitsForCredential(d.failure);
      const retryButton = retry ? button(held && d.mode === 'deploy' ? 'Deliver now…' : 'Retry delivery', { action: 'retry-delivery', data: { consumer: d.consumerId, deployment: d.id }, tone: 'primary', ...pieces.deliveryAccess(d.mode, d.teamManaged) }) : '';
      const rollbackButton = !readOnly && may('manage') && d.actions?.rollback?.allowed && !d.actions?.checkUpload?.allowed
        ? button('Roll back delivery', { action: 'rollback-delivery' }) : '';
      // The person repairs the cause first. The block of the cause then offers the retry beside the repair.
      const goesOn = !readOnly && model.isParked(d) && d.mode && restriction === 'recover' && !retirable && !waiting && V.causes.repairFirst(d.failure)?.again;
      const againButton = goesOn ? button('Check again', { action: 'retry-delivery', data: { consumer: d.consumerId, deployment: d.id, again: 'yes' }, tone: V.causes.repairedOutside(d.failure) ? 'primary' : '', ...pieces.deliveryAccess(d.mode, d.teamManaged) }) : '';
      const withCause = V.causes.wants(d.failure) === 'retry';
      const needsRepair = model.isParked(d) && (continues || V.causes.waitsForCredential(d.failure) || d.failure?.code === 'device_identity_changed');
      const primary = readOnly ? '' : replace
        ? pairing ? linkButton('Review LDAPS place', `#consumers/${d.consumerId}?binding=${encodeURIComponent(pairing.id)}`, 'primary')
          : linkButton('Review places', `#consumers/${d.consumerId}`, 'primary')
        : needsRepair ? '' // the cause below has the repair as its button
        : waiting
        ? (setup && V.firstSetup.control(d.setupConsumer, setup)) || linkButton('Open system', `#consumers/${d.consumerId}`, 'primary')
        : withCause ? '' : retryButton;
      const places = d.bindings.length ? d.bindings : [null];
      // Before the plan is saved, the delivery names no place. One binding of this certificate is that place.
      const planned = d.setupConsumer?.bindings?.filter((b) => b.certificateId === d.certificateId) || [];
      const onlyBinding = d.separatedService ? planned.find((b) => b.id === d.separatedService.bindingId) : planned.length === 1 ? planned[0] : null;
      const ended = d.supersededBy === model.DEVICE_REPLACED ? 'The device was replaced.' : d.state === 'superseded' ? 'A later delivery replaced this one.' : 'This delivery was rolled back.';
      const successorLink = (id) => html`<a href="#deployments/${id}">${d.successorNames?.[id] || 'Open the later delivery'}</a>`;
      return html`${title(`${d.certificateName} on ${d.consumerName}`, `Version ${d.versionNumber}, ${modeWords(d)}${d.separatedService ? `, ${partName(d.separatedService)} only` : ''}`,
        (primary || nowButton || rollbackButton || retireButton || stopButton) && html`${primary}${nowButton}${rollbackButton}${retireButton}${stopButton}`)}
        ${facts([
          ['State', V.parts.toned(labelOf(d))],
          ...(d.supersededBy ? [d.supersededBy === model.DEVICE_REPLACED ? ['Ended', 'The device was replaced'] : ['Replaced by', successorLink(d.supersededBy)]] : []),
          ...(d.objectName ? [['Certificate object on the system', html`<code>${d.objectName}</code>`]] : []),
          ['Certificate', html`<a href="#certificates/${d.certificateId}">${d.certificateName}</a>`, `Version ${d.versionNumber}`],
          ['System', systemLink(d)],
          ...(d.worker ? [['Computer', html`<a href="#hosts/${d.worker.id}">${d.worker.hostname}</a>`]] : []),
          ['Job', d.jobUnavailable ? 'Details unavailable' : html`<a href="#jobs/${d.jobId}">Open the job and its steps</a>`, d.rollbackJobId ? html`Rollback job: <a href="#jobs/${d.rollbackJobId}">open</a>` : ''],
          ['Last change', when(d.updatedAt, { utc: true })],
        ])}
        ${partNote(d)}
        ${model.isActive(d) && (waits ? html`<p class="next-step" role="status"><strong>Waits.</strong> ${held} It then ${waits === 'before' ? 'starts' : 'goes on'} by itself.</p>`
          : html`<p class="next-step" role="status"><strong>In progress.</strong> This page updates by itself.</p>`)}
        ${closable && html`<p class="next-step" role="status" id="delivery-next-step"><strong>${ended}</strong>
          Its job is still open and keeps older versions of the certificate from being cleaned up. Close the delivery to end the job.</p>`}
        ${!closable && !readOnly && model.closing(d)?.reason && html`<p class="next-step" role="status" id="delivery-next-step"><strong>${ended}</strong>
          Its job is still open. ${d.actions.retire.reason}</p>`}
        ${d.jobUnavailable && html`<div class="next-step" role="status"><strong>Job details are unavailable.</strong>
          You can still review the recorded delivery and its checks. Reload to check whether actions are available again.
          ${button('Reload delivery', { action: 'reload-view' })}</div>`}
        ${!d.jobUnavailable && model.isParked(d) && (retirable || waiting || replace || d.failure?.code === 'service_apply_unknown' || !d.failure) && html`<p class="next-step" role="status" id="delivery-next-step">${retirable
          ? html`<strong>Nothing is left to deliver.</strong> Retire this attempt to close the job. No approval or retry is needed. The history stays and nothing is sent to the target.`
          : waiting ? setup ? V.firstSetup.stoppedFor(d.setupConsumer, setup).note : 'Open the system to check LDAPS before the delivery.'
          : replace ? pairing && (may('manage') || d.teamManaged)
            ? html`To stop delivering this certificate, choose <strong>Remove place…</strong> on the LDAPS place. The service keeps its installed certificate.`
            : 'Review the LDAPS place with its owner. Retrying this version cannot add the missing DNS name.'
          : d.failure?.code === 'service_apply_unknown'
          ? html`<a href="#jobs/${d.jobId}">Review activation in the job</a> before starting another delivery.`
          : retry ? html`Retry resumes this job with version ${d.versionNumber}. It never orders a certificate. ${d.bindings.length > 1 && `This job covers ${d.bindings.length} places.`}`
            : 'Review the job and the affected places before starting another delivery.'}
          ${!may('manage') && !waiting && !replace && ' An administrator must grant any missing production approval.'}</p>`}
        ${places.map((p, i) =>
          panel(p ? (pieces.storePlace(p) ? model.placeLabel({ kind: p.kind }) : pieces.serviceOf(p.kind, p.params || pieces.placeParams(p)).service || placeTitle(p)) : 'Delivery', html`${p?.supersededBy && p.supersededBy !== d.supersededBy && html`<p>${p.supersededBy === model.DEVICE_REPLACED ? 'The device was replaced.' : html`Replaced by ${successorLink(p.supersededBy)}.`}</p>`}
            ${pieces.deliveryBody(d, { retry: withCause ? retryButton : '', again: againButton, binding: p ? null : onlyBinding, cause: !d.jobUnavailable && i === 0 && (closable || !retirable) && !waiting, repair: closable, waiting, place: p, versions: d.versions, worker: d.worker, propagation: d.propagation, job: d.job, endpoints: p ? d.endpoints.filter((e) => e.bindingId === p.bindingId) : d.endpoints })}
            ${!readOnly && d.actions?.checkUpload?.allowed && p?.state === 'binding' && !p.supersededBy &&
              button('Check upload', { action: 'check-parked-upload', data: { binding: p.bindingId } })}`,
            { id: 'place-' + (p ? p.bindingId : 'none'), actions: p && !d.consumerRemoved && !retirable && linkButton('Open place', `#consumers/${d.consumerId}?binding=${encodeURIComponent(p.bindingId)}`) }),
        )}
        ${d.observations.length > 0 && panel('Every check made',
            table([fit('Time'), 'Endpoint', 'Served on the wire', fit('Fingerprint'), fit('Chain'), fit('Name')],
              d.observations.map((o) => [
                when(o.checkedAt, { utc: true }),
                html`<code>${o.host}:${o.port}</code>`,
                html`${V.ui.leafIdentity(o.servedFingerprint, d.versions, o, d.worker, 'Not observed', d)}${pieces.servedExpiry(o)}`,
                model.placeOf(d, o.bindingId)?.readBackOnly ? chip('neutral', 'Historical check only')
                  : pieces.leafCheck(o, o.fingerprintMatch, 'Matches', 'Differs'),
                pieces.CHAIN[o.chainResult] ? chip(...pieces.CHAIN[o.chainResult]) : chip('neutral', o.chainResult || 'Not checked'),
                pieces.nameCheck(o),
              ]), 'All endpoint checks of this delivery'), { count: d.observations.length })}
        ${stop && !stop.allowed && model.isParked(d) && html`<p class="muted" id="stop-reason">${stop.reason}</p>`}`;
    },
  };

  // ---- ending one delivery before a write -------------------------------------------------------
  // Offered only where the server's delivery view says it may. Shown once: the server
  // checks everything again, a refusal says why and is not offered again, and when no answer came the
  // delivery is read back before anything else is tried.
  const retireKey = api.keyed();
  /** The server's reason, without the delivery's internal ID it starts with. */
  const retireRefusal = (failure) => {
    const reason = V.forms.plain(String(failure?.message || '').replace(/^(conflict:\s*)?delivery \S+ was not (?:retired|closed):\s*/i, ''));
    return reason || 'The server refused without a reason.';
  };
  V.actions.register('retire-delivery', (el) => confirmClosure(el, 'retire'));
  V.actions.register('stop-delivery', (el) => confirmClosure(el, 'stop'));
  function confirmClosure(el, action) {
    const d = V.current?.data;
    if (!d || d.retired || d.id !== el.dataset.deployment || d.actions?.[action]?.allowed !== true) return;
    const stop = action === 'stop';
    const close = !stop && !model.isParked(d);
    const done = stop ? 'stopped' : close ? 'closed' : 'retired';
    const label = stop ? 'Stop delivery' : close ? 'Close delivery' : 'Retire delivery';
    const unconfirmed = close && d.bindings.some((p) => p.state === 'binding' || p.state === 'restoring');
    const { openModal, closeModal, toast } = V.ui;
    const root = openModal(html`<h2 id="modal-title">${stop ? 'Stop this delivery?' : close ? 'Close this delivery?' : 'Retire this delivery?'}</h2>
      <p>Delivery of <strong class="break">${d.certificateName}</strong>, version ${d.versionNumber}, to <strong class="break">${d.consumerName}</strong>. ${stop ? 'No write has started.' : close ? d.state === 'superseded' ? 'It stopped, and a later delivery replaced it.' : 'It stopped and was rolled back.' : 'It stopped, and every place it planned was removed before it changed anything.'}</p>
      <ul class="spaced-list" id="retire-effects">
        ${stop && html`<li>This stops the entire attempt${d.bindings.length > 1 && ` across ${d.bindings.length} places`}. All places are kept for future deliveries.</li>`}
        <li>Its record, plan and history stay in Deliveries and History.</li>
        ${unconfirmed && html`<li>The result of its last change was never confirmed. The history keeps saying so.</li>`}
        <li>${stop ? 'The job is cancelled. You can’t retry it.' : 'It is not retried. Its job is cancelled.'}</li>
        <li>Nothing is sent to ${d.consumerName} and nothing on it changes.</li>
        ${!close && html`<li>The delivery alert for this certificate on ${d.consumerName} closes if no other unresolved failure stands behind it.</li>`}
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
      <p>The delivery may or may not have been ${done}. Reload it to see its state before trying again.</p></div>`, 'Reload delivery');
    let sent = false;
    submit.onclick = async () => {
      if (sent) return;
      sent = true;
      submit.disabled = true;
      submit.textContent = stop ? 'Stopping…' : close ? 'Closing…' : 'Retiring…';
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
        return settleWith(html`<div class="notice"><p><strong>The delivery was not ${done}.</strong> ${retireRefusal(failure)}</p>
          <p>Nothing was changed. Reload the delivery to see what the server offers now.</p></div>`, 'Reload delivery');
      }
      if (!d.jobId || result?.deploymentId !== d.id || result.jobId !== d.jobId ||
          result.state !== (close ? d.state : 'failed') || typeof result.alertClosed !== 'boolean') {
        if (submit.isConnected) unknown('The reply did not confirm this delivery and job.');
        return;
      }
      retireKey.forget(params, action);
      if (!submit.isConnected) return;
      closeModal();
      toast(`${stop ? 'Delivery stopped. All places are kept.' : `Delivery ${done}.`} Its history is kept and nothing was sent to ${d.consumerName}.${result?.alertClosed === true ? ' Its delivery alert was closed.' : ''}`, { tone: 'success' });
      V.app.refreshAlerts?.();
      V.app.reload();
    };
    $('#retire-cancel', root).focus();
  }

  // ---- jobs -----------------------------------------------------------------------------------
  const KIND_WORDS = { discovery_ct_poll: 'Read public logs', discovery_scan: 'Scan for certificates', discovery_ssh: 'Read certificate files over SSH', retire_import: 'Remove a replaced certificate', issue: 'Order a certificate', deploy: 'Deliver a certificate', initialize_binding: 'Set up a place for the first time', preflight_binding: 'Check a place before its first setup', rollback: 'Roll back a delivery', read_back_delivery: 'Read the selected certificate', inspect_host: 'Inspect a computer', windows_dns_cleanup: 'Remove a Windows DNS challenge', trust_root: 'Change a trusted root on a computer' };
  const JOB_STATE = {
    queued: ['neutral', 'Waiting'],
    running: ['info', 'In progress'],
    succeeded: ['success', 'Done'],
    failed: ['error', 'Failed for good'],
    needs_attention: ['error', 'Failed'],
    cancelled: ['neutral', 'Cancelled'],
  };
  const jobState = (state) => JOB_STATE[state] || ['neutral', String(state || '').replaceAll('_', ' ')];
  const toApprove = (j) => model.isParked(j) && j.kind !== 'trust_root' && (!!j.approvalQuestion || j.cause?.code === 'approval_missing');
  const jobLabel = (j) => V.parts.toned(toApprove(j) ? ['warning', 'Waits for approval'] : jobState(j.state));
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
  const STEP_NAMES = { change_root: 'Change the trusted roots', account: 'Sign in at the CA', order: 'Place the order', authorize: 'Prepare the proof of the names', validate: 'Prove the names', finalize: 'Request the certificate', download: 'Fetch the certificate', cleanup: 'Remove the proof',
    plan: 'Plan', stage: 'Prepare the certificate', import: 'Copy it to the system', chain: 'Complete its chain', bind: 'Put it into use', apply: 'Load it into the service', verify: 'Check it live', bind_control: 'Put it into use for the management access', apply_control: 'Load it for the management access', verify_control: 'Check the management access live',
    check: 'Check', initialize: 'Set up', restore: 'Restore the previous certificate', probe: 'Check it live', read_back: 'Read what is in use', prepare_csr: 'Prepare the request', enroll_csr: 'Request the certificate', retire_import: 'Remove the replaced certificate', confirm_retirement: 'Check that it is gone', scan: 'Scan', poll: 'Read the public logs' };
  const stepWords = (name) => STEP_NAMES[name] || String(name).replaceAll('_', ' ').replace(/^./, (c) => c.toUpperCase());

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
   * row says so next to "Done", in the words of the Deliveries page, so the two never disagree.
   */
  function liveCheckAfter(names, j) {
    if (j.kind !== 'deploy' || j.state !== 'succeeded' || j.subjectType !== 'deployment') return '';
    const subject = names.get('deployment' + j.subjectId);
    const d = subject?.deployment;
    if (!d || d.state !== 'succeeded') return '';
    if (model.openParts(d).length) return html`<a href="${subject.href}">Partly delivered</a>`;
    const [tone, label] = model.deliveryLabel(d);
    if (tone !== 'warning' && tone !== 'error') return '';
    return html`<a href="${subject.href}">Delivered. ${label}</a>`;
  }
  const ctWaiting = (job) => job.kind === 'discovery_ct_poll' && job.state === 'queued' && job.nextRunAt &&
    job.cause?.code === 'discovery_ct_poll_failed';
  const ctScheduled = (job) => job.kind === 'discovery_ct_poll' && job.state === 'queued' && !job.cause;
  const discoveryRun = (job) => ['discovery_scan', 'discovery_ct_poll', 'discovery_ssh'].includes(job.kind);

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
      ['discovery_ssh', 'discovery_ssh_host', 'discoverySSHHosts'],
      ['discovery_scan', 'discovery_scan_job', 'discoveryScanJobs'],
    ].map(async ([kind, type, endpoint]) => {
      if (!jobs.some((j) => j.kind === kind)) return;
      // A deleted schedule or an unavailable name must not hide job history.
      labels[endpoint] ??= load(endpoint).then((list) => list.items || [], () => []);
      for (const x of await labels[endpoint]) names.set(type + x.id, {
        name: x.domain || x.name, href: kind === 'discovery_ssh' ? `#discovery/ssh-hosts/${encodeURIComponent(x.id)}` : x.domain ? `#discovery/ct-watches/${encodeURIComponent(x.id)}` : '#discovery/scan-jobs',
      });
    }));
  }

  function discoveryJobLinks(job) {
    if (job.kind === 'discovery_ssh') return html`<div class="actions">${linkButton('SSH host and files', `#discovery/ssh-hosts/${encodeURIComponent(job.subjectId)}`)}</div>`;
    const ct = job.kind === 'discovery_ct_poll';
    if (!ct && job.kind !== 'discovery_scan') return '';
    return html`<div class="actions">
      ${!ct && linkButton('Scan results', `#discovery/scan-runs/${encodeURIComponent(job.id)}`)}
      ${linkButton(ct ? 'Manage watches' : 'Scans', ct ? '#discovery/ct-watches' : '#discovery/scan-jobs')}
    </div>`;
  }

  const subject = (names, job) => {
    const s = names.get(job.subjectType + job.subjectId);
    // The server names no object that is gone or withheld. Its ID stands in the column "Job ID" and in the history.
    return s ? html`<a href="${s.href}">${s.name}</a>` : job.subjectName || html`<span class="muted">Name not available</span>`;
  };

  V.jobWords = Object.assign((kind) => KIND_WORDS[kind] || kind, { KIND_WORDS, state: (state) => jobState(state)[1], jobSubjects, subject });

  /** Why a job stopped or waits, in one line. Its page has the whole cause, the steps and what the console advises. */
  function jobNote(names, j) {
    if (['running', 'succeeded', 'cancelled'].includes(j.state)) return liveCheckAfter(names, j);
    // What an outside log answered is in the sentence. The short words of a cause do not say it.
    return ctScheduled(j) ? '' : !discoveryRun(j) && V.causes.CODES[j.cause?.code]?.short?.replace(/^./, (c) => c.toUpperCase()) || V.causes.sentence(j.cause, j.error);
  }
  /** What comes next: a time when VERNIMP goes on by itself, a link when a person has to. The link starts nothing. */
  function jobNext(names, j) {
    if (j.state === 'queued') return { words: j.cause ? V.parts.planned({ kind: 'attempt', at: j.nextRunAt }) : Date.parse(j.nextRunAt) > V.ui.clock.now() ? html`Starts ${V.parts.moment(j.nextRunAt)}` : 'Starts by itself' };
    if (j.state === 'running') return { words: V.parts.planned({ kind: 'running' }) };
    if (j.state === 'failed') return { words: 'See why it failed', href: `#jobs/${j.id}` };
    if (j.state !== 'needs_attention') return {};
    if (!may('deploy') && V.ui.role() !== 'scoped') return { words: 'Waits for an administrator' };
    const d = names.get(j.subjectType + j.subjectId)?.deployment;
    const step = d && j.kind === 'deploy' && !d.retired && !model.superseded(d) && nextOf(d);
    if (step?.words) return step;
    const fix = j.kind === 'issue' && !j.issueRecovery && V.repair?.order(j, `#certificates/${j.subjectId}`);
    return { words: j.approvalQuestion?.action === 'standing' ? 'Approve renewal…' : fix?.label || 'See why it failed', href: j.kind === 'issue' && j.subjectType === 'certificate' ? `#certificates/${j.subjectId}` : `#jobs/${j.id}` };
  }

  // The server searches, filters and sorts: the list keeps growing and the page holds only a part of it.
  const jobSpec = (names, data = {}) => ({
    caption: 'Jobs', noun: 'jobs', placeholder: 'Job, name or cause', sort: '-created',
    filters: [
      { id: 'state', label: 'Show', all: 'All', options: ['needs_attention', 'running', 'queued', 'succeeded', 'failed', 'cancelled'].map((state) => [state, state === 'needs_attention' ? V.parts.NEEDS_YOU : JOB_STATE[state][1]]), scope: true },
      { id: 'kind', label: 'Filter by kind', all: 'All kinds', options: Object.entries(KIND_WORDS).sort(([, a], [, b]) => a.localeCompare(b)) },
    ],
    period: { label: 'Filter by start' },
    columns: [
      { id: 'kind', label: 'Job', sort: true, locked: true, cell: (j) => html`<a href="#jobs/${j.id}"><strong>${jobTitle(j)}</strong></a>` },
      { id: 'subject', label: 'For', sort: true, cell: (j) => subject(names, j) },
      { id: 'state', label: 'State', sort: true, type: 'severity', cell: (j) => { const why = jobNote(names, j); return html`<div class="two-lines">${jobLabel(j)}${why && html`<div class="muted">${why}</div>`}</div>`; } },
      { id: 'created', label: 'Started', sort: true, fit: true, type: 'date', cell: (j) => V.parts.moment(j.createdAt) },
      { id: 'next', label: 'Next', sort: true, type: 'date', first: 'asc', cell: (j) => V.parts.next(jobNext(names, j)) },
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
      return html`${title('Jobs')}
        <section class="panel compact-list" aria-label="Jobs">${data.all ?? data.jobs.length
          ? V.tables.list('job', data.jobs, jobSpec(data.names, data))
          : empty('No jobs yet', 'Every order and every delivery is listed here while VERNIMP works on it, and afterwards.')}</section>`;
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
      // Only the delivery itself knows whether its open job can be closed.
      const finished = model.isParked(job) && model.finishedDelivery(delivery?.deployment)
        ? await load('deployment', { id: job.subjectId }).catch((error) => {
          if (error instanceof api.ApiError && [404, 500].includes(error.status)) return null;
          throw error;
        }) : null;
      return { ...job, names, delivery, closing: model.closing(finished), renewalCertificate: certificate?.latestIssueJob?.id === job.id ? certificate : null, orderPermission: certificate?.actions?.retryOrder, adcsRequest: certificate?.adcsRequest,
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
      // The repair of the cause comes first. A retry stays beside it only where it can help without the repair.
      const fix = !recovery.endsWith('closed') && j.kind === 'issue' && V.repair?.order(j, `#certificates/${j.subjectId}`);
      const showRetry = (!fix || fix.ready || !!fix.retry) && !expired && !V.firstSetup?.waitingCause(j.cause?.code) && model.canRetryJob(j, j.delivery?.deployment, j.adcsRequest);
      const retryLabel = firstSetup ? 'Resume first setup' : j.approvalQuestion?.action === 'standing' ? 'Approve unattended renewal…'
        : waiting && may('manage') ? 'Approve and retry…' : recovery === 'collect' ? 'Retry original order' : j.delivery?.mode === 'import' ? 'Retry import' : 'Retry job';
      const pendingPoll = ctWaiting(j);
      const stopped = (discoveryRun(j) || j.delivery?.deployment?.retired) && j.state === 'cancelled';
      // Closed after a later delivery or a rollback: the old cause asks for nothing any more, the steps keep their results.
      const closed = !stopped && !!j.delivery?.deployment && j.state === 'cancelled';
      const joined = !!j.cause && !pendingPoll && !stopped && !closed;
      const stepRetry = stepRetryStatus(j);
      const showNext = (!(stepRetry && j.state === 'queued') || !!V.causes.CODES[j.cause?.code]?.waits) && (!recovery || !!V.causes.profileStep(j.cause)) && !expired && !(firstSetup && j.cause?.code === 'approval_missing');
      const one = j.delivery?.deployment?.bindings?.length === 1 ? j.delivery.deployment.bindings[0] : null;
      const again = V.model.PARKED.includes(j.state) && j.kind === 'deploy' && j.delivery?.deployment && !model.superseded(j.delivery.deployment) && !j.delivery.deployment.retired && V.causes.repairFirst(j.cause)?.again
        ? button('Check again', { action: 'retry-job', tone: V.causes.repairedOutside(j.cause) ? 'primary' : '', data: { again: 'yes', job: j.id, kind: j.kind, mode: j.delivery?.mode || '', label: `${jobTitle(j)}: ${(j.names.get(j.subjectType + j.subjectId) || {}).name || j.subjectId}` }, allowed: retryAllowed, reason: retryReason }) : '';
      const causeContext = { certificateHref: j.subjectType === 'certificate' ? `#certificates/${j.subjectId}` : j.delivery?.deployment?.certificateId ? `#certificates/${j.delivery.deployment.certificateId}` : '', consumerHref: j.subjectType === 'consumer' ? `#consumers/${j.subjectId}` : '', setupHref: setupHref(j) };
      const repairFirst = !fix && joined && showNext && V.causes.repairFirst(j.cause, causeContext);
      const retryButton = showRetry ? button(retryLabel, { action: 'retry-job', data: { job: j.id, kind: j.kind, mode: j.delivery?.mode || '', label: `${jobTitle(j)}: ${(j.names.get(j.subjectType + j.subjectId) || {}).name || j.subjectId}` }, tone: repairFirst || (fix && !fix.ready) ? '' : 'primary', allowed: retryAllowed, reason: retryReason }) : '';
      // A waiting job can go ahead now. A pause that the other side asked for is kept.
      const waits = j.state === 'queued' && j.kind !== 'trust_root' && !ctScheduled(j) && Date.parse(j.nextRunAt) > V.ui.clock.now();
      const limited = j.cause?.code === 'device_rate_limited';
      // What waits for the window or for the end of a period is started on the page of the delivery, which says what that means.
      const forTime = j.cause?.code === 'delivery_window_closed', delivery = forTime && j.kind === 'deploy' && j.delivery?.deployment;
      const runNow = forTime ? waits && delivery && linkButton('Open the delivery', '#deployments/' + encodeURIComponent(delivery.id), 'primary') : waits && button('Try now', { action: 'run-job-now', data: { job: j.id }, tone: repairFirst || fix ? '' : 'primary', allowed: retryAllowed && !limited,
        reason: retryAllowed ? 'The other side asked for a pause. The job continues by itself.' : retryReason });
      const once = showRetry && j.renewalCertificate && V.approvals.renewalButton(j.renewalCertificate, j);
      const act = j.rootTrust ? V.rootTrust.again(j) : once ? html`${once}${retryButton}` : fix && !fix.ready ? html`${V.repair.control(fix)}${retryButton}` : retryButton;
      // With a cause from the server, the cause, the next step and its button are one block; without, the old three lines.
      const inBlock = showNext && joined && ['retry', 'approve'].includes(V.causes.wants(j.cause, { approve: act }));
      return html`${title(jobTitle(j),
          j.kind === 'discovery_ct_poll' ? 'Check public logs for certificates issued for this domain and its subdomains. A log entry can’t tell you which certificate a server is using.' : '',
          html`${discoveryRun(j) && discoveryJobLinks(j)}${V.orderClose?.control(j, { allowed: retryAllowed, reason: retryReason })}${runNow}${inBlock ? '' : act}`)}
        ${facts([
          ['State', jobLabel(j)],
          ['For', subject(j.names, j)],
          ['Started', when(j.createdAt, { utc: true })],
          ['Last change', when(j.updatedAt, { utc: true })],
          j.state === 'queued' && j.nextRunAt ? ['Next attempt', when(j.nextRunAt, { utc: true })] : null,
          stepRetry ? ['Automatic retries', stepRetry] : null,
          j.approvalId ? ['Runs under approval', html`<a href="#approvals?q=${encodeURIComponent(j.approvalId)}">Open the approval</a>`, 'Production work runs only under an approval that names it.'] : null,
        ].filter(Boolean))}
        ${selection(j) && html`<p class="notice" role="status">This job only selects the current certificate.
          ${j.state === 'succeeded' ? html`Check LDAPS again before reviewing delivery. ${setupHref(j) && html`<a href="${setupHref(j)}">Open place</a>`}`
            : expired ? 'The 24-hour retry period has ended. Ask the administrator of the computer to check the agent journal and LDAPS selection before a new review.'
              : showRetry ? 'You can resume this job for 24 hours after approval. Delivery needs a separate review.' : 'Delivery needs a separate review.'}</p>`}
        ${j.kind === 'discovery_ct_poll' && j.cause?.code === 'discovery_ct_poll_stopped' && html`<p class="notice">This attempt cannot resume.
          <a href="#discovery/ct-watches">Open domain watches</a>, check that the watch is active and start a new check with the current settings.</p>`}
        ${pendingPoll && html`<p class="notice" role="status">${j.cause?.evidence?.host || 'The log provider'} didn’t complete the last check.
          ${j.cause?.evidence?.status === 429 ? 'The provider asked us to slow down.' : j.cause?.evidence?.status >= 500 ? `The provider returned HTTP ${j.cause.evidence.status}.` : ''}
          VERNIMP will try again automatically at ${when(j.nextRunAt)}. Earlier results remain available.</p>`}
        ${stopped && html`<p>${j.error || 'The check was cancelled.'}</p>`}
        ${closed && html`<p>${j.error || 'The job was cancelled.'}</p>`}
        ${recovery && html`<p class="notice" role="status">${model.issueGuidance[recovery]} <a href="#certificates/${j.subjectId}">Open certificate</a></p>`}
        ${joined && V.causes.block(j.cause, { text: j.error, repair: fix?.note, step: showNext, queued: j.state === 'queued', tone: waiting ? 'warning' : 'error', again, ...pieces.serviceOf(one?.kind, pieces.placeParams(one), null), retry: act, approve: act, key: j.id, lead: repairFirst, wide: true, ...causeContext })}
        ${canStopWaiting && html`<div class="actions" role="group" aria-label="Certificate activation">
          ${resolve && button('Check again', { action: 'resolve-service-apply', data: { job: j.id, intent: applyIntent, decision: 'check_again', note: j.cause.evidence.observeNote || '' }, allowed: retryAllowed, reason: retryReason })}
          ${button('Stop waiting for activation…', { action: 'resolve-service-apply', data: { job: j.id, intent: applyIntent, decision: 'stop_waiting' }, allowed: may('manage'), reason: roleReason('manage') })}
        </div>`}
        ${resolve && !observeOnly && html`<div class="actions" role="group" aria-label="Resolve service restart">
          ${button('Confirm the service was restarted', { action: 'resolve-service-apply', data: { job: j.id, intent: applyIntent, decision: 'confirm_restarted' }, allowed: retryAllowed, reason: retryReason })}
          ${button('Restart again…', { action: 'resolve-service-apply', data: { job: j.id, intent: applyIntent, decision: 'restart_again' }, allowed: retryAllowed, reason: retryReason })}
        </div>`}
        ${!joined && waiting && showRetry && html`<p class="notice" id="job-waiting-approval" role="status"><strong>Waiting for an approval.</strong> An administrator must approve the named production action. Review the recorded steps before continuing.</p>`}
        ${!joined && !pendingPoll && !ctScheduled(j) && !stopped && !closed && j.error && (j.kind === 'issue' && j.state === 'cancelled' ? html`<p class="notice" role="status">${j.error}</p>` : html`<p class="delivery-error"><strong>Cause.</strong> ${j.error}</p>`)}
        ${model.superseded(j.delivery?.deployment) && html`<p class="notice">Another delivery has replaced one or more places. Review the replacement on the delivery page.</p>`}
        ${j.closing && html`<p class="next-step" role="status" id="job-closing"><strong>Next step.</strong> ${j.closing.allowed
          ? html`<a href="#deployments/${j.subjectId}">Open the delivery</a> and choose <strong>Close delivery…</strong> to end this job.` : j.closing.reason}</p>`}
        ${!joined && !recovery && showRetry && html`<p class="next-step" role="status"><strong>Next step.</strong> ${waiting
          ? may('manage') ? 'Approve it, then it runs.' : 'Ask an administrator to review this job and its approval.'
          : retryAllowed ? 'Fix the cause, then retry.' : 'Share this job with someone who can resolve the cause and retry.'}
          ${j.kind === 'deploy' && 'Retrying resumes the same delivery without ordering a new certificate.'}</p>`}
        ${panel('Steps', j.steps.length
          ? table([fit('Step'), 'State', fit('Attempts'), fit('Started'), fit('Finished')],
              j.steps.map((s) => {
                const [tone, text] = stopped && ['unknown', 'retry', 'waiting', 'pending'].includes(s.state)
                  ? ['neutral', 'Cancelled'] : j.kind === 'discovery_ct_poll' && ['unknown', 'retry'].includes(s.state)
                  ? ['warning', j.state === 'queued' ? 'Check incomplete · retry scheduled' : 'Check incomplete']
                  : s.state === 'retry' && j.state === 'queued' && j.nextRunAt
                  ? ['warning', 'Retry scheduled']
                  : s.outcome === 'observed' && ['waiting', 'failed_terminal'].includes(s.state)
                  ? ['info', 'Read back from the system']
                  : STEP_STATE[s.state] || ['neutral', s.state];
                return [stepWords(s.name), html`${V.parts.toned([tone, text])}${s.error && (!stopped || j.delivery?.deployment?.retired) && !pendingPoll && !ctScheduled(j) && html`<small>${s.error}</small>`}`, s.attempts, when(s.intentAt, { none: 'Not yet' }), when(s.finishedAt, { none: 'Not yet' })];
              }), 'Steps of this job')
          : empty('No step has started', 'The job has not run yet.'), { count: j.steps.length })}`;
    },
  };

  V.actions.register('run-job-now', async (element) => {
    element.disabled = true;
    try {
      await V.api.call('runJobNow', { params: { id: element.dataset.job } });
      V.ui.toast('The next attempt starts now.');
    } catch (error) {
      V.ui.toast(V.forms.explain(error, { write: true }), { tone: 'error' });
    }
    await V.app.reload();
  });

  V.actions.register('resolve-service-apply', (element) => {
    const { job, intent, decision, note } = element.dataset;
    if (decision === 'stop_waiting') {
      return pieces.confirmAction({
        heading: 'Stop waiting for activation',
        body: html`<p>VERNIMP will check the configured certificate and the TLS endpoint before releasing the place. If the expected certificate is already served, the job can continue to verification.</p>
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
        ? html`<p>VERNIMP will send one more restart for this place. The affected service may be briefly unavailable.</p>`
        : html`<p>Use this after checking the restart on the target. VERNIMP will continue with the normal verification for this place.</p>`,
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
  // The record of an action has a code, such as "connection_profile.credential_replaced". The page says it in words; the
  // code itself is one disclosure away, and the search finds it too. First what it is about, then what happened to it.
  const ABOUT = { certificate: 'Certificate', version: 'Certificate version', deployment: 'Delivery', delivery: 'Delivery', consumer: 'System', connection_profile: 'Connection', connection: 'Connection', 'connection.pins': 'Pinned keys', worker: 'Agent', agent: 'Agent', binding: 'Place', ca_profile: 'Certificate authority', issuing_ca: 'VERNIMP CA', ca_reissue: 'Replacement of certificates',
    dns_profile: 'DNS provider', 'dns.record': 'DNS record', acme: 'ACME', 'acme.order': 'Order at the CA', adcs: 'AD CS', scep: 'SCEP', csr: 'CSR', 'manual.csr': 'CSR', mcp: 'MCP', ldap: 'LDAP', approval: 'Approval', job: 'Job', key: 'Private key', policy: 'Renewal policy', probe: 'Live check', user: 'User', account: 'Account', session: 'Session', sign_in: 'Sign-in', directory: 'Directory', tenant: 'Tenant', team: 'Team',
    'notification.channel': 'Notification channel', 'notification.rule': 'Notification rule', 'monitor.endpoint': 'Watched service', 'monitor.fingerprint': 'Certificate of a watched service', 'monitor.policy': 'Monitoring', discovery: 'Discovery', 'discovery.ssh': 'SSH host', 'discovery.scan_job': 'Scan', 'discovery.ct_watch': 'Watch of public logs', 'discovery.ct_source': 'Source of public logs', 'discovery.ct_issuance': 'Certificate in a public log',
    backup: 'Backup', update: 'Update', console_certificate: 'Console certificate', customer_report: 'Report', certificate_template: 'Certificate template' };
  const DONE = { replace: 'replaced', create: 'created', delete: 'deleted', update: 'updated', disable: 'disabled', enable: 'enabled', retire: 'retired', recover: 'recovered', configure: 'configured', activate: 'activated', deactivate: 'deactivated', prepare: 'prepared', remove: 'removed', change: 'changed', start: 'started', submit: 'submitted' };
  const EVENTS = { 'deployment.verified': 'Delivery seen live', 'deployment.superseded': 'Delivery replaced by a later one', 'deployment.needs_attention': 'Delivery stopped', 'deployment.state': 'Delivery went on', 'deployment.compensating_rollback_queued': 'Delivery is rolled back by itself', 'approval.superseded': 'Approval replaced by a later one', 'job.parked': 'Job stopped', 'job.brought_forward': 'Job started early', 'certificate.order_continued': 'Order tried again with the changed DNS credential',
    'binding.probed': 'Place checked live', 'worker.mode_changed': 'What the agent may do changed', 'worker.confirmed': 'Agent confirmed', 'notification.send': 'Notification', 'acme.order': 'Order at the CA', 'acme.finalize': 'Certificate request at the CA', 'session.sign_in': 'Sign-in', 'session.sign_out': 'Sign-out', 'account.login': 'Sign-in', 'account.logout': 'Sign-out', 'user.login': 'Sign-in',
    'user.change_password': 'Change of a password', 'user.reset_password': 'Reset of a password', 'user.change_role': 'Change of a role', 'policy.changed': 'Renewal policy changed' };
  function eventWords(action, done = true) {
    // The result beside it says whether it only started.
    const code = String(action || '').replace(/\.(intended|intent|outcome)$/, '');
    if (code === 'discovery.ssh.replace') return done ? 'SSH login key replaced' : 'Replace SSH login key';
    if (EVENTS[code]) return EVENTS[code];
    const parts = code.split('.'), two = parts.slice(0, 2).join('.');
    const [about, rest] = parts.length > 2 && ABOUT[two] ? [ABOUT[two], parts.slice(2)] : ABOUT[parts[0]] ? [ABOUT[parts[0]], parts.slice(1)] : ['', parts];
    // What was refused or failed did not happen: "Delete certificate", not "Certificate deleted".
    if (!done && about && rest.length === 1 && DONE[rest[0]]) return `${rest[0]} ${/^[A-Z][a-z]/.test(about) ? about[0].toLowerCase() + about.slice(1) : about}`.replace(/^./, (c) => c.toUpperCase());
    const words = rest.map((word) => DONE[word] || word.replaceAll('_', ' ')).join(' ');
    return `${about} ${words}`.trim().replace(/^./, (c) => c.toUpperCase());
  }
  // The audit log records an intent as `ok` before the side effect happens (for example
  // notification.send.intended). That entry says the action started, not that it succeeded; the
  // outcome follows in a later entry. The recorded value stays visible under Details.
  const RESULTS = [
    ['started', 'info', 'Started'],
    ['succeeded', 'success', 'Done'],
    ['failed', 'error', 'Failed'],
    ['denied', 'warning', 'Refused'],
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
  const resultLabel = (key) => (RESULT_OF[key] ? RESULT_OF[key][1] : key.startsWith('raw:') ? key.slice(4).replaceAll('_', ' ').replace(/^./, (c) => c.toUpperCase()) : 'Not recorded');
  const resultState = (key) => V.parts.toned(RESULT_OF[key] || ['neutral', resultLabel(key)]);
  const detailText = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v));
  function auditDetail(e) {
    const entries = Object.entries(e.detail || {});
    return html`<details class="history-detail"><summary>Details</summary>
      <dl>
        <div><dt>Recorded as</dt><dd><code>${e.action}</code></dd></div>
        <div><dt>Recorded result</dt><dd><code>${e.outcome || 'none'}</code></dd></div>
        ${e.objectId && html`<div><dt>Object ID</dt><dd><code class="break">${e.objectId}</code></dd></div>`}
        ${entries.map(([k, v]) => html`<div><dt>${k}</dt><dd><code class="break">${detailText(v)}</code></dd></div>`)}
      </dl></details>`;
  }

  /** What an entry is about. The server records no name for some objects; then the page of the object says it. */
  function eventObject(e) {
    const named = e.objectName && e.objectName !== e.objectId, page = { deployment: 'deployments', job: 'jobs' }[e.objectType];
    const word = model.objectWord(e.objectType);
    return named ? html`<div class="two-lines"><div class="break">${e.objectName}</div>${e.objectType && html`<div class="muted">${word.replace(/^./, (c) => c.toUpperCase())}</div>`}</div>`
      : page && e.objectId ? html`<a href="#${page}/${encodeURIComponent(e.objectId)}">Open the ${word}</a>` : e.objectType ? word.replace(/^./, (c) => c.toUpperCase()) : V.parts.none;
  }

  // The server searches who, action, object, result and every recorded detail of the whole log.
  const auditSpec = (data = {}) => ({
    caption: 'History entries', noun: 'entries', placeholder: 'Who, name or detail', sort: '-time',
    filters: [{ id: 'result', label: 'Show', all: 'All', scope: true, words: resultLabel,
      options: (entries) => [...RESULTS.map(([key]) => key), ...[...new Set(entries.map(resultKey))].filter((key) => key.startsWith('raw:')).sort()].map((key) => [key, resultLabel(key)]) }],
    period: { label: 'Filter by time' },
    columns: [
      { id: 'action', label: 'What happened', sort: true, locked: true, cell: (e) => html`<strong>${eventWords(e.action, resultKey(e) === 'succeeded')}</strong>${auditDetail(e)}` },
      { id: 'object', label: 'For', sort: true, cell: eventObject },
      { id: 'result', label: 'Result', sort: true, fit: true, type: 'severity', cell: (e) => {
        const key = resultKey(e);
        return html`<div class="two-lines">${resultState(key)}${key === 'started' && html`<div class="muted">A later entry has the result</div>`}</div>`;
      } },
      { id: 'time', label: 'When', sort: true, locked: true, fit: true, type: 'date', cell: (e) => V.parts.moment(e.at) },
      { id: 'actor', label: 'Who', sort: true, fit: true, cell: (e) => html`<div class="two-lines"><div>${!e.actor || e.actor === 'system' ? 'VERNIMP' : e.actor}</div>${e.detail?.byScheduler && html`<div class="muted">By itself</div>`}</div>` },
      { id: 'code', label: 'Recorded as', optional: true, cell: (e) => html`<code class="break">${e.action}</code>` },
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
      return html`${title('History', '', button('Check the history', { action: 'verify-audit', allowed: may('manage'), reason: roleReason('manage') }))}
        <div id="verify-result" role="status" aria-live="polite"></div>
        <section class="panel compact-list" aria-label="History">${data.all ?? data.entries.length ? V.tables.list('audit', data.entries, auditSpec(data))
          : empty('No entries yet', 'Every change is recorded here, with who made it and how it ended.')}</section>
        <section class="panel panel-flush folds">${V.parts.fold('history-proof', 'How a changed or missing entry is found', '', html`<p>Every entry contains the fingerprint of the entry before it. <strong>Check the history</strong> calculates all of them again and names the first one that does not fit.</p>
          <p>Fingerprint of the newest entry: <code id="chain-head">${headWords(data.chainHead)}</code></p>`)}</section>`;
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
        ? html`<p class="verify-ok">${V.parts.state('green', 'The history is intact.')} All ${r.rows} entries up to entry ${r.headSeq} are unchanged. Fingerprint of the newest one: <code>${String(r.head).slice(0, 16)}…</code></p>`
        : html`<p class="verify-bad">${V.parts.state('red', `The history was changed at entry ${r.brokenAt}.`)} The entries after it cannot be trusted. Change nothing. Keep a copy of the database, and find out who could write to it.</p>`);
    } catch (error) {
      put(target, html`<p class="error-text">${V.forms.explain(error, { write: false })}</p>`);
    } finally {
      el.disabled = false;
    }
  });

})();
