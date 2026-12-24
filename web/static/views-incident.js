// A checklist for this tab and sign-in. Only an explicit review can submit
// one ordinary order or one coordinated delivery. Refreshes are reads only.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, model, certificateActions } = V;
  const { html, title, panel, table, button, linkButton, environment, shortFp, clock, $ } = V.ui;
  const plans = new WeakMap();
  const current = () => plans.get(V.app.session);
  const allowed = () => certificateActions.managesInventory() && !V.app.expired;
  const here = plan => allowed() && current() === plan && V.current.name === 'incident';
  const href = id => '#certificates/' + encodeURIComponent(id);
  const nonempty = s => typeof s === 'string' && !!s.trim();
  const latest = c => c.versions?.find(v => v.number === c.currentVersion);
  const definition = c => JSON.stringify([c.name, c.names, c.environment, c.caProfileId, c.dnsProfiles,
    c.keyPolicy, c.templateVersionId, c.subject, c.sans, c.ownerTeamId]);
  const identity = v => JSON.stringify([v?.id, v?.number, v?.fingerprint]);
  const endpoint = e => JSON.stringify([e.bindingId, e.host, e.port, e.sni || e.host]);
  const unavailable = c => c.source || c.archived || !c.currentVersion || !c.totalBindings;

  function selection(certificates) {
    return panel('Choose certificates', html`
      <p>Choose an action for at least two certificates. Pick one as the canary to change first. The rest follow in the order shown, one certificate at a time.</p>
      <p>Each selection includes every system and binding. All need a trusted live check from the last 24 hours. Choose a stored version only if every system still serves an older version.</p>
      <div id="incident-selection">
        ${table(['Certificate', 'Action', 'First stage'], certificates.map(c => [
          html`<a class="break" href="${href(c.id)}">${c.name}</a> ${environment(c.environment)}
            <small class="break">${c.names.join(', ')} · ${c.caProfile} · Version ${c.currentVersion} · Bindings ${c.totalBindings}</small>`,
          html`<label><span class="visually-hidden">Action for ${c.name}</span>
            <select data-incident="${c.id}"><option value="">Exclude</option>
              ${c.renewalSource !== 'manual' && html`<option value="order">Reissue, then deliver</option>`}
              <option value="stored">Deliver version ${c.currentVersion}</option>
            </select></label>`,
          html`<label class="check"><input type="radio" name="incident-canary" value="${c.id}" disabled>
            <span>Canary<span class="visually-hidden"> for ${c.name}</span></span></label>`,
        ]), 'Issued certificates with bindings managed by VERNIMP')}
        <p role="status" id="incident-count"></p>
        <div class="actions"><button type="button" class="primary" id="incident-review" disabled>Review rollout</button>
          ${linkButton('Cancel', '#certificates')}</div>
      </div>`);
  }

  function bindSelection(main, { certificates }) {
    const host = $('#incident-selection', main);
    if (!host || !certificates) return;
    const review = $('#incident-review', host);
    const choices = [...host.querySelectorAll('[data-incident]')];
    const radios = [...host.querySelectorAll('[name="incident-canary"]')];
    function selected() {
      const entries = [];
      for (const [i, choice] of choices.entries()) {
        const c = certificates[i];
        const radio = radios[i];
        if (!c || c.id !== choice.dataset.incident || radio.value !== c.id) return [];
        radio.disabled = !choice.value;
        if (radio.disabled) radio.checked = false;
        if (['order', 'stored'].includes(choice.value)) entries.push({
          id: c.id, name: c.name, number: c.currentVersion, canary: radio.checked, order: choice.value === 'order',
        });
      }
      const ready = entries.length >= 2 && entries.filter(e => e.canary).length === 1 &&
        new Set(entries.map(e => e.id)).size === entries.length;
      $('#incident-count', host).textContent = entries.length + ' selected' +
        (ready ? ' · Canary first, then one stage per certificate.' : ' · Select at least two and mark one canary.');
      review.disabled = !ready;
      return ready ? entries.sort((a, b) => Number(b.canary) - Number(a.canary)) : [];
    }
    host.onchange = selected;
    selected();
    review.onclick = () => {
      const entries = selected();
      if (!entries.length || !here(undefined) || V.current.data?.certificates !== certificates) return;
      plans.set(V.app.session, { entries });
      return V.app.redraw();
    };
  }

  // Pin the reviewed inputs once. Subsequent reads may invalidate but never
  // silently expand the list or replace the previous delivery.
  function pin(entry, c) {
    const groups = model.versionTargets(c, latest(c) || {}, clock.now());
    entry.definition = definition(c);
    entry.original = identity(latest(c));
    entry.previousOrder = c.latestIssueJob?.id;
    entry.steps = [...groups.values()].map(({ consumer, delivery: d, tokens }) => ({
      consumerId: consumer.id, name: consumer.name, environment: consumer.environment, tokens,
      adapterType: consumer.adapterType, connectionProfileId: consumer.connectionProfileId, workerId: consumer.worker?.id,
      previousId: d?.id, previousJob: d?.jobId, previousNumber: d?.versionNumber,
      previousFingerprint: d?.versionFingerprint, previousVersion: d?.versionId,
    }));
  }

  async function read(plan, fullId) {
    const results = [];
    // Bound simultaneous snapshots. Recheck all host modes together, even
    // when the action under review is on a different certificate.
    for (let i = 0; i < plan.entries.length; i += 3) {
      if (!here(plan)) break;
      results.push(...await Promise.all(plan.entries.slice(i, i + 3).map(async entry => {
        const id = entry.id;
        try {
          const c = await api.call('certificateWithDestinations', { params: { id } });
          const rows = c.destinations.flatMap(consumer => consumer.bindings.map(binding => ({ consumer, binding })));
          return { ...c, rows };
        } catch {
          return null;
        }
      })));
    }
    if (!here(plan)) return results;
    const { adapters } = await api.call('adapters').catch(() => ({ adapters: [] }));
    const manifests = new Map(adapters.map(a => [a.type, a]));
    const consumers = results.flatMap(c => c?.destinations || []);
    for (const consumer of consumers) consumer.manifest = manifests.get(consumer.adapterType);
    const agents = consumers.filter(c => c.manifest?.capabilities?.async_external_actor);
    if (agents.length && here(plan)) {
      const { hosts } = await api.call('hosts').catch(() => ({ hosts: [] }));
      const byConnection = new Map();
      for (const host of hosts) {
        const key = host.connection_profile_id;
        if (key) byConnection.set(key, byConnection.has(key) ? null : host);
      }
      for (const consumer of agents) {
        const host = byConnection.get(consumer.connectionProfileId);
        if (host) consumer.worker = { id: host.id, hostname: host.hostname, state: host.state, mode: host.mode };
      }
    }
    // The delivery dialog shows the reviewed connection identity.
    if (fullId && here(plan)) {
      const { connectionProfiles } = await api.call('connectionProfiles');
      for (const consumer of results.find(c => c?.id === fullId)?.destinations || []) {
        consumer.profile = model.connectionFor(consumer, consumer.manifest, connectionProfiles);
        if (!consumer.profile) throw new api.ApiError('Connection unavailable. Review the system.', { status: 409 });
      }
    }
    return results;
  }

  // Require evidence for exactly the endpoints of this delivery. The same
  // fingerprint observed for another job or a previous binding is insufficient.
  function evidence(group) {
    for (const b of group.bindings) {
      const d = b.deployment;
      const endpoints = b.endpoints || [];
      if (b.verification !== 'probe' || !endpoints.length || d?.stage !== 'verified' ||
          d.rollbackJobId || d.failure || d.retired || model.superseded(d) ||
          d.versionFingerprint !== group.delivery.versionFingerprint || d.versionNumber !== group.delivery.versionNumber ||
          d.consumerId !== group.consumer.id || d.certificateId !== b.certificateId ||
          !Number.isFinite(Date.parse(d.boundAt)) || d.endpoints?.length !== endpoints.length ||
          new Set(endpoints.map(endpoint)).size !== endpoints.length ||
          endpoints.some(e => !e.host || !e.port || e.bindingId !== b.id || !(Date.parse(e.checkedAt) >= Date.parse(d.boundAt)) ||
            !d.endpoints.some(p => endpoint(p) === endpoint(e) && p.checkedAt === e.checkedAt &&
              p.servedFingerprint === e.servedFingerprint && p.fingerprintMatch === true &&
              p.chainResult === 'trusted' && p.nameMatch === true && !p.error)))
        return 'Missing or inconsistent delivery evidence. Review the binding and check live.';
    }
    return '';
  }

  function assess(entry, c, now) {
    const stop = status => ({ entry, c, status });
    if (!entry.steps?.length) return stop('Could not establish the initial scope. Check the certificate, close the list and select again.');
    if (c?.id !== entry.id || unavailable(c) || c.name !== entry.name || definition(c) !== entry.definition)
      return stop('Certificate unavailable or changed. Review the selection.');
    const job = c.latestIssueJob;
    const version = latest(c);
    const ordering = entry.order && !entry.attempted;
    if (entry.attempted) {
      if (!entry.jobId) return stop('Order outcome unknown. Check Jobs before making another change.');
      if (job?.id !== entry.jobId || job.kind !== 'issue' || job.subjectType !== 'certificate' || job.subjectId !== entry.id)
        return stop('Order could not be confirmed. Check the original job.');
      if (job.state !== 'succeeded') return stop(['queued', 'running'].includes(job.state)
        ? 'Waiting for the order. Refresh results.' : 'Order stopped. Review the original job.');
      if (c.reissueDelivery !== 'later' || c.reissueJobId !== entry.jobId || c.currentVersion !== entry.number + 1)
        return stop('The new version could not be linked to this order. Check Jobs.');
    } else {
      if (c.currentVersion !== entry.number || identity(version) !== entry.original ||
          entry.previousOrder !== job?.id || (job && job.state !== 'succeeded') || c.adcsRequest?.canRecover)
        return stop('Version or order changed or needs attention. Review the certificate.');
      if (ordering && (c.renewalSource === 'manual' || !c.actions?.forceRenew?.allowed))
        return stop('Reissue unavailable. Check renewal options.');
    }
    if (!version?.id || !/^[a-f0-9]{64}$/i.test(version.fingerprint) || (!ordering &&
        (version.importRestriction || !(Date.parse(version.notBefore) <= now && Date.parse(version.notAfter) > now))))
      return stop('No valid replacement version. Review the certificate.');
    const groups = model.versionTargets(c, version, now);
    if (groups.size !== entry.steps.length) return stop('The list of systems changed. Review the certificate.');
    const plan = { certificateId: entry.id, version, steps: entry.steps };
    const progress = model.versionProgress(plan, groups, now);
    let next;
    for (const result of progress) {
      const { group, step } = result;
      if (!group || group.incomplete || group.consumer.environment !== step.environment || group.consumer.name !== step.name ||
          group.consumer.paused || group.consumer.adapterType !== step.adapterType ||
          group.consumer.connectionProfileId !== step.connectionProfileId ||
          JSON.stringify(step.tokens) !== JSON.stringify(group.tokens) || !step.tokens.every(nonempty))
        return stop('A system or one of its places changed or was paused. Review the scope.');
      const blocked = reason => stop(step.name + ' · ' + reason);
      if (step.attempted && !result.done) return blocked(result.status);
      const { manifest, worker } = group.consumer;
      if (!manifest?.capabilities) return blocked('Adapter unavailable. Check the system.');
      if (manifest.capabilities.async_external_actor) {
        if (!worker?.id || worker.state !== 'active' || (step.workerId && worker.id !== step.workerId))
          return blocked('Could not confirm an active computer. Check Agents and review the connection.');
        if (model.deliveryHold(group.consumer))
          return blocked(worker.mode === 'inspect' ? worker.hostname + ' is in Inspect only mode. Check Agents before continuing.'
            : 'Delivery mode unknown. Check Agents before continuing.');
      }
      if (step.attempted && group.bindings.some(b => !b.versions?.some(v => identity(v) === identity(version))))
        return blocked('The replacement is no longer available for every binding.');
      if (!step.attempted) {
        if (!ordering && !result.ready) return blocked(result.status);
        if (!step.previousId || !step.previousJob || !step.previousVersion || !/^[a-f0-9]{64}$/i.test(step.previousFingerprint))
          return blocked('Previous delivery unknown. Review the certificate.');
        const previous = { id: step.previousVersion, number: step.previousNumber, fingerprint: step.previousFingerprint };
        const before = { ...step, receipt: { deploymentId: step.previousId, jobId: step.previousJob } };
        const [proof] = model.versionProgress({ certificateId: entry.id, version: previous, steps: [before] }, groups, now);
        if (!proof.done) return blocked(proof.status);
        if (ordering && c.reissueDelivery === 'later' && previous.id !== version.id)
          return blocked('A deferred version is waiting. Review it before ordering another.');
        next ||= result;
      }
      const problem = evidence(group);
      if (problem) return blocked(problem);
    }
    if (ordering) return { entry, c, status: 'Ready to reissue only', action: entry };
    if (next) return { entry, c, plan, group: next.group, action: next.step, status: 'Ready to deliver to ' + next.step.name };
    return { entry, c, done: true, status: 'Verified live · Trusted chains · Names match' };
  }

  function evaluate(plan, results) {
    const now = clock.now();
    const rows = plan.entries.map((entry, i) => assess(entry, results[i], now));
    const first = rows.find(row => !row.done);
    // If a completed stage regresses it must block even an open review.
    const next = first?.action && !rows.some(row => !row.done && !row.action) ? first : null;
    return { rows, next, count: rows.filter(row => row.done).length };
  }

  function progress(plan, results) {
    const { rows, next, count } = evaluate(plan, results);
    const complete = count === rows.length;
    return panel('Rollout stages', html`<div id="incident-progress">
      <p role="status" id="incident-status" tabindex="-1"><strong>${count} of ${rows.length} certificates verified.</strong>
        ${plan.busy ? 'Checking the selection…' : plan.error || (complete
          ? 'Review any revocation separately.' : next ? 'Review one action at a time.' : 'Stopped. Review the results below before continuing.')}</p>
      <p>Every delivery includes all the listed services on one system. Check the service after the canary before confirming the next stage. Nothing is revoked here.</p>
      ${table(['Stage', 'Systems and places', 'Result', 'Review'], rows.map(({ entry, c, status, action }, i) => [
        html`<strong>${i + 1}${entry.canary ? ' · Canary' : ''}</strong>
          <div class="break"><a href="${href(entry.id)}">${entry.name}</a> ${c && environment(c.environment)}</div>
          <small class="break">${c?.caProfile} · ${entry.order ? 'Reissue, then deliver' : 'Deliver stored version'}</small>
          ${c && latest(c) && html`<small>Current version ${c.currentVersion} · ${shortFp(latest(c).fingerprint)}…</small>`}`,
        html`<ul class="plain spaced">${entry.steps?.map(step => html`<li class="break">
          <strong>${step.name}</strong> ${environment(step.environment)} · Previous version ${step.previousNumber || 'unknown'}
          ${step.previousFingerprint && html`<small>Previous fingerprint ${shortFp(step.previousFingerprint)}…</small>`}
          ${c?.rows.filter(r => r.consumer.id === step.consumerId).map(({ binding }) => html`
            <small class="break">${binding.label} · ${(binding.endpoints || []).map(e => e.host && model.addressOf(e) + (e.sni && e.sni !== e.host ? ' · ' + e.sni : '')).join(', ') || 'No live endpoint'}</small>`)}
          ${step.receipt && html`<small><a href="#jobs/${encodeURIComponent(step.receipt.jobId)}">Delivery job</a>
            · <a href="#deployments/${encodeURIComponent(step.receipt.deploymentId)}">Delivery and rollback</a></small>`}
        </li>`)}</ul>`,
        html`<span class="break">${action && next?.entry !== entry ? 'Waiting for other checks' : status}</span>
          ${entry.jobId && html`<small><a href="#jobs/${encodeURIComponent(entry.jobId)}">Order job</a></small>`}`,
        next?.entry === entry && !plan.busy && button(action === entry ? 'Review reissue…' : 'Review delivery…', {
          action: 'incident-step', tone: 'primary', data: { id: entry.id, consumer: action.consumerId || '', version: latest(c).id },
        }),
      ]), 'Incident rollout in delivery order')}
      <p class="hint">Only this tab keeps the list. Reloading the tab, signing out or closing the list clears it. Submitted jobs continue. Check Jobs before starting over.</p>
      <div class="actions">${!plan.busy && button('Refresh results', { action: 'reload-view' })}
        ${linkButton('Check jobs', '#jobs')}
        ${!plan.busy && button('Close list', { action: 'incident-close' })}</div>
    </div>`);
  }

  V.views.incident = {
    title: 'Incident rollout', section: 'certificates', parent: ['certificates', 'Certificates'],
    holdRefresh: () => true,
    async load() {
      if (!allowed()) return {};
      const plan = current();
      if (!plan) {
        const { certificates } = await api.call('certificateInventory');
        return { certificates: certificates.filter(c => !unavailable(c)) };
      }
      const results = await read(plan);
      if (here(plan) && !plan.pinned) {
        plan.entries.forEach((entry, i) => {
          if (results[i]?.id === entry.id) pin(entry, results[i]);
        });
        plan.pinned = true;
      }
      return { results };
    },
    render({ certificates, results }) {
      if (!allowed()) return linkButton('Certificates', '#certificates');
      return html`${title('Incident rollout', 'Confirm each order and delivery separately. Existing approvals and automatic renewal policies still apply.')}
        ${current() && results ? progress(current(), results) : certificates?.length >= 2 ? selection(certificates)
          : html`<p role="status">You need at least two issued certificates with bindings in the managed inventory.</p>${linkButton('Certificates', '#certificates')}`}`;
    },
    bind(main, data) {
      if (data.results) $('#incident-status', main)?.focus();
      else bindSelection(main, data);
    },
  };

  V.actions.register('incident-close', () => {
    const plan = current();
    if (!plan || plan.busy || !here(plan)) return;
    plans.delete(V.app.session);
    return V.app.redraw();
  });

  V.actions.register('incident-step', async el => {
    const plan = current();
    if (!plan || plan.busy || !here(plan) || !V.current.data?.results) return;
    const { next } = evaluate(plan, V.current.data.results);
    if (!next || next.entry.id !== el.dataset.id || (next.action.consumerId || '') !== el.dataset.consumer ||
        latest(next.c).id !== el.dataset.version) return;
    const { action, entry } = next;
    const token = V.current.token;
    plan.busy = true;
    plan.error = '';
    el.disabled = true;
    const check = () => {
      if (!here(plan) || token !== V.current.token || !plan.busy || action.attempted)
        throw new api.ApiError('This review is no longer current. Check Jobs.', { status: 409 });
    };
    const revalidate = async () => {
      check();
      const results = await read(plan, entry.id);
      check();
      const fresh = evaluate(plan, results).next;
      if (fresh?.action !== action || identity(latest(fresh.c)) !== identity(latest(next.c)))
        throw new api.ApiError('Scope or verification changed. Close this review and refresh results.', { status: 409 });
      return fresh;
    };
    try {
      const fresh = await revalidate();
      if (action === entry) {
        const later = certificateActions.reissueLater(fresh.c, 'This order counts against any CA rate limits. It does not start delivery.');
        const receipt = await V.pieces.confirmAction({
          ...later, noDefault: true, done: 'Reissue started. Refresh results to check the order.',
          subjects: [{ type: 'certificate', id: entry.id, name: entry.name, environment: fresh.c.environment }],
          revalidate,
          request() {
            check();
            entry.attempted = true;
            return later.request();
          },
        });
        if (entry.attempted && receipt?.created === true && nonempty(receipt.jobId) && receipt.jobId !== entry.previousOrder)
          entry.jobId = receipt.jobId;
      } else {
        const { group } = fresh;
        const receipt = await certificateActions.confirmRedeploy(group.consumer, group.bindings[0],
          { plan: fresh.plan, step: action, guard: { check, revalidate } });
        if (action.attempted && !action.refused && receipt?.created === true && nonempty(receipt.jobId) &&
            nonempty(receipt.deploymentId) && receipt.deploymentId !== action.previousId && receipt.jobId !== action.previousJob)
          action.receipt = { jobId: receipt.jobId, deploymentId: receipt.deploymentId };
      }
    } catch {
      plan.error = 'Could not confirm the selection. Refresh results and check Jobs.';
    } finally {
      plan.busy = false;
      if (here(plan)) await V.app.reload();
      plan.error = '';
    }
  });
})();
