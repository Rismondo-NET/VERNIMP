// Certificates and consumers: the pages where the work happens.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, chip, when, ago, title, empty, panel, table, fit, facts, environment, date, may, roleReason, button, linkButton, openModal, closeModal, toast, fingerprint, shortFp, $ } = V.ui;
  const { model, api, pieces } = V;
  const views = (V.views = V.views || {});
  const load = (name, params) => api.call(name, { params });

  const current = () => V.current.data;

  // ---- certificates ---------------------------------------------------------------------------
  const RENEWAL_PROBLEMS = {
    ari_directory_unavailable: 'The CA directory could not be read.',
    ari_endpoint_refused: 'The server could not use the CA’s renewal address.',
    ari_certificate_id_unavailable: 'The server could not identify this certificate to the CA.',
    ari_unavailable: 'The CA did not return renewal information.',
    ari_invalid_window: 'The CA returned a renewal window the server could not use.',
  };
  // These notes do not say why a window is missing: they describe the plan the server settled on. They are shown
  // whatever the source of the time is.
  const PLAN_NOTES = {
    clock_offset: html`Unattended renewal of this certificate is paused, because of this server’s clock against the CA’s or because these names were ordered too often. The <a href="#alerts">alert of the CA profile</a> says which. Issuing and forcing a renewal still work.`,
    renewal_not_extended: 'The last renewal did not extend the expiry date. An administrator needs to check the CA subscription and profile.',
    renewal_too_soon: 'The CA asked for a second early replacement of this certificate. VERNIMP does not do that without a person: only one early replacement is made per certificate lifetime. The time shown is the ordinary one, and an alert asks a person to decide.',
    renewal_bounds_cross: 'This certificate lives too short to keep both limits (no renewal in the first third of its life, none in its last sixth or last three days). The earliest allowed time is used.',
  };
  const manualSigning = (c) => c.renewalSource === 'manual' || !!c.manual;
  const orderActive = (job) => ['queued', 'running'].includes(job?.state);
  function renewalTiming(c) {
    if (c.source === 'acme_server') return 'Renewed by the ACME client.';
    if (c.source === 'csr') return 'Renew by submitting a CSR.';
    if (c.paused) return 'Automatic renewal and delivery are paused. Work already queued can continue.';
    if (manualSigning(c)) {
      if (c.manual?.pending) return 'The CSR is ready for signing.';
      if (c.manual?.renewalCSRCancelled) return 'The renewal CSR was cancelled.';
      if (c.state === 'renewal_due' || c.state === 'expired') return 'Review the CSR before arranging signing and upload.';
      return `A fresh CSR is prepared ${c.renewBeforeDays} days before expiry.`;
    }
    const note = PLAN_NOTES[c.renewalProblem];
    const reason = c.renewalSource === 'ari' ? 'The CA recommended this window.'
      : c.renewalSource === 'override' ? `Set to ${c.renewBeforeDays} days before expiry.`
      : c.renewalSource === 'template' ? 'Based on the AD CS template renewal period and certificate lifetime.'
      : c.renewalSource === 'fraction' ? `${note ? '' : `${RENEWAL_PROBLEMS[c.renewalProblem] || (c.renewalProblem ? 'The CA’s renewal window could not be used.' : 'The CA gives no renewal window.')} `}VERNIMP uses a share of the certificate’s lifetime.` : '';
    return html`${reason}${note && html`<small id="renewal-plan-note">${note}</small>`}${c.renewalWindow && html`<small>Window: ${V.ui.dateTime(c.renewalWindow.startAt)} to ${V.ui.dateTime(c.renewalWindow.endAt)}</small>`}
      ${c.renewalOverrideDoesNotFit && html`<small class="error-text">The chosen number of days does not fit this certificate’s lifetime.</small>`}`;
  }
  const managesInventory = () => may('manage') && !api.isSample();
  function archiveAction(c, detail = false) {
    if (!managesInventory()) return '';
    if (c.source) return detail ? '' : html`<small>${c.source === 'acme_server' ? 'ACME client' : 'External CSR'} · Cannot archive</small>`;
    const text = c.archived ? 'Restore paused…' : detail ? 'Remove from inventory…' : 'Remove…';
    const label = html`${text}<span class="visually-hidden"> ${c.name}</span>`;
    if (!c.archived && c.totalBindings > 0) return linkButton(label, `#certificates/${encodeURIComponent(c.id)}?remove=1`);
    if (c.totalBindings !== 0) return html`<small>Reload to check bindings.</small>`;
    return button(label, { action: 'archive-certificate', data: { id: c.id } });
  }
  V.actions.register('archive-certificate', el => {
    if (!managesInventory()) return;
    const data = current();
    const rows = data.id ? [data] : [...data.certificates, ...(data.archived || [])];
    const c = rows.find(row => row.id === el.dataset.id);
    if (!c || c.source || c.totalBindings !== 0) return;
    const archived = !c.archived;
    const label = archived ? 'Remove from inventory' : 'Restore paused';
    const root = openModal(html`<h2 class="break" id="modal-title">${archived ? `Remove ${c.name} from inventory?` : `Restore ${c.name} paused?`}</h2>
      <p class="break">${c.names.join(', ')} · ${c.caProfile} · ${environment(c.environment)}</p>
      ${archived ? html`<p>The certificate moves to Archived certificates at the end of the Certificates list. Automatic renewal and delivery stop. Its name stays reserved, and versions, keys, approvals and history are kept.</p>
        <p>Installed copies stay on their devices. Removing the certificate from inventory does not revoke it.</p>
        <p>You can restore it from Archived certificates. It comes back with renewal and delivery paused.</p>`
        : html`<p>The certificate returns to inventory with renewal and delivery paused. Nothing is renewed or delivered until you resume renewal. Review existing approvals before resuming.</p>`}
      <div id="archive-form"></div>`);
    V.forms.mount($('#archive-form', root), {
      id: 'archive', labelledBy: 'modal-title', submit: label, onCancel: closeModal,
      fields: [{ name: 'confirmName', label: `Type ${c.name} to confirm`, type: 'text', required: true,
        validate: value => value === c.name ? '' : 'Enter the display name exactly as shown.' }],
      onSubmit: ({ confirmName }) => api.call('archiveCertificate', { params: { id: c.id }, body: { archived, confirmName } }),
      onSuccess() {
        closeModal();
        toast(archived ? 'Certificate moved to Archived certificates. Installed copies stay in place.' : 'Certificate restored with renewal and delivery paused.');
        if (archived && data.id) location.hash = '#certificates';
        else return V.app.reload();
      },
    });
  });
  function certificateTable(certificates, consoleNames = [], manage = false) {
    if (!certificates.length) return empty('No certificates yet', 'A certificate says which names it covers and who signs it.', may('manage') ? linkButton('New certificate', '#certificates/new', 'primary') : '');
    const sorted = [...certificates].sort((a, b) => (a.notAfter ? Date.parse(a.notAfter) : Infinity) - (b.notAfter ? Date.parse(b.notAfter) : Infinity));
    return table(
      ['Certificate', 'Status', 'Renewal', 'Bindings', ...(manage ? [fit('Actions')] : [])],
      sorted.map((c) => [
        html`<a class="break" href="#certificates/${c.id}"><strong>${c.name}</strong></a><small class="break">${c.names.join(', ')}</small>
          <small class="break">${environment(c.environment)} CA profile · ${c.caProfile}</small>
          ${V.consoleTLS?.inventoryLink(c, consoleNames)}
          ${c.source === 'acme_server' && html`<small><a href="#settings/acme/${c.acmeProfileId}">ACME server</a></small>`}
          ${c.source === 'csr' && html`<small><a href="#certificates/sign-csr/${c.id}">CSR</a></small>`}`,
        html`${V.ui.certificateStatus(c)}${c.notAfter && html`<small>${date(c.notAfter)}</small>`}`,
        html`${V.ui.certificateSchedule(c)}<small>${renewalTiming(c)}</small>`,
        c.totalBindings === 0
          ? chip('neutral', 'No binding')
          : V.certificateSummary.bindingStatus(c),
        ...(manage ? [archiveAction(c)] : []),
      ]),
      'Certificates, soonest expiry first',
    );
  }
  V.certificateTable = certificateTable;

  views.certificates = {
    section: 'certificates',
    title: 'Certificates',
    load: async () => {
      const { teams } = await V.teamAccess();
      if (V.ui.role() === 'scoped' && !teams.length) return { certificates: [], teams };
      const manage = managesInventory();
      const [{ certificates }, consoleNames] = await Promise.all([
        load(manage ? 'certificateInventory' : 'certificates'), manage ? V.consoleTLS.suggestions() : [],
      ]);
      return { certificates: certificates.filter(c => !c.archived), archived: certificates.filter(c => c.archived), teams, consoleNames };
    },
    render: ({ certificates, teams = [], archived = [], consoleNames = [] }) =>
      html`${title('Certificates', V.app.session?.user?.role === 'scoped' ? 'Certificates owned by your teams.' : 'Certificates in inventory, soonest expiry first.',
        html`${may('manage') && linkButton('New certificate', '#certificates/new', 'primary')}
          ${may('manage') && linkButton('Create manual CSR', V.monitor.manualHref())}
          ${may('sign_csr') && linkButton('Sign a CSR', '#certificates/sign-csr')}
          ${!may('manage') && teams.some((team) => team.canCreateCertificate) && button('New certificate', { action: 'team-certificate-new', tone: 'primary' })}`)}
      ${panel('All certificates', certificateTable(certificates, consoleNames, managesInventory()), { id: 'panel-all-certificates', count: certificates.length })}
      ${managesInventory() && archived.length > 0 && html`<details class="destination" id="archive-history"><summary>Archived certificates (${archived.length})</summary>
        <p>Renewal and delivery are stopped. Installed copies stay on their devices. Restoring a certificate keeps it paused until you resume renewal.</p>
        ${table(['Certificate', 'Issuer', 'Environment', 'Actions'], archived.map(c => [
          html`<a class="break" href="#certificates/${c.id}">${c.name}</a><small class="break">${c.names.join(', ')}</small>`,
          html`<span class="break">${c.caProfile}</span>`, environment(c.environment), archiveAction(c),
        ]), 'Archived certificates')}</details>`}`,
  };

  const issueJobOf = (jobs, id) => jobs.find((j) => j.subjectType === 'certificate' && j.subjectId === id && j.kind === 'issue');

  function certificatePrimary(c, rows, job, recovery) {
    if (c.source || manualSigning(c)) return { kind: 'none' };
    if (orderActive(job)) return { kind: 'wait', note: 'The order is being processed. This page updates by itself.' };
    if (recovery === 'adcs_recover')
      return { kind: 'review', note: may('manage') ? 'Recover the existing request in the AD CS request panel.' : 'Ask an administrator to recover the existing AD CS request.' };
    const closed = recovery === 'closed' || recovery === 'adcs_closed';
    if (job && model.isParked(job) && !closed) {
      if (!model.canRetryJob(job, null, c.adcsRequest))
        return { kind: 'review', note: model.issueGuidance[recovery] || 'Review the hold on the latest order before ordering another certificate.' };
      if (job.approvalQuestion?.action === 'standing') {
        if (c.paused) return { kind: 'review', note: 'Renewal is paused. Review the schedule before resuming.' };
        if (V.approvals.awaitingRenewal(c, job, c.approvals))
          return { kind: 'review', note: 'One-time approval saved. The scheduler will pick up this order automatically.' };
        if (V.approvals.pendingRenewal(c, job))
          return { kind: 'renew-once', note: 'Approve this renewal once, or set up unattended renewal below for future orders.' };
        return { kind: 'review', note: 'Ask an administrator to review the approval for this order.' };
      }
      const approval = job.approvalQuestion?.action === 'retry';
      return { kind: 'retry-job', label: approval && may('manage') ? 'Approve and retry…' : recovery === 'collect' ? 'Retry original order' : 'Retry issuing', job,
        allowed: !!c.actions.forceRenew?.allowed && (!approval || may('manage')),
        reason: approval ? roleReason('manage') : c.actions.forceRenew?.reason || roleReason('manage'),
        note: model.issueGuidance[recovery] || (approval ? 'An administrator must approve a retry of the existing order.' : 'Review the latest order and fix the cause before retrying.') };
    }
    const newest = c.versions.find((v) => v.number === c.currentVersion) || c.versions[0];
    if ((!newest || Date.parse(newest.notAfter) <= V.ui.clock.now()) && (job?.state !== 'needs_attention' || recovery === 'closed')) {
      return { kind: 'issue', label: c.versions.length || closed ? 'Issue a new certificate' : 'Issue',
        allowed: !!c.actions.issue?.allowed, reason: c.actions.issue?.reason || roleReason('manage'),
        note: closed ? model.issueGuidance[recovery]
          : c.versions.length ? 'The newest version has expired.' : 'No certificate has been issued yet.' };
    }
    if (closed) return { kind: 'review', note: model.issueGuidance[recovery] };
    const todo = rows.find((r) => r.next.kind === 'retry') || rows.find((r) => r.next.primary);
    if (todo) {
      const retry = todo.next.kind === 'retry';
      const access = pieces.deliveryAccess(retry ? todo.binding.deployment.mode : 'deploy', todo.consumer.teamManaged);
      return { kind: retry ? 'retry-delivery' : 'deliver', label: rows.filter((r) => r.next.primary).length > 1 ? `${todo.next.label} (${todo.consumer.name})` : todo.next.label,
        row: todo, ...access, note: todo.next.note };
    }
    const review = rows.find((r) => ['review', 'recover'].includes(r.next.kind));
    if (review) return { kind: 'review', row: review, note: review.next.note };
    if (!rows.length) return { kind: 'review', note: may('manage') || c.teamManaged
      ? 'Choose a destination to deliver this certificate.' : 'Ask a manager of this certificate or an administrator to add a destination.' };
    return { kind: 'none', note: 'No delivery is pending.' };
  }

  const existingProof = 'The CA checks all names on every order. If it asks for a new challenge, issuance or renewal stops. VERNIMP makes no DNS changes.';
  function dnsPlanPanel(plan, error, certificateId) {
    if (!plan)
      return panel('How the names are proven', html`<p class="error-text">The plan could not be read: ${error}</p>`, { id: 'dns-plan-heading' });
    const dns = proofPanel(plan, certificateId);
    return withCAA(dns, plan, certificateId);
  }

  function proofPanel(plan, certificateId) {
    if (plan.acmePreauthorizedOnly) {
      const existing = html`${plan.problem && html`<p class="error-text" role="alert">${plan.problem}</p>`}
        <p>${existingProof}</p>`;
      if (!certificateId) return html`<div data-existing-proof>${existing}</div>`;
      return panel('Validation by the CA', html`${existing}
        ${may('manage') && html`<p>To use DNS validation, <a href="#certificates/new">create a certificate</a> with a DNS provider.</p>`}`, { id: 'dns-plan-heading' });
    }
    const delegation = String(plan.problem || '').match(/create the DNS record ([a-z\d._-]+ CNAME [a-z\d._-]+)/i)?.[1];
    return panel(
      'How the names are proven',
      html`${plan.problem && html`<p class="delivery-error" id="dns-plan-problem"><strong>A name cannot be answered now.</strong> ${plan.problem}</p>`}
        ${delegation && html`<p>Create this record in the zone: <code class="break">${delegation}</code> ${button('Copy CNAME', { action: 'copy-dns-cname', data: { record: delegation } })}</p>`}
        ${!plan.cnamesChecked && html`<p class="notice" id="dns-plan-unchecked"><strong>CNAMEs were not checked.</strong> The server has no DNS resolver to ask, so a delegated <code>_acme-challenge</code> name (a CNAME to another zone) would not have been followed. This plan is worked out from the zones of the DNS providers only.</p>`}
        ${plan.domains.length
          ? table(['Name', 'Challenge record', 'Answered by', 'Before the CA is asked'],
              plan.domains.map((d) => [
                html`<strong>${d.domain}</strong>${d.names.length > 0 && html`<small>${d.names.join(', ')}</small>`}`,
                html`<code class="break">${d.record || d.challenge}</code>${d.viaCname ? html`<small>${chip('info', 'Through a CNAME')} The name <code>${d.challenge}</code> is a CNAME to it.</small>` : plan.cnamesChecked ? '' : html`<small>${chip('neutral', 'Delegation not checked')}</small>`}
                  ${d.wildcardCname && html`<small>The zone has a wildcard record. VERNIMP writes the challenge at the name itself, not at the wildcard’s target <code class="break">${d.wildcardCname}</code>.</small>`}`,
                d.profile ? html`${V.ui.role() === 'scoped' ? d.profile : html`<a href="#settings/dns">${d.profile}</a>`}${d.zone && html`<small>Zone ${d.zone}</small>`}${d.profileStatus === 'credential_rejected' && html`<small>The provider rejected the credential. ${may('manage') ? 'Replace it in DNS settings.' : 'Ask an administrator to replace it.'}</small>`}` : html`<span class="muted">Nobody</span>`,
                d.check === 'authoritative' ? html`Looks for the record at the zone’s name servers`
                  : d.check === 'resolvers' ? html`Finds the zone’s name servers, then looks for the record there`
                  : d.check === 'delay' ? html`Waits ${d.delaySeconds} seconds<small>The record cannot be looked for from this server.</small>`
                  : '',
              ]), 'Which DNS provider answers each name of this certificate')
          : html`<p class="muted">The server holds no plan for this certificate.</p>`}`,
      { id: 'dns-plan-heading', count: plan.domains.length },
    );
  }

  function withCAA(dns, plan, certificateId) {
    if (!certificateId && !plan.caa?.length) return dns;
    const status = {
      allowed: ['success', 'Allowed'],
      forbidden: ['error', 'Forbidden'],
      cannot_check: ['warning', 'Cannot check'],
      not_applicable: ['neutral', 'Not applicable'],
    };
    const caa = plan.caa?.length ? table(['Name', fit('CAA status'), 'Result'], plan.caa.map((r) => [
      html`<code class="break">${r.name}</code>`,
      chip(...status[r.status]),
      html`${r.message}${r.record && html`<small><code class="break">${r.record}</code></small>`}`,
    ]), 'DNS Certificate Authority Authorization by name') : html`<p class="muted">No CAA pre-flight has run yet.</p>`;
    const checked = plan.caaCheckedAt && html`<p class="muted">Last checked ${when(plan.caaCheckedAt)}</p>`;
    const actions = certificateId && button('Recheck CAA', {
      action: 'refresh-caa', data: { id: certificateId }, allowed: may('deploy'), reason: roleReason('deploy'),
    });
    return html`${dns}${panel('CAA pre-flight', html`${checked}${caa}`, { actions })}`;
  }

  V.actions.register('refresh-caa', async (el) => {
    el.disabled = true;
    try {
      await api.call('refreshCAA', { params: { id: el.dataset.id } });
      toast('CAA evidence updated.');
      await V.app.reload();
    } catch (error) {
      toast(V.forms.explain(error));
    } finally {
      el.disabled = false;
    }
  });

  V.actions.register('copy-dns-cname', async (el) => {
    try { await navigator.clipboard.writeText(el.dataset.record); toast('CNAME copied.'); }
    catch { toast('Could not copy. Select the record and copy it.'); }
  });

  V.actions.register('adcs-read-back', (el) => {
    const root = openModal(html`<h2 id="modal-title">Find the AD CS request</h2><div id="adcs-read-back-host"></div>`);
    const host = $('#adcs-read-back-host', root);
    V.forms.mount(host, {
      id: 'adcs-read-back', labelledBy: 'modal-title', submit: 'Read back request', onCancel: closeModal,
      fields: [{ name: 'requestId', label: 'CA request ID', type: 'number', min: 1, max: 2147483647, required: true,
        hint: 'Enter the ID of this certificate’s original request from the CA’s request history.' }],
      onSubmit({ requestId }) {
        return api.call('recoverAdcsRequest', { params: { id: el.dataset.job }, body: { decision: 'read_back', requestId } });
      },
      onSuccess() {
        closeModal();
        toast('AD CS read-back queued.');
        return V.app.reload();
      },
    });
    $('#adcs-read-back-requestId', host)?.focus();
  });

  V.actions.register('adcs-resubmit', (el) => pieces.confirmAction({
    heading: 'Resubmit the saved AD CS request',
    body: html`<p>First check the CA’s request history. If the original request succeeded, resubmitting can issue a duplicate certificate for the same key.</p>`,
    acknowledge: 'I checked the CA history and want to resubmit the saved request.',
    confirm: 'Resubmit request',
    tone: 'danger',
    question: { action: 'adcs_resubmit', jobId: el.dataset.job },
    request: () => ['recoverAdcsRequest', { params: { id: el.dataset.job }, body: { decision: 'resubmit' } }],
    hasKey: false,
    done: 'AD CS resubmission queued.',
    after: () => V.app.reload(),
  }));

  const adcsState = {
    submitting: 'Waiting for the Windows agent', pending: 'Waiting for approval at the CA', unknown: 'Outcome unknown',
    parked: 'Needs attention', issued: 'Issued', denied: 'Denied', refused: 'Refused by the Windows agent', failed: 'Failed',
  };
  const adcsDisposition = {
    adcs_ca_error: 'The CA returned an error. Check its request history.',
    adcs_issued_out_of_band: 'The CA marked the request issued out of band.',
    adcs_request_revoked: 'The CA reports that the request was revoked.',
    adcs_submit_reply_missing: 'The Windows agent could not confirm the reply from the CA.',
    adcs_receipt_unavailable: 'The Windows agent could not identify the original request from its receipt.',
    adcs_invalid_certificate: 'The issued certificate failed verification.',
    adcs_candidate_denied: 'The CA denied the entered request ID. Check CA history for the original request.',
    adcs_pair_not_allowed: 'The Windows agent refused the CA and template pair.',
    adcs_agent_name_policy: 'The Windows agent refused a name in the request.',
    adcs_client_unavailable: 'The Windows enrollment client is unavailable.',
  };
  function adcsRequestPanel(r) {
    return panel('AD CS request', html`<dl class="definition">
        <div><dt>State</dt><dd>${adcsState[r.state]}</dd></div>
        ${r.requestId && html`<div><dt>${r.requestIdEnteredByOperator ? 'Entered request ID' : 'Request ID'}</dt><dd>${r.requestId}</dd></div>`}
        ${r.disposition && html`<div><dt>Disposition</dt><dd>${adcsDisposition[r.disposition] || r.disposition}</dd></div>`}
        <div><dt>Details</dt><dd><a href="#jobs/${r.jobId}">Open the enrollment job</a></dd></div>
      </dl>
      ${r.canRecover && may('manage') && html`<p>Look up the original request in the CA’s history. Resubmission requires a single-use approval.</p>
        <div class="actions">
          ${button(r.requestIdEnteredByOperator ? 'Change CA request ID…' : 'Enter CA request ID…', { action: 'adcs-read-back', data: { job: r.jobId }, tone: 'primary', allowed: may('manage'), reason: roleReason('manage') })}
          ${button('Resubmit saved request…', { action: 'adcs-resubmit', data: { job: r.jobId }, allowed: may('manage'), reason: roleReason('manage') })}
        </div>`}`);
  }

  const bindingHref = (consumer, b) => `#consumers/${consumer.id}?binding=${encodeURIComponent(b.id)}`;
  // Target-discovered endpoints can be absent until the first delivery.
  // Show the selector too. Multiple applications can share a TLS listener.
  function bindingIdentity(b) {
    const endpoints = (b.endpoints || []).map(e => {
      const host = e.sni || e.host;
      return host ? `${host.includes(':') ? '[' + host + ']' : host}:${e.port}` : '';
    }).filter(Boolean);
    const p = b.params || {};
    const app = p.application_object_id;
    const target = endpoints[0] || p.hostname || p.dc_fqdn || p.site || p.unit || p.name;
    const title = target ? target + (endpoints.length > 1 ? ` +${endpoints.length - 1}` : '') : app ? 'Published application' : b.label;
    const selector = app ? `App object ID ${app}` : [p.site, p.unit, p.role, p.name, p.address, p.ip,
      p.certificate_name, p.slot, p.certificate_arn, p.certkey, p.uuid, p.certificate_path, p.fullchain_path, p.combined_path, p.pkcs12_path]
      .filter(value => value && value !== target).join(' · ');
    const detail = [target && !app && b.label, selector].filter(Boolean).join(' · ');
    return { title, detail };
  }
  function bindingSummary(b) {
    const { title, detail } = bindingIdentity(b);
    return html`<span class="binding-summary"><span><strong>${title}</strong>${detail && html`<small>${detail}</small>`}</span>
      <span class="binding-cert-name">${b.certificateName}</span>${bindingChip(b)}</span>`;
  }
  const mayRemove = (consumer, b) => !api.isSample() && (may('manage') || (b.teamManaged ?? consumer.teamManaged));

  function removalReview(c) {
    const back = linkButton('Back to certificate', `#certificates/${encodeURIComponent(c.id)}`);
    const heading = title('Remove ' + c.name + ' from inventory', c.names.join(', '), back);
    // Count and destinations can change between reads. Never infer zero from an empty list.
    if (c.rows.length !== c.totalBindings) return html`${heading}
      <p class="notice" role="status">The binding list is incomplete. Reload the certificate before removing it.</p>`;
    if (!c.totalBindings) return html`${heading}
      ${panel('No bindings remain', html`<p>Removing moves the certificate to Archived certificates at the end of the Certificates list. Automatic renewal and delivery stop. Installed copies stay on their devices. Removing the certificate from inventory does not revoke it.</p>
        <p>You can restore it from there later. It comes back with renewal and delivery paused.</p>`,
        { actions: archiveAction(c, true) })}`;
    return html`${heading}
      ${panel('Remove bindings first', html`
        <p>Review each service before you stop delivery and live checks. Removing a binding can prevent rollback of a previous delivery.</p>
        <p>Installed copies stay in place. After the last binding, confirm separately to move the certificate to Archived certificates. Automatic renewal stops. If you restore the certificate later, renewal and delivery stay paused.</p>
        ${table(['Consumer', 'Binding and endpoint', fit('Actions')], c.rows.map(({ consumer, binding }) => {
          const target = bindingIdentity(binding);
          return [html`<span class="break">${consumer.name}</span>`,
            html`<a class="break" href="${bindingHref(consumer, binding)}"><strong>${target.title}</strong></a>
              ${target.detail && html`<small class="break">${target.detail}</small>`}<small class="break">${binding.id}</small>`,
            button(html`Remove binding…<span class="visually-hidden"> ${target.title} on ${consumer.name} (${binding.id})</span>`,
              { action: 'remove-binding', data: { consumer: consumer.id, binding: binding.id } })];
        }), 'Bindings for ' + c.name)}`, { count: c.totalBindings })}`;
  }
  const bindingChip = (b) => chip(...model.bindingLabel(b));
  const deliveryLinks = (d) => d && html`<a href="#deployments/${d.id}">Delivery details</a>${d.jobId && html` · <a href="#jobs/${d.jobId}">View job</a>`}`;
  function checkButton(consumer, b) {
    const d = model.bindingDelivery(b);
    if (!d || d.mode === 'import' || !b.endpoints?.length || api.isSample() || model.isActive(d)) return '';
    return button('Check live', { action: 'probe-binding',
      data: { consumer: consumer.id, binding: b.id, public: String(!!consumer.manifest?.binding_kinds?.find((kind) => kind.kind === b.kind)?.public_endpoint) },
      ...pieces.deliveryAccess('deploy', b.teamManaged ?? consumer.teamManaged) });
  }
  V.actions.register('probe-binding', async (el) => {
    const { consumer, binding } = el.dataset;
    el.disabled = true;
    el.textContent = 'Checking…';
    try {
      const result = await load('probeBinding', { id: consumer, bindingId: binding });
      if (!el.isConnected) return;
      openModal(html`<h2 id="modal-title">Live TLS check</h2>
        <p>${result.verified ? 'The endpoint check passed.' : 'The binding could not be verified.'} This check leaves the delivery and certificate unchanged.</p>
        ${result.attention && html`<p class="notice">The delivery still needs attention. Review the job before retrying.</p>`}
        ${result.cause && V.causes.block(result.cause, { key: binding })}
        ${el.dataset.public === 'true' && html`<p>These checks use the server’s public DNS resolvers. A record visible only on the LAN will not change this result.</p>`}
        ${result.endpoints.map((e) => pieces.endpointBlock(e, result))}
        <p class="muted">For completed, managed deliveries, checks normally repeat after 6 hours when healthy or 30 minutes after a failed observation.</p>`, { wide: true });
      $('#modal').addEventListener('close', () => V.app.reload(), { once: true });
    } catch (error) {
      toast(V.forms.explain(error));
    } finally {
      el.disabled = false;
      el.textContent = 'Check live';
    }
  });

  function nextAction(primary) {
    if (primary.kind === 'none' || !primary.note) return '';
    const { binding, consumer } = primary.row || {};
    const prefix = binding && binding.label + ' · ';
    const note = prefix && primary.note.startsWith(prefix) ? primary.note.slice(prefix.length) : primary.note;
    return html`<p class="next-step" role="status"><strong>${primary.kind === 'wait' ? 'In progress.' : 'Next step.'}</strong>
      ${binding && html`<a href="${bindingHref(consumer, binding)}">${bindingIdentity(binding).title}</a> · `}${note}</p>`;
  }

  function destinationPanel(c) {
    const groups = new Map();
    for (const row of c.rows) {
      const id = row.consumer.id;
      if (!groups.has(id)) groups.set(id, []);
      groups.get(id).push(row);
    }
    const currentLeaf = ({ binding: b }) => model.bindingVerified(b) && b.deployment.versionNumber === c.currentVersion;
    const healthy = (row) => currentLeaf(row) && !row.binding.unresolvedImport &&
      row.binding.endpoints.every((e) => e.nameMatch === true && e.chainResult === 'trusted');

    const sections = [...groups.values()].sort((a, b) => Number(a.every(healthy)) - Number(b.every(healthy)));
    return panel('Where it is delivered', sections.length ? sections.map((rows) => {
      const { consumer } = rows[0];
      const verified = rows.filter(currentLeaf).length;
      const repeat = !rows.some(({ binding }) => binding.unresolvedImport || model.isActive(binding.deployment))
        && rows.find(({ binding }) => binding.versions?.length && model.bindingDelivery(binding)?.state === 'succeeded'
          && pieces.deliveryAccess('deploy', binding.teamManaged ?? consumer.teamManaged).allowed)?.binding;
      const review = rows.filter(row => !healthy(row));
      const passing = rows.filter(healthy);
      const firstPending = c.reissueDelivery && rows.find(row => model.bindingDelivery(row.binding)?.versionNumber !== c.currentVersion);
      const renderRows = list => table(['Binding and endpoint', fit('Version'), 'Delivery', 'Actions'], list.map(({ binding: b, next }) => {
          const d = model.bindingDelivery(b);
          const { title, detail } = bindingIdentity(b);
          const endpoint = b.endpoints?.[0];
          const host = endpoint?.sni && endpoint.sni !== endpoint.host && `${endpoint.host}:${endpoint.port}`;
          return [
            html`<a class="break" href="${bindingHref(consumer, b)}"><strong>${title}</strong></a>
              ${(detail || host) && html`<small class="break">${[detail, host].filter(Boolean).join(' · ')}</small>`}
              ${b.endpoints?.slice(1).map(e => html`<small>${e.host}:${e.port}${e.sni && e.sni !== e.host && ` · SNI ${e.sni}`}</small>`)}`,
            d ? d.versionNumber : '—',
            html`${bindingChip(b)}${!healthy({ binding: b }) && next.kind !== 'none' && next.note && !next.note.startsWith(b.label + ' · ') && html`<small>${next.note}</small>`}
              ${d && !healthy({ binding: b }) && html`<small>${deliveryLinks(d)}</small>`}`,
            html`${checkButton(consumer, b)}${c.reissueDelivery && c.currentVersion && d?.versionNumber !== c.currentVersion &&
              firstPending?.binding.id === b.id &&
              button('Deliver…', { action: 'deliver', data: { consumer: consumer.id, binding: b.id, version: c.currentVersion }, allowed: may('deploy'), reason: roleReason('deploy') })}`,
          ];
        }), `Bindings on ${consumer.name}`);
      return html`<details class="destination" data-detail="destination-${consumer.id}" ${review.length || groups.size === 1 ? 'open' : ''}>
        <summary><strong>${consumer.name}</strong> · ${verified} of ${rows.length} verified on the current version by fingerprint
          ${consumer.paused && chip('warning', 'Delivery paused')}
          ${review.length > 0 && chip('warning', `${review.length} to review`)}</summary>
        <p><a href="#consumers/${consumer.id}">Open consumer</a>${consumer.worker && html` · Host <a href="#hosts/${consumer.worker.id}">${consumer.worker.hostname}</a>`}</p>
        ${review.length ? renderRows(review) : renderRows(passing)}
        ${review.length > 0 && passing.length > 0 && html`<details class="destination" data-detail="verified-${consumer.id}">
          <summary>Show ${passing.length} verified ${passing.length === 1 ? 'binding' : 'bindings'}</summary>${renderRows(passing)}</details>`}
        ${repeat && html`<div class="actions">${button('Redeploy a version…', { action: 'redeploy', data: { consumer: consumer.id, binding: repeat.id } })}</div>`}
      </details>`;
    }) : empty('No delivery destinations', may('manage') || c.teamManaged
      ? 'Choose the consumer that will use this certificate, then add a binding for the service.'
      : 'A binding connects this certificate to a service. Ask the owner to set one up.',
    may('manage') ? linkButton('Choose a consumer', `#consumers?certificate=${encodeURIComponent(c.id)}`)
      : c.teamManaged && linkButton('Open team consumers', '#consumers')), {
      count: groups.size,
      actions: groups.size > 0 && may('manage') && linkButton('Add a destination', `#consumers?certificate=${encodeURIComponent(c.id)}`),
    });
  }

  views.certificate = {
    section: 'certificates',
    parent: ['certificates', 'Certificates'],
    title: (c) => c.name,
    async load({ id }) {
      const [c, approvals, { teams }] = await Promise.all([
        load('certificateWithDestinations', { id }), load('approvals'),
        V.teamAccess(),
        may('manage') ? V.approvals.loadPeople() : null,
      ]);
      if (c.archived) return { ...c, rows: [] };
      // The global job list is capped. Fall back only if the certificate omits its order.
      const order = async () => {
        if (c.source || manualSigning(c)) return;
        if ('latestIssueJob' in c) return c.latestIssueJob;
        return issueJobOf((await load('jobs')).jobs, id);
      };
      const issuer = async () => {
        if (manualSigning(c)) return V.ui.role() === 'scoped' ? {} : { manual: await load('manualCertificate', { id }) };
        if (c.dnsProfiles.length || c.acmePreauthorizedOnly) {
          return load('dnsPlan', { id }).then((plan) => ({ plan }), (error) => ({ planError: V.forms.explain(error, { write: false }) }));
        }
        if (V.app.session?.user?.role === 'scoped') return {};
        const { caProfiles } = await load('caProfiles');
        const profile = caProfiles.find((p) => c.caProfileId ? p.id === c.caProfileId : p.name === c.caProfile);
        if (profile?.source === 'manual') return { manual: await load('manualCertificate', { id }) };
        if (profile?.adcs) return { adcsProfile: profile.adcs };
        const issuingCa = profile?.source === 'vernimp' ? profile : null;
        if (!issuingCa) return {};
        const { revocations } = await load('issuingRevocations', { id: issuingCa.id });
        const restore = may('manage') ? await load('backupStatus') : null;
        return { issuingCa, revocations, restoreRevocation: !!restore?.revocationReconciliationRequired };
      };
      const details = c.destinations;
      const [issuerInfo, { adapters }, profiles, issueJob] = await Promise.all([
        issuer(), load('adapters'), details.length && V.ui.role() !== 'scoped' ? load('connectionProfiles') : null,
        order(),
      ]);
      const byType = new Map(adapters.map((a) => [a.type, a]));
      const workers = profiles && details.some((x) => byType.get(x.adapterType)?.capabilities.async_external_actor)
        ? await load('hosts') : null;
      const rows = [];
      for (const consumer of details) {
        consumer.manifest = byType.get(consumer.adapterType);
        consumer.profile = profiles && model.connectionFor(consumer, consumer.manifest, profiles.connectionProfiles);
        consumer.worker = consumer.profile && workers?.hosts.find((h) => h.connection_profile_id === consumer.profile.id);
        consumer.teamManaged = c.ownerTeamId === consumer.ownerTeamId && V.teamCanManageConsumer(teams, consumer);
        for (const b of consumer.bindings) if (b.certificateId === id) rows.push({ consumer, binding: b, next: model.nextStep(b) });
      }
      return { ...c, rows, teamManaged: V.teamCanManage(teams, c.ownerTeamId), issueJob, approvals: approvals.approvals, ...issuerInfo };
    },
    busy: (c) => c.rows.some((r) => model.isActive(r.binding.deployment)) || orderActive(c.issueJob),
    render(c, route = {}) {
      if (c.archived) return html`${title(c.name, c.names.join(', '), archiveAction(c))}
        <p class="notice">Archived · Renewal and delivery are paused. Previously issued certificates have not been revoked by archiving.</p>
        ${panel('Versions', c.versions.length ? table(['Version', 'Issued', 'Valid until', 'SHA-256 fingerprint'],
          c.versions.map(v => [v.number, when(v.issuedAt), date(v.notAfter), fingerprint(v.fingerprint)]), 'Archived versions') : 'No versions issued.')}`;
      if (route.remove && !c.source && managesInventory()) return removalReview(c);
      const recovery = c.issueJob ? model.issueRecovery(c.issueJob, c.adcsRequest) : c.adcsRequest?.canRecover ? 'adcs_recover' : '';
      const primary = certificatePrimary(c, c.rows, c.issueJob, recovery);
      const reissueHold = orderActive(c.issueJob) ? 'An order is already in progress.'
        : recovery === 'adcs_recover' ? 'Review the existing AD CS request first.'
        : recovery === 'collect' ? 'Collect the submitted order first.' : '';
      const manual = manualSigning(c);
      const act = ['none', 'wait', 'review'].includes(primary.kind) ? ''
        : primary.kind === 'renew-once' ? V.approvals.renewalButton(c, c.issueJob) : primary.kind === 'issue' ? button(primary.label, { action: 'issue', data: { id: c.id }, tone: 'primary', allowed: primary.allowed, reason: primary.reason })
        : primary.kind === 'retry-job' ? button(primary.label, { action: 'retry-job', data: { job: primary.job.id, kind: primary.job.kind, label: `Order for ${c.name}` }, tone: 'primary', allowed: primary.allowed, reason: primary.reason })
        : button(primary.label, { action: primary.kind, data: { consumer: primary.row.consumer.id, binding: primary.row.binding.id, deployment: model.bindingDelivery(primary.row.binding)?.id || '', version: primary.row.next.version || '' }, tone: 'primary', allowed: primary.allowed, reason: primary.reason });
      const canDownloadBundle = !c.source && may('manage');
      return html`${title(c.name, c.names.join(', '), html`${act}${archiveAction(c, true)}`)}
        ${c.source && managesInventory() && html`<p class="muted">${c.source === 'acme_server'
          ? 'An ACME client enrolled this certificate. Client enrollments cannot be archived here.'
          : 'This certificate was signed from an external CSR. It cannot be archived here.'}</p>`}
        ${c.versions.some((v) => v.number === c.currentVersion && c.revocations?.some((r) => r.versionId === v.id))
          ? html`<p class="notice" role="status"><strong>The newest version is revoked.</strong>
            ${c.source ? renewalTiming(c) : manual ? 'Review the manual CSR for its replacement.' : orderActive(c.issueJob) || model.isParked(c.issueJob) ? 'Review the latest order.' : 'Use Reissue to order its replacement.'} Check the endpoints that still serve it.</p>`
          : nextAction(primary)}
        ${facts([
          ['Environment', environment(c.environment), c.environment === 'production' && 'Each order or delivery needs a named approval.'],
          ['Current version', c.currentVersion || 'None yet', c.issueJob?.state === 'succeeded' && html`<a href="#jobs/${c.issueJob.id}">Latest order</a>`],
          ['Status', V.ui.certificateStatus(c), c.notAfter ? html`${c.state === 'expired' ? 'Expired' : 'Expires'} ${when(c.notAfter)}` : ''],
          [manual ? 'CSR preparation' : 'Renewal starts', V.ui.certificateSchedule(c),
            html`${(c.paused || c.source || manual || c.renewalProblem || c.renewalOverrideDoesNotFit) && renewalTiming(c)}${!c.source && (may('manage') || c.teamManaged) && html`<span class="actions"><button type="button" class="link" data-action="show-renewal">Renewal options</button></span>`}`],
        ])}
        ${c.adcsRequest && adcsRequestPanel(c.issueJob && c.adcsRequest.jobId !== c.issueJob.id ? { ...c.adcsRequest, canRecover: false } : c.adcsRequest)}
        ${c.issueJob && c.issueJob.state !== 'succeeded' && panel('Latest order', html`<dl class="definition">
            <div><dt>State</dt><dd>${c.issueJob.approvalQuestion ? chip('warning', 'Waiting for approval') : chip(model.isParked(c.issueJob) ? 'error' : 'info', c.issueJob.state.replace('_', ' '))}</dd></div>
            <div><dt>Started</dt><dd>${when(c.issueJob.createdAt, { utc: true })}</dd></div>
            ${c.issueJob.error && !c.issueJob.cause && html`<div><dt>Cause</dt><dd>${c.issueJob.error}</dd></div>`}
            ${c.issueJob.state === 'queued' && c.issueJob.nextRunAt && html`<div><dt>Next attempt</dt><dd>${when(c.issueJob.nextRunAt, { utc: true })}</dd></div>`}
            <div><dt>Details</dt><dd><a href="#jobs/${c.issueJob.id}">Open the job and its steps</a></dd></div>
          </dl>${c.issueJob.cause && V.causes.block(c.issueJob.cause, { text: c.issueJob.error, step: !recovery, queued: c.issueJob.state === 'queued', tone: model.PARKED.includes(c.issueJob.state) ? 'error' : 'warning', key: c.issueJob.id, certificateHref: `#certificates/${c.id}`, here: `#certificates/${c.id}` })}`)}
        ${c.manual && may('manage') && route.consoleName && html`<p class="next-step">${c.manual.pending
          ? `Upload the signed certificate to continue setting up HTTPS for ${route.consoleName}.`
          : linkButton('Review console HTTPS', V.consoleTLS.choose(route.consoleName, c.id, route.consumer))}</p>`}
        ${c.manual && may('manage') && !route.consoleName && route.consumer && html`<p class="next-step">${c.manual.pending ? 'Return the signed certificate to continue setting up your service.' : ''} ${linkButton('Return to binding review', views['certificate-new'].destination(c, route))}</p>`}
        ${!c.source && (manual ? V.monitor.manualPanel(c) : V.approvals.certificatePanel(c, c.approvals, c.rows))}
        ${!c.source && destinationPanel(c)}
        ${!c.source && c.reissueDelivery && (c.rows.some(({ binding }) => model.bindingDelivery(binding)?.versionNumber !== c.currentVersion) || (c.reissueDelivery === 'scope_changed' && !c.rows.length)) && html`<p class="notice" role="status">${c.reissueDelivery === 'scope_changed'
          ? `Delivery is waiting because the bindings changed after reissue was approved. ${c.rows.length ? 'Review the current bindings and approve delivery of the new version.' : 'Add a binding before approving delivery of the new version.'}`
          : 'This version was reissued for delivery later. Choose Deliver when you are ready.'}</p>`}
        ${panel('Versions', c.versions.length
          ? table([fit('Version'), fit('Issued'), fit('Valid until'), 'SHA-256 fingerprint', ...(c.issuingCa ? [fit('Revocation')] : []), ...(canDownloadBundle ? ['Download'] : [])],
              c.versions.map((v) => [
                html`<strong>${v.number}</strong>${v.number === c.currentVersion && html`<small>Newest</small>`}
                  ${v.importRestriction && html`<small>${chip('warning', v.importRestriction === 'expired' ? 'Imported expired' : 'Key below policy')}
                    ${v.importBindingId ? 'Original binding only.' : 'Renew before delivery.'}</small>`}`,
                when(v.issuedAt, { utc: true }),
                html`${date(v.notAfter)}${Date.parse(v.notAfter) <= V.ui.clock.now() && html`<small>Expired</small>`}`,
                html`${fingerprint(v.fingerprint)}${V.monitor.versionTrust(c, v)}`,
                ...(c.issuingCa ? [V.issuingCA.versionAction(c, v)] : []),
                ...(canDownloadBundle ? [button('Delivery bundle…', { action: 'certificate-bundle', data: { id: c.id, version: v.id } })] : []),
              ]), `Versions of ${c.name}`)
          : empty('No version yet', 'The first version appears once the CA has issued the certificate.'), { count: c.versions.length })}
        <details class="destination"><summary>Names, issuer and renewal settings</summary>
        ${panel('Names and issuance', html`<dl class="definition">
          <div><dt>Names</dt><dd><ul class="plain">${c.names.map((n) => html`<li><code>${n}</code></li>`)}</ul></dd></div>
          <div><dt>CA profile</dt><dd>${c.issuingCa ? html`<a href="${V.issuingCA.href(c.issuingCa.id)}">${c.caProfile}</a>` : c.caProfile}</dd></div>
          ${V.templates.certificateTemplateDetail(c)}
          ${c.source === 'acme_server' && html`<div><dt>Source</dt><dd><a href="#settings/acme/${c.acmeProfileId}">ACME server</a><small>Account ${c.acmeAccountId}</small></dd></div>`}
          ${c.source === 'csr' && html`<div><dt>Source</dt><dd><a href="#certificates/sign-csr/${c.id}">CSR request and downloads</a></dd></div>`}
          ${!c.issuingCa && !manual && !c.adcsProfile && !c.acmePreauthorizedOnly && html`<div><dt>DNS providers</dt><dd><ul class="plain">${c.dnsProfiles.map((p) => html`<li>${p.name}</li>`)}</ul></dd></div>`}
          <div><dt>Key</dt><dd>${c.keyPolicy}</dd></div>
          <div><dt>Renewal</dt><dd>${c.source || c.paused ? renewalTiming(c)
            : c.renewalSource === 'held' ? 'Automatic orders are on hold. An administrator can use Renewal options → Reissue after repairing this account. A new account requires a new CA profile, certificate and binding review.'
            : manual ? 'Sign each renewal CSR with your CA and upload the signed certificate.'
            : html`${!c.renewalProblem && !c.renewalOverrideDoesNotFit && renewalTiming(c)} Repeated failures pause retries and raise an alert.`}</dd></div>
        </dl>`)}
        ${!c.issuingCa && !manual && !c.adcsProfile && dnsPlanPanel(c.plan, c.planError, c.id)}
        </details>
        ${!c.source && html`<section class="admin-zone" aria-labelledby="force-renewal-heading">
          <div class="panel-title"><h2 id="force-renewal-heading" tabindex="-1">Renewal options</h2>${!c.teamManaged && chip('warning', 'Admin only')}</div>
          ${manual ? '' : c.issuingCa ? html`<p><strong>Reissue</strong> asks the CA to sign a new certificate version now.</p>`
            : html`<p><strong>Reissue</strong> creates a new certificate version and counts against the CA’s rate limits. To send an existing version again, use Redeploy a version under Where it is delivered.</p>`}
          <div class="admin-zone-row">
            ${!manual && button('Reissue…', { action: 'force-renew', data: { id: c.id, name: c.name }, allowed: !!c.actions.forceRenew?.allowed && !reissueHold,
              reason: reissueHold || c.actions.forceRenew?.reason || roleReason('manage') })}
            ${button(c.paused ? 'Resume renewal' : 'Pause renewal', { action: 'pause-certificate', data: { id: c.id, paused: String(!c.paused) }, allowed: may('manage') || c.teamManaged, reason: V.ui.role() === 'scoped' ? 'Manage access to the owner team is required.' : roleReason('manage') })}
          </div>
        </section>`}`;
    },
  };

  /**
   * Which of the chosen DNS providers would answer each name, from their zones alone: the longest zone
   * that is a suffix of the name. The server decides for real when the certificate is saved (it also
   * follows CNAMEs), and the certificate page then shows its plan.
   */
  function expectedPlan(names, profiles) {
    const rows = [];
    for (const raw of names) {
      const base = raw.toLowerCase().replace(/\.$/, '').replace(/^\*\./, '');
      let best = null;
      for (const p of profiles)
        for (const zone of p.zones) if ((base === zone || base.endsWith('.' + zone)) && (!best || zone.length > best.zone.length)) best = { zone, profile: p };
      rows.push({ name: raw, base, best });
    }
    return rows;
  }

  views['certificate-new'] = {
    base: '#certificates',
    title: 'New certificate',
    description: 'Define a certificate here, then issue it from its details page.',
    wide: true,
    pairing({ consumer, kind, place } = {}, certificate) {
      if (!consumer) return '';
      const query = new URLSearchParams(certificate ? { certificate } : { consumer });
      if (kind && place && kind === place.split('?', 1)[0]) {
        query.set('kind', kind);
        query.set('place', place);
      }
      return '?' + query;
    },
    destination(r, route = {}) {
      if (!route.consumer) return `#certificates/${r.id}`;
      return `#consumers/${encodeURIComponent(route.consumer)}/bind${views['certificate-new'].pairing(route, r.id)}`;
    },
    async load(route = {}, data = {}) {
      const [ca, dns] = await Promise.all([load('caProfiles'), load('dnsProfiles')]);
      const result = { ...ca, ...dns, consoleNames: data.consoleNames || [] };
      if (!route.host || !route.consumer || !may('manage') || api.isSample()) return result;
      const [{ hosts }, { consumers }] = await Promise.all([load('hosts'), load('consumers')]);
      const target = consumers.find(c => c.id === route.consumer && !c.paused);
      const enrolled = hosts.filter(h => h.state === 'active' && h.connection_profile_id &&
        h.connection_profile_id === target?.connectionProfileId && h.hostname.toLowerCase() === route.host.toLowerCase());
      if (enrolled.length !== 1) return { ...result, missingAgent: true };
      return { ...result, agentName: enrolled[0].hostname, agentTarget: target.name };
    },
    setupQuery(route = {}) {
      const resume = new URLSearchParams(views['certificate-new'].pairing(route));
      resume.set('for', route.name ? 'console' : 'certificate');
      if (route.name) resume.set('name', route.name);
      if (route.consumer && route.host) resume.set('host', route.host);
      return resume.toString();
    },
    unavailable({ caProfiles, dnsProfiles, missingAgent }, route = {}) {
      if (missingAgent) return html`<p role="alert">This host and service are no longer available together. <a href="#hosts">Review the enrolled host</a> before creating a certificate.</p>`;
      const issuers = caProfiles.filter((p) => p.source !== 'manual');
      if (issuers.some((p) => p.source !== 'acme' || dnsProfiles.length || V.ui.role() === 'admin')) return '';
      const resume = views['certificate-new'].setupQuery(route);
      return html`<p>${issuers.length ? 'Add a DNS provider to validate names for your ACME certificate.' : 'Choose how VERNIMP should obtain and renew this certificate.'}</p>
        <div class="actions">${issuers.length ? linkButton('Add a DNS provider', '#settings/dns/new?' + resume, 'primary')
          : linkButton('Add an ACME CA', '#settings/ca/new?' + resume, 'primary')}</div>
        <p>For internal signing, <a href="#settings/ca/adcs/new?${resume.toString()}">connect Microsoft AD CS</a> or <a href="#settings/ca/vernimp/new?${resume.toString()}">create a VERNIMP CA</a>.</p>
        <p>If your CA needs an uploaded request, <a href="${route.name ? V.consoleTLS.manualLink(route.name, route.consumer) : '#certificates/manual/new' + views['certificate-new'].pairing(route)}">create a manual CSR</a>. VERNIMP prepares the next request before expiry. You return the signed certificate each time.</p>`;
    },
    bind(root, { caProfiles, dnsProfiles, agentName, agentTarget, consoleNames = [] }, _route, { host = $('#form-host', root), labelledBy, onSaved, onCancel, test = false, consoleName = '' } = {}) {
      if (!host) return;
      const profileOption = (p) => ({ value: p.id, label: `${p.name} (${V.ui.ENVIRONMENTS[p.environment] || p.environment})` });
      if (test) dnsProfiles = dnsProfiles.filter((p) => p.environment !== 'production');
      const admin = V.ui.role() === 'admin';
      const choices = caProfiles.filter((p) => (!test || p.environment !== 'production')
        && p.source !== 'manual' && (p.source !== 'acme' || dnsProfiles.length || admin));
      const identity = V.templates.renderCertificateNameFields(choices, host);
      const suggestedName = consoleName || agentName || '';
      const isACME = (v) => choices.some((p) => p.id === v.caProfileId && p.source === 'acme');
      const existingOnly = (v) => admin && isACME(v) && !!v.acmePreauthorizedOnly;
      const withoutDNS = (v) => existingOnly(v) || choices.some((p) => p.id === v.caProfileId && p.source !== 'acme');
      const proof = (v) => existingOnly(v) ? { acmePreauthorizedOnly: true } : withoutDNS(v) ? {} : { dnsProfileIds: v.dnsProfileIds };
      // The choice is specific to one CA account. Reset it before the form snapshots the selection.
      host.addEventListener('change', (event) => {
        if (event.target.name !== 'caProfileId') return;
        const existing = $('#certificate-form-acmePreauthorizedOnly', host);
        if (existing) existing.checked = false;
      }, true);
      const order = ['lab', 'staging', 'production'];
      let chosenEnvironment;
      const environmentField = (v) => {
        const ca = choices.find((p) => p.id === v.caProfileId);
        const dns = withoutDNS(v) ? [] : dnsProfiles.filter((p) => v.dnsProfileIds?.includes(p.id));
        const ranks = [ca, ...dns].filter(Boolean).map((p) => order.indexOf(p.environment));
        const minimum = Math.max(0, ...ranks);
        const value = order.indexOf(chosenEnvironment) >= minimum ? chosenEnvironment : ranks.length ? order[minimum] : 'staging';
        const field = V.settingsFields.environment(value);
        return { ...field, column: 'right', derivedValue: true,
          options: field.options.filter((o) => order.indexOf(o.value) >= minimum && (!test || o.value !== 'production')),
          hint: 'Use the highest environment of the selected profiles or higher.' };
      };
      const form = V.forms.mount(host, {
        id: 'certificate-form',
        intro: agentName && html`<p class="notice break">For <strong>${agentTarget}</strong> on ${agentName}. Use the DNS names that clients connect to. After saving, choose a service and review the binding.</p>`,
        labelledBy,
        submit: 'Create certificate',
        onCancel,
        columns: !!onCancel,
        summaryAt: 'left',
        summary: onCancel && html`<h3>Issuance plan</h3><div id="plan-preview" class="plan-preview" aria-live="polite"></div>`,
        redrawOn: ['caProfileId', 'dnsProfileIds', 'acmePreauthorizedOnly', 'templateId'],
        fields(v) {
          const [template, ...nameFields] = identity.fields(v);
          return [
            { name: 'name', section: 'Names', value: suggestedName.slice(0, 64), label: 'Display name', type: 'text', required: true, hint: 'How VERNIMP lists it: 1 to 64 letters, digits, spaces, dots, hyphens or underscores.', validate: (v) => (/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/.test(v) ? '' : 'Use 1 to 64 letters, digits, spaces, dots, hyphens or underscores, starting with a letter or digit.') },
            { name: 'caProfileId', column: 'right', section: 'Issuer and proof', label: 'Certificate authority', type: 'select', required: true, half: template.showWhen(v), options: choices.map(profileOption), value: choices.length === 1 ? choices[0].id : '' },
            { ...template, half: true },
            ...nameFields.map(f => suggestedName && f.name === 'names' ? { ...f, value: [suggestedName] } : f),
            { name: 'acmePreauthorizedOnly', type: 'checkbox', value: false,
              label: 'Use only names already validated by the CA',
              showWhen: (v) => admin && isACME(v),
              hint: 'All names and wildcards must still be validated on this CA account at renewal.',
              validate: (checked) => checked || dnsProfiles.length ? '' : 'Add a DNS provider or confirm that the CA already validated every name.' },
            { name: 'dnsProfileIds', column: 'right', label: 'DNS providers', type: 'choices', required: true, requiredText: 'Choose at least one DNS provider.',
              options: dnsProfiles.map((p) => ({ value: p.id, label: p.name, hint: `${V.ui.ENVIRONMENTS[p.environment] || p.environment}; zones: ${p.zones.join(', ')}` })),
              value: dnsProfiles.length === 1 ? [dnsProfiles[0].id] : [],
              showWhen: (v) => !!dnsProfiles.length && !withoutDNS(v),
              hint: 'For each name, VERNIMP uses the selected provider with the closest matching zone.' },
            { ...identity.key(v), column: 'right', section: 'Key and renewal', half: true },
            { name: 'renewalMode', column: 'right', label: 'When to renew', type: 'select', required: true, half: true, value: 'auto', noPlaceholder: true,
              options: [{ value: 'auto', label: 'Use the CA’s recommended time' }, { value: 'override', label: 'Choose days before expiry' }],
              hint: 'VERNIMP uses the certificate’s lifetime when the CA supplies no renewal window.' },
            { name: 'renewBeforeDays', column: 'right', label: 'Days before expiry', type: 'number', required: true, min: 1, max: 60, showWhen: (v) => v.renewalMode === 'override', hint: '1 to 60 days. The number must fit inside the certificate’s lifetime.' },
            environmentField(v),
          ];
        },
        onChange(v, name) {
          if (name === 'environment') chosenEnvironment = v.environment;
        },
        async onSubmit(v, { keyFor }) {
          if (consoleName && !V.consoleTLS.covers(v.names, consoleName))
            throw new api.ApiError(`Include ${consoleName} in the certificate’s DNS names.`, { field: 'names' });
          const body = { name: v.name, ...identity.body(v), caProfileId: v.caProfileId, ...proof(v), keyPolicy: v.keyPolicy, environment: v.environment,
            ...(v.renewalMode === 'override' ? { renewBeforeDays: v.renewBeforeDays } : {}) };
          try {
            return await api.call('createCertificate', { body, idempotencyKey: keyFor(body) });
          } catch (error) {
            if (error.cause?.code === 'certificate_environment_too_low') error.field = 'environment';
            else error.field = identity.errorField(error, v) || error.field;
            if (v.renewalMode === 'override' && /renewBeforeDays|does not fit.*lifetime/i.test(error.message)) error.field = 'renewBeforeDays';
            throw error;
          }
        },
        onSuccess: (r, _values, submitter) => {
          V.forms.created(r, consoleName || _route?.consumer ? 'Certificate defined. Review the binding before issuing.' : 'Certificate defined. The next step is to issue it.');
          if (onSaved) return onSaved(r, submitter);
          else location.hash = `#certificates/${r.id}`;
        },
      });

      // The plan, shown while the form is filled in and before anything is saved.
      const planElement = () => {
        const existing = $('#plan-preview', host);
        if (existing) return existing;
        const preview = document.createElement('div');
        preview.id = 'plan-preview';
        preview.className = 'plan-preview';
        preview.setAttribute('aria-live', 'polite');
        host.querySelector('[data-field="dnsProfileIds"]').after(preview);
        return preview;
      };
      const proofSummary = (domains) => domains.length ? html`<ul class="plain spaced">${domains.map((domain) => html`<li>
        <strong class="break">${domain.names.length ? domain.names.join(', ') : domain.domain}</strong>
        <small>${domain.profile || 'No matching provider'}${domain.zone && html` · ${domain.zone}`}</small>
      </li>`)}</ul>` : '';
      const liveSummary = (plan) => plan.acmePreauthorizedOnly ? dnsPlanPanel(plan) : html`
        ${plan.problem && html`<p class="error-text" role="alert">${plan.problem}</p>`}
        ${!plan.cnamesChecked && html`<p class="muted">CNAMEs were not checked. This plan uses the selected DNS zones.</p>`}
        ${proofSummary(plan.domains)}
        <details class="form-advanced"><summary>DNS proof details</summary>${dnsPlanPanel(plan)}</details>`;
      const drawPlan = (preview) => {
        const v = form.values();
        if (existingOnly(v)) {
          preview.hidden = false;
          return put(preview, html`<p>${existingProof}</p>`);
        }
        if (withoutDNS(v)) {
          const vernimpCA = choices.some((p) => p.id === v.caProfileId && p.source === 'vernimp');
          preview.hidden = !vernimpCA;
          return vernimpCA ? put(preview, html`<p>The selected VERNIMP CA checks the names against its issuance policy when you issue the certificate.</p>`) : undefined;
        }
        preview.hidden = false;
        if (!dnsProfiles.length) {
          const href = test ? '#settings/dns' : '#settings/dns/new?' + views['certificate-new'].setupQuery(_route);
          return put(preview, html`<p><a href="${href}">Add a DNS provider</a> to let VERNIMP validate names automatically.</p>`);
        }
        const chosen = dnsProfiles.filter((p) => (v.dnsProfileIds || []).includes(p.id));
        const names = (v.names || []).filter(Boolean);
        if (!names.length || !chosen.length) return put(preview, html`<p class="muted">The plan appears here once there is a name and a DNS provider.</p>`);
        const rows = expectedPlan(names, chosen);
        const lost = rows.filter((r) => !r.best);
        const warning = lost.length ? html`<p class="error-text">${lost.length === 1 ? 'One name is' : lost.length + ' names are'} outside the zones of the chosen providers. The server may still accept ${lost.length === 1 ? 'it' : 'them'} if a CNAME delegates the challenge. Without a delegation, it refuses the request.</p>` : '';
        const note = html`<p class="muted">Worked out from the zones only. The server follows CNAMEs when you save and shows its plan on the certificate page.</p>`;
        if (onCancel) {
          const domains = rows.map((row) => ({ names: [row.name], profile: row.best?.profile.name, zone: row.best?.zone }));
          return put(preview, html`${warning}${proofSummary(domains)}${note}`);
        }
        put(preview, html`<h3 class="subheading">Who would answer each name</h3>
          ${table(['Name', 'Answered by', 'Zone'], rows.map((r) => [html`<code>${r.name}</code>`, r.best ? r.best.profile.name : html`<strong class="error-text">Nobody</strong>`, r.best ? r.best.zone : '']), 'Expected plan for the names')}
          ${warning}${note}`);
      };
      let timer, nextAllowed = 0, revision = 0;
      const planInput = (event) => {
        if (event && !event.target.closest('[data-field="names"], [data-field="dnsProfileIds"], [data-field="acmePreauthorizedOnly"], [data-field="caProfileId"], [data-field="templateId"]')) return;
        const local = ++revision;
        clearTimeout(timer);
        const preview = planElement();
        drawPlan(preview);
        if (api.isSample()) return;
        const values = form.values();
        const { names, dnsProfileIds, caProfileId } = values;
        if (consoleNames.length && !consoleName) {
          const field = $('[data-field="names"]', host);
          const near = consoleNames.find(n => !V.consoleTLS.covers(names, n) && names?.some(san => V.consoleTLS.similarHost(san, n)));
          if (field) {
            let warning = $('#console-spelling', field);
            if (!warning) {
              warning = document.createElement('p');
              warning.id = 'console-spelling';
              warning.setAttribute('role', 'status');
              field.append(warning);
            }
            warning.hidden = !near;
            warning.textContent = near ? `Check the spelling. These names do not cover the console at ${near}.` : '';
          }
        }
        if (!names?.length || (!existingOnly(values) && (withoutDNS(values) || !dnsProfileIds?.length))) return;
        timer = setTimeout(async () => {
          if (!preview.isConnected) return;
          try {
            const plan = await api.call('previewDnsPlan', { body: { names, ...proof(values), ...(caProfileId ? { caProfileId } : {}) } });
            if (local === revision && preview.isConnected) put(preview, onCancel ? liveSummary(plan) : dnsPlanPanel(plan));
          } catch (error) {
            if (error.status === 429) nextAllowed = V.ui.clock.now() + (error.retryAfter || 5) * 1000;
            if (existingOnly(values) && local === revision && preview.isConnected) {
              put(preview, html`<p>${existingProof}</p><p class="notice">The CAA check could not run. Review the certificate’s CAA status before issuing.</p>`);
            }
            // DNS-01 keeps the local plan labelled as based on zones only.
          }
        }, Math.max(450, nextAllowed - V.ui.clock.now()));
      };
      host.addEventListener('input', planInput);
      host.addEventListener('change', planInput);
      identity.bind(form, planInput);
      planInput();
    },
  };

  // ---- consumers ------------------------------------------------------------------------------
  const consumerState = (c) =>
    c.paused ? chip('neutral', 'Paused') : c.attention ? html`${chip(V.causes.tone(c.attentionCause, 'warning') === 'error' ? 'error' : V.causes.tone(c.attentionCause, 'warning') === 'info' ? 'info' : 'warning', 'Attention')}<small>${V.causes.sentence(c.attentionCause, c.attention)}</small>` : chip('neutral', 'Scheduling enabled');

  V.consumerTabs = (active) => html`<nav class="section-tabs" aria-label="Consumer sections">
    <a href="#consumers" ${active === 'consumers' && html`aria-current="page"`}>Consumers</a>
    <a href="#consumers/connections" ${active === 'connections' && html`aria-current="page"`}>Connections</a>
    ${may('manage') && !api.isSample() && html`<a href="#consumers/retention" ${active === 'retention' && html`aria-current="page"`}>Retention</a>`}
  </nav>`;

  const retentionState = {
    current: ['success', 'Current'], rollback: ['info', 'Rollback copy'], pending: ['warning', 'Work pending'],
    unknown: ['warning', 'Usage uncertain'], grace: ['neutral', 'Grace period'], review: ['info', 'Review usage'],
  };
  views.retention = {
    section: 'consumers', title: 'Certificate retention',
    async load({ consumer, state }) {
      const report = await load('retention');
      const consumers = [...new Map(report.items.map((row) => [row.consumerId, row.consumerName]))];
      const items = report.items.filter((row) => (!consumer || row.consumerId === consumer) && (!state || row.state === state));
      return { ...report, items, consumers, consumer, state };
    },
    render: ({ generatedAt, items, consumers, consumer, state, automatic }) => html`${V.consumerTabs('retention')}
      ${title('Certificate retention', automatic ? 'Automatic cleanup is on. Production requires approval for each import.' : 'Automatic cleanup is off. Review previous versions across systems.')}
      ${panel('Versions by consumer', html`<p>Report generated ${V.ui.when(generatedAt)}. A past import cannot prove that a certificate is unused. Check other services and rollback requirements before retirement.</p>
        <div class="actions" id="retention-filters">
          <label>Consumer <select id="retention-consumer">
            <option value="">All consumers</option>
            ${consumer && !consumers.some(([id]) => id === consumer) && html`<option selected value="${consumer}">No recorded deliveries</option>`}
            ${consumers.map(([id, name]) => html`<option value="${id}" ${consumer === id && html`selected`}>${name}</option>`)}
          </select></label>
          <label>Retention <select id="retention-state">
            <option value="">All states</option>
            ${Object.entries(retentionState).map(([id, [, label]]) => html`<option value="${id}" ${state === id && html`selected`}>${label}</option>`)}
          </select></label>
          ${(consumer || state) && html`<a href="#consumers/retention">Clear filters</a>`}
        </div>
        ${items.length ? table(['Consumer', 'Certificate', 'Last observation', 'Retention', 'Reason'], items.map((item) => [
          html`<a href="#consumers/${item.consumerId}">${item.consumerName}</a><small>${item.adapter}</small>`,
          html`<a href="#certificates/${item.certificateId}">${item.certificateName} · v${item.versionNumber}</a><small class="break">${item.objectName}</small>${V.ui.fingerprint(item.fingerprint)}`,
          html`${item.observedAt ? V.ui.when(item.observedAt) : 'No observation'}<small>${({created: 'Creation recorded', agent_managed: 'Managed by agent'})[item.ownership] || 'Ownership unknown'}</small>`,
          html`${chip(...(item.cleanupState === 'succeeded' ? ['neutral', 'Removed'] : item.dueForRecheck ? ['info', 'Due for recheck'] : retentionState[item.state] || retentionState.unknown))}${item.reviewAfter && html`<small>Review after ${V.ui.when(item.reviewAfter)}</small>`}`,
          html`${item.reason}
            ${item.cleanupJobId ? html`<small><a href="#jobs/${item.cleanupJobId}">Cleanup · ${item.cleanupState}</a></small>`
              : !item.cleanupSupported ? html`<small>Manual review only</small>`
                : item.dueForRecheck && button('Review cleanup…', { action: 'review-cleanup', data: { id: item.receiptId } })}`,
        ]), 'Certificate retention by consumer') : html`<p>${consumer || state ? 'No versions match these filters.' : 'No delivery history to review yet.'}</p>`}`, { count: items.length })}
      ${panel('Retention policy for all consumers', html`<div id="retention-policy"></div>`)}`,
    bind(root, { graceDays, automatic }) {
      root.querySelector('#retention-filters').addEventListener('change', () => {
        const query = new URLSearchParams();
        for (const key of ['consumer', 'state']) {
          const value = root.querySelector(`#retention-${key}`).value;
          if (value) query.set(key, value);
        }
        location.hash = 'consumers/retention' + (query.size ? '?' + query : '');
      });
      V.forms.mount(root.querySelector('#retention-policy'), {
        id: 'retention-form', submit: 'Save retention policy',
        fields: [{ name: 'graceDays', type: 'number', label: 'Minimum days before review', min: 1, max: 365, value: graceDays, required: true,
          hint: 'Applies to all consumers. Current and rollback versions stay protected.' },
          { name: 'automatic', type: 'checkbox', label: 'Automatically remove unused imports on supported systems', value: !!automatic,
            hint: 'After the grace period, VERNIMP checks ownership, live endpoints, rollback and device references. Only the device copy is removed. Every production removal requires a separate approval.' }],
        onSubmit: (body) => api.call('setRetention', { body }),
        onSuccess() { V.ui.toast('Retention policy saved.'); V.app.reload(); },
      });
    },
  };

  V.actions.register('review-cleanup', async (el) => {
    const item = current().items.find((i) => i.receiptId === el.dataset.id && i.dueForRecheck);
    if (!item) return;
    await V.approvals.perform({
      heading: 'Review cleanup on ' + item.consumerName,
      question: { action: 'retire_import', deploymentId: item.receiptId },
      body: html`<p>Remove the device copy of ${item.certificateName} · v${item.versionNumber} from ${item.consumerName}.</p>
        <p><code class="break">${item.objectName}</code> ${fingerprint(item.fingerprint)}</p>
        <p>The scheduler may act as soon as approval is granted. It checks the current endpoints and device references again. The previous good version, vault copy and history stay in place.</p>`,
      confirm: 'Close', prepareOnly: true, tone: 'danger',
    });
    V.app.reload();
  });

  views.consumers = {
    section: 'consumers',
    title: 'Consumers',
    load: async ({ certificate } = {}) => {
      const { teams } = await V.teamAccess();
      const [data, selected] = await Promise.all([
        V.ui.role() === 'scoped' && !teams.length ? { consumers: [] } : load('consumers'),
        certificate && may('manage') ? load('certificate', { id: certificate }) : null,
      ]);
      return { ...data, teams, selected };
    },
    render: ({ consumers, teams, selected }) => {
      const query = selected ? '?certificate=' + encodeURIComponent(selected.id) : '';
      const canAdd = may('manage') || V.views['team-consumer-new'].allowed({ teams });
      return html`${V.ui.role() !== 'scoped' && V.consumerTabs('consumers')}${title('Consumers', 'A consumer receives a certificate. Its connection identifies the system and each binding selects a service.',
        canAdd && linkButton('Add consumer', '#consumers/new' + query, consumers.length ? '' : 'primary'))}
      ${selected && html`<p class="next-step">Choose a consumer for <a href="#certificates/${selected.id}"><strong>${selected.name}</strong></a> ${environment(selected.environment)}. New binding opens the binding form; nothing is paired until you choose Create binding. <a href="#consumers">Clear selection</a></p>`}
      ${panel('All consumers', consumers.length
        ? table(['Consumer', 'State', fit('Type'), fit('Environment'), ...(selected ? ['Destination'] : [])],
            consumers.map((c) => [
              html`<a href="#consumers/${c.id}"><strong>${c.name}</strong></a><small>${c.connection}</small>`,
              consumerState(c), c.adapter, environment(c.environment),
              ...(selected ? [linkButton(html`New binding<span class="visually-hidden"> on ${c.name}</span>`, `#consumers/${c.id}/bind${query}`)] : []),
            ]), 'Consumers')
        : empty('No consumers yet', may('manage')
          ? 'Use Add consumer for an appliance or cloud service. For Windows or Linux, enroll the host first.'
          : canAdd ? 'Choose an available team connection to add a consumer.' : 'Ask a VERNIMP administrator to add the service or share it with your team.',
          may('manage') && linkButton('Enroll a host', '#hosts')), { count: consumers.length })}`;
    },
  };

  const CAPABILITY_WORDS = (m) => {
    const c = m.capabilities;
    const out = [];
    if (c.receives_private_key) out.push('The private key is sent to this kind of system.');
    if (c.binding_affects_control_channel) out.push('Some bindings change the certificate of the connection VERNIMP itself uses to manage it; a rollback that is checked live is the safeguard.');
    if (c.requires_maintenance_window) out.push('Changes should be made in a maintenance window.');
    if (c.binding_scope_shared) out.push('A binding can affect other things that use the same object on the system.');
    out.push(c.can_rollback ? 'A delivery can be rolled back.' : 'A delivery cannot be rolled back on this kind of system.');
    if (c.supports_dry_run) out.push('Preview shows what a delivery would change before it is made.');
    return out;
  };
  V.capabilityWords = CAPABILITY_WORDS;

  views['consumer-new'] = {
    base: '#consumers',
    title: 'Add consumer',
    wide: true,
    description: 'Choose a system and its connection. Add a certificate binding after saving.',
    destination: (r) => {
      if (!r.setupConnection) return `#consumers/${r.id}/bind${r.binding || ''}`;
      const next = new URLSearchParams(r.binding);
      next.set('consumer', r.id);
      return `#consumers/connections/${encodeURIComponent(r.setupConnection)}?${next}`;
    },
    load: async () => Object.assign({}, ...(await Promise.all([load('adapters'), load('connectionProfiles'), load('hosts')]))),
    unavailable: ({ adapters }) => !adapters.length && html`<p>This server has no installed target adapters.</p>`,
    bind(root, { adapters, connectionProfiles, hosts = [] }, route, { host = $('#form-host', root), labelledBy, onSaved, onCancel } = {}) {
      if (!host) return;
      const prefill = connectionProfiles.find((p) => p.id === route.connection);
      const defaultKind = prefill?.adapter || (adapters.length === 1 ? adapters[0].type : '');
      const adapterFor = (v) => adapters.find((a) => a.type === (v.adapter || defaultKind));
      const enrolledHost = (p) => hosts.find((h) => h.connection_profile_id === p.id);
      let created;
      const usableFor = (adapter) => connectionProfiles.filter((p) => p.adapter === adapter?.type
        && (!adapter.capabilities.async_external_actor || enrolledHost(p)?.state === 'active'));
      const modeFor = (v, adapter, usable) => {
        if (created || adapter?.capabilities.async_external_actor) return 'existing';
        return v.connectionMode || (usable.length ? 'existing' : 'new');
      };
      const currentConnection = (v) => {
        const adapter = adapterFor(v);
        const usable = usableFor(adapter);
        if (modeFor(v, adapter, usable) !== 'existing') return null;
        return created || usable.find((p) => p.id === v.connectionProfileId)
          || usable.find((p) => p.id === prefill?.id) || (usable.length === 1 ? usable[0] : null);
      };
      const form = V.forms.mount(host, {
        id: 'consumer-form',
        labelledBy,
        submit: 'Add consumer',
        onCancel,
        columns: !!onCancel,
        summary: onCancel && ((v) => {
          const connection = currentConnection(v);
          if (!connection) {
            const adapter = adapterFor(v);
            if (!adapter) return html`<h3>Choose a destination</h3>
              <p>For an appliance or cloud service, select its type to see what access it needs. You can reuse a connection.</p>
              <p>For Windows or Linux, <a href="#hosts">enroll the host</a> first. Select its agent here once it’s active.</p>
              <p>Only watching expiry? <a href="#discovery/monitored-endpoints">Monitor an endpoint</a> without delivering a key.</p>`;
            const help = V.connections.setupHelp(adapter);
            if (!help || adapter.connection) return help;
            return html`<details data-access-help><summary>Required access</summary>${help}</details>`;
          }
          return html`<h3>${connection.name}</h3>${V.connections.identitySummary(connection)}<p>${V.connections.address(connection, adapterFor(v))}</p>
            <p>Environment ${environment(connection.environment)}</p>`;
        }),
        redrawOn: ['adapter', 'connectionMode', 'config_credential_kind', 'connectionProfileId'],
        discardSecretsOn: ['adapter', 'connectionMode', 'config_credential_kind'],
        clearSecrets: true,
        fields(v) {
          const adapter = adapterFor(v);
          const worker = adapter?.capabilities.async_external_actor;
          const usable = usableFor(adapter);
          const mode = modeFor(v, adapter, usable);
          const connection = currentConnection(v);
          const schema = adapter?.connection ? [] : adapter?.config_schema || [];
          return [
            V.connections.nameField(),
            { name: 'adapter', label: 'Kind of system', type: 'select', required: true,
              options: (created ? [adapter] : adapters).map((a) => ({ value: a.type, label: a.display_name })), value: defaultKind },
            ...(adapter && !worker && !created ? [{
              name: 'connectionMode', label: 'Connection', type: 'radio', flag: false, value: mode,
              options: [{ value: 'existing', label: 'Existing connection' }, { value: 'new', label: 'New connection' }],
            }] : []),
            ...(adapter && mode === 'new' ? [{ ...V.connections.nameField('connectionName', 'Connection name'), hint: '' },
              ...V.connections.fields(adapter, v).map((f) => f.name === 'environment' && f.type !== 'display'
                ? { ...f, hint: 'The consumer uses this environment.' } : f)] : []),
            ...(adapter && mode === 'existing' ? [{
              name: 'connectionProfileId', label: worker ? 'Enrolled host' : 'Connection', type: 'select', required: true,
              value: connection?.id || '', derivedValue: true, placeholder: worker && !usable.length ? 'No enrolled hosts' : undefined,
              options: (created ? [created] : usable).map((p) => ({
                value: p.id, label: `${worker ? enrolledHost(p)?.hostname || p.name : p.name} (${V.ui.ENVIRONMENTS[p.environment] || p.environment})${p.config?.tenant_id ? ' · ' + p.config.tenant_id : ''}`,
              })),
              hint: created ? html`<strong>${created.name} was saved and is selected. Try adding the consumer again.</strong>`
                : worker ? html`<a href="#hosts">Open Hosts</a> to enroll a host.`
                : !usable.length ? 'Choose New connection to add one for this kind of system.' : undefined,
            }] : []),
            ...schema.map((f) => ({ name: 'config.' + f.name, label: f.name, type: /^(int|integer|number)$/i.test(f.type) ? 'number' : /^bool/i.test(f.type) ? 'checkbox' : 'text', required: f.required, hint: f.description, value: v['config.' + f.name] })),
          ];
        },
        async onSubmit(v, { keyFor }) {
          const adapter = adapterFor(v);
          let profile = created || usableFor(adapter).find((p) => p.id === v.connectionProfileId);
          if (!profile && v.connectionMode === 'new') {
            profile = await V.connections.create(adapter, v.connectionName, v, keyFor);
            created = profile;
            const note = $('[data-discard-note]', root);
            if (note) note.textContent = `The connection ${profile.name} stays saved.`;
            if (!profile.replayed) toast(`Connection “${profile.name}” saved.`);
          }
          if (!profile) throw new api.ApiError('Choose a connection.');
          const config = Object.fromEntries(Object.entries(v).filter(([k, value]) => k.startsWith('config.') && value !== '' && value !== null).map(([k, value]) => [k.slice(7), value]));
          const body = { name: v.name, adapter: v.adapter, connectionProfileId: profile.id, config };
          try {
            const result = await api.call('createConsumer', { body, idempotencyKey: keyFor(body, 'consumer') });
            const query = new URLSearchParams();
            if (route.certificate) query.set('certificate', route.certificate);
            if (profile.id === prefill?.id && route.kind && route.place) {
              query.set('kind', route.kind);
              query.set('place', route.place);
            }
            const binding = query.size ? '?' + query : '';
            return { ...result, binding, setupConnection: created?.certificateCredential ? created.id : '' };
          } catch (error) {
            if (created && v.connectionMode === 'new') {
              form.redraw({ connectionMode: 'existing', connectionProfileId: created.id });
            }
            throw error;
          }
        },
        onSuccess(r, _values, submitter) {
          V.forms.created(r, r.setupConnection ? 'Consumer added. Register the public certificate and verify access before binding.' : 'Consumer added. The next step is to bind a certificate to it.');
          return onSaved(r, submitter);
        },
      });
    },
  };

  // A form field name that is also a safe element id ("option.pfx_format" -> "choice-option-pfx_format").
  const choiceField = (opt) => 'choice-' + opt.name.replace(/[^A-Za-z0-9_-]/g, '-');

  const linuxBindingKinds = new Set(['pem_files', 'pkcs12_file', 'pkcs12_unit', 'nginx', 'apache', 'haproxy', 'generic_unit', 'openclaw_gateway']);
  const serviceAllowed = (kind, pkcs12, openclaw) =>
    kind === 'openclaw_gateway' ? openclaw.length > 0 : kind !== 'pkcs12_unit' || pkcs12.length > 0;
  const linuxFileRoles = { certificate: 'Certificate', fullchain: 'Full chain', combined: 'Combined PEM', chain: 'Chain', key: 'Private key', pkcs12: 'PKCS#12 file' };
  const linuxBindingField = (param) => {
    if (param === 'unit') return { label: 'Systemd unit', hint: 'Use a unit allowed on the host, such as nginx.service.' };
    if (param === 'password_secret_id') return { label: 'Password reference', hint: 'Use the reference from Store PKCS#12 password on this host’s page.' };
    const match = /^([a-z0-9]+)_(path|uid|gid|mode)$/.exec(param);
    if (!match || !Object.hasOwn(linuxFileRoles, match[1])) return null;
    const [, role, field] = match;
    const privateFile = ['key', 'combined', 'pkcs12'].includes(role);
    const fields = {
      path: ['path', 'Enter an absolute path in a directory allowed on the host.'],
      uid: ['owner UID', 'Defaults to 0 (root).'],
      gid: ['group GID', 'Defaults to 0 (root).'],
      mode: ['mode', privateFile ? 'Use 0600 (default) or 0640.' : 'Use a four-digit octal mode such as 0644 (default).'],
    };
    const [suffix, hint] = fields[field];
    return { label: `${linuxFileRoles[role]} ${suffix}`, hint };
  };

  async function pairBinding(certificate, consumer, description, body, { review = false } = {}) {
    const current = V.approvals.standingOf((await load('approvals')).approvals, certificate.id)[0];
    return V.approvals.perform({
      heading: `Pair ${certificate.name} with ${consumer.name}`,
      body: html`${review ? html`<p>${description}. After delivery, VERNIMP checks <strong class="break">${body.endpoints[0].host}:${body.endpoints[0].port}</strong> using the server name <strong class="break">${body.endpoints[0].sni}</strong>. The key stays on this server. HTTPS changes only on delivery.</p>`
        : html`<p>Creates the binding <strong>${description}</strong> on <strong>${consumer.name}</strong> for <strong>${certificate.name}</strong>. From then on VERNIMP may put this certificate, and its <strong>private key</strong>, on that system.</p>`}
        ${current && html`<p>Existing renewal permissions stay in place. Automatic delivery to this system waits until all its bindings for this certificate are approved.</p>
          <label class="check"><input id="review-automatic-delivery" type="checkbox" /><span>Review automatic delivery to this binding after saving</span></label>`}`,
      confirm: 'Create binding',
      question: { action: 'pair', certificateId: certificate.id, consumerId: consumer.id, bindingKind: body.kind, bindingParams: body.params },
      subjects: [
        { type: 'certificate', id: certificate.id, name: certificate.name, environment: certificate.environment },
        { type: 'consumer', id: consumer.id, name: consumer.name, environment: consumer.environment },
        { type: 'binding_place', name: description },
      ],
      confirmObject: { type: 'consumer', id: consumer.id },
      silentWhenFree: !review,
      request: () => ['createBinding', { params: { id: consumer.id }, body }],
      followUp: current && ((binding) => $('#review-automatic-delivery')?.checked
        ? V.approvals.standingDialog(certificate.id, { approval: current, bindingId: binding.id }) : closeModal()),
    });
  }

  V.certificateActions = { pairBinding, checkButton, bindingHref, managesInventory, archiveAction };

  views['binding-new'] = {
    section: 'consumers',
    parent: ['consumers', 'Consumers'],
    title: 'New binding',
    form: true,
    async load({ id, certificate, sighting }) {
      const [consumer, certs, adapters, observed] = await Promise.all([
        load('consumer', { id }), load('certificates'), load('adapters'),
        sighting && may('manage') ? load('discoverySighting', { id: sighting }) : null,
      ]);
      const certificates = certs.certificates.filter((c) => !c.source);
      const draft = observed?.claim?.draft;
      const adapter = adapters.adapters.find((a) => a.type === consumer.adapterType);
      if (adapter?.capabilities?.in_process) {
        const local = may('manage') && !api.isSample() && !sighting
          ? await V.consoleTLS.forConsumer(consumer, certificates, certificate)
          : { reason: 'A console administrator can set up HTTPS from Settings → Console address.' };
        return { consumer, certificates, ...adapters, local };
      }
      let serviceUnits = [];
      let gatewayUnits = [];
      if (adapter?.capabilities?.async_external_actor && consumer.connectionProfileId && may('manage')) {
        const { hosts } = await load('hosts');
        const host = hosts.find((h) => h.state === 'active' && h.connection_profile_id === consumer.connectionProfileId);
        serviceUnits = host?.linux?.pkcs12_units?.filter((unit) => host.linux.units.includes(unit)) || [];
        gatewayUnits = host?.linux?.openclaw_units?.filter((unit) => host.linux.units.includes(unit)) || [];
      }
      const matches = draft?.mode === 'adapter' && serviceAllowed(draft.kind, serviceUnits, gatewayUnits) && draft.consumerId === consumer.id &&
        observed.id === sighting && observed.claim.certificateId === certificate && certificates.some((c) => c.id === certificate) &&
        model.bindingKinds(consumer, adapter).some(k => k.kind === draft.kind);
      return { consumer, certificates, ...adapters, serviceUnits, gatewayUnits, draft: matches ? draft : null };
    },
    render: ({ consumer, certificates, adapters, draft, local }, { sighting, certificate, kind, place } = {}) => {
      if (!may('manage')) return html`${title('New binding')}${panel('Not allowed', html`<p>${roleReason('manage')}</p>`)}`;
      if (local) return local.panel ? html`${title('Choose a console name')}${local.panel}`
        : views['console-certificate'].render(local, { name: local.name, certificate });
      if (sighting && !draft) return html`${title('New binding')}${panel('Draft unavailable',
        html`<p>The saved plan no longer matches this certificate, consumer or binding type.</p>
          ${linkButton('Review the sighting', '#discovery/sightings/' + encodeURIComponent(sighting))}`)}`;
      if (certificate && !certificates.some((c) => c.id === certificate))
        return html`${title('New binding')}${panel('Certificate unavailable', html`<p>Choose an available certificate before creating a binding.</p>${linkButton('Open certificates', '#certificates')}`)}`;
      if (!certificates.length) {
        const query = new URLSearchParams({ consumer: consumer.id });
        const adapter = adapters?.find((a) => a.type === consumer.adapterType);
        if (kind && kind === place?.split('?', 1)[0] && model.bindingKinds(consumer, adapter).some(k => k.kind === kind)) {
          query.set('kind', kind);
          query.set('place', place);
        }
        return html`${title('New binding')}${panel('There is no certificate to bind', html`<p>Define the certificate first. You’ll come back here to review the binding for ${consumer.name}.</p><div class="actions">${linkButton('New certificate', '#certificates/new?' + query, 'primary')}
            ${linkButton('Create manual CSR', '#certificates/manual/new?' + query)}</div>
          <p class="hint">With a manual CSR, you obtain the signature and return the certificate at each renewal.</p>`)}`;
      }
      const available = adapters?.find((a) => a.type === consumer.adapterType)?.binding_kinds || [];
      const automatic = available.length === 1 && available[0].endpoint_from_target;
      return html`${title(`New binding on ${consumer.name}`, automatic
        ? 'Choose a certificate. Pairing authorizes this system to receive its private key.'
        : 'Choose the service that will use this certificate and the endpoints to check after delivery. Pairing authorizes this system to receive the private key.')}
        ${draft && html`<p class="next-step break"><a href="#discovery/sightings/${encodeURIComponent(sighting)}">Discovery draft</a> · ${draft.host}:${draft.port} (${draft.protocol.toUpperCase().replaceAll('_', ' ')}).
          Review the service and TLS name before pairing. ${draft.protocol !== 'tls' && 'This protocol needs a separate endpoint review. The address was not copied.'}</p>`}
        <div id="form-host"></div><div id="linux-binding-values"></div>`;
    },
    bind(root, { consumer, certificates, adapters, draft, local, serviceUnits = [], gatewayUnits = [] }, route, { onCancel, onSaved } = {}) {
      if (local) {
        if (local.name) views['console-certificate'].bind(root, local, { name: local.name, certificate: route.certificate });
        return;
      }
      const host = root.querySelector('#form-host');
      const linuxValues = root.querySelector('#linux-binding-values');
      if (!host) return;
      const adapter = adapters.find((a) => a.type === consumer.adapterType);
      const kinds = model.bindingKinds(consumer, adapter).filter((k) => serviceAllowed(k.kind, serviceUnits, gatewayUnits));
      const agentHint = consumer.agentPlatform
        ? `Showing ${consumer.agentPlatform === 'windows' ? 'Windows' : 'Linux'} services. Check that the service is installed on this host.`
        : adapter?.capabilities?.async_external_actor ? 'The agent has not reported its operating system yet. Both Windows and Linux services are listed.'
          : 'Choose the service that will use this certificate.';
      const [placeKind, encodedParams] = (route.place || '').split('?', 2);
      const prefill = kinds.find((k) => draft ? k.kind === draft.kind : k.kind === route.kind && k.kind === placeKind);
      const prefillParams = new URLSearchParams(draft ? draft.params || {} : encodedParams);
      const first = prefill?.kind || (kinds.length === 1 ? kinds[0].kind : '');
      const fieldsFor = (values) => {
        const kind = kinds.find((k) => k.kind === (values.kind || first));
        const params = kind?.params || [];
        const linux = linuxBindingKinds.has(kind?.kind);
        const gateway = kind?.kind === 'openclaw_gateway';
        const additional = linux ? params.filter((param) => !linuxBindingField(param)) : [];
        if (linuxValues) put(linuxValues, additional.length ? html`<dl class="definition">${additional.map((param) =>
          html`<div><dt><code class="break">${param}</code></dt><dd>${kind === prefill ? prefillParams.get(param) || 'No value supplied' : 'No value supplied'}</dd></div>`)}</dl>` : '');
        return [
          { name: 'certificateId', label: 'Certificate', type: 'select', required: true, value: values.certificateId ?? (route.certificate ? certificates.find((c) => c.id === route.certificate)?.id || '' : certificates.length === 1 ? certificates[0].id : ''), options: certificates.map((c) => ({ value: c.id, label: `${c.name} (${V.ui.ENVIRONMENTS[c.environment] || c.environment})` })) },
          { name: 'kind', label: 'Where on the system', type: 'select', required: true, value: values.kind ?? first, options: kinds.map((k) => ({ value: k.kind, label: k.description })),
            hint: gateway ? 'Use the two PEM files configured in OpenClaw. The gateway normally picks up changes automatically. A restart configured on the host briefly disconnects clients.'
              : kind?.endpoint_from_target && kind.affects_control_channel && !kind.read_back_only
                ? 'This changes the management certificate. VERNIMP checks the HTTPS endpoint from the connection after delivery.'
              : kind ? html`<code>${kind.kind}</code>${kind.affects_control_channel ? html` <strong>This changes the certificate of the connection VERNIMP uses to manage the system.</strong>` : ''}${kind.read_back_only ? ' VERNIMP reads back the selection after delivery.' : ''}${kind.kind === 'pkcs12_unit' ? ' The agent checks the new file and activates the approved service. A restart can interrupt connections.' : linux && kind.kind !== 'pkcs12_file' ? ' Enter at least one certificate, full chain, or combined PEM path.' : ''}` : agentHint },
          ...params.filter((param) => !additional.includes(param)).map((p) => {
            const required = !kind.optional_params?.includes(p);
            if ((kind.kind === 'pkcs12_unit' || gateway) && p === 'unit') {
              const units = gateway ? gatewayUnits : serviceUnits;
              const selected = values['param.unit'] ?? (kind === prefill ? prefillParams.get(p) : null) ??
                (gateway && units.length === 1 ? units[0] : '');
              return { name: 'param.unit', label: 'Approved systemd unit', type: 'select', required: true,
                value: units.includes(selected) ? selected : '', options: units.map((unit) => ({ value: unit, label: unit })),
                hint: gateway ? 'Only gateways approved for TLS delivery on this host are listed.' : 'Only services explicitly allowed for PKCS#12 on this host are listed.' };
            }
            const copy = linux ? linuxBindingField(p) : { label: p.replace(/_/g, ' ') };
            if (gateway && p === 'fullchain_path') copy.hint = 'Use the absolute path configured as gateway.tls.certPath.';
            if (gateway && p === 'key_path') copy.hint = 'Use gateway.tls.keyPath. The gateway service account must be able to read this file.';
            if (gateway && p === 'key_uid') copy.hint = 'Leave the key UID, GID and mode blank to use the approved service account and mode 0600.';
            if (gateway && p === 'key_gid') copy.hint = 'If you override key permissions, omitted IDs default to root.';
            const value = values['param.' + p] ?? (kind === prefill ? prefillParams.get(p) : '');
            return { name: 'param.' + p, ...copy, type: 'text', required, value, advanced: gateway && !required && !value };
          }),
          // Options are choices about how to deliver to the place, not part of which place it is.
          ...(kind?.options || []).map((opt) => ({ name: choiceField(opt), label: opt.label, type: 'select', required: true, value: values[choiceField(opt)] ?? opt.default, options: opt.values.map((value) => ({ value, label: value })) })),
          ...(kind?.endpoint_from_target || kind?.read_back_only ? [] : [{ name: 'endpoints', label: 'Endpoints to check', type: 'endpoints', required: !kind?.endpoint_optional,
            value: values.endpoints ?? (kind === prefill && draft?.protocol === 'tls' ? [{ host: draft.host, port: draft.port }] : undefined),
            hint: gateway ? 'Use the TLS address and port of the gateway itself (usually 18789). VERNIMP must reach it directly to verify the certificate.'
              : `After a delivery VERNIMP connects to each endpoint and sees which certificate it serves. That live check is the only thing that marks a binding as verified. ${kind?.endpoint_optional ? 'This place may be left without an endpoint; it then ends at “bound, not probed (no endpoint)”.' : 'At least one is required here.'}` }]),
        ];
      };
      V.forms.mount(host, {
        id: 'binding-form',
        submit: 'Create binding',
        cancel: onCancel ? undefined : { href: draft ? '#discovery/sightings/' + encodeURIComponent(route.sighting) : `#consumers/${consumer.id}` },
        onCancel,
        redrawOn: ['kind'],
        fields: fieldsFor,
        async onSubmit(v) {
          const kind = kinds.find(k => k.kind === v.kind);
          if (!kind) throw new api.ApiError('Choose an available service on this host.');
          const params = {};
          const optional = kind.optional_params || [];
          for (const [k, val] of Object.entries(v)) if (k.startsWith('param.') && (val || !optional.includes(k.slice(6)))) params[k.slice(6)] = val;
          for (const opt of kind.options || []) if (v[choiceField(opt)]) params[opt.name] = v[choiceField(opt)];
          const body = { certificateId: v.certificateId, kind: v.kind, params, endpoints: (v.endpoints || []).map((e) => ({ host: e.host, port: Number(e.port), ...(e.sni ? { sni: e.sni } : {}) })) };
          const certificate = certificates.find((c) => c.id === v.certificateId);
          return pairBinding(certificate, consumer, kind.description || v.kind, body);
        },
        onSuccess: (r, values) => {
          const certificate = certificates.find((c) => c.id === values.certificateId);
          const unissued = certificate?.currentVersion === 0;
          const next = !unissued ? 'Review the certificate version and delivery status.'
            : certificate.renewalSource === 'manual' ? 'Have your CA sign the CSR, then upload the certificate and issuer chain.'
              : 'Review the certificate and choose Issue.';
          V.forms.created(r, 'Binding created. ' + next);
          if (onSaved) return onSaved(r);
          location.hash = unissued ? '#certificates/' + encodeURIComponent(certificate.id)
            : r.id ? bindingHref(consumer, r) : `#consumers/${consumer.id}`;
        },
      });
    },
  };

  function bindingPanel(consumer, b, isPrimary) {
    const d = model.bindingDelivery(b);
    const place = model.placeOf(d, b.id);
    const next = model.nextStep(b);
    const teamManaged = b.teamManaged ?? consumer.teamManaged;
    const { allowed: can, reason } = pieces.deliveryAccess('deploy', teamManaged);
    const importAccess = pieces.deliveryAccess('import', teamManaged);
    const noVersion = b.versions.length === 0;
    const worker = consumer.manifest?.capabilities.async_external_actor;
    const fixed = !!consumer.manifest?.connection;
    const base = { consumer: consumer.id, binding: b.id, deployment: d?.id || '' };
    const options = consumer.manifest?.binding_kinds.find((kind) => kind.kind === b.kind)?.options || [];
    const params = Object.entries(b.params || {}).filter(([key]) => key !== 'password_secret_id' && !options.some((opt) => opt.name === key)).map(([key, value]) => `${key}: ${value}`).join(', ');
    const primaryButton =
      next.kind === 'deliver'
        ? button(next.label, { action: 'deliver', data: { ...base, version: next.version }, tone: isPrimary && next.primary ? 'primary' : '', allowed: can, reason })
        : next.kind === 'retry'
          ? button(next.label, { action: 'retry-delivery', data: base, tone: isPrimary ? 'primary' : '', ...pieces.deliveryAccess(d.mode, teamManaged) })
          : '';
    const identity = bindingIdentity(b);
    return panel(
      identity.title === b.label ? b.label : `${identity.title} · ${b.label}`,
      html`<p class="binding-certificate">
          <code>${b.kind}</code>${params && html` · ${params}`} · Certificate <a href="#certificates/${b.certificateId}">${b.certificateName}</a>${d && html`, delivery of version ${d.versionNumber} · ${deliveryLinks(d)}`}
        </p>
        ${options.map((opt) => html`<p class="muted">${opt.label}: ${b.params?.[opt.name] ?? opt.default}</p>`)}
        ${b.unresolvedImport ? V.causes.block(b.unresolvedImport, { key: b.id }) : next.note && html`<p class="next-step" role="status"><strong>${next.kind === 'none' ? 'Status.' : next.kind === 'wait' ? 'In progress.' : 'Next step.'}</strong> ${next.note}</p>`}
        ${d ? pieces.deliveryBody(d, { place, versions: b.versions, endpoints: b.endpoints, cause: !b.unresolvedImport && (!consumer.attentionCause || consumer.attentionCause.code !== d.failure?.code), worker: consumer.worker, propagation: consumer.manifest?.capabilities.verification_propagation_delay_ns, job: consumer.jobs?.find((j) => j.id === d.jobId) }) : b.endpoints?.length ? html`<p class="muted">Endpoints that will be checked after a delivery: ${b.endpoints.map((e) => html`<code>${e.host}:${e.port}</code> `)}</p>` : html`<p class="muted">This binding names no endpoint, so a delivery to it ends at “bound, no endpoint to check”.</p>`}
        ${worker && html`<p class="muted">This host asks for work. Preview uses the latest host inspection.</p>`}
        <div class="action-bar">
          <div class="actions" role="group" aria-label="Actions for ${b.label}">
            ${primaryButton}
            ${checkButton(consumer, b)}
            ${consumer.manifest?.capabilities.supports_dry_run !== false && button('Preview', { action: 'preview', data: base, allowed: can && !noVersion, reason: can ? 'There is no valid version to preview.' : reason })}
            ${button('Redeploy a version…', { action: 'redeploy', data: base, allowed: can && !noVersion, reason: can ? 'There is no valid version to redeploy.' : reason })}
            ${!worker && !fixed && button('Import only…', { action: 'import', data: base, allowed: importAccess.allowed && !noVersion, reason: importAccess.allowed ? 'There is no valid version to import.' : importAccess.reason })}
            ${button('Roll back…', { action: 'rollback', data: base, tone: 'danger', allowed: !!d && !!b.rollback?.allowed, reason: !d && b.deployment ? 'Choose a binding included in that delivery to review rollback.' : b.rollback?.reason })}
          </div>
        </div>`,
      { id: 'binding-' + b.id, actions: html`${bindingChip(b)}
        ${mayRemove(consumer, b) && button('Remove binding…', { action: 'remove-binding', data: base })}` },
    );
  }

  views.consumer = {
    section: 'consumers',
    parent: ['consumers', 'Consumers'],
    title: (c) => c.name,
    async load({ id }) {
      const scoped = V.ui.role() === 'scoped';
      const [c, { adapters }, { teams }, profiles] = await Promise.all([
        load('consumer', { id }), load('adapters'), V.teamAccess(), scoped ? null : load('connectionProfiles'),
      ]);
      c.teamManaged = V.teamCanManageConsumer(teams, c);
      const manifest = adapters.find((a) => a.type === c.adapterType);
      const profile = profiles && model.connectionFor(c, manifest, profiles.connectionProfiles);
      const worker = manifest?.capabilities.async_external_actor;
      const waits = worker || manifest?.capabilities.verification_propagation_delay_ns > 0;
      const [{ jobs }, workers, inventory] = await Promise.all([
        waits ? load('jobs') : { jobs: [] }, worker && !scoped ? load('hosts') : null,
        c.teamManaged && c.bindings.length ? load('certificates') : null,
      ]);
      if (inventory) {
        const owned = new Set(inventory.certificates.filter((cert) => cert.ownerTeamId === c.ownerTeamId).map((cert) => cert.id));
        for (const binding of c.bindings) binding.teamManaged = owned.has(binding.certificateId);
      }
      return { ...c, manifest, profile, jobs, worker: profile && workers?.hosts.find((h) => h.connection_profile_id === profile.id) };
    },
    busy: (c) => c.bindings.some((b) => model.isActive(b.deployment)),
    render(c, { binding } = {}) {
      const visible = binding ? c.bindings.filter((b) => b.id === binding) : c.bindings;
      const firstPrimary = visible.find((b) => model.nextStep(b).kind === 'retry') || visible.find((b) => model.nextStep(b).primary);
      const scoped = V.ui.role() === 'scoped';
      const addBinding = may('manage') ? linkButton('Add a binding', `#consumers/${c.id}/bind`, c.bindings.length ? '' : 'primary')
        : c.teamManaged && button('Add a binding', { action: 'team-binding-new', data: { id: c.id }, tone: 'primary' });
      const retention = may('manage') && !api.isSample() && linkButton('Review versions', `#consumers/retention?consumer=${encodeURIComponent(c.id)}`);
      return html`${title(c.name, c.adapter, html`${retention}${addBinding}`)}
        ${facts([
          ['Environment', environment(c.environment)],
          ['State', c.paused ? chip('neutral', 'Paused') : c.attention ? chip(V.causes.tone(c.attentionCause, 'warning') === 'error' ? 'error' : 'warning', 'Attention') : chip('neutral', 'Scheduling enabled'), c.attentionCause ? '' : c.attention],
          ['Bindings', c.bindings.length],
          ...(c.agentPlatform ? [['Agent platform', c.agentPlatform === 'windows' ? 'Windows' : 'Linux']] : []),
        ])}
        ${!c.paused && c.attention && c.attentionCause && V.causes.block(c.attentionCause, { wide: true, text: c.attention, tone: 'warning', key: c.id, consumerHref: `#consumers/${c.id}`, step: !scoped || c.attentionCause.code === 'credential_rejected', credentialHref: c.profile ? `#consumers/connections/${c.profile.id}` : '#consumers/connections' })}
        ${c.worker && html`<p>Host <a href="#hosts/${c.worker.id}">${c.worker.hostname}</a></p>`}
        <h2 class="section-heading">${binding ? 'Selected binding' : 'Bindings and what each one serves'}</h2>
        ${c.manifest?.binding_kinds?.some(k => k.kind === 'app_proxy_custom_domain') && html`<p class="hint">Application ownership controls access in Entra. Inventory never adds or removes bindings. Open a row to manage its binding.</p>`}
        ${binding && html`<p><a href="#consumers/${c.id}">View all bindings (${c.bindings.length})</a></p>`}
        ${binding && !visible.length ? html`<p class="notice">This binding is no longer available.</p>` : visible.length
          ? visible.map((b) => visible.length <= 2 || b === firstPrimary || model.isParked(model.bindingDelivery(b)) || b.unresolvedImport
            ? bindingPanel(c, b, b === firstPrimary)
            : html`<details class="destination" data-detail="binding-${b.id}"><summary>${bindingSummary(b)}</summary>${bindingPanel(c, b, false)}</details>`)
          : html`<section class="panel">${empty('No bindings', 'A binding is one place on this system where a certificate is selected, with the endpoints that prove it.', may('manage') ? linkButton('Add a binding', `#consumers/${c.id}/bind`, 'primary') : '')}</section>`}
        ${c.profile ? V.connections.panel(c.profile, c.manifest, c.worker) : scoped
          ? c.connection && panel('Connection', html`<p>${c.connection}</p>`)
          : panel('Connection', html`<p>${c.connection}</p><p><a href="#consumers/connections">Open connections</a></p>`)}
        ${panel('About this system', html`<ul class="plain spaced">
          ${c.capabilities.map((text) => html`<li>${text}</li>`)}
          <li>${c.verificationNote}</li>
        </ul>
        <div class="admin-zone-row">${button(c.paused ? 'Resume scheduling' : 'Pause scheduling', { action: 'pause-consumer', data: { id: c.id, paused: String(!c.paused) }, allowed: may('manage') || c.teamManaged, reason: V.ui.role() === 'scoped' ? 'Manage access to the owner team is required.' : roleReason('manage') })}
        <span class="muted">${c.paused ? 'Paused: new versions are not delivered here automatically.' : 'Pausing stops the automatic delivery of new versions to this system. What it serves now stays.'}</span></div>`)}`;
    },
  };

  // ---- actions on certificates and consumers --------------------------------------------------
  const refresh = () => V.app.reload();
  const find = (button) => {
    const c = current();
    const consumer = c?.id === button.dataset.consumer ? c : c?.rows?.find((r) => r.consumer.id === button.dataset.consumer)?.consumer;
    const binding = consumer?.bindings.find((b) => b.id === button.dataset.binding);
    return { consumer, binding, deployment: model.bindingDelivery(binding) };
  };
  /** The objects of an action as the approval dialog names them; environments are filled in from the server's lists. */
  const subjectsOf = ({ certificate, consumer, binding, job }) =>
    [
      certificate && { type: 'certificate', id: certificate.id, name: certificate.name },
      consumer && { type: 'consumer', id: consumer.id, name: consumer.name, environment: consumer.environment },
      binding && consumer && { type: 'binding', id: binding.id, name: `${consumer.name}: ${binding.label}`, environment: consumer.environment },
      job && { type: 'job', id: job.id, name: job.name },
    ].filter(Boolean);

  /** What a delivery would change on the system, read from the server just before it is approved. */
  const rollbackNotice = (consumer) => consumer.manifest?.capabilities.lossy_rollback_notice;
  const deliveryScope = (consumer, binding) => {
    const destinations = consumer.bindings.filter((b) => b.certificateId === binding.certificateId);
    return html`${V.connections.identitySummary(consumer.profile)}
      ${destinations.length === 1 ? html`<p>Applies to <strong>${binding.label}</strong>.</p>`
        : html`<p class="notice"><strong>One delivery covers all ${destinations.length} bindings of this certificate on ${consumer.name}.</strong> Start it once. Services sharing a host may change together.</p>
          <ul class="spaced-list">${destinations.map((b) => html`<li>${b.label} <small>${b.endpoints?.map((e) => `${e.sni || e.host}:${e.port}`).join(', ') || 'Readback only'} · ${b.id}</small></li>`)}</ul>`}`;
  };
  const changesTable = (preview, consumer) => preview.changes?.length ? table(['Location', 'Current fingerprint', 'New fingerprint'],
    preview.changes.map((change) => [html`<code class="break">${change.what}</code>`, change.from ? fingerprint(change.from) : consumer.manifest?.capabilities.in_process ? 'Default console selection' : 'Nothing selected', fingerprint(change.to)]),
    'All planned binding changes') : html`<p>No selection changes reported.</p>`;
  const rollbackReceipts = (root) => Object.fromEntries([...root.querySelectorAll('[data-lossy-rollback]:checked')]
    .map((input) => [input.dataset.lossyRollback, input.value]));

  function deliveryDetails({ consumer, binding, version }) {
    return async () => {
      const number = typeof version === 'function' ? version() : version;
      const [p, policy] = await Promise.all([
        api.call('preview', { params: { id: consumer.id }, body: { bindingId: binding.id, versionNumber: number } }),
        V.ui.role() === 'scoped' ? null : api.call('policy'),
      ]);
      const change = p.change; // the asked-for binding only; null when it already selects the version
      const newest = binding.versions.find((v) => v.number === number);
      const receipts = Object.entries(p.lossyRollbackAcknowledgements || {});
      const notice = rollbackNotice(consumer);
      return html`<h4>What will change on ${consumer.name}</h4>
        ${p.observedAt && html`<p>Host inspection from ${when(p.observedAt)}. The agent checks again before writing.</p>`}
        ${changesTable(p, consumer)}
        <h4>Details for ${binding.label}</h4>
        <dl class="definition approval-change">
          <div><dt>Place</dt><dd><code>${binding.kind}</code>${Object.keys(binding.params || {}).length ? html` · ${Object.entries(binding.params).map(([k, v]) => `${k}: ${v}`).join(', ')}` : ''}</dd></div>
          <div><dt>Selected now</dt><dd>${change?.from ? html`The certificate with fingerprint <code>${shortFp(change.from)}…</code>` : p.notes.some((n) => /already selects/.test(n)) ? 'This version is already selected here.' : consumer.manifest?.capabilities.in_process ? 'Default console selection.' : 'Nothing is selected here.'}</dd></div>
          <div><dt>Selected afterwards</dt><dd>${newest ? `Version ${newest.number}` : 'The new version'} as <code>${p.objectName}</code>, ${p.objectExists ? 'which is already on the system' : 'which is put on the system first'}${change?.to ? html`; fingerprint <code>${shortFp(change.to)}…</code>` : ''}</dd></div>
          <div><dt>Checked afterwards</dt><dd>${binding.endpoints?.length ? html`${binding.endpoints.map((e) => html`<code>${e.host}:${e.port}</code> `)}<small>VERNIMP connects to each and sees which certificate it serves.</small>` : 'Nothing: this place names no endpoint, so it ends at “bound, not probed (no endpoint)”.'}</dd></div>
          <div><dt>Rollback</dt><dd>${!change ? 'No change to this binding. Review the other destinations above.' : receipts.length ? notice : change?.from
            ? !policy ? 'Your team view does not include the automatic rollback policy. Confirm recovery options with an administrator.'
              : policy.autoRollback
                ? html`If an endpoint does not serve the new certificate, VERNIMP puts the previous selection (<code>${shortFp(change.from)}…</code>) back by itself and checks again.`
                : html`The previous selection (<code>${shortFp(change.from)}…</code>) can be restored by an administrator with Roll back. Automatic rollback is switched off in the policy.`
            : consumer.manifest?.capabilities.in_process ? 'Rollback clears this selection. Check that the fallback certificate covers the name and that clients trust it.'
            : 'Nothing was selected before, so there is nothing to restore; the new certificate would have to be taken out by hand.'}</dd></div>
        </dl>
        ${receipts.map(([id, receipt]) => html`<label class="check">
          <input type="checkbox" required id="rollback-${id}-${receipt}" data-lossy-rollback="${id}" value="${receipt}" />
          <span>I accept this rollback for ${consumer.bindings.find((b) => b.id === id)?.label || id}.</span>
        </label>`)}
        ${p.notes.length > 0 && html`<ul class="plain spaced">${p.notes.map((n) => html`<li>${n}</li>`)}</ul>`}`;
    };
  }

  V.actions.register('issue', (button) => {
    const context = V.actions.context(button);
    const c = context ? context.data.testCertificates.find((certificate) => certificate.id === button.dataset.id)
      : V.current.name === 'settings-address' ? current()?.rows.find(row => row.order?.id === button.dataset.id)?.order : current();
    if (!c) return;
    return pieces.confirmAction({
      heading: 'Issue this certificate',
      body: html`<p>${c.issuingCa || c.issuerSource === 'vernimp' ? 'The CA checks its name policy and signs the certificate.'
        : c.adcsProfile || c.issuerSource === 'adcs-agent' ? 'The enrolled agent submits the request to Microsoft AD CS. Your CA may require approval.'
        : c.acmePreauthorizedOnly ? existingProof
        : 'Orders the certificate from the CA and proves the names through the DNS provider. It takes a short while; the page shows each step.'}</p>
        <p>${c.paused ? 'Automatic delivery is paused. Review the new version before resuming renewal or delivering it manually.'
          : 'After issuance, VERNIMP schedules delivery to eligible bindings. Follow delivery and live checks on the consumer page.'}</p>`,
      confirm: 'Issue',
      done: 'Order started.',
      question: { action: 'issue', certificateId: button.dataset.id },
      subjects: c?.id === button.dataset.id ? subjectsOf({ certificate: c }) : [],
      request: () => ['issue', { params: { id: button.dataset.id } }],
      after: context?.reload || refresh,
      hasKey: false,
    });
  });
  V.actions.register('force-renew', async (button) => {
    const c = current();
    const certificateId = button.dataset.id;
    const previewQuestion = { action: 'reissue_deliver', certificateId };
    const request = (body) => ['forceRenew', { params: { id: certificateId }, body }];
    const issueText = c.issuingCa ? 'The CA signs a new version.' : 'A new CA order counts against the CA’s rate limits.';
    const later = {
      label: 'Reissue only, deliver later',
      heading: `Reissue ${button.dataset.name}`,
      body: html`<p>${issueText} Deliver the new version when you are ready.</p>`,
      confirm: 'Reissue only',
      question: { action: 'force_renew', certificateId },
      declaredNeed: null,
      request: () => request({ delivery: 'later' }),
    };
    let preview;
    if (may('manage')) {
      try { preview = await V.approvals.need(previewQuestion); }
      catch (error) { toast(V.forms.explain(error, { write: false })); return; }
    }
    const plan = preview?.reissue;
    const targets = plan?.targets || [];
    const names = targets.map((target) => target.consumerName).join(', ');
    const count = targets.reduce((n, target) => n + target.bindingIds.length, 0);
    const combined = preview?.production && targets.length > 0;
    const spec = targets.length ? {
      heading: `Reissue and deliver to ${names} (${count} ${count === 1 ? 'binding' : 'bindings'})`,
      body: html`<p>${issueText} VERNIMP delivers the resulting version to these bindings and checks what they serve.</p>
        ${plan.mode === 'standing' && html`<p>Standing approval covers delivery. This confirmation authorizes the reissue.</p>`}`,
      confirm: 'Reissue and deliver',
      question: combined ? previewQuestion : later.question,
      declaredNeed: combined ? preview : null,
      request: (_, grant) => request(combined ? { delivery: 'after_reissue', approvalId: grant.id } : undefined),
      alternative: later,
    } : later;
    return pieces.confirmAction({
      ...spec,
      done: 'Reissue started.',
      subjects: [...subjectsOf({ certificate: c }), ...(c.rows || []).map(({ consumer, binding }) => ({ type: 'binding', id: binding.id, name: `${consumer.name} · ${binding.label}` }))],
      after: refresh,
    });
  });
  V.actions.register('show-renewal', () => $('#force-renewal-heading')?.focus());
  V.actions.register('pause-certificate', async (button) => {
    try {
      await api.call('pauseCertificate', { params: { id: button.dataset.id }, body: { paused: button.dataset.paused === 'true' } });
      toast(button.dataset.paused === 'true' ? 'Renewal paused.' : 'Renewal resumed.');
      refresh();
    } catch (error) {
      toast(V.forms.explain(error));
    }
  });
  V.actions.register('pause-consumer', async (button) => {
    try {
      await api.call('pauseConsumer', { params: { id: button.dataset.id }, body: { paused: button.dataset.paused === 'true' } });
      toast(button.dataset.paused === 'true' ? 'Scheduling paused.' : 'Scheduling resumed.');
      refresh();
    } catch (error) {
      toast(V.forms.explain(error));
    }
  });
  V.actions.register('retry-job', (button) => {
    const { kind, mode } = button.dataset;
    const issue = kind === 'issue';
    const operation = kind === 'deploy' && mode === 'import' ? 'import' : kind;
    const actions = {
      import: ['Retry the import', 'Imports the same certificate and key. Service bindings stay unchanged.'],
      rollback: ['Retry the rollback', 'Resumes the rollback to the previous selection and checks what the service presents.'],
      retire_import: ['Retry removal of the old import', 'Rechecks whether the old import is safe to remove. Removing it deletes that copy from the device.'],
      deploy: ['Retry the delivery', 'Resumes the original delivery with the same certificate on all bindings in that job.'],
    };
    const [heading, detail] = actions[operation] || ['Retry this job', 'Resumes the original job where it stopped.'];
    const job = current()?.id === button.dataset.job ? current() : current()?.issueJob;
    const question = button.dataset.question || job?.approvalQuestion;
    const collect = issue && (button.dataset.recovery || job?.issueRecovery) === 'collect';
    if (question?.action === 'standing' && question.certificateId) return V.approvals.standingDialog(question.certificateId);
    return pieces.confirmAction({
      heading,
      body: collect ? html`<p>VERNIMP resumes the submitted order to collect its certificate. No new order is placed.</p>` : issue
        ? html`<p>Resumes the order where it stopped. If the CA has already issued the certificate, nothing is ordered again. If the order never reached that point, a new order may be created at the CA, which counts against its rate limits.</p>`
        : html`<p>${detail} Nothing is ordered from the CA.</p>`,
      confirm: 'Retry',
      done: 'Retry started.',
      question: question?.action === 'retry' ? question : { action: 'retry', jobId: button.dataset.job },
      subjects: subjectsOf({ job: { id: button.dataset.job, name: button.dataset.label || (issue ? 'The order of the certificate' : heading) } }),
      request: () => ['retryJob', { params: { id: button.dataset.job } }],
      after: refresh,
      hasKey: false,
    });
  });

  V.actions.register('deliver', (button) => {
    const { consumer, binding } = find(button);
    if (!binding) return;
    const version = Number(button.dataset.version) || binding.versions[0]?.number;
    pieces.confirmAction({
      heading: `Deliver version ${version} to ${consumer.name}`,
      body: html`<p>VERNIMP uses the stored version ${version} of <strong>${binding.certificateName}</strong> on <strong>${consumer.name}</strong> and checks the endpoints live.</p>
        ${deliveryScope(consumer, binding)}`,
      confirm: 'Deliver',
      done: 'Delivery started.',
      question: { action: 'deliver', certificateId: binding.certificateId, consumerId: consumer.id,
        versionId: binding.versions.find((candidate) => candidate.number === version)?.id },
      subjects: subjectsOf({ certificate: { id: binding.certificateId, name: binding.certificateName }, consumer, binding }),
      confirmObject: { type: 'consumer', id: consumer.id },
      details: deliveryDetails({ consumer, binding, version }),
      detailsRequired: !!rollbackNotice(consumer) || !!consumer.manifest?.capabilities.in_process,
      request: (root) => ['deploy', { params: { id: consumer.id }, body: { bindingId: binding.id, versionNumber: version,
        ...(rollbackNotice(consumer) ? { lossyRollbackAcknowledgements: rollbackReceipts(root) } : {}) } }],
      after: refresh,
    });
  });
  V.actions.register('retry-delivery', (button) => {
    const { consumer, deployment: found } = find(button);
    const page = current();
    const deployment = found || (page?.id === button.dataset.deployment ? page : null);
    if (!deployment) return;
    const name = consumer?.name || deployment.consumerName;
    pieces.confirmAction({
      heading: `Retry the delivery to ${name}`,
      body: html`<p>VERNIMP reads back the result before repeating a failed step. It <strong>reuses the same certificate</strong> (version ${deployment.versionNumber}) and nothing is ordered from the CA.</p>
        ${deployment.mode === 'import' && html`<p>This job imports the certificate and key. It leaves service selections unchanged.</p>`}
        ${deployment.bindings?.length > 1 && html`<p class="notice">This retry covers the original job for all ${deployment.bindings.length} bindings on ${name}.</p>
          <ul class="spaced-list">${deployment.bindings.map((p) => html`<li class="break">${p.binding}</li>`)}</ul>`}
        <p class="muted">It stopped because: ${model.whyText(deployment) || 'no cause was recorded'}</p>`,
      confirm: 'Retry',
      done: 'Retry started.',
      question: { action: 'retry', jobId: deployment.jobId },
      subjects: subjectsOf({
        certificate: { id: deployment.certificateId, name: deployment.certificateName },
        consumer: { id: deployment.consumerId, name: name, environment: consumer?.environment },
        job: { id: deployment.jobId, name: `Delivery of ${deployment.certificateName} to ${name}` },
      }),
      confirmObject: { type: 'consumer', id: deployment.consumerId },
      request: () => ['retryDeployment', { params: { id: deployment.id } }],
      after: refresh,
      hasKey: false,
    });
  });
  V.actions.register('check-parked-upload', async (trigger) => {
    const d = current();
    const binding = d?.bindings?.find((p) => p.bindingId === trigger.dataset.binding);
    if (!d?.actions?.checkUpload?.allowed || !binding) return;
    const params = { id: d.id };
    const body = { bindingId: binding.bindingId };
    const check = await api.call('resolveUpload', { params, body });
    const selection = check.previousSelection.join(', ') || 'No certificate selected';
    const observed = html`<p>Microsoft Graph still reports the previous selection for <strong>${binding.binding}</strong> on ${d.consumerName}.</p>
        <p>Selection at ${when(check.checkedAt, { utc: true })}: <code>${selection}</code></p>`;
    if (!check.canConfirm) {
      const dialog = openModal(html`<h2 id="modal-title">Check upload</h2>${observed}
        <p><strong>Available from ${when(check.availableAt, { utc: true })}</strong></p>
        <p>Graph can show an older selection while an upload is pending. Check again after this time.</p>
        <div class="actions">${button('Check again', { action: 'check-parked-upload', data: { binding: binding.bindingId } })}</div>`);
      dialog.querySelector('[data-action="check-parked-upload"]').focus();
      return;
    }
    pieces.confirmAction({
      heading: 'Confirm the upload was not applied',
      body: html`${observed}
        <p>Confirm only after you have independently established that the earlier upload did not take effect. This marks the upload as not applied for this binding.</p>`,
      confirm: 'Confirm the upload was not applied',
      done: 'Upload marked as not applied.',
      question: { action: 'confirm_upload_not_applied', deploymentId: d.id, bindingId: binding.bindingId },
      subjects: subjectsOf({ consumer: { id: d.consumerId, name: d.consumerName }, binding: { id: binding.bindingId, label: binding.binding } }),
      confirmObject: { type: 'consumer', id: d.consumerId },
      request: () => ['resolveUpload', { params, body: { ...body, confirm: true, attempt: check.attempt } }],
      after: refresh,
      hasKey: false,
    });
  });
  V.actions.register('rollback-delivery', () => {
    const d = current();
    if (!d?.actions?.rollback?.allowed) return;
    pieces.confirmAction({
      heading: `Roll back the delivery to ${d.consumerName}`,
      body: html`<p>Restores the previous selections at the places this delivery still holds. The server checks the restored selections afterwards.</p>`,
      confirm: 'Roll back',
      tone: 'danger',
      done: 'Rollback started.',
      question: { action: 'rollback', deploymentId: d.id },
      subjects: subjectsOf({
        certificate: { id: d.certificateId, name: d.certificateName },
        consumer: { id: d.consumerId, name: d.consumerName },
      }),
      confirmObject: { type: 'consumer', id: d.consumerId },
      request: () => ['rollbackDeployment', { params: { id: d.id } }],
      after: refresh,
      hasKey: false,
    });
  });
  V.actions.register('redeploy', (button) => {
    const { consumer, binding } = find(button);
    if (!binding) return;
    const chosen = () => Number(document.querySelector('#version-select')?.value) || binding.versions[0]?.number;
    pieces.confirmAction({
      heading: `Redeploy an existing version to ${consumer.name}`,
      body: html`<p>Sends a version VERNIMP already holds. Nothing is ordered from the CA.</p>
        ${deliveryScope(consumer, binding)}
        <label>Version<select id="version-select">${binding.versions.map((v) => html`<option value="${v.number}">Version ${v.number}, valid until ${date(v.notAfter)}, ${shortFp(v.fingerprint)}…</option>`)}</select></label>`,
      confirm: 'Redeploy',
      done: 'Redeployment started.',
      question: { action: 'deliver', certificateId: binding.certificateId, consumerId: consumer.id },
      subjects: subjectsOf({ certificate: { id: binding.certificateId, name: binding.certificateName }, consumer, binding }),
      confirmObject: { type: 'consumer', id: consumer.id },
      details: deliveryDetails({ consumer, binding, version: chosen }),
      detailsRequired: !!rollbackNotice(consumer) || !!consumer.manifest?.capabilities.in_process,
      detailsOn: '#version-select',
      request: (root) => ['redeploy', { params: { id: consumer.id }, body: { bindingId: binding.id, versionNumber: Number($('#version-select', root).value),
        ...(rollbackNotice(consumer) ? { lossyRollbackAcknowledgements: rollbackReceipts(root) } : {}) } }],
      after: refresh,
    });
  });
  V.actions.register('import', (button) => {
    const { consumer, binding } = find(button);
    if (!binding) return;
    pieces.confirmAction({
      heading: `Import only to ${consumer.name}`,
      body: html`<p><strong>Nothing that is served changes.</strong> The certificate is put on the system but selected nowhere. Use it to prove the system accepts VERNIMP's certificates before the first real delivery.</p>
        <label>Version<select id="version-select">${binding.versions.map((v) => html`<option value="${v.number}">Version ${v.number}, valid until ${date(v.notAfter)}</option>`)}</select></label>`,
      confirm: 'Import',
      done: 'Import started.',
      question: { action: 'import_only', certificateId: binding.certificateId, consumerId: consumer.id },
      subjects: subjectsOf({ certificate: { id: binding.certificateId, name: binding.certificateName }, consumer }),
      confirmObject: { type: 'consumer', id: consumer.id },
      request: (root) => ['importOnly', { params: { id: consumer.id }, body: { certificateId: binding.certificateId, versionNumber: Number($('#version-select', root).value) } }],
      after: refresh,
    });
  });
  V.actions.register('remove-binding', el => {
    const { consumer, binding: b, deployment } = find(el);
    if (!b || !mayRemove(consumer, b)) return;
    const { title, detail } = bindingIdentity(b);
    const siblings = consumer.bindings.some(other => other.id !== b.id && other.certificateId === b.certificateId);
    return pieces.confirmAction({
      heading: 'Remove binding from ' + consumer.name + '?',
      body: html`<p class="break"><strong>${title}</strong>${detail && html`<br />${detail}`}<br />Binding <code>${b.id}</code></p>
        <p>VERNIMP will stop delivering <strong>${b.certificateName}</strong> to this binding and checking it live.
        The installed certificate, the service and delivery history stay in place.</p>
        ${siblings && html`<p>The other bindings on this consumer stay in place. Services sharing a hostname may still change together.</p>`}
        <p class="notice">Removing this binding can prevent rollback of a previous delivery, including changes to its other bindings.</p>
        ${model.isActive(deployment) && html`<p>VERNIMP can withdraw a planned change. If the delivery is already running, wait for it to finish. ${deliveryLinks(deployment)}</p>`}
        ${model.isParked(deployment) && html`<p class="notice">If this delivery already changed the binding, resolve it before removing the binding. ${deliveryLinks(deployment)}</p>`}
        <p>To manage this service again, add a new binding and review its delivery approval.</p>`,
      confirm: 'Remove binding', tone: 'danger', hasKey: false,
      request: () => ['removeBinding', { params: { id: consumer.id, bindingId: b.id } }],
      done: 'Binding removed. The installed certificate is unchanged.',
      after: () => {
        V.app.refreshAlerts?.();
        if (V.current.params?.binding === b.id) location.hash = '#consumers/' + encodeURIComponent(consumer.id);
        else return refresh();
      },
    });
  });
  V.actions.register('rollback', (button) => {
    const { consumer, binding } = find(button);
    if (!binding?.rollback?.allowed || !model.bindingDelivery(binding)) return;
    pieces.confirmAction({
      heading: `Roll back the delivery to ${consumer.name}`,
      body: html`<p>The server uses the most recent delivery of <strong>${binding.certificateName}</strong> that changed a selection. It restores and checks the previous selections at the places that delivery still holds.</p>`,
      confirm: 'Roll back',
      tone: 'danger',
      done: 'Rollback started.',
      question: { action: 'rollback', consumerId: consumer.id, bindingId: binding.id },
      subjects: subjectsOf({ certificate: { id: binding.certificateId, name: binding.certificateName }, consumer, binding }),
      confirmObject: { type: 'consumer', id: consumer.id },
      request: () => ['rollback', { params: { id: consumer.id }, body: { bindingId: binding.id } }],
      after: refresh,
      hasKey: false,
    });
  });
  V.actions.register('preview', async (button) => {
    const { consumer, binding } = find(button);
    if (!binding) return;
    const worker = consumer.manifest?.capabilities.async_external_actor;
    const root = openModal(
      html`<h2 id="modal-title">Preview on ${consumer.name}</h2>
        <p>${worker ? 'Uses the latest host inspection' : 'Reads the system'} to show what a delivery of version ${binding.versions[0]?.number} would change. Nothing is written.</p>
        ${deliveryScope(consumer, binding)}
        <div id="preview-result" aria-live="polite"><p class="muted">${worker ? 'Loading the inspection…' : 'Reading the system…'}</p></div>
        <div class="dialog-footer"><button type="button" id="action-cancel">Close</button></div>`,
      { wide: true },
    );
    $('#action-cancel', root).onclick = closeModal;
    const target = $('#preview-result', root);
    try {
      const r = await api.call('preview', { params: { id: consumer.id }, body: { bindingId: binding.id } });
      const object = r.observedAt
        ? (r.objectExists ? 'appeared in the inspection inventory.' : 'was absent from the inspection inventory.')
        : (r.objectExists ? 'already exists on the system.' : 'would be created on the system.');
      put(target, html`${r.observedAt && html`<p>Host inventory read ${when(r.observedAt)}. The delivery reads the host again before writing.</p>`}
        <dl class="definition">
          <div><dt>Certificate object</dt><dd><code>${r.objectName}</code> ${object}</dd></div>
        </dl>
        ${changesTable(r, consumer)}
        <ul class="plain spaced">${r.notes.map((n) => html`<li>${n}</li>`)}</ul>
        ${r.approval.required !== 'none' && html`<p class="notice approval-preview-note">${r.approval.covered ? 'Production: an approval covers a delivery now.' : 'Production: a delivery needs an approval, which the dialog of the Deliver button asks for.'}</p>`}`);
    } catch (error) {
      put(target, html`<p class="error-text">${V.forms.explain(error, { write: false })}</p>`);
    }
  });
})();
