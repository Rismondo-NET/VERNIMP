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
    renewal_not_extended: 'The CA’s renewals did not extend the expiry date. An administrator needs to check the CA subscription and profile.',
    renewal_too_soon: 'The CA asked for a second early replacement of this certificate. VERNIMP does not do that without a person: only one early replacement is made per certificate lifetime. The time shown is the ordinary one, and an alert asks a person to decide.',
    renewal_bounds_cross: 'This certificate lives too short to keep both limits (no renewal in the first third of its life, none in its last sixth or last three days). The earliest allowed time is used.',
  };
  const RENEWAL_MODES = [{ value: 'auto', label: 'Use the default renewal time' }, { value: 'override', label: 'Choose days before expiry' }];
  const manualSigning = (c) => c.renewalSource === 'manual' || !!c.manual;
  const orderActive = (job) => ['queued', 'running'].includes(job?.state);
  const enrolled = (c) => ['scep', 'est'].includes(c.source); // by a device, through an enrollment profile
  function renewalTiming(c) {
    if (c.source === 'acme_server') return 'Renewed by the ACME client.';
    if (enrolled(c)) return `Renewed by the device through ${c.source.toUpperCase()}.`;
    if (c.source === 'csr') return 'Renew by submitting a CSR.';
    const mismatch = c.renewalOverrideDoesNotFit && html`<small class="error-text">The chosen number of days does not fit this certificate’s lifetime. VERNIMP uses a share of the lifetime instead.</small>`;
    if (c.paused) return html`Automatic renewal and delivery are paused. Work already queued can continue.${mismatch}`;
    if (manualSigning(c)) {
      if (c.manual?.pending) return 'The CSR is ready for signing.';
      if (c.manual?.renewalCSRCancelled) return 'The renewal CSR was cancelled.';
      if (c.state === 'renewal_due' || c.state === 'expired') return 'Review the CSR before arranging signing and upload.';
      return `A fresh CSR is prepared ${c.renewBeforeDays} days before expiry.`;
    }
    const note = PLAN_NOTES[c.renewalProblem];
    const before = c.renewalSharePercent ? ' It is earlier than the default renewal time.' : '';
    const reason = c.renewalSource === 'ari' ? `The CA recommended this window.${before}`
      : c.renewalSource === 'override' ? `Set to ${c.renewBeforeDays} days before expiry.`
      : c.renewalSource === 'default' ? html`Set by the <a href="#settings/policy">default renewal time</a> (${c.renewalSharePercent}% of the lifetime left).`
      : c.renewalSource === 'template' ? `Based on the AD CS template renewal period and certificate lifetime.${before}`
      : c.renewalSource === 'fraction' && !mismatch ? `${note ? '' : `${RENEWAL_PROBLEMS[c.renewalProblem] || (c.renewalProblem ? 'The CA’s renewal window could not be used.' : 'The CA gives no renewal window.')} `}VERNIMP uses a share of the certificate’s lifetime.` : '';
    return html`${reason}${note && html`<small id="renewal-plan-note">${note}</small>`}${c.renewalWindow && html`<small>Window: ${V.ui.dateTime(c.renewalWindow.startAt)} to ${V.ui.dateTime(c.renewalWindow.endAt)}</small>`}
      ${mismatch}`;
  }
  const managesInventory = () => may('manage') && !api.isSample();
  // The same people who may pause a certificate, on the server as well. A name VERNIMP generated for an
  // ACME client or an external CSR stays as it is.
  const managesCertificate = (c) => !c.source && (may('manage') || c.teamManaged);
  const renamableCertificate = (c) => managesCertificate(c) && !api.isSample();
  const certificateRenameAction = (c) => renamableCertificate(c) &&
    button(html`Rename…<span class="visually-hidden"> ${c.name}</span>`, { action: 'rename-certificate', data: { id: c.id } });
  function archiveAction(c, detail = false) {
    if (!managesInventory()) return '';
    if (c.source) return detail ? '' : html`<small>${c.source === 'acme_server' ? 'ACME client' : enrolled(c) ? c.source.toUpperCase() + ' device' : 'External CSR'} · Cannot archive</small>`;
    const text = c.archived ? 'Restore paused…' : detail ? 'Remove from inventory…' : 'Remove…';
    const label = html`${text}<span class="visually-hidden"> ${c.name}</span>`;
    if (!c.archived && c.totalBindings > 0) return linkButton(label, `#certificates/${encodeURIComponent(c.id)}?remove=1`);
    if (c.totalBindings !== 0) return html`<small>Reload to check bindings.</small>`;
    const restore = button(label, { action: 'archive-certificate', data: { id: c.id } });
    return c.archived ? html`<span class="actions">${restore}${button(html`Delete permanently…<span class="visually-hidden"> ${c.name}</span>`,
      { action: 'delete-certificate', data: { id: c.id } })}</span>` : restore;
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
      ${archived ? html`<p>The certificate moves to Archived certificates at the end of the Certificates list. Automatic renewal and delivery stop. Its name stays reserved, and versions, keys, approvals and history are kept until you delete it permanently.</p>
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

  // Where each thing that holds a certificate is resolved. The server names it; the console adds the way there.
  const DELETION_HOLDS = {
    binding: ['Open consumers', '#consumers'], binding_switch: ['Open consumers', '#consumers'],
    job: ['Open jobs', '#jobs'], ca_order: ['Open jobs', '#jobs'], certificate_request: ['Open requests', '#requests'],
    approval: ['Open approvals', '#approvals'], enrollment: ['Open ACME enrollment', '#settings/acme'], enrollment_profile: ['Open SCEP and EST', '#settings/scep'],
    console_certificate: ['Open console address', '#settings/address'], notification_rule: ['Open notifications', '#settings/notifications'],
  };
  const keysOf = (n) => n === 1 ? '1 private key' : `${n} private keys`;
  /** What the deletion removes, what it leaves behind and what is no longer possible. */
  function deletionReview(plan, c) {
    const valid = plan.versions.filter(v => v.valid);
    const numbers = valid.map(v => v.number).sort((a, b) => a - b).join(', ');
    const versions = plan.versions.length > 0 && table([fit('Version'), fit('Valid until'), 'SHA-256 fingerprint'], plan.versions.map(v => [
      v.number, html`${date(v.notAfter)}${!v.valid && html`<small>${Date.parse(v.notAfter) <= V.ui.clock.now() ? 'Expired' : 'Revoked'}</small>`}`,
      html`<code>${shortFp(v.fingerprint)}…</code>`]), 'Versions of this certificate');
    return html`<p>${plan.keys ? html`VERNIMP deletes <strong>${keysOf(plan.keys)}</strong> and the certificate.` : 'VERNIMP deletes the certificate. It holds no private key for it.'}
        You cannot undo this, and rollback to its versions becomes impossible.</p>
      ${valid.length > 0 && html`<div class="notice"><p><strong>${valid.length === 1 ? `Version ${numbers} is` : `Versions ${numbers} are`} still valid.</strong>
        Issued copies stay valid at the CA until they expire, and installed copies stay on their devices. Deleting does not revoke them.</p>
        <p>${valid.some(v => revocableHere(c, v.id)) ? html`To withdraw one, close this dialog and choose <strong>Revoke…</strong> under Versions first.`
          : `To withdraw one, revoke it at ${c.caProfile} first.`}</p></div>`}
      ${plan.versions.length > 3 ? html`<details class="destination"><summary>Show all ${plan.versions.length} versions</summary>${versions}</details>` : versions}
      ${plan.keys > 0 && html`<p>Backups made before now still contain the ${plan.keys === 1 ? 'key' : 'keys'}, encrypted, until those backups are removed. Restoring one brings the certificate back, and VERNIMP then deletes the ${plan.keys === 1 ? 'key' : 'keys'} again, as long as the record of deleted keys next to the database is kept.</p>`}
      <p>${plan.versions.length ? 'Fingerprints, deliveries, approvals and audit events are kept as history. ' : ''}The name becomes free for a new certificate.${plan.monitoredEndpoints > 0 &&
        ` ${plan.monitoredEndpoints === 1 ? 'One monitored endpoint stays' : `${plan.monitoredEndpoints} monitored endpoints stay`} monitored without a certificate to compare with.`}</p>`;
  }
  const revocableHere = (c, versionId) => !!c.versions?.some(v => v.id === versionId && (model.versionIssuer(c, v) || (v.ownedAcme && !v.acmeRevocation)));

  V.actions.register('delete-certificate', async (el) => {
    if (!managesInventory()) return;
    const data = current();
    const listed = data.id ? data : (data.archived || []).find(row => row.id === el.dataset.id);
    if (!listed || listed.id !== el.dataset.id || !listed.archived || listed.deleted) return;
    const { id, name } = listed;
    const params = { id };
    const heading = html`<h2 class="break" id="modal-title" tabindex="-1">Delete ${name} permanently?</h2>`;
    el.focus({ preventScroll: true });
    let root, opening;
    const start = (body) => {
      root = openModal(html`${heading}${body}`);
      opening = root.firstElementChild;
    };
    const left = () => !root.closest('dialog').open || root.firstElementChild !== opening;
    const stop = (message) => {
      put(root, html`${heading}${message}<div class="dialog-footer"><button type="button" id="action-cancel">Close</button></div>`);
      root.onclick = null;
      $('#action-cancel', root).onclick = closeModal;
      $('#modal-title', root).focus();
    };
    const failed = (error) => stop(html`<p class="error-text" role="alert">${V.forms.explain(error, { write: false })}</p><p>Nothing was deleted.</p>`);

    start(html`<p class="muted" role="status">Checking what still uses this certificate…</p>`);
    let plan, c, session;
    try {
      [plan, c, session] = await Promise.all([api.call('certificateDeletion', { params }), archivedCertificate(id, data), api.call('session')]);
    } catch (error) {
      if (!left()) failed(error);
      return;
    }
    if (left()) return;
    if (plan.holds.length) {
      stop(html`<p>Something still uses this certificate. Resolve it first, then come back. Nothing was deleted.</p>
        <ul class="plain spaced">${plan.holds.map(h => html`<li>${h.message}
          ${DELETION_HOLDS[h.kind] && html`<a href="${DELETION_HOLDS[h.kind][1]}">${DELETION_HOLDS[h.kind][0]}</a>`}</li>`)}</ul>`);
      return;
    }
    const review = deletionReview(plan, c);
    const need = await V.approvals.perform({
      heading: `Delete ${name} permanently`, question: { action: 'certificate_delete', certificateId: id }, body: review,
      subjects: [{ type: 'certificate', id, name, environment: c.environment }, { type: 'ca_profile', id: c.caProfileId, name: c.caProfile }],
      confirm: 'Continue to delete', prepareOnly: true, silentWhenFree: true, readFirst: true,
    });
    if (need === V.forms.CANCELLED || V.current.data !== data) return;
    const { typedName } = V.confirm.rule(session, 'certificate_delete');
    start(html`${review}${V.confirm.note()}<div id="delete-form"></div>`);
    const host = $('#delete-form', root);
    V.forms.mount(host, {
      id: 'delete-certificate', labelledBy: 'modal-title', submit: 'Delete permanently', onCancel: closeModal,
      clearAfterAttempt: ['ownPassword'],
      fields: [...(typedName ? [{ name: 'typedName', label: `Type ${name} to confirm`, type: 'text', required: true,
        validate: value => value.trim().toLowerCase() === name.toLowerCase() ? '' : `Type the certificate name as shown: ${name}.` }] : []),
        ...V.confirm.passwordFields()],
      async onSubmit(values) {
        const body = { review: plan.review, typedName: values.typedName };
        let proof = { password: values.ownPassword };
        if (V.confirm.microsoft()) {
          const flow = await V.confirm.atMicrosoft(() => api.call('reauthCertificateDeletion', { params, body }), host);
          if (flow === V.forms.CANCELLED) return flow;
          proof = { reauthId: flow.id };
        }
        return api.call('deleteCertificate', { params, body: { ...body, ...proof } });
      },
      onSuccess() {
        closeModal();
        toast(`${name} was deleted permanently.`, { tone: 'success', carry: !!data.id });
        if (data.id) location.hash = '#certificates';
        else return V.app.reload();
      },
    });
    $('#delete-certificate-submit', root).className = 'danger';
    // What is lost is read before the fields: focus starts on the heading, not further down.
    $('#modal-title', root).focus();
  });

  function certificateRowActions(c) {
    if (!managesInventory()) return '';
    if (c.source) return archiveAction(c);
    const id = encodeURIComponent(c.id);
    return V.ui.rowMenu(`certificate-actions-${c.id}`, c.name, '', html`
      ${linkButton('Open certificate', '#certificates/' + id)}
      ${linkButton('Add a destination', '#consumers?certificate=' + id)}
      ${archiveAction(c)}`);
  }

  function certificateTable(certificates, consoleNames = [], manage = false) {
    const limited = V.ui.tenantDirectoryReadOnly?.();
    if (!certificates.length) return empty('No certificates yet', 'A certificate says which names it covers and who signs it.', may('manage') ? linkButton('New certificate', '#certificates/new', 'primary') : '');
    const { urgency, plain, environmentColumn, environmentFilter } = V.tables;
    const words = (c) => V.ui.certificateState(c)[1];
    const sans = (c) => c.sans?.length ? c.sans.map((s) => s.value) : c.names;
    return V.tables.list('certificate', certificates, {
      caption: 'Certificates', noun: 'certificates', placeholder: 'Search name, CA, serial or team', sort: 'expires',
      search: (c) => [c.name, c.names, sans(c), c.caProfile, c.serial, c.ownerTeamName, c.templateName, c.keyPolicy, words(c), c.environment, V.ui.ENVIRONMENTS[c.environment], c.source],
      filters: [
        { id: 'state', label: 'Filter by state', all: 'All states', value: words },
        environmentFilter,
        { id: 'ca', label: 'Filter by CA profile', all: 'All CA profiles', value: (c) => c.caProfile },
      ],
      columns: [
        { id: 'name', label: 'Certificate', locked: true, value: (c) => c.name, cell: (c) => html`<a class="break" href="#certificates/${c.id}"><strong>${c.name}</strong></a><small class="break">${c.names.join(', ')}</small>
          <small class="break">${environment(c.environment)} CA profile · ${c.caProfile}</small>
          ${!limited && V.consoleTLS?.inventoryLink(c, consoleNames)}
          ${!limited && c.source === 'acme_server' && html`<small><a href="#settings/acme/${c.acmeProfileId}">ACME server</a></small>`}
          ${!limited && enrolled(c) && html`<small><a href="#settings/scep/${c.scepProfileId}">${c.source.toUpperCase()}</a></small>`}
          ${!limited && c.source === 'csr' && html`<small><a href="#certificates/sign-csr/${c.id}">CSR</a></small>`}` },
        { id: 'state', label: 'Status', type: 'severity', value: (c) => urgency(V.ui.certificateState(c)[0]), cell: V.ui.certificateStatus },
        { id: 'expires', label: 'Expires', type: 'date', first: 'asc', fit: true, value: (c) => c.notAfter, cell: (c) => c.notAfter ? date(c.notAfter) : 'Not issued' },
        { id: 'renewal', label: 'Renewal', type: 'date', first: 'asc', value: (c) => c.renewalStartsAt,
          cell: (c) => html`${V.ui.certificateSchedule(c)}${(c.source || manualSigning(c) || c.renewalProblem || c.renewalOverrideDoesNotFit) &&
            html`<small>${renewalTiming(c)}</small>`}` },
        { id: 'bindings', label: 'Bindings', type: 'number', first: 'desc', value: (c) => c.totalBindings,
          cell: (c) => c.totalBindings === 0 ? chip('neutral', 'No binding') : V.certificateSummary.bindingStatus(c) },
        plain('ca', 'CA profile', (c) => c.caProfile),
        plain('team', 'Owner team', (c) => c.ownerTeamName),
        plain('key', 'Key type', (c) => c.keyPolicy, { fit: true }),
        plain('serial', 'Serial number', (c) => c.serial, { cell: (c) => c.serial ? html`<code class="break">${c.serial}</code>` : html`<span class="muted">—</span>` }),
        plain('sans', 'Subject names', (c) => sans(c).join(', ')),
        plain('template', 'Template', (c) => c.templateName),
        plain('dns', 'DNS providers', (c) => c.dnsProfile),
        environmentColumn({ optional: true }),
        ...(manage ? [{ id: 'actions', label: 'Actions', locked: true, fit: true, cell: certificateRowActions }] : []),
      ],
    });
  }
  V.certificateTable = certificateTable;

  views.certificates = {
    holdRefresh: V.ui.rowMenuOpen,
    section: 'certificates',
    title: 'Certificates',
    load: async () => {
      const limited = V.ui.tenantDirectoryReadOnly?.();
      const { teams } = limited ? { teams: [] } : await V.teamAccess();
      if (!limited && V.ui.role() === 'scoped' && !teams.length) return { certificates: [], teams };
      const manage = managesInventory();
      const [{ certificates }, consoleNames] = await Promise.all([
        load(manage ? 'certificateInventory' : 'certificates'), manage && !V.ui.inTenant() ? V.consoleTLS.suggestions() : [],
      ]);
      return { certificates: certificates.filter(c => !c.archived), archived: certificates.filter(c => c.archived), teams, consoleNames };
    },

    render: ({ certificates, teams = [], archived = [], consoleNames = [] }) =>
      html`${title('Certificates', V.ui.tenantDirectoryReadOnly?.() ? 'Read only. Select a certificate to see its details and versions.'
        : V.app.session?.user?.role === 'scoped' ? 'Certificates owned by your teams.' : 'Review expiry, renewal and delivery destinations.',
        html`${may('manage') && linkButton('New certificate', '#certificates/new', 'primary')}
          ${may('manage') && linkButton('Create manual CSR', V.monitor.manualHref())}
          ${managesInventory() && linkButton('Incident rollout', '#certificates/incident')}
          ${may('sign_csr') && linkButton('Sign a CSR', '#certificates/sign-csr')}
          ${!may('manage') && teams.some((team) => team.canCreateCertificate) && button('New certificate', { action: 'team-certificate-new', tone: 'primary' })}`)}
      ${panel('All certificates', certificateTable(certificates, consoleNames, managesInventory()), { id: 'panel-all-certificates', count: certificates.length })}
      ${managesInventory() && archived.length > 0 && html`<details class="destination" id="archive-history"><summary>Archived certificates (${archived.length})</summary>
        <p>Renewal and delivery are stopped. Installed copies stay on their devices. Restoring a certificate keeps it paused until you resume renewal.</p>
        ${V.tables.list('archived', archived, {
          caption: 'Archived certificates', noun: 'archived certificates', placeholder: 'Search name or issuer', sort: 'name', prefix: 'archived', quiet: true,
          search: (c) => [c.name, c.names, c.caProfile], ids: (c) => [c.id],
          columns: [
            { id: 'name', label: 'Certificate', locked: true, value: (c) => c.name, cell: (c) => html`<a class="break" href="#certificates/${c.id}">${c.name}</a><small class="break">${c.names.join(', ')}</small>` },
            { id: 'issuer', label: 'Issuer', value: (c) => c.caProfile, cell: (c) => html`<span class="break">${c.caProfile}</span>` },
            V.tables.environmentColumn(),
            { id: 'actions', label: 'Actions', locked: true, cell: archiveAction },
          ],
        })}</details>`}`,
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
    if (newest?.acmeRevocation) return { kind: 'review', note: 'Review the withdrawn version before arranging replacement.' };
    if (closed) return { kind: 'review', note: model.issueGuidance[recovery] };
    const todo = rows.find((r) => r.next.kind === 'retry' || r.next.kind === 'setup') || rows.find((r) => r.next.primary);
    if (todo?.next.kind === 'setup') return { kind: 'setup', row: todo, note: V.firstSetup.needsUpdate(todo.consumer) || V.firstSetup.canCheck()
      ? todo.next.note : 'A global administrator can check LDAPS on the binding.' };
    const hold = todo && model.deliveryHold(todo.consumer);
    if (todo && hold) {
      const name = hold.host.hostname;
      return { kind: 'allow-delivery', row: todo, host: hold.host,
        note: hold.mode === 'unknown'
          ? `Version ${c.currentVersion || todo.next.version} is ready. The server did not report whether ${name} accepts deliveries. Open the host to check its mode.`
          : may('manage')
            ? `Version ${c.currentVersion || todo.next.version} is ready, but ${name} is in inspect-only mode. Once delivery is allowed on the host, this version can start delivering right away.`
            : `Version ${c.currentVersion || todo.next.version} is ready, but ${name} is in inspect-only mode. An administrator must allow delivery on the host first.` };
    }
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
          ? table(['Name', 'Challenge', 'Answered by', 'Before the CA is asked'],
              plan.domains.map((d) => [
                html`<strong>${d.domain}</strong>${d.names.length > 0 && html`<small>${d.names.join(', ')}</small>`}`,
                d.check === 'name' ? html`${d.method.toUpperCase()}<small>Under the name itself</small>` : html`<code class="break">${d.record || d.challenge}</code>${d.viaCname ? html`<small>${chip('info', 'Through a CNAME')} The name <code>${d.challenge}</code> is a CNAME to it.</small>` : plan.cnamesChecked ? '' : html`<small>${chip('neutral', 'Delegation not checked')}</small>`}
                  ${d.wildcardCname && html`<small>The zone has a wildcard record. VERNIMP writes the challenge at the name itself, not at the wildcard’s target <code class="break">${d.wildcardCname}</code>.</small>`}`,
                d.profile ? html`${V.ui.role() === 'scoped' ? d.profile : html`<a href="#settings/dns">${d.profile}</a>`}${d.zone && html`<small>${d.check === 'name' ? 'Name' : 'Zone'} ${d.zone}</small>`}${d.profileStatus === 'credential_rejected' && html`<small>The provider rejected the credential. ${may('manage') ? 'Replace it in DNS settings.' : 'Ask an administrator to replace it.'}</small>`}` : html`<span class="muted">Nobody</span>`,
                d.check === 'authoritative' ? html`Looks for the record at the zone’s name servers`
                  : d.check === 'resolvers' ? html`Finds the zone’s name servers, then looks for the record there`
                  : d.check === 'name' ? html`Asks for a test answer under the name<small>Repeated every 6 hours after issuance</small>`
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
      toast(V.forms.explain(error), { tone: 'error' });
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

  // A device can send a new request, so its old one is closed instead of sent again.
  const closeAdcs = ({ case: which, request }) => which === 'not_sent'
    ? { body: html`<p>The CA did not receive this request. The device is refused. It then needs a new request, and a new challenge or secret if the profile uses one.</p>` }
    : which === 'request_known'
    ? { body: html`<p>The CA has this as request ${request}. If it still waits there, deny it first. If the CA issued a certificate for it, revoke that. VERNIMP does not ask for the result again.</p>
        <p>The device is refused and has to send a new request.</p>`, acknowledge: `I checked request ${request} at the CA.` }
    : { body: html`<p>First check the CA’s request history. Close the request only if the CA has none for this device. The device is then refused and has to send a new request.</p>
        <p>If the CA did issue a certificate, enter its request ID instead.</p>`, acknowledge: 'I checked the CA history and found no request of this device.' };
  V.actions.register('adcs-close', (el) => pieces.confirmAction({
    heading: 'Close the AD CS request',
    body: closeAdcs(el.dataset).body,
    acknowledge: closeAdcs(el.dataset).acknowledge,
    confirm: 'Close request',
    tone: 'danger',
    request: () => ['recoverAdcsRequest', { params: { id: el.dataset.job }, body: { decision: 'close' } }],
    hasKey: false,
    done: 'AD CS request closed.',
    after: () => V.app.reload(),
  }));

  const adcsState = {
    not_sent: 'Not sent to the CA', submitting: 'Waiting for the Windows agent', pending: 'Waiting for approval at the CA', unknown: 'Outcome unknown',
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
    adcs_agent_name_policy: 'The Windows agent refused a name or usage in the request.',
    adcs_agent_device_limits: 'The Windows agent has no limits of its own for this request of a SCEP or EST device.',
    worker_read_only: 'The Windows agent is set to read-only on its computer.',
    adcs_device_closed: 'An administrator closed the request.',
    adcs_client_unavailable: 'The Windows enrollment client is unavailable.',
  };
  const closeHint = {
    not_sent: 'The CA did not receive this request. Solve the problem and retry the enrollment job, or close the request.',
    request_known: 'The CA knows this request. Retry the enrollment job to ask for its result again. Close the request if the CA no longer has it or nobody will decide it.',
    outcome_unknown: 'Look up the original request in the CA’s history. Enter its ID to collect the certificate, or close it if the CA has none.',
  };
  function adcsRequestPanel(r) {
    const closes = r.device && r.closeCase;
    return panel('AD CS request', html`<dl class="definition">
        <div><dt>State</dt><dd>${adcsState[r.state]}</dd></div>
        ${r.hostName && html`<div><dt>Windows agent</dt><dd>${may('read') ? html`<a href="#hosts/${encodeURIComponent(r.hostId)}">${r.hostName}</a>` : r.hostName}</dd></div>`}
        ${r.requestId && html`<div><dt>${r.requestIdEnteredByOperator ? 'Entered request ID' : 'Request ID'}</dt><dd>${r.requestId}</dd></div>`}
        ${r.disposition && html`<div><dt>Disposition</dt><dd>${adcsDisposition[r.disposition] || r.disposition}</dd></div>`}
        <div><dt>Details</dt><dd><a href="#jobs/${r.jobId}">Open the enrollment job</a></dd></div>
      </dl>
      ${(r.canRecover || closes) && may('manage') && html`<p>${closes ? closeHint[closes] : 'Look up the original request in the CA’s history. Resubmission requires a single-use approval.'}</p>
        <div class="actions">
          ${r.canRecover && button(r.requestIdEnteredByOperator ? 'Change CA request ID…' : 'Enter CA request ID…', { action: 'adcs-read-back', data: { job: r.jobId }, tone: 'primary', allowed: may('manage'), reason: roleReason('manage') })}
          ${closes ? button('Close request…', { action: 'adcs-close', data: { job: r.jobId, case: closes, request: r.requestId || '' }, allowed: may('manage'), reason: roleReason('manage') })
            : !r.device && button('Resubmit saved request…', { action: 'adcs-resubmit', data: { job: r.jobId }, allowed: may('manage'), reason: roleReason('manage') })}
        </div>`}`);
  }

  const bindingHref = (consumer, b) => `#consumers/${consumer.id}?binding=${encodeURIComponent(b.id)}`;
  // Target-discovered endpoints can be absent until the first delivery.
  // Show the selector too. Multiple applications can share a TLS listener.
  function bindingIdentity(b) {
    if (model.isStore({ kind: b.kind })) {
      const p = b.params || {};
      // Only a delivery that succeeded installed the key; before that the store holds nothing from VERNIMP.
      const state = model.storeInstalled(b) ? 'Private key installed · no service changed'
        : model.isActive(model.bindingDelivery(b)) ? 'Installing · changes no service' : 'Not installed yet · changes no service';
      return { title: 'Windows Certificate Store (LocalMachine\\My)', detail: [state, p.friendly_name].filter(Boolean).join(' · ') };
    }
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
  function checkButton(consumer, b, { primary = false } = {}) {
    const d = model.bindingDelivery(b);
    if (!d || d.mode === 'import' || model.placeOf(d, b.id)?.readBackOnly || !b.endpoints?.length || api.isSample() || model.isActive(d)) return '';
    return button('Check live', { action: 'probe-binding', tone: primary ? 'primary' : '',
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
      const data = current();
      const owner = data?.id === consumer ? data : data?.rows?.find((r) => r.consumer.id === consumer)?.consumer;
      const pairing = owner?.bindings?.find((b) => b.id === binding);
      const worker = await pieces.inspectedWorker(owner?.worker);
      if (!el.isConnected) return;
      openModal(html`<h2 id="modal-title">Live TLS check</h2>
        <p>${result.verified ? 'The endpoint check passed.' : 'The binding could not be verified.'} This check leaves the delivery and certificate unchanged.</p>
        ${result.attention && html`<p class="notice">The delivery still needs attention. Review the job before retrying.</p>`}
        ${result.cause && V.causes.block(result.cause, { key: binding })}
        ${el.dataset.public === 'true' && html`<p>These checks use the server’s public DNS resolvers. A record visible only on the LAN will not change this result.</p>`}
        ${result.endpoints.map((e) => pieces.endpointBlock(e, { ...result, certificateName: pairing?.certificateName }, pairing?.versions, worker))}
        <p class="muted">For completed, managed deliveries, checks normally repeat after 6 hours when healthy or 30 minutes after a failed observation.</p>`, { wide: true });
      $('#modal').addEventListener('close', () => V.app.reload(), { once: true });
    } catch (error) {
      toast(V.forms.explain(error), { tone: 'error' });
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

  /**
   * The way out of inspect only, from wherever delivery is blocked: an administrator allows delivery in
   * place (the named approval stays exactly as on the host page, and the page reloads afterwards);
   * everyone else, or a host whose mode is unknown, opens the host with a way back here.
   */
  function allowDeliveryAction(host, inspectOnly = true, { primary = true } = {}) {
    if (inspectOnly && may('manage') && host.state !== 'suspended')
      return button('Allow delivery…', { action: 'host-mode', data: { id: host.id, mode: 'deliver' }, tone: primary ? 'primary' : '' });
    return linkButton(`Open ${host.hostname}`, hostHref(host));
  }
  /** Opens the host's own Allow delivery dialog from code, as its button would. */
  function allowDeliveryNow(host) {
    const trigger = document.createElement('button');
    trigger.dataset.id = host.id;
    trigger.dataset.mode = 'deliver';
    return V.actions.run('host-mode', trigger);
  }
  /** The host page, with a way back to the page that sent the person there. */
  const hostHref = (host) => {
    const back = location.hash && !location.hash.startsWith('#hosts/') ? location.hash : '';
    const from = back ? String(V.current?.data?.name || '') : '';
    return '#hosts/' + encodeURIComponent(host.id) + (back ? '?' + new URLSearchParams({ back, ...(from && { from }) }) : '');
  };
  /** One sentence for a consumer whose host only reads, role-aware, with its action. */
  function inspectOnlyNotice(consumer, hold, { id = 'inspect-only-notice', checkFirst = false } = {}) {
    const name = hold.host.hostname;
    if (checkFirst && hold.mode === 'inspect' && V.firstSetup.needsUpdate(consumer))
      return html`<p class="notice" role="status"><strong>Inspect-only mode.</strong> Leave this mode on until you update the agent and check LDAPS.</p>`;
    if (checkFirst && hold.mode === 'inspect') return html`<p class="notice" role="status"><strong>Inspect-only mode.</strong>
      You can check LDAPS now. Before installing, <a href="${hostHref(hold.host)}">review delivery on ${name}</a>.</p>`;
    if (hold.mode === 'unknown') return html`<div class="notice" role="status"><p><strong>Delivery mode unknown.</strong>
      The server did not report whether ${name} accepts deliveries. Open the host to check before delivering.</p>
      <div class="actions">${linkButton(`Open ${name}`, hostHref(hold.host))}</div></div>`;
    return html`<div class="notice" role="status" ${id && html`id="${id}"`}><p><strong>Inspect-only mode.</strong>
      ${may('manage') ? `VERNIMP only reads from ${name} and cannot deliver certificates yet.`
        : `An administrator must switch ${name} to delivery mode before certificates can be installed.`}</p>
      <div class="actions">${may('manage') && allowDeliveryAction(hold.host, true)}${linkButton(may('manage') ? 'Open host' : `Open ${name}`, hostHref(hold.host))}</div></div>`;
  }

  // Compare only the certificate's visible bindings. Historical delivery endpoints
  // can name a different service, and a delivery may predate the binding.
  function dependencyPanel(c) {
    const heading = 'Certificate dependencies';
    const ids = new Set(c.rows.map(row => row.binding.id));
    const incomplete = c.rows.length !== c.totalBindings || ids.size !== c.totalBindings ||
      (Array.isArray(c.bindingIds) && (c.bindingIds.length !== ids.size || c.bindingIds.some(id => !ids.has(id))));
    const warning = incomplete && html`<p role="status">The binding list may be incomplete. Reload the certificate before planning a change.</p>`;
    if (!c.rows.length) return panel(heading, warning || html`<p>No managed bindings are visible for this certificate.</p>`);

    const consumers = new Set(c.rows.map(row => row.consumer.id));
    const older = new Set();
    const missing = new Set();
    const rows = c.rows.flatMap(({ consumer, binding: b }) => {
      const evidence = model.dependencyEvidence(b, V.ui.clock.now());
      const { d, place, superseded, rollback } = evidence;
      const intended = place && !superseded && d.versionNumber;
      const kind = consumer.manifest?.binding_kinds?.find(k => k.kind === b.kind);
      const readOnly = model.noLiveCheck(b, kind) || place?.readBackOnly;
      const verified = !readOnly && model.bindingVerified(b);
      const service = bindingIdentity({ ...b, endpoints: [] });
      const gap = text => {
        missing.add(b);
        return text;
      };
      const leaf = (fp, version = V.ui.namedVersion(c.versions, fp)) => {
        if (!version) return /^[a-f0-9]{64}$/i.test(fp)
          ? html`Unknown version<small class="break">SHA-256 ${shortFp(fp)}…</small>` : gap('Fingerprint unavailable');
        const old = version.number < c.currentVersion;
        if (old) older.add(b);
        return html`Version ${version.number}${old && html` <strong>· Older version</strong>`}`;
      };
      const plan = intended ? html`Version ${intended}${rollback && html`<small>${d.state === 'rolled_back' ? 'Rolled back' : 'Rollback'}</small>`}`
        : d?.mode === 'import' ? 'Import only' : gap('No delivery plan');

      function liveCheck(e) {
        if (readOnly) return 'Read-back only';
        const { probe, problem } = evidence.liveCheck(e);
        if (problem) return html`${gap(problem)}${probe && html`<small>${when(probe.checkedAt)}</small>`}`;
        // A rollback check compares with the previous selection.
        e = probe;
        const served = V.ui.namedVersion(c.versions, e.servedFingerprint);
        const result = rollback ? 'Observed after rollback'
          : !intended || e.fingerprintMatch == null ? gap('Fingerprint comparison unavailable')
          : e.fingerprintMatch === false ? 'Fingerprint differs'
          : served?.number !== intended ? gap('Fingerprint comparison unavailable')
          : verified ? 'Verified by fingerprint' : 'Fingerprint matches';
        const chain = pieces.CHAIN[e.chainResult]?.[1] || gap('Not checked');
        const name = e.nameMatch == null ? gap('Name not checked') : e.nameMatch ? 'Name matches' : 'Name mismatch';
        return html`${leaf(e.servedFingerprint, served)}<small>${result}</small><small>Chain · ${chain} · ${name}</small><small>${when(e.checkedAt)}</small>`;
      }

      return (b.endpoints?.length ? b.endpoints : [null]).map((e, index) => {
        const read = !superseded && (e || place);
        const fp = read?.configuredFingerprint;
        const configured = fp == null ? gap('No read-back')
          : !Number.isFinite(Date.parse(read.configuredReadAt)) ? gap('Read-back time unknown')
          : html`${fp === '' ? 'Nothing selected' : leaf(fp)}<small>${when(read.configuredReadAt)}</small>`;
        return [
          html`<a class="break" href="${bindingHref(consumer, b)}" data-id="dependency-${index}"><span class="visually-hidden">Review binding on </span><strong>${consumer.name}</strong> · ${service.title || b.kind}</a>
            ${service.detail && html`<small class="break">${service.detail}</small>`}
            ${e && html`<small class="break">${e.host?.includes(':') ? '[' + e.host + ']' : e.host}:${e.port}${e.sni && e.sni !== e.host && ` · SNI ${e.sni}`}</small>`}`,
          plan, configured, liveCheck(e),
        ];
      });
    });
    return panel(heading, html`${warning}
      <details class="destination" data-detail="certificate-dependencies">
        <summary>Compare ${c.rows.length} ${c.rows.length === 1 ? 'binding' : 'bindings'} across ${consumers.size} ${consumers.size === 1 ? 'consumer' : 'consumers'}
          ${older.size > 0 && html` · ${older.size} with older versions`}${missing.size > 0 && html` · ${missing.size} with missing evidence`}</summary>
        <p>${c.currentVersion ? `Current version ${c.currentVersion}.` : 'No current version.'} Intended shows the delivery plan. Older versions are flagged only in read-backs and live checks of visible bindings. Select a service to review its binding.</p>
        ${table(['Consumer and service', 'Intended', 'Configured', 'Live check'], rows, `Certificate dependencies for ${c.name}`)}
      </details>`, { actions: managesCertificate(c) && button('Review renewal options', { action: 'show-renewal', data: { id: c.id } }) });
  }

  // This is a checklist for the current sign-in, never a queue of writes.
  // Only an explicit confirmation can submit one existing redeploy job.
  const versionPlans = new WeakMap();
  const versionPlan = c => versionPlans.get(V.app?.session)?.get(c?.id);
  const mayChange = c => c && !c.source && !c.archived && !api.isSample() &&
    c.rows?.some(({ consumer }) => pieces.deliveryAccess('deploy', consumer.teamManaged).allowed);
  function targetsFor(c, version) {
    const groups = model.versionTargets(c, version, V.ui.clock.now());
    for (const group of groups.values()) {
      const access = pieces.deliveryAccess('deploy', group.consumer.teamManaged);
      if (!access.allowed) group.reason = access.reason;
    }
    return groups;
  }
  function services(group, versions) {
    return html`<ul class="plain spaced">${group.bindings.map(b => {
      const evidence = model.dependencyEvidence(b, V.ui.clock.now());
      const seen = new Set((b.endpoints || []).map(e => {
        const { problem, probe } = evidence.liveCheck(e);
        const v = V.ui.namedVersion(versions, probe?.servedFingerprint);
        return problem || (v ? `Served version ${v.number}` : 'Unknown served version');
      }));
      return html`<li class="break"><a href="${bindingHref(group.consumer, b)}">${destinationReview(b, group.consumer.manifest)}</a>
        ${bindingChip(b)}<small>${seen.size ? [...seen].join(' · ') : plannedCheck(b, group.consumer.manifest?.binding_kinds?.find(k => k.kind === b.kind))}</small></li>`;
    })}</ul>`;
  }
  const versionDiff = (from, to) => html`${from ? `Version ${from}` : 'Unknown'} → ${to.number}
    <small>${shortFp(to.fingerprint)}… · Valid until ${date(to.notAfter)}</small>`;
  function progressFor(c, plan) {
    return model.versionProgress(plan, targetsFor(c, plan.version), V.ui.clock.now());
  }

  const rollbackRows = (c, plan) => model.versionRollback(plan, targetsFor(c, plan.version), V.ui.clock.now());
  const nextRollback = rows => rows.find(r => !r.done && !r.skipped);
  const mayRollback = c => may('manage') && mayChange(c);
  function rollbackPanel(c, plan) {
    const rows = rollbackRows(c, plan);
    const next = nextRollback(rows);
    const count = rows.filter(r => r.done).length;
    const total = rows.filter(r => !r.skipped).length;
    return panel(`Undo the change to version ${plan.version.number}`, html`
      <p role="status" id="change-progress" tabindex="-1"><strong>${total ? `${count} of ${total} ${total === 1 ? 'consumer' : 'consumers'} restored and checked live.` : 'Review complete.'}</strong>
        ${plan.busy ? 'Checking the selected delivery…' : plan.error || (!next ? count ? 'All changed services passed their checks.' : 'No selections to restore.'
          : !mayRollback(c) ? 'An administrator must review the delivery.'
          : next.ready ? `Next, review ${next.group.consumer.name}.` : [next.group?.consumer.name, next.status].filter(Boolean).join(' · '))}</p>
      <p>Last delivery first. Each confirmation restores one consumer’s previous selections. Unchanged services are excluded. Closing this list leaves submitted jobs running.</p>
      ${table(['Consumer and changed services', 'Previous delivery', 'Result', 'Actions'], rows.map(r => {
        const { group, step, changed } = r;
        const job = step.rollback?.jobId || (step.receipt && group?.delivery?.id === step.receipt.deploymentId && group.delivery.rollbackJobId);
        return [
          group ? html`<strong>${group.consumer.name}</strong> ${environment(group.consumer.environment)}
            ${!!changed.length && services({ ...group, bindings: changed }, c.versions)}` : 'No longer visible',
          html`Version ${step.previousNumber}<small>${shortFp(step.previousFingerprint)}…</small>`,
          r.ready && r !== next ? 'Waiting for the previous result' : r.status,
          html`${r === next && r.ready && !plan.busy && mayRollback(c) && button(`Review rollback for ${group.consumer.name}…`, {
            action: 'rollback-version-step', data: { id: c.id, consumer: step.consumerId },
          })}
          ${job && html`<a href="#jobs/${encodeURIComponent(job)}">Rollback job</a>`}
          ${step.rollback && !step.rollback.jobId && linkButton('Check jobs', '#jobs')}
          ${step.receipt ? html`<small><a href="#deployments/${encodeURIComponent(step.receipt.deploymentId)}">Delivery details</a>
            · <a href="#jobs/${encodeURIComponent(step.receipt.jobId)}">Original job</a></small>` : linkButton('Check jobs', '#jobs')}`,
        ];
      }), 'Rollback in reverse delivery order')}
      <div class="actions">${button('Refresh results', { action: 'reload-view' })}
        ${!plan.busy && !plan.steps.some(s => s.rollback) && button('Back to version change', { action: 'review-version-rollback', data: { id: c.id } })}
        ${!plan.busy && button('Close list', { action: 'close-version-change', data: { id: c.id } })}</div>`);
  }

  function changePanel(c) {
    const plan = versionPlan(c);
    if (!plan) return '';
    if (plan.reversing) return rollbackPanel(c, plan);
    const progress = progressFor(c, plan);
    const next = progress.find(p => !p.done);
    const count = progress.filter(p => p.done).length;
    return panel(`Change to version ${plan.version.number}`, html`
      <p role="status" id="change-progress" tabindex="-1"><strong>${count} of ${progress.length} consumers verified.</strong>
        ${plan.busy ? 'Reviewing the selected consumer…' : plan.error || (!next ? 'All selected services passed their checks.'
          : next.ready ? 'Review and confirm one consumer at a time.' : 'Stopped here. Check the result before continuing.')}</p>
      ${table(['Consumer and services', 'Previous delivery → target', 'Result', 'Actions'], progress.map(p => {
        const { group, step, status } = p;
        const receipt = step.receipt;
        return [
          group ? html`<strong>${group.consumer.name}</strong> ${environment(group.consumer.environment)}${services(group, c.versions)}` : 'No longer visible',
          versionDiff(step.previousNumber, plan.version), status,
          html`${p === next && p.ready && !plan.busy && button(`Review ${group.consumer.name}…`, {
            action: 'change-version-step', data: { id: c.id, consumer: step.consumerId }, tone: 'primary',
          })}
          ${receipt && html`<a href="#jobs/${encodeURIComponent(receipt.jobId)}">View job</a>
            <small><a href="#deployments/${encodeURIComponent(receipt.deploymentId)}">${may('manage') && !model.isActive(group?.delivery) &&
              group?.delivery?.id === receipt.deploymentId && group.delivery.state !== 'rolled_back' ? 'Review delivery and rollback' : 'Delivery details'}</a></small>`}
          ${step.attempted && !receipt && linkButton('Check jobs', '#jobs')}`,
        ];
      }), 'Version change by consumer')}
      <p class="hint">An administrator can review previous selections in reverse delivery order. Each rollback needs its own confirmation. Closing this list leaves submitted jobs running.</p>
      <div class="actions">${button('Refresh results', { action: 'reload-view' })}
        ${!plan.busy && mayRollback(c) && plan.steps.some(s => s.receipt) && button('Review rollback order', { action: 'review-version-rollback', data: { id: c.id } })}
        ${!plan.busy && button('Close list', { action: 'close-version-change', data: { id: c.id } })}</div>`);
  }

  function updateChangePanel(c) {
    const host = $('#version-change');
    if (!host || current() !== c) return;
    put(host, changePanel(c));
    ($('#change-progress', host) || $('[data-action="plan-version-change"]'))?.focus();
  }

  V.actions.register('plan-version-change', el => {
    const c = current();
    if (c?.id !== el.dataset.id || !mayChange(c) || versionPlan(c)) return;
    const versions = c.versions.filter(v => !v.importRestriction && Date.parse(v.notAfter) > V.ui.clock.now() &&
      !(Date.parse(v.notBefore) > V.ui.clock.now()));
    const root = V.ui.openEditor(`Change version of ${c.name}`, {
      wide: true, owner: null, description: 'Choose a stored version. Each consumer includes every binding of this certificate. Nothing is ordered or delivered when you create the list.',
    });
    const host = $('#form-host', root);
    if (!versions.length) {
      put(host, html`<p role="status">No valid, unrestricted version is available. Review Versions on the certificate.</p>
        <div class="dialog-footer"><button type="button" id="change-cancel">Close</button></div>`);
      $('#change-cancel', host).onclick = closeModal;
      return V.ui.focusEditor(root);
    }
    put(host, html`<label>Target version<select id="change-version">${versions.map(v =>
      html`<option value="${v.id}">Version ${v.number} · ${shortFp(v.fingerprint)}… · Valid until ${date(v.notAfter)}</option>`)}</select></label>
      <p>Each delivery must pass all live checks before the next consumer. A read-back alone stops the list.</p>
      <div id="change-targets"></div><p role="status" id="change-count"></p>
      <div class="dialog-footer"><button type="button" id="change-cancel">Cancel</button>
        <button type="button" class="primary" id="change-review" disabled>Review selection</button></div>`);
    const select = $('#change-version', host);
    const review = $('#change-review', host);
    function drawTargets() {
      const version = versions.find(v => v.id === select.value);
      if (!version) return;
      const groups = targetsFor(c, version);
      const list = $('#change-targets', host);
      put(list, table(['Consumer', 'Services', 'Last delivery → target'], [...groups.values()].map(group => [
        html`<div class="radio-choices"><label class="check"><input type="checkbox" value="${group.consumer.id}" ${group.reason && html`disabled`}>
          <span class="break">${group.consumer.name} ${environment(group.consumer.environment)}</span></label></div>
          ${group.reason && html`<small>${group.reason}</small>`}`,
        services(group, c.versions), versionDiff(group.delivery?.versionNumber, version),
      ]), 'Consumers and all affected services'));
      const selected = () => [...list.querySelectorAll('input:checked')].map(input => groups.get(input.value)).filter(g => g && !g.reason);
      list.onchange = () => {
        const picked = selected();
        review.disabled = !picked.length;
        const n = picked.reduce((sum, g) => sum + g.bindings.length, 0);
        $('#change-count', host).textContent = `${picked.length} ${picked.length === 1 ? 'consumer' : 'consumers'} selected · ${n} ${n === 1 ? 'binding' : 'bindings'}`;
      };
      list.onchange();
      review.onclick = () => {
        const picked = selected();
        if (!picked.length || current() !== c || versionPlan(c)) return;
        // A service without a probe can never unlock a subsequent delivery.
        const readOnly = g => g.bindings.some(b => model.noLiveCheck(b));
        const steps = picked.sort((a, b) => Number(readOnly(a)) - Number(readOnly(b))).map(g => ({ consumerId: g.consumer.id, tokens: g.tokens,
          previousId: g.delivery.id, previousNumber: g.delivery.versionNumber, previousFingerprint: g.delivery.versionFingerprint }));
        if (!versionPlans.has(V.app.session)) versionPlans.set(V.app.session, new Map());
        versionPlans.get(V.app.session).set(c.id, { certificateId: c.id, version, steps });
        closeModal();
        updateChangePanel(c);
        refresh();
      };
    }
    select.onchange = drawTargets;
    $('#change-cancel', host).onclick = closeModal;
    drawTargets();
    select.focus();
  });

  V.actions.register('close-version-change', el => {
    const c = current();
    if (c?.id !== el.dataset.id || versionPlan(c)?.busy) return;
    versionPlans.get(V.app.session)?.delete(c.id);
    updateChangePanel(c);
    refresh();
  });

  V.actions.register('change-version-step', async el => {
    const c = current();
    if (c?.id !== el.dataset.id || !mayChange(c)) return;
    const plan = versionPlan(c);
    if (!plan || plan.busy || plan.reversing) return;
    const next = progressFor(c, plan).find(p => !p.done);
    if (!next?.ready || next.step.consumerId !== el.dataset.consumer) return;
    plan.busy = true;
    plan.error = '';
    updateChangePanel(c);
    try {
      // Read all selected destinations again before opening the approval.
      const fresh = await views.certificate.load({ id: c.id });
      if (current()?.id !== c.id || versionPlan(c) !== plan || !mayChange(fresh)) return;
      const row = progressFor(fresh, plan).find(p => !p.done);
      if (!row?.ready || row.step !== next.step) {
        plan.error = 'The selection or a previous result changed. Review the list again.';
        return;
      }
      const { group, step } = row;
      const receipt = await confirmRedeploy(group.consumer, group.bindings[0], { plan, step });
      if (step.attempted && !step.refused && receipt?.created === true && typeof receipt.deploymentId === 'string' && receipt.deploymentId.trim() &&
          typeof receipt.jobId === 'string' && receipt.jobId.trim() && receipt.deploymentId !== step.previousId) {
        step.receipt = { deploymentId: receipt.deploymentId, jobId: receipt.jobId };
      }
    } catch {
      plan.error = 'Could not confirm the current state. Refresh results and check Jobs.';
    } finally {
      plan.busy = false;
      if (current()?.id === c.id && versionPlan(c) === plan) {
        updateChangePanel(current());
        await refresh();
      }
    }
  });

  V.actions.register('review-version-rollback', el => {
    const c = current();
    const plan = versionPlan(c);
    if (c?.id !== el.dataset.id || !mayRollback(c) || !plan || plan.busy ||
        !plan.steps.some(s => s.receipt) || plan.steps.some(s => s.rollback)) return;
    plan.reversing = !plan.reversing;
    plan.error = '';
    updateChangePanel(c);
  });

  V.actions.register('rollback-version-step', async el => {
    const c = current();
    const plan = versionPlan(c);
    if (c?.id !== el.dataset.id || !mayRollback(c) || !plan?.reversing || plan.busy) return;
    const next = nextRollback(rollbackRows(c, plan));
    if (!next?.ready || next.step.consumerId !== el.dataset.consumer) return;
    const { step } = next;
    plan.busy = true;
    plan.error = '';
    updateChangePanel(c);
    try {
      const [fresh, d] = await Promise.all([views.certificate.load({ id: c.id }), load('deployment', { id: step.receipt.deploymentId })]);
      if (versionPlan(current()) !== plan || !mayRollback(current())) return;
      const row = fresh.id === c.id && mayRollback(fresh) && nextRollback(rollbackRows(fresh, plan));
      const same = x => x?.ready && x.step === step && x.group.delivery.updatedAt === d.updatedAt &&
        x.group.delivery.objectName === d.objectName && x.group.delivery.state === d.state &&
        JSON.stringify(x.group.delivery.bindings) === JSON.stringify(d.bindings);
      if (!same(next) || !same(row) || d.id !== step.receipt.deploymentId || d.jobId !== step.receipt.jobId ||
          d.versionId !== plan.version.id || d.versionNumber !== plan.version.number || d.versionFingerprint !== plan.version.fingerprint ||
          d.certificateId !== c.id || d.consumerId !== step.consumerId || d.mode !== 'deploy' || d.retired || d.consumerRemoved ||
          d.rollbackJobId || d.rollbackEndpoints?.length || model.superseded(d) ||
          d.actions?.rollback?.allowed !== true || d.actions?.checkUpload?.allowed !== false) {
        plan.error = 'Rollback unavailable or delivery changed. Refresh results and review delivery details.';
        return;
      }
      const restoreBindings = row.changed.map(b => b.id).sort();
      const named = [`deployment:${d.id}`, ...restoreBindings.map(id => `binding:${id}`)].sort();
      const review = { jobId: d.jobId, versionId: d.versionId, updatedAt: d.updatedAt, bindings: step.tokens, restoreBindings };
      let checked = false;
      const guard = () => {
        if (step.rollback || !plan.busy || !plan.reversing || versionPlan(current()) !== plan ||
            !mayRollback(current()) || !same(nextRollback(rollbackRows(current(), plan))))
          throw new api.ApiError('Close this review and check Jobs before continuing.', { status: 409 });
      };
      const receipt = await confirmDeliveryRollback(d, {
        noDefault: true, after: undefined, done: '', detailsRequired: true,
        details: (_, need) => {
          checked = false;
          guard();
          if (need?.action !== 'rollback' || !Array.isArray(need.places) || !Array.isArray(need.named) ||
              JSON.stringify(need.named.map(ref => `${ref.type}:${ref.id}`).sort()) !== JSON.stringify(named) ||
              JSON.stringify(need.places.map(p => p.bindingId).sort()) !== JSON.stringify(restoreBindings) ||
              need.places.some(p => p.current !== d.objectName || p.restores !== model.placeOf(d, p.bindingId)?.replaces))
            throw new api.ApiError('The selections changed. Close this review and refresh results.', { status: 409 });
          checked = true;
          return ''; // Keep the approval dialog's server-provided list of previous selections.
        },
        request: () => {
          guard();
          if (!checked) throw new api.ApiError('Review the previous selections first.', { status: 409 });
          step.rollback = { restoreBindings, updatedAt: d.updatedAt };
          return ['rollbackDeployment', { params: { id: d.id }, body: review }];
        },
        recover: error => {
          if (step.rollback && [400, 403, 404, 409, 413, 429].includes(error.status)) step.rollback.refused = true;
          return { message: 'Close this review and check the delivery and Jobs before continuing.' };
        },
      });
      if (step.rollback && receipt?.created === true && receipt.deploymentId === d.id &&
          typeof receipt.jobId === 'string' && receipt.jobId.trim() && receipt.jobId !== d.jobId)
        step.rollback.jobId = receipt.jobId;
    } catch {
      plan.error = 'Could not confirm rollback. Refresh results and check Jobs.';
    } finally {
      plan.busy = false;
      if (versionPlan(current()) === plan) {
        updateChangePanel(current());
        await refresh();
      }
    }
  });

  function destinationPanel(c, primary = {}) {
    const groups = new Map();
    for (const row of c.rows) {
      const id = row.consumer.id;
      if (!groups.has(id)) groups.set(id, []);
      groups.get(id).push(row);
    }
    const currentLeaf = ({ binding: b }) => model.bindingVerified(b) && b.deployment.versionNumber === c.currentVersion;
    const kindOf = (row) => row.consumer.manifest?.binding_kinds?.find((k) => k.kind === row.binding.kind);
    const readBack = (row) => model.noLiveCheck(row.binding, kindOf(row));
    // A store binding is never verified; it is settled once the current version is installed and read back.
    const installed = (row) => readBack(row) && model.storeInstalled(row.binding) && !row.binding.unresolvedImport &&
      model.bindingDelivery(row.binding)?.versionNumber === c.currentVersion;
    const healthy = (row) => installed(row) || (!readBack(row) && currentLeaf(row) && !row.binding.unresolvedImport &&
      row.binding.endpoints.every((e) => e.nameMatch === true && e.chainResult === 'trusted'));
    const summaryOf = (rows) => {
      const live = rows.filter((row) => !readBack(row));
      const store = rows.filter(row => model.isStore(kindOf(row) || { kind: row.binding.kind }));
      const selections = rows.filter(row => readBack(row) && !model.isStore(kindOf(row) || { kind: row.binding.kind }));
      const parts = [];
      if (live.length) parts.push(`${live.filter(currentLeaf).length} of ${live.length} verified on the current version by fingerprint`);
      if (selections.length) parts.push(`${selections.filter(installed).length} of ${selections.length} bound on the current version · read-back only`);
      if (store.length) {
        // Each store binding is counted where it is: installed with the current version, being
        // delivered, still holding an older version, or never delivered.
        const done = store.filter(installed).length;
        const delivering = store.filter((row) => !installed(row) && model.isActive(model.bindingDelivery(row.binding))).length;
        const older = store.filter((row) => !installed(row) && !model.isActive(model.bindingDelivery(row.binding)) && model.storeInstalled(row.binding)).length;
        const waiting = store.length - done - delivering - older;
        const noun = store.length === 1 ? 'store binding' : 'store bindings';
        parts.push(done === store.length ? `${store.length} ${noun} · installed (read-back only, no live check)`
          : `${store.length} ${noun} · ${[done && `${done} installed (read-back only)`, delivering && `${delivering} delivering`,
            older && `${older} on an older version`, waiting && `${waiting} not delivered yet`].filter(Boolean).join(', ')}`);
      }
      return parts.join(' · ');
    };

    const sections = [...groups.values()].sort((a, b) => Number(a.every(healthy)) - Number(b.every(healthy)));
    return panel('Where it is delivered', sections.length ? sections.map((rows) => {
      const { consumer } = rows[0];
      const hold = model.deliveryHold(consumer);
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
            html`${bindingChip(b)}${!healthy({ binding: b, consumer }) && next.kind !== 'none' && next.note && !next.note.startsWith(b.label + ' · ') && html`<small>${next.note}</small>`}
              ${d && !healthy({ binding: b, consumer }) && html`<small>${deliveryLinks(d)}</small>`}`,
            next.kind === 'setup' ? (primary.kind === 'setup' && primary.row?.binding === b ? '' : V.firstSetup.control(consumer, b, false)) :
            html`${checkButton(consumer, b)}${c.reissueDelivery && c.currentVersion && d?.versionNumber !== c.currentVersion &&
              firstPending?.binding.id === b.id &&
              button('Deliver…', { action: 'deliver', data: { consumer: consumer.id, binding: b.id, version: c.currentVersion }, allowed: may('deploy') && !hold,
                reason: hold ? `Allow delivery on ${hold.host.hostname} first.` : roleReason('deploy') })}`,
          ];
        }), `Bindings on ${consumer.name}`);
      return html`<details class="destination" data-detail="destination-${consumer.id}" ${review.length || groups.size === 1 ? 'open' : ''}>
        <summary><strong>${consumer.name}</strong> · ${summaryOf(rows)}
          ${consumer.paused && chip('warning', 'Delivery paused')}
          ${hold?.mode === 'inspect' && chip('warning', 'Inspect only')}
          ${review.length > 0 && chip('warning', `${review.length} to review`)}</summary>
        <p><a href="#consumers/${consumer.id}">Open consumer</a>${consumer.worker && html` · Host <a href="${hostHref(consumer.worker)}">${consumer.worker.hostname}</a>`}</p>
        ${consumer.deliveryWindow && html`<p class="hint">Automatic delivery · ${windowState(consumer.deliveryWindow)}</p>`}
        ${hold && !(primary.kind === 'allow-delivery' && primary.host?.id === hold.host.id) && inspectOnlyNotice(consumer, hold, { id: '', checkFirst: rows.some(r => r.next.kind === 'setup') })}
        ${review.length ? renderRows(review) : renderRows(passing)}
        ${review.length > 0 && passing.length > 0 && html`<details class="destination" data-detail="verified-${consumer.id}">
          <summary>Show ${passing.length} verified ${passing.length === 1 ? 'binding' : 'bindings'}</summary>${renderRows(passing)}</details>`}
        ${repeat && !hold && html`<div class="actions">${button('Redeploy a version…', { action: 'redeploy', data: { consumer: consumer.id, binding: repeat.id } })}</div>`}
      </details>`;
    }) : empty('No delivery destinations', may('manage') || c.teamManaged
      ? 'Choose the consumer that will use this certificate, then add a binding for the service.'
      : 'A binding connects this certificate to a service. Ask the owner to set one up.',
    may('manage') ? linkButton('Choose a consumer', `#consumers?certificate=${encodeURIComponent(c.id)}`)
      : c.teamManaged && linkButton('Open team consumers', '#consumers')), {
      count: groups.size,
      actions: groups.size > 0 && html`${mayChange(c) && !versionPlan(c) && c.versions.length > 1 &&
        button('Change version…', { action: 'plan-version-change', data: { id: c.id } })}
        ${may('manage') && linkButton('Add a destination', `#consumers?certificate=${encodeURIComponent(c.id)}`)}`,
    });
  }

  const acmeReasons = { 0: 'Unspecified', 1: 'Key compromise', 3: 'Affiliation changed', 4: 'Superseded', 5: 'Cessation of operation' };
  const acmeOutcomes = {
    revoked: 'Revoked by the CA',
    unknown: 'Revocation unconfirmed. Check with the CA before taking further action.',
    rejected: 'The CA rejected revocation. Contact the CA to complete it.',
    not_sent: 'Revocation was not sent. Contact the CA to complete it.',
  };

  function acmeVersionAction(v) {
    const r = v.acmeRevocation;
    if (r) return html`${chip(r.state === 'revoked' ? 'error' : 'warning', 'Delivery blocked')}
      <small>${acmeOutcomes[r.state]} ${acmeReasons[r.reasonCode]} · ${when(r.requestedAt)}</small>`;
    if (!v.ownedAcme || !may('manage') || Date.parse(v.notAfter) <= V.ui.clock.now()) return '';
    return html`<details><summary>Revoke…<span class="visually-hidden"> version ${v.number}</span></summary>
      <div class="field"><label for="acme-reason-${v.number}">Reason for version ${v.number}</label>
      <select id="acme-reason-${v.number}">${Object.entries(acmeReasons).map(([code, label]) => html`<option value="${code}">${label}</option>`)}</select></div>
      ${button('Review revocation…', { action: 'revoke-acme-version', data: { id: v.id } })}</details>`;
  }

  // VERNIMP cannot revoke at an AD CS CA. An administrator records it, so that the device cannot renew.
  function adcsVersionAction(v) {
    if (v.adcsDevice.revoked) return chip('error', 'Revoked');
    if (!may('manage') || Date.parse(v.notAfter) <= V.ui.clock.now()) return '';
    return button('Mark as revoked…', { action: 'record-version-revocation', data: { id: v.id } });
  }

  V.actions.register('revoke-acme-version', (el) => {
    const c = current();
    const v = c.versions.find((item) => item.id === el.dataset.id);
    if (!v?.ownedAcme || v.acmeRevocation || !may('manage') || Date.parse(v.notAfter) <= V.ui.clock.now()) return;
    const reasonCode = Number($('#acme-reason-' + v.number).value);
    const targets = [...new Set(c.rows.map(({ consumer }) => consumer.name))];
    // A version stays with the CA that issued it when the certificate moves to another one.
    const caId = v.caProfileId || c.caProfileId;
    const caName = v.caProfile || c.caProfile;
    return V.approvals.perform({
      heading: 'Revoke version ' + v.number + ' of ' + c.name + '?',
      body: html`<p>Ask ${caName} to permanently revoke this version for “${acmeReasons[reasonCode]}”. Clients may reject it immediately.</p>
        <p>Serial <code class="break">${v.serial}</code><br>SHA-256 ${fingerprint(v.fingerprint)}</p>
        <p>Delivery of this leaf stops even if the request fails. Work already in progress may finish. Installed copies stay in place. Replace them separately and check the endpoints.</p>
        ${V.model.deviceRevocation(c)}
        ${targets.length > 0 && html`<p>Check these bound systems for this version.</p><ul>${targets.map((name) => html`<li class="break">${name}</li>`)}</ul>`}
        <p>No replacement is ordered. ${c.paused || c.archived ? 'Renewal stays paused.' : 'The renewal schedule stays unchanged.'}</p>`,
      question: { action: 'acme_revoke_version', certificateId: c.id, versionId: v.id, caProfileId: caId, reasonCode },
      subjects: [{ type: 'certificate', id: c.id, name: c.name, environment: c.environment },
        { type: 'ca_profile', id: caId, name: caName },
        { type: 'version', id: v.id, name: 'Version ' + v.number },
        { type: 'revocation_reason', id: String(reasonCode), name: acmeReasons[reasonCode] }],
      confirmObject: { type: 'certificate', id: c.id }, typedTarget: c.name,
      confirm: 'Revoke version', tone: 'danger', acknowledge: 'I understand that revocation is permanent.',
      request: () => ['revokeACMEVersion', { params: { id: c.id, versionId: v.id },
        body: { caProfileId: caId, fingerprint: v.fingerprint, reasonCode } }],
      after(result) {
        toast(acmeOutcomes[result.state] || acmeOutcomes.unknown);
        return V.app.reload();
      },
    });
  });

  const versionMatch = (v, route) => v.id === route.version && html`<small data-match>Match</small>`;

  /** The VERNIMP CAs that issued older versions before the certificate moved to another CA, with their revocations. */
  async function priorIssuers(c) {
    const ids = new Set(c.versions?.map((v) => v.caProfileId).filter(Boolean));
    if (!ids.size || V.ui.role() === 'scoped') return { priorCAs: [], revocations: [] };
    const priorCAs = (await load('caProfiles')).caProfiles.filter((p) => p.source === 'vernimp' && ids.has(p.id));
    const lists = await Promise.all(priorCAs.map((p) => load('issuingRevocations', { id: p.id })));
    return { priorCAs, revocations: lists.flatMap((l) => l.revocations) };
  }
  const revocationColumn = (c) => !!c.issuingCa || c.priorCAs?.length > 0 || c.versions.some((v) => v.ownedAcme || v.acmeRevocation || v.adcsDevice?.revoked || (v.adcsDevice && may('manage')));
  const revocationCell = (c, v) => (v.adcsDevice ? adcsVersionAction(v) : model.versionIssuer(c, v) ? V.issuingCA.versionAction(c, v) : acmeVersionAction(v));
  const priorIssuer = (v) => v.caProfile && html`<small class="break">Issued by ${v.caProfile}</small>`;

  /** An archived certificate with what its versions can still be revoked with. Pass the certificate when it is at hand. */
  async function archivedCertificate(id, known) {
    const c = known?.id === id && known.versions ? known : await load('certificate', { id });
    if (c.issuingCa || c.priorCAs || V.ui.role() === 'scoped' || !c.versions.length) return c;
    const prior = await priorIssuers(c);
    const { caProfiles } = await load('caProfiles');
    const issuingCa = caProfiles.find(p => p.source === 'vernimp' && (c.caProfileId ? p.id === c.caProfileId : p.name === c.caProfile));
    if (!issuingCa) return { ...c, ...prior };
    const { revocations } = await load('issuingRevocations', { id: issuingCa.id });
    const restore = may('manage') && !V.ui.inTenant() ? await load('backupStatus') : null;
    return { ...c, issuingCa, priorCAs: prior.priorCAs, revocations: [...revocations, ...prior.revocations], restoreRevocation: !!restore?.revocationReconciliationRequired };
  }
  V.revocableCertificate = archivedCertificate;

  views.certificate = {
    renewalTiming,
    section: 'certificates',
    parent: ['certificates', 'Certificates'],
    title: (c) => c.name,
    async load({ id }) {
      if (V.ui.tenantDirectoryReadOnly?.()) return load('certificate', { id });
      const [c, approvals, { teams }] = await Promise.all([
        load('certificateWithDestinations', { id }), load('approvals'),
        V.teamAccess(),
        may('manage') ? V.approvals.loadPeople() : null,
      ]);
      const teamManaged = V.teamCanManage(teams, c.ownerTeamId);
      if (c.archived) return { ...await archivedCertificate(id, c), rows: [], teamManaged };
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
        const restore = may('manage') && !V.ui.inTenant() ? await load('backupStatus') : null;
        return { issuingCa, revocations, restoreRevocation: !!restore?.revocationReconciliationRequired };
      };
      const details = c.destinations;
      const [issuerInfo, prior, { adapters }, profiles, issueJob] = await Promise.all([
        issuer(), priorIssuers(c), load('adapters'), details.length && V.ui.role() !== 'scoped' ? load('connectionProfiles') : null,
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
        for (const b of consumer.bindings) if (b.certificateId === id) {
          const next = model.nextStep(b, V.firstSetup?.supported(consumer, b) ? consumer : null);
          rows.push({ consumer, binding: b, next: next.kind === 'probe' ? model.nextStep(b) : next });
        }
      }
      return { ...c, rows, teamManaged, issueJob, approvals: approvals.approvals, ...issuerInfo,
        priorCAs: prior.priorCAs, revocations: issuerInfo.revocations || prior.revocations.length ? [...(issuerInfo.revocations || []), ...prior.revocations] : undefined };
    },
    busy: (c) => !V.ui.tenantDirectoryReadOnly?.() && (c.rows.some((r) => model.isActive(r.binding.deployment)) || orderActive(c.issueJob)),
    render(c, route = {}) {
      if (V.ui.tenantDirectoryReadOnly?.()) return html`${title(c.name, c.names.join(', '))}
        ${panel('Certificate details', facts([
          ['Access', 'Read only'], ['Status', c.deleted ? 'Deleted permanently' : c.archived ? 'Archived' : V.ui.certificateStatus(c)],
          ['CA profile', c.caProfile], ['Environment', environment(c.environment)],
          ['Renewal', c.archived ? 'Stopped' : V.ui.certificateSchedule(c)], ['Bindings', c.totalBindings],
        ]))}
        ${panel('Versions', c.versions.length ? table(['Version', 'Issued', 'Valid until', 'SHA-256 fingerprint'],
          c.versions.map(v => [v.number, when(v.issuedAt), date(v.notAfter), fingerprint(v.fingerprint)]),
          'Versions of this certificate') : 'No versions issued.')}`;
      const showRevocation = revocationColumn(c);
      const withdrawal = c.versions.find((v) => v.number === c.currentVersion)?.acmeRevocation;
      if (c.archived) return html`${title(c.name, c.names.join(', '), c.deleted ? '' : html`${certificateRenameAction(c)}${archiveAction(c)}`)}
        <p class="notice">${c.deleted ? 'Deleted permanently · VERNIMP no longer holds its private keys, and the name is free again. Only this history is left. Deleting did not revoke issued copies.'
          : 'Archived · Renewal and delivery are paused. Previously issued certificates have not been revoked by archiving.'}</p>
        ${panel('Versions', c.versions.length ? table(['Version', 'Issued', 'Valid until', 'SHA-256 fingerprint', ...(showRevocation ? ['Revocation'] : [])],
          c.versions.map(v => [html`${v.number}${priorIssuer(v)}${versionMatch(v, route)}`, when(v.issuedAt), date(v.notAfter), fingerprint(v.fingerprint),
            ...(showRevocation ? [revocationCell(c, v)] : [])]), c.deleted ? 'Deleted versions' : 'Archived versions') : 'No versions issued.')}`;
      if (route.remove && !c.source && managesInventory()) return removalReview(c);
      const recovery = c.issueJob ? model.issueRecovery(c.issueJob, c.adcsRequest) : c.adcsRequest?.canRecover ? 'adcs_recover' : '';
      const primary = certificatePrimary(c, c.rows, c.issueJob, recovery);
      const manual = manualSigning(c);
      const act = ['none', 'wait', 'review'].includes(primary.kind) ? ''
        : primary.kind === 'setup' ? V.firstSetup.control(primary.row.consumer, primary.row.binding)
        : primary.kind === 'allow-delivery' ? allowDeliveryAction(primary.host, primary.host.mode === 'inspect')
        : primary.kind === 'renew-once' ? V.approvals.renewalButton(c, c.issueJob) : primary.kind === 'issue' ? button(primary.label, { action: 'issue', data: { id: c.id }, tone: 'primary', allowed: primary.allowed, reason: primary.reason })
        : primary.kind === 'retry-job' ? button(primary.label, { action: 'retry-job', data: { job: primary.job.id, kind: primary.job.kind, label: `Order for ${c.name}` }, tone: 'primary', allowed: primary.allowed, reason: primary.reason })
        : button(primary.label, { action: primary.kind, data: { consumer: primary.row.consumer.id, binding: primary.row.binding.id, deployment: model.bindingDelivery(primary.row.binding)?.id || '', version: primary.row.next.version || '' }, tone: 'primary', allowed: primary.allowed, reason: primary.reason });
      const canDownloadBundle = !c.source && may('manage');
      return html`${title(c.name, c.names.join(', '), html`${act}${certificateRenameAction(c)}${V.replacements?.namesAction(c)}${archiveAction(c, true)}`)}
        ${c.revisionLinks?.map((link) => html`<p class="break">${link.original ? 'Original certificate' : 'Revision'} · <a href="#certificates/${encodeURIComponent(link.id)}">${link.name}</a>${link.archived && ' (archived)'}</p>`)}
        ${c.source && managesInventory() && html`<p class="muted">${c.source === 'acme_server'
          ? 'An ACME client enrolled this certificate. Client enrollments cannot be archived here.' : enrolled(c)
          ? `A device enrolled this certificate through ${c.source.toUpperCase()}. Device enrollments cannot be archived here.`
          : 'This certificate was signed from an external CSR. It cannot be archived here.'}</p>`}
        ${withdrawal ? html`<p class="notice" role="status"><strong>Delivery blocked for version ${c.currentVersion}.</strong>
          ${acmeOutcomes[withdrawal.state]} Check installed copies and arrange replacement separately. Renewal settings are unchanged.</p>`
          : c.versions.some((v) => v.number === c.currentVersion && (v.adcsDevice?.revoked || c.revocations?.some((r) => r.versionId === v.id)))
          ? html`<p class="notice" role="status"><strong>The newest version is revoked.</strong>
            ${c.source ? renewalTiming(c) : manual ? 'Review the manual CSR for its replacement.' : orderActive(c.issueJob) || model.isParked(c.issueJob) ? 'Review the latest order.' : 'Use Reissue to order its replacement.'} Check the endpoints that still serve it.</p>`
          : nextAction(primary)}
        ${facts([
          ['Environment', environment(c.environment), c.environment === 'production' && 'Each order or delivery needs a named approval.'],
          ['Current version', c.currentVersion || 'None yet', c.issueJob?.state === 'succeeded' && html`<a href="#jobs/${c.issueJob.id}">Latest order</a>`],
          ['Status', V.ui.certificateStatus(c), c.notAfter ? html`${c.state === 'expired' ? 'Expired' : 'Expires'} ${when(c.notAfter)}` : ''],
          [manual ? 'CSR preparation' : 'Renewal starts', V.ui.certificateSchedule(c),
            html`${(c.paused || c.source || manual || c.renewalProblem || c.renewalOverrideDoesNotFit) && renewalTiming(c)}
              ${managesCertificate(c) && html`<span class="actions">${button('Renewal options', { tone: 'link', action: 'show-renewal', data: { id: c.id } })}</span>`}`],
        ])}
        ${c.adcsRequest && adcsRequestPanel(c.issueJob && c.adcsRequest.jobId !== c.issueJob.id ? { ...c.adcsRequest, canRecover: false, closeCase: '' } : c.adcsRequest)}
        ${c.issueJob && c.issueJob.state !== 'succeeded' && panel('Latest order', html`<dl class="definition">
            <div><dt>State</dt><dd>${c.issueJob.approvalQuestion ? chip('warning', 'Waiting for approval') : chip(model.isParked(c.issueJob) ? 'error' : 'info', c.issueJob.state.replace('_', ' '))}</dd></div>
            <div><dt>Started</dt><dd>${when(c.issueJob.createdAt, { utc: true })}</dd></div>
            ${c.issueJob.error && !c.issueJob.cause && html`<div><dt>Cause</dt><dd>${c.issueJob.error}</dd></div>`}
            ${c.issueJob.state === 'queued' && c.issueJob.nextRunAt && html`<div><dt>Next attempt</dt><dd>${when(c.issueJob.nextRunAt, { utc: true })}</dd></div>`}
            <div><dt>Details</dt><dd><a href="#jobs/${c.issueJob.id}">Open the job and its steps</a></dd></div>
          </dl>${c.issueJob.cause && V.causes.block(c.issueJob.cause, { text: c.issueJob.error, step: !recovery || !!V.causes.profileStep(c.issueJob.cause), queued: c.issueJob.state === 'queued', tone: model.PARKED.includes(c.issueJob.state) ? 'error' : 'warning', key: c.issueJob.id, certificateHref: `#certificates/${c.id}`, here: `#certificates/${c.id}` })}`)}
        ${c.manual && may('manage') && route.consoleName && html`<p class="next-step">${c.manual.pending
          ? `Upload the signed certificate to continue setting up HTTPS for ${route.consoleName}.`
          : linkButton('Review console HTTPS', V.consoleTLS.choose(route.consoleName, c.id, route.consumer))}</p>`}
        ${c.manual && may('manage') && !route.consoleName && route.consumer && html`<p class="next-step">${c.manual.pending ? 'Return the signed certificate to continue setting up your service.' : ''} ${linkButton('Return to binding review', views['certificate-new'].destination(c, route))}</p>`}
        ${!c.source && (manual ? V.monitor.manualPanel(c) : V.approvals.certificatePanel(c, c.approvals, c.rows))}
        ${!c.source && html`<div id="version-change">${changePanel(c)}</div>`}
        ${!c.source && destinationPanel(c, primary)}
        ${!c.source && dependencyPanel(c)}
        ${!c.source && c.reissueDelivery && (c.rows.some(({ binding }) => model.bindingDelivery(binding)?.versionNumber !== c.currentVersion) || (c.reissueDelivery === 'scope_changed' && !c.rows.length)) && html`<p class="notice" role="status">${c.reissueDelivery === 'scope_changed'
          ? `Delivery is waiting because the bindings changed after reissue was approved. ${c.rows.length ? 'Review the current bindings and approve delivery of the new version.' : 'Add a binding before approving delivery of the new version.'}`
          : 'This version was reissued for delivery later. Choose Deliver when you are ready.'}</p>`}
        ${panel('Versions', c.versions.length
          ? table([fit('Version'), fit('Issued'), fit('Valid until'), 'SHA-256 fingerprint', ...(showRevocation ? [fit('Revocation')] : []), ...(canDownloadBundle ? ['Download'] : [])],
              c.versions.map((v) => [
                html`<strong>${v.number}</strong>${v.number === c.currentVersion && html`<small>Newest</small>`}${priorIssuer(v)}${versionMatch(v, route)}
                  ${v.importRestriction && html`<small>${chip('warning', v.importRestriction === 'expired' ? 'Imported expired' : 'Key below policy')}
                    ${v.importBindingId ? 'Original binding only.' : 'Renew before delivery.'}</small>`}`,
                when(v.issuedAt, { utc: true }),
                html`${date(v.notAfter)}${Date.parse(v.notAfter) <= V.ui.clock.now() && html`<small>Expired</small>`}`,
                html`${fingerprint(v.fingerprint)}${V.monitor.versionTrust(c, v)}`,
                ...(showRevocation ? [revocationCell(c, v)] : []),
                ...(canDownloadBundle ? [v.acmeRevocation ? 'Delivery blocked' : button('Delivery bundle…', { action: 'certificate-bundle', data: { id: c.id, version: v.id } })] : []),
              ]), `Versions of ${c.name}`)
          : empty('No version yet', 'The first version appears once the CA has issued the certificate.'), { count: c.versions.length })}
        <details class="destination"><summary>Names, issuer and renewal settings</summary>
        ${panel('Names and issuance', html`<dl class="definition">
          <div><dt>Names</dt><dd><ul class="plain">${c.names.map((n) => html`<li><code>${n}</code></li>`)}</ul></dd></div>
          <div><dt>CA profile</dt><dd>${c.issuingCa ? html`<a href="${V.issuingCA.href(c.issuingCa.id)}">${c.caProfile}</a>` : c.caProfile}</dd></div>
          ${V.templates.certificateTemplateDetail(c)}
          ${c.source === 'acme_server' && html`<div><dt>Source</dt><dd><a href="#settings/acme/${c.acmeProfileId}">ACME server</a><small>Account ${c.acmeAccountId}</small></dd></div>`}
          ${enrolled(c) && html`<div><dt>Source</dt><dd><a href="#settings/scep/${c.scepProfileId}">${c.source.toUpperCase()} profile</a></dd></div>`}
          ${c.source === 'csr' && html`<div><dt>Source</dt><dd><a href="#certificates/sign-csr/${c.id}">CSR request and downloads</a></dd></div>`}
          ${!c.issuingCa && !manual && !c.adcsProfile && !c.acmePreauthorizedOnly && html`<div><dt>DNS providers</dt><dd><ul class="plain">${c.dnsProfiles.map((p) => html`<li>${p.name}</li>`)}</ul></dd></div>`}
          <div><dt>Key</dt><dd>${c.keyPolicy}</dd></div>
          <div><dt>Renewal</dt><dd>${c.source || c.paused ? renewalTiming(c)
            : c.renewalSource === 'held' ? 'Automatic orders are on hold. An administrator can use Renewal options → Reissue after repairing this account. A new account requires a new CA profile, certificate and binding review.'
            : manual ? 'Sign each renewal CSR with your CA and upload the signed certificate.'
            : html`${!c.renewalProblem && !c.renewalOverrideDoesNotFit && renewalTiming(c)} Repeated failures pause retries and raise an alert.`}</dd></div>
        </dl>`)}
        ${!c.issuingCa && !manual && !c.adcsProfile && dnsPlanPanel(c.plan, c.planError, c.id)}
        </details>`;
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
      // A CA validates a wildcard through a DNS record only.
      for (const p of raw.startsWith('*.') ? profiles.filter((p) => !p.challenge) : profiles)
        for (const zone of p.zones) {
          if (base !== zone && !base.endsWith('.' + zone)) continue;
          if (!best || zone.length > best.zone.length) best = { zone, profile: p };
          else if (zone === best.zone && p.id !== best.profile.id) best.ambiguous = true;
        }
      rows.push({ name: raw, base, best });
    }
    return rows;
  }

  /** For which host and service a certificate is being defined, said once, with the destination already chosen. */
  function agentIntro(agentName, agentTarget, { kind, requested } = {}) {
    const forWhom = agentTarget && agentTarget.toLowerCase() !== agentName.toLowerCase()
      ? html`For <strong>${agentTarget}</strong> on ${agentName}` : html`For <strong>${agentName}</strong>`;
    const place = kind && (model.PLACE_LABELS[kind] || kind);
    const asked = !place && requested && (V.requestDestinationName?.(requested) || requested);
    return html`<p class="notice break">${forWhom}${place && html` · Destination: ${place}`}. Use the DNS names that clients connect to.
      ${place ? 'After saving, you review and approve the binding.' : asked ? html`Requested: ${asked}. After saving, choose the destination and review the binding.` : 'After saving, choose a service and review the binding.'}</p>`;
  }

  views['certificate-new'] = {
    expectedPlan,
    base: '#certificates',
    title: 'New certificate',
    description: 'Define a certificate here, then issue it from its details page.',
    wide: true,
    pairing({ consumer, kind, place, requested, request } = {}, certificate) {
      if (!consumer) return '';
      const query = new URLSearchParams(certificate ? { certificate } : { consumer });
      if (request) query.set('request', request);
      if (kind && place && kind === place.split('?', 1)[0]) {
        query.set('kind', kind);
        query.set('place', place);
      } else if (requested) query.set('requested', requested);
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
    bind(root, { caProfiles, dnsProfiles, agentName, agentTarget, consoleNames = [] }, route = {}, { host = $('#form-host', root), labelledBy, onSaved, onCancel, test = false, consoleName = '', suggestedNames = [], suggestedDnsProfileIds, beforeSave } = {}) {
      if (!host) return;
      const profileOption = (p) => ({ value: p.id, label: `${p.name} (${V.ui.ENVIRONMENTS[p.environment] || p.environment})` });
      if (test) dnsProfiles = dnsProfiles.filter((p) => p.environment !== 'production');
      const admin = V.ui.role() === 'admin';
      const choices = caProfiles.filter((p) => (!test || p.environment !== 'production')
        && p.source !== 'manual' && (p.source !== 'acme' || dnsProfiles.length || admin));
      const identity = V.templates.renderCertificateNameFields(choices, host);
      const suggestedName = consoleName || suggestedNames[0]?.replace(/^\*\./, '') || agentName || '';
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
        intro: route.request ? html`${agentName && agentIntro(agentName, agentTarget, route)}
          <p class="next-step">Saving links this certificate to request <code>${route.request}</code>. <a href="#requests">Review requests</a></p>`
          : agentName && agentIntro(agentName, agentTarget, route),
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
            ...nameFields.map(f => suggestedName && f.name === 'names' ? { ...f, value: suggestedNames.length ? suggestedNames : [suggestedName] } : f),
            { name: 'acmePreauthorizedOnly', type: 'checkbox', value: false,
              label: 'Use only names already validated by the CA',
              showWhen: (v) => admin && isACME(v),
              hint: 'All names and wildcards must still be validated on this CA account at renewal.',
              validate: (checked) => checked || dnsProfiles.length ? '' : 'Add a DNS provider or confirm that the CA already validated every name.' },
            { name: 'dnsProfileIds', column: 'right', label: 'DNS providers', type: 'choices', required: true, requiredText: 'Choose at least one DNS provider.',
              options: dnsProfiles.map((p) => ({ value: p.id, label: p.name, hint: `${V.ui.ENVIRONMENTS[p.environment] || p.environment}; ${p.challenge ? p.challenge.toUpperCase() + ', names' : 'zones'}: ${p.zones.join(', ')}` })),
              value: suggestedDnsProfileIds ?? (dnsProfiles.length === 1 ? [dnsProfiles[0].id] : []),
              showWhen: (v) => !!dnsProfiles.length && !withoutDNS(v),
              hint: `For each name, VERNIMP uses the selected provider with the closest matching zone.${dnsProfiles.some((p) => p.challenge) ? ' Wildcards need a provider that writes DNS records.' : ''}` },
            { ...identity.key(v), column: 'right', section: 'Key and renewal', half: true },
            { name: 'renewalMode', column: 'right', label: 'When to renew', type: 'select', required: true, half: true, value: 'auto', noPlaceholder: true,
              options: RENEWAL_MODES,
              hint: 'VERNIMP uses the certificate’s lifetime when the CA supplies no renewal window.' },
            { ...V.renewalDaysField({}), column: 'right', showWhen: (v) => v.renewalMode === 'override' },
            environmentField(v),
          ];
        },
        onChange(v, name) {
          if (name === 'environment') chosenEnvironment = v.environment;
        },
        async onSubmit(v, { keyFor }) {
          if (beforeSave) await beforeSave(v);
          if (consoleName && !V.consoleTLS.covers(v.names, consoleName))
            throw new api.ApiError(`Include ${consoleName} in the certificate’s DNS names.`, { field: 'names' });
          const body = { name: v.name, ...identity.body(v), caProfileId: v.caProfileId, ...proof(v), keyPolicy: v.keyPolicy, environment: v.environment,
            ...(v.renewalMode === 'override' ? { renewBeforeDays: v.renewBeforeDays } : {}) };
          try {
            if (route.request && route.consumer) Object.assign(body, { requestId: route.request, requestConsumerId: route.consumer });
            return await api.call('createCertificate', { body, idempotencyKey: keyFor(body) });
          } catch (error) {
            if (error.cause?.code === 'certificate_environment_too_low') error.field = 'environment';
            else error.field = identity.errorField(error, v) || error.field;
            if (v.renewalMode === 'override' && /renewBeforeDays|does not fit.*lifetime/i.test(error.message)) error.field = 'renewBeforeDays';
            throw error;
          }
        },
        onSuccess: (r, _values, submitter) => {
          V.forms.created(r, consoleName || route?.consumer ? 'Certificate defined. Review the binding before issuing.' : 'Certificate defined. The next step is to issue it.');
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
        <small>${domain.profile || 'No matching provider'}${domain.method && domain.method !== 'dns-01' && ` · ${domain.method.toUpperCase()}`}${domain.zone && html` · ${domain.zone}`}</small>
      </li>`)}</ul>` : '';
      const liveSummary = (plan) => plan.acmePreauthorizedOnly ? dnsPlanPanel(plan) : html`
        ${plan.problem && html`<p class="error-text" role="alert">${plan.problem}</p>`}
        ${!plan.cnamesChecked && html`<p class="muted">CNAMEs were not checked. This plan uses the selected DNS zones.</p>`}
        ${proofSummary(plan.domains)}
        <details class="form-advanced"><summary>Proof details</summary>${dnsPlanPanel(plan)}</details>`;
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
          const href = test ? '#settings/dns' : '#settings/dns/new?' + views['certificate-new'].setupQuery(route);
          return put(preview, html`<p><a href="${href}">Add a DNS provider</a> to let VERNIMP validate names automatically.</p>`);
        }
        const chosen = dnsProfiles.filter((p) => (v.dnsProfileIds || []).includes(p.id));
        const names = (v.names || []).filter(Boolean);
        if (!names.length || !chosen.length) return put(preview, html`<p class="muted">The plan appears here once there is a name and a DNS provider.</p>`);
        const rows = expectedPlan(names, chosen);
        const lost = rows.filter((r) => !r.best);
        const wildcard = lost.find((r) => r.name.startsWith('*.') && chosen.some((p) => p.challenge));
        const warning = wildcard ? html`<p class="error-text">A CA validates the wildcard ${wildcard.name} through a DNS record only. Choose a DNS provider that covers it.</p>` : lost.length ? html`<p class="error-text">${lost.length === 1 ? 'One name is' : lost.length + ' names are'} outside the zones of the chosen providers. The server may still accept ${lost.length === 1 ? 'it' : 'them'} if a CNAME delegates the challenge. Without a delegation, it refuses the request.</p>` : '';
        const note = html`<p class="muted">Worked out from the zones only. The server follows CNAMEs when you save and shows its plan on the certificate page.</p>`;
        if (onCancel) {
          const domains = rows.map((row) => ({ names: [row.name], profile: row.best?.profile.name, method: row.best?.profile.challenge, zone: row.best?.zone }));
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
  const windowDays = {
    off: 'No time restriction', daily: 'Every day', weekdays: 'Monday to Friday', weekends: 'Saturday and Sunday',
    Monday: 'Monday', Tuesday: 'Tuesday', Wednesday: 'Wednesday', Thursday: 'Thursday',
    Friday: 'Friday', Saturday: 'Saturday', Sunday: 'Sunday',
  };
  const windowTime = (stamp) => stamp.slice(0, 16).replace('T', ' ') + ' UTC';
  function windowImpact({ checkedAt, earliestAt, closesAt, paused, certificateCount, review }) {
    const instant = stamp => stamp.slice(0, 19).replace('T', ' ') + ' UTC';
    const timing = !closesAt ? 'Now · No time restriction' : earliestAt === checkedAt
      ? 'Now · Window open' : windowTime(earliestAt);
    const reason = row => {
      if (row.reason === 'expired') return 'Expired ' + instant(row.notAfter);
      if (row.reason === 'expires_by_start') return 'Expires ' + instant(row.notAfter);
      return row.reason === 'no_version' ? 'No current version' : 'Expiry unknown';
    };
    const list = html`<ul class="spaced-list">${review.map(row => html`<li><strong>${row.name}</strong> · ${reason(row)}</li>`)}</ul>`;
    return html`<p>Earliest queue entry<br><strong>${timing}</strong>${closesAt && html`<br>Closes ${windowTime(closesAt)}`}</p>
      ${paused && html`<p><strong>Scheduling is paused.</strong> The window alone won’t start delivery.</p>`}
      ${!certificateCount ? html`<p>No certificates are bound to this consumer.</p>`
        : review.length ? html`<p>Review ${review.length} of ${certificateCount}. These certificates expire by then or lack a reliable expiry date.</p>
          ${review.length > 5 ? html`<details><summary>Show certificates to review</summary>${list}</details>` : list}`
        : html`<p>${certificateCount === 1 ? 'The current certificate expires' : `All ${certificateCount} current certificates expire`} after that time.</p>`}
      <p class="hint">Checked ${instant(checkedAt)} against current inventory versions. The certificate served may differ. Queue entry still depends on approvals and scheduler timing.</p>`;
  }

  function bindWindowPreview(host, form, id) {
    const preview = $('#window-impact', host);
    if (!preview.isConnected) return;
    let revision = 0, timer;
    function update() {
      const request = ++revision;
      clearTimeout(timer);
      const { days, startUtc, endUtc, timeZone } = form.values();
      const off = days === 'off';
      if (!days || (!off && (!startUtc || !endUtc || !timeZone || startUtc === endUtc))) {
        put(preview, html`<p>Choose opening days, two different times and a time zone to see the preview.</p>`);
        return;
      }
      put(preview, html`<p>Checking the window and certificate dates…</p>`);
      const currentRequest = () => request === revision && preview.isConnected;
      timer = setTimeout(async () => {
        if (!currentRequest()) return;
        try {
          const result = await load('previewDeliveryWindow', { id, days, startUtc: off ? '' : startUtc, endUtc: off ? '' : endUtc, timeZone: off ? '' : timeZone });
          if (currentRequest()) put(preview, windowImpact(result));
        } catch (err) {
          // The server refuses a window it cannot save and says what is wrong with it.
          if (currentRequest()) put(preview, err.status === 400 ? html`<p>${err.message}</p>` : html`<p>Preview unavailable. Refresh the preview or check expiry dates in Certificates before saving.</p>`);
        }
      }, 350);
    }
    host.addEventListener('input', update);
    host.addEventListener('change', update);
    $('#refresh-window-impact', host).addEventListener('click', update);
    update();
  }

  function windowState(w) {
    if (w.state === 'open') return 'Window open until ' + windowTime(w.closesAt);
    if (w.state === 'outside_window') return 'Outside maintenance window. Next opening ' + windowTime(w.opensAt) + '.';
    return 'Automatic delivery blocked. An administrator needs to correct the maintenance window.';
  }
  function windowPanel(c) {
    const w = c.deliveryWindow;
    const edit = may('manage') && !api.isSample() && !systemManaged(c);
    if (!edit && !w) return '';
    return html`<section class="panel" aria-labelledby="delivery-window-heading">
      <div class="panel-title">
        <h2 id="delivery-window-heading">Automatic delivery</h2>
        ${edit && button(w ? 'Edit maintenance window…' : 'Set maintenance window…', { action: 'delivery-window', data: { id: c.id } })}
      </div>
      ${w ? html`<p><strong>${windowState(w)}</strong></p>
        ${w.state !== 'invalid' && html`<p>${windowDays[w.days]} · ${w.startUtc}–${w.endUtc} ${w.timeZone || 'UTC'}${w.endUtc < w.startUtc ? ' (ends the next day)' : ''}</p>`}
        <p class="hint">Checked ${windowTime(w.checkedAt)}. ${c.paused ? 'Scheduling is paused. ' : ''}The window limits when new jobs can enter the queue for all bindings on this consumer. Approvals still apply. Queued and running jobs may finish outside the window.</p>`
        : html`<p>No time restriction for any binding on this consumer. ${c.paused ? 'Scheduling is paused.' : 'Approvals still apply.'}</p>`}
    </section>`;
  }

  const consumerWords = (c) => c.paused ? 'Paused' : c.attention ? 'Attention' : 'Scheduling enabled';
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

  function consumerRowActions(c, teams, host) {
    const href = '#consumers/' + encodeURIComponent(c.id);
    const open = linkButton(html`Open<span class="visually-hidden"> ${c.name}</span>`, href);
    const admin = renamableConsumer(c);
    const schedule = admin || (!api.isSample() && !systemManaged(c) && V.teamCanManageConsumer(teams, c));
    const inspect = host && V.hostInspection.rowAction(host);
    if (!schedule) return html`${open}${inspect}`;
    const pause = button(html`${c.paused ? 'Resume scheduling' : 'Pause scheduling'}<span class="visually-hidden"> ${c.name}</span>`,
      { action: 'pause-consumer', data: { id: c.id, paused: String(!c.paused) } });

    return V.ui.rowMenu(`consumer-actions-${c.id}`, c.name, open, html`
      ${admin && linkButton(html`New binding<span class="visually-hidden"> on ${c.name}</span>`, href + '/bind')}
      ${admin && button(html`Rename…<span class="visually-hidden"> ${c.name}</span>`, { action: 'rename-consumer', data: { id: c.id } })}
      ${inspect}${pause}
      ${admin && linkButton(html`Review removal…<span class="visually-hidden"> ${c.name}</span>`, href + '?review=removal')}`);
  }

  views.consumers = {
    holdRefresh: V.ui.rowMenuOpen,
    section: 'consumers',
    title: 'Consumers',
    load: async ({ certificate } = {}) => {
      const { teams } = await V.teamAccess();
      const [data, selected, agents] = await Promise.all([
        V.ui.role() === 'scoped' && !teams.length ? { consumers: [] } : load('consumers'),
        certificate && may('manage') ? load('certificate', { id: certificate }) : null,
        V.ui.role() === 'scoped' || api.isSample() ? { hosts: [] } : load('hosts').catch(() => ({ hosts: [] })),
      ]);
      // A host agent's connection is an internal address; people know the host by its name.
      return { ...data, teams, selected, hosts: agents.hosts || [] };
    },
    render: ({ consumers, teams = [], selected, hosts = [] }) => {
      const byConnection = new Map(hosts.filter(h => h.connection_profile_id && h.state !== 'revoked').map(h => [h.connection_profile_id, h]));
      const query = selected ? '?certificate=' + encodeURIComponent(selected.id) : '';
      const connectionText = (c) => /\.vernimp\.invalid(?::\d+)?$/i.test(c.connection || '')
        ? `Host agent${byConnection.has(c.connectionProfileId) ? ' · ' + byConnection.get(c.connectionProfileId).hostname : ''}` : c.connection;
      const canAdd = may('manage') || V.views['team-consumer-new'].allowed({ teams });
      return html`${V.ui.role() !== 'scoped' && V.consumerTabs('consumers')}${title('Consumers', 'A consumer receives a certificate. Its connection identifies the system and each binding selects a service.',
        canAdd && linkButton('Add consumer', '#consumers/new' + query, consumers.length ? '' : 'primary'))}
      ${selected && html`<p class="next-step">Choose a consumer for <a href="#certificates/${selected.id}"><strong>${selected.name}</strong></a> ${environment(selected.environment)}. In the new binding form, choose Save only to preview first or Save and deliver to request delivery. <a href="#consumers">Clear selection</a></p>`}
      ${panel('All consumers', consumers.length
        ? V.tables.list(selected ? 'destination' : 'consumer', consumers, {
            caption: 'Consumers', noun: 'consumers', placeholder: 'Search name, type, connection or team', sort: 'name',
            search: (c) => [c.name, c.adapter, connectionText(c), c.ownerTeamName, consumerWords(c), c.environment, V.ui.ENVIRONMENTS[c.environment], c.attention],
            filters: [
              { id: 'state', label: 'Filter by state', all: 'All states', value: consumerWords,
                options: [['active', 'Active'], 'Attention', 'Paused', 'Scheduling enabled'],
                match: (c, wanted) => wanted === 'active' ? !c.paused : consumerWords(c) === wanted },
              V.tables.environmentFilter,
              { id: 'type', label: 'Filter by type', all: 'All types', value: (c) => c.adapter },
            ],
            columns: [
              { id: 'name', label: 'Consumer', locked: true, value: (c) => c.name,
                cell: (c) => html`<a href="#consumers/${c.id}"><strong>${c.name}</strong></a><small>${connectionText(c)}</small>` },
              { id: 'state', label: 'State', type: 'severity', value: (c) => c.paused ? 1 : c.attention ? V.tables.urgency(V.causes.tone(c.attentionCause, 'warning')) : 0,
                cell: (c) => html`${consumerState(c)}${c.deliveryWindow && html`<small>${windowState(c.deliveryWindow)}</small>`}` },
              { id: 'type', label: 'Type', fit: true, value: (c) => c.adapter, cell: (c) => c.adapter },
              V.tables.environmentColumn(),
              V.tables.plain('team', 'Owner team', (c) => c.ownerTeamName),
              V.tables.plain('connection', 'Connection', connectionText, { type: 'ip' }),
              V.tables.time('delivered', 'Last delivery', (c) => c.lastDeliveryAt),
              V.tables.plain('platform', 'Platform', (c) => ({ windows: 'Windows', linux: 'Linux' })[c.agentPlatform]),
              selected ? { id: 'destination', label: 'Destination', locked: true,
                cell: (c) => linkButton(html`New binding<span class="visually-hidden"> on ${c.name}</span>`, `#consumers/${c.id}/bind${query}`) }
                : { id: 'actions', label: 'Actions', locked: true,
                  cell: (c) => html`<div class="row-actions">${consumerRowActions(c, teams, byConnection.get(c.connectionProfileId))}</div>` },
            ],
          })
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
    bind(root, { adapters, connectionProfiles, hosts = [] }, route, { host = $('#form-host', root), labelledBy, onSaved, onCancel, beforeSave } = {}) {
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
        summary: (v) => {
          const connection = currentConnection(v);
          const adapter = adapterFor(v);
          const suggestions = serviceSuggestions(adapter, connection && enrolledHost(connection), !!onCancel && !connection);
          if (!onCancel) return suggestions;
          if (!connection) {
            if (!adapter) return html`<h3>Choose a destination</h3>
              <p>For an appliance or cloud service, select its type to see what access it needs. You can reuse a connection.</p>
              <p>For Windows or Linux, <a href="#hosts">enroll the host</a> first. Select its agent here once it’s active.</p>
              <p>Only watching expiry? <a href="#discovery/monitored-endpoints">Monitor an endpoint</a> without delivering a key.</p>`;
            const help = V.connections.setupHelp(adapter);
            return html`${!help || adapter.connection ? help : html`<details data-access-help><summary>Required access</summary>${help}</details>`}
              ${suggestions}`;
          }
          return html`<h3>${connection.name}</h3>${V.connections.identitySummary(connection)}<p>${V.connections.address(connection, adapter)}</p>
            <p>Environment ${environment(connection.environment)}</p>${suggestions}`;
        },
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
              hint: V.evidence?.device.get(adapter?.type),
              options: (created ? [adapter] : adapters).map((a) => ({ value: a.type, label: a.display_name })), value: defaultKind },
            ...(adapter && !worker && !created ? [{
              name: 'connectionMode', label: 'Connection', type: 'radio', flag: false, value: mode,
              options: [{ value: 'existing', label: 'Existing connection' }, { value: 'new', label: 'New connection' }],
            }] : []),
            ...(adapter && mode === 'new' ? [{ ...V.connections.nameField('connectionName', 'Connection name'), hint: '' },
              ...V.connections.fields(adapter, v).map((f) => f.name === 'environment' && f.type !== 'display'
                ? { ...f, hint: 'Use Production for a live device, Staging for a trial run or Lab for isolated tests.' } : f),
              ...V.connections.testOnSave(adapter)] : []),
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
          if (beforeSave) await beforeSave();
          let profile = created || usableFor(adapter).find((p) => p.id === v.connectionProfileId);
          if (!profile && v.connectionMode === 'new') {
            profile = await V.connections.create(adapter, v.connectionName, v, keyFor);
            created = profile;
            const note = $('[data-discard-note]', root);
            if (note) note.textContent = `The connection ${profile.name} stays saved.`;
            if (v.testAfterSave && V.connections.testOnSave(adapter).length) {
              const problem = await V.connections.checkSavedDevice(profile.id);
              if (problem) {
                form.redraw({ connectionMode: 'existing', connectionProfileId: created.id });
                throw new api.ApiError(`Connection saved. The consumer was not added. ${problem}`);
              }
              toast('Connection saved. The device identity check succeeded.');
            } else if (!profile.replayed) toast(`Connection “${profile.name}” saved.`);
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

  const linuxBindingKinds = new Set(['pem_files', 'pkcs12_file', 'pkcs12_unit', 'nginx', 'apache', 'haproxy', 'generic_unit', 'openclaw_gateway', 'unchecked_unit']);
  const serviceAllowed = (kind, pkcs12, openclaw, unchecked) =>
    kind === 'openclaw_gateway' ? openclaw.length > 0 : kind === 'unchecked_unit' ? unchecked.length > 0 : kind !== 'pkcs12_unit' || pkcs12.length > 0;
  const allowedUnits = (linux, key) => linux?.[key]?.filter(unit => linux.units?.includes(unit)) || [];
  // Folded beside a new connection: those fields already need the height of the dialog.
  function serviceSuggestions(adapter, host, folded) {
    if (!adapter?.binding_kinds?.length) return '';
    const worker = adapter.capabilities.async_external_actor;
    if (worker && !host) return html`<p>Choose an enrolled host to see service suggestions.</p>`;
    const linux = worker && host.linux;
    const agentPlatform = linux ? 'linux' : worker && host.agent_version ? 'windows' : '';
    if (worker && !agentPlatform) return html`<p>Service suggestions will appear once the agent reports its operating system.</p>`;
    const pkcs12 = allowedUnits(linux, 'pkcs12_units');
    const gateways = allowedUnits(linux, 'openclaw_units');
    const unchecked = allowedUnits(linux, 'unchecked_units');
    const kinds = model.bindingKinds({ agentPlatform }, adapter).filter(k => !worker ||
      (serviceAllowed(k.kind, pkcs12, gateways, unchecked) && (!linux || !k.params?.includes('unit') || linux.units?.length)));
    if (!kinds.length) return '';
    const list = html`<p>These are options for ${worker ? host.hostname : adapter.display_name}. Confirm the service is installed. Saving this consumer adds no bindings.</p>
      <ul class="spaced-list">${kinds.map(k => {
        const suggestions = pemTemplates(k, linux, adapter.capabilities).map(t => t.label);
        return html`<li class="break">${model.placeLabel(k)}${k.affects_control_channel && html` <strong>Changes the management connection.</strong>`}
          ${suggestions.length > 0 && html`<p>Service templates for the reported units include ${suggestions.join(', ')}. Confirm the local profile and configuration test first.</p>`}</li>`;
      })}</ul>
      <p>Choose a binding after saving. Review its scope and any required approval before delivery.</p>`;
    return folded ? html`<details data-service-help><summary>Services to consider</summary>${list}</details>` : html`<h3>Services to consider</h3>${list}`;
  }

  // Only an explicit template selection sets the live check protocol.
  const probeOption = 'option.probe_protocol';
  const manualOptions = kind => (kind.options || []).filter(opt => opt.name !== probeOption);

  // A reported unit is a suggestion only. The agent checks its exact profile
  // and local permissions at delivery. Never infer either from the unit name.
  function pemTemplates(kind, scope, capabilities) {
    if (!scope?.paths?.length || kind.kind !== 'generic_unit' || kind.agent_platform !== 'linux' ||
        kind.endpoint_optional || kind.read_back_only || kind.endpoint_from_target || kind.certificate_store ||
        !['unit', 'fullchain_path', 'key_path'].every(name => kind.params?.includes(name))) return [];
    return (kind.pem_templates || []).filter(t => scope.units?.includes(t.unit) && ['root', 'service'].includes(t.key_owner) &&
      (t.key_owner !== 'service' || kind.params.includes('key_uid')) &&
      (!t.proxy_listener || (capabilities?.receives_private_key && kind.endpoint_optional === false && t.key_owner === 'service' && !t.probe_protocol)) &&
      (!t.probe_protocol || (t.probe_protocol === 'smtp_starttls' && kind.options?.some(o => o.name === probeOption && o.values.includes(t.probe_protocol)))) &&
      !scope.pkcs12_units?.includes(t.unit) && !scope.openclaw_units?.includes(t.unit));
  }

  // Keep each template's draft separate from manual selectors and other units.
  // Paths must come from the operator, never from a guessed installation layout.
  function pemSetup(template, scope, values) {
    const prefix = 'pem.' + template.unit + '.';
    const pathProblem = (value) => {
      if (!/^\/[a-zA-Z0-9._/-]{1,252}$/.test(value) || value.slice(1).split('/').some(part => !part || part === '.' || part === '..') ||
          !/\.(pem|crt|cer|cert|key)$/i.test(value)) return 'Enter an absolute file path ending in .pem, .crt, .cer, .cert or .key. Avoid empty, . and .. path segments.';
      const root = scope.paths.filter(dir => value.startsWith(dir + '/')).sort((a, b) => b.length - a.length)[0];
      if (!root || (scope.direct_paths?.includes(root) && value.slice(root.length + 1).includes('/')))
        return 'Choose a file in a directory allowed by this host. Check the directory scope in Hosts.';
      return '';
    };
    const fields = [
      { name: prefix + 'fullchain_path', label: 'Full chain path', type: 'text', required: true,
        hint: 'Enter the file the service reads for the certificate and its intermediates.', validate: pathProblem },
      { name: prefix + 'key_path', label: 'Private key path', type: 'text', required: true,
        hint: template.key_owner === 'service' ? 'The service account will own this file with mode 0600.' : 'Only root can read this file (mode 0600).',
        validate: (value, all) => pathProblem(value) || (value === all[prefix + 'fullchain_path'] ? 'Use a separate file for the private key.' : '') },
    ];
    if (template.key_owner === 'service') fields.push({
      name: prefix + 'key_uid', label: 'Service account UID', type: 'text', required: true,
      hint: 'Enter the numeric UID of the dedicated service account allowed on this host.',
      validate: value => /^[1-9][0-9]*$/.test(value) && Number(value) <= 2147483647 ? '' : 'Enter a positive service UID up to 2147483647.',
    });
    const params = { unit: template.unit, fullchain_path: values[prefix + 'fullchain_path'], key_path: values[prefix + 'key_path'] };
    if (template.key_owner === 'service') params.key_uid = values[prefix + 'key_uid'];
    const smtp = template.probe_protocol === 'smtp_starttls';
    if (smtp) params[probeOption] = template.probe_protocol;
    const protocol = smtp ? 'SMTP STARTTLS' : 'direct TLS';
    fields.push({ name: prefix + 'endpoints', label: 'Endpoints to check', type: 'endpoints', required: true,
      value: [{ host: '', port: template.port }],
      hint: template.proxy_listener
        ? 'Use the proxy’s client-facing address and direct TLS port. Enter the site name clients request (SNI). Avoid the backend and admin port. Only a live check by VERNIMP can verify this binding.'
        : `Enter the host and TLS server name for ${protocol} on port ${template.port}. Only a live check by VERNIMP can verify this binding.`,
      validate: rows => !template.proxy_listener && rows.some(row => Number(row.port) !== template.port)
        ? `Use ${protocol} on port ${template.port} for this template.` : '' });
    return { fields, params, endpoints: values[prefix + 'endpoints'] };
  }

  const linuxFileRoles = { certificate: 'Certificate', fullchain: 'Full chain', combined: 'Combined PEM', chain: 'Chain', key: 'Private key', pkcs12: 'PKCS#12 file' };
  const linuxBindingField = (param) => {
    if (param === 'unit') return { label: 'Systemd unit', hint: 'Use a unit allowed on the host, such as nginx.service. A name that starts with vernimp-container@ is one Docker container. A delivery restarts it, so it is unavailable for a short time.' };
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

  const firstDeliveryLabel = (choice) => choice === 'hold' ? 'Save only' : 'Save and deliver';
  function firstDeliveryField(value = 'automatic') {
    return { name: 'firstDelivery', label: 'First delivery', type: 'radio', required: true, flag: false, value,
      options: ['hold', 'automatic'].map(choice => ({ value: choice, label: firstDeliveryLabel(choice) })),
      hint: 'Choose Save only to preview before delivery. Save and deliver can change the system immediately or after issuance. Pauses, delivery windows and approvals still apply.' };
  }

  /**
   * The pair approval for one binding. host is the agent host that serves the consumer, when the page
   * already has it: the approval then names that host by its host name. The server decides which host the
   * approval names; a name is used only for the host with exactly that id, never guessed.
   */
  async function pairBinding(certificate, consumer, description, body, { review = false, host = null } = {}) {
    const current = V.approvals.standingOf((await load('approvals')).approvals, certificate.id)[0];
    return V.approvals.perform({
      heading: `Pair ${certificate.name} with ${consumer.name}`,
      body: html`${review ? html`<p>${description}. After delivery, VERNIMP checks <strong class="break">${body.endpoints[0].host}:${body.endpoints[0].port}</strong> using the server name <strong class="break">${body.endpoints[0].sni}</strong>. The key stays on this server. HTTPS changes only on delivery.</p>`
        : html`<p>Creates the binding <strong>${description}</strong> on <strong>${consumer.name}</strong> for <strong>${certificate.name}</strong>. From then on VERNIMP may put this certificate, and its <strong>private key</strong>, on that system.</p>`}
        ${body.firstDelivery === 'hold'
          ? html`<p><strong>Save only.</strong> This binding stays on hold until you explicitly deliver the certificate. You can preview it first.</p>`
          : html`<p><strong>Save and deliver.</strong> VERNIMP can write the latest version to ${consumer.name} immediately. If needed, it waits for issuance, scheduling and approval.</p>`}
        ${current && html`<p>Existing renewal permissions stay in place. Automatic delivery to this system waits until all its bindings for this certificate are approved.</p>
          <label class="check"><input id="review-automatic-delivery" type="checkbox" /><span>Review automatic delivery to this binding after saving</span></label>`}`,
      confirm: firstDeliveryLabel(body.firstDelivery),
      question: { action: 'pair', certificateId: certificate.id, consumerId: consumer.id, bindingKind: body.kind, bindingParams: body.params },
      subjects: [
        { type: 'certificate', id: certificate.id, name: certificate.name, environment: certificate.environment },
        { type: 'consumer', id: consumer.id, name: consumer.name, environment: consumer.environment },
        { type: 'binding_place', name: description },
        ...(host?.id && host.hostname ? [{ type: 'worker_host', id: host.id, name: host.hostname }] : []),
      ],
      confirmObject: { type: 'consumer', id: consumer.id },
      silentWhenFree: !review,
      request: () => ['createBinding', { params: { id: consumer.id }, body }],
      followUp: current && ((binding) => $('#review-automatic-delivery')?.checked
        ? V.approvals.standingDialog(certificate.id, { approval: current, bindingId: binding.id }) : closeModal()),
    });
  }

  V.certificateActions = { firstDeliveryField, pairBinding, checkButton, bindingHref, managesInventory, archiveAction, confirmRedeploy, reissueLater, certificateRowActions };

  // The certificate list's own way to define a new certificate. Never a certificate id.
  const NEW_CERTIFICATE = '+new';
  // One HTTP.sys registration, named the way netsh http show sslcert lists it.
  const httpSysFields = {
    address: { label: 'IP address or host name', hint: 'The address of the registration. 0.0.0.0 and :: are separate registrations. Enter IPv6 without brackets.' },
    port: { label: 'Port' },
    app_id: { label: 'Application ID', hint: 'Shown by netsh http show sslcert on the host. IIS and other Windows roles have their own binding types.' },
  };
  // What the fields and the live check of a Windows service need to say.
  const serviceFields = { http_sys_app: httpSysFields,
    sql_server: { instance: { label: 'Instance name', hint: 'As SQL Server Configuration Manager shows it, in the same case. The default instance is MSSQLSERVER.' } },
    reporting_services: { instance: { label: 'Report server instance', hint: 'As Report Server Configuration Manager shows it, for example SSRS or PBIRS. One binding covers the web service and the web portal.' } } };
  const endpointNotes = {
    wap: ' Enter this proxy by its own address, with the name of the federation service as SNI.',
    sql_server: ' Enter the TCP port of the instance, usually 1433. VERNIMP starts encryption the way a SQL Server client does and does not sign in. An instance that forces strict encryption cannot be checked this way.' };
  const storeKind = model.STORE_KIND;
  const presenceWords = {
    found: ' · found on this host',
    idle: ' · no certificate in use yet',
    unknown: ' · not confirmed',
  };
  // A binding is only judged once someone tries to save it, or once a field holds a value.
  // Leaving an empty field is not a mistake yet.
  function quietUntilSubmit(host) {
    let attempted = false;
    host.addEventListener?.('submit', () => { attempted = true; }, true);
    host.addEventListener?.('focusout', (event) => {
      if (attempted) return;
      const wrap = event.target?.closest?.('[data-field]');
      const control = wrap?.querySelector('input:not([type=checkbox]):not([type=radio]), select, textarea');
      if (control && !control.value && !wrap.classList.contains('has-error')) event.stopPropagation();
    }, true);
  }

  /** The places this consumer can offer, in the order shown, the ones its host's inspection found missing, and
   *  the ones that need another consumer. */
  function bindingChoices({ consumer, adapters = [], serviceUnits = [], gatewayUnits = [], uncheckedUnits = [], inspection = null }) {
    const adapter = adapters.find((a) => a.type === consumer.adapterType);
    const kinds = model.bindingKinds(consumer, adapter).filter((k) => serviceAllowed(k.kind, serviceUnits, gatewayUnits, uncheckedUnits));
    const { places, hidden } = model.bindingPlaces(kinds, inspection);
    const elsewhere = places.filter((k) => model.consumerConflict(consumer, k));
    return { adapter, places: places.filter((k) => !elsewhere.includes(k)), hidden, elsewhere };
  }

  /** Where the host's own report comes from, said plainly, with the way to inspect it. */
  function inspectionNote({ host, inspection, hostMissing }, hidden, places) {
    if (hostMissing) return html`<p class="notice" role="status"><strong>No active host is linked to this consumer.</strong>
      VERNIMP cannot tell which Windows services are installed, so every supported service is listed. <a href="#hosts">Open Hosts</a> to check the agent.</p>`;
    if (!host || !inspection) return '';
    const open = may('deploy') ? button('Inspect host', { action: 'inspect-host', data: { id: host.id } }) : html`<a href="#hosts/${encodeURIComponent(host.id)}">Open ${host.hostname}</a>`;
    if (inspection.state === 'none') return html`<div class="notice" role="status"><p><strong>${host.hostname} has not been inspected yet.</strong>
      Without an inspection VERNIMP cannot tell which Windows services are installed, so every supported service is listed as not confirmed. Inspecting only reads; this form keeps your choices.</p>
      <div class="actions">${open}</div></div>`;
    if (inspection.state === 'legacy') return html`<p class="notice" role="status"><strong>${host.hostname} reported no service list.</strong>
      Its agent may be an older version. Every supported service is listed as not confirmed. Check that the one you choose is installed. ${open}.</p>`;
    if (inspection.state === 'unreadable') return html`<p class="notice" role="status"><strong>The inspection of ${host.hostname} could not be read.</strong>
      Every supported service is listed as not confirmed. ${open}, or reload this page.</p>`;
    const unconfirmed = places.filter((p) => p.presence === 'unknown' && p.agent_platform === 'windows');
    return html`<p class="hint" role="status">Services come from the inspection of <a href="#hosts/${encodeURIComponent(host.id)}">${host.hostname}</a> ${when(inspection.at)}. This is what the agent reported, not a live check.
      ${hidden.length > 0 && html` Not listed, because the inspection found them missing: ${hidden.map((k) => model.placeLabel(k)).join(', ')}.`}
      ${unconfirmed.length > 0 && html` Services marked “not confirmed” could not be read. Check them on the host or inspect it again.`}</p>`;
  }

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
      let uncheckedUnits = [];
      let pemScope = null;
      let host = null;
      let agent = null;
      let inspection = null;
      let inspectionJob;
      let hostMissing = false;
      if (adapter?.capabilities?.async_external_actor && consumer.connectionProfileId && may('manage')) {
        const { hosts } = await load('hosts');
        const active = hosts.find((h) => h.state === 'active' && h.connection_profile_id === consumer.connectionProfileId);
        // The host that receives the key, by name, for the pair approval of any place on it (the store included).
        if (active?.hostname) agent = { id: active.id, hostname: active.hostname };
        pemScope = active?.linux || null;
        serviceUnits = allowedUnits(active?.linux, 'pkcs12_units');
        gatewayUnits = allowedUnits(active?.linux, 'openclaw_units');
        uncheckedUnits = allowedUnits(active?.linux, 'unchecked_units');
        // Windows services are offered from the inspection of the host that actually serves this consumer.
        const windowsKinds = model.bindingKinds(consumer, adapter).some((k) => k.agent_platform === 'windows' && !model.isStore(k));
        const windows = consumer.agentPlatform ? consumer.agentPlatform === 'windows' : !!active?.agent_version && !active.linux;
        if (windowsKinds && !active && consumer.agentPlatform !== 'linux') hostMissing = true;
        if (windowsKinds && active && windows) {
          host = { id: active.id, hostname: active.hostname };
          try {
            const inspected = await load('host', { id: active.id });
            inspection = model.windowsInspection(inspected);
            inspectionJob = inspected.observations?.inventory?.job_id;
          } catch (error) {
            if (error?.status === 401) throw error;
            inspection = { state: 'unreadable', at: null, coverage: {}, uses: [] };
          }
        }
      }
      const matches = draft?.mode === 'adapter' && serviceAllowed(draft.kind, serviceUnits, gatewayUnits, uncheckedUnits) && draft.consumerId === consumer.id &&
        observed.id === sighting && observed.claim.certificateId === certificate && certificates.some((c) => c.id === certificate) &&
        model.bindingKinds(consumer, adapter).some(k => k.kind === draft.kind);
      return { consumer, certificates, ...adapters, serviceUnits, gatewayUnits, uncheckedUnits, pemScope, host, agent, inspection, inspectionJob, hostMissing, draft: matches ? draft : null };
    },
    render: (data, { sighting, certificate, kind, place, requested, connection, request } = {}) => {
      const { consumer, certificates, adapters, draft, local } = data;
      if (!may('manage')) return html`${title('New binding')}${panel('Not allowed', html`<p>${roleReason('manage')}</p>`)}`;
      if (connection && connection !== consumer.connectionProfileId)
        return html`${title('New binding')}${panel('Connection changed', html`<p>This consumer now uses a different connection. Preview the delivery again before adding a binding.</p>
          ${linkButton('Review consumer', '#consumers/' + encodeURIComponent(consumer.id))}`)}`;
      if (local) return local.panel ? html`${title('Choose a console name')}${local.panel}`
        : views['console-certificate'].render(local, { name: local.name, certificate });
      if (sighting && !draft) return html`${title('New binding')}${panel('Draft unavailable',
        html`<p>The saved plan no longer matches this certificate, consumer or binding type.</p>
          ${linkButton('Review the sighting', '#discovery/sightings/' + encodeURIComponent(sighting))}`)}`;
      if (certificate && !certificates.some((c) => c.id === certificate))
        return html`${title('New binding')}${panel('Certificate unavailable', html`<p>Choose an available certificate before creating a binding.</p>${linkButton('Open certificates', '#certificates')}`)}`;
      const { places, hidden, elsewhere } = bindingChoices(data);
      const wanted = elsewhere.find((k) => k.kind === kind);
      const another = (k) => linkButton('Add another consumer', '#consumers/new?' + new URLSearchParams({
        ...(consumer.connectionProfileId ? { connection: consumer.connectionProfileId } : {}), ...(k ? { kind: k.kind, place: k.kind } : {}), ...(certificate ? { certificate } : {}) }));
      if (elsewhere.length && (wanted || !places.length)) return html`${title('New binding')}${panel(
        model.consumerConflict(consumer) ? `${consumer.name} is only for SQL Server` : 'SQL Server needs a consumer of its own',
        html`<p>SQL Server can hold a change until somebody restarts it. In a consumer of its own it stops no delivery to the other services.</p>${another(wanted)}`)}`;
      if (!certificates.length) {
        const query = new URLSearchParams({ consumer: consumer.id });
        if (request) query.set('request', request);
        const adapter = adapters?.find((a) => a.type === consumer.adapterType);
        if (kind && kind === place?.split('?', 1)[0] && model.bindingKinds(consumer, adapter).some(k => k.kind === kind)) {
          query.set('kind', kind);
          query.set('place', place);
        } else if (requested) query.set('requested', requested);
        return html`${title('New binding')}${panel('There is no certificate to bind', html`<p>Define the certificate first. You’ll come back here to review the binding for ${consumer.name}.</p><div class="actions">${linkButton('New certificate', '#certificates/new?' + query, 'primary')}
            ${linkButton('Create manual CSR', '#certificates/manual/new?' + query)}</div>
          <p class="hint">With a manual CSR, you obtain the signature and return the certificate at each renewal.</p>`)}`;
      }
      const automatic = places.length === 1 && places[0].endpoint_from_target;
      const store = places.find(model.isStore);
      const storeQuery = store && new URLSearchParams({ ...(certificate ? { certificate } : {}), ...(request ? { request } : {}), kind: store.kind, place: store.kind });
      return html`${title(`New binding on ${consumer.name}`, automatic
        ? 'Choose a certificate. Creating the binding allows this system to receive its private key.'
        : 'Choose a certificate and where it goes on this system. Creating the binding allows this system to receive its private key.')}
        ${request && html`<p class="next-step">This binding will track delivery for request <code>${request}</code>. <a href="#requests">Review requests</a></p>`}
        ${requested && !kind && html`<p class="next-step" id="requested-destination"><strong>Requested: ${V.requestDestinationName?.(requested) || requested}.</strong>
          ${places.some((p) => p.kind === ({ windows_ldaps: 'ldaps', files: 'pem_files', openclaw: 'openclaw_gateway', tomcat: 'pkcs12_unit' }[requested] || requested))
            ? 'Choose it under Where on the system, or another destination if the requester agrees.'
            : 'It is not offered for this host. Confirm with the requester before choosing another destination.'}</p>`}
        ${inspectionNote(data, hidden, places)}
        ${elsewhere.length > 0 && html`<p class="hint">SQL Server is not listed, because it needs a consumer of its own. ${another(elsewhere[0])}</p>`}
        ${store && kind !== store.kind && !draft && html`<p class="next-step"><strong>Only need the certificate on this computer?</strong>
          The Windows Certificate Store installs it with its private key and changes no service.
          <a href="#consumers/${encodeURIComponent(consumer.id)}/bind?${storeQuery}">Use Windows Certificate Store</a></p>`}
        ${draft && html`<p class="next-step break"><a href="#discovery/sightings/${encodeURIComponent(sighting)}">Discovery draft</a> · ${draft.host}:${draft.port} (${draft.protocol.toUpperCase().replaceAll('_', ' ')}).
          Review the service and TLS name before pairing. ${draft.protocol !== 'tls' && 'This protocol needs a separate endpoint review. The address was not copied.'}</p>`}
        <div id="form-host"></div><div id="linux-binding-values"></div>`;
    },
    bind(root, data, route, { onCancel, onSaved, adoption, labelledBy } = {}) {
      const { consumer, certificates, draft, local, serviceUnits = [], gatewayUnits = [], uncheckedUnits = [], host: agentHost, inspection } = data;
      if (local) {
        if (local.name) views['console-certificate'].bind(root, local, { name: local.name, certificate: route.certificate });
        return;
      }
      const host = root.querySelector('#form-host');
      const linuxValues = root.querySelector('#linux-binding-values');
      if (!host) return;
      const { adapter, places: kinds } = bindingChoices(data);
      // Only the global editor can return here with the binding choices preserved.
      const requestCertificate = route.request && route.certificate;
      const choices = requestCertificate ? certificates.filter(c => c.id === requestCertificate) : certificates;
      const canDefineHere = may('manage') && !adoption && !requestCertificate;
      const windowsHost = !!inspection;
      const agentHint = (consumer.agentPlatform === 'windows' || windowsHost) && kinds.some(model.isStore)
        ? 'The Windows Certificate Store only installs the certificate. Every other choice also switches that service to it.'
        : consumer.agentPlatform === 'windows' || windowsHost ? 'Choose the Windows service that will use this certificate.'
        : consumer.agentPlatform === 'linux' ? 'Showing Linux services. Check that the service is installed on this host.'
          : adapter?.capabilities?.async_external_actor ? 'The agent has not reported its operating system yet. Both Windows and Linux services are listed.'
            : 'Choose the service that will use this certificate.';
      const [placeKind, encodedParams] = (route.place || '').split('?', 2);
      const prefill = kinds.find((k) => draft ? k.kind === draft.kind : k.kind === route.kind && k.kind === placeKind);
      const prefillParams = new URLSearchParams(draft ? draft.params || {} : encodedParams);
      // File settings the host reported. They stay out of the address.
      for (const [name, value] of Object.entries(adoption?.params || {})) prefillParams.set(name, value);
      const first = prefill?.kind || (kinds.length === 1 ? kinds[0].kind : '');
      const storeKinds = new Set(kinds.filter(model.isStore).map((k) => k.kind).concat(storeKind));
      const stored = (consumer.bindings || []).filter((b) => storeKinds.has(b.kind));
      const presenceHint = (kind) => {
        if (!windowsHost || kind.agent_platform !== 'windows' || model.isStore(kind)) return '';
        const name = agentHost?.hostname || 'this host';
        if (kind.presence === 'found') return ` The last inspection of ${name} found this service.`;
        if (kind.presence === 'idle') return ` The last inspection of ${name} read this service but reported no certificate in use.`;
        return inspection.state === 'reported'
          ? ` The last inspection of ${name} could not confirm that this service is installed. Check it on the host before delivery.`
          : ` VERNIMP has no inspection result for this service. Check that it is installed on ${name}.`;
      };
      const optionLabel = (k) => model.placeLabel(k) +
        (windowsHost && k.agent_platform === 'windows' && !model.isStore(k) ? presenceWords[k.presence] || '' : '');
      // The place chosen so far travels to the new certificate and back.
      const pairingQuery = (values) => {
        const query = new URLSearchParams({ consumer: consumer.id });
        if (route.request) query.set('request', route.request);
        const chosen = kinds.find((k) => k.kind === values.kind);
        if (chosen) {
          const params = new URLSearchParams();
          for (const name of chosen.params || []) {
            const value = values['param.' + name];
            if (value && name !== 'password_secret_id') params.set(name, value);
          }
          query.set('kind', chosen.kind);
          if (chosen.params?.includes('dc_fqdn') && !controllerProblem && values.certificateId === NEW_CERTIFICATE)
            query.set('host', controller);
          query.set('place', chosen.kind + (String(params) ? '?' + params : ''));
        } else if (route.requested) query.set('requested', route.requested);
        return query;
      };
      const storeHint = (certificateId) => {
        const here = stored.find((b) => b.certificateId === certificateId);
        const others = stored.filter((b) => b.certificateId !== certificateId).map((b) => b.certificateName).filter(Boolean);
        return html`Installs the certificate and its private key in the certificate store of this computer: Local Computer → Personal.
          No service is changed or restarted. After each delivery the agent reads the store back on the host. There is no live check, so this binding is never shown as verified.
          ${here ? html` <strong>This certificate is already in this store.</strong> <a href="${bindingHref(consumer, here)}">Open its binding</a> to deliver or review it.`
            : others.length ? ` Already in this store: ${others.join(', ')}. Each certificate is its own binding and renews on its own.` : ''}`;
      };
      // A domain controller can only take its own LDAPS certificate, so the
      // name comes from the host this consumer delivers to and is not typed.
      // The server checks the same before pairing and before every delivery.
      const controller = agentHost?.hostname || '';
      const controllerProblem = !controller
        ? html`LDAPS needs the active enrolled host of ${consumer.name}, and none is available. <a href="#hosts">Open Hosts</a> to check that the domain controller is enrolled and active, then add the binding again.`
        : !controller.includes('.') ? html`The enrolled host ${controller} has no full DNS name, so it cannot be confirmed as a domain controller. Enroll it with its full DNS name, then add LDAPS.` : '';
      const domainControllerField = () => ({ name: 'param.dc_fqdn', label: 'Domain controller DNS name', type: 'text', required: true,
        value: controllerProblem ? '' : controller, derivedValue: true, readOnly: true,
        hint: controllerProblem || 'Set from the enrolled host. VERNIMP checks LDAPS on port 636.',
        requiredText: controllerProblem ? 'LDAPS is not available for this consumer. See the note above.' : undefined });
      const namesController = (certificate) => !certificate?.names?.length ||
        certificate.names.some((name) => name.toLowerCase() === controller.toLowerCase());
      const controllerCertificateProblem = (certificateId) => {
        const certificate = certificates.find((c) => c.id === certificateId);
        if (!controller || namesController(certificate)) return '';
        return `${certificate.name} does not contain the exact name ${controller}, which Windows needs for LDAPS. A wildcard name alone is not enough. Choose a certificate with this name, or add it to the certificate first.`;
      };
      const listed = {}; // what the target listed, kept while the form is redrawn
      const fieldsFor = (values) => {
        const certificateId = values.certificateId ?? (route.certificate ? certificates.find((c) => c.id === route.certificate)?.id || '' : certificates.length === 1 ? certificates[0].id : '');
        const creating = certificateId === NEW_CERTIFICATE;
        const kind = kinds.find((k) => k.kind === (values.kind ?? first));
        const params = creating ? [] : kind?.params || [];
        const linux = linuxBindingKinds.has(kind?.kind);
        const gateway = kind?.kind === 'openclaw_gateway';
        const unchecked = model.isUnchecked(kind);
        const templates = kind && !creating && !draft && !adoption ? pemTemplates(kind, data.pemScope, adapter.capabilities) : [];
        const template = templates.find(t => t.unit === values.pemTemplate);
        const additional = linux && !creating ? params.filter((param) => !linuxBindingField(param)) : [];
        if (linuxValues) put(linuxValues, additional.length ? html`<dl class="definition">${additional.map((param) =>
          html`<div><dt><code class="break">${param}</code></dt><dd>${kind === prefill ? prefillParams.get(param) || 'No value supplied' : 'No value supplied'}</dd></div>`)}</dl>` : '');
        const query = pairingQuery({ ...values, kind: kind?.kind });
        const forController = !creating && !!kind?.params?.includes('dc_fqdn') && !!controller;
        const certificateField = { name: 'certificateId', label: 'Certificate', type: 'select', required: true, value: certificateId, placeholder: 'Choose a certificate…',
          options: [...choices.map((c) => ({ value: c.id, label: `${c.name} (${V.ui.ENVIRONMENTS[c.environment] || c.environment})${forController && !namesController(c) ? ` · does not name ${controller}` : ''}` })),
            ...(canDefineHere ? [{ value: NEW_CERTIFICATE, label: 'New certificate…' }] : [])],
          ...(forController && { validate: (value) => value === NEW_CERTIFICATE ? '' : controllerCertificateProblem(value) }),
          hint: adoption ? 'Return to open services to choose another certificate.'
            : requestCertificate ? 'This certificate is linked to this request.'
            : !canDefineHere ? 'Choose a certificate owned by this team. To add one, open Certificates.'
            : forController && certificateId && certificateId !== NEW_CERTIFICATE && controllerCertificateProblem(certificateId)
            ? html`<a href="#certificates/new?${pairingQuery({ ...values, kind: kind?.kind, certificateId: NEW_CERTIFICATE })}">Create a certificate for ${controller}</a>` : creating
            ? html`You define the certificate next and come back here with this choice kept. If your CA signs uploaded requests, <a href="#certificates/manual/new?${query}">create a manual CSR</a> instead.`
            : 'To define another certificate, choose New certificate… at the end of the list.' };
        const description = kind && kind.description && kind.description !== model.placeLabel(kind) ? kind.description + '.' : '';
        const kindField = { name: 'kind', label: 'Where on the system', type: 'select', required: !creating, value: kind?.kind || '', placeholder: 'Choose where it goes…',
          options: kinds.map((k) => ({ value: k.kind, label: optionLabel(k) })),
          hint: creating ? 'You can choose this now. It is kept while you define the certificate.'
            : model.isStore(kind) ? storeHint(certificateId)
            : template ? 'Confirm the generic_unit profile on the host. The host checks the configuration before reload or restart. A restart can interrupt connections.'
            : kind?.pem_templates?.length && !templates.length && !adoption && !draft
              ? 'No matching service template. Check the active host’s reported directories and allowed units in Hosts, then reopen this form. You can also enter the settings manually.'
            : unchecked ? 'A delivery reloads or restarts the service, as allowed on the host. A restart ends its connections. VERNIMP cannot see over the network which certificate this service uses, so a delivery is never verified. To restart the service yourself, choose PEM certificate and key files instead.'
            : gateway ? 'Use the two PEM files configured in OpenClaw. The gateway normally picks up changes automatically. A restart configured on the host briefly disconnects clients.'
            : kind?.endpoint_from_target && kind.affects_control_channel && !kind.read_back_only
              ? 'This changes the management certificate. VERNIMP checks the HTTPS endpoint from the connection after delivery.'
            : kind ? html`${description}${model.ownConsumer(kind) ? ' This consumer then takes no other binding.' : ''}${presenceHint(kind)}${kind.agent_platform && V.evidence?.service.has(kind.kind) ? " " + V.evidence.service.get(kind.kind) : ""}${kind.affects_control_channel ? html` <strong>This changes the certificate of the connection VERNIMP uses to manage the system.</strong>` : ''}${kind.read_back_only ? ' VERNIMP reads back the selection after delivery. A TLS check cannot confirm it.' : ''}${kind.kind === 'pkcs12_unit' ? ' The agent checks the new file and activates the approved service. A restart can interrupt connections.' : linux && kind.kind !== 'pkcs12_file' ? ' Enter at least one certificate, full chain, or combined PEM path.' : ''}` : agentHint };
        // Nothing about a service is asked before the service is chosen.
        if (creating || !kind) return [certificateField, kindField];
        const kindOptions = manualOptions(kind);
        // What the target lists goes above the names, what it must allow below the last choice.
        const canList = kind.listed && may('manage') && !api.isSample();
        const beside = (first, last) => (first && canList) || (last && kind.snippets) ? { enhance(wrap, form) {
          if (first && canList) V.snippets.choose(wrap, form, { noun: kind.listed, kind: kind.kind, saved: listed,
            load: () => api.call('connectionInventory', { params: { id: consumer.connectionProfileId } }) });
          if (last && kind.snippets) V.snippets.follow(wrap, form, kind.snippets.map((s) => ({ ...s,
            when: Object.fromEntries(Object.entries(s.when || {}).map(([name, value]) => [choiceField({ name }), value])) })));
        } } : {};
        const setup = templates.length ? [{ name: 'pemTemplate', type: 'select', label: 'Service template', placeholder: 'Enter settings manually',
          options: templates.map(t => ({ value: t.unit, label: `${t.label} (${t.unit})` })),
          hint: template ? template.guidance : 'These units appear in the host’s last report. Confirm the generic_unit profile and configuration test on the host.' }] : [];
        if (template) return [certificateField, kindField, ...setup, ...pemSetup(template, data.pemScope, values).fields];
        return [
          certificateField,
          kindField,
          ...setup,
          ...params.filter((param) => !additional.includes(param)).map((p, index, all) => {
            const required = !kind.optional_params?.includes(p) && !(adoption && kind.kind === 'iis' && p === 'hostname');
            if ((kind.kind === 'pkcs12_unit' || gateway || unchecked) && p === 'unit') {
              const units = gateway ? gatewayUnits : unchecked ? uncheckedUnits : serviceUnits;
              const selected = values['param.unit'] ?? (kind === prefill ? prefillParams.get(p) : null) ??
                (gateway && units.length === 1 ? units[0] : '');
              return { name: 'param.unit', label: 'Approved systemd unit', type: 'select', required: true,
                value: units.includes(selected) ? selected : '', options: units.map((unit) => ({ value: unit, label: unit })),
                hint: gateway ? 'Only gateways approved for TLS delivery on this host are listed.' : unchecked ? 'Only services that this host allows without a live check are listed.' : 'Only services explicitly allowed for PKCS#12 on this host are listed.' };
            }
            const copy = linux ? linuxBindingField(p) : serviceFields[kind.kind]?.[p] || { label: p.replace(/_/g, ' ') };
            if (gateway && p === 'fullchain_path') copy.hint = 'Use the absolute path configured as gateway.tls.certPath.';
            if (gateway && p === 'key_path') copy.hint = 'Use gateway.tls.keyPath. The gateway service account must be able to read this file.';
            if (gateway && p === 'key_uid') copy.hint = 'Leave the key UID, GID and mode blank to use the approved service account and mode 0600.';
            if (gateway && p === 'key_gid') copy.hint = 'If you override key permissions, omitted IDs default to root.';
            if (p === 'dc_fqdn') return domainControllerField(values);
            const value = values['param.' + p] ?? (kind === prefill ? prefillParams.get(p) : '');
            return { name: 'param.' + p, ...copy, type: 'text', required, value, advanced: gateway && !required && !value,
              ...beside(index === 0, !kindOptions.length && index === all.length - 1) };
          }),
          // Options are choices about how to deliver to the place, not part of which place it is.
          ...kindOptions.map((opt, index) => ({ ...beside(false, index === kindOptions.length - 1), name: choiceField(opt), label: opt.label, type: 'select', required: true, value: values[choiceField(opt)] ?? opt.default, options: opt.values.map((value) => ({ value, label: value })) })),
          ...(model.isStore(kind) || kind.endpoint_from_target || kind.read_back_only ? [] : [{ name: 'endpoints', label: 'Endpoints to check', type: 'endpoints', required: !kind.endpoint_optional,
            value: values.endpoints ?? adoption?.endpoints ?? (kind === prefill && draft?.protocol === 'tls' ? [{ host: draft.host, port: draft.port }] : undefined),
            hint: gateway ? 'Use the TLS address and port of the gateway itself (usually 18789). VERNIMP must reach it directly to verify the certificate.'
              : `After a delivery VERNIMP connects to each endpoint and sees which certificate it serves. That live check is the only thing that marks a binding as verified. ${kind.endpoint_optional ? 'Enter the address clients use, for example of a load balancer, an ingress or a gateway. This place may be left without an endpoint; it then ends at “bound, not probed (no endpoint)”.' : 'At least one is required here.'}${endpointNotes[kind.kind] || ''}` }]),
        ];
      };
      const form = {
        id: 'binding-form', labelledBy,
        submit: 'Create binding',
        cancel: onCancel ? undefined : { href: draft ? '#discovery/sightings/' + encodeURIComponent(route.sighting) : `#consumers/${consumer.id}` },
        onCancel,
        redrawOn: ['kind', 'certificateId', 'pemTemplate', 'firstDelivery'],
        fields: (values) => {
          const fields = fieldsFor(values);
          const creating = fields[0].value === NEW_CERTIFICATE;
          const ready = !creating && fields[1].value;
          if (ready) fields.push(firstDeliveryField(values.firstDelivery));
          form.submit = creating ? 'Continue to New certificate' : ready ? firstDeliveryLabel(values.firstDelivery) : 'Create binding';
          return fields;
        },
        async onSubmit(v) {
          if (adoption && (v.certificateId !== route.certificate || v.kind !== route.kind))
            throw new api.ApiError('Return to open services and review the selection again.');
          if (v.certificateId === NEW_CERTIFICATE) {
            if (!canDefineHere) throw new api.ApiError('Choose a certificate owned by this team.');
            location.hash = '#certificates/new?' + pairingQuery(v);
            return V.forms.CANCELLED;
          }
          const kind = kinds.find(k => k.kind === v.kind);
          if (!kind) throw new api.ApiError('Choose an available service on this host.');
          if (model.isStore(kind) && stored.some((b) => b.certificateId === v.certificateId))
            throw new api.ApiError('This certificate is already in the Windows Certificate Store on this host. Open its binding to deliver or review it.');
          const template = v.pemTemplate && !draft && !adoption && pemTemplates(kind, data.pemScope, adapter.capabilities).find(t => t.unit === v.pemTemplate);
          if (v.pemTemplate && !template) throw new api.ApiError('This service template is unavailable. Check the host and choose a service again.');
          const setup = template && pemSetup(template, data.pemScope, v);
          const params = setup ? setup.params : {};
          if (!setup) {
            const optional = kind.optional_params || [];
            for (const [k, val] of Object.entries(v)) if (k.startsWith('param.') && (val || !optional.includes(k.slice(6)))) params[k.slice(6)] = val;
            for (const opt of manualOptions(kind)) if (v[choiceField(opt)]) params[opt.name] = v[choiceField(opt)];
            if (adoption?.params?.[probeOption]) params[probeOption] = adoption.params[probeOption];
            // netsh shows the ID in braces and IPv6 in brackets.
            if (kind.kind === 'http_sys_app') for (const k of Object.keys(params)) params[k] = params[k].trim().toLowerCase().replace(/^[{[](.*)[}\]]$/, '$1');
          }
          const endpoints = kind.read_back_only ? [] : setup ? setup.endpoints : v.endpoints || [];
          const body = { certificateId: v.certificateId, kind: v.kind, firstDelivery: v.firstDelivery, params, endpoints: endpoints.map((e) => ({ host: e.host, port: Number(e.port), ...(e.sni ? { sni: e.sni } : {}) })) };
          const certificate = certificates.find((c) => c.id === v.certificateId);
          if (route.request) {
            if (!certificate || (requestCertificate && requestCertificate !== certificate.id)) throw new api.ApiError('Choose the certificate linked to this request.');
            Object.assign(body, { requestId: route.request, requestVersion: certificate.currentVersion });
          }
          if (adoption) await adoption.beforeSave(body);
          return pairBinding(certificate, consumer, template?.label || model.placeLabel(kind) || v.kind, body, { host: data.agent });
        },
        onSuccess: (r, values) => {
          const certificate = certificates.find((c) => c.id === values.certificateId);
          const unissued = certificate?.currentVersion === 0;
          const kind = kinds.find((k) => k.kind === values.kind);
          const proxy = kind?.pem_templates?.some(t => t.unit === values.pemTemplate && t.proxy_listener);
          const next = !unissued && kind?.initialization
            ? consumer.worker?.supportsBindingInitialization === false ? 'Review the LDAPS binding before delivery.' : 'Choose Check LDAPS setup to see what the domain controller serves.'
            : !unissued && proxy ? 'Inspect the host and preview delivery. After delivery, choose Check live and compare the served fingerprint, name and trust results.'
            : !unissued ? 'Review the certificate version and delivery status.'
            : certificate.renewalSource === 'manual' ? 'Have your CA sign the CSR, then upload the certificate and issuer chain.'
              : 'Review the certificate and choose Issue.';
          V.forms.created(r, 'Binding created. ' + (values.firstDelivery === 'hold'
            ? 'First delivery is on hold. You can preview before delivering.'
            : !unissued && values.firstDelivery === 'automatic' ? 'Delivery requested. Check the binding for progress.' : next));
          if (onSaved) return onSaved(r);
          location.hash = unissued ? '#certificates/' + encodeURIComponent(certificate.id)
            : r.id ? bindingHref(consumer, r) : `#consumers/${consumer.id}`;
        },
      };
      V.forms.mount(host, form);
      quietUntilSubmit(host);
    },
  };

  function endpointAccess(consumer, b, kind) {
    if (!kind || !mayRemove(consumer, b) || kind.read_back_only || model.isStore(kind)) return null;
    if (kind.endpoint_from_target) return { allowed: false, reason: 'The target supplies the verification endpoint.' };
    if (model.isActive(model.bindingDelivery(b))) return { allowed: false, reason: 'Wait for this delivery to finish, then edit its endpoints.' };
    return { allowed: true };
  }

  V.actions.register('edit-endpoints', (el) => {
    const consumer = current();
    const b = consumer?.id === el.dataset.consumer && consumer.bindings?.find((item) => item.id === el.dataset.binding);
    const kind = b && consumer.manifest?.binding_kinds?.find((item) => item.kind === b.kind);
    if (!b || !endpointAccess(consumer, b, kind)?.allowed) return;
    const optional = kind.endpoint_optional === true && !kind.affects_control_channel;
    const smtp = b.params?.[probeOption] === 'smtp_starttls';
    const params = { id: consumer.id, bindingId: b.id };
    const root = V.ui.openEditor('Edit verification endpoints', {
      description: html`<strong class="break">${consumer.name} · ${b.label}</strong> · ${b.certificateName}. This changes where VERNIMP checks the certificate. The service and its installed certificate stay as they are.`,
      wide: true, owner: null, invoker: el,
    });
    V.forms.mount($('#form-host', root), {
      id: 'binding-endpoints', labelledBy: 'modal-title', submit: 'Save endpoints',
      fields: [{
        name: 'endpoints', label: 'Endpoints to check', type: 'endpoints', required: !optional,
        requiredText: 'Enter at least one endpoint for this binding.',
        value: b.endpoints.map(({ host, port, sni }) => ({ host, port, sni: sni === host ? '' : sni })),
        hint: 'Enter up to eight endpoints. A blank server name uses the host. ' + (smtp
          ? 'Use SMTP STARTTLS on port 25.' : optional
          ? 'Remove all endpoints to turn off live checks for this binding.' : 'This binding needs at least one endpoint.'),
        validate: (rows) => rows.length > 8 ? 'Keep up to eight endpoints.' :
          smtp && rows.some(row => Number(row.port) !== 25) ? 'Use port 25 for SMTP STARTTLS.' : '',
      }],
      onCancel: () => V.ui.requestModalClose(),
      onSubmit({ endpoints }, { keyFor }) {
        const body = { endpoints: endpoints.map(({ host, port, sni }) => ({ host, port: Number(port), ...(sni ? { sni } : {}) })) };
        return api.call('setBindingEndpoints', { params, body, idempotencyKey: keyFor(body) });
      },
      onSuccess(_, values) {
        if (!root.isConnected) return;
        closeModal();
        toast(values.endpoints.length ? 'Endpoints saved. The next live check will use these addresses.' : 'Live checks are off for this binding.', { tone: 'success' });
        V.app.reload();
      },
    });
    V.ui.focusEditor(root);
  });

  function bindingPanel(consumer, b, isPrimary, route = {}) {
    const d = model.bindingDelivery(b);
    const place = model.placeOf(d, b.id);
    // The cause block sits in this panel (deliveryBody) unless an unresolved import speaks instead.
    const causeShown = !!d?.failure && !b.unresolvedImport;
    const next = model.nextStep(b, consumer, { causeShown });
    // Before its first setup (an empty NTDS store) a binding waits for that setup: one instruction, one button.
    const waitingSetup = next.kind === 'setup' && next.waiting === true;
    const teamManaged = b.teamManaged ?? consumer.teamManaged;
    const { allowed: can, reason } = pieces.deliveryAccess('deploy', teamManaged);
    const importAccess = pieces.deliveryAccess('import', teamManaged);
    const noVersion = b.versions.length === 0;
    const hold = model.deliveryHold(consumer);
    const heldReason = hold && `Allow delivery on ${hold.host.hostname} first.`;
    const worker = consumer.manifest?.capabilities.async_external_actor;
    const fixed = !!consumer.manifest?.connection;
    const base = { consumer: consumer.id, binding: b.id, deployment: d?.id || '' };
    const manifestKind = consumer.manifest?.binding_kinds.find((kind) => kind.kind === b.kind);
    const editEndpoints = endpointAccess(consumer, b, manifestKind);
    const options = manifestKind?.options || [];
    const inStore = model.isStore(manifestKind || { kind: b.kind });
    const params = Object.entries(b.params || {}).filter(([key]) => key !== 'password_secret_id' && !options.some((opt) => opt.name === key)).map(([key, value]) => `${key}: ${value}`).join(', ');
    const retryButton = (primary) => hold ? button(next.label || 'Retry delivery', { action: 'retry-delivery', data: base, allowed: false, reason: heldReason })
      : button(next.kind === 'retry' ? next.label : 'Retry delivery', { action: 'retry-delivery', data: base, tone: primary ? 'primary' : '', ...pieces.deliveryAccess(d.mode, teamManaged) });
    const primaryButton =
      next.kind === 'deliver'
        ? button(next.label, { action: 'deliver', data: { ...base, version: next.version }, tone: isPrimary && next.primary && !hold ? 'primary' : '', allowed: can && !hold, reason: hold ? heldReason : reason })
        : next.kind === 'retry'
          ? retryButton(isPrimary)
          // Check live only reads; Retry resumes the job and comes second.
          : next.kind === 'probe'
            ? html`${checkButton(consumer, b, { primary: isPrimary })}${retryButton(false)}`
            // The first-setup section carries the primary button; a stopped first setup may still be resumed.
            : next.kind === 'setup' && next.retry && !next.waiting
              ? retryButton(false)
              : '';
    // A binding that waits for its first setup has nothing to preview, redeploy or roll back: they would only stop
    // again on the same empty store.
    const setupFirst = next.kind === 'setup';
    const identity = bindingIdentity(b);
    return panel(
      identity.title === b.label ? b.label : `${identity.title} · ${b.label}`,
      html`<p class="binding-certificate">
          ${inStore ? model.placeLabel(manifestKind || { kind: b.kind }) : html`<code>${b.kind}</code>`}${params && html` · ${params}`} · Certificate <a href="#certificates/${b.certificateId}">${b.certificateName}</a>${d && html`, delivery of version ${d.versionNumber} · ${deliveryLinks(d)}`}
        </p>
        ${options.map((opt) => {
          const value = b.params?.[opt.name] ?? opt.default;
          const label = opt.name === probeOption ? ({ tls: 'Direct TLS', smtp_starttls: 'SMTP STARTTLS', postgresql_starttls: 'PostgreSQL', ftp_starttls: 'FTP with TLS', zabbix_tls: 'Zabbix TLS' })[value] : value;
          return html`<p class="muted">${opt.label}: ${label ?? value}</p>`;
        })}
        ${b.inactiveEndpoints?.length > 0 && html`<details class="destination" data-detail="inactive-${b.id}">
          <summary>Inactive TLS endpoints (${b.inactiveEndpoints.length})</summary>
          <p>These addresses cannot verify this selection. VERNIMP keeps them for reference. To check a listener separately, review it under Monitored endpoints.</p>
          <ul>${b.inactiveEndpoints.map(e => html`<li class="break"><code>${model.addressOf(e)}</code>${e.sni && ` · SNI ${e.sni}`}</li>`)}</ul>
        </details>`}
        ${b.switchPending && html`<p class="notice" role="status">Switch saved. Automatic delivery is on hold for this certificate on this consumer. Review all destinations and choose Deliver to start.</p>`}
        ${b.placeProblem && V.causes.block(b.placeProblem, { key: b.id + '-place', tone: 'error' })}
        ${b.unresolvedImport ? V.causes.block(b.unresolvedImport, { key: b.id }) : next.note && html`<p class="next-step" role="status"><strong>${next.kind === 'none' ? 'Status.' : next.kind === 'wait' ? 'In progress.' : 'Next step.'}</strong> ${next.note}</p>`}
        ${d ? pieces.deliveryBody(d, { place, versions: b.versions, endpoints: b.endpoints, cause: !b.unresolvedImport && !waitingSetup, waiting: waitingSetup, worker: consumer.worker, propagation: consumer.manifest?.capabilities.verification_propagation_delay_ns, job: consumer.jobs?.find((j) => j.id === d.jobId) }) : b.endpoints?.length ? html`<p class="muted">Endpoints that will be checked after a delivery: ${b.endpoints.map((e) => html`<code>${e.host}:${e.port}</code> `)}</p>` : inStore ? html`<p class="muted">Each delivery installs the certificate with its private key in LocalMachine\\My. No service is changed. The agent reads the store back on the host; there is no live TLS check.</p>`
          : model.isUnchecked(b) ? html`<p class="muted">After a delivery, the agent reads the files back on the host. VERNIMP cannot see over the network which certificate this service uses.</p>`
          : manifestKind?.read_back_only ? html`<p class="muted">VERNIMP checks the selection through the target API. A TLS check cannot confirm it.</p>`
          : html`<p class="muted">This binding names no endpoint, so a delivery to it ends at “bound, no endpoint to check”.</p>`}
        ${worker && html`<p class="muted">This host asks for work. Preview uses the latest host inspection.</p>`}
        ${consumer.worker?.supportsBindingInitialization === false && V.firstSetup?.supported(consumer, b) && V.firstSetup.relevant(b, route)
          ? html`<p class="notice"><a href="${hostHref(consumer.worker)}">Update the Windows agent</a> to check LDAPS setup here.
            ${waitingSetup ? 'Check the selection after the update.' : 'If NTDS Personal already has a certificate selected, you can preview the delivery now.'}</p>`
          : V.firstSetup?.section(consumer, b, route, { next })}
        <div class="action-bar">
          <div class="actions" role="group" aria-label="Actions for ${b.label}">
            ${primaryButton}
            ${next.kind !== 'probe' && checkButton(consumer, b)}
            ${may('manage') && !api.isSample() && !systemManaged(consumer) && !inStore && button('Switch certificate…', { action: 'switch-binding', data: base })}
            ${editEndpoints && button('Edit endpoints…', { action: 'edit-endpoints', data: base, ...editEndpoints })}
            ${!setupFirst && consumer.manifest?.capabilities.supports_dry_run !== false && button('Preview', { action: 'preview', data: base, allowed: can && !noVersion, reason: can ? 'There is no valid version to preview.' : reason })}
            ${!setupFirst && button('Redeploy a version…', { action: 'redeploy', data: base, allowed: can && !noVersion && !!d && !hold,
              reason: !can ? reason : noVersion ? 'There is no valid version to redeploy.' : !d ? 'No previous delivery to redeploy.' : heldReason })}
            ${!setupFirst && !worker && !fixed && button('Import only…', { action: 'import', data: base, allowed: importAccess.allowed && !noVersion, reason: importAccess.allowed ? 'There is no valid version to import.' : importAccess.reason })}
            ${!setupFirst && button('Roll back…', { action: 'rollback', data: base, tone: 'danger', allowed: !!d && !!b.rollback?.allowed, reason: !d && b.deployment ? 'Choose a binding included in that delivery to review rollback.' : b.rollback?.reason })}
          </div>
        </div>`,
      { id: 'binding-' + b.id, actions: html`${bindingChip(b)}
        ${mayRemove(consumer, b) && button('Remove binding…', { action: 'remove-binding', data: base })}` },
    );
  }

  const consumersWithHistory = new Set();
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
      // Removal is refused while a delivery is recorded. Read that before anyone types a name; a
      // delivery found settles it, none found settles nothing (the list can be capped).
      // A recorded delivery is never forgotten, so once found it is not read again on the next refresh.
      // The API has no per-consumer delivery list; the whole list is read only while the answer is open.
      const historyOf = () => load('deployments').then(({ deployments }) => {
        const found = deployments.some((d) => d.consumerId === c.id && !d.retired);
        if (found) consumersWithHistory.add(c.id);
        return found || undefined;
      }, () => undefined);
      // The server's own answer (actions.remove) settles it without reading every delivery.
      const askHistory = may('manage') && !api.isSample() && !c.bindings.length && c.removable === undefined && !c.actions?.remove;
      const [{ jobs }, workers, inventory, deliveryHistory] = await Promise.all([
        waits ? load('jobs') : { jobs: [] }, worker && !scoped ? load('hosts') : null,
        c.teamManaged && c.bindings.length ? load('certificates') : null,
        askHistory ? (consumersWithHistory.has(c.id) || historyOf()) : undefined,
      ]);
      if (deliveryHistory !== undefined) c.deliveryHistory = deliveryHistory;
      if (inventory) {
        const owned = new Set(inventory.certificates.filter((cert) => cert.ownerTeamId === c.ownerTeamId).map((cert) => cert.id));
        for (const binding of c.bindings) binding.teamManaged = owned.has(binding.certificateId);
      }
      const host = profile && workers?.hosts.find((h) => h.connection_profile_id === profile.id);
      return { ...c, manifest, profile, jobs, worker: host && c.bindings.some((b) => b.endpoints?.length && b.deployment) ? await pieces.inspectedWorker(host) : host };
    },
    busy: (c) => c.bindings.some((b) => model.isActive(b.deployment) ||
      (b.firstDelivery === 'automatic' && b.versions?.length && !c.paused && !c.deliveryWindow && c.environment !== 'production')),
    render(c, route = {}) {
      const { binding } = route;
      const visible = binding ? c.bindings.filter((b) => b.id === binding) : c.bindings;
      const kinds = model.bindingKinds(c, c.manifest);
      const firstPrimary = visible.find((b) => ['retry', 'probe', 'setup'].includes(model.nextStep(b, c).kind)) || visible.find((b) => model.nextStep(b, c).primary);
      const scoped = V.ui.role() === 'scoped';
      // One prominent action per view: with no bindings the empty state carries Add a binding.
      const addBinding = !c.bindings.length ? '' : may('manage') ? linkButton('Add a binding', `#consumers/${c.id}/bind`)
        : c.teamManaged && button('Add a binding', { action: 'team-binding-new', data: { id: c.id } });
      const hold = model.deliveryHold(c);
      const storeOnly = c.bindings.length > 0 && c.bindings.every((b) => model.isStore(c.manifest?.binding_kinds?.find((k) => k.kind === b.kind) || { kind: b.kind }));
      // The binding panel below states a stopped delivery's cause with its next step; the page does not say it again.
      const causeInPanel = c.attentionCause && visible.some((b) => {
        const bd = model.bindingDelivery(b);
        return bd && model.isParked(bd) && bd.failure?.code === c.attentionCause.code && !b.unresolvedImport;
      });
      const removal = removalState(c);
      const retireFirst = removableConsumer(c) && removal.blocked && c.retireDeliveryId;
      const retention = may('manage') && !api.isSample() && linkButton('Review versions', `#consumers/retention?consumer=${encodeURIComponent(c.id)}`);
      const rename = renamableConsumer(c) && button(html`Rename…<span class="visually-hidden"> ${c.name}</span>`, { action: 'rename-consumer', data: { id: c.id } });
      return html`${title(c.name, c.adapter, html`${rename}${retention}${addBinding}`)}
        ${facts([
          ['Environment', environment(c.environment)],
          ['State', c.paused ? chip('neutral', 'Paused') : c.attention ? chip(V.causes.tone(c.attentionCause, 'warning') === 'error' ? 'error' : 'warning', 'Attention') : chip('neutral', 'Scheduling enabled'), c.attentionCause ? '' : c.attention],
          ['Bindings', c.bindings.length],
          ...(c.agentPlatform ? [['Agent platform', c.agentPlatform === 'windows' ? 'Windows' : 'Linux']] : []),
        ])}
        ${!c.paused && c.attention && c.attentionCause && !causeInPanel && V.causes.block(c.attentionCause, { wide: true, text: c.attention, tone: 'warning', key: c.id, consumerHref: `#consumers/${c.id}`, step: !retireFirst && (!scoped || c.attentionCause.code === 'credential_rejected'), credentialHref: c.profile ? `#consumers/connections/${c.profile.id}` : '#consumers/connections' })}
        ${c.worker && html`<p>Host <a href="${hostHref(c.worker)}">${c.worker.hostname}</a></p>`}
        ${hold && inspectOnlyNotice(c, hold, { checkFirst: visible.some(b => model.nextStep(b, c).kind === 'setup') })}
        ${windowPanel(c)}
        <h2 class="section-heading">${binding ? 'Selected binding' : 'Bindings and what each one serves'}</h2>
        ${!binding && kinds.length > 1 && html`<details class="destination" data-detail="consumer-coverage">
          <summary>Which services can receive a renewal?</summary>
          <p>Automatic delivery targets the bindings for the renewed certificate. Services that share a binding can change together.</p>
          <p class="hint">These counts include all certificates on this consumer. A binding is a configured destination, not proof of delivery.</p>
          <ul class="spaced-list">${kinds.map((kind) => {
            const count = c.bindings.filter(b => b.kind === kind.kind).length;
            return html`<li>${model.placeLabel(kind)} · <strong>${count === 0 ? 'No bindings' : count === 1 ? '1 binding' : `${count} bindings`}</strong></li>`;
          })}</ul>
        </details>`}
        ${c.manifest?.binding_kinds?.some(k => k.kind === 'app_proxy_custom_domain') && html`<p class="hint">Application ownership controls access in Entra. Inventory never adds or removes bindings. Open a row to manage its binding.</p>`}
        ${binding && html`<p><a href="#consumers/${c.id}">View all bindings (${c.bindings.length})</a></p>`}
        ${binding && !visible.length ? html`<p class="notice">This binding is no longer available.</p>` : visible.length
          ? visible.map((b) => visible.length <= 2 || b === firstPrimary || model.isParked(model.bindingDelivery(b)) || b.unresolvedImport
            ? bindingPanel(c, b, b === firstPrimary, route)
            : html`<details class="destination" data-detail="binding-${b.id}"><summary>${bindingSummary(b)}</summary>${bindingPanel(c, b, false, route)}</details>`)
          : html`<section class="panel">${empty('No bindings', c.paused
              ? 'Scheduling is paused, so nothing is delivered here automatically. A binding is one place on this system where a certificate is selected.'
              : 'A binding is one place on this system where a certificate is selected, with the endpoints that prove it.',
            may('manage') ? linkButton('Add a binding', `#consumers/${c.id}/bind`, c.paused || retireFirst ? '' : 'primary')
              : c.teamManaged ? button('Add a binding', { action: 'team-binding-new', data: { id: c.id }, tone: c.paused ? '' : 'primary' }) : '')}</section>`}
        ${c.profile ? V.connections.panel(c.profile, c.manifest, c.worker, c) : scoped
          ? c.connection && panel('Connection', html`<p>${c.connection}</p>`)
          : panel('Connection', html`<p>${c.connection}</p><p><a href="#consumers/connections">Open connections</a></p>`)}
        ${panel('About this system', html`<ul class="plain spaced">
          ${c.capabilities.map((text) => html`<li>${text}</li>`)}
          <li>${storeOnly ? 'Store bindings have no live TLS listener. The agent confirms each installation by reading the store back; nothing here is shown as verified.' : c.verificationNote}</li>
        </ul>
        <div class="admin-zone-row">${button(c.paused ? 'Resume scheduling' : 'Pause scheduling', { action: 'pause-consumer', data: { id: c.id, paused: String(!c.paused) }, allowed: may('manage') || c.teamManaged, reason: V.ui.role() === 'scoped' ? 'Manage access to the owner team is required.' : roleReason('manage') })}
        <span class="muted">${c.paused ? 'Paused: new versions are not delivered here automatically.' : 'Pausing stops the automatic delivery of new versions to this system. What it serves now stays.'}</span></div>`)}
        ${removableConsumer(c) && (c.actions?.archive?.allowed
          ? html`<section class="admin-zone" aria-labelledby="remove-consumer-heading">
            <h2 id="remove-consumer-heading">Remove this consumer</h2>
            <p>All deliveries are closed. You can remove ${c.name} and reuse its name. Delivery history and installed certificates stay in place.</p>
            ${button('Remove from inventory…', { action: 'archive-consumer', data: { id: c.id }, tone: 'danger' })}
          </section>`
          : retireFirst
          ? html`<section class="admin-zone" aria-labelledby="remove-consumer-heading">
            <h2 id="remove-consumer-heading">Close the stopped delivery first</h2>
            <p>This attempt changed nothing on the target. Open it and choose <strong>Retire delivery…</strong>, then return here to check removal again. No delivery approval is needed.</p>
            ${linkButton('Review stopped delivery', `#deployments/${retireFirst}`, 'primary')}
          </section>`
          : removal.blocked
          ? html`<section class="admin-zone" aria-labelledby="remove-consumer-heading">
            <div class="panel-title"><h2 id="remove-consumer-heading">Retire or pause this consumer</h2>${chip('warning', 'Admin only')}</div>
            <p>${removal.text}</p>
            <div class="admin-zone-row">${c.paused ? chip('neutral', 'Paused') : ''}
              ${button(html`Remove consumer…<span class="visually-hidden"> ${c.name}</span>`, { action: 'remove-consumer', data: { id: c.id }, tone: 'danger', allowed: false, reason: removal.reason })}</div>
          </section>`
          : html`<section class="admin-zone" aria-labelledby="remove-consumer-heading">
            <div class="panel-title"><h2 id="remove-consumer-heading">Remove this consumer</h2>${chip('warning', 'Admin only')}</div>
            <p>${removal.known ? `Nothing holds ${c.name} now. Removing checks again: if something holds it by then, nothing is removed and the reason is shown. Retired attempts stay in delivery history.` : removal.unchecked
              ? `${removal.unchecked} If anything still holds ${c.name}, nothing is removed and the reason is shown.`
              : `You can remove an unused consumer. If ${c.name} has a delivery history, VERNIMP keeps it and you can pause it instead.`} The host and installed certificates stay in place.</p>
            <div class="admin-zone-row">${button(html`Remove consumer…<span class="visually-hidden"> ${c.name}</span>`, { action: 'remove-consumer', data: { id: c.id }, tone: 'danger' })}</div>
          </section>`)}`;
    },
  };

  // A consumer the console itself manages, such as its own HTTPS, is removed where it is managed.
  const systemManaged = (c) => !!c.manifest?.capabilities?.in_process || !!c.systemManaged;
  const removableConsumer = (c) => may('manage') && !api.isSample() && !systemManaged(c);
  // Only the label changes, so the same administrators who may remove a consumer may rename it.
  const renamableConsumer = removableConsumer;
  // The server's rule for the name of a consumer or a certificate.
  const OBJECT_NAME = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/;
  // `shown` goes along with the new name, so the server can refuse to overwrite a newer one. `approval` is
  // the standing approval that is given again with the new name (V.approvals.standingRename), if any.
  function renameDialog(kind, shown, explanation, send, approval) {
    const root = openModal(html`<h2 class="break" id="modal-title">Rename ${shown}</h2>
      <p>${explanation}</p>${approval?.summary}
      <div id="rename-${kind}-form"></div>`);
    const host = $(`#rename-${kind}-form`, root);
    V.forms.mount(host, {
      id: `rename-${kind}`, labelledBy: 'modal-title', submit: approval ? 'Rename and approve' : 'Rename', onCancel: closeModal,
      intro: approval?.note, clearAfterAttempt: ['ownPassword'],
      fields: [{ name: 'name', label: 'Name', type: 'text', required: true, value: shown,
        hint: 'Up to 64 letters, digits, spaces, dots, hyphens or underscores. Start with a letter or digit.',
        validate: (value) => {
          const name = String(value).trim();
          if (!OBJECT_NAME.test(name)) return 'Use up to 64 letters, digits, spaces, dots, hyphens or underscores, starting with a letter or digit.';
          return name === shown ? 'Enter a different name, or choose Cancel.' : '';
        } }, ...(approval?.fields || [])],
      onSubmit: ({ name, ...values }) => send({ name: String(name).trim(), currentName: shown }, values, host),
      onSuccess(_result, { name }) {
        closeModal();
        toast(`Renamed to ${String(name).trim()}.${approval ? ' The standing approval covers the new name.' : ''}`, { tone: 'success' });
        return V.app.reload();
      },
    });
    V.ui.focusEditor(root);
  }
  /**
   * Whether removal can succeed, said before anyone types a name. The server's own field wins when it
   * sends one (removable, removalBlockedReason); otherwise bindings and the deliveries this page read
   * decide. Unknown history is not called removable: the server still refuses, and the dialog then
   * offers Pause.
   */
  const REMOVAL_REASONS = {
    has_bindings: (c) => [`${c.name} still has bindings. Remove them first, or pause scheduling to stop automatic deliveries.`, 'Cannot remove: bindings remain.'],
    has_delivery_history: (c) => [`${c.name} has past deliveries, so VERNIMP keeps it for its history and cannot remove it. Pause scheduling to stop automatic deliveries; installed certificates stay unchanged.`, 'Cannot remove: delivery history is recorded.'],
    active_delivery: (c) => [`A delivery to ${c.name} is in progress. Wait for it to finish, or pause scheduling.`, 'Cannot remove: a delivery is in progress.'],
  };
  /**
   * What frees the consumer, for each thing the server's answer names. Pausing only stops automatic
   * deliveries, so it is offered only where bindings hold the consumer; recorded deliveries keep it for good
   * and the server already says so. A job, a request, an approval (a standing renewal approval included)
   * or a discovery claim is settled where it lives; pausing would not free the consumer from it.
   */
  const REMOVAL_STEPS = [
    [/\bbindings?\b/i, 'Remove its bindings first. To stop automatic deliveries meanwhile, pause scheduling; installed certificates stay unchanged.'],
    [/\bopen jobs?\b/i, 'Let its open jobs finish, or settle them on the Jobs page.'],
    [/\bopen certificate requests?\b/i, 'Let the certificate requests that deliver here finish, or reject them on the Requests page.'],
    [/\bactive approvals?\b/i, 'Revoke the approvals that name it on the Approvals page, a standing renewal approval included, or let them expire.'],
    [/\bdiscovery claims?\b/i, 'Dismiss the discovery claims that propose a binding here.'],
  ];
  /** Whether the refusal names bindings or recorded deliveries: only then does pausing stop something. */
  const pauseHelps = (said) => /\bit has (?:a|\d+) bindings?\b|\b\d+ bindings?\b|history keeps/i.test(said);
  const removalSteps = (said) => REMOVAL_STEPS.filter(([pattern]) => pattern.test(said)).map(([, step]) => step);
  function removalState(c) {
    // The detail of one consumer carries the server's own answer (actions.remove), counted from what
    // still holds it now. It decides; the guesses below only cover an answer without it.
    const server = c.actions?.remove;
    if (server && typeof server.allowed === 'boolean') {
      if (server.allowed) return { blocked: false, known: true };
      const said = V.forms.plain(server.reason || '') || `${c.name} is still in use.`;
      // The server could not tell (a check it could not read, or a hold it could not count): removing asks
      // again and refuses with the reason, so the button stays usable and nothing here says it will succeed.
      if (/could not be checked|Removing it says|Trying it says/i.test(said)) return { blocked: false, known: false, unchecked: said };
      return { blocked: true, code: 'server', text: [said, ...removalSteps(said)].join(' '), reason: `Cannot remove: ${said}` };
    }
    const code = c.removable === false ? (c.removalBlockedReason || 'has_delivery_history')
      : c.bindings?.length ? 'has_bindings'
      : c.deliveryHistory === true ? 'has_delivery_history' : '';
    if (code) {
      const [text, reason] = (REMOVAL_REASONS[code] || REMOVAL_REASONS.has_delivery_history)(c);
      return { blocked: true, code, text, reason };
    }
    return { blocked: false, known: c.removable === true || c.deliveryHistory === false };
  }
  /** The server's refusal in words for the person who asked, with what to do next. */
  function consumerRemovalFailure(error, consumer) {
    if (error?.status === 409) {
      // The refusal names every hold with its own way out; it is shown as the server words it, never
      // narrowed to one cause it does not name.
      const said = V.forms.plain(error.message || '').replace(/^consumer\s+"[^"]*"\s+is still in use and was not removed:\s*/i, 'Still in use: ').replace(/\)$/, ').');
      return html`<strong>${consumer.name} couldn’t be removed.</strong> ${said || 'It is still in use.'} Nothing was changed.`;
    }
    if (error?.status === 404) return html`<strong>This consumer no longer exists.</strong> Someone may have removed it already. <a href="#consumers">Open Consumers</a> to check.`;
    if (error?.status === 403) return html`<strong>${consumer.name} was not removed.</strong> ${roleReason('manage')}`;
    return V.forms.explain(error);
  }

  // ---- actions on certificates and consumers --------------------------------------------------
  const refresh = () => V.app.reload();
  const find = (button) => {
    const reviewed = V.firstSetup?.reviewFor?.(button);
    if (reviewed) return reviewed;
    const c = current();
    const consumer = c?.id === button.dataset.consumer ? c : c?.setupConsumer?.id === button.dataset.consumer
      ? c.setupConsumer : c?.rows?.find((r) => r.consumer.id === button.dataset.consumer)?.consumer;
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
  // The target may supply the probe address only when the agent plans the delivery.
  function plannedCheck(b, kind) {
    if (model.noLiveCheck(b, kind)) return 'Readback only';
    if (b.params?.dc_fqdn) return `${b.params.dc_fqdn}:636`;
    return b.verification === 'probe' || kind?.endpoint_from_target
      ? 'The target supplies the address for the live check.' : 'No live endpoint';
  }
  function destinationReview(b, manifest) {
    const kind = manifest?.binding_kinds?.find(k => k.kind === b.kind);
    const p = b.params || {};
    const service = [p.role, p.site, p.hostname, p.unit, p.address, p.application_object_id,
      p.certificate_path, p.fullchain_path, p.combined_path, p.pkcs12_path, p.friendly_name].filter(Boolean).join(' · ');
    const addresses = b.endpoints?.map(e => `${e.host}:${e.port}${e.sni && e.sni !== e.host ? ` (${e.sni})` : ''}`).join(', ');
    const check = !kind?.endpoint_from_target && addresses || plannedCheck(b, kind);
    return html`<strong>${service || b.label}</strong>${service && html` · ${b.label}`}<small>${check}</small>`;
  }
  const deliveryScope = (consumer, binding) => {
    const destinations = consumer.bindings.filter((b) => b.certificateId === binding.certificateId);
    return html`${V.connections.identitySummary(consumer.profile)}
      ${destinations.some(b => b.firstDelivery === 'hold') && html`<p class="notice">Confirming delivery releases the first delivery hold for every listed binding. Preview leaves the holds in place.</p>`}
      ${destinations.length === 1 ? html`<p>Applies to ${destinationReview(binding, consumer.manifest)}</p>`
        : html`<p class="notice"><strong>One delivery covers all ${destinations.length} bindings of this certificate on ${consumer.name}.</strong> Start it once. Services sharing a host may change together.</p>
          <ul class="spaced-list">${destinations.map((b) => html`<li class="break">${destinationReview(b, consumer.manifest)}</li>`)}</ul>`}`;
  };
  const changesTable = (preview, consumer) => preview.changes?.length ? table(['Location', 'Current fingerprint', 'New fingerprint'],
    preview.changes.map((change) => [html`<code class="break">${change.what}</code>`, change.from ? fingerprint(change.from) : consumer.manifest?.capabilities.in_process ? 'Default console selection' : 'Nothing selected', fingerprint(change.to)]),
    'All planned binding changes') : html`<p>No selection changes reported.</p>`;
  const rollbackReceipts = (root) => Object.fromEntries([...root.querySelectorAll('[data-lossy-rollback]:checked')]
    .map((input) => [input.dataset.lossyRollback, input.value]));

  // The plain notes also serve older clients. Keep any note outside the
  // bounded review, including when a device reports more uses than fit.
  function previewNotes(preview) {
    const shown = new Set(may('manage') ? preview.coverage?.objects?.flatMap(o => o.other || []) : []);
    const notes = preview.notes.filter(note => !shown.has(note));
    return notes.length ? html`<ul class="plain spaced">${notes.map(n => html`<li class="break">${n}</li>`)}</ul>` : '';
  }

  function coverageUse(use, consumer, binding) {
    const [kind, query, extra] = use.key.split('?');
    const place = model.bindingKinds(consumer, consumer.manifest).find(k => k.kind === kind);
    const params = new URLSearchParams(query);
    const label = place ? [model.placeLabel(place), ...[...params].map(([k, v]) => `${k} = ${v}`)].join(' · ') : use.key;
    const canDraft = use.state === 'unpaired' && place && binding.certificateId && extra === undefined &&
      [...params].every(([k]) => place.params?.includes(k) && params.getAll(k).length === 1) &&
      (place.params || []).every(k => params.get(k) || place.optional_params?.includes(k));
    const status = {
      replaced: 'Replaced by this delivery',
      retained: 'Binding included, this entry stays',
      paired: use.consumerId === consumer.id ? 'Bound to another certificate' : 'Bound on another consumer',
      unpaired: canDraft ? 'Needs a separate binding' : 'Check service details',
      uncertain: 'Selection or binding uncertain',
    };
    let action = '';
    if (use.consumerId && use.bindingId) {
      const owner = consumer.id === use.consumerId && consumer.bindings.find(b => b.id === use.bindingId);
      const href = bindingHref({ id: use.consumerId }, { id: use.bindingId });
      action = html`<a href="${href}" ${href === V.current.hash && html`data-action="cancel-editor"`}>Review binding<span class="visually-hidden"> for ${label}</span></a>${owner?.certificateName && html` · ${owner.certificateName}`}`;
    } else if (canDraft) {
      const draft = new URLSearchParams({ certificate: binding.certificateId, kind, place: use.key });
      if (consumer.connectionProfileId) draft.set('connection', consumer.connectionProfileId);
      action = html`<a href="#consumers/${encodeURIComponent(consumer.id)}/bind?${draft}">Review new binding<span class="visually-hidden"> for ${label}</span></a>`;
    }
    return html`<div><dt>${status[use.state] || 'Check binding ownership'}</dt>
      <dd>${label}
        ${use.state === 'retained' && html`<small>Check the other entries in this list on the device.</small>`}
        ${use.state === 'unpaired' && use.multiple && html`<small>Review the full list. A binding can replace at most one entry.</small>`}
        ${use.state === 'uncertain' && html`<small>Check the selection on the device and preview again.</small>`}
        <div>${action || 'Check this service and its bindings before continuing.'}</div>
      </dd></div>`;
  }

  function coverageReview(coverage, consumer, binding) {
    if (!may('manage') || !coverage?.objects?.length) return '';
    const limits = {
      unavailable: 'No usage report was available for this object.',
      limited: `The device review reached its limit of ${coverage.reportLimit} usage reports before this object.`,
      incomplete: 'The usage report was incomplete or differed from the selections or reference count. Check remaining uses on the device.',
    };
    return html`<h4>What may still use another certificate</h4>
      <p>Review each service on this connection. Opening a binding leaves this preview without delivering. Preview again after any changes.</p>
      <p>Check the device before removing any certificate. Its reports can omit uses or identify only a table and field.</p>
      ${coverage.partialSelectors && html`<p class="notice">Some selections were missing, ambiguous or changed during preview. Check them on the device.</p>`}
      ${coverage.truncated && html`<p class="notice">Only part of this review fits here. Check the full inventory on the device.</p>`}
      ${coverage.objects.map(o => html`<p class="break"><strong>${o.object}</strong> · ${o.replaced ? 'Selected for replacement' : 'Another stored version'}</p>
        ${o.uses?.length ? html`<dl class="definition">${o.uses.map(use => coverageUse(use, consumer, binding))}</dl>`
          : o.bindings?.length > 0 && html`<p>Supported selections that stay in place</p>
            <dl class="definition">${o.bindings.map(key => coverageUse({ key }, consumer, binding))}</dl>`}
        ${o.other?.length > 0 && html`<p>Unsupported or unrecognized uses</p>
          <ul class="spaced-list">${o.other.map(note => html`<li class="break">${note}</li>`)}</ul>`}
        ${o.report === 'read' && !coverage.partialSelectors && !coverage.truncated && !o.uses?.length && !o.bindings?.length && !o.other?.length && html`<p>No other uses were reported in these reads.</p>`}
        ${o.report !== 'read' && html`<p class="notice">${limits[o.report] || limits.unavailable}</p>`}`)}`;
  }

  function deliveryDetails({ consumer, binding, version, expectedFingerprint }) {
    return async () => {
      const number = typeof version === 'function' ? version() : version;
      const [p, policy] = await Promise.all([
        api.call('preview', { params: { id: consumer.id }, body: { bindingId: binding.id, versionNumber: number } }),
        V.ui.role() === 'scoped' ? null : api.call('policy'),
      ]);
      const change = p.change; // the asked-for binding only; null when it already selects the version
      if (expectedFingerprint && (!Array.isArray(p.changes) || p.changes.some(ch => ch.to !== expectedFingerprint)))
        throw new api.ApiError('The preview does not match the selected version. Reopen the certificate.', { status: 409 });
      const newest = binding.versions.find((v) => v.number === number);
      const kind = consumer.manifest?.binding_kinds?.find(k => k.kind === binding.kind);
      const receipts = Object.entries(p.lossyRollbackAcknowledgements || {});
      const notice = rollbackNotice(consumer);
      // Without a receipt too: replacing an expired certificate needs no consent, but it cannot come back.
      const lossy = receipts.length > 0 || !!notice && p.notes.some((n) => n.endsWith(notice));
      return html`<h4>What will change on ${consumer.name}</h4>
        ${p.observedAt && html`<p>Host inspection from ${when(p.observedAt)}. The agent checks again before writing.</p>`}
        ${changesTable(p, consumer)}
        ${coverageReview(p.coverage, consumer, binding)}
        <h4>Details for ${binding.label}</h4>
        <dl class="definition approval-change">
          <div><dt>Place</dt><dd><code>${binding.kind}</code>${Object.keys(binding.params || {}).length ? html` · ${Object.entries(binding.params).map(([k, v]) => `${k}: ${v}`).join(', ')}` : ''}</dd></div>
          <div><dt>Selected now</dt><dd>${change?.from ? html`The certificate with fingerprint <code>${shortFp(change.from)}…</code>` : p.notes.some((n) => /already selects/.test(n)) ? 'This version is already selected here.' : consumer.manifest?.capabilities.in_process ? 'Default console selection.' : 'Nothing is selected here.'}</dd></div>
          <div><dt>Selected afterwards</dt><dd>${newest ? `Version ${newest.number}` : 'The new version'} as <code>${p.objectName}</code>, ${p.objectExists ? 'which is already on the system' : 'which is put on the system first'}${change?.to ? html`; fingerprint <code>${shortFp(change.to)}…</code>` : ''}</dd></div>
          <div><dt>Checked afterwards</dt><dd>${!kind?.endpoint_from_target && binding.endpoints?.length ? html`${binding.endpoints.map((e) => html`<code>${e.host}:${e.port}</code> `)}<small>VERNIMP connects to each and sees which certificate it serves.</small>` : plannedCheck(binding, kind)}</dd></div>
          <div><dt>Rollback</dt><dd>${!change ? 'No change to this binding. Review the other destinations above.' : lossy ? notice : change?.from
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
        ${previewNotes(p)}`;
    };
  }

  /** What happens to delivery after an order, honest about hosts that only read. */
  function issueDeliveryText(c) {
    const rows = c.rows || [];
    const held = [...new Map(rows.map((r) => model.deliveryHold(r.consumer)).filter((h) => h?.mode === 'inspect').map((h) => [h.host.id, h.host.hostname])).values()];
    const next = (c.currentVersion || 0) + 1;
    if (rows.length && held.length && rows.every((r) => model.deliveryHold(r.consumer)?.mode === 'inspect'))
      return `Version ${next} will be stored in VERNIMP. Delivery waits until ${held.join(', ')} ${held.length === 1 ? 'is' : 'are'} switched from inspect only to delivery mode.`;
    if (held.length)
      return `After issuance, VERNIMP schedules delivery to eligible bindings. Bindings on inspect-only hosts (${held.join(', ')}) wait until delivery is allowed.`;
    if (!rows.length) return 'The new version is stored in VERNIMP. Add a binding to deliver it.';
    return 'After issuance, VERNIMP schedules delivery to eligible bindings. Follow delivery and live checks on the consumer page.';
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
        <p>${c.paused ? 'Automatic delivery is paused. Review the new version before resuming renewal or delivering it manually.' : issueDeliveryText(c)}</p>`,
      confirm: 'Issue',
      done: 'Order started.',
      question: { action: 'issue', certificateId: button.dataset.id },
      subjects: c?.id === button.dataset.id ? subjectsOf({ certificate: c }) : [],
      request: () => ['issue', { params: { id: button.dataset.id } }],
      after: context?.reload || refresh,
      hasKey: false,
    });
  });
  function reissueLater(c, issueText) {
    return {
      label: 'Reissue only, deliver later',
      heading: `Reissue ${c.name}`,
      body: html`<p>${issueText} Deliver the new version when you are ready.</p>`,
      confirm: 'Reissue only',
      question: { action: 'force_renew', certificateId: c.id },
      declaredNeed: null,
      request: () => ['forceRenew', { params: { id: c.id }, body: { delivery: 'later' } }],
    };
  }
  // The page behind an open dialog is covered, and so is a toast. The dialog says what failed.
  function renewalError(button, text) {
    const node = button.isConnected && $('#renewal-options-error', button.closest('dialog'));
    if (!node) return text && toast(text, { tone: 'error' });
    node.textContent = text;
    // The button was disabled while it worked, which drops the focus.
    if (text) button.focus();
  }
  // One dialog at a time. The next one may listen for close, so it opens after this one has closed.
  async function leaveRenewalOptions(modal, certificateId) {
    const closed = new Promise((resolve) => modal.addEventListener('close', resolve, { once: true }));
    V.ui.requestModalClose();
    await closed;
    return !modal.open && current()?.id === certificateId;
  }
  V.renewalDaysField = (c, revision = false) => {
    const range = c.renewalTimingRange;
    if (range?.automaticOnly) return { name: 'renewBeforeDays', column: revision ? 'right' : undefined,
      type: 'display', label: 'Renewal', flag: false, value: 'Automatic', hint: range.reason };
    const { min = 1, max = 365 } = range || {};
    const bounds = min === max ? `${min}` : `${min} to ${max}`;
    const hint = !c.currentVersion ? 'Enter up to 365 days. VERNIMP checks the number against the certificate’s lifetime after issuance.'
      : range ? `${bounds} days before expiry.` : 'The allowed number depends on the certificate’s lifetime.';
    return { name: 'renewBeforeDays', type: 'number', label: revision ? 'Renewal days before expiry' : 'Days before expiry',
      column: revision ? 'right' : undefined, required: !revision, min, max, value: c.renewBeforeDays || '',
      hint: revision ? `${hint} Leave blank for automatic renewal.` : hint };
  };

  V.actions.register('renewal-timing', async (button) => {
    const modal = button.closest('dialog');
    const c = current();
    if (!modal?.open || c?.id !== button.dataset.id || !managesCertificate(c)) return;
    if (!await leaveRenewalOptions(modal, c.id)) return;
    const manual = manualSigning(c);
    const shown = c.renewBeforeDays || 0;
    const days = V.renewalDaysField(c);
    const only = c.renewalTimingRange?.automaticOnly;
    const root = openModal(html`<h2 id="modal-title" tabindex="-1">Change renewal timing</h2>
      <p class="break">${c.name}</p>
      <p>${manual ? 'If the new day has already passed, VERNIMP prepares the CSR at its next check.'
        : 'Saving places no order. If the new day has already passed, renewal is due at the next check. Approvals apply as before.'}</p>
      <div id="renewal-timing-form"></div>`);
    V.forms.mount($('#renewal-timing-form', root), {
      id: 'renewal-timing', labelledBy: 'modal-title', submit: 'Save', onCancel: closeModal,
      fields: manual ? [{ ...days, label: 'Prepare renewal this many days before expiry', hint: '1 to 365 days.' }] : only ? [days] : [
        { name: 'renewalMode', label: 'When to renew', type: 'select', required: true, noPlaceholder: true, value: shown ? 'override' : 'auto', options: RENEWAL_MODES },
        { ...days, showWhen: (v) => v.renewalMode === 'override' },
      ],
      async onSubmit(v) {
        try {
          return await api.call('setRenewalTiming', { params: { id: c.id }, body: {
            renewBeforeDays: manual || v.renewalMode === 'override' ? Number(v.renewBeforeDays) : 0, currentRenewBeforeDays: shown } });
        } catch (error) {
          // A new version may have changed the range while the dialog was open.
          const hint = $('#renewal-timing-renewBeforeDays-hint', root);
          if (error.status === 400 && hint && v.renewalMode === 'override') hint.textContent = 'Reload the certificate to see the latest range.';
          throw error;
        }
      },
      onSuccess() {
        closeModal();
        toast('Renewal timing saved.', { tone: 'success' });
        return refresh();
      },
    });
    V.ui.focusEditor(root);
  });
  V.actions.register('force-renew', async (button) => {
    const c = current();
    const certificateId = button.dataset.id;
    const modal = button.closest('dialog');
    if (!modal?.open || c?.id !== certificateId) return;
    const previewQuestion = { action: 'reissue_deliver', certificateId };
    const request = (body) => ['forceRenew', { params: { id: certificateId }, body }];
    const issueText = c.issuingCa ? 'The CA signs a new version.' : 'A new CA order counts against the CA’s rate limits.';
    const later = reissueLater({ id: certificateId, name: button.dataset.name }, issueText);
    let preview;
    if (may('manage')) {
      button.disabled = true;
      renewalError(button, '');
      try {
        preview = await V.approvals.need(previewQuestion);
        button.disabled = false;
      } catch (error) {
        button.disabled = false;
        renewalError(button, V.forms.explain(error, { write: false }));
        return;
      }
    }
    if (!modal.open || !button.isConnected) return;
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
    if (!await leaveRenewalOptions(modal, certificateId)) return;
    return pieces.confirmAction({
      ...spec,
      done: 'Reissue started.',
      subjects: [...subjectsOf({ certificate: c }), ...(c.rows || []).map(({ consumer, binding }) => ({ type: 'binding', id: binding.id, name: `${consumer.name} · ${binding.label}` }))],
      after: refresh,
    });
  });
  V.actions.register('show-renewal', (el) => {
    const c = current();
    if (!c || c.id !== el.dataset.id || c.archived || !managesCertificate(c)) return;
    const recovery = c.issueJob ? model.issueRecovery(c.issueJob, c.adcsRequest) : c.adcsRequest?.canRecover ? 'adcs_recover' : '';
    const reissueHold = orderActive(c.issueJob) ? 'An order is already in progress.'
      : recovery === 'adcs_recover' ? 'Review the existing AD CS request first.'
      : recovery === 'collect' ? 'Collect the submitted order first.' : '';
    const manual = manualSigning(c);
    // Closing returns focus to the button that opened the dialog, also where a click does not focus it.
    el.focus({ preventScroll: true });
    const note = c.paused || manual || (c.renewalSource !== 'held' && !PLAN_NOTES[c.renewalProblem]) ? renewalTiming(c)
      : c.renewalSource === 'held' ? 'Automatic orders are on hold. Use Reissue after repairing the CA account. A new account requires a new CA profile, certificate and binding review.' : '';
    const root = openModal(html`<h2 id="modal-title" tabindex="-1">Renewal options</h2>
      <p class="break">${c.name} ${!c.teamManaged && chip('warning', 'Admin only')}</p>
      ${facts([[manual ? 'CSR preparation' : 'Renewal starts', V.ui.certificateSchedule(c), note]])}
      ${manual ? '' : c.issuingCa ? html`<p><strong>Reissue</strong> asks the CA to sign a new certificate version now.</p>`
        : html`<p><strong>Reissue</strong> creates a new certificate version and counts against the CA’s rate limits. To send an existing version again, use Redeploy a version under Where it is delivered.</p>`}
      <p><strong>Change timing</strong> ${manual ? 'sets how many days before expiry VERNIMP prepares the next CSR.' : 'sets how many days before expiry VERNIMP renews, or follows the default renewal time.'}</p>
      ${!c.paused && html`<p><strong>Pause renewal</strong> stops automatic renewal and delivery. Work already queued can continue.</p>`}
      <p class="form-error" id="renewal-options-error" role="alert"></p>
      <div class="admin-zone-row">
        ${!manual && button('Reissue…', { action: 'force-renew', data: { id: c.id, name: c.name }, allowed: !!c.actions.forceRenew?.allowed && !reissueHold && c.versions.length > 0,
          reason: !c.versions.length ? 'Issue the certificate first. Reissue replaces an existing version.' : reissueHold || c.actions.forceRenew?.reason || roleReason('manage') })}
        ${button('Change timing…', { action: 'renewal-timing', data: { id: c.id } })}
        ${button(c.paused ? 'Resume renewal' : 'Pause renewal', { action: 'pause-certificate', data: { id: c.id, paused: String(!c.paused) } })}
      </div>
      <div class="dialog-footer">${button('Close', { action: 'cancel-editor' })}</div>`);
    $('#modal-title', root).focus();
  });
  V.actions.register('pause-certificate', async (button) => {
    const paused = button.dataset.paused === 'true';
    button.disabled = true;
    renewalError(button, '');
    try {
      await api.call('pauseCertificate', { params: { id: button.dataset.id }, body: { paused } });
    } catch (error) {
      button.disabled = false;
      renewalError(button, V.forms.explain(error));
      return;
    }
    // Escape may have closed the dialog, or another one may be open by now.
    if (button.isConnected && button.closest('dialog')?.open) V.ui.requestModalClose();
    toast(paused ? 'Renewal paused.' : 'Renewal resumed.', { tone: 'success' });
    return refresh();
  });
  V.actions.register('rename-certificate', async (el) => {
    const c = current();
    if (!c || c.id !== el.dataset.id || !renamableCertificate(c)) return;
    const heading = html`<h2 class="break" id="modal-title" tabindex="-1">Rename ${c.name}</h2>`;
    const root = openModal(html`${heading}<p class="muted" role="status">Checking for a standing approval…</p>`);
    const opening = root.firstElementChild;
    const stop = (message) => {
      put(root, html`${heading}${message}<div class="dialog-footer"><button type="button" id="action-cancel">Close</button></div>`);
      $('#action-cancel', root).onclick = closeModal;
      $('#action-cancel', root).focus();
    };
    let approval, problem;
    try { approval = await V.approvals.standingRename(c); } catch (error) { problem = error; }
    if (!root.closest('dialog').open || root.firstElementChild !== opening) return;
    if (problem) return stop(html`<p class="error-text" role="alert">${V.forms.explain(problem, { write: false })}</p><p>Nothing was changed. Close this dialog and try again.</p>`);
    if (approval?.refused) return stop(html`<p>A standing approval lets VERNIMP renew or deliver this certificate without anyone present. The approval names the certificate, so it has to be given again with a new name.</p>
      <p>Only a global administrator can do this. Ask one to rename the certificate here.</p>`);
    const kept = 'DNS names, versions, bindings, the renewal schedule and history stay with this certificate. Nothing changes at the CA or on any system.';
    if (approval) return renameDialog('certificate', c.name, kept, approval.send, approval);
    renameDialog('certificate', c.name, `Only the name shown in VERNIMP changes. ${kept}`,
      (body) => api.call('renameCertificate', { params: { id: c.id }, body }));
  });
  V.actions.register('pause-consumer', async (button) => {
    const data = current();
    const c = data?.consumers?.find(row => row.id === button.dataset.id) || data;
    if (!c || c.id !== button.dataset.id || button.disabled || button.dataset.paused !== String(!c.paused)) return;
    if (data.consumers && (api.isSample() || systemManaged(c))) return;
    if (!may('manage') && !(data.consumers ? V.teamCanManageConsumer(data.teams, c) : c.teamManaged)) return;
    button.disabled = true;
    try {
      await api.call('pauseConsumer', { params: { id: button.dataset.id }, body: { paused: button.dataset.paused === 'true' } });
      toast(button.dataset.paused === 'true' ? 'Scheduling paused.' : 'Scheduling resumed.', { tone: 'success' });
      await refresh();
    } catch (error) {
      toast(V.forms.explain(error), { tone: 'error' });
    } finally {
      button.disabled = false;
    }
  });
  V.actions.register('delivery-window', (el) => {
    const c = current();
    if (!c || c.id !== el.dataset.id || !may('manage') || api.isSample() || systemManaged(c)) return;
    const w = c.deliveryWindow;
    const root = openModal(html`<h2 class="break" id="modal-title">Maintenance window for ${c.name}</h2>
      <p>Limit when automatic deliveries enter the queue for all bindings on this consumer. Existing jobs, retries, recovery, verification, manual actions and certificate renewal continue as usual.</p>
      <p>Removing the restriction can allow pending work into the queue on the next scheduler pass.</p>
      <div id="delivery-window-form"></div>`);
    const limited = ({ days }) => days !== 'off';
    const host = $('#delivery-window-form', root);
    const form = V.forms.mount(host, {
      id: 'delivery-window', labelledBy: 'modal-title', submit: 'Save window', onCancel: closeModal,
      summary: html`<h3>Queue preview</h3>
        <div id="window-impact" role="status" aria-atomic="true"></div>
        <div class="actions"><button type="button" id="refresh-window-impact">Refresh preview</button></div>`,
      fields: [
        { name: 'days', label: 'Opening days', type: 'select', required: true,
          value: w?.days || (w ? '' : 'off'),
          options: [...(w?.state === 'invalid' ? [{ value: '', label: 'Choose a schedule' }] : []),
            ...Object.entries(windowDays).map(([value, label]) => ({ value, label }))] },
        { name: 'startUtc', label: 'Start', inputType: 'time', required: true, showWhen: limited, value: w?.startUtc || '' },
        { name: 'endUtc', label: 'End', inputType: 'time', required: true, showWhen: limited, value: w?.endUtc || '',
          hint: 'An earlier end time closes the window the next day. Scheduling stops at the end time.',
          validate: (value, all) => value === all.startUtc ? 'Choose an end time different from the start.' : '' },
        { name: 'timeZone', label: 'Time zone', type: 'text', required: true, showWhen: limited,
          value: w ? w.timeZone || 'UTC' : Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
          hint: 'UTC or an IANA name, for example Europe/Vienna. The window follows daylight saving time there.' },
      ],
      onSubmit: ({ days, startUtc, endUtc, timeZone }) => api.call('setDeliveryWindow', { params: { id: c.id },
        body: { current: w?.revision || 'off', days, startUtc: days === 'off' ? '' : startUtc, endUtc: days === 'off' ? '' : endUtc, timeZone: days === 'off' ? '' : timeZone } }),
      onSuccess() {
        closeModal();
        toast('Maintenance window saved.', { tone: 'success' });
        return V.app.reload();
      },
    });
    bindWindowPreview(host, form, c.id);
  });
  V.actions.register('rename-consumer', (el) => {
    const data = current();
    const consumer = data?.consumers?.find((c) => c.id === el.dataset.id) || data;
    if (!consumer || consumer.id !== el.dataset.id || !renamableConsumer(consumer)) return;
    renameDialog('consumer', consumer.name,
      'Only the name shown in VERNIMP changes. Bindings, renewal and delivery schedules, history, approvals and team access stay with this consumer. Nothing changes on the system.',
      (body) => api.call('renameConsumer', { params: { id: consumer.id }, body }));
  });
  V.actions.register('archive-consumer', (el) => {
    const c = current();
    if (!c || c.id !== el.dataset.id || !removableConsumer(c) || !c.actions?.archive?.allowed) return;
    return pieces.confirmAction({
      heading: `Remove ${c.name} from inventory?`,
      body: html`<p>You can reuse the name. You can still see past deliveries under Deliveries. This leaves the connection, host and installed certificates unchanged.</p>
        <p>To deliver here again, add a new consumer and choose its bindings.</p>`,
      confirm: 'Remove from inventory', tone: 'danger', hasKey: false,
      request: () => ['archiveConsumer', { params: { id: c.id }, body: { name: c.name } }],
      done: 'Consumer removed. Delivery history is still available.',
      after: () => { V.app.refreshAlerts?.(); location.hash = '#consumers'; },
    });
  });
  V.actions.register('remove-consumer', (el) => {
    const consumer = current();
    if (!consumer || consumer.id !== el.dataset.id || !removableConsumer(consumer) || removalState(consumer).blocked) return;
    const bindings = consumer.bindings || [];
    openModal(html`<h2 id="modal-title">Remove ${consumer.name}?</h2>
      <p>This removes the consumer from inventory and frees its name. Retired attempts stay in delivery history. Its connection, host and installed certificates stay in place.</p>
      ${bindings.length ? html`<p>${consumer.name} still has ${bindings.length === 1 ? 'one binding' : bindings.length + ' bindings'}:</p>
        <ul class="plain">${bindings.map((b) => { const { title } = bindingIdentity(b); return html`<li class="break"><strong>${title}</strong> · ${b.certificateName}</li>`; })}</ul>
        <p class="notice">VERNIMP keeps a consumer while anything still depends on it, such as a binding or a running delivery. It then says what remains and nothing changes.</p>`
        : html`<p>It has no bindings.</p>`}
      <form id="remove-consumer-form" novalidate>
        <div class="field approval-confirm">
          <label for="remove-consumer-name">Type <strong class="approval-expected break">${consumer.name}</strong> to confirm</label>
          <input id="remove-consumer-name" autocomplete="off" spellcheck="false" autocapitalize="off" aria-required="true" aria-describedby="remove-consumer-error" />
        </div>
        <p class="error-text" id="remove-consumer-error" role="alert" tabindex="-1"></p>
        <div class="dialog-footer" id="remove-consumer-footer">
          <button type="button" id="remove-consumer-cancel">Cancel</button>
          <button type="submit" class="danger" id="remove-consumer-submit" disabled>Remove consumer</button>
        </div>
      </form>`);
    const form = $('#remove-consumer-form');
    const typed = $('#remove-consumer-name');
    const submit = $('#remove-consumer-submit');
    const error = $('#remove-consumer-error');
    const matches = () => typed.value.trim().toLowerCase() === consumer.name.trim().toLowerCase();
    let busy = false;
    typed.addEventListener('input', () => { submit.disabled = busy || !matches(); });
    $('#remove-consumer-cancel').onclick = closeModal;
    typed.focus();
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (busy || !matches()) return;
      busy = true;
      submit.disabled = true;
      submit.textContent = 'Removing…';
      put(error, '');
      try {
        await api.call('removeConsumer', { params: { id: consumer.id } });
      } catch (failure) {
        busy = false;
        submit.textContent = 'Remove consumer';
        submit.disabled = !matches();
        if (failure?.status === 401) return; // the shell asks for the sign-in
        put(error, consumerRemovalFailure(failure, consumer));
        if (failure?.status === 409) {
          // Typing the name again cannot change the answer: offer the way that works instead.
          busy = true;
          submit.disabled = true;
          typed.disabled = true;
          // Pausing frees nothing; it is offered only where it is the useful next step: bindings or recorded
          // deliveries keep the consumer and automatic deliveries would otherwise go on.
          const canPause = !consumer.paused && (may('manage') || consumer.teamManaged) && pauseHelps(failure.message || '');
          put($('#remove-consumer-footer'), html`<button type="button" id="remove-consumer-cancel">${canPause ? 'Cancel' : 'Close'}</button>
            ${canPause && html`<button type="button" class="primary" id="remove-consumer-pause">Pause scheduling</button>`}`);
          $('#remove-consumer-cancel').onclick = closeModal;
          if (!canPause) return $('#remove-consumer-cancel').focus();
          const pause = $('#remove-consumer-pause');
          pause.onclick = async () => {
            pause.disabled = true;
            try {
              await api.call('pauseConsumer', { params: { id: consumer.id }, body: { paused: true } });
              closeModal();
              toast(`Scheduling paused for ${consumer.name}. Installed certificates are unchanged.`, { tone: 'success' });
              refresh();
            } catch (problem) {
              pause.disabled = false;
              put(error, V.forms.explain(problem));
            }
          };
          pause.focus();
          return;
        }
        error.focus();
        return;
      }
      closeModal();
      toast(`${consumer.name} removed. Certificates installed on it are unchanged.`, { tone: 'success', carry: true });
      V.app.refreshAlerts?.();
      location.hash = '#consumers';
    });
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
      initialize_binding: ['Resume the first setup', 'The original approval allows a retry for 24 hours after first use. The agent checks the binding again and stops if it changed.'],
    };
    const [heading, detail] = actions[operation] || ['Retry this job', 'Resumes the original job where it stopped.'];
    const job = current()?.id === button.dataset.job ? current() : current()?.issueJob;
    // A first setup resumes only on its original grant. Asking for a new
    // retry grant would fail before the server could check the existing one.
    const setup = operation === 'initialize_binding';
    const question = setup ? null : button.dataset.question || job?.approvalQuestion;
    const collect = issue && (button.dataset.recovery || job?.issueRecovery) === 'collect';
    if (question?.action === 'standing' && question.certificateId) return V.approvals.standingDialog(question.certificateId);
    return pieces.confirmAction({
      heading,
      body: collect ? html`<p>VERNIMP resumes the submitted order to collect its certificate. No new order is placed.</p>` : issue
        ? html`<p>Resumes the order where it stopped. If the CA has already issued the certificate, nothing is ordered again. If the order never reached that point, a new order may be created at the CA, which counts against its rate limits.</p>`
        : html`<p>${detail} Nothing is ordered from the CA.</p>`,
      confirm: 'Retry',
      done: 'Retry started.',
      question: setup ? null : question?.action === 'retry' ? question : { action: 'retry', jobId: button.dataset.job },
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
    const group = consumer.bindings.filter(b => b.certificateId === binding.certificateId);
    const switching = group.some(b => b.switchPending);
    const reviewed = switching && { bindingSwitch: true, versionId: binding.versions.find(v => v.number === version)?.id,
      previousDeploymentId: '', bindings: group.map(b => b.reviewToken) };
    const hold = model.deliveryHold(consumer);
    if (hold?.mode === 'inspect') return; // the button is disabled; a stale click opens nothing that is certain to fail
    const manifestKind = consumer.manifest?.binding_kinds?.find((k) => k.kind === binding.kind);
    const where = consumer.worker?.hostname || consumer.name;
    const shared = consumer.bindings.some(b => b.id !== binding.id && b.certificateId === binding.certificateId);
    const what = shared
      ? html`<p>VERNIMP delivers stored version ${version} of <strong>${binding.certificateName}</strong> to the destinations below. Review each service and its check before continuing.</p>`
      : model.isStore(manifestKind || { kind: binding.kind })
      ? html`<p>VERNIMP installs stored version ${version} of <strong>${binding.certificateName}</strong> and its private key in LocalMachine\\My on <strong>${where}</strong>, then reads the store back. No service is changed, and there is no live TLS check.</p>`
      : binding.verification === 'probe' || manifestKind?.endpoint_from_target || binding.endpoints?.length
        ? html`<p>VERNIMP uses the stored version ${version} of <strong>${binding.certificateName}</strong> on <strong>${consumer.name}</strong> and checks the endpoints live.</p>`
        : html`<p>VERNIMP uses the stored version ${version} of <strong>${binding.certificateName}</strong> on <strong>${consumer.name}</strong>. This service has no live check configured.</p>`;
    pieces.confirmAction({
      heading: `Deliver version ${version} to ${where}`,
      body: html`${what}
        ${deliveryScope(consumer, binding)}`,
      recover: (error) => error?.cause?.code === 'host_inspect_only' && consumer.worker ? {
        message: `Delivery blocked: ${consumer.worker.hostname} is in inspect-only mode.`,
        detail: `Switch ${consumer.worker.hostname} to delivery mode, then deliver again.`,
        action: may('manage')
          ? { label: 'Allow delivery…', run: () => allowDeliveryNow(consumer.worker) }
          : { label: `Open ${consumer.worker.hostname}`, href: hostHref(consumer.worker) },
      } : null,
      confirm: 'Deliver',
      done: 'Delivery started.',
      question: { action: 'deliver', certificateId: binding.certificateId, consumerId: consumer.id,
        versionId: binding.versions.find((candidate) => candidate.number === version)?.id },
      subjects: subjectsOf({ certificate: { id: binding.certificateId, name: binding.certificateName }, consumer, binding }),
      confirmObject: { type: 'consumer', id: consumer.id },
      details: deliveryDetails({ consumer, binding, version }),
      detailsRequired: !!rollbackNotice(consumer) || !!consumer.manifest?.capabilities.in_process,
      request: (root) => [switching ? 'redeploy' : 'deploy', { params: { id: consumer.id }, body: { bindingId: binding.id, versionNumber: version,
        ...(switching && { review: reviewed }),
        ...(rollbackNotice(consumer) ? { lossyRollbackAcknowledgements: rollbackReceipts(root) } : {}) } }],
      after: refresh,
    });
  });
  V.actions.register('retry-credential-delivery', async (button) => {
    const { connection, consumer: consumerId, deployment: id, job, version } = button.dataset;
    if (button.disabled || !may('manage')) return;
    button.disabled = true;
    try {
      const [consumer, deployment] = await Promise.all([load('consumer', { id: consumerId }), load('deployment', { id })]);
      if (!button.isConnected) return;
      if (consumer.connectionProfileId !== connection || deployment.consumerId !== consumer.id ||
          deployment.id !== id || deployment.jobId !== job || deployment.versionId !== version ||
          !['failed', 'needs_attention'].includes(deployment.state) || deployment.failure?.code !== 'credential_rejected' ||
          !deployment.failure.evidence?.credentialReplaced || deployment.mode !== 'deploy') {
        return toast('The delivery changed. Reload the connection and review it again.', { tone: 'error' });
      }
      const planned = deployment.bindings?.length > 0;
      const targets = consumer.bindings.filter(b => b.certificateId === deployment.certificateId &&
        (!planned || deployment.bindings.some(p => p.bindingId === b.id)));
      if (!targets.length || targets.some(b => !b.reviewToken) || (planned && targets.length !== deployment.bindings.length)) {
        return toast('The destinations changed. Review the bindings on the consumer.', { tone: 'error' });
      }
      const destinations = html`<p><strong>${deployment.certificateName}</strong> will be delivered to ${targets.length === 1 ? 'this binding' : 'all these bindings'}.</p>
        <ul class="spaced-list">${targets.map(b => html`<li class="break">${destinationReview(b, consumer.manifest)}</li>`)}</ul>`;
      confirmDeliveryRetry({ consumer, deployment, name: consumer.name, destinations, recoveryConnectionId: connection,
        reviewedBindings: planned ? undefined : targets.map(b => b.reviewToken) });
    } catch (error) {
      if (button.isConnected) toast(V.forms.explain(error, { write: false }), { tone: 'error' });
    } finally {
      button.disabled = false;
    }
  });

  V.actions.register('retry-delivery', async (button) => {
    const { consumer, binding, deployment: found } = find(button);
    const page = current();
    const deployment = found || (page?.id === button.dataset.deployment ? page : null);
    if (!deployment || (button.dataset.deployment && deployment.id !== button.dataset.deployment) ||
        (button.dataset.version && Number(button.dataset.version) !== deployment.versionNumber)) return;
    const name = consumer?.name || deployment.consumerName;
    const resume = button.dataset.checked === 'rotation' && V.firstSetup?.waitingCause(deployment.failure?.code);
    if (resume && V.firstSetup.needsUpdate(consumer)) return;
    let destinations = '';
    let reviewedBindings;
    if (resume && !deployment.bindings?.length) {
      // The first read can stop before the plan is saved. Retrying then plans
      // every current binding for this certificate, including other services.
      if (!binding || !consumer || consumer.id !== deployment.consumerId || binding.certificateId !== deployment.certificateId) {
        return toast('Open the consumer and check the LDAPS binding again.', { tone: 'error' });
      }
      const problem = button.closest?.('#modal')?.querySelector('#first-setup-problem');
      const stale = () => current() !== page || button.isConnected === false;
      if (button.disabled) return;
      button.disabled = true;
      if (problem) put(problem, html`<p role="status">Loading the delivery destinations…</p>`);
      let live;
      try {
        live = await load('consumer', { id: consumer.id });
      } catch {
        if (stale()) return;
        const message = 'Could not load the delivery destinations. Delivery is still on hold.';
        if (problem) put(problem, html`<p class="notice" role="alert">${message}</p>`);
        else toast(message, { tone: 'error' });
        button.textContent = 'Review delivery again…';
        return;
      } finally {
        button.disabled = false;
      }
      if (stale()) return;
      if (problem) put(problem, '');
      const selected = live.bindings?.find(b => b.id === binding.id && b.certificateId === deployment.certificateId);
      const latest = selected && model.bindingDelivery(selected);
      if (live.id !== consumer.id || !latest || latest.id !== deployment.id || latest.jobId !== deployment.jobId ||
          latest.versionId !== deployment.versionId || latest.versionFingerprint !== deployment.versionFingerprint ||
          latest.state !== deployment.state || latest.bindings?.length || latest.failure?.code !== deployment.failure.code) {
        return toast('This delivery changed. Reopen the consumer and check LDAPS again.', { tone: 'error' });
      }
      const places = live.bindings.filter(b => b.certificateId === deployment.certificateId);
      reviewedBindings = places.map(b => b.reviewToken);
      if (reviewedBindings.some(token => !token)) {
        return toast('The destination list is incomplete. Reload the page and check LDAPS again.', { tone: 'error' });
      }
      destinations = html`<p><strong>${places.length === 1 ? 'Service affected' : `All ${places.length} bindings are included`}</strong></p>
        <ul class="spaced-list">${places.map(b => html`<li class="break">${destinationReview(b, consumer.manifest)}</li>`)}</ul>`;
    }
    confirmDeliveryRetry({ consumer, deployment, name, resume, destinations, reviewedBindings });
  });

  function confirmDeliveryRetry({ consumer, deployment, name, resume, destinations, reviewedBindings, recoveryConnectionId }) {
    pieces.confirmAction({
      heading: resume ? `Resume delivery to ${name}` : `Retry the delivery to ${name}`,
      body: html`<p>VERNIMP reads back the result before repeating a failed step. It <strong>reuses the same certificate</strong> (version ${deployment.versionNumber}) and nothing is ordered from the CA.</p>
        ${deployment.mode === 'import' && html`<p>This job imports the certificate and key. It leaves service selections unchanged.</p>`}
        ${!recoveryConnectionId && deployment.bindings?.length > 1 && html`<p class="notice">This retry covers the original job for all ${deployment.bindings.length} bindings on ${name}.</p>
          <ul class="spaced-list">${deployment.bindings.map((p) => html`<li class="break">${p.binding}</li>`)}</ul>`}
        ${destinations}
        ${recoveryConnectionId ? html`<p>The credential was replaced. Retrying can change the selected certificate on this device.</p>`
          : resume ? html`<p>NTDS Personal now matches port 636. VERNIMP checks the selection again before delivery.</p>`
          : html`<p class="muted">It stopped because: ${model.whyText(deployment) || 'no cause was recorded'}</p>`}`,
      confirm: resume ? 'Resume delivery' : 'Retry',
      done: 'Retry started.',
      question: { action: 'retry', jobId: deployment.jobId },
      subjects: subjectsOf({
        certificate: { id: deployment.certificateId, name: deployment.certificateName },
        consumer: { id: deployment.consumerId, name: name, environment: consumer?.environment },
        job: { id: deployment.jobId, name: `Delivery of ${deployment.certificateName} to ${name}` },
      }),
      confirmObject: { type: 'consumer', id: deployment.consumerId },
      request: () => ['retryDeployment', { params: { id: deployment.id },
        ...(recoveryConnectionId ? { body: { recoveryConnectionId, ...(reviewedBindings && { reviewedBindings }) } }
          : reviewedBindings && { body: { reviewedBindings } }) }],
      after: refresh,
      hasKey: false,
    });
  }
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
    return confirmDeliveryRollback(d);
  });
  function confirmDeliveryRollback(d, options) {
    return pieces.confirmAction({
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
      ...options,
    });
  }
  V.actions.register('redeploy', (button) => {
    const { consumer, binding } = find(button);
    if (!binding) return;
    return confirmRedeploy(consumer, binding);
  });
  function confirmRedeploy(consumer, binding, change) {
    const version = change?.plan.version;
    // The approval dialog can outlive a live check, a pause or the list itself.
    // Re-evaluate the exact next step rather than accepting a new next consumer.
    function checkStep(c) {
      if (change.guard) return change.guard.check();
      const { plan, step } = change;
      if (step.attempted || !plan.busy || plan.reversing || versionPlan(current()) !== plan ||
          c?.id !== plan.certificateId || !mayChange(c))
        throw new api.ApiError('This review is no longer current. Check Jobs.', { status: 409 });
      const next = progressFor(c, plan).find(p => !p.done);
      if (!next?.ready || next.step !== step)
        throw new api.ApiError('Close this review and refresh results. ' + (next?.status || 'The selection changed.'), { status: 409 });
    }
    const chosen = () => version?.number || Number(document.querySelector('#version-select')?.value) || binding.versions[0]?.number;
    // The version this binding serves now, as the last successful delivery recorded it: said plainly and preselected,
    // so a redeploy of the same version is a choice, not a surprise.
    const last = model.bindingDelivery(binding);
    const installed = last?.state === 'succeeded' && last.mode === 'deploy' && !model.superseded(last) ? last.versionNumber : 0;
    const details = deliveryDetails({ consumer, binding, version: chosen, expectedFingerprint: version?.fingerprint });
    return pieces.confirmAction({
      heading: version ? `Deliver version ${version.number} to ${consumer.name}` : `Redeploy an existing version to ${consumer.name}`,
      body: html`<p>Sends a version VERNIMP already holds. Nothing is ordered from the CA.</p>
        ${deliveryScope(consumer, binding)}
        ${version ? versionDiff(installed, version) : html`<label>Version<select id="version-select">${binding.versions.map((v) => html`<option value="${v.number}" ${v.number === installed && html`selected`}>Version ${v.number}${v.number === installed ? ' (installed now)' : ''}, valid until ${date(v.notAfter)}, ${shortFp(v.fingerprint)}…</option>`)}</select></label>
        ${installed ? html`<p class="hint">Version ${installed} is already installed here. Redeploying it installs the same version again; nothing is ordered.</p>` : ''}`}`,
      confirm: 'Redeploy',
      noDefault: true,
      done: 'Redeployment started.',
      question: { action: 'deliver', certificateId: binding.certificateId, consumerId: consumer.id, ...(version && { versionId: version.id }) },
      subjects: subjectsOf({ certificate: { id: binding.certificateId, name: binding.certificateName }, consumer, binding }),
      confirmObject: { type: 'consumer', id: consumer.id },
      details: () => {
        if (change?.step.attempted) throw new api.ApiError('Close this review and check Jobs before making another change.', { status: 409 });
        return details();
      },
      detailsRequired: !!change || !!rollbackNotice(consumer) || !!consumer.manifest?.capabilities.in_process,
      detailsOn: version ? null : '#version-select',
      revalidate: change && (async () => {
        if (change.guard) return change.guard.revalidate();
        checkStep(current());
        const fresh = await views.certificate.load({ id: change.plan.certificateId }).catch(error => {
          if (error.status === 401) throw error;
          throw new api.ApiError('Could not read the latest results. Close this review and refresh results before continuing.');
        });
        checkStep(fresh);
        checkStep(current());
      }),
      recover: change && (error => {
        if (change.step.attempted && [400, 403, 404, 409, 413, 429].includes(error.status)) change.step.refused = true;
      }),
      request: root => {
        if (change) {
          checkStep(current());
          change.step.attempted = true;
        }
        return ['redeploy', { params: { id: consumer.id }, body: { bindingId: binding.id,
          versionNumber: version?.number || Number($('#version-select', root).value),
          ...(change && { review: { versionId: version.id, previousDeploymentId: change.step.previousId, bindings: change.step.tokens } }),
          ...(rollbackNotice(consumer) ? { lossyRollbackAcknowledgements: rollbackReceipts(root) } : {}) } }];
      },
      after: change ? undefined : refresh,
    });
  }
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
  function removalImpact(previous, binding, known) {
    if (!known) return html`<p class="notice">Removing a binding changes the scope of any standing renewal approval for <strong>${binding.certificateName}</strong>. Ask an administrator to review the remaining destinations.</p>`;
    if (!previous) return html`<p>No current standing renewal approval was found for ${binding.certificateName}.</p>`;
    const remaining = previous.bindingIds.filter(id => id !== binding.id).length;
    return html`<p class="notice"><strong>${previous.scopeChanged ? 'The standing approval already needs review.' : 'The standing approval will no longer cover this certificate.'}</strong>
      Review unattended renewal of ${binding.certificateName} and the remaining delivery permissions.
      The approval lists ${remaining} other ${remaining === 1 ? 'binding' : 'bindings'}.</p>
      <label class="check"><input type="checkbox" id="review-remaining" /><span>Review renewal approval for ${binding.certificateName} after saving</span></label>`;
  }

  function reviewRemaining(previous, binding, consumer) {
    if (!previous) return {};
    return { followUp: async result => {
      const review = $('#review-remaining')?.checked;
      closeModal();
      V.app.refreshAlerts?.();
      toast(result?.id ? 'Certificate switched. Delivery is on hold.' : 'Binding removed. The installed certificate is unchanged.');
      if (V.current.params?.binding === binding.id && !review) {
        location.hash = result?.id ? bindingHref(consumer, result) : '#consumers/' + encodeURIComponent(consumer.id);
        return;
      }
      await refresh();
      if (review) await V.approvals.standingDialog(binding.certificateId);
    } };
  }

  V.actions.register('switch-binding', async el => {
    const { consumer, binding } = find(el);
    if (!binding || !may('manage') || api.isSample() || systemManaged(consumer)) return;
    const page = current();
    const { certificates } = await load('certificates');
    if (page !== current()) return;
    const choices = certificates.filter(c => c.id !== binding.certificateId && !c.source && !c.keyDeliveryRestricted &&
      !c.paused && !c.archived && c.currentVersion > 0 && c.environment === consumer.environment && !['expired', 'revoked'].includes(c.state))
      .sort((a, b) => a.name.localeCompare(b.name));
    const params = { id: consumer.id, bindingId: binding.id };
    const root = openModal(html`<h2 class="break" id="modal-title">Switch certificate on ${consumer.name}</h2>
      <p class="break">${destinationReview(binding, consumer.manifest)}</p>
      <p>Currently paired with <strong>${binding.certificateName}</strong>. Switching leaves the installed certificate in place until you deliver separately.</p>
      ${choices.length ? html`<div id="switch-form"></div>` : html`<p role="status">No other active, issued certificate is available in this environment. Issue or resume one in Certificates first.</p>`}`);
    if (!choices.length) return;
    const host = $('#switch-form', root);
    V.forms.mount(host, {
      id: 'binding-switch', labelledBy: 'modal-title', submit: 'Review switch', onCancel: closeModal,
      fields: [{ name: 'certificateId', type: 'select', label: 'Replacement certificate', required: true,
        placeholder: 'Choose a certificate…', options: choices.map(c => ({ value: c.id, label: c.name + ' · ' + c.names.join(', ') })) }],
      onSubmit: ({ certificateId }) => api.call('previewBindingSwitch', { params, body: { certificateId } }),
      onSuccess(review) {
        if (!host.isConnected || current()?.id !== page.id) return;
        const to = choices.find(c => c.id === review.certificateId);
        if (!to || binding.reviewToken !== review.bindingReview || review.fromCertificateId !== binding.certificateId) {
          closeModal();
          return toast('The binding changed. Reload the consumer and review it again.', { tone: 'error' });
        }
        const question = { action: 'pair', consumerId: consumer.id, bindingId: binding.id, certificateId: to.id, versionId: review.versionId };
        return pieces.confirmAction({
          heading: 'Switch certificate on ' + consumer.name,
          body: html`<p class="break">${destinationReview(binding, consumer.manifest)}</p>
            <p>Switch from <strong>${binding.certificateName}</strong> to <strong>${to.name}</strong>.</p>
            <p class="break">Replacement fingerprint<br />${fingerprint(review.fingerprint)}</p>
            <p><strong>The installed certificate stays in place.</strong> Delivery history stays with the old binding. Automatic delivery of ${to.name} to this consumer waits for explicit delivery.</p>
            ${review.otherBindings > 0 && html`<p class="notice">Delivery will include ${review.otherBindings} other ${review.otherBindings === 1 ? 'binding' : 'bindings'} on this consumer.</p>`}
            ${removalImpact(review.previous, binding, true)}
            <p>${review.destination ? 'The existing approval for ' + to.name + ' excludes this new binding.' : 'No renewal approval transfers to the new binding.'} Review delivery permissions separately.</p>
            <p>To undo the switch, switch back to the previous certificate while it is valid. An earlier delivery may no longer be eligible for rollback.</p>`,
          confirm: 'Switch certificate', hasKey: false, question,
          subjects: [...subjectsOf({ certificate: to, consumer, binding }),
            { type: 'certificate', id: binding.certificateId, name: binding.certificateName },
            { type: 'binding_place', name: binding.label }],
          confirmObject: { type: 'consumer', id: consumer.id },
          request: () => ['switchBinding', { params, body: { certificateId: to.id, reviewToken: review.reviewToken } }],
          done: 'Certificate switched. Review delivery when ready.',
          after: result => { location.hash = bindingHref(consumer, result); },
          ...reviewRemaining(review.previous, binding, consumer),
        });
      },
    });
  });

  V.actions.register('remove-binding', async el => {
    const { consumer, binding: b, deployment } = find(el);
    if (!b || !mayRemove(consumer, b)) return;
    let previous, known = false;
    if (may('manage') && b.reviewToken) {
      const page = current();
      try {
        previous = (await V.approvals.need({ action: 'standing', certificateId: b.certificateId })).previous;
        known = true;
      } catch { /* Keep the general warning if the approval preview is unavailable. */ }
      if (current() !== page) return;
    }
    const { title, detail } = bindingIdentity(b);
    const siblings = consumer.bindings.some(other => other.id !== b.id && other.certificateId === b.certificateId);
    return pieces.confirmAction({
      heading: 'Remove binding from ' + consumer.name + '?',
      body: html`<p class="break"><strong>${title}</strong>${detail && html`<br />${detail}`}<br />Binding <code>${b.id}</code></p>
        <p>VERNIMP will stop delivering <strong>${b.certificateName}</strong> to this binding and checking it live.
        The installed certificate, the service and delivery history stay in place.</p>
        ${siblings && html`<p>The other bindings on this consumer stay in place. Services sharing a hostname may still change together.</p>`}
        ${removalImpact(previous, b, known)}
        <p class="notice">Removing this binding can prevent rollback of a previous delivery, including changes to its other bindings.</p>
        ${model.isActive(deployment) && html`<p>VERNIMP can withdraw a planned change. If the delivery is already running, wait for it to finish. ${deliveryLinks(deployment)}</p>`}
        ${model.isParked(deployment) && (model.nameBlockedBinding(deployment, b)
          ? html`<p>The version missing the domain controller’s DNS name stopped before it reached the host. You can remove this binding without retrying.</p>`
          : html`<p class="notice">If this delivery already changed the binding, resolve it before removing the binding. ${deliveryLinks(deployment)}</p>`)}
        <p>To manage this service again, add a new binding and review its delivery approval.</p>`,
      confirm: 'Remove binding', tone: 'danger', hasKey: false,
      request: () => ['removeBinding', { params: { id: consumer.id, bindingId: b.id } }],
      done: 'Binding removed. The installed certificate is unchanged.',
      ...reviewRemaining(previous, b, consumer),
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
      body: html`<p>The server uses the most recent delivery of <strong>${binding.certificateName}</strong> that included this binding and changed a selection. It restores and checks the previous selections at the places that delivery still holds.</p>`,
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
        ${coverageReview(r.coverage, consumer, binding)}
        ${previewNotes(r)}
        ${r.approval.required !== 'none' && html`<p class="notice approval-preview-note">${r.approval.covered ? 'Production: an approval covers a delivery now.' : 'Production: a delivery needs an approval, which the dialog of the Deliver button asks for.'}</p>`}`);
    } catch (error) {
      put(target, html`<p class="error-text">${V.forms.explain(error, { write: false })}</p>`);
    }
  });
})();
