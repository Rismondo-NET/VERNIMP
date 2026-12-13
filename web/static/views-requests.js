(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, title, panel, table, button, linkButton, chip, empty, openModal, closeModal, when, environment, toast, $ } = ui;
  const types = { new_certificate: 'New certificate', renew: 'Renew now', revoke: 'Revoke' };
  const states = {
    submitted: ['neutral', 'Submitted'], approved: ['info', 'Approved'], rejected: ['neutral', 'Rejected'],
    running: ['info', 'Running'], done: ['success', 'Done'], failed: ['error', 'Failed'],
  };
  const options = (items) => items.map(({ id, name }) => ({ value: id, label: name }));
  const requestPath = (id) => `/api/v1/requests/${encodeURIComponent(id)}/certificate-chain`;

  // What the empty list of one's own requests offers next: the request itself, or who can open the way to one.
  function noRequests({ available, disabled, host, issuerMissing, admin }) {
    if (available) return empty('No requests yet', host
      ? 'Request a certificate for this server. An administrator or your team reviews it before anything is issued.'
      : 'Request a certificate for a service your team owns. An administrator or your team reviews it before anything is issued.');
    if (disabled) return empty('No requests yet', 'New requests are turned off by server policy. Ask an administrator if you need a certificate.');
    if (admin) return empty('No requests yet', 'Requests from teams appear here for review.');
    if (ui.may('manage')) return empty('No requests yet', 'Requests come from team members. Create a team and give it consumers and a certificate authority to let its members ask for certificates.',
      linkButton('Open Teams', '#settings/teams'));
    return empty('No requests yet', issuerMissing
      ? 'Your team has no certificate authority for this environment yet. Ask an administrator to assign one.'
      : 'To request a certificate, ask an administrator to add you to a team that owns the service.');
  }

  function rows(requests, label, context) {
    if (!requests.length) return label === 'My requests' ? noRequests(context) : html`<p>No requests to review.</p>`;
    return table(['Certificate', 'Request', 'State', 'Submitted'], requests.map((r) => [
      html`<button type="button" class="link" data-action="open-request" data-id="${r.id}">${r.name}</button>`,
      types[r.type], chip(...states[r.state]), when(r.createdAt),
    ]), label);
  }

  const matchesHost = (c, host) => c.hostname && c.hostname.toLowerCase() === host.toLowerCase();

  // The agent link is a filter, never a grant. Resolve the admin shortcut
  // separately so an unassigned service cannot enter a team request.
  async function adminDestination(host) {
    try {
      const { hosts } = await api.call('hosts');
      const matches = (hosts || []).filter(h => h.state !== 'revoked' && matchesHost(h, host));
      if (matches.length !== 1) return { reason: matches.length
        ? 'Several hosts have this name. Check their addresses in Hosts.'
        : 'No enrolled host has this name. Check the name or enroll the server in Hosts.' };
      const [machine] = matches;
      if (machine.state !== 'active' || !machine.connection_profile_id)
        return { machine, reason: 'This host needs an active agent connection. Review its enrollment and status.' };
      const { consumers } = await api.call('consumers');
      return { machine, services: consumers.filter(c => c.connectionProfileId === machine.connection_profile_id) };
    } catch (error) {
      if (error.status === 401 || error.updateHold) throw error;
      return { reason: 'Couldn’t load the host and its services. Check Hosts and try again.' };
    }
  }

  function adminActions({ machine, services, reason }, issuerMissing) {
    const hostLink = machine ? '#hosts/' + encodeURIComponent(machine.id) : '#hosts';
    if (reason) return html`<p class="notice">${reason} <a href="${hostLink}">Open Hosts</a></p>`;
    if (!services.length) return panel('Set up a service', html`<p>The agent is active. Add a consumer for the service that will use this certificate.</p>
      ${linkButton('Add a consumer', '#consumers/new?connection=' + encodeURIComponent(machine.connection_profile_id), 'primary')}`);
    return panel('Certificates for this server', html`
      <p>${issuerMissing ? 'Your team has no available issuer for this server.' : 'This server isn’t set up for team requests.'}
        As an administrator, you can create or bind a certificate directly. Production changes still require approval.</p>
      ${machine.mode !== 'deliver' && html`<p class="notice">The host is in inspect mode. <a href="${hostLink}">Allow delivery</a> before installing a certificate.</p>`}
      ${table(['Service', 'Environment', 'Certificate'], services.map(c => {
        const path = '#consumers/' + encodeURIComponent(c.id);
        const query = new URLSearchParams({ consumer: c.id, host: machine.hostname });
        return [html`<a href="${path}">${c.name}</a>`, environment(c.environment),
          c.paused ? html`Consumer paused. <a href="${path}">Review consumer</a>` : html`<div class="actions">
            ${linkButton('New certificate', '#certificates/new?' + query, services.length === 1 ? 'primary' : '')}
            ${linkButton('Bind existing certificate', path + '/bind')}</div>`];
      }), 'Services on this server')}
      <p class="hint">For team requests, check the consumer’s owner, connection, allowed names and certificate authority in <a href="#settings/teams">Teams</a>.</p>`);
  }

  V.views.requests = {
    section: 'requests',
    title: 'Requests',
    async load({ host = '' } = {}) {
      if (api.isSample()) return { requests: [], teams: [], productionReview: false };
      const [list, options] = await Promise.all(['portalRequests', 'portalOptions'].map((name) => api.call(name)));
      if (!host || options.disabled) return { ...list, ...options, host };
      const matching = options.teams.map(t => ({ ...t, consumers: t.consumers.filter(c => matchesHost(c, host)) }))
        .filter(t => t.consumers.length);
      const destinations = matching.map(t => ({ ...t, consumers: t.consumers.filter(c => t.caProfiles.some(p => p.environment === c.environment)) }))
        .filter(t => t.consumers.length);
      const admin = !destinations.length && ui.may('manage') ? await adminDestination(host) : null;
      return { ...list, ...options, host, destinations, admin, issuerMissing: !!matching.length && !destinations.length };
    },
    busy: ({ requests }) => requests.some((r) => r.state === 'approved' || r.state === 'running'),
    render({ requests, teams, host, disabled, destinations, admin, issuerMissing }) {
      const mine = requests.filter((r) => r.mine);
      const review = requests.filter((r) => !r.mine);
      const available = !disabled && (destinations || teams).length > 0;
      const reason = disabled ? 'New requests are disabled by server policy.' : issuerMissing
        ? 'Your team needs a certificate authority and allowed DNS names for this environment.' : 'Ask an administrator for team access to this destination.';
      return html`${title('My requests', host && html`Requested server · <strong class="break">${host}</strong> · <a href="#requests">Show all destinations</a>`,
        !admin && button(host ? 'Request for this server' : 'New request', { action: 'new-portal-request', tone: 'primary', allowed: available, reason }))}
        ${admin && adminActions(admin, issuerMissing)}
        ${host && !disabled && !admin && !issuerMissing && html`<p class="notice">${available ? 'Confirm the server and team before submitting. The link only filters your authorized choices.' : 'No authorized consumer matches this host. Ask an administrator to check the agent connection and your team’s access to the service.'}</p>`}
        <section class="panel">${rows(mine, 'My requests', { available, disabled, host, issuerMissing, admin })}</section>
        ${review.length > 0 && panel('Review requests', rows(review, 'Review requests'), { count: review.length })}`;
    },
  };

  V.actions.register('new-portal-request', () => {
    const { teams: allTeams, host, destinations, disabled } = V.current.data;
    const teams = host ? destinations : allTeams;
    if (disabled || !teams?.length) return;
    const suggestedName = host ? teams[0].consumers[0].hostname : '';
    const root = openModal(html`<h2 id="modal-title">New request</h2><div id="portal-request-form"></div>`);
    const onCancel = closeModal;
    V.forms.mount($('#portal-request-form', root), {
      id: 'portal-request', labelledBy: 'modal-title', submit: 'Submit request', onCancel,
      redrawOn: ['type', 'teamId', 'environment', 'consumerId', 'caProfileId'],
      fields(values) {
        const type = values.type || 'new_certificate';
        const team = teams.find((item) => item.id === values.teamId) || (teams.length === 1 ? teams[0] : null);
        const consumers = team?.consumers || [];
        const target = consumers.find((c) => c.id === values.consumerId) || (host && consumers.length === 1 ? consumers[0] : null);
        const env = target?.environment || values.environment || 'staging';
        const profiles = (team?.caProfiles || []).filter((profile) => profile.environment === env);
        const caId = profiles.find((p) => p.id === values.caProfileId)?.id || (profiles.length === 1 ? profiles[0].id : '');
        const templates = (team?.templates || []).filter((t) => t.caProfileId === caId);
        const consumerId = target?.id || '';
        const common = [
          { name: 'type', label: 'Request type', type: 'select', required: true, options: Object.entries(types).filter(([v]) => !host || v === 'new_certificate').map(([value, label]) => ({ value, label })), value: type },
          { name: 'teamId', label: 'Owner team', type: 'select', required: true, options: options(teams), value: team?.id },
        ];
        if (type !== 'new_certificate') {
          return [...common, { name: 'certificateId', label: 'Certificate', type: 'select', required: true, options: options((type === 'revoke' ? team?.revocable : team?.certificates) || []),
            hint: type === 'revoke' ? 'Only certificates with an unexpired, unrevoked latest version issued by a VERNIMP CA are eligible. For other issuers, contact the issuing CA.' : '' }];
        }
        return [...common,
          { name: 'name', label: 'Certificate label', required: true, value: suggestedName.slice(0, 64) },
          { name: 'names', label: 'DNS names', type: 'list', required: true, value: suggestedName,
            hint: host ? 'Use the names clients connect to. Enter one DNS name per line.' : 'Enter one DNS name per line.' },
          { name: 'consumerId', label: 'Installation', type: 'select', noPlaceholder: !host, value: consumerId, required: !!host, derivedValue: true,
            options: [...(host ? [] : [{ value: '', label: 'I will install it myself' }]), ...consumers.map((c) => ({ value: c.id, label: [c.name, c.hostname, c.environment].filter(Boolean).join(' · ') }))],
            hint: consumerId ? 'VERNIMP generates and stores the private key. After issuance an administrator must approve the binding and delivery separately.' : 'For self-installation, generate a signing request on the system that holds the key.' },
          { ...V.settingsFields.environment(env), derivedValue: true, ...(target && { options: [{ value: env, label: ui.ENVIRONMENTS[env] || env }] }) },
          { name: 'caProfileId', label: 'Certificate authority', type: 'select', required: true, options: options(profiles),
            derivedValue: true, value: caId, hint: team && !profiles.length ? 'Ask your administrator to assign an issuing CA for this environment to your team.' : '' },
          ...(consumerId && templates.length ? [{ name: 'templateId', label: 'Certificate template', type: 'select', noPlaceholder: true,
            options: [{ value: '', label: 'CA defaults' }, ...templates.map((t) => ({value: t.id, label: `${t.name} · ${t.keyPolicy}`}))] }] : []),
          { name: 'csr', label: 'Certificate signing request', inputType: 'file', required: !consumerId,
            showWhen: () => !consumerId, hint: 'Choose a PEM CSR for these DNS names. Keep the private key on your computer.' },
        ];
      },
      async onSubmit(values, { keyFor }) {
        const body = { ...values };
        delete body.csr;
        const file = $('#portal-request-csr', root)?.files?.[0];
        if (body.templateId) {
          const template = teams.find((t) => t.id === body.teamId)?.templates?.find((t) => t.id === body.templateId && t.caProfileId === body.caProfileId);
          if (!template) throw new api.ApiError('Choose a template for this certificate authority.');
          body.templateVersionId = template.versionId;
        }
        if (!body.consumerId && file) {
          if (file.size > 16384) throw new Error('Choose a CSR of at most 16 KiB.');
          body.csrPem = await file.text();
        }
        const request = body.type === 'new_certificate' ? body : { type: body.type, certificateId: body.certificateId };
        return api.call('submitPortalRequest', { body: request, idempotencyKey: keyFor(request) });
      },
      onSuccess() {
        closeModal();
        toast('Request submitted.');
        return V.app.reload();
      },
    });
    $('#portal-request-type', root).focus();
  });

  // A request that cannot be read opens as a dialog that says so and offers to read it again. Nothing is sent but the read.
  function unreadable(trigger, error) {
    const root = openModal(html`<h2 id="modal-title">Request could not be read</h2>
      <p class="error-text" role="alert" id="request-read-error">${V.forms.explain(error, { write: false })} Nothing was changed.</p>
      <div class="dialog-footer"><button type="button" data-close-request>Close</button>
        <button type="button" class="primary" data-read-request>Read again</button></div>`);
    $('[data-close-request]', root).onclick = closeModal;
    // Read again in the same dialog, so focus still returns to the request in the list when it closes.
    $('[data-read-request]', root).onclick = (event) => {
      event.currentTarget.disabled = true;
      V.actions.run('open-request', trigger);
    };
    $('[data-read-request]', root).focus();
  }

  V.actions.register('open-request', async (trigger) => {
    const params = { id: trigger.dataset.id };
    let req;
    try {
      req = await api.call('portalRequest', { params });
    } catch (error) {
      if (error.status === 401 || error.updateHold) throw error;
      return unreadable(trigger, error);
    }
    const options = V.current.data;
    const approve = !req.production || options.productionReview;
    const unavailable = 'Production review requires a VERNIMP administrator.';
    const scope = html`<dl class="definition">
      <div><dt>Team</dt><dd>${options.teams.find((t) => t.id === req.teamId)?.name || req.teamId}</dd></div>
      ${req.consumerId && html`<div><dt>Consumer</dt><dd>${req.consumerName} <code>${req.consumerId}</code></dd></div>`}
      ${req.caProfileId && html`<div><dt>Issuing CA</dt><dd>${req.caProfileId}</dd></div>`}
      ${req.versionId && html`<div><dt>Certificate version</dt><dd><code>${req.versionId}</code></dd></div>`}
      ${req.dnsProfileIds?.length > 0 && html`<div><dt>DNS profiles</dt><dd>${req.dnsProfileIds.join(', ')}</dd></div>`}
      ${req.templateVersionId && html`<div><dt>Template version</dt><dd>${req.templateVersionId}</dd></div>`}
      ${req.keyPolicy && html`<div><dt>Key policy</dt><dd>${req.keyPolicy}</dd></div>`}
    </dl>`;
    const root = openModal(html`<h2 id="modal-title">${req.name}</h2>
      <dl class="definition">
        <div><dt>Request</dt><dd>${types[req.type]}</dd></div>
        <div><dt>Environment</dt><dd>${environment(req.environment)}</dd></div>
        <div><dt>State</dt><dd>${chip(...states[req.state])}</dd></div>
        <div><dt>DNS names</dt><dd>${req.names.join(', ')}</dd></div>
        <div><dt>Submitted</dt><dd>${when(req.createdAt)}</dd></div>
        ${!req.mine && html`<div><dt>Submitted by</dt><dd>${req.requesterName}</dd></div>
          <div><dt>Submitter’s team access</dt><dd>${req.requesterHasTeamGrant ? 'Has a team grant' : 'No current team grant'}</dd></div>`}
        ${req.reason && html`<div><dt>Reason</dt><dd>${req.reason}</dd></div>`}
      </dl>
      ${scope}
      ${req.preauthorized && html`<p>Pre-authorized by server policy.</p>`}
      ${req.consumerRequested && html`<p class="notice">${req.state === 'done' ? 'Issued. Binding and delivery still require a separate action.' : 'This request covers issuance only. It will not change service bindings.'}
        ${req.state === 'done' && req.consumerId && req.certificateId && ui.may('manage') && html`<a href="#consumers/${encodeURIComponent(req.consumerId)}/bind?certificate=${encodeURIComponent(req.certificateId)}">Choose the service binding</a>`}</p>`}
      ${req.canDownload && html`<p><a class="button primary" href="${requestPath(req.id)}" download>Download certificate and chain</a></p>`}
      ${req.canReview && html`<form id="review-request" aria-labelledby="modal-title">
        <div class="field"><label for="request-reason">Rejection reason</label>
        <textarea id="request-reason" maxlength="1000" aria-describedby="request-reason-help"></textarea>
        <p id="request-reason-help" class="hint">Required when rejecting. The requester can see it.</p></div>
        <p id="review-request-error" class="error-text" role="alert" tabindex="-1"></p>
        <div class="dialog-footer">
          <button type="button" data-close-request>Cancel</button>
          <button type="submit" name="reject">Reject</button>
          ${button('Approve', { type: 'submit', tone: 'primary', allowed: approve, reason: unavailable })}
        </div></form>`}
      ${!req.canReview && html`<div class="dialog-footer"><button type="button" data-close-request>Close</button></div>`}`);
    $('[data-close-request]', root).onclick = closeModal;
    $('#review-request', root)?.addEventListener('submit', async (event) => {
      event.preventDefault();
      const reject = event.submitter?.name === 'reject';
      if (!reject && !approve) return;
      if (!reject && req.production) {
        return V.confirm.dialog({
          heading: `Approve production request · ${types[req.type]}`,
          body: html`<p>${req.requesterName} requested ${req.name} for ${req.names.join(', ')}.</p>${scope}`,
          confirm: 'Approve production request',
          allowOrderInstall: ['new_certificate', 'renew'].includes(req.type),
          change: { action: 'approve_certificate_request', requestId: req.id },
          send: (body) => api.call('approvePortalRequest', { params, body }),
          done() { toast('Request approved.'); V.app.reload(); },
        });
      }
      const reason = $('#request-reason', root);
      const error = $('#review-request-error', root);
      if (reject && !reason.value.trim()) {
        error.textContent = 'Enter a rejection reason.';
        reason.focus();
        return;
      }
      const controls = [...event.currentTarget.querySelectorAll('button:not([disabled])')];
      controls.forEach((control) => { control.disabled = true; });
      try {
        await api.call(reject ? 'rejectPortalRequest' : 'approvePortalRequest', { params, body: reject ? { reason: reason.value.trim() } : {} });
        closeModal();
        toast(reject ? 'Request rejected.' : 'Request approved.');
        await V.app.reload();
      } catch (problem) {
        error.textContent = V.forms.explain(problem);
        error.focus();
      } finally {
        controls.forEach((control) => { control.disabled = false; });
      }
    });
  });
})();
