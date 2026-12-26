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
  const progress = {
    approved: ['info', 'Approved'], defined: ['info', 'Certificate defined'], issuing: ['info', 'Issuing'],
    issued: ['info', 'Issued'], paired: ['info', 'Paired'], sending: ['info', 'Delivering'],
    bound: ['info', 'Delivered · live match unconfirmed'], readback: ['info', 'Read back only'],
    verified: ['success', 'Verified live'], blocked: ['error', 'Needs attention'], changed: ['neutral', 'Destination changed'],
  };
  const requestState = r => r.progress ? progress[r.progress] || ['neutral', 'Unknown'] : states[r.state];
  const options = (items) => items.map(({ id, name }) => ({ value: id, label: name }));
  const requestPath = (id) => `/api/v1/requests/${encodeURIComponent(id)}/certificate-chain`;
  const paused = 'Certificate requests are paused.';

  // What the empty list of one's own requests offers next: the request itself, or who can open the way to one.
  function noRequests({ available, disabled, host, issuerMissing, admin }) {
    if (available) return empty('No requests yet', host
      ? 'Request a certificate for this server. An administrator or your team reviews it before anything is issued.'
      : 'Request a certificate for a service your team owns. An administrator or your team reviews it before anything is issued.');
    if (disabled) return empty('No requests yet', 'New requests can be submitted when an administrator resumes them.');
    if (admin) return empty('No requests yet', 'Requests from enrolled computers and from team members appear here for review. Create a team to let its members request certificates.',
      !api.isSample() && linkButton('Open Teams', '#settings/teams'));
    return empty('No requests yet', issuerMissing
      ? 'Your team has no certificate authority for this environment yet. Ask an administrator to assign one.'
      : 'To request a certificate, ask an administrator to add you to a team that owns the service.');
  }

  function rows(requests, label, context) {
    if (!requests.length) return label === 'My requests' ? noRequests(context) : html`<p>No requests to review.</p>`;
    const { plain, time, urgency, environmentColumn } = V.tables;
    return V.tables.list(label === 'My requests' ? 'request' : 'review', requests, {
      caption: label, noun: 'requests', placeholder: 'Search name, person or reason', sort: '-created', prefix: label === 'My requests' ? '' : 'review',
      search: (r) => [r.name, r.names, r.requesterName, r.reason, r.consumerName, types[r.type], requestState(r)[1]], ids: (r) => [r.id],
      filters: [
        { id: 'state', label: 'Filter by state', all: 'All states', value: (r) => requestState(r)[1] },
        { id: 'type', label: 'Filter by type', all: 'All types', value: (r) => r.type, words: (t) => types[t] || t },
      ],
      period: { label: 'Submitted', value: (r) => r.createdAt },
      columns: [
        { id: 'name', label: 'Certificate', locked: true, value: (r) => r.name, cell: (r) => html`<button type="button" class="link" data-action="open-request" data-id="${r.id}">${r.name}</button>` },
        { id: 'type', label: 'Request', value: (r) => types[r.type], cell: (r) => types[r.type] },
        { id: 'state', label: 'State', type: 'severity', value: (r) => urgency(requestState(r)[0]), cell: (r) => chip(...requestState(r)) },
        { id: 'created', label: 'Submitted', type: 'date', value: (r) => r.createdAt, cell: (r) => when(r.createdAt) },
        plain('requester', 'Requested by', (r) => r.requesterName),
        plain('names', 'DNS names', (r) => r.names?.join(', ')),
        plain('destination', 'Destination', (r) => r.consumerName),
        environmentColumn({ optional: true }),
        time('updated', 'Last change', (r) => r.updatedAt),
      ],
    });
  }

  const matchesHost = (c, host) => c.hostname && c.hostname.toLowerCase() === host.toLowerCase();

  // A device code can queue one request. It cannot grant an authenticated
  // session, select a different host, or approve issuance or delivery.
  const requestPlace = (value) => ({
    auto: '', windows_ldaps: 'ldaps', files: 'pem_files', openclaw: 'openclaw_gateway',
    tomcat: 'pkcs12_unit',
  })[value] ?? value;
  const destinationName = (value) => ({
    auto: 'Let the administrator choose', files: 'Certificate and key files',
    openclaw: 'OpenClaw gateway', tomcat: 'Tomcat',
  })[value] || V.model.PLACE_LABELS[requestPlace(value)] || 'Service on this computer';

  V.requestDestinationName = destinationName;

  V.deviceRequestPage = (hostname, showGate, signIn) => {
    const section = signIn ? html`class="gate-panel device-request" role="main"` : html`class="device-request"`;
    showGate(html`<section ${section}>
      ${signIn ? html`<h1>Request a certificate</h1>` : html`<h2 id="modal-title">Request a certificate</h2>`}
      <p class="break"><strong>${hostname}</strong></p>
      <p>Ask an administrator to set up a certificate for this computer.</p>
      <form id="device-form" autocomplete="off">
        <div class="field" id="device-code-field"><label for="device-code">Code from this computer</label>
          <div class="code-entry">
            <input id="device-code" type="password" maxlength="13" autocomplete="one-time-code" spellcheck="false" autocapitalize="characters"
              required aria-describedby="device-code-hint device-error" autofocus />
            <button type="button" id="device-code-reveal" aria-controls="device-code" aria-pressed="false">Show</button>
          </div>
          <small id="device-code-hint">Choose <strong>Requests → Request a certificate…</strong> in the Windows tray. On Linux, run <code>sudo vernimp-agent request</code>. The code has 10 characters and is valid for up to 10 minutes.</small>
        </div>
        <p class="code-verified" id="device-code-verified" hidden>${chip('success', 'Code accepted')}
          <button type="button" class="link" id="device-code-change">Change code</button></p>
        <div id="device-choice" hidden></div>
        <p role="alert" id="device-error" hidden></p>
        <button type="submit" class="primary">Continue</button>
      </form>
      ${signIn ? html`<div class="device-signin">
        <p>Have permission to issue certificates?</p>
        <button type="button" id="device-sign-in">Sign in to continue without a code</button>
      </div>` : html`<button type="button" id="device-sign-in">Cancel</button>`}
    </section>`);
    const form = $('#device-form');
    const field = $('#device-code');
    const choice = $('#device-choice');
    const error = $('#device-error');
    const submit = $('button[type="submit"]', form);
    const login = $('#device-sign-in');
    const signInBox = $('.device-signin');
    const reveal = $('#device-code-reveal');
    const codeField = $('#device-code-field');
    const verified = $('#device-code-verified');
    login.onclick = () => { field.value = ''; (signIn || closeModal)(); };
    // The code is short-lived and read off the tray next to the person: they may show it while typing.
    reveal.onclick = () => {
      const showing = field.type === 'text';
      field.type = showing ? 'password' : 'text';
      reveal.textContent = showing ? 'Show' : 'Hide';
      reveal.setAttribute('aria-pressed', String(!showing));
      field.focus();
    };
    const say = (text, tone = 'error') => {
      error.textContent = text;
      error.className = tone === 'error' ? 'error-text' : 'notice';
      error.hidden = false;
    };
    const reset = () => {
      choice.hidden = true;
      ui.put(choice, '');
      error.hidden = true;
      codeField.hidden = false;
      verified.hidden = true;
      if (signInBox) signInBox.hidden = false;
      submit.textContent = 'Continue';
    };
    field.oninput = reset;
    $('#device-code-change').onclick = () => {
      reset();
      field.value = '';
      field.focus();
    };
    function showChoices(destinations) {
      const autoOnly = destinations.length === 1 && destinations[0] === 'auto';
      ui.put(choice, autoOnly ? html`<p id="device-auto" tabindex="-1">A console administrator will choose the destination.</p>`
        : html`<div class="field">
          <label for="device-destination">What will use this certificate?</label>
          <select id="device-destination">${destinations.map((d) => html`<option value="${d}">${destinationName(d)}</option>`)}</select>
          <small>If your service is missing, choose “Let the administrator choose”. The administrator can inspect the computer first.</small>
        </div>`);
      choice.hidden = false;
      $(autoOnly ? '#device-auto' : '#device-destination').focus();
    }
    let keep = false; // the accepted code stays in the field when only the destination was refused
    form.onsubmit = async (event) => {
      event.preventDefault();
      if (submit.disabled) return;
      const body = { hostname, code: field.value.toUpperCase().replace(/[\s-]/g, '') };
      if (!/^[A-HJ-NP-Z2-9]{10}$/.test(body.code)) {
        say('Enter the 10 characters shown by the agent.');
        field.focus();
        return;
      }
      const sending = !choice.hidden;
      submit.disabled = login.disabled = field.readOnly = true;
      error.hidden = true;
      try {
        if (!sending) {
          const { destinations } = await api.call('deviceRequestOptions', { body });
          if (!form.isConnected) return;
          // The accepted code is settled: it is not typed again, and signing in instead is no longer the question.
          codeField.hidden = true;
          verified.hidden = false;
          if (signInBox) signInBox.hidden = true;
          submit.textContent = 'Send request';
          showChoices(destinations);
          return;
        }
        body.destination = $('#device-auto') ? 'auto' : $('#device-destination').value;
        await api.call('submitDeviceRequest', { body });
        if (!form.isConnected) return;
        // 202 is also the answer when the same request was already waiting: it is kept, never doubled.
        // The code is spent; the agent learns that at its next check-in and then shows a new one.
        const asked = destinationName(body.destination);
        if (!signIn) {
          closeModal();
          toast(`Request for ${hostname} (${asked}) is waiting for an administrator’s review. Nothing is installed before that.`, { tone: 'success' });
          return;
        }
        showGate(html`<section class="gate-panel device-request" role="main">
          <h1 tabindex="-1" autofocus>Request sent</h1>
          <p>Requested <strong>${asked}</strong> for <strong class="break">${hostname}</strong>. It is waiting for an administrator’s review in the console. If this computer had already asked for the same thing, that request was kept and no second one was made.</p>
          <p>Nothing has been installed yet. Only administrators can see the status of this request; ask them if you need to know the outcome. The code you entered is used up: the agent shows a new one after its next check-in. You can close this page.</p>
        </section>`);
      } catch (problem) {
        if (!form.isConnected) return;
        if (problem.status === 409 && sending && /not offered/i.test(problem.message || '')) {
          // The code stays valid: only the destination no longer fits. Offer what the host offers now.
          keep = true;
          await offerAgain(body.destination, body.code);
          return;
        }
        if (problem.status === 409) {
          // Waiting is the answer: the open request has to be reviewed first, and another code cannot change that.
          settleWaiting();
          return;
        }
        if (sending || problem.status === 403) reset();
        say(problem.status === 403 ? `That code wasn’t accepted for ${hostname}. If it was just used or has run out, the agent shows a new code after its next check-in, which can take a minute. Wait for the new code in the agent tray, then enter it. If none appears, ask an administrator whether requests are enabled.`
          : problem.status === 429 ? 'Too many attempts. Wait a minute before trying again.'
          : problem.status === 404 ? 'This console does not support device codes. Sign in to continue.'
          : V.forms.explain(problem, { write: sending }));
        field.focus();
        if (problem.status === 403) field.select();
      } finally {
        body.code = '';
        if (sending && !keep) field.value = '';
        keep = false;
        submit.disabled = login.disabled = field.readOnly = false;
      }
    };
    // The host already has a request waiting. Nothing here can move it on: an administrator reviews it.
    function settleWaiting() {
      reset();
      field.value = '';
      codeField.hidden = true;
      submit.hidden = true;
      if (!signIn) login.textContent = 'Close';
      say(`A request for ${hostname} is already waiting for an administrator’s review. Ask an administrator to review it in the console. You don’t need another code: this computer can ask again once that request has been decided.`, 'info');
      error.setAttribute('tabindex', '-1');
      error.focus();
    }
    // The destination chosen is no longer offered for this host. The accepted code still works.
    async function offerAgain(refused, code) {
      try {
        const { destinations } = await api.call('deviceRequestOptions', { body: { hostname, code } });
        if (!form.isConnected) return;
        showChoices(destinations);
        say(`${destinationName(refused)} is no longer offered for ${hostname}. Review the destination before sending again, as the code you entered still works.`, 'info');
      } catch {
        if (!form.isConnected) return;
        reset();
        field.value = '';
        say(`That destination is no longer offered for ${hostname}, and the choices could not be read again. Enter the code again to see what the computer offers now.`);
        field.focus();
      }
    }
  };

  V.actions.register('request-with-code', () => {
    const { host, disabled } = V.current.data;
    if (!host || disabled) return;
    V.deviceRequestPage(host, openModal);
    $('#device-code').focus();
  });

  // A tray link selects a machine. Access is still determined by the session.
  // What was asked for is kept through every step: it is shown, never silently replaced.
  const platformOf = (details) => details.linux ? 'linux' : details.agent_version || details.windows_payload_version || details.agent_platform === 'windows' ? 'windows' : 'unknown';
  // Linux units for PKCS#12, OpenClaw and services without a live check exist only where a root administrator allowed them on the host.
  const linuxAllowed = (kind, details) => kind.kind === 'pkcs12_unit' ? !!details.linux?.pkcs12_units?.some((u) => details.linux.units?.includes(u))
    : kind.kind === 'openclaw_gateway' ? !!details.linux?.openclaw_units?.some((u) => details.linux.units?.includes(u))
    : kind.kind === 'unchecked_unit' ? !!details.linux?.unchecked_units?.some((u) => details.linux.units?.includes(u)) : true;

  /**
   * The requested destination against what this host offers: available (and confirmed or not), not found
   * by the last inspection, not allowed on the host, or not a destination of this platform.
   */
  function requestedPlace(destination, { kinds, places, hidden, inspection, linux }) {
    if (!destination) return null;
    const label = destinationName(destination);
    if (destination === 'auto') return { label, state: 'auto' };
    const kind = requestPlace(destination);
    const offered = places.find((k) => k.kind === kind);
    if (offered) return { label, kind, state: offered.presence === 'unknown' && !linux ? 'unconfirmed' : 'available' };
    if (hidden.some((k) => k.kind === kind)) return { label, kind, state: 'absent', at: inspection?.at };
    if (linux && kinds.some((k) => k.kind === kind)) return { label, kind, state: 'not_allowed' };
    return { label, kind, state: 'unsupported' };
  }

  async function adminDestination(host, device, destination) {
    try {
      const { hosts } = await api.call('hosts');
      const matches = (hosts || []).filter(h => h.state !== 'revoked' && matchesHost(h, host) && (!device || h.id === device));
      if (matches.length !== 1) return { destination, reason: matches.length
        ? 'Several computers have this name. Check their addresses under Agents.'
        : 'No computer with the agent has this name. Check the name or enroll the server under Agents.' };
      const [machine] = matches;
      if (machine.state !== 'active' || !machine.connection_profile_id)
        return { destination, machine, reason: 'Finish enrollment under Agents before choosing a certificate.' };
      await V.hostInspection?.follow();
      const [{ consumers }, { connectionProfiles }, { adapters }, details] = await Promise.all([
        api.call('consumers'), api.call('connectionProfiles'), api.call('adapters'), api.call('host', { params: { id: machine.id } }),
      ]);
      const profile = connectionProfiles.find(p => p.id === machine.connection_profile_id);
      const adapter = adapters.find(a => a.type === profile?.adapter && a.capabilities?.async_external_actor);
      if (!profile || !adapter || details.id !== machine.id || details.state !== 'active' || details.connection_profile_id !== profile.id)
        return { destination, machine, reason: 'The agent connection changed. Review the computer before continuing.' };
      const services = consumers.filter(c => c.connectionProfileId === profile.id);
      const platform = platformOf(details);
      const linux = platform === 'linux';
      const inspection = V.model.windowsInspection(details);
      if (platform === 'unknown') return { destination, machine: details, profile, services, places: [], platform, linux,
        requested: destination ? { label: destinationName(destination), state: 'unsupported' } : null, needsInspection: true };
      const kinds = V.model.bindingKinds({ agentPlatform: platform }, adapter).filter((k) => !linux || linuxAllowed(k, details));
      const { places, hidden } = V.model.bindingPlaces(kinds, inspection);
      const visible = places.filter(k => linux || k.presence !== 'unknown');
      const allKinds = V.model.bindingKinds({ agentPlatform: platform }, adapter);
      const requested = requestedPlace(destination, { kinds: allKinds, places, hidden, inspection, linux });
      // Only a confirmed, offered destination is chosen for the person. Anything else waits for their choice.
      const suggestion = requested?.state === 'available' ? requested.kind : '';
      // A requested service that is offered but not confirmed stays in the list, marked, so it can be chosen knowingly.
      const listed = requested?.state === 'unconfirmed' && !visible.some((k) => k.kind === requested.kind)
        ? [...visible, places.find((k) => k.kind === requested.kind)] : visible;
      return { destination, machine: details, profile, services, places: listed, linux, platform, suggestion, requested, inspection,
        needsInspection: !linux && !visible.some(k => !V.model.isStore(k)) };
    } catch (error) {
      if (error.status === 401 || error.updateHold) throw error;
      return { destination, reason: 'Couldn’t load the agent or its services. Check Agents and try again.' };
    }
  }

  /** What was requested, and why it is or is not offered here, with the way to find out. */
  function requestedNotice({ requested, machine, inspection, linux }) {
    if (!requested) return '';
    const name = machine.hostname;
    const inspect = V.ui.may('deploy') && button('Inspect now', { action: 'inspect-host', data: { id: machine.id } });
    const lead = html`<strong>Requested: ${requested.label}.</strong>`;
    switch (requested.state) {
      case 'available': return html`<p class="next-step" id="requested-destination">${lead} It is preselected below.</p>`;
      case 'auto': return html`<p class="next-step" id="requested-destination">${lead} Choose the destination below${linux ? '' : ', or inspect the computer first to see which services it has'}.</p>`;
      case 'unconfirmed': return html`<div class="notice" id="requested-destination" role="status"><p>${lead} ${name} hasn’t been inspected${inspection?.state === 'reported' ? ' for this service' : ' yet'}, so it isn’t confirmed. Inspect the computer to confirm it, or choose another destination below.</p>
        ${inspect && html`<div class="actions">${inspect}</div>`}</div>`;
      case 'absent': return html`<div class="notice" id="requested-destination" role="status"><p>${lead} It wasn’t found on ${name} during the last inspection${requested.at ? html` (${when(requested.at)})` : ''}. Confirm with the requester, inspect again, or choose another destination below.</p>
        ${inspect && html`<div class="actions">${inspect}</div>`}</div>`;
      case 'not_allowed': return html`<p class="notice" id="requested-destination" role="status">${lead} It isn’t allowed on ${name}. A root administrator allows Linux services on the computer with <code>vernimp-agent allow</code>; until then choose another destination below.</p>`;
      default: return html`<p class="notice" id="requested-destination" role="status">${lead} ${name} can’t serve it${machine.linux ? ' on Linux' : ''}. Confirm with the requester or choose another destination below.</p>`;
    }
  }

  function adminActions(admin) {
    const { machine, services, places, suggestion, reason, needsInspection, linux, platform, destination } = admin;
    const hostLink = machine ? '#hosts/' + encodeURIComponent(machine.id) : '#hosts';
    if (reason) return html`${destination && html`<p class="next-step"><strong>Requested: ${destinationName(destination)}.</strong></p>`}
      <p class="notice">${reason} <a href="${hostLink}">Open Agents</a></p>`;
    const available = services.filter(c => !c.paused);
    const name = machine.hostname;
    // A destination is chosen for the administrator only when it is the one requested and confirmed,
    // or, without a request, the only one there is. Never the store in place of something else.
    const target = suggestion || (!destination && places.length === 1 ? places[0].kind : '');
    const inspection = V.hostInspection?.status(machine.id);
    if (platform === 'unknown') return html`${requestedNotice(admin)}${inspection}
      <div class="notice" role="status"><p><strong>${name} hasn’t reported its platform yet.</strong> Inspect it so VERNIMP knows which destinations it can offer.</p>
        <div class="actions">${V.ui.may('deploy') && button('Inspect now', { action: 'inspect-host', data: { id: machine.id } })}<a class="button" href="${hostLink}">Open ${name}</a></div></div>`;
    return html`
      ${machine.mode !== 'deliver' && html`<div class="notice" role="status">
        <p><strong>Inspect-only mode.</strong> You can prepare the certificate now. Before it can be installed, ${name} has to be allowed to receive certificates and private keys.</p>
        <div class="actions">${button('Allow delivery…', { action: 'host-mode', data: { id: machine.id, mode: 'deliver' } })}</div>
      </div>`}
      ${requestedNotice(admin)}
      ${inspection}
      ${panel('Where should the certificate go?', html`
        ${available.length > 1 && html`<div class="field"><label for="request-service">Service on ${name}</label>
          <select id="request-service" required><option value="">Choose a service…</option>
            ${available.map(c => html`<option value="${c.id}">${c.name}</option>`)}</select></div>`}
        ${available.length === 1 && html`<p>Service · <a href="#consumers/${encodeURIComponent(available[0].id)}">${available[0].name}</a></p>`}
        ${!services.length && html`<p>Continuing adds <strong>${name}</strong> to your systems so VERNIMP can deliver to this computer.</p>`}
        ${services.length > 0 && !available.length ? html`<p>Delivery is paused for every service on this computer. <a href="${hostLink}">Review services</a></p>` : html`
          <div class="field"><label for="request-place">Destination</label>
            <select id="request-place">
              <option value="">Choose in the next step</option>
              ${places.map(k => html`<option value="${k.kind}" ${k.kind === target && html`selected`}>${V.model.placeLabel(k)}${k.presence === 'unknown' && !linux ? ' · not confirmed' : ''}</option>`)}
            </select>
            ${!linux && html`<small>The Windows Certificate Store saves the certificate and private key on this computer without changing a service.</small>`}
          </div>
          ${!linux && !admin.requested && html`<p class="hint">${needsInspection ? 'No Windows services have been confirmed.' : 'Missing a service?'}
            ${button('Inspect now', { action: 'inspect-host', data: { id: machine.id } })}</p>`}
          <p role="alert" id="destination-error" tabindex="-1" hidden></p>
          <div class="actions">
            ${button('New certificate…', { action: 'choose-device-certificate', data: { use: 'new' }, tone: 'primary' })}
            ${button('Use existing certificate…', { action: 'choose-device-certificate', data: { use: 'existing' } })}
          </div>
          <p class="hint">You’ll review the certificate and destination before delivery. Production changes require approval.</p>`}
      `)}
    `;
  }

  V.actions.register('choose-device-certificate', async (trigger) => {
    const admin = V.current.data?.admin;
    if (!admin?.profile || !ui.may('manage') || admin.saving) return;
    const { machine, services, profile, places, destination } = admin;
    const field = $('#request-service');
    const chosen = $('#request-place')?.value;
    const kind = places.find(k => k.kind === chosen)?.kind;
    const error = $('#destination-error');
    let consumer = services.find(c => !c.paused && (!field || c.id === field.value));
    if (services.length && !consumer) {
      error.hidden = false;
      error.textContent = 'Choose a service to continue.';
      field?.focus();
      return;
    }
    if (kind && V.model.consumerConflict(consumer, { kind })) {
      error.hidden = false;
      error.textContent = V.model.consumerConflictText(consumer, { kind }) + '. Add another one for this computer under Systems, then come back and choose it here.';
      error.focus();
      return;
    }
    admin.saving = true;
    trigger.disabled = true;
    try {
      if (!consumer) {
        const name = machine.hostname.length <= 64 ? machine.hostname : machine.hostname.slice(0, 51) + '-' + machine.id.slice(-12);
        // No write on opening a link. Reuse an existing destination only if
        // the administrator saw it. An interrupted create gets the same key.
        const current = await api.call('consumers');
        if (V.current.data?.admin !== admin || !trigger.isConnected) return;
        if (current.consumers.some(c => c.connectionProfileId === profile.id))
          return V.app.reload();
        admin.createKey ||= api.newKey();
        consumer = await api.call('createConsumer', { idempotencyKey: admin.createKey,
          body: { name, adapter: profile.adapter, connectionProfileId: profile.id, config: {} } });
      }
      if (V.current.data?.admin !== admin || !trigger.isConnected) return;
      // The requested destination travels with the next step when the administrator has not chosen one yet.
      const query = new URLSearchParams(kind ? { kind, place: kind } : destination && destination !== 'auto' ? { requested: destination } : {});
      if (admin.request) query.set('request', admin.request);
      if (trigger.dataset.use === 'new') {
        query.set('host', machine.hostname);
        query.set('consumer', consumer.id);
        location.hash = '#certificates/new?' + query;
      } else {
        location.hash = '#consumers/' + encodeURIComponent(consumer.id) + '/bind' + (query.size ? '?' + query : '');
      }
    } catch (problem) {
      error.textContent = V.forms.explain(problem);
      error.hidden = false;
      error.focus();
    } finally {
      admin.saving = false;
      trigger.disabled = false;
    }
  });

  // Inspection labels are display text only. Keep the original selection out
  // of the decision, certificate picker, URL and delivery configuration.
  function deviceSuggestion(d) {
    const p = d.proposal;
    const service = destinationName(d.destination);
    if (!p) return service;
    const purpose = p.purpose === 'renewal' ? 'Renewal' : p.purpose === 'adoption' ? 'Adoption' : '';
    const heading = html`<strong>${purpose || 'Proposal'}</strong> · ${service}`;
    if (!purpose || !['latest', 'outdated'].includes(p.inventory) || !p.place ||
        !/^[0-9a-f]{64}$/.test(p.fingerprint) || !Number.isFinite(Date.parse(p.observedAt))) {
      return html`${heading}<small>Selection unavailable. Inspect the computer and confirm the request.</small>`;
    }
    const age = ui.clock.now() - Date.parse(p.observedAt);
    const latest = p.inventory === 'latest' && age >= 0 && age <= ui.day;
    return html`${heading}
      <small>${latest ? 'Inspection at last refresh' : 'Outdated inspection'} · ${when(p.observedAt)}</small>
      <div class="break">${p.place}</div>
      <div>SHA-256 ${ui.fingerprint(p.fingerprint)}</div>
      ${!latest && html`<small>Check the current place under Agents before continuing.</small>`}`;
  }

  function deviceRoute(d) {
    return '#requests?' + new URLSearchParams({ host: d.hostname, device: d.hostId, destination: d.destination, request: d.id });
  }

  function continuation(r) {
    const cert = encodeURIComponent(r.certificateId);
    if (!r.certificateId) return linkButton('Choose certificate', deviceRoute(r));
    if (r.deliveryId) return html`<a href="#certificates/${cert}">Certificate</a> · <a href="#deployments/${encodeURIComponent(r.deliveryId)}">Review delivery</a>`;
    if (r.progress === 'changed') return linkButton('Review certificate', '#certificates/' + cert);
    const consumer = '#consumers/' + encodeURIComponent(r.consumerId);
    if (!r.bindingId) return linkButton('Choose the place', consumer + '/bind?' + new URLSearchParams({
      certificate: r.certificateId, request: r.id, ...(r.destination && r.destination !== 'auto' ? { requested: r.destination } : {}),
    }));
    return html`<a href="#certificates/${cert}">Certificate</a> · <a href="${consumer}?binding=${encodeURIComponent(r.bindingId)}">Review delivery</a>`;
  }

  function approvedDevices(devices) {
    if (!devices.length) return '';
    return panel('Approved computer requests', html`
      ${V.tables.list('approved-computer', devices, {
        caption: 'Approved computer requests', noun: 'requests', placeholder: 'Search computer or destination', sort: '-created', prefix: 'approved', quiet: true,
        search: (d) => [d.hostname, destinationName(d.destination), requestState(d)[1]], ids: (d) => [d.id],
        columns: [
          { id: 'computer', label: 'Computer', locked: true, value: (d) => d.hostname,
            cell: (d) => html`<a href="#hosts/${encodeURIComponent(d.hostId)}">${d.hostname}</a> ${environment(d.environment)}` },
          { id: 'created', label: 'Submitted', type: 'date', value: (d) => d.createdAt, cell: (d) => when(d.createdAt) },
          { id: 'destination', label: 'Requested', value: (d) => destinationName(d.destination), cell: (d) => html`${destinationName(d.destination)}<small><code>${d.id}</code></small>` },
          { id: 'state', label: 'Progress', type: 'severity', value: (d) => V.tables.urgency(requestState(d)[0]),
            cell: (d) => html`${chip(...requestState(d))}${d.bindingId && !d.versionId && html`<small>Awaiting issuance</small>`}` },
          { id: 'continue', label: 'Continue', locked: true, cell: continuation },
        ],
      })}
      <p class="hint">Verified live means the last probe matched the fingerprint. Review delivery for name and trust results.</p>`, { count: devices.length });
  }

  function pendingDevices(devices, unavailable) {
    if (unavailable) return html`<p class="notice" role="alert">Requests from enrolled computers could not be read. Reload Requests to try again.</p>`;
    if (!devices.length) return '';
    return panel('From enrolled computers', table(['Computer', 'Destination', 'Requested', 'Review'], devices.map(d => [
      html`<a href="#hosts/${encodeURIComponent(d.hostId)}">${d.hostname}</a> ${environment(d.environment)}`,
      deviceSuggestion(d), when(d.createdAt),
      button('Review…', { action: 'review-device-request', data: { id: d.id } }),
    ]), 'Requests from enrolled computers'), { count: devices.length });
  }

  V.actions.register('review-device-request', (trigger) => {
    const d = V.current.data?.devices?.find(d => d.id === trigger.dataset.id);
    if (!d || !ui.may('manage')) return;
    const disabled = V.current.data.disabled;
    const root = openModal(html`<h2 id="modal-title">Certificate for ${d.hostname}</h2>
      ${d.proposal ? html`<div>${environment(d.environment)} ${deviceSuggestion(d)}</div>
        <p>The computer suggested this certificate and service. Confirm who needs the change and check the live service. Approval alone cannot renew or adopt a certificate.</p>`
        : html`<p>Requested: <strong>${destinationName(d.destination)}</strong> · ${environment(d.environment)}</p>
          <p>This request identifies the computer only. On shared Windows computers, any signed-in user can ask. Confirm who needs the certificate before approving.</p>`}
      ${disabled ? html`<p class="notice">${paused} You can still decline this request.</p>`
        : html`<p data-approval-info>Approval opens the certificate choices. You can continue later in Requests. Nothing is issued or installed until you complete those steps.</p>`}
      <p id="decision-error" tabindex="-1" role="alert" hidden></p>
      <div class="dialog-footer">
        <button type="button" data-cancel>Cancel</button>
        <button type="button" data-decision="decline">Decline</button>
        ${!disabled && html`<button type="button" class="primary" data-decision="approve">Approve and continue</button>`}
      </div>`);
    $('[data-cancel]', root).onclick = closeModal;
    for (const control of root.querySelectorAll('[data-decision]')) control.onclick = async () => {
      const decision = control.dataset.decision;
      for (const el of root.querySelectorAll('button')) el.disabled = true;
      try {
        await api.call('decideDeviceRequest', { params: { id: d.id }, body: { decision } });
        if (!control.isConnected) return;
        closeModal();
        if (decision === 'approve') {
          toast(`Request approved. Choose a certificate for ${d.hostname}.`, { tone: 'success', carry: true });
          location.hash = deviceRoute(d);
        } else {
          toast(`Request for ${d.hostname} declined.`, { tone: 'info' });
          await V.app.reload();
        }
      } catch (problem) {
        const error = $('#decision-error', root);
        if (!error || !control.isConnected) return;
        if (problem.status === 409) {
          // A pause or an inactive host can prevent approval without deciding the request.
          const pending = await api.call('deviceRequests').catch(() => null);
          if (!control.isConnected) return;
          if (pending && !pending.items.some(item => item.id === d.id)) {
            error.textContent = 'This request is no longer waiting for review. Reload the list to see its current status.';
            error.hidden = false;
            const footer = $('.dialog-footer', root);
            ui.put(footer, html`<button type="button" class="primary" data-refresh-requests>Close and refresh</button>`);
            const refresh = $('[data-refresh-requests]', root);
            refresh.onclick = async () => { closeModal(); await V.app.reload(); };
            refresh.focus();
            return;
          }
          if (pending && decision === 'approve') {
            control.remove();
            $('[data-approval-info]', root)?.remove();
          }
        }
        error.textContent = V.forms.explain(problem);
        error.hidden = false;
        error.focus();
        for (const el of root.querySelectorAll('button')) el.disabled = false;
      }
    };
  });

  V.views.requests = {
    section: 'requests',
    title: 'Requests',
    holdRefresh: ({ host }) => !!host && (!!V.current.data?.admin?.saving || !!$('#request-place')?.matches(':focus, [data-edited]') || !!$('#request-service')?.matches(':focus, [data-edited]')),
    busy: (data) => !!data?.admin && !!V.hostInspection?.busy()
      || (data?.approved || []).some(r => ['issuing', 'sending'].includes(r.progress))
      || (data?.requests || []).some(r => ['approved', 'running'].includes(r.state) || r.progress === 'sending'),
    async load({ host = '', device = '', destination = '', request = '' } = {}) {
      if (api.isSample()) return { requests: [], teams: [], productionReview: false };
      if (host && ui.may('manage')) {
        const admin = await adminDestination(host, device, destination);
        admin.request = request;
        return { requests: [], teams: [], host, admin, hosts: admin.machine ? [admin.machine] : [] };
      }
      const [list, options] = await Promise.all(['portalRequests', 'portalOptions'].map((name) => api.call(name)));
      if (!host || options.disabled) {
        const data = { ...list, ...options, host };
        if (ui.may('manage')) {
          try {
            const result = await api.call('deviceRequests');
            data.devices = result.items;
            data.approved = result.approved || [];
          }
          catch (error) {
            if (error.status === 401 || error.updateHold) throw error;
            data.devicesUnavailable = true;
          }
        }
        return data;
      }
      const matching = options.teams.map(t => ({ ...t, consumers: t.consumers.filter(c => matchesHost(c, host)) }))
        .filter(t => t.consumers.length);
      const destinations = matching.map(t => ({ ...t, consumers: t.consumers.filter(c => t.caProfiles.some(p => p.environment === c.environment)) }))
        .filter(t => t.consumers.length);
      return { ...list, ...options, host, destinations, issuerMissing: !!matching.length && !destinations.length };
    },
    bind(main, _data, params = {}) {
      if (params.open) {
        const trigger = main.ownerDocument.createElement('button');
        trigger.dataset.id = params.open;
        params.open = ''; // once, not at every refresh
        V.actions.run('open-request', trigger);
      }
      for (const id of ['#request-service', '#request-place']) {
        const el = $(id);
        if (el) el.onchange = () => { el.dataset.edited = 'true'; };
      }
    },
    render({ requests, teams, host, disabled, destinations, admin, issuerMissing, devices = [], approved = [], devicesUnavailable }) {
      if (host && admin) return html`${title('Certificate for ' + host, html`${admin.destination ? html`<a href="#requests">Back to Requests</a>` : html`<a href="#requests">Open Requests</a>`}${admin.machine && html` · <a href="#hosts/${encodeURIComponent(admin.machine.id)}">Open ${admin.machine.hostname}</a>`}`, '', '')}${adminActions(admin)}`; // about one computer, not one of the lists
      const mine = requests.filter((r) => r.mine);
      const review = requests.filter((r) => !r.mine);
      const available = !disabled && (destinations || teams).length > 0;
      const manager = ui.may('manage');
      const reason = disabled ? paused : issuerMissing
        ? 'Your team needs a certificate authority and allowed DNS names for this environment.' : 'Ask an administrator for team access to this destination.';
      const roleName = ui.roleNames[ui.role()] || 'this role';
      // An administrator reviews; a disabled “ask an administrator” button would point them at themselves.
      const newRequest = host && !disabled && !available ? button('Request with an agent code', { action: 'request-with-code', tone: 'primary' })
        : manager && !available ? '' : button(host ? 'Request for this server' : 'New request', { action: 'new-portal-request', tone: 'primary', allowed: available, reason });
      const reviewing = manager && !host;
      const quietTeam = reviewing && !mine.length && (devices.length > 0 || approved.length > 0 || review.length > 0);
      return html`${title(manager ? 'Requests' : 'My requests', host && html`Requested server · <strong class="break">${host}</strong> · <a href="#requests">Show all destinations</a>`, newRequest)}
        ${disabled && html`<p class="notice" role="status">${paused} New submissions and approvals are on hold. ${manager && html`<a href="#settings/users">Review request settings</a>`}</p>`}
        ${manager && pendingDevices(devices, devicesUnavailable)}
        ${manager && approvedDevices(approved)}
        ${host && !disabled && !issuerMissing && html`<p class="notice">${available ? 'Confirm the server and team before submitting. The link only filters your authorized choices.'
          : `Your account (${roleName}) doesn’t have team access to request certificates for ${host}. You can still send a request with the code that the agent on the computer shows.`}</p>`}
        ${review.length > 0 && panel('Review requests', rows(review, 'Review requests'), { count: review.length })}
        ${quietTeam ? panel(manager ? 'Team requests' : 'My requests', html`<p class="muted">No team requests yet. ${!disabled && ui.may('manage') && !api.isSample() ? html`Create a team in <a href="#settings/teams">Settings → Teams</a> to let its members request certificates.` : ''}</p>`, { count: 0 })
          : html`<section class="panel">${rows(mine, 'My requests', { available, disabled, host, issuerMissing, admin: manager })}</section>`}`;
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
            hint: consumerId ? 'VERNIMP generates and stores the private key. After issuance an administrator must approve the place and delivery separately.' : 'For self-installation, generate a signing request on the system that holds the key.' },
          { ...V.settingsFields.environment(env), derivedValue: true, ...(target && { options: [{ value: env, label: ui.ENVIRONMENTS[env] || env }] }) },
          { name: 'caProfileId', label: 'Certificate authority', type: 'select', required: true, options: options(profiles),
            derivedValue: true, value: caId, hint: team && !profiles.length ? 'Ask your administrator to assign an issuing CA for this environment to your team.' : '' },
          ...(consumerId && templates.length ? [{ name: 'templateId', label: 'Certificate template', type: 'select', noPlaceholder: true,
            options: [{ value: '', label: 'CA defaults' }, ...templates.map((t) => ({value: t.id, label: `${t.name} · ${V.ui.keyName(t.keyPolicy)}`}))] }] : []),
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
        toast('Request submitted.', { tone: 'success' });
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
    showPortalRequest(req, V.current.data);
  });

  function showPortalRequest(req, options, draft = '') {
    const params = { id: req.id };
    const approve = !options.disabled && (!req.production || options.productionReview);
    const unavailable = 'Production review requires a VERNIMP administrator.';
    const scope = html`<dl class="definition">
      <div><dt>Team</dt><dd>${options.teams.find((t) => t.id === req.teamId)?.name || req.teamId}</dd></div>
      ${req.consumerId && html`<div><dt>System</dt><dd>${req.consumerName} <code>${req.consumerId}</code></dd></div>`}
      ${req.caProfileId && html`<div><dt>Issuing CA</dt><dd>${req.caProfileId}</dd></div>`}
      ${req.versionId && html`<div><dt>Certificate version</dt><dd><code>${req.versionId}</code></dd></div>`}
      ${req.dnsProfileIds?.length > 0 && html`<div><dt>DNS profiles</dt><dd>${req.dnsProfileIds.join(', ')}</dd></div>`}
      ${req.templateVersionId && html`<div><dt>Template version</dt><dd>${req.templateVersionId}</dd></div>`}
      ${req.keyPolicy && html`<div><dt>Key</dt><dd>${V.ui.keyName(req.keyPolicy)}</dd></div>`}
    </dl>`;
    const root = openModal(html`<h2 id="modal-title">${req.name}</h2>
      <dl class="definition">
        <div><dt>Request</dt><dd>${types[req.type]}</dd></div>
        <div><dt>Environment</dt><dd>${environment(req.environment)}</dd></div>
        <div><dt>State</dt><dd>${chip(...requestState(req))}</dd></div>
        <div><dt>DNS names</dt><dd>${req.names.join(', ')}</dd></div>
        <div><dt>Submitted</dt><dd>${when(req.createdAt)}</dd></div>
        ${!req.mine && html`<div><dt>Submitted by</dt><dd>${req.requesterName}</dd></div>
          <div><dt>Submitter’s team access</dt><dd>${req.requesterHasTeamGrant ? 'Has a team grant' : 'No current team grant'}</dd></div>`}
        ${req.reason && html`<div><dt>Reason</dt><dd>${req.reason}</dd></div>`}
      </dl>
      ${scope}
      ${req.preauthorized && html`<p>Pre-authorized by server policy.</p>`}
      ${req.consumerRequested && html`<p class="notice">${req.progress === 'verified' ? 'The last live check matched the fingerprint. Name and trust are separate results.'
        : req.progress === 'readback' ? 'The configuration matched. No live endpoint was checked.'
        : req.state !== 'done' ? 'Pairing and delivery require separate actions.'
        : !req.progress || req.progress === 'issued' ? 'Issued. Place and delivery still require a separate action.'
        : 'Progress applies to the destination linked to this request.'}
        ${req.state === 'done' && req.consumerId && req.certificateId && ui.may('manage') && continuation(req)}</p>`}
      ${req.canDownload && html`<p>${V.app?.session?.activeTenantId ? V.fileButton('requestChain', 'Download certificate and chain', { id: req.id, primary: true }) : html`<a class="button primary" href="${requestPath(req.id)}" download>Download certificate and chain</a>`}</p>`}
      ${req.canReview && html`<form id="review-request" aria-labelledby="modal-title">
        ${options.disabled && html`<p class="notice" role="status" tabindex="-1">${paused} You can still reject this request.</p>`}
        <div class="field"><label for="request-reason">Rejection reason</label>
        <textarea id="request-reason" maxlength="1000" aria-describedby="request-reason-help">${draft}</textarea>
        <p id="request-reason-help" class="hint">Required when rejecting. The requester can see it.</p></div>
        <p id="review-request-error" class="error-text" role="alert" tabindex="-1"></p>
        <div class="dialog-footer">
          <button type="button" data-close-request>Cancel</button>
          <button type="submit" name="reject">Reject</button>
          ${!options.disabled && button('Approve', { type: 'submit', tone: 'primary', allowed: approve, reason: unavailable })}
        </div></form>`}
      ${!req.canReview && html`<div class="dialog-footer"><button type="button" data-close-request>Close</button></div>`}`);
    $('[data-close-request]', root).onclick = closeModal;
    const form = $('#review-request', root);
    if (!form) return;
    const reason = $('#request-reason', form);
    const error = $('#review-request-error', form);
    const refreshReview = (latest, request = req) => {
      showPortalRequest(request, latest, reason.value);
      ($('#review-request .notice', root) || $('[data-close-request]', root)).focus();
    };
    // A pause or another review can race either dialog. Check both the policy
    // and the request before offering a decision again. Never repeat the write.
    async function sendDecision(body, reject = false) {
      const current = $('#confirm-form', root) || form;
      try {
        // For production the server says which limits of the CA are shown here. The approval covers no others.
        if (!reject && req.policyVersion) body = { ...body, policyVersion: req.policyVersion };
        return await api.call(reject ? 'rejectPortalRequest' : 'approvePortalRequest', { params, body });
      } catch (problem) {
        if (problem.status === 403 || problem.status === 409) {
          const [latest, request] = await Promise.all([
            api.call('portalOptions'), api.call('portalRequest', { params }),
          ]).catch(() => []);
          if (current.isConnected && request && (!request.canReview || (!reject && latest.disabled))) {
            refreshReview(latest, request);
            return V.forms.CANCELLED;
          }
          if (current.isConnected && request && !reject && request.policyVersion !== req.policyVersion) {
            refreshReview(latest, request);
            $('#review-request-error', root).textContent = V.forms.explain(problem);
            return V.forms.CANCELLED;
          }
        }
        throw problem;
      }
    }
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const reject = event.submitter?.name === 'reject';
      if (!reject && !approve) return;
      if (reject && !reason.value.trim()) {
        error.textContent = 'Enter a rejection reason.';
        reason.focus();
        return;
      }
      const controls = [...event.currentTarget.querySelectorAll('button:not([disabled])')];
      controls.forEach((control) => { control.disabled = true; });
      try {
        if (!reject && req.production) {
          const latest = await api.call('portalOptions');
          if (!form.isConnected) return;
          if (latest.disabled) return refreshReview(latest);
          if (!latest.productionReview) throw new api.ApiError(unavailable);
          return V.confirm.dialog({
            heading: `Approve production request · ${types[req.type]}`,
            body: html`<p>${req.requesterName} requested ${req.name} for ${req.names.join(', ')}.</p>${scope}`,
            confirm: 'Approve production request',
            change: { action: 'approve_certificate_request', requestId: req.id },
            send: sendDecision,
            done() { toast('Request approved.', { tone: 'success' }); V.app.reload(); },
          });
        }
        if (await sendDecision(reject ? { reason: reason.value.trim() } : {}, reject) === V.forms.CANCELLED) return;
        if (!form.isConnected) return;
        closeModal();
        toast(reject ? 'Request rejected.' : 'Request approved.', { tone: reject ? 'info' : 'success' });
        await V.app.reload();
      } catch (problem) {
        error.textContent = V.forms.explain(problem, { write: reject || !req.production });
        error.focus();
      } finally {
        controls.forEach((control) => { control.disabled = false; });
      }
    });
  }
})();
