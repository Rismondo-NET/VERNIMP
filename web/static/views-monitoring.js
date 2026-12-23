// The heartbeat URL stays write-only. A new metrics token is shown once.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, panel, chip, button, may, roleReason, $, put, toast, openModal, closeModal, dateTime } = ui;
  const manage = (label, action, tone) => button(label, { action, tone, allowed: may('manage'), reason: roleReason('manage') });
  const resultLabels = {
    healthy: ['success', 'Accepted'],
    failure_signalled: ['warning', 'Failure signal accepted'],
    rejected: ['error', 'Receiver refused the request'],
    unknown: ['warning', 'Delivery unconfirmed'],
    not_sent: ['error', 'Request not sent'],
    unavailable: ['error', 'Stored URL unavailable'],
    unhealthy: ['warning', 'Scheduler unhealthy'],
  };
  const causes = {
    heartbeat_url_unavailable: 'The stored URL could not be opened. Enter it again in heartbeat settings.',
    heartbeat_policy_refused: 'The receiver address was blocked. Check the URL and allowed private addresses.',
    heartbeat_address_blocked: 'The receiver uses a blocked address. The allowed private addresses list cannot allow it.',
    heartbeat_dns_failed: 'DNS lookup failed. Check the hostname in the heartbeat URL.',
    heartbeat_connect_failed: 'Connection failed. Check that the receiver is reachable from VERNIMP.',
    heartbeat_tls_failed: 'The HTTPS handshake failed. Check the receiver’s TLS configuration and certificate trust.',
    heartbeat_request_failed: 'The HTTPS request could not be sent.',
    heartbeat_outcome_unknown: 'The request may have reached the receiver. Check your monitor for the result.',
    heartbeat_receiver_refused: 'The receiver returned an unsuccessful response. Check its URL and settings.',
  };
  const displayState = (on) => chip(on ? 'success' : 'neutral', on ? 'On' : 'Off');

  V.views['settings-monitoring'] = {
    section: 'settings',
    title: 'Monitoring',
    load: () => api.call('monitoringStatus'),
    render({ heartbeat, metrics }) {
      const result = resultLabels[heartbeat.result];
      return html`${V.settingsTitle('monitoring', ui.inTenant() ? 'Connect an external uptime monitor for this tenant.' : 'Connect an external uptime monitor or Prometheus-compatible scraper.')}
        ${panel('External heartbeat', html`
          ${heartbeat.privateAddressesPending && html`<p class="notice">Heartbeat is on hold. Edit the heartbeat to correct the HTTPS URL or add the allowed private addresses.</p>`}
          <dl class="definition">
            <div><dt>Status</dt><dd>${displayState(heartbeat.enabled)}</dd></div>
            <div><dt>Last attempt</dt><dd>${heartbeat.lastAttempt ? dateTime(heartbeat.lastAttempt) : 'None'} ${result && chip(...result)}
              ${causes[heartbeat.cause] ? html`<small>${causes[heartbeat.cause]}</small>` : ''}
              ${heartbeat.result === 'unhealthy' ? html`<small>Failure pings are off.</small>` : ''}
              ${may('manage') && heartbeat.httpStatus ? html`<small>HTTP ${heartbeat.httpStatus}</small>` : ''}</dd></div>
            <div><dt>Last successful health ping</dt><dd>${heartbeat.lastSuccess ? dateTime(heartbeat.lastSuccess) : 'None'}</dd></div>
            <div><dt>HTTPS URL</dt><dd>${heartbeat.urlConfigured ? 'Stored' : 'None configured'}</dd></div>
            <div><dt>Interval</dt><dd>${heartbeat.intervalMinutes} min</dd></div>
            <div><dt>Failure signal</dt><dd>${heartbeat.failureSuffix || 'Missed pings only'}</dd></div>
          </dl>`, { actions: manage('Edit heartbeat…', 'edit-heartbeat') })}
        ${!ui.inTenant() && panel('Prometheus metrics', html`
          <dl class="definition">
            <div><dt>Status</dt><dd>${displayState(metrics.enabled)}</dd></div>
            <div><dt>Scrape URL</dt><dd><code class="break">${location.origin}/metrics</code></dd></div>
            <div><dt>Token last changed</dt><dd>${metrics.changedAt ? dateTime(metrics.changedAt) : 'Never'}</dd></div>
            <div><dt>Certificate display names</dt><dd>${displayState(metrics.includeCertificateNames)}</dd></div>
          </dl>
          <p>Configure your scraper to send the token as a bearer credential and trust the console’s HTTPS certificate.</p>
          <div class="actions">${manage(metrics.enabled ? 'Rotate token…' : 'Generate token…', 'new-metrics-token', 'primary')}
            ${manage('Edit certificate labels…', 'edit-metrics-labels')}
            ${metrics.enabled && manage('Revoke token…', 'revoke-metrics-token')}</div>`)}`;
    },
  };

  function editor(heading, description, spec) {
    const root = openModal(html`<h2 id="modal-title">${heading}</h2>${description}<div id="monitoring-form-host"></div>`);
    const host = $('#monitoring-form-host', root);
    V.forms.mount(host, spec);
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.textContent = 'Cancel';
    cancel.onclick = closeModal;
    $('.form-actions', root).append(cancel);
  }

  V.actions.register('edit-heartbeat', () => {
    const current = V.current.data.heartbeat;
    editor('Edit heartbeat', '', {
      id: 'heartbeat-form', submit: 'Save heartbeat', clearAfterAttempt: ['url'],
      fields: [
        { name: 'enabled', label: 'Send heartbeat pings', type: 'checkbox', value: current.enabled },
        { name: 'url', label: 'Heartbeat HTTPS URL', type: 'secret',
          hint: current.urlConfigured ? 'Leave blank to keep the stored URL.' : 'Enter the full URL from your monitoring tool.' },
        { name: 'privateAddresses', label: 'Allowed private addresses', type: 'list', value: current.privateAddresses,
          validate: V.forms.validatePrivateAddresses,
          hint: 'Leave blank for a public receiver. For a private receiver, enter one IP address or range per line, such as 10.1.2.3 or 10.1.2.0/24.' },
        { name: 'intervalMinutes', label: 'Send every (minutes)', type: 'number', required: true,
          min: 1, max: 1440, value: current.intervalMinutes },
        { name: 'failureSuffix', label: 'Failure path suffix', type: 'text', value: current.failureSuffix,
          hint: 'Use /fail when the monitor supports it. Leave blank for missed pings only.' },
      ],
      onSubmit: ({ enabled, url, intervalMinutes, failureSuffix, privateAddresses }) => api.call('setHeartbeat', {
        body: { enabled: !!enabled, intervalMinutes, failureSuffix, privateAddresses, ...(url ? { url } : {}) },
      }),
      onSuccess() {
        closeModal();
        toast('Heartbeat settings saved.');
        V.app.reload();
      },
    });
  });

  V.actions.register('edit-metrics-labels', () => {
    editor('Edit certificate labels', '', {
      id: 'metrics-labels-form', submit: 'Save labels',
      fields: [{ name: 'includeCertificateNames', label: 'Include certificate names in metrics', type: 'checkbox',
        value: V.current.data.metrics.includeCertificateNames, hint: 'Anyone who can read Prometheus can see these names.' }],
      onSubmit: ({ includeCertificateNames }) => api.call('setMetricsSettings', { body: { includeCertificateNames: !!includeCertificateNames } }),
      onSuccess() {
        closeModal();
        toast('Metrics labels saved.');
        V.app.reload();
      },
    });
  });

  function showToken(result) {
    const root = openModal(html`<h2 id="modal-title">Prometheus bearer token</h2>
      <p id="metrics-token-help">Copy the token into your scraper’s credential store before closing. VERNIMP shows it only once.</p>
      <div class="field">
        <label for="metrics-token-value">Bearer token</label>
        <input id="metrics-token-value" type="text" readonly autocomplete="off" spellcheck="false" aria-describedby="metrics-token-help">
        <div class="hint" id="metrics-token-feedback" role="status"></div>
      </div>
      <div class="dialog-footer">
        <button type="button" class="primary" id="metrics-token-copy">Copy token</button>
        <button type="button" id="metrics-token-done">Close</button>
      </div>`);
    const value = $('#metrics-token-value', root);
    const feedback = $('#metrics-token-feedback', root);
    const copy = $('#metrics-token-copy', root);
    value.value = result.token;
    result.token = '';
    root.closest('dialog').addEventListener('close', () => {
      value.value = '';
      if (root.contains(value)) put(root, '');
      V.app.reload();
    }, { once: true });
    copy.onclick = async () => {
      try {
        await navigator.clipboard.writeText(value.value);
        feedback.textContent = 'Token copied.';
      } catch {
        value.focus();
        value.select();
        feedback.textContent = 'Token selected. Copy it before closing.';
      }
    };
    $('#metrics-token-done', root).onclick = closeModal;
    copy.focus();
  }

  V.actions.register('new-metrics-token', () => {
    const rotate = V.current.data.metrics.enabled;
    editor(rotate ? 'Rotate metrics token' : 'Generate metrics token',
      rotate ? html`<p>Scrapers using the old token will lose access immediately.</p>` : html`<p>This enables the metrics endpoint.</p>`, {
        id: 'metrics-token-form', submit: rotate ? 'Rotate token' : 'Generate token', fields: [],
        onSubmit: () => api.call('rotateMetricsToken'),
        onSuccess(result) {
          showToken(result);
        },
      });
  });

  V.actions.register('revoke-metrics-token', () => V.pieces.confirmAction({
    heading: 'Revoke the metrics token',
    body: html`<p>This turns off the metrics endpoint and disconnects every scraper.</p>`,
    confirm: 'Revoke token',
    tone: 'danger',
    hasKey: false,
    request: () => ['revokeMetricsToken'],
    done: 'Metrics are off.',
    after: () => V.app.reload(),
  }));
})();
