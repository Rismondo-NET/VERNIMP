// Read-only TLS monitoring, manual CSR signing, and audited certificate downloads.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui, forms } = V;
  const { $, html, put, title, panel, table, fit, empty, button, linkButton, may,
    chip, date, when, facts, fingerprint, openModal, closeModal, toast } = ui;
  const base = '#discovery/monitored-endpoints';
  const endpointHref = (id) => `${base}/${encodeURIComponent(id)}`;
  const manualHref = (id = '') => `#certificates/manual/new${id ? `?endpoint=${encodeURIComponent(id)}` : ''}`;
  const load = (name, params) => api.call(name, { params });
  const choices = (values) => Object.entries(values).map(([value, label]) => ({ value, label }));
  const protocols = {
    tls: 'TLS', ldaps: 'LDAPS (TLS)', smtp_starttls: 'SMTP STARTTLS', imap_starttls: 'IMAP STARTTLS',
    pop3_starttls: 'POP3 STLS', ldap_starttls: 'LDAP STARTTLS', ftp_starttls: 'FTP AUTH TLS',
    postgresql_starttls: 'PostgreSQL STARTTLS', xmpp_starttls: 'XMPP STARTTLS', rdp: 'RDP TLS',
  };
  const formats = {
    certificate: 'PEM certificate', chain: 'PEM issuer chain', fullchain: 'PEM full chain',
    der: 'DER certificate', key: 'PEM private key', pfx: 'PKCS#12 (modern encryption)', legacy: 'PKCS#12 (legacy encryption)',
  };
  const states = {
    observed: ['success', 'Observed'], unreachable: ['error', 'Unreachable'], needs_attention: ['error', 'Needs attention'],
    not_checked: ['warning', 'Not checked'],
  };
  const status = (value) => chip(...(states[value] || ['neutral', 'Awaiting first probe']));
  const action = (label, name, data, tone = '') => button(label, { action: name, data, tone });
  const thresholdHint = 'Enter up to 10 different days before expiry, such as 30, 14, 7. Short-lived certificates warn when a third of their lifetime is left.';
  const days = (raw) => raw?.split(',').map((item) => item.trim()).filter(Boolean).map(Number) || [];
  function validateDays(raw) {
    if (!raw?.trim()) return '';
    const values = days(raw);
    return values.length <= 10 && new Set(values).size === values.length &&
      raw.split(',').every((part) => /^\d+$/.test(part.trim())) && values.every((n) => n >= 1 && n <= 365)
      ? '' : 'Use up to 10 different whole numbers from 1 to 365, separated by commas.';
  }
  const probeState = (e) => e.paused ? ['neutral', 'Paused'] : states[e.latest?.status || e.lastStatus] || ['neutral', 'Awaiting first probe'];
  const NOT_CHECKED = { monitor_address_refused: 'Address not allowed', discovery_scan_refused: 'Checks are stopped' };
  const endpointVerb = (e) => html`${chip(...probeState(e))}${!e.paused && NOT_CHECKED[e.latest?.cause || e.lastCause] && html`<small>${NOT_CHECKED[e.latest?.cause || e.lastCause]}</small>`}`;
  const protocolWords = (e) => protocols[e.protocol] || e.protocol;

  function endpointActions(e) {
    const quiet = (e.latest?.status || e.lastStatus) === 'not_checked' || (!e.certificateId && (e.latest?.facts || e.lastServed?.facts || e.lastExpiry));
    return html`${may('manage') && action('Edit endpoint…', 'monitor-edit')}
        ${may('manage') && !api.isSample() && action('Remove endpoint…', 'monitor-remove')}
        ${may('deploy') && !e.paused && action('Probe now', 'monitor-probe', { id: e.id }, quiet ? '' : 'primary')}`;
  }

  V.views['monitored-endpoints'] = {
    detail: {
      title: 'Watched service', href: endpointHref, pageActions: true,
      describe: e => ({ name: e.name, sub: protocolWords(e), state: endpointVerb(e),
        facts: [['Address', e.address], ['TLS name', e.sni], ['Last observed expiry', e.lastExpiry && date(e.lastExpiry)],
          ['Last check', e.lastCheckedAt && when(e.lastCheckedAt)], ['Next probe', e.nextProbeAt && when(e.nextProbeAt)], ['Issuer', e.lastTrust?.issuer]],
        actions: endpointActions(e) }),
    },
    section: 'discovery',
    title: 'Watched services',
    load: () => api.isSample() ? { endpoints: [] } : load('monitorEndpoints'),
    render({ endpoints }) {
      const actions = may('manage') && html`${action('Expiry thresholds…', 'monitor-policy')}${action('Add endpoint…', 'monitor-add', {}, 'primary')}`;
      return html`${V.discovery.heading('monitored-endpoints', 'Check what a service presents and get expiry alerts. Monitoring leaves renewal and installation with the service owner.', actions)}
        ${!may('manage') && html`<p>${may('deploy') ? 'You can run a check from any active endpoint. An administrator can add endpoints or change schedules.'
          : 'You can review checks and alerts. Operators can run checks and administrators can configure endpoints.'}</p>`}
        ${panel('Endpoints', endpoints.length ? V.tables.list('endpoint', endpoints, {
          inventory: true, caption: 'Watched services', noun: 'endpoints', placeholder: 'Search name, address or TLS name', sort: 'name',
          search: (e) => [e.name, e.address, e.sni, protocolWords(e), probeState(e)[1], e.lastTrust?.issuer],
          filters: [
            { id: 'state', label: 'Filter by probe status', all: 'All statuses', value: (e) => probeState(e)[1] },
            { id: 'protocol', label: 'Filter by protocol', all: 'All protocols', value: (e) => e.protocol, words: (p) => protocols[p] || p },
          ],
          columns: [
            { id: 'name', label: 'Endpoint', locked: true, value: (e) => e.name, cell: (e) => html`<a class="break" href="${endpointHref(e.id)}" data-entry="${e.id}" aria-haspopup="dialog"><strong>${e.name}</strong></a>${V.parts.copyButton(e.name, 'name', e.id)}
              ${e.name !== e.address && html`<small class="break">${e.address}</small>`}
              ${e.sni && html`<small class="break">TLS name ${e.sni}</small>`}` },
            { id: 'protocol', label: 'Protocol', value: protocolWords, cell: protocolWords },
            { id: 'state', label: 'Probe status', fit: true, type: 'severity', value: (e) => V.tables.urgency(probeState(e)[0]), cell: endpointVerb },
            { id: 'expires', label: 'Last observed expiry', fit: true, type: 'date', first: 'asc', value: (e) => e.lastExpiry, cell: (e) => e.lastExpiry ? date(e.lastExpiry) : '—' },
            { id: 'next', label: 'Next probe', fit: true, type: 'date', first: 'asc', value: (e) => e.nextProbeAt, cell: (e) => e.nextProbeAt ? when(e.nextProbeAt) : '—' },
            V.tables.plain('address', 'Address', (e) => e.address, { type: 'ip' }),
            V.tables.time('checked', 'Last check', (e) => e.latest?.checkedAt || e.lastCheckedAt),
            V.tables.issuerColumn(endpoints, (e) => e.lastTrust?.issuer, { optional: true }),
          ],
        })
          : empty('No watched services', may('manage')
            ? 'Use Add endpoint for a known host and port, or open a found certificate and choose Watch this service.'
            : 'Ask an administrator to add the service. Include its host, port and TLS name.', linkButton('Found certificates', '#discovery')), { count: endpoints.length })}`;
    },
  };

  const isAddress = (host) => /^\d+(\.\d+){3}$/.test(host) || host.includes(':');
  /** VERNIMP refused the call itself: the system was not asked, so the page does not send anyone there. */
  const stoppedNotice = () => html`<p class="notice" role="status">The <a href="#discovery/sources">scan allowlist</a> stops all endpoint checks. The system itself was not asked.
    ${!may('manage') && 'Ask an administrator to review it.'}</p>`;
  const refusedNotice = (e) => html`<div class="notice" role="status">
    <p>VERNIMP did not contact this endpoint. ${isAddress(e.host) ? 'Its address is' : html`${e.host} leads to an address`} outside the
      <a href="#discovery/sources">networks it may check</a>. The system itself was not asked.</p>
    ${may('manage') ? isAddress(e.host)
      ? html`<div class="actions">${action('Allow this address…', 'monitor-allow', { address: e.host }, 'primary')}</div>`
      : html`<p>${ui.inTenant() ? 'Add its address to the scan allowlist. An address outside the networks of this tenant needs the platform administrator.'
        : 'Add its address to the scan allowlist, then choose Probe now.'}</p>`
      : html`<p>Ask an administrator to allow it.</p>`}
  </div>`;

  /** Adds one address to the scan allowlist and leaves every other entry as it is. */
  async function allowAddress(address) {
    const now = await load('discoverySources');
    // One more address must not switch checks on again that an administrator stopped.
    if (now.networkPolicyChanged || !Array.isArray(now.scanAllowlist) || !now.networkRevision || (now.networkOverride && !now.scanAllowlist.length))
      throw new api.ApiError('The scan allowlist stops all endpoint checks. Open Discovery, Networks and logs and review it first.');
    try {
      await api.call('setDiscoveryNetworks', { body: { networkRevision: now.networkRevision, scanAllowlist: [...now.scanAllowlist, address] } });
    } catch (error) {
      if (error.status === 400 && now.networkDefaults?.length)
        throw new api.ApiError(`${address} is outside the networks set for this ${ui.inTenant() ? 'tenant' : 'installation'} (${now.networkDefaults.join(', ')}). ${ui.inTenant() ? 'Ask the platform administrator to assign it.' : 'Extend them under Settings → Server settings first.'}`);
      throw error;
    }
  }
  const allowWords = (address) => html`<p>This adds <strong>${address}</strong> to the scan allowlist. Scans may then check it too.</p>`;

  V.views['monitored-endpoint'] = {
    section: 'discovery',
    parent: ['discovery/monitored-endpoints', 'Watched services'],
    title: ({ endpoint }) => endpoint.name,
    async load(params) {
      const data = await load('monitorEndpoint', params);
      // The inventory record of the served certificate says whether VERNIMP already manages it.
      const { servedSightingId } = data.endpoint;
      return { ...data, sighting: servedSightingId ? await load('discoverySighting', { id: servedSightingId }).catch(() => null) : null };
    },
    render({ endpoint: e, history, findings, sighting }) {
      const o = e.latest;
      const observed = o?.facts ? o : e.lastServed;
      const f = observed?.facts;
      const lastKnown = !o?.facts && !!f;
      const expected = !e.certificateId ? 'No certificate linked' : o?.verified
        ? chip('success', 'Verified on the wire') : o?.facts && o.versionId
          ? chip('warning', 'Match not confirmed') : 'Awaiting comparison';
      const checkNow = may('deploy') ? 'Choose Probe now to check again.' : 'An operator can run a new check.';
      const historyHref = history.length === 50 ? `${endpointHref(e.id)}?before=${history.at(-1).id}` : '';
      const showIssuer = V.ui.issuers(history.map((h) => h.facts.issuer));
      const refused = o?.status === 'not_checked';
      const actions = endpointActions(e);
      return html`${title(e.name, `${e.address} · ${protocols[e.protocol] || e.protocol}`, actions)}
        ${facts([
          ['Latest probe', endpointVerb(e), o ? when(o.checkedAt) : ''],
          [lastKnown ? 'Last known expiry' : 'Served expiry', f ? date(f.notAfter) : '—'],
          ['Fingerprint comparison', expected],
          ['Next probe', e.paused ? 'Paused' : e.nextProbeAt ? when(e.nextProbeAt) : 'Pending', `About every ${ui.span(e.intervalSeconds * 1000)}`],
        ])}
        ${e.paused ? html`<p class="notice">Scheduled checks are paused. ${may('manage') ? 'Edit the endpoint to resume them.' : 'Ask an administrator to resume them.'}</p>`
          : !o ? html`<p class="notice">Waiting for the first scheduled check. ${may('deploy') && 'Choose Probe now to check immediately.'}</p>`
            : o.cause === 'discovery_scan_refused' ? stoppedNotice() : refused ? refusedNotice(e) : !o.facts && html`<p class="notice">The latest check could not read a certificate. Confirm the address and TLS name. ${checkNow}</p>`}
        ${panel('Renewal and installation', e.certificateId
          ? html`<p>After installing the signed certificate, run a new check to compare its fingerprint with the linked version.</p>
            ${linkButton('Open linked certificate', '#certificates/' + encodeURIComponent(e.certificateId))}`
          : renewal(e, f, sighting))}
        ${panel('Findings', findings.length
          ? html`<ul class="plain spaced">${findings.map((item) => html`<li>${item.message}</li>`)}</ul>`
          : html`<p class="muted">${o ? 'No open findings.' : 'Findings appear after the first probe.'}</p>`)}
        ${f ? panel(lastKnown ? 'Last known certificate' : 'Served certificate', html`${lastKnown && html`<p class="notice">Last successful observation ${when(observed.checkedAt)}. The current certificate is unknown.</p>`}<dl class="definition">
          <div><dt>SHA-256 fingerprint</dt><dd>${fingerprint(observed.fingerprint)}</dd></div>
          <div><dt>Issuer</dt><dd>${f.issuer}</dd></div>
          <div><dt>Names</dt><dd>${f.names.join(', ') || 'No subject alternative names'}</dd></div>
          <div><dt>Key</dt><dd>${f.keyType} · ${f.keyBits} bits${f.curve && ` · ${f.curve}`}</dd></div>
          <div><dt>Signature</dt><dd>${f.signatureAlgorithm}</dd></div>
          <div><dt>SNI or host name</dt><dd>${e.sni || e.host} · ${f.nameMatches ? 'Matches' : 'Mismatch'}</dd></div>
          <div><dt>Chain completeness</dt><dd>${observed.chainCompleteness} · ${f.presentedCerts} presented</dd></div>
          <div><dt>Trust result</dt><dd>${f.chainResult.replaceAll('_', ' ')}${f.trustRoots?.length ? html`<small>${f.trustRoots.map((root) => root.replaceAll('_', ' ')).join(', ')}</small>` : ''}</dd></div>
          <div><dt>TLS</dt><dd>${f.tlsVersion} · ${f.tlsCipherSuite}</dd></div>
        </dl><details data-detail="served-chain"><summary>Served chain (PEM)</summary><pre class="break">${observed.chainPem}</pre></details>`) : ''}
        ${panel('Fingerprint history', history.length
          ? html`${table(['Observed', 'SHA-256 fingerprint', 'Issuer', 'Expires'], history.map((h) => [
              when(h.checkedAt), fingerprint(h.fingerprint), showIssuer(h.facts.issuer), date(h.facts.notAfter),
            ]), 'First observation and subsequent fingerprint changes')}
            ${historyHref && linkButton('Older observations', historyHref)}`
          : html`<p class="muted">The first successful check and later fingerprint changes will appear here.</p>`)}
        <div class="actions">${linkButton('All watched services', base)}
          ${e.sightingId && linkButton('Where it was found', '#discovery/sightings/' + encodeURIComponent(e.sightingId))}</div>`;
    },
  };

  /** How the served certificate can be renewed: by VERNIMP, or by hand. */
  function renewal(e, served, x) {
    const manage = may('manage');
    const byHand = manage && linkButton('Create a manual CSR', manualHref(e.id));
    const claim = x?.claim && !x.claim.archived ? x.claim : null;
    const certificateLink = (id, name) => html`<a class="break" href="#certificates/${encodeURIComponent(id)}">${name}</a>`;
    if (!served) return html`<p>After the first successful check, VERNIMP can take over the renewal of the certificate it finds here.</p>
      ${byHand && html`<div class="actions">${byHand}</div>`}`;
    if (x?.match.status === 'matched') return html`<p>This server uses ${certificateLink(x.match.certificates[0].certificateId, x.match.certificates[0].name)}, which VERNIMP manages.</p>`;
    if (claim) {
      const [label, href] = V.takeover.nextStep(x);
      return html`<p>${certificateLink(claim.certificateId, claim.certificateName)} is set up to replace this certificate. The server still uses the old one.</p>
        <div class="actions">${manage ? linkButton(label, href, 'primary') : ''}</div>`;
    }
    if (x?.match.status === 'candidate') return html`<p>VERNIMP has ${x.match.certificates.map((c, i) => html`${i > 0 && ', '}${certificateLink(c.certificateId, c.name)}`)} with the same names. This server uses another certificate.</p>
      <div class="actions">${manage && linkButton('Choose the system', V.takeover.nextStep(x, x.match.certificates[0].certificateId, null)[1], 'primary')}</div>`;
    return html`<p>${manage ? 'VERNIMP can order a new certificate, install it here and renew it from then on.' : 'An administrator can let VERNIMP renew this certificate.'}
        ${manage && 'To renew by hand instead, create a signing request (CSR) for your CA.'}</p>
      ${manage && html`<div class="actions">${x ? V.takeover.button(x)
        : button('Let VERNIMP manage it…', { action: 'discovery-claim', allowed: false, reason: e.paused ? 'This certificate was read by an older version. Resume the checks in Edit endpoint first.' : 'This certificate was read by an older version. Choose Probe now first.' })}${byHand}</div>`}`;
  }

  function modalForm(heading, spec, intro = '') {
    const root = openModal(html`<h2 id="modal-title">${heading}</h2>${intro}<div id="monitor-form-host"></div>`);
    const host = $('#monitor-form-host', root);
    forms.mount(host, spec);
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.textContent = 'Cancel';
    cancel.onclick = closeModal;
    $('.form-actions', host).append(cancel);
    $('input, select, textarea', host)?.focus();
    return host;
  }

  function editEndpoint(e = {}, sighting) {
    const id = 'monitor-endpoint-form';
    const address = e.address || '';
    const fields = [
      ...(!sighting ? [{ name: 'address', label: 'Host and port', required: true, value: address, placeholder: 'printer.example:443' }] : []),
      { name: 'name', label: 'Display name', value: e.name },
      { name: 'sni', label: 'TLS server name (SNI)', value: e.sni, hint: 'Use the service’s DNS name if several sites share this address. Leave blank to use the host from the address.' },
      ...(!sighting ? [{ name: 'protocol', label: 'Protocol', type: 'select', required: true, value: e.protocol || 'tls', options: choices(protocols) }] : []),
      { name: 'intervalSeconds', label: 'Check interval in seconds', type: 'number', min: 60, max: 2592000,
        value: e.intervalSeconds || 21600, hint: 'The default is 6 hours (21600 seconds). Choose between 1 minute and 30 days.' },
      { name: 'expiryDays', label: 'Expiry warnings', value: e.expiryDays?.join(', '), validate: validateDays, hint: `${thresholdHint} Leave blank to use the defaults.` },
      { name: 'paused', label: 'Pause scheduled probes', type: 'checkbox', value: e.paused, hint: e.id ? 'Pausing closes the open alerts of this endpoint.' : '' },
    ];
    const save = forms.editRevision(e, async () => (await load('monitorEndpoint', { id: e.id, before: '' })).endpoint, fields);
    const host = modalForm(sighting ? 'Monitor this endpoint' : e.id ? 'Edit watched service' : 'Add watched service', {
      id, fields, submit: 'Save endpoint',
      onSubmit(values) {
        return save((revision) => api.call(sighting ? 'claimMonitorEndpoint' : e.id ? 'updateMonitorEndpoint' : 'createMonitorEndpoint', {
          params: { id: sighting?.id || e.id }, body: { ...values, revision, expiryDays: days(values.expiryDays), intervalSeconds: Number(values.intervalSeconds || 0) },
        })).catch((error) => {
          const { code, evidence, summary } = error.cause || {};
          if (code === 'monitor_address_refused') {
            error.field = 'address';
            error.fieldMessage = summary;
            error.message = evidence.reason === 'networks' ? 'Allow the address below, or enter another one.'
              : ['off', 'review'].includes(evidence.reason) ? 'Review the scan allowlist first.'
                : evidence.reason === 'tenant' ? 'Enter another address, or ask the platform administrator to assign this network.' : 'Enter another address.';
            offerAddress(host, evidence);
          }
          throw error;
        });
      },
      onSuccess(result) {
        closeModal();
        if (location.hash === endpointHref(result.id)) return V.app.reload();
        location.hash = endpointHref(result.id);
      },
    }, html`${sighting && html`<p class="break"><strong>${sighting.place}</strong></p>`}
      <p>Checks only read the certificate. Public addresses work directly. A private address must be in the <a href="#discovery/sources">scan allowlist</a>.</p>`);
  }

  /** The way out of a refusal in the form that was refused: allow the address there, then save again. */
  function offerAddress(host, { reason, address }) {
    $('#monitor-allow', host)?.remove();
    const form = $('form', host);
    const box = document.createElement('div');
    box.id = 'monitor-allow';
    box.className = 'notice';
    if (['off', 'review'].includes(reason)) {
      put(box, html`<a href="#discovery/sources">Open the scan allowlist</a>`);
      $('.form-actions', form).before(box);
    }
    if (reason !== 'networks') return;
    put(box, html`${allowWords(address)}<p class="error-text" role="alert" hidden></p>
      <div class="actions"><button type="button" class="primary">Allow this address and save</button></div>`);
    // While the address is refused, allowing it is the main action.
    const save = $('button[type=submit]', form);
    save.classList.remove('primary');
    const done = () => { box.remove(); save.classList.add('primary'); };
    $('.form-actions', form).before(box);
    const allow = $('button', box);
    allow.onclick = async () => {
      allow.disabled = true;
      try {
        await allowAddress(address);
        done();
        form.requestSubmit();
      } catch (error) {
        allow.disabled = false;
        Object.assign($('.error-text', box), { hidden: false, textContent: forms.explain(error) });
      }
    };
    form.addEventListener('input', done, { once: true });
    // The form puts the focus on its message first. The way out below it has to be visible too.
    requestAnimationFrame(() => box.scrollIntoView({ block: 'nearest' }));
  }

  // Another page can fill in the address of a service that it knows.
  V.actions.register('monitor-add', (el) => {
    const { address, protocol, name } = el?.dataset || {};
    editEndpoint(address ? { address, protocol, name } : {});
  });
  V.actions.register('monitor-edit', () => editEndpoint(V.current.data.endpoint));
  V.actions.register('monitor-allow', (el) => {
    const { endpoint: e } = V.current.data;
    const { address } = el.dataset;
    const root = openModal(html`<h2 id="modal-title">Allow ${address}</h2>${allowWords(address)}
      <p class="error-text" role="alert" hidden></p>
      <div class="dialog-footer"><button type="button" id="allow-cancel">Cancel</button><button type="button" class="primary" id="allow-address">Allow and check</button></div>`);
    $('#allow-cancel', root).onclick = closeModal;
    const allow = $('#allow-address', root);
    allow.onclick = async () => {
      allow.disabled = true;
      try {
        await allowAddress(address);
        if (!e.paused) await api.call('probeMonitorEndpoint', { params: { id: e.id } });
        closeModal();
        toast(e.paused ? 'Address allowed.' : 'Address allowed. A check is queued.');
        V.app.reload();
      } catch (error) {
        allow.disabled = false;
        Object.assign($('.error-text', root), { hidden: false, textContent: forms.explain(error) });
      }
    };
    allow.focus();
  });
  V.actions.register('monitor-remove', () => {
    const { endpoint: e } = V.current.data;
    return V.pieces.confirmAction({
      heading: `Remove ${e.name}`, confirm: 'Remove endpoint', tone: 'danger', hasKey: false,
      body: html`<p>VERNIMP stops checking <strong>${e.address}</strong>. Its observations and fingerprint history are deleted and its open alerts close.</p>
        <p>The service and its certificate stay as they are.${e.certificateId && ' The linked certificate stays in VERNIMP.'}</p>`,
      request: () => ['removeMonitorEndpoint', { params: { id: e.id } }],
      done: 'Endpoint removed.', after: () => { location.hash = base; },
    });
  });
  V.actions.register('monitor-claim', () => editEndpoint({}, V.current.data.sighting));
  V.actions.register('monitor-probe', async (el) => {
    el.disabled = true;
    try {
      const result = await api.call('probeMonitorEndpoint', { params: { id: el.dataset.id } });
      toast('TLS probe queued.');
      location.hash = `#jobs/${result.jobId}`;
    } catch (error) {
      toast(forms.explain(error));
    } finally {
      el.disabled = false;
    }
  });
  V.actions.register('monitor-policy', async () => {
    try {
      const policy = await load('monitorPolicy');
      modalForm('Default expiry thresholds', {
        id: 'monitor-policy-form', submit: 'Save thresholds',
        fields: [{ name: 'expiryDays', label: 'Expiry thresholds', required: true, value: policy.expiryDays.join(', '), hint: thresholdHint, validate: validateDays }],
        onSubmit: (v) => api.call('saveMonitorPolicy', { body: { expiryDays: days(v.expiryDays) } }),
        onSuccess() { closeModal(); toast('Expiry thresholds saved.'); },
      });
    } catch (error) {
      toast(forms.explain(error, { write: false }));
    }
  });

  const subjectFields = {
    commonName: 'Common name', organization: 'Organization', organizationalUnit: 'Organizational unit',
    country: 'Country code', province: 'State or province', locality: 'City or locality',
  };
  V.views['manual-certificate-new'] = {
    section: 'certificates',
    parent: ['certificates', 'Certificates'],
    title: 'Manual CSR',
    form: true,
    async load({ endpointId, consoleName }) {
      if (endpointId) return (await load('monitorEndpoint', { id: endpointId, before: '' })).endpoint;
      if (!consoleName) return {};
      return (await V.consoleTLS.suggestions()).includes(consoleName)
        ? { name: consoleName.slice(0, 64), host: consoleName, consoleName } : { unavailable: true };
    },
    render(e) {
      if (e.unavailable) return html`${title('Console name unavailable')}<p>Review the available HTTPS names in <a href="#settings/address">Console address</a>.</p>`;
      return html`${title('Create a manual CSR', e.id ? e.name : 'Create a request to send to your signing CA.')}
        ${ui.panel('Certificate request', may('manage') ? html`<div id="manual-csr-form-host"></div>` : html`<p>Only administrators can start a manual CSR.</p>`)}`;
    },
    bind(root, e, route = {}, { onCancel, onSaved, beforeSave, suggestedNames, labelledBy } = {}) {
      const host = $('#manual-csr-form-host', root);
      if (!host) return;
      forms.mount(host, {
        id: 'manual-csr-form', labelledBy, submit: 'Generate CSR',
        intro: e.consoleName && html`<p>For console HTTPS on <strong>${e.consoleName}</strong>. Return the signed certificate and issuer chain before you choose the certificate for the console.</p>`,
        columns: !onCancel, // the page has room for two, a dialog has not
        onCancel,
        cancel: onCancel ? undefined : { href: e.id ? endpointHref(e.id) : e.consoleName ? V.consoleTLS.choose(e.consoleName, '', route.consumer) : '#certificates', label: 'Cancel' },
        fields: [
          { name: 'name', label: 'Certificate name', required: true, value: e.name },
          { name: 'names', label: 'DNS names and IP addresses', type: 'list', required: true, value: suggestedNames || (e.host ? [e.sni || e.host] : []), hint: 'One name per line.',
            validate: names => e.consoleName && !V.consoleTLS.covers(names, e.consoleName) ? `Include ${e.consoleName} in the certificate’s DNS names.` : '' },
          V.ui.keyField({ preferred: 'rsa-3072' }),
          { name: 'environment', label: 'Environment', type: 'select', required: true, value: 'staging', options: choices(ui.ENVIRONMENTS),
            hint: 'For lab or staging, upload the chain including a root trusted for that environment.' },
          { name: 'renewBeforeDays', label: 'Prepare renewal this many days before expiry', type: 'number', required: true, value: 30 },
          ...Object.entries(subjectFields).map(([name, label], i) => ({ name, label, column: 'right', section: i === 0 && 'Subject' })),
        ],
        async onSubmit(values) {
          if (beforeSave) await beforeSave();
          const subject = Object.fromEntries(Object.keys(subjectFields).map((field) => [field, values[field]]));
          const { name, names, keyPolicy, environment, renewBeforeDays } = values;
          return api.call('createManualCertificate', { body: { name, names, keyPolicy, environment, renewBeforeDays, subject, endpointId: e.id || '' } });
        },
        onSuccess(cert) {
          if (onSaved) return onSaved(cert);
          const context = e.consoleName ? '?' + new URLSearchParams({ for: 'console', name: e.consoleName, ...(route.consumer && { consumer: route.consumer }) })
            : e.id ? '' : V.views['certificate-new'].pairing(route);
          location.hash = `#certificates/${cert.id}` + context;
        },
      });
    },
  };

  function manualPanel(c) {
    if (!c.manual) return panel('Manual CSR', html`<p>Ask an administrator to review the request and upload the signed certificate and issuer chain.</p>`, { id: 'manual-csr' });
    const r = c.manual?.pending;
    return panel('Manual CSR', r
      ? html`<p><strong>${r.stale ? 'Unsigned for more than 30 days' : 'Awaiting signature'}</strong>
          <small>Created <time datetime="${r.createdAt}">${date(r.createdAt)}</time></small></p>
        <p>${may('manage') ? 'Send this request to your CA, then upload the signed certificate and issuer chain.' : 'Ask an administrator to send the request to your CA and upload the signed certificate and issuer chain.'}</p>
        ${may('manage') && html`<div class="actions">
          ${action('Download CSR', 'manual-csr-download', { id: c.id, request: r.id })}
          ${action('Upload signed certificate…', 'manual-csr-upload', { id: c.id, request: r.id, environment: c.manual.environment }, 'primary')}
          ${action('Cancel CSR…', 'manual-csr-cancel', { id: c.id, request: r.id })}
        </div>`}`
      : html`<p>${c.manual.renewalCSRCancelled ? 'The renewal CSR for this version was cancelled. A new request must be generated manually.' :
          c.paused ? 'Automatic CSR preparation is paused.' : ['renewal_due', 'expired'].includes(c.state) ? 'CSR preparation is due. There is no unsigned CSR yet.' : c.versions.length ?
            `A fresh CSR will be prepared ${c.renewBeforeDays} days before expiry.` : 'There is no unsigned CSR.'}</p>
        ${may('manage') && action('Generate CSR', 'manual-csr-generate', { id: c.id })}`, { id: 'manual-csr' });
  }

  function versionTrust(c, version) {
    const trust = c.manual?.versionTrust?.[version.id];
    if (!c.manual) return '';
    const labels = {
      environment_trusted: 'Trusted for this environment',
      system_trusted: 'Trusted by server system roots',
      untrusted: 'Untrusted by server system roots',
      system_roots_unavailable: 'Server system roots unavailable',
    };
    return html`<small>${labels[trust?.chainTrust] || 'Chain trust unassessed'}
      ${trust?.untrustedAcknowledged ? ' · Acknowledged at upload' : ''}</small>`;
  }

  function saveFile({ bundle, filename }) {
    const url = URL.createObjectURL(bundle);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  V.actions.register('manual-csr-download', async ({ dataset }) => {
    try {
      saveFile(await load('downloadManualCSR', { id: dataset.id, requestId: dataset.request }));
    } catch (error) {
      toast(forms.explain(error, { write: false }));
    }
  });
  V.actions.register('manual-csr-generate', async ({ dataset }) => {
    try {
      await api.call('generateManualCSR', { params: { id: dataset.id } });
      toast('CSR ready to download.');
      await V.app.reload();
    } catch (error) {
      toast(forms.explain(error));
    }
  });
  V.actions.register('manual-csr-cancel', ({ dataset }) => {
    const root = openModal(html`<h2 id="modal-title">Cancel this CSR?</h2>
      <p>Cancellation permanently deletes the private key for this request. A certificate signed for it can no longer be uploaded.</p>
      <p class="field-error" id="cancel-csr-error" role="alert"></p>
      <div class="dialog-footer">
        <button id="keep-csr" type="button">Keep CSR</button>
        <button id="cancel-csr" class="danger" type="button">Cancel CSR and delete key</button>
      </div>`);
    const keep = $('#keep-csr', root);
    keep.onclick = closeModal;
    keep.focus();
    const cancel = $('#cancel-csr', root);
    cancel.onclick = async () => {
      cancel.disabled = true;
      try {
        await api.call('cancelManualCSR', { params: { id: dataset.id, requestId: dataset.request } });
        if (cancel.isConnected) closeModal();
        toast('CSR cancelled and private key deleted.');
        await V.app.reload();
      } catch (error) {
        if (cancel.isConnected) {
          $('#cancel-csr-error', root).textContent = forms.explain(error);
          cancel.disabled = false;
        }
      }
    };
  });
  function certificateProblem(input) {
    const text = input.trim();
    if (text.length > 256 * 1024) return 'Use at most 256 KiB of certificate data.';
    const blocks = text.match(/-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/g);
    if (!blocks || blocks.length > 32 || blocks.join('').replace(/\s/g, '') !== text.replace(/\s/g, ''))
      return 'Provide up to 32 PEM certificates only. Remove private keys, requests and other data.';
    return '';
  }

  V.actions.register('manual-csr-upload', ({ dataset }) => {
    const host = modalForm('Upload signed certificate', {
      id: 'manual-upload-form', submit: 'Store certificate version',
      fields: [
        { name: 'certificatePem', label: 'Certificate and issuer chain (PEM)', type: 'textarea', mono: true, required: true, rows: 8,
          validate: certificateProblem, hint: 'Paste one signed certificate and its issuer chain in any order. Include the trusted root for lab or staging. Never include a private key.' },
        ...(dataset.environment === 'production' ? [{
          name: 'acknowledgeUntrusted', label: 'Store this chain if the server cannot verify it against its system roots', type: 'checkbox',
          hint: 'Include the signing root for this option. Your acknowledgement is recorded on the version and in the audit log.',
        }] : []),
      ],
      onSubmit: (values) => api.call('uploadManualCertificate', { params: { id: dataset.id, requestId: dataset.request }, body: values }),
      async onSuccess() { closeModal(); toast('Certificate version stored.'); await V.app.reload(); },
    }, html`<div class="field">
      <label for="manual-certificate-file">Load one or more PEM files</label>
      <input id="manual-certificate-file" type="file" multiple accept=".pem,.crt,.cer,application/x-pem-file" aria-describedby="manual-file-error">
      <p class="field-error" id="manual-file-error" role="alert"></p>
    </div>`);
    const file = $('#manual-certificate-file', host.parentElement);
    const error = $('#manual-file-error', host.parentElement);
    const field = $('#manual-upload-form-certificatePem', host);
    const consent = $('#manual-upload-form-acknowledgeUntrusted', host);
    let revision = 0;
    const edited = () => {
      revision++;
      if (consent) consent.checked = false;
      error.textContent = '';
    };
    field.addEventListener('input', edited);
    file.onchange = async () => {
      const selected = Array.from(file.files);
      if (!selected.length) return;
      edited();
      field.value = '';
      const loading = revision;
      if (selected.length > 32 || selected.reduce((total, f) => total + f.size, 0) > 256 * 1024) {
        error.textContent = 'Choose up to 32 certificate files totalling at most 256 KiB.';
        return;
      }
      const current = () => loading === revision && host.isConnected && file.files.length === selected.length && selected.every((f, i) => file.files[i] === f);
      try {
        const parts = await Promise.all(selected.map((f) => f.text()));
        if (!current()) return;
        const pem = parts.map((p) => p.trim()).join('\n');
        const issue = parts.map(certificateProblem).find(Boolean) || certificateProblem(pem);
        if (issue) {
          error.textContent = issue;
          return;
        }
        edited();
        field.value = pem;
        field.focus();
      } catch {
        if (current()) error.textContent = 'Could not read the selected certificate files.';
      }
    };
  });

  function showPassword(password) {
    const root = openModal(html`<h2 id="modal-title">PKCS#12 password</h2>
      <p>Save this password before closing. VERNIMP shows it once.</p>
      <label for="generated-pfx-password">Generated password</label>
      <input id="generated-pfx-password" type="text" readonly autocomplete="off" spellcheck="false">
      <div class="dialog-footer"><button id="pfx-password-close" class="primary" type="button">Done</button></div>`);
    const field = $('#generated-pfx-password', root);
    field.value = password;
    root.closest('dialog').addEventListener('close', () => { field.value = ''; }, { once: true });
    $('#pfx-password-close', root).onclick = closeModal;
    field.focus();
    field.select();
  }

  async function confirmDownload(params, opt) {
    const c = V.current.data;
    const need = await V.approvals.perform({
      heading: 'Approve private key download', question: { action: 'export_key', certificateId: params.id, versionId: params.versionId },
      body: html`<p>Allow one download of the key for this certificate version.</p>`,
      confirm: 'Continue to download', prepareOnly: true, silentWhenFree: true,
    });
    if (need === forms.CANCELLED || V.current.data?.id !== c.id) return;
    const session = await api.call('session');
    if (V.current.data?.id !== c.id) return;
    const { typedName } = V.confirm.rule(session, 'export_key');
    const pfx = opt.format === 'pfx';
    const host = modalForm('Confirm private key download', {
      id: 'monitor-bundle-confirm', submit: 'Download bundle',
      fields: [...(typedName ? [{ name: 'typedName', label: `Type ${c.name} to confirm`, type: 'text', required: true,
        validate: (value) => value.trim().toLowerCase() === c.name.toLowerCase() ? '' : `Type the certificate name as shown: ${c.name}.` }] : []),
        ...(pfx ? [{ name: 'pfxPassword', label: 'PKCS#12 password', type: 'secret',
        hint: 'Enter at least 16 characters, or leave this blank to generate a password.',
        validate: (value) => !value || ([...value].length >= 16 && new TextEncoder().encode(value).length <= 128) ?
          '' : 'Use at least 16 characters and at most 128 UTF-8 bytes.' }] : []),
        ...V.confirm.passwordFields()],
      clearAfterAttempt: ['ownPassword', 'pfxPassword'],
      async onSubmit(values) {
        const request = { ...opt, typedName: values.typedName };
        let proof = { password: values.ownPassword };
        if (V.confirm.microsoft()) {
          const flow = await V.confirm.atMicrosoft(() => api.call('reauthBundle', { params, body: request }), host, '');
          if (flow === forms.CANCELLED) return flow;
          proof = { reauthId: flow.id };
        }
        return api.call('downloadBundle', { params, body: { ...request, ...proof, pfxPassword: values.pfxPassword } });
      },
      onSuccess(result) {
        if (!host.isConnected || !host.closest('dialog').open) return;
        saveFile(result);
        if (result.password) showPassword(result.password);
        else closeModal();
      },
    }, html`${opt.legacy && html`<p class="notice">Legacy PKCS#12 uses weaker encryption. Use this only when the target requires it.</p>`}${V.confirm.note()}`);
  }

  V.actions.register('certificate-bundle', ({ dataset }) => {
    const params = { id: dataset.id, versionId: dataset.version };
    const { key, pfx, legacy, ...open } = formats;
    const made = V.current.data?.keyComputer;
    const enrolls = V.current.data?.registrationOnly || V.current.data?.registrationFor?.length > 0, onlyPublic = V.current.data?.platformAdminNeeded || !!made || enrolls;
    modalForm(onlyPublic ? 'Download public certificate' : 'Download delivery bundle', {
      id: 'monitor-bundle-format', submit: onlyPublic ? 'Download' : 'Continue',
      fields: [{ name: 'format', label: 'File format', type: 'select', required: true, value: 'fullchain', options: choices(onlyPublic ? open : formats) }],
      async onSubmit({ format }) {
        const opt = { format: format === 'legacy' ? 'pfx' : format, legacy: format === 'legacy' };
        if (opt.format === 'key' || opt.format === 'pfx') return { privateOptions: opt };
        return api.call('downloadBundle', { params, body: opt });
      },
      onSuccess(result) {
        if (result.privateOptions) {
          // Finish closing the format picker before opening a dialog that
          // listens for its own close event.
          $('#modal').addEventListener('close', () => {
            void confirmDownload(params, result.privateOptions).catch((error) => toast(forms.explain(error)));
          }, { once: true });
          closeModal();
          return;
        }
        closeModal();
        saveFile(result);
      },
    }, made ? html`<p>The private key is on ${made.name || 'the computer that uses it'} and cannot be downloaded.</p>`
      : enrolls && html`<p>Devices enroll with this certificate. Its private key stays in VERNIMP and cannot be downloaded.</p>`);
  });

  V.monitor = { manualHref, manualPanel, versionTrust };
})();
