// VERNIMP CA setup, activation and the publications of each signing generation.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, views } = V;
  const { html, title, panel, facts, table, fit, empty, chip, environment, may, roleReason, linkButton, button, dateTime, clock, $, toast } = V.ui;

  const href = (id) => '#settings/ca/vernimp/' + encodeURIComponent(id);
  const apiPath = (id) => '/api/v1/issuing-cas/' + encodeURIComponent(id);
  const parent = ['settings/ca', 'Certificate authorities'];
  const settingsView = { section: 'settings', parent };
  const load = (id) => api.call('issuingCa', { params: { id } });
  const denied = (heading) => html`${title(heading)}${panel('Administrator access required', html`<p>${roleReason('manage')}</p>`)}`;
  const option = (value, label) => ({ value, label });
  const rootCA = (ca) => ca.kind === 'root';
  const caSubject = (ca) => ({ type: 'ca_profile', id: ca.id, name: ca.name, environment: ca.environment });
  const ekus = [
    option('tls_server', 'TLS server'),
    option('tls_client', 'TLS client'),
    option('tls_both', 'TLS server and client'),
  ];
  const statuses = {
    active: ['success', 'Active'],
    pending_activation: ['warning', 'Awaiting activation'],
    waiting_for_signed_certificate: ['warning', 'Waiting for signed certificate'],
  };
  const reasons = {
    0: 'Unspecified',
    1: 'Key compromise',
    2: 'CA compromise',
    3: 'Affiliation changed',
    4: 'Superseded',
    5: 'Cessation of operation',
    9: 'Privilege withdrawn',
    10: 'Attribute authority compromise',
  };

  function publicationFields() {
    return [
      { name: 'issuerUrl', label: 'CA certificate URL (AIA)', inputType: 'url', hint: 'Use an HTTP address, or leave empty for VERNIMP’s URL for this generation.' },
      { name: 'crlUrl', label: 'Revocation list URL (CDP)', inputType: 'url', hint: 'Use an HTTP address, or leave empty for VERNIMP’s URL for this generation.' },
    ];
  }

  views['issuing-ca-new'] = {
    base: '#settings/ca',
    opener: '#settings/ca/vernimp/new',
    title: 'Create VERNIMP CA',
    description: 'VERNIMP generates the CA signing key and stores it encrypted.',
    load: (_route, { publicationOrigin }) => ({ publicationOrigin }),
    destination: (result, route) => href(result.id) + (route?.continuation || ''),
    bind(_root, { publicationOrigin } = {}, _route, { host, labelledBy, onSaved, onCancel, brief, defaultEnvironment = 'production' } = {}) {
      if (!host) return;
      const base = `${publicationOrigin}/pki/<generation>`;
      const urls = { issuerUrl: `${base}.crt`, crlUrl: `${base}.crl` };
      const publication = (v) => {
        const useDefaults = !!publicationOrigin && !v.useCustomUrls;
        return [
          ...(publicationOrigin ? [{ name: 'useCustomUrls', advanced: true, section: 'Publication URLs', label: 'Use custom URLs', type: 'checkbox' }] : []),
          ...publicationFields().map((field) => ({
            ...field,
            // Without suggestions nothing works before both are typed.
            advanced: !!publicationOrigin,
            section: !publicationOrigin && field.name === 'issuerUrl' ? 'Publication URLs' : '',
            type: useDefaults ? 'display' : 'text',
            mono: useDefaults,
            flag: !useDefaults,
            required: !publicationOrigin,
            derivedValue: true,
            value: useDefaults ? urls[field.name] : v[field.name] ?? (publicationOrigin ? urls[field.name] : ''),
            hint: useDefaults ? (field.name === 'crlUrl' ? 'VERNIMP assigns the generation ID when it creates the signing generation.' : '')
              : publicationOrigin ? 'Keep the suggestion for a generated URL, or enter a fixed HTTP URL.' : 'Enter an HTTP address.',
            validate: (url) => url.includes('<generation>') && url !== urls[field.name] ? 'Enter a fixed URL, or use the suggested URL.' : '',
          })),
        ];
      };
      V.forms.mount(host, {
        id: 'issuing-ca-form',
        brief: brief && ['name'],
        labelledBy,
        submit: 'Create VERNIMP CA',
        onCancel,
        intro: !publicationOrigin && html`<p class="notice" data-publication-notice>No publication origin is available. Set the ${may('manage') && !api.isSample() ? V.ui.settingLink('#settings/server/console?setting=public_url', 'server address') : 'server address'} or enter both publication URLs here.</p>`,
        redrawOn: ['kind', 'useCustomUrls'],
        fields: (v) => [
          { name: 'kind', label: 'CA type', type: 'select', required: true, noPlaceholder: true, value: 'root',
            options: [option('root', 'Self-signed root'), option('subordinate', 'Subordinate CA')] },
          { ...V.settingsFields.environment(defaultEnvironment), showWhen: (v) => v.kind === 'root',
            hint: 'Production activation requires approval.' },
          { name: 'name', label: 'Name of the CA', required: true, hint: '1 to 64 letters, digits, spaces, dots, hyphens or underscores.' },
          { name: 'ekuTemplate', label: 'Issued certificate use', type: 'select', required: true, noPlaceholder: true, value: 'tls_server', options: ekus },
          { name: 'leafValidityDays', label: 'Issued certificate validity in days', type: 'number', required: true, min: 1, max: 10950, value: 90 },
          { name: 'allowedNamePatterns', label: 'Allowed DNS name patterns', type: 'list', rows: 2, hint: 'One DNS name or wildcard per line.' },
          // Closed: every one of these has a value that works.
          { name: 'subject', advanced: true, section: 'CA certificate', label: 'Subject common name', hint: 'Defaults to the name of the CA.' },
          { name: 'keyPolicy', advanced: true, label: 'CA signing key', type: 'select', required: true, noPlaceholder: true, value: 'ecdsa-p256',
            options: [option('ecdsa-p256', 'ECDSA P-256'), option('ecdsa-p384', 'ECDSA P-384'), option('rsa-3072', 'RSA 3072'), option('rsa-4096', 'RSA 4096')] },
          { name: 'caValidityDays', advanced: true, label: 'Root validity in days', type: 'number', required: true, min: 2, max: 10950,
            value: 3650, showWhen: (v) => v.kind === 'root',
            validate: (days, v) => days > v.leafValidityDays ? '' : 'Root validity must be longer than the certificates it issues.' },
          { name: 'expiryNoticeDays', advanced: true, label: 'Days to warn before CA expiry', type: 'number', required: true, min: 1, max: 10950, value: 30,
            hint: 'May warn earlier for the renewal window.' },
          { name: 'pathLength', advanced: true, label: 'Maximum subordinate CA depth', type: 'number', required: true,
            min: 0, max: 255, value: 0, hint: 'Use 0 for a CA that signs only end certificates.' },
          { name: 'encipherment', advanced: true, section: 'Limits for issued certificates', label: 'Also allow key encipherment', type: 'checkbox', hint: 'Applies to issued certificates with RSA keys.' },
          { name: 'permittedDNSDomains', advanced: true, label: 'Permitted DNS domains', type: 'list', hint: 'One per line. A leading dot limits the constraint to subdomains.' },
          { name: 'excludedDNSDomains', advanced: true, label: 'Excluded DNS domains', type: 'list', hint: 'One per line. The signing CA must preserve the requested restrictions.' },
          { name: 'crlValidityDays', advanced: true, section: 'Revocation list', label: 'CRL validity in days', type: 'number', required: true, min: 1, max: 30, value: 7,
            hint: 'Refreshes halfway and after revocation.' },
          ...publication(v),
        ],
        onSubmit({ kind, encipherment, useCustomUrls, issuerUrl, crlUrl, ...policy }, { keyFor }) {
          const keyUsages = encipherment ? ['digital_signature', 'key_encipherment'] : ['digital_signature'];
          const body = { ...policy, keyUsages,
            ...((!publicationOrigin || useCustomUrls) && issuerUrl && issuerUrl !== urls.issuerUrl ? { issuerUrl } : {}),
            ...((!publicationOrigin || useCustomUrls) && crlUrl && crlUrl !== urls.crlUrl ? { crlUrl } : {}),
          };
          return api.call(kind === 'root' ? 'createIssuingRoot' : 'createIssuingSubordinate', { body, idempotencyKey: keyFor(body) });
        },
        onSuccess(result, _values, submitter) {
          V.forms.created(result, 'CA created.');
          if (onSaved) return onSaved(result, submitter);
          else location.hash = href(result.id);
        },
      });
    },
  };

  function state(ca) {
    if (ca.notAfter && Date.parse(ca.notAfter) <= clock.now()) return chip('error', 'CA certificate expired');
    return chip(...(statuses[ca.status] || ['neutral', ca.status]));
  }

  function publicationPanel(ca) {
    return panel('CA certificates and revocation lists', ca.generations.length
      ? html`<p>These are the URLs embedded in issued certificates. Every computer that checks such a certificate must reach them over HTTP. VERNIMP doesn’t test that. Before you issue production certificates, download both from another computer, for example with <code>curl</code>. If you use custom URLs, publish each generation’s files there and replace the CRL after every refresh.</p>
          ${ca.crlPublicationParked && html`<p class="notice">CRL publication is parked. Check the publication failure in <a href="#alerts">Alerts</a>, then retry.</p>
            <div class="actions">${button('Retry CRL publication', { action: 'retry-issuing-crl', data: { id: ca.id }, allowed: may('manage'), reason: roleReason('manage') })}</div>`}
          ${table([fit('Generation'), 'Publication URLs and files', fit('CRL on this server'), fit('Keep published until')],
            [...ca.generations].reverse().map((g) => {
              const download = (extension) => apiPath(ca.id) + '/publications/' + g.generation + '.' + extension;
              return [
                html`<strong>${g.generation}</strong><small>${g.active ? 'Current' : 'Previous'}</small><small>CA expires ${V.ui.date(g.notAfter)}</small>`,
                html`${V.app?.session?.activeTenantId ? V.fileButton('caCRT', 'Download certificate', { id: ca.id, generation: g.generation, description: `Download CA certificate for generation ${g.generation}` }) : html`<a href="${download('crt')}" download aria-label="Download CA certificate for generation ${g.generation}">Download certificate</a>`}
                  <small class="break"><code>${g.issuerUrl}</code></small>
                  ${V.app?.session?.activeTenantId ? V.fileButton('caCRL', 'Download CRL', { id: ca.id, generation: g.generation, description: `Download revocation list for generation ${g.generation}` }) : html`<a href="${download('crl')}" download aria-label="Download revocation list for generation ${g.generation}">Download CRL</a>`}
                  <small class="break"><code>${g.crlUrl}</code></small>`,
                html`${Date.parse(g.crlNextUpdate) <= clock.now() ? chip('error', 'Past next update') : chip('success', 'Up to date')}
                  <small>CRL ${g.crlNumber} · signed ${dateTime(g.crlThisUpdate)}</small><small>Next update ${dateTime(g.crlNextUpdate)}</small>`,
                html`${g.serveUntil ? dateTime(g.serveUntil) : 'While current'}
                  <small>${g.lastLeafExpiresAt ? 'Last leaf expires ' + dateTime(g.lastLeafExpiresAt) : 'No certificates issued'}</small>`,
              ];
            }), 'Files and publication URLs by CA generation')}`
      : empty('No published files yet', 'The CA certificate and its first CRL are available after activation.'), { count: ca.generations.length });
  }

  function revocationPanel(revocations) {
    const revocationState = (r) => {
      if (r.crlStatus === 'published') return html`${chip('success', 'Published by VERNIMP')}<small>CRL ${r.crlNumber} · ${dateTime(r.publishedAt)}</small>`;
      if (r.crlStatus === 'expired') return chip('neutral', 'Expired before publication');
      return chip('warning', 'Waiting for CRL refresh');
    };
    return panel('Revocations', revocations.length
      ? V.tables.list('revocation', revocations, {
          caption: 'Certificate revocations', noun: 'revocations', placeholder: 'Search certificate, serial number or reason', sort: '-revoked',
          search: (r) => [r.certificateName, r.serial, reasons[r.reasonCode]],
          filters: [
            { id: 'reason', label: 'Filter by reason', all: 'All reasons', value: (r) => reasons[r.reasonCode] },
            { id: 'crl', label: 'Filter by CRL publication', all: 'Any CRL publication', value: (r) => r.crlStatus,
              words: (s) => ({ published: 'Published by VERNIMP', expired: 'Expired before publication' })[s] || 'Waiting for CRL refresh' },
          ],
          period: { label: 'Revoked', value: (r) => r.revokedAt },
          columns: [
            { id: 'certificate', label: 'Certificate version', locked: true, value: (r) => r.certificateName,
              cell: (r) => html`<a href="#certificates/${r.certificateId}">${r.certificateName}</a><small>Serial <code>${r.serial}</code></small>` },
            { id: 'generation', label: 'Generation', fit: true, type: 'number', value: (r) => r.generation, cell: (r) => r.generation },
            { id: 'reason', label: 'Reason', value: (r) => reasons[r.reasonCode], cell: (r) => reasons[r.reasonCode] },
            { id: 'revoked', label: 'Revoked', fit: true, type: 'date', value: (r) => r.revokedAt, cell: (r) => dateTime(r.revokedAt) },
            { id: 'crl', label: 'CRL publication', fit: true, type: 'severity', words: ['published first', 'waiting first'],
              value: (r) => ({ published: 0, expired: 1 })[r.crlStatus] ?? 2, cell: revocationState },
          ],
        })
      : empty('No revocations recorded', 'Open a certificate issued by this CA to revoke one of its versions.'), { count: revocations.length });
  }

  // Both keyless paths take their EKU from the CA, even if a named template exists.
  function machineTLSBlocker(ca) {
    const policy = ca.policy || {};
    if (policy.ekuTemplate === 'tls_server') return 'This CA allows server authentication only. Choose a CA with TLS client as its default use.';
    if (!['tls_client', 'tls_both'].includes(policy.ekuTemplate) || !Number.isInteger(policy.leafValidityDays)
        || policy.leafValidityDays < 1 || policy.leafValidityDays > 10950) return 'Check the issuance policy before enrolling machines.';
    if (!Array.isArray(policy.keyUsages) || !policy.keyUsages.includes('digital_signature')) return 'The CA policy must allow digital signatures.';
    if (ca.status !== 'active' || !Number.isInteger(ca.activeGeneration) || ca.activeGeneration < 1) return 'This CA needs an active signing generation before it can issue certificates.';
    if (!ca.id || !['lab', 'staging', 'production'].includes(ca.environment)) return 'Check the CA profile and environment before enrolling machines.';
    if (!Number.isFinite(Date.parse(ca.notAfter))) return 'Check the CA certificate expiry before enrolling machines.';
    if (Date.parse(ca.notAfter) <= clock.now()) return 'The CA certificate has expired. Review CA renewal before enrolling machines.';
    return '';
  }

  function directoryState(ca, profile) {
    if (!profile.environment || profile.environment !== ca.environment) return 'Environment mismatch. Use a profile in the CA’s environment.';
    if (profile.activationPending) return 'Awaiting activation';
    if (!profile.directory) return 'Check the server address. No directory URL is configured.';
    if (profile.validityDays > ca.policy.leafValidityDays) return 'Validity exceeds CA policy';
    return 'Directory configured';
  }

  function enrollmentGuidance(ca, profiles) {
    const acme = html`<a href="#settings/acme">ACME enrollment</a>`;
    if (!profiles) return html`ACME profiles could not be read. Retry in ${acme}.`;
    if (!profiles.length) return html`No ACME profile for this CA. Review ${acme} to set up client renewal.`;
    return html`Check the machine name against both the CA and profile rules. Registration requires External Account Binding (EAB).
      ${ca.environment === 'production' && 'Production also requires an active enrollment grant.'}`;
  }

  function profileRow(ca, p) {
    const names = p.identifiers.length > 2 ? p.identifiers.length + ' identifiers' : p.identifiers.join(', ');
    return html`<div><dt><a class="break" href="#settings/acme/${encodeURIComponent(p.id)}">${p.name}</a></dt>
      <dd>${directoryState(ca, p)}
        <small>${names} · ${p.challenges.join(', ')} · ${p.keyTypes.join(', ')} · ${p.validityDays} days</small>
        ${p.allowIp && ca.policy.allowedNamePatterns?.length > 0 && html`<small>The CA’s DNS allowlist excludes IP addresses.</small>`}
      </dd></div>`;
  }

  const machineUse = (ca) => ca.policy.ekuTemplate === 'tls_client' ? 'Client authentication only' : 'Server and client authentication';

  function machineTLSPanel(ca, profiles) {
    const blocker = machineTLSBlocker(ca);
    const signing = may('sign_csr') && !api.isSample()
      ? linkButton('Request machine certificate', '#certificates/sign-csr?machine=' + encodeURIComponent(ca.id))
      : 'Ask an administrator to review the machine’s CSR in the live console.';
    return panel('Machine TLS certificates', html`
      ${blocker ? html`<p>${blocker}</p>` : html`
        <p><strong>${machineUse(ca)}.</strong> Generate the key on the machine. Manual signing and ACME use the CA defaults, even when a named template exists.</p>
        ${(ca.crlPublicationParked || !(Date.parse(ca.crlNextUpdate) > clock.now())) &&
          html`<p class="notice">Check the revocation list and its publication status below before rollout.</p>`}
        <dl class="definition">
          <div><dt>Manual signing</dt><dd>Use one exact DNS name and request up to ${ca.policy.leafValidityDays} days. Submit a new CSR for renewal.
            <div class="actions">${signing}</div></dd></div>
          <div><dt>ACME renewal</dt><dd>${enrollmentGuidance(ca, profiles)}</dd></div>
          ${profiles?.map((p) => profileRow(ca, p))}
        </dl>
        <p>This checks configuration only. Test mutual TLS with the receiving service before rollout.</p>`}
      <p>Printers and other devices can enroll through a <a href="#settings/scep">SCEP or EST profile</a>.</p>`);
  }

  views['issuing-ca'] = {
    ...settingsView,
    title: ({ ca }) => ca.name,
    async load({ id }) {
      const [ca, { revocations }] = await Promise.all([load(id), api.call('issuingRevocations', { params: { id } })]);
      let profiles = [];
      if (!machineTLSBlocker(ca) && !api.isSample()) {
        // The CA page and manual signing guidance remain usable if this optional read fails.
        const result = await api.call('acmeProfiles').catch((error) => {
          if (error.status === 401 || error.status === 403 || error.updateHold) throw error;
          return null;
        });
        profiles = Array.isArray(result?.profiles) ? result.profiles.filter((p) => p.caId === ca.id) : undefined;
      }
      // So may the notice about computers that trust only the previous root.
      const trust = ca.activeGeneration > 1 && may('manage') && V.rootTrust?.offers({ ...ca, source: 'vernimp' })
        ? await api.call('rootTrust', { params: { id } }).catch((error) => {
          if (error.status === 401 || error.status === 403 || error.updateHold) throw error;
          return null;
        }) : null;
      return { ca, revocations, profiles, trust };
    },
    render({ ca, revocations, profiles, trust }, { resume, continuation = '' } = {}) {
      const heading = ca.pendingGeneration ? 'Review signed certificate'
        : ca.activeGeneration ? 'Renew CA certificate' : 'Activate CA';
      const action = ca.pendingGeneration ? linkButton(heading, href(ca.id) + '/upload' + continuation, 'primary')
        : ca.activeGeneration ? linkButton(heading, href(ca.id) + '/renew')
        : button(heading, { action: 'activate-issuing-root', tone: 'primary', allowed: may('manage'), reason: roleReason('manage') });
      const plan = may('read') && !api.isSample() && linkButton('Plan CA change', href(ca.id) + '/change-plan');
      return html`${title(ca.name, rootCA(ca) ? 'VERNIMP root CA' : 'VERNIMP subordinate CA', html`${V.ui.rowActions('issuing-ca-more', ca.name, may('manage') && action, [ca.activeGeneration && V.rootTrust?.button({ ...ca, source: 'vernimp' }), ca.activeGeneration && V.caReissue?.button(ca), plan])}`)}
        ${facts([
          ['State', state(ca), ca.pendingGeneration && ca.activeGeneration ? 'Generation ' + ca.pendingGeneration + ' is awaiting its signed certificate.' : ''],
          ['Environment', ca.pendingGeneration && !ca.activeGeneration ? 'Assigned at activation' : environment(ca.environment)],
          ['Signing generation', ca.activeGeneration || 'None yet'],
          ['CA certificate expires', Number.isFinite(Date.parse(ca.notAfter)) ? dateTime(ca.notAfter) : ca.activeGeneration ? 'Unknown' : 'After activation'],
          ca.activeGeneration && ['Certificates', html`<a href="#certificates?ca=${encodeURIComponent(ca.name)}">Show certificates from this CA</a>`],
        ].filter(Boolean))}
        ${V.rootTrust?.notice(ca, trust)}
        ${resume && may('manage') && html`<div class="actions">${ca.activeGeneration
          ? linkButton('Continue to certificate', resume, 'primary')
          : html`<p>Activate this CA to use it.</p>${linkButton('Back to certificate setup', resume)}`}</div>`}
        ${ca.pendingGeneration && panel('Certificate signing request', html`<p>Download the CSR for generation ${ca.pendingGeneration}. Have your signing CA issue the requested certificate, then return with the signed certificate and its chain to the root.</p>
          <div class="actions">${V.app?.session?.activeTenantId ? V.fileButton('caCSR', 'Download CSR', { id: ca.id }) : linkButton('Download CSR', apiPath(ca.id) + '/csr')}</div>`)}
        ${V.templates.renderTemplatePanel({ ...ca, source: 'vernimp' })}
        ${machineTLSPanel(ca, profiles)}
        ${publicationPanel(ca)}
        ${revocationPanel(revocations)}
        ${panel('Issuance policy', html`<dl class="definition">
          <div><dt>Subject</dt><dd>${ca.policy.subject}</dd></div>
          <div><dt>CA signing key</dt><dd>${V.ui.keyName(ca.policy.keyPolicy)}</dd></div>
          <div><dt>Maximum subordinate CA depth</dt><dd>${ca.policy.pathLength}</dd></div>
          <div><dt>Issued certificate validity</dt><dd>${ca.policy.leafValidityDays} days</dd></div>
          <div><dt>CRL validity</dt><dd>${ca.policy.crlValidityDays} days</dd></div>
          <div><dt>Default certificate use</dt><dd>${ekus.find((e) => e.value === ca.policy.ekuTemplate)?.label}</dd></div>
          <div><dt>Key usages</dt><dd>${ca.policy.keyUsages?.map((k) => k.replaceAll('_', ' ')).join(', ') || 'Unknown'}</dd></div>
          <div><dt>Allowed name patterns</dt><dd>${ca.policy.allowedNamePatterns?.join(', ') || 'Any name permitted by the signing chain'}</dd></div>
          <div><dt>Permitted DNS domains</dt><dd>${ca.policy.permittedDNSDomains?.join(', ') || 'No additional constraints'}</dd></div>
          <div><dt>Excluded DNS domains</dt><dd>${ca.policy.excludedDNSDomains?.join(', ') || 'None'}</dd></div>
        </dl>`)}`;
    },
  };

  function activation(ca, spec, review = {}) {
    return V.approvals.perform({
      ...spec,
      question: { action: 'ca_activate', caProfileId: ca.id, ...review },
      subjects: [caSubject(ca)],
      confirmObject: { type: 'ca_profile', id: ca.id },
    });
  }

  // A failed preparation stays next to the button that started it, so it is still readable after a
  // toast would have faded. A page that was left meanwhile gets no late message.
  function activationProblem(el, id, message) {
    const noteId = 'activation-error-' + id;
    let note = el.ownerDocument.getElementById(noteId);
    if (!note && !message) return;
    if (!note) {
      note = el.ownerDocument.createElement('p');
      note.id = noteId;
      note.className = 'error-text';
      note.setAttribute('role', 'alert');
      (el.closest('.page-title') || el).after(note);
    }
    note.textContent = message;
    if (message) el.setAttribute('aria-describedby', noteId);
    else el.removeAttribute('aria-describedby');
  }

  async function activateRoot(el, ca, reload) {
    const params = { id: ca.id };
    let fingerprint;
    activationProblem(el, ca.id, '');
    if (ca.environment === 'production') {
      el.disabled = true;
      try {
        ({ fingerprint } = await api.call('prepareIssuingRoot', { params, body: {}, idempotencyKey: api.newKey() }));
      } catch (error) {
        if (el.isConnected) activationProblem(el, ca.id, 'Activation could not be prepared. ' + V.forms.explain(error, { write: false }) +
          ' Nothing was activated. Fix the cause, then try again.');
        return;
      } finally {
        el.disabled = false;
      }
      if (!el.isConnected) return;
    }
    return activation(ca, {
      heading: 'Activate ' + ca.name,
      body: html`<p>Activation publishes the root certificate and its first CRL. Review the certificate before distributing it as a trust anchor.</p>`,
      confirm: 'Activate CA',
      done: 'CA certificate activated.',
      request: () => ['activateIssuingRoot', { params, body: fingerprint ? { fingerprint } : undefined }],
      after: reload,
    }, { caFingerprint: fingerprint });
  }
  V.actions.register('activate-issuing-root', (el) => activateRoot(el, V.current.data.ca, () => V.app.reload()));
  V.actions.register('setup-issuing-ca', async (el) => {
    const context = V.actions.context(el);
    el.disabled = true;
    activationProblem(el, el.dataset.id, '');
    try {
      const ca = await load(el.dataset.id);
      if (!el.isConnected) return;
      if (!ca.activeGeneration && !ca.pendingGeneration) return await activateRoot(el, ca, context.reload);
      if (!ca.pendingGeneration) {
        await context.reload();
        return;
      }
      const { openModal, closeModal } = V.ui;
      const root = openModal(html`<h2 id="modal-title">Upload signed certificate for ${ca.name}</h2>
        <p>Download the CSR and have the signing CA issue a certificate. Upload the signed certificate and its parent chain in signing order, ending with the root.</p>
        <div class="actions">${V.app?.session?.activeTenantId ? V.fileButton('caCSR', 'Download CSR', { id: ca.id }) : linkButton('Download CSR', apiPath(ca.id) + '/csr')}</div>
        <div id="issuing-ca-upload"></div>`, { wide: true });
      views['issuing-ca-upload'].bind(root, ca, {}, {
        onSaved: () => context.reload(), close: closeModal,
      });
    } catch (error) {
      if (el.isConnected) activationProblem(el, el.dataset.id, 'The CA could not be loaded. ' + V.forms.explain(error, { write: false }) +
        ' Nothing was changed. Try again.');
    } finally {
      el.disabled = false;
    }
  });

  V.actions.register('retry-issuing-crl', async (el) => {
    try {
      await api.call('retryIssuingCrl', { params: { id: el.dataset.id } });
      toast('CRL publication will retry on the next scheduled pass.');
      await V.app.reload();
    } catch (error) {
      toast(V.forms.explain(error), { tone: 'error' });
    }
  });

  // File selection and pasting both populate the same labelled PEM fields.
  function pemProblem(value, many) {
    const blocks = value.match(/-----BEGIN CERTIFICATE-----[\t ]*\r?\n[A-Za-z0-9+/=\t \r\n]+-----END CERTIFICATE-----/g) || [];
    if (!blocks.length || (!many && blocks.length !== 1) || blocks.join('').replace(/\s/g, '') !== value.replace(/\s/g, '')) {
      return many ? 'Enter the parent CA certificates in PEM format.' : 'Enter one signed CA certificate in PEM format.';
    }
    return '';
  }

  function bindFile(root, id, target, many) {
    const input = $(id, root);
    const field = $(target, root);
    const error = $(id + '-error', root);
    input.addEventListener('change', async () => {
      const file = input.files[0];
      if (!file) return;
      input.value = '';
      try {
        if (file.size > 1024 * 1024) throw new Error('Choose a PEM file smaller than 1 MiB.');
        const contents = (await file.text()).trim();
        const problem = pemProblem(contents, many);
        if (problem) throw new Error(problem);
        field.value = contents;
        field.dispatchEvent(new Event('input', { bubbles: true }));
        error.textContent = '';
        field.focus();
      } catch (failure) {
        error.textContent = failure.message;
        input.focus();
      }
    });
  }

  views['issuing-ca-upload'] = {
    ...settingsView,
    title: 'Upload signed certificate',
    form: true,
    load: ({ id }) => load(id),
    render: (ca, route) => !may('manage') ? denied('Upload signed certificate')
      : html`${title('Upload signed certificate', ca.name, linkButton('Back to CA', href(ca.id) + (route?.continuation || '')))}
        ${ca.pendingGeneration ? panel('Generation ' + ca.pendingGeneration, html`<p>Select PEM files or paste their contents. Provide the signed certificate on its own and the parent chain in signing order, ending with the root. A single-use approval is required to activate the certificate.</p>
          <div id="issuing-ca-upload"></div>`, { id: 'issuing-upload-form-title' })
          : panel('No pending request', html`<p>Open the CA to see its current certificate and renewal options.</p>`)}`,
    bind(root, ca, _route, { onSaved, close } = {}) {
      const host = $('#issuing-ca-upload', root);
      if (!host) return;
      const fileInput = (id, label) => html`<div class="field"><label for="${id}">${label}</label>
        <input type="file" id="${id}" accept=".pem,.crt,.cer" aria-describedby="${id}-error" />
        <p id="${id}-error" class="field-error" role="alert"></p></div>`;
      V.forms.mount(host, {
        id: 'issuing-upload-form',
        labelledBy: close ? 'modal-title' : undefined,
        intro: html`${fileInput('ca-certificate-file', 'Choose signed certificate file')}${fileInput('ca-chain-file', 'Choose parent chain file')}`,
        submit: 'Review activation',
        cancel: !close && { href: href(ca.id) + (_route?.continuation || '') },
        onCancel: close,
        fields: [
          { name: 'certificatePem', label: 'Signed CA certificate', type: 'textarea', mono: true, rows: 4, required: true, validate: (pem) => pemProblem(pem, false) },
          { name: 'chainPem', label: 'Parent chain through the root', type: 'textarea', mono: true, rows: 5, required: true, validate: (pem) => pemProblem(pem, true) },
        ],
        onSubmit(body) {
          return activation(ca, {
            heading: 'Activate signed certificate for ' + ca.name,
            body: html`<p>VERNIMP checks the signed certificate against its CSR and the supplied chain before activating generation ${ca.pendingGeneration}. The root of that chain determines the CA’s environment.</p>`,
            confirm: 'Activate CA',
            done: 'Signed CA certificate activated.',
            request: () => ['uploadIssuingCertificate', { params: { id: ca.id }, body }],
          }, { signedCa: body });
        },
        onSuccess: () => {
          if (onSaved) onSaved();
          else location.hash = href(ca.id) + (_route?.continuation || '');
        },
      });
      bindFile(root, '#ca-certificate-file', '#issuing-upload-form-certificatePem', false);
      bindFile(root, '#ca-chain-file', '#issuing-upload-form-chainPem', true);
    },
  };

  views['issuing-ca-renew'] = {
    ...settingsView,
    title: 'Renew CA certificate',
    form: true,
    load: ({ id }) => load(id),
    render: (ca) => !may('manage') ? denied('Renew CA certificate')
      : html`${title('Renew CA certificate', ca.name, linkButton('Back to CA', href(ca.id)))}
        ${ca.activeGeneration && !ca.pendingGeneration
          ? panel('Generation ' + (ca.activeGeneration + 1), html`<p>Publication URLs apply to new certificates. Existing certificates continue to use their original URLs.</p>
            ${rootCA(ca) && html`<p>Computers must trust the renewed root as well. After the renewal, open the CA and choose Trust on computers. Keep the previous root trusted until its certificates expire.</p>`}
            <div id="issuing-ca-renew"></div>`, { id: 'issuing-renew-form-title' })
          : panel('Renewal unavailable', html`<p>Complete the pending activation before starting another generation.</p>`)}`,
    bind(root, ca) {
      const host = $('#issuing-ca-renew', root);
      if (!host) return;
      V.forms.mount(host, {
        id: 'issuing-renew-form',
        submit: rootCA(ca) ? 'Review renewal' : 'Prepare new CSR',
        cancel: { href: href(ca.id) },
        fields: [
          { name: 'reuseKey', label: 'Reuse the current signing key', type: 'checkbox', hint: 'Leave unchecked to generate a new key in the vault.' },
          ...publicationFields(),
        ],
        async onSubmit(values, { keyFor }) {
          const body = { ...values, expectedGeneration: ca.activeGeneration };
          const params = { id: ca.id };
          if (rootCA(ca) && ca.environment === 'production') {
            const draft = await api.call('prepareIssuingRoot', { params, body, idempotencyKey: keyFor(body, 'prepare-activation') });
            keyFor.forget(body, 'prepare-activation');
            body.fingerprint = draft.fingerprint;
          }
          const request = () => ['renewIssuingCa', { params, body }];
          if (rootCA(ca)) return activation(ca, {
            heading: 'Renew ' + ca.name,
            body: html`<p>Generation ${ca.activeGeneration + 1} becomes the signing CA. Its certificate uses ${body.reuseKey ? 'the current key' : 'a new key'}.</p>`,
            confirm: 'Renew CA certificate',
            done: 'CA certificate renewed.',
            request,
          }, { caFingerprint: body.fingerprint });
          return api.call('renewIssuingCa', { ...request()[1], idempotencyKey: keyFor(body) });
        },
        onSuccess(result) {
          if (!rootCA(ca)) V.forms.created(result, 'CSR prepared. Download it from the CA page.');
          location.hash = href(ca.id);
        },
      });
    },
  };

  V.issuingCA = {
    href,
    revokeVersion,
    machineTLSBlocker,
    machineUse,
    versionAction(c, version) {
      const recorded = c.revocations?.find((r) => r.versionId === version.id);
      if (recorded) return chip('error', 'Revoked');
      if (Date.parse(version.notAfter) <= clock.now()) return '';
      return button(c.restoreRevocation ? 'Record missing revocation…' : 'Revoke…', { action: 'revoke-issuing-version', data: { id: version.id }, allowed: may('manage'), reason: roleReason('manage') });
    },
  };

  V.actions.register('revoke-issuing-version', (el) => revokeVersion(V.current.data, V.current.data.versions.find((v) => v.id === el.dataset.id)));

  function revokeVersion(c, version, reason = 0) {
    const ca = version && V.model.versionIssuer(c, version);
    if (!ca) return;
    return V.approvals.perform({
      heading: (c.restoreRevocation ? 'Record missing revocation for version ' : 'Revoke version ') + version.number + ' of ' + c.name,
      body: html`${c.restoreRevocation && html`<p class="notice">Use only for an existing revocation missing from this backup. Check the original serial, version and reason. Publication stays on hold until restore acknowledgement.</p>`}<p>Revocation is permanent. Clients that check this CA’s CRL can reject the certificate after publication. Replace the version on systems that still serve it.</p>${V.model.deviceRevocation(c)}
        <div class="field"><label for="ca-revocation-reason">Reason</label><select id="ca-revocation-reason">
          ${Object.entries(reasons).map(([code, label]) => html`<option value="${code}" ${Number(code) === reason && html`selected`}>${label}</option>`)}
        </select></div>`,
      question: { action: 'ca_revoke', caProfileId: ca.id, versionId: version.id },
      subjects: [{ type: 'certificate', id: c.id, name: c.name, environment: c.environment }, caSubject(ca), { type: 'version', id: version.id, name: c.name + ' · Version ' + version.number }],
      confirmObject: { type: 'certificate', id: c.id },
      typedTarget: c.name,
      confirm: 'Revoke version',
      tone: 'danger',
      acknowledge: 'I understand that this version cannot be restored.',
      request: (root) => ['revokeIssuingVersion', { params: { id: ca.id },
        body: { versionId: version.id, ...(c.restoreRevocation && { restoreRevocation: true }), reasonCode: Number($('#ca-revocation-reason', root).value) } }],
      after(result) {
        toast(result.crlStatus === 'published' ? 'Revocation published by VERNIMP.' : 'Revocation recorded. See the CA page for CRL status.');
        return V.app.reload();
      },
    });
  }
})();
