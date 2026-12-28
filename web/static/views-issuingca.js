// VERNIMP CA setup, activation and the publications of each signing generation.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, views } = V;
  const { html, title, panel, facts, table, fit, empty, chip, environment, may, roleReason, linkButton, button, dateTime, clock, $, put, toast } = V.ui;

  const href = (id) => '#settings/ca/vernimp/' + encodeURIComponent(id);
  const apiPath = (id) => '/api/v1/issuing-cas/' + encodeURIComponent(id);
  const parent = ['settings/ca', 'Certificate authorities'];
  const settingsView = { section: 'settings', parent };
  const load = (id) => api.call('issuingCa', { params: { id } });
  const denied = (heading) => html`${title(heading)}${panel('Administrator access required', html`<p>${roleReason('manage')}</p>`)}`;
  const option = (value, label) => ({ value, label });
  const rootCA = (ca) => ca.kind === 'root';
  const caSubject = (ca) => ({ type: 'ca_profile', id: ca.id, name: ca.name, environment: ca.environment });
  const uses = [
    { value: 'tls_server', label: 'Servers', hint: 'Websites, appliances and services', means: 'Server authentication',
      issues: 'Server certificates', note: 'It issues no client certificates.' },
    { value: 'tls_client', label: 'Devices and people', hint: 'Wi-Fi, VPN and sign-in with a certificate', means: 'Client authentication',
      issues: 'Client certificates', note: 'It issues no server certificates.' },
    { value: 'tls_both', label: 'Both', hint: 'One CA for everything', means: 'Server and client authentication',
      issues: 'Server and client certificates', note: 'Every certificate without a template gets both uses.' },
  ];
  const useOf = (policy) => uses.find((u) => u.value === policy.ekuTemplate);
  const days = (n) => `${n} day${n === 1 ? '' : 's'}`;
  const codes = (list) => list.map((name, i) => html`${i > 0 && ', '}<code class="break">${name}</code>`);
  const statuses = {
    active: ['success', 'Active'],
    pending_activation: ['warning', 'Awaiting activation'],
    waiting_for_signed_certificate: ['warning', 'Waiting for signed certificate'],
    retired: ['neutral', 'Retired'],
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

  // What the limits on DNS names don't cover, and a list of allowed names rules out (csr_leaf.go, enrolled.go).
  const otherNames = (joined) => `IP addresses, user names ${joined} device names without a domain`;
  const lines = (names) => (names || []).map((name) => name.trim().toLowerCase()).filter(Boolean);
  const dnsName = (name) => name.length <= 253 && name.includes('.') && name.split('.').every((label) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label));

  /** What the server would refuse in a list of names, said at its field. */
  function nameProblem(names, prefix, example) {
    const list = lines(names), wrong = list.find((name) => !dnsName(name.startsWith(prefix) ? name.slice(prefix.length) : name));
    return wrong ? `Enter names like ${example}. “${wrong}” is not one.` : list.length > 100 ? 'Enter up to 100 names.' : '';
  }

  // The same rules as allowedNames in internal/issuingca/constraints.go: every limit that is set applies.
  const within = (name, domain) => name.endsWith('.' + domain.replace(/^\./, '')) || name === domain;
  /** Whether at least one of the allowed names passes the limits on DNS names. Without a list of allowed names one always can. */
  function someNameLeft(allowed, permitted, excluded) {
    return !allowed.length || allowed.some((name) => {
      // A wildcard outside the permitted domains can still cover one of them.
      const names = !permitted.length || permitted.some((domain) => within(name, domain)) ? [name]
        : name.startsWith('*.') ? permitted.filter((domain) => domain.slice(domain.indexOf('.')) === name.slice(1) && !domain.startsWith('.')) : [];
      return names.some((left) => !excluded.some((domain) => within(left, domain)));
    });
  }
  const outside = (all) => someNameLeft(lines(all.allowedNamePatterns), lines(all.permittedDNSDomains), []) ? '' : 'None of the allowed names is in these domains. The CA could not issue any certificate.';
  const excludesAll = (all) => outside(all) || someNameLeft(lines(all.allowedNamePatterns), lines(all.permittedDNSDomains), lines(all.excludedDNSDomains)) ? ''
    : 'This excludes every allowed name. The CA could not issue any certificate.';

  const nothingLeft = (all) => !!(outside(all) || excludesAll(all));

  /** What a policy says, as fields. An active CA changes them in the same words (views-ca-policy.js). */
  const policyFields = {
    use: { name: 'ekuTemplate', label: 'What is it for?', type: 'radio', required: true, value: 'tls_server', options: uses,
      hint: 'Use a CA of its own for each. The certificate of a device then can’t stand in for that of a server.' },
    names: { name: 'allowedNamePatterns', label: 'Allowed names', type: 'list', rows: 2, hint: 'One DNS name or wildcard per line. Nothing else is allowed then. Empty allows every name.',
      validate: (names) => nameProblem(names, '*.', 'app.example.test or *.example.test') },
    validity: { name: 'leafValidityDays', label: 'Longest validity in days', type: 'number', required: true, min: 1, max: 10950, value: 90 },
    notice: { name: 'expiryNoticeDays', advanced: true, column: 'right', label: 'Warn this many days before the CA expires', type: 'number', required: true, min: 1, max: 10950, value: 30,
      hint: 'The warning can come earlier if a renewal needs more time.' },
    encipherment: { name: 'encipherment', advanced: true, column: 'right', section: 'Issued certificates', label: 'Also allow key encipherment', type: 'checkbox', hint: 'Only old clients with RSA keys need it.' },
    crl: { name: 'crlValidityDays', advanced: true, column: 'right', label: 'Revocation list valid for days', type: 'number', required: true, min: 1, max: 30, value: 7,
      hint: 'VERNIMP renews it halfway and after every revocation.' },
  };

  /** What the CA will do, in words, from the answers so far. An active CA says instead what its change leaves alone. */
  /** signedNames are the limits of each certificate of an active chain. A new CA has only the ones it asks for. */
  function effects(v, last = ['Later', 'You can change use, names and validity, as far as the certificate of the CA allows it.']) {
    const allowed = lines(v.allowedNamePatterns), limits = v.signedNames || [{ permitted: lines(v.permittedDNSDomains), excluded: lines(v.excludedDNSDomains) }];
    const use = useOf(v), limit = Number(v.leafValidityDays), dns = limits.some((l) => l.permitted.length > 0 || l.excluded.length > 0);
    const none = limits.some((l) => !someNameLeft(allowed, l.permitted, l.excluded));
    return html`<dl class="definition" ${none && html`data-nothing-left`}>
      <div><dt>It issues</dt><dd>${none ? 'Nothing. The limits below leave no allowed name.'
        : html`${use.issues}, valid for up to ${limit ? days(limit) : '…'}.<small class="muted">${use.note}</small>`}</dd></div>
      <div><dt>Names</dt><dd>${!allowed.length && !dns && html`<p>Every name.</p>`}
        ${allowed.length > 0 && html`<p>Only ${codes(allowed)}. No ${otherNames('or')}.</p>`}
        ${limits.map(({ permitted, excluded }) => html`${permitted.length > 0 && html`<p>DNS names only within ${codes(permitted)}.</p>`}
          ${excluded.length > 0 && html`<p>DNS names never within ${codes(excluded)}.</p>`}`)}
        ${allowed.length > 0 && dns && html`<p>A name must meet all of these limits.</p>`}
        ${!allowed.length && dns && html`<p>No limit on ${otherNames('and')}.</p>`}
        ${v.kind === 'subordinate' && html`<p>The parent CA can limit names further.</p>`}</dd></div>
      <div><dt>${last[0]}</dt><dd>${last[1]}</dd></div>
    </dl>`;
  }

  /** The fields of a new CA with the answers of another one. Its limits on DNS names go along, because the new one is for the same names. */
  const startingLike = (ca, fields) => {
    if (!ca) return fields;
    const p = ca.policy, from = { ekuTemplate: ca.use, kind: ca.kind, environment: ca.environment, allowedNamePatterns: p.allowedNamePatterns, leafValidityDays: p.leafValidityDays,
      keyPolicy: p.keyPolicy, permittedDNSDomains: p.permittedDNSDomains, excludedDNSDomains: p.excludedDNSDomains };
    return fields.map((f) => f.derivedValue || from[f.name] === undefined ? f : { ...f, value: from[f.name] });
  };

  views['issuing-ca-new'] = {
    base: '#settings/ca',
    opener: '#settings/ca/vernimp/new',
    title: 'Create VERNIMP CA',
    description: 'VERNIMP makes the signing key and keeps it encrypted.',
    wide: true,
    // `like` is the CA whose certificate does not allow a use: the new one starts with that use and the other answers of it.
    load: async ({ like, use } = {}, { publicationOrigin }) => ({ publicationOrigin, like: like && uses.some((u) => u.value === use) && { ...await load(like), use } }),
    destination: (result, route) => href(result.id) + (route?.continuation || ''),
    bind(_root, { publicationOrigin, like } = {}, _route, { host, labelledBy, onSaved, onCancel, brief, defaultEnvironment = 'production' } = {}) {
      if (!host) return;
      const base = `${publicationOrigin}/pki/<generation>`;
      const urls = { issuerUrl: `${base}.crt`, crlUrl: `${base}.crl` };
      // The choice stays in view and says who makes it. What was entered for a root comes back with the root.
      const byParent = { half: true, disabled: true, flag: false, derivedValue: true, transient: true };
      const publication = (v) => {
        const useDefaults = !!publicationOrigin && !v.useCustomUrls;
        return [
          ...(publicationOrigin ? [{ name: 'useCustomUrls', advanced: true, section: 'Publication URLs', label: 'Use custom URLs', type: 'checkbox', column: 'right' }] : []),
          ...publicationFields().map((field) => ({
            ...field,
            column: publicationOrigin ? 'right' : '',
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
      const show = (v) => {
        const shown = $('[data-ca-effects]', host);
        if (shown) put(shown, effects(v));
      };
      const form = V.forms.mount(host, {
        id: 'issuing-ca-form',
        start: like ? { kind: like.kind, environment: like.environment } : {},
        brief: brief && ['name'],
        labelledBy,
        submit: 'Create VERNIMP CA',
        onCancel,
        intro: !publicationOrigin && html`<p class="notice" data-publication-notice>No publication origin is available. Set the ${may('manage') && !api.isSample() ? V.ui.settingLink('#settings/server/console?setting=public_url', 'server address') : 'server address'} or enter both publication URLs here.</p>`,
        redrawOn: ['kind', 'useCustomUrls'],
        columns: !!onCancel,
        summary: onCancel && ((v) => html`<h3>What you get</h3><div data-ca-effects aria-live="polite">${effects(v)}</div>`),
        onChange: show,
        fields: (v) => startingLike(like, [
          policyFields.use,
          { name: 'name', label: 'Name', required: true,
            validate: (name) => /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/.test(name) ? '' : 'Use 1 to 64 letters, digits, spaces, dots, hyphens or underscores, starting with a letter or digit.' },
          { name: 'kind', label: 'Signed by', half: true, type: 'select', required: true, noPlaceholder: true, value: 'root',
            options: [option('root', 'Itself, as a new root'), option('subordinate', 'Another CA')],
            hint: v.kind === 'subordinate' ? 'You download a request and let your existing CA sign it.' : '' },
          v.kind === 'subordinate'
            ? { ...byParent, name: 'environment', label: 'Environment', type: 'select', noPlaceholder: true, value: '',
                options: [option('', 'Set by the parent CA')], hint: 'It follows from the root at the top of the signed chain.' }
            : { ...V.settingsFields.environment(defaultEnvironment), half: true, hint: 'Production activation requires approval.' },
          policyFields.names,
          policyFields.validity,
          // Closed: every one of these has a value that works.
          { name: 'keyPolicy', advanced: true, column: 'right', section: 'CA certificate', label: 'Signing key of the CA', type: 'select', required: true, noPlaceholder: true, value: 'ecdsa-p256',
            options: [option('ecdsa-p256', 'ECDSA P-256'), option('ecdsa-p384', 'ECDSA P-384'), option('rsa-3072', 'RSA 3072'), option('rsa-4096', 'RSA 4096')],
            hint: 'vCenter accepts only CAs with an RSA key.' },
          { name: 'permittedDNSDomains', advanced: true, column: 'right', label: 'DNS names only within', type: 'list', rows: 2,
            hint: 'One domain per line. A leading dot allows only the names below it.',
            // While a domain is typed it is never the right one yet. A change of the allowed names clears the message at once.
            live: () => '', validateWith: 'allowedNamePatterns',
            validate: (names, all) => nameProblem(names, '.', 'example.test or .example.test') || outside(all) },
          { name: 'excludedDNSDomains', advanced: true, column: 'right', label: 'DNS names never within', type: 'list', rows: 2,
            hint: `One domain per line. Neither limit covers ${otherNames('or')}.${v.kind === 'subordinate' ? ' The parent must sign both into the certificate.' : ''}`,
            live: (_names, all) => excludesAll(all), validateWith: 'allowedNamePatterns',
            validate: (names, all) => nameProblem(names, '.', 'example.test or .example.test') || excludesAll(all) },
          v.kind === 'subordinate'
            ? { ...byParent, half: false, name: 'caValidityDays', label: 'CA certificate valid for days', advanced: true, column: 'right', value: '', hint: 'The parent CA decides when it ends.' }
            : { name: 'caValidityDays', advanced: true, column: 'right', label: 'CA certificate valid for days', type: 'number', required: true, min: 2, max: 10950, value: 3650,
                validate: (length, all) => length > all.leafValidityDays ? '' : 'The CA must be valid longer than the certificates it issues.' },
          policyFields.notice,
          { name: 'subject', advanced: true, column: 'right', label: 'Common name in the CA certificate', hint: 'Empty uses the name of the CA.' },
          policyFields.encipherment,
          policyFields.crl,
          ...publication(v),
        ]),
        onSubmit({ kind, encipherment, useCustomUrls, issuerUrl, crlUrl, ...policy }, { keyFor }) {
          if (kind === 'subordinate') {
            delete policy.environment;
            delete policy.caValidityDays;
          }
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
      // The summary follows once a field is left, so that it isn't read out at every key. A contradiction can't wait for that.
      host.addEventListener('input', () => {
        const shown = $('[data-ca-effects]', host);
        if (shown && nothingLeft(form.values()) !== !!$('[data-nothing-left]', shown)) show(form.values());
      });
    },
  };

  function state(ca) {
    if (!ca.retiredAt && ca.notAfter && Date.parse(ca.notAfter) <= clock.now()) return chip('error', 'CA certificate expired');
    return chip(...(statuses[ca.status] || ['neutral', ca.status]));
  }

  const addressStates = {
    current: ['success', 'Current file'],
    older: ['warning', 'Older file'],
    different: ['warning', 'Something else'],
    unanswered: ['error', 'No answer'],
    blocked: ['neutral', 'Not tested'],
    unconfirmed: ['neutral', 'Not confirmed'],
  };
  // Keep the last observation when returning to the same publication in this session.
  const observations = new WeakMap();
  const observationKey = (id, generation) => [V.app.session.activeTenantId, id, generation].join('/');

  function addressResults(report, showURLs, draft = false) {
    const advice = (message) => {
      // Following a settings link would abandon the activation review.
      const label = 'Settings → Device addresses';
      if (draft || !message.includes(label)) return message;
      const [before, after] = message.split(label);
      return html`${before}${V.ui.settingLink('#settings/devices', label)}${after}`;
    };
    const shared = report.issuer.message === report.crl.message && report.issuer.state !== 'current';
    const file = (label, result) => html`<div class="ca-address">
      <strong>${label}</strong> ${chip(...addressStates[result.state])}
      ${showURLs && html`<small class="break"><code>${result.url}</code></small>`}
      ${!shared && result.state !== 'current' && html`<small>${advice(result.message)}</small>`}
    </div>`;
    return html`<p>Checked from this server on ${V.ui.when(report.testedAt)}. Another network can give different results.</p>
      ${shared && html`<p>${advice(report.issuer.message)}</p>`}
      ${file('CA certificate', report.issuer)}
      ${file('Revocation list', report.crl)}`;
  }

  function addressTest(id, g) {
    if (!may('manage') || api.isSample()) return '';
    const previous = !g.fingerprint && observations.get(V.app.session)?.get(observationKey(id, g.generation));
    const same = previous && previous.crlNumber === g.crlNumber && previous.issuer.url === g.issuerUrl && previous.crl.url === g.crlUrl;
    return html`<div data-ca-test>
      ${g.fingerprint && html`<p>You can continue even if a file is missing. Activation creates the first list for this generation. Test again afterwards.</p>`}
      <div class="actions"><button type="button" class="button" data-action="test-issuing-addresses" data-id="${id}" data-generation="${g.generation}"
        data-fingerprint="${g.fingerprint || ''}" ${!g.issuerUrl && html`data-show-urls`} aria-label="Test the addresses for generation ${g.generation}">Test the addresses</button></div>
      <div role="status" aria-atomic="true">${same && addressResults(previous, false)}</div>
    </div>`;
  }

  V.actions.register('test-issuing-addresses', async (el) => {
    if (el.getAttribute('aria-disabled') === 'true') return;
    const { id, fingerprint } = el.dataset;
    const generation = Number(el.dataset.generation);
    const session = V.app.session;
    const key = observationKey(id, generation);
    const status = $('[role=status]', el.closest('[data-ca-test]'));
    el.setAttribute('aria-disabled', 'true');
    status.textContent = 'Checking both HTTP addresses from this server. Each can take up to 5 seconds…';
    try {
      const report = await api.call('testIssuingAddresses', { params: { id }, body: { generation, draftFingerprint: fingerprint || undefined } });
      if (!el.isConnected || session !== V.app.session) return;
      if (!fingerprint) {
        if (!observations.has(session)) observations.set(session, new Map());
        observations.get(session).set(key, report);
      }
      put(status, addressResults(report, el.hasAttribute('data-show-urls'), !!fingerprint));
    } catch (error) {
      if (el.isConnected) put(status, html`<p class="error-text">${V.forms.explain(error, { write: false })}${error.status !== 429 && ' Check the CA and try again.'}</p>`);
    } finally {
      el.removeAttribute('aria-disabled');
    }
  });

  function publicationPanel(ca) {
    if (api.isSample()) return html`<p>Sample data has no CA certificate or revocation list to download.</p>`;
    return ca.generations.length > 0 && panel('Addresses', html`<p>Computers need both files over HTTP. ${ca.retiredAt ? 'Keep them reachable until the CA ends.' : html`Before issuing production certificates, check both from the computers that will use them.`}</p>
          <p>If these are addresses of your own, copy the files there yourself, and the revocation list again after every refresh.</p>
          ${ca.crlPublicationParked && html`<p class="notice">CRL publication is parked. Check the publication failure in <a href="#alerts">Alerts</a>, then retry.</p>
            <div class="actions">${button('Retry CRL publication', { action: 'retry-issuing-crl', data: { id: ca.id }, allowed: may('manage'), reason: roleReason('manage') })}</div>`}
          ${table([fit('Generation'), 'Address', fit('List on this server'), fit('Published until')],
            [...ca.generations].reverse().map((g) => {
              const download = (extension) => apiPath(ca.id) + '/publications/' + g.generation + '.' + extension;
              return [
                html`<strong>${g.generation}</strong><small>${g.active ? 'Current' : ca.retiredAt && g === ca.generations.at(-1) ? 'Last' : 'Previous'}</small><small>CA expires ${V.ui.date(g.notAfter)}</small>${!rootCA(ca) && html`<small class="break">Serial number <code>${g.serialNumber}</code></small>`}`,
                html`<div class="ca-address"><strong>CA certificate</strong>
                    ${V.app?.session?.activeTenantId ? V.fileButton('caCRT', 'Download certificate', { id: ca.id, generation: g.generation, description: `Download CA certificate for generation ${g.generation}` }) : html`<a href="${download('crt')}" download aria-label="Download CA certificate for generation ${g.generation}">Download certificate</a>`}
                    <small class="break"><code>${g.issuerUrl}</code></small></div>
                  <div class="ca-address"><strong>Revocation list</strong>
                    ${V.app?.session?.activeTenantId ? V.fileButton('caCRL', 'Download CRL', { id: ca.id, generation: g.generation, description: `Download revocation list for generation ${g.generation}` }) : html`<a href="${download('crl')}" download aria-label="Download revocation list for generation ${g.generation}">Download CRL</a>`}
                    <small class="break"><code>${g.crlUrl}</code></small></div>
                  ${addressTest(ca.id, g)}`,
                html`${Date.parse(g.crlNextUpdate) <= clock.now() ? chip('error', 'Past next update') : chip('success', 'Up to date')}
                  <small>Number ${g.crlNumber} · signed ${dateTime(g.crlThisUpdate)}</small><small>Next update ${dateTime(g.crlNextUpdate)}</small>`,
                html`${g.serveUntil ? dateTime(g.serveUntil) : 'While current'}
                  <small>${ca.restored ? 'Later certificates may be missing' : g.lastLeafExpiresAt ? 'Last known certificate expires ' + dateTime(g.lastLeafExpiresAt) : 'No certificate known'}</small>`,
              ];
            }), 'Addresses by CA generation')}`);
  }

  const lastEnd = (ca) => Math.max(0, ...ca.generations.map((g) => Date.parse(g.lastLeafExpiresAt) || 0));

  /** Said wherever a retired CA names what VERNIMP knows of its certificates. */
  const RESTORED = 'VERNIMP was restored from a backup. Certificates that this CA issued after the backup may be missing here.';

  /** Generations of which at least one address went to another CA certificate. */
  const unpublished = (all) => all.map((g) => html`<p>VERNIMP doesn’t publish generation ${g.generation} again. Another CA certificate uses at least one of its addresses now:
    <small class="break">CA certificate <code>${g.issuerUrl}</code></small>
    <small class="break">Revocation list <code>${g.crlUrl}</code></small></p>`);

  /** What a retired CA still does, and what is left for the parent of a subordinate one. */
  function retiredPanel(ca) {
    const open = ca.unpublished || [], known = lastEnd(ca), wait = known > clock.now();
    if (!open.length && !(Date.parse(ca.notAfter) > clock.now())) return panel('Nothing is left to do', html`<p>Its CA certificate expired on ${V.ui.date(ca.notAfter)}. The CA stays here for the history.</p>`);
    const valid = [...ca.generations, ...open].filter((g) => Date.parse(g.notAfter) > clock.now()).sort((a, b) => b.generation - a.generation);
    // What VERNIMP knows is never the reason to revoke: only a check outside of it is.
    const last = ca.restored ? RESTORED : known ? `The last certificate VERNIMP knows of ${wait ? 'ends' : 'ended'} on ${V.ui.date(new Date(known).toISOString())}.` : 'VERNIMP knows no certificate of this CA that is still valid.';
    return html`${panel('What it still does', definition([
      ca.generations.length > 0 && ['Revocation list', `VERNIMP signs and publishes it until ${V.ui.date(ca.notAfter)}.`],
      open.length > 0 && ['Not published', unpublished(open)],
      wait && ['Revoking', 'Open a certificate of this CA to revoke it.'],
      rootCA(ca) && ca.restored && ['Certificates', RESTORED],
    ]))}
    ${!rootCA(ca) && panel('Before the parent CA revokes it', html`<p>${last}</p>
      <p>Revoking this CA makes every certificate that it issued fail. Check on your systems that none uses a certificate whose chain contains ${valid.length === 1 ? 'this serial number' : 'one of these serial numbers'}. Only then let the parent CA revoke ${valid.length === 1 ? 'it' : 'them'}.</p>
      <p>If you aren’t sure, don’t revoke it. Waiting until ${valid.length === 1 ? 'the CA certificate has' : 'these CA certificates have'} ended is always safe.</p>
      ${definition(valid.map((g) => [`Generation ${g.generation}`, html`CA certificate ends on ${V.ui.date(g.notAfter)}
        <small class="muted">Serial number</small>${V.parts.copy(g.serialNumber, `the serial number of generation ${g.generation}`)}`]))}`)}`;
  }

  const definition = (rows) => html`<dl class="definition">${rows.filter(Boolean).map(([name, value]) => html`<div><dt>${name}</dt><dd>${value}</dd></div>`)}</dl>`;

  function issuancePanel(ca, policy) {
    const p = ca.policy, use = useOf(p), usages = p.keyUsages?.join(', ').replaceAll('_', ' ');
    return panel(ca.retiredAt ? 'What it could issue' : 'What it may issue', html`${definition([
      ['Use', html`${use?.label || 'Unknown'}${use && html`<small class="muted">${use.means}${p.allowKerberosLogon && ', and Kerberos and smart card sign-in through templates'}</small>`}`],
      ['Allowed names', p.allowedNamePatterns?.length ? html`${codes(p.allowedNamePatterns)}<small class="muted">No ${otherNames('or')}.</small>` : 'Every name that its certificate permits'],
      ['Longest validity', days(p.leafValidityDays)],
      ['Key usages', usages ? usages[0].toUpperCase() + usages.slice(1) : 'Unknown'],
      ['Revocation list', `Valid for ${days(p.crlValidityDays)}`],
      p.expiryNoticeDays && ['Warn before the CA expires', days(p.expiryNoticeDays)],
    ])}${V.caPolicy?.history(policy)}`, { actions: !ca.retiredAt && html`${V.caPolicy?.button(ca)}${V.templates.templateButton({ ...ca, source: 'vernimp' }, may('manage') ? 'Manage templates…' : 'View templates…')}` });
  }

  function certificatePanel(ca, renew, limits) {
    const p = ca.policy, root = rootCA(ca), signed = ca.activeGeneration || ca.retiredAt;
    // What was signed counts. What was asked for stands in until then, and if the limits can't be read.
    const names = limits?.names || [{ certificate: { own: true }, permitted: p.permittedDNSDomains || [], excluded: p.excludedDNSDomains || [] }];
    const own = names.find((n) => n.certificate.own), parents = names.filter((n) => !n.certificate.own);
    const levels = limits ? limits.pathLength : p.pathLength || 0;
    const by = (n, list) => html`${codes(list)}<small class="muted">Fixed by the certificate of the parent CA “${n.certificate.name}”.</small>`;
    return panel(signed ? 'Fixed by its certificate' : 'Goes into its certificate', html`
      ${!root && !limits && html`<p class="muted">${signed ? 'VERNIMP asked the parent CA for these limits. The parent can have signed narrower ones.' : 'The request asks the parent CA for these limits.'}</p>`}
      ${definition([
        ['Name', p.subject],
        ['Signing key', V.ui.keyName(p.keyPolicy)],
        ['DNS names only within', own?.permitted.length ? codes(own.permitted) : root || limits ? 'No limit' : 'No limit requested'],
        own?.excluded.length > 0 && ['DNS names never within', codes(own.excluded)],
        ...parents.flatMap((n) => [n.permitted.length > 0 && ['DNS names only within', by(n, n.permitted)], n.excluded.length > 0 && ['DNS names never within', by(n, n.excluded)]]),
        names.some((n) => n.permitted.length + n.excluded.length > 0) && ['Not limited here', otherNames('and')],
        ['CAs below it', levels ? `Up to ${levels} level${levels === 1 ? '' : 's'}` : levels === 0 ? 'None' : 'No limit'],
      ])}`, { actions: renew });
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
    if (policy.ekuTemplate === 'tls_server') return 'This CA allows server authentication only. Choose a CA for devices and people.';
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
      ${blocker ? html`<p>${blocker}</p>${ca.policy.ekuTemplate === 'tls_server' && html`<div class="actions">${V.caPolicy?.button(ca)}</div>`}` : html`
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
      // The server decides when renewal is due: it knows the whole chain and the time that a renewal needs.
      const open = ca.activeGeneration && !ca.pendingGeneration ? await api.call('alerts', { query: { state: 'open' } }).catch((error) => {
        if (error.status === 401 || error.status === 403 || error.updateHold) throw error;
        return null;
      }) : null;
      // The page stays usable without the history of the policy.
      const policy = ca.activeGeneration || ca.retiredAt ? await api.call('caPolicy', { params: { id } }).catch((error) => {
        if (error.status === 401 || error.status === 403 || error.updateHold) throw error;
        return null;
      }) : null;
      const due = !!open?.alerts?.some((a) => a.objectType === 'ca_profile' && a.objectId === ca.id && a.condition === 'issuing_ca_expiring');
      return { ca, revocations, profiles, trust, due, policy };
    },
    render({ ca, revocations, profiles, trust, due, policy }, { resume, continuation = '' } = {}) {
      const renew = (tone) => ca.activeGeneration && !ca.pendingGeneration && may('manage') && linkButton('Renew CA certificate', href(ca.id) + '/renew', tone);
      // Renewing leads only when it is due. Otherwise it stands beside what it renews.
      const retired = !!ca.retiredAt;
      const action = retired ? '' : ca.pendingGeneration ? linkButton('Upload signed certificate', href(ca.id) + '/upload' + continuation, 'primary')
        : ca.activeGeneration ? due && renew('primary')
        : button('Activate CA', { action: 'activate-issuing-root', tone: 'primary', allowed: may('manage'), reason: roleReason('manage') });
      const plan = !retired && may('read') && !api.isSample() && linkButton('Plan CA change', href(ca.id) + '/change-plan');
      return html`${title(ca.name, rootCA(ca) ? 'VERNIMP root CA' : 'VERNIMP subordinate CA', html`${V.ui.rowActions('issuing-ca-more', ca.name, may('manage') && action, [(ca.activeGeneration || retired) && V.rootTrust?.button({ ...ca, source: 'vernimp' }), ca.activeGeneration && V.caReissue?.button(ca), plan, V.caDiscard?.button(ca), V.profileRetire?.issuingButton(ca)])}`)}
        ${facts([
          ['State', state(ca), retired ? V.ui.date(ca.retiredAt) : ca.pendingGeneration && ca.activeGeneration ? 'Generation ' + ca.pendingGeneration + ' is awaiting its signed certificate.'
            : ca.draft === 'renewal' ? 'A renewal is prepared, but not active.' : ''],
          ['Environment', ca.pendingGeneration && !ca.activeGeneration ? 'Set by the parent CA' : environment(ca.environment)],
          ['CA certificate expires', Number.isFinite(Date.parse(ca.notAfter)) ? dateTime(ca.notAfter) : ca.activeGeneration ? 'Unknown' : 'After activation',
            due ? 'Renewal is due. This CA or one above it ends soon.' : ''],
          (ca.activeGeneration || retired) && ['Certificates', html`<a href="#certificates?list=all&ca=${encodeURIComponent(ca.name)}">Show certificates from this CA</a>`,
            retired && (ca.restored ? 'Some may be missing here after the restore.' : lastEnd(ca) > clock.now() ? `The last one VERNIMP knows of ends on ${V.ui.date(new Date(lastEnd(ca)).toISOString())}` : '')],
        ].filter(Boolean))}
        ${V.rootTrust?.notice(ca, trust)}
        ${resume && may('manage') && html`<div class="actions">${ca.activeGeneration
          ? linkButton('Continue to certificate', resume, 'primary')
          : html`<p>Activate this CA to use it.</p>${linkButton('Back to certificate setup', resume)}`}</div>`}
        ${retired && retiredPanel(ca)}
        ${ca.pendingGeneration && panel('Request for the parent CA', html`<p>Let the parent CA sign this request. Then upload the signed certificate here, with the parent’s chain up to the root.</p>
          <div class="actions">${V.app?.session?.activeTenantId ? V.fileButton('caCSR', 'Download CSR', { id: ca.id }) : linkButton('Download CSR', apiPath(ca.id) + '/csr')}</div>`)}
        ${!retired && issuancePanel(ca, policy)}
        ${publicationPanel(ca)}
        ${retired && issuancePanel(ca, policy)}
        ${certificatePanel(ca, !due && renew(), policy?.limits)}
        ${!retired && machineTLSPanel(ca, profiles)}
        ${(ca.activeGeneration || retired || revocations.length > 0) && revocationPanel(revocations)}`;
    },
  };

  function activation(ca, spec, review = {}) {
    return V.approvals.perform({
      ...spec,
      details: (_map, need) => {
        const certificate = need.named?.find((item) => item.type === 'ca_certificate');
        return certificate && addressTest(ca.id, JSON.parse(certificate.id));
      },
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
      : html`${title('Renew CA certificate', ca.name, html`${linkButton('Back to CA', href(ca.id))}${ca.draft === 'renewal' && V.caDiscard?.button(ca)}`)}
        ${ca.activeGeneration && !ca.pendingGeneration
          ? panel('Generation ' + (ca.activeGeneration + 1), html`<p>Publication URLs apply to new certificates. Existing certificates continue to use their original URLs.</p>
            ${rootCA(ca) && html`<p>Computers must trust the renewed root as well. After the renewal, open the CA and choose Trust on computers. Keep the previous root trusted until its certificates expire.</p>`}
            <div id="issuing-ca-renew"></div>`, { id: 'issuing-renew-form-title' })
          : panel('Renewal unavailable', html`<p>${ca.retiredAt ? 'This CA is retired. It does not get another certificate.' : 'Complete the pending activation before starting another generation.'}</p>`)}`,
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
    RESTORED,
    unpublished,
    revokeVersion,
    machineTLSBlocker,
    machineUse,
    uses, policyFields, effects, definition, someNameLeft, lines, days, codes, load, denied, settingsView,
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
