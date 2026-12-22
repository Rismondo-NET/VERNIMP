// Causes: how the console tells why something failed or waits. The files under causes/ map the server's stable
// cause codes to an icon, a short name and, where the console can know it, the next step.
//
// The server sends a cause wherever something failed or waits (failure on deliveries, cause on jobs
// and alerts, attentionCause on consumers): { code, summary, severity, evidence }. The summary is
// the sentence, the severity is the tone (an info or warning cause must never look like a failure),
// the evidence is a set of facts. An unknown code shows its summary and its evidence
// and nothing else: no icon of its own, no step the console made up.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, fingerprint, linkButton, dateTime } = V.ui;

  // ---- icons: stroke paths on a 24 x 24 grid, drawn like the navigation icons ------------------
  const ICONS = {
    approval: 'M12 3 4 6v5c0 5 3.4 8.4 8 10 4.6-1.6 8-5 8-10V6Zm-3.5 9 2.5 2.5 4.5-5',
    key: 'M7 14a4 4 0 1 1 3.9-5H21v3h-3v3h-3v-3h-4.1A4 4 0 0 1 7 14Z',
    unreachable: 'M8 3v5M16 3v5M6 8h12v3a6 6 0 0 1-12 0ZM12 17v4M3 3l18 18',
    clock: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Zm0 4v5l3 2',
    refused: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM5.6 5.6l12.8 12.8',
    swap: 'M7 7h12l-3-3M17 17H5l3 3',
    devices: 'M3 5h10v7H3ZM11 12h10v7H11Z',
    certificate: 'M6 3h8l5 5v13H6ZM14 3v5h5M9.5 12.5l5 5M14.5 12.5l-5 5',
    hidden: 'M3 3l18 18M10.6 6.2A9 9 0 0 1 12 6c5 0 8 6 8 6a14 14 0 0 1-2.4 3.1M6.7 8A14 14 0 0 0 4 12s3 6 8 6a8 8 0 0 0 3.2-.7M10 10a3 3 0 0 0 4 4',
    expired: 'M5 5h14v15H5ZM5 10h14M8 3v4M16 3v4M10 13l4 4M14 13l-4 4',
    undo: 'M9 6 4 11l5 5M4 11h10a6 6 0 0 1 0 10h-3',
    pause: 'M8 5v14M16 5v14',
    alert: 'M12 3 2 20h20ZM12 10v5M12 18h.01',
    note: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Zm0 8v5M12 8h.01',
  };
  const icon = (name) => html`<svg class="cause-icon-svg" viewBox="0 0 24 24" aria-hidden="true"><path d="${ICONS[name] || ICONS.alert}" /></svg>`;

  // ---- the codes -------------------------------------------------------------------------------
  // icon: the picture. short: the cause as part of another sentence. headline: 'detail' when the server
  // sends the real sentence as the `detail` fact (alert conditions that have no cause code of their own).
  // step(cause, ctx): what to do next, as { text, want, href, label }. want says which button belongs
  // to it: 'retry' and 'approve' are the page's own buttons (ctx.retry, ctx.approve), 'link' is href.
  const CODES = Object.create(null);
  const register = (labels) => {
    for (const [code, label] of Object.entries(labels)) {
      if (known(code)) throw new Error("Duplicate cause label: " + code);
      CODES[code] = label;
    }
  };

  // Some causes already tell the operator what happened in the server sentence.
  const serverSummary = { headline: (c) => c.summary };
  const plain = (icon, short, text, href, label) => ({
    icon, short,
    step: text ? (c, ctx) => {
      const to = typeof href === 'function' ? href(c, ctx) : href;
      return { text, want: to ? 'link' : '', href: to, label: label || 'Open it' };
    } : () => null,
  });
  const known = (code) => Object.prototype.hasOwnProperty.call(CODES, code);
  const TONES = { error: 'error', warning: 'warning', info: 'info' };
  const tone = (cause, fallback = 'error') => TONES[cause?.severity] || fallback;
  const TONE_WORDS = { error: 'Error.', warning: 'Warning.', info: 'For your information.' };

  // ---- evidence --------------------------------------------------------------------------------
  /** Words for the states the server names in evidence (approved, found) where they are not causes themselves. */
  const ENUM_WORDS = {
    pin_current: 'Select the current certificate before delivery',
    first_activation: 'A first activation', adopt_served: 'Adopting the served certificate', no_certificate: 'Nothing served or selectable',
    closed_without_certificate: 'Closed the connection without a certificate', not_found: 'Not found',
  };
  const LABELS = {
    dnsProfileId: 'DNS provider',
    caProfileId: 'Certificate authority',
    endpoint: 'Endpoint',
    job: 'Original job',
    servedFingerprint: 'Served',
    expectedFingerprint: 'Expected',
    status: 'HTTP status',
    httpStatus: 'HTTP status',
    device: 'Answered as',
    recordedDevice: 'Expected',
    otherProfile: 'The other connection',
    notAfter: 'Expired on',
    action: 'Action',
    objects: 'Production objects',
    why: 'Why',
    requestedBy: 'Asked for by',
    detail: 'What the server noted',
    hostReason: 'The host’s code',
    hostDetail: 'Host detail',
    hostAlso: 'The host also reported',
    reports: 'Failed reports',
    difference: 'Difference to the CA',
    pausedCertificates: 'Certificates paused',
    serverOrderedAt: 'This server’s clock at the last order',
    certificateNotBefore: 'The CA dated that certificate from',
    deliveryCode: 'The delivery failed because',
    readBackCode: 'Read-back reported',
    rollbackCode: 'Putting it back failed because',
    neededBy: 'Approval needed by',
    currentApprovalExpiresAt: 'The current approval ends',
    missing: 'Not yet covered',
    propagationDeadline: 'Waits until',
    dcFqdn: 'Domain controller in the binding',
    enrolledHost: 'Enrolled host',
    certificateNames: 'DNS names in the certificate',
    baseline: 'Served on port 636',
    target: 'Chosen version',
    selected: 'Selected now',
    approved: 'Approved',
    observed: 'Found now',
  };
  /** Whether the host said that it holds the place: further IIS writes there are refused until released on the host. */
  const holds = (cause) => cause?.evidence?.held === true || cause?.evidence?.hostReason === 'binding_iis_write_held';
  const WORKER_KINDS = { iis: 'IIS', rdgw: 'Remote Desktop Gateway', rdp_listener: 'Remote Desktop listener', http_sys_app: 'HTTP.sys application', sql_server: 'SQL Server', reporting_services: 'Report server', wmsvc: 'IIS Management Service', wap: 'Web Application Proxy' };
  /** The server's name for a place on a worker host (kind?name=value&…), as words; any other name as it is. */
  const placeWords = (key) => {
    const [kind, query] = String(key).split('?');
    if (!WORKER_KINDS[kind]) return String(key);
    const q = new URLSearchParams(query || '');
    const parts = [];
    if (q.get('site')) parts.push(`site ${q.get('site')}`);
    if (q.get('port')) parts.push(`${q.get('ip') || q.get('address') || '*'}:${q.get('port')}`);
    if (q.get('hostname')) parts.push(`host name ${q.get('hostname')}`);
    for (const [name, value] of q) if (value && !['site', 'port', 'ip', 'address', 'hostname'].includes(name)) parts.push(`${name.replace(/_/g, ' ')} ${value}`);
    return parts.length ? `${WORKER_KINDS[kind]}, ${parts.join(', ')}` : WORKER_KINDS[kind];
  };
  // What a clock sentence already says, with `restore`: not worth a line of its own.
  const CLOCK_SAID = new Set(['offsetSeconds', 'reason', 'dateHeader', 'limit', 'difference', 'serverOrderedAt', 'certificateNotBefore']);
  const humanize = (key) => String(key).replace(/_/g, ' ').replace(/([A-Z])/g, ' $1').toLowerCase().replace(/^./, (c) => c.toUpperCase());
  const isFingerprintKey = (key) => /fingerprint$/i.test(key);
  const ACTIONS = () => V.approvals?.ACTION_WORDS || {};
  const ISO = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/;
  // An identifier is for the machine. It is shown only where the console can say whose it is.
  const isIdKey = (key) => /(^|[a-z])Ids?$|^id$/.test(key);
  const BOOLEAN_KEYS = new Set(['waitingForPropagation', 'wildcardOnly']);

  /** What one missing piece of a standing approval is, in words: the renewal itself, or one delivery. */
  const gapWords = (gap) => {
    if (!gap || typeof gap !== 'object') return '';
    if (!gap.binding) return gap.action === 'renew' || !gap.action ? 'renewal' : String(gap.action).replace(/_/g, ' ');
    const b = gap.binding;
    const kind = b.kind ? ` (${String(b.kind).replace(/_/g, ' ')})` : '';
    return `delivery to ${b.consumerName || 'a system'}${kind}`;
  };
  /** An object in a list of evidence, as its name; empty when it has none that a person would know. */
  const nameOfObject = (v) => (v && typeof v === 'object' ? v.name || v.consumerName || v.hostname || v.displayName || '' : '');

  function approvalDueSentence(cause) {
    const needed = cause.evidence?.neededBy;
    if (!needed || Number.isNaN(Date.parse(needed))) return '';
    if (cause.evidence.action === 'deliver') return `Renewal can proceed. Automatic delivery needs approval by ${dateTime(needed)}.`;
    return Date.parse(needed) <= V.ui.clock.now()
      ? `The approval deadline was ${dateTime(needed)}. Review the standing approval for this renewal.`
      : `A standing approval is needed by ${dateTime(needed)} so that the renewal can run without anyone present.`;
  }

  /** One piece of evidence as a [label, value] pair, or null when it is not worth a line. */
  function fact(key, value, ctx) {
    if (value === null || value === undefined || value === '') return null;
    if (key === 'endpoints') return null; // read as a list, below
    if (key === 'deliveryEvidence') return null;
    if (key === 'reason' && ctx.code === 'issuance_address_refused') return null;
    if (ctx.code === 'discovery_ct_external_certificate' && key === 'issuances' && Array.isArray(value)) {
      return ['Unknown issuances', html`<details><summary>View ${value.length} ${value.length === 1 ? 'certificate' : 'certificates'}</summary>
        <ul class="plain">${value.map((x) => html`<li><a href="#discovery/sightings/${encodeURIComponent(x.sighting)}">${x.issuer || 'Unnamed issuer'}</a>
          <small>Serial ${x.serial} · Expires ${V.ui.when(x.notAfter)}</small></li>`)}</ul>
      </details>`];
    }
    if (BOOLEAN_KEYS.has(key)) return null;
    // The server's sentence usually says it; the fact is for the causes whose sentence does not.
    if (key === 'held') return value === true && !/holds further IIS writes/.test(ctx.summary) ? ['Hold on the host', 'Further IIS writes to this address and port are refused there'] : null;
    if (key === 'restore' || (ctx.code === 'clock_offset' && CLOCK_SAID.has(key))) return null;
    if (key === 'pausedCertificates' && (!value || /Certificates paused/.test(ctx.summary))) return null;
    // A binding named by its ID (the first-setup causes) is shown by name where the page knows it, else not at all.
    if (key === 'binding' && typeof value === 'string' && /^[a-z]+_[A-Za-z0-9]+$/.test(value)) {
      const name = ctx.nameOf ? ctx.nameOf(value) : '';
      return name && name !== value ? ['Binding', name] : null;
    }
    if (key === 'binding' && typeof value === 'string') return [LABELS.binding || 'Place', placeWords(value)];
    // A SHA-256 fingerprint under any name (baseline, target, selected) is shown as a fingerprint.
    if (typeof value === 'string' && /^[0-9a-f]{64}$/i.test(value)) return [LABELS[key] || humanize(key), fingerprint(value)];
    if (key === 'hostReason') return [LABELS[key], html`<code>${value}</code>`];
    const label = LABELS[key] || humanize(key);
    if (key === 'missing' && Array.isArray(value)) {
      const words = value.map(gapWords).filter(Boolean);
      return words.length ? [label, html`<ul class="plain">${words.map((w) => html`<li>${w}</li>`)}</ul>`] : null;
    }
    if (Array.isArray(value)) {
      // Never a raw object: a list of objects shows the names it has, and nothing when it has none.
      const names = value.map((v) => (typeof v === 'object' && v !== null ? nameOfObject(v) : ctx.nameOf ? ctx.nameOf(v) : String(v))).filter(Boolean);
      return names.length ? [label, html`<ul class="plain">${names.map((n) => html`<li>${n}</li>`)}</ul>`] : null;
    }
    if (typeof value === 'object') return null;
    if (isIdKey(key)) {
      const name = ctx.nameOf ? ctx.nameOf(value) : '';
      return name && name !== value ? [label.replace(/ ids?$/i, ''), name] : null;
    }
    if (isFingerprintKey(key)) return [label, fingerprint(value)];
    if (key === 'endpoint' || key === 'otherProfile') return [label, html`<code>${value}</code>`];
    if (typeof value === 'string' && (ISO.test(value) || key === 'notAfter') && !Number.isNaN(Date.parse(value))) return [label, V.ui.when(value)];
    if (key === 'action') return [label, ACTIONS()[value] || String(value).replace(/_/g, ' ')];
    if (key === 'deliveryCode' || key === 'rollbackCode' || key === 'readBackCode') return [label, CODES[value]?.short || String(value).replace(/_/g, ' ')];
    // A machine word (first_activation, binding_ldaps_candidates_present) is never shown as it is: a known cause
    // or state is said in words, anything else is left out. The cause's own sentence already says why.
    if (typeof value === 'string' && /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/.test(value)) {
      const words = CODES[value]?.short || ENUM_WORDS[value];
      return words ? [label, words] : null;
    }
    return [label, String(value)];
  }

  /** The labelled facts of a cause. The server's own sentence is not repeated as a fact. */
  function facts(cause, given = {}) {
    const ctx = { ...given, code: cause.code, summary: String(cause.summary || '') };
    const ev = { ...(cause.evidence || {}) };
    const rows = [];
    // Alert conditions that have no cause of their own send their sentence as `detail`; so do the others,
    // and a fact that says what the headline already says is noise.
    if (CODES[cause.code]?.headline === 'detail' || ev.detail === cause.summary || typeof CODES[cause.code]?.headline === 'function') delete ev.detail;
    // A rollback that failed carries the evidence of the delivery that failed.
    const nested = ev.deliveryEvidence && typeof ev.deliveryEvidence === 'object' ? ev.deliveryEvidence : null;
    for (const [key, value] of Object.entries(ev)) {
      const row = key !== 'currentApproval' && fact(key, value, ctx);
      if (row) rows.push(row);
    }
    if (ev.neededBy && !ev.currentApprovalExpiresAt)
      rows.push(['The current approval', ev.currentApproval ? 'No end date' : 'There is no active standing approval.']);
    for (const evidence of [nested, ev.readBackEvidence, nested?.readBackEvidence]) {
      if (!evidence || typeof evidence !== 'object') continue;
      for (const [key, value] of Object.entries(evidence)) {
        const row = fact(key, value, ctx);
        if (row && !rows.some((r) => r[0] === row[0])) rows.push(row);
      }
    }
    // More than one endpoint did not serve what was expected: the first is in the facts above, the rest here.
    const more = Array.isArray(ev.endpoints) ? ev.endpoints.slice(1) : [];
    for (const e of more)
      rows.push(['Another endpoint', html`<code>${e.endpoint}</code>${e.servedFingerprint && html`<small>Served ${fingerprint(e.servedFingerprint)}</small>`}`]);
    return rows;
  }

  /** The sentence at the head of a cause: the console's own where the evidence says more than the server's, else the server's. */
  function headlineOf(cause, ctx = {}) {
    const entry = CODES[cause.code];
    let text = '';
    if (typeof entry?.headline === 'function') text = entry.headline(cause, ctx);
    if (!text) text = entry?.headline === 'detail' && cause.evidence?.detail ? cause.evidence.detail : cause.summary;
    return V.ui.durationWords(text);
  }

  // ---- the block -------------------------------------------------------------------------------
  /**
   * One cause as one block: icon and sentence, the evidence as labelled facts, and the next step with
   * its button where the console can know it.
   *
   * @param {object|null} cause what the server sent; null when it sent none
   * @param {object} [ctx]
   *   text      the old free text, shown only where the server sent no cause
   *   tone      the tone to use without a cause (default error)
   *   queued   the job has another automatic attempt scheduled
   *   retry     the page's own retry button (markup); approve: its approval button
   *   href, hrefLabel, credentialHref, credentialLabel, certificateHref, consumerHref: where steps lead
   *   nameOf    (id) => name for objects named in evidence
   *   step      false to leave the next step out (a list that has its own buttons)
   *   extra     markup shown after the facts, before the next step
   *   key       a stable key, so an open "what the system said" stays open when the page redraws
   *   wide      true where the box lines up with full-width blocks; its text keeps a readable measure
   */
  function block(cause, ctx = {}) {
    if (!cause) {
      if (!ctx.text) return '';
      const t = ctx.tone || 'error';
      return html`<div class="cause is-${t}${ctx.wide ? ' cause-wide' : ''}" data-cause="none">
        <span class="cause-icon">${icon(t === 'info' ? 'note' : 'alert')}</span>
        <div class="cause-body"><p class="cause-summary"><span class="visually-hidden">${TONE_WORDS[t]} </span>${ctx.text}</p>
          ${ctx.extra}${ctx.retry && ctx.step !== false && html`<div class="cause-step"><div class="actions">${ctx.retry}</div></div>`}</div>
      </div>`;
    }
    const entry = CODES[cause.code];
    const t = tone(cause);
    const headline = headlineOf(cause, ctx);
    const rows = facts(cause, ctx);
    const next = ctx.step === false || !entry?.step ? null : entry.step(cause, ctx);
    let button = '';
    if (next) {
      if (next.want === 'retry' && retryable(cause)) button = ctx.retry || '';
      else if (next.want === 'approve') button = ctx.approve || (next.href ? linkButton(next.label, next.href) : '');
      else if (next.want === 'link' && next.href && next.href !== ctx.here) button = linkButton(next.label, next.href, '');
    }
    // The old text stays one click away, for the person who needs the system's own words.
    const raw = ctx.text && ctx.text !== headline && ctx.text !== cause.summary ? ctx.text : '';
    return html`<div class="cause is-${t}${ctx.wide ? ' cause-wide' : ''}" data-cause="${cause.code}">
      <span class="cause-icon">${icon(entry?.icon || (t === 'info' ? 'note' : 'alert'))}</span>
      <div class="cause-body">
        <p class="cause-summary"><span class="visually-hidden">${TONE_WORDS[t]} </span>${headline}</p>
        ${cause.evidence?.automaticRollbackHeld && html`<p>Automatic rollback was held back.</p>`}
        ${rows.length > 0 && html`<dl class="cause-facts">${rows.map(([label, value]) => html`<div><dt>${label}</dt><dd>${value}</dd></div>`)}</dl>`}
        ${ctx.extra}
        ${raw && html`<details class="cause-raw" ${ctx.key && html`data-detail="cause-${ctx.key}"`}><summary>What the system said</summary><p>${raw}</p></details>`}
        ${(next?.text || button) && html`<div class="cause-step">${next?.text && html`<p><strong>Next step.</strong> ${next.text}</p>`}${button && html`<div class="actions">${button}</div>`}</div>`}
      </div>
    </div>`;
  }

  /**
   * The screen-level explanation of an address that answers as another device: what was expected, what
   * answered, that nothing was written, and the ways out. The API has no action that edits or removes a
   * target connection or that accepts a replacement device, so the ways out are the ones the console can
   * actually take, and it says so.
   *
   * @param {{profile?: object, answered?: string, note?: string, endpoint?: string}} what
   */
  function identityExplainer({ profile, answered, note, endpoint }) {
    const expected = profile?.deviceIdentity || '';
    const address = endpoint || (profile ? `${profile.host}:${profile.port}` : '');
    return html`<div class="identity-explainer" id="identity-explainer">
      <h4>What happened</h4>
      <dl class="cause-facts">
        ${address && html`<div><dt>Address</dt><dd><code>${address}</code></dd></div>`}
        <div><dt>Expected</dt><dd>${expected ? html`<code class="break">${expected}</code><small>What the device reported at first contact.</small>` : 'Not recorded'}</dd></div>
        <div><dt>What answered</dt><dd>${answered ? html`<code class="break">${answered}</code>` : 'Another device. The server’s note above says which.'}</dd></div>
        <div><dt>Written to the device</dt><dd><strong>Nothing.</strong><small>The device is asked who it is before every call, so nothing was sent to it.</small></dd></div>
      </dl>
      <h4>What you can do</h4>
      <ol class="identity-ways">
        <li><strong>The address is wrong,</strong> or it was handed to another device by mistake. Put the address right at its source, for example in DNS or on the network. The alert closes by itself at the next call that finds the expected device there.</li>
        <li><strong>This really is a replacement device.</strong> The connection stays tied to the device it first met, and this console has no action that accepts another one under the same connection. Add a target connection for the new device (it is recorded at its first contact), a consumer that uses it, and bind the certificate again.</li>
      </ol>
      ${note && html`<p class="muted">The server’s note: ${note}</p>`}
      <div class="actions"><a class="button" href="#consumers/connections">Open target connections</a><a class="button" href="#consumers/connections/new">Add a target connection</a></div>
    </div>`;
  }

  /** The sentence of a cause alone, for a table cell or a list line; the old text when there is none. */
  const sentence = (cause, fallback = '') => {
    if (!cause) return V.ui.durationWords(fallback);
    return headlineOf(cause);
  };

  /** The server's cause of a delivery, then of a job, then of an alert, whichever the object carries. */
  const isCause = (value) => !!value && typeof value === 'object' && typeof value.code === 'string';
  const of = (object) => [object?.failure, object?.cause, object?.attentionCause, object?.attention].find(isCause) || null;

  /** Which of the page's own buttons the cause's next step is: 'retry', 'approve', 'link' or ''. */
  const wants = (cause, ctx = {}) => (cause && CODES[cause.code]?.step ? CODES[cause.code].step(cause, ctx)?.want || '' : '');
  const retryRestriction = (cause) => {
    const entries = [cause?.code, cause?.evidence?.hostReason, cause?.evidence?.rollbackCode].map((code) => CODES[code]);
    if (entries.some((entry) => entry?.retryable === false)) return 'review';
    return entries.some((entry) => entry?.retry === false) ? 'recover' : '';
  };
  const retryable = (cause) => retryRestriction(cause) === '';

  // Profile repair is independent of whether the order is still retryable.
  function profileStep(c) {
    const address = c?.code === 'issuance_address_refused';
    const dnsAuth = ['dns_provider_authentication_failed', 'dns_tsig_key_rejected'].includes(c?.code);
    if (!address && !dnsAuth && c?.code !== 'credential_rejected') return null;
    const ev = c.evidence || {};
    const dns = dnsAuth || !!ev.dnsProfileId;
    if (!dns && !ev.caProfileId && !address) return null;
    const id = dns ? ev.dnsProfileId : ev.caProfileId;
    const profile = dns ? 'DNS provider' : 'CA profile';
    const admin = V.ui.may('manage');
    let text = dns ? 'Review the DNS credential and its access to the zone.' : 'Review the account and credentials on the CA profile.';
    if (dns && c.code === 'credential_rejected') text = 'Replace the rejected credential on this DNS provider.';
    if (c.code === 'dns_tsig_key_rejected') text = 'Check the TSIG key name, algorithm and secret on this DNS provider.';
    if (address) {
      switch (ev.reason) {
        case 'loopback': text = 'Check the lab profile’s loopback option. Use it only for a service on this server.'; break;
        case 'lab_networks': text = 'Check every DNS answer against lab_networks in the server configuration. Device grants do not apply.'; break;
        case 'private_directory': text = 'Compare the directory URL and all DNS answers with private_acme_directories under DNS and issuance settings → Server limits and trust.'; break;
        case 'private_configuration': text = 'Compare the CA profile, its trust roots and the installed directory entry under DNS and issuance settings → Server limits and trust.'; break;
        case 'public_only': text = dns ? 'Check that the provider host resolves only to public addresses.' : 'Check the directory URL and DNS answers. Private CAs require a separate directory and IP in private_acme_directories.'; break;
        case 'private_only': text = 'Check that the lab host resolves only to private addresses.'; break;
        case 'blocked': text = 'Check the host and its DNS answers. An address grant cannot allow this range.'; break;
        default: text = 'Check the profile’s destination and any redirects with the server administrator.';
      }
    }
    if (!admin) text = `Ask an administrator to review the ${profile} ${address ? 'address' : 'credential'}.`;
    if (['scoped', 'requester'].includes(V.ui.role())) return { text };
    if (address && ev.reason === 'lab_networks' && admin && !V.api.isSample())
      return { text, want: 'link', href: '#settings/devices', label: 'Review lab installation defaults' };
    return { text, want: 'link', href: (dns ? '#settings/dns' : '#settings/ca') + (id ? '?profile=' + encodeURIComponent(id) : ''), label: 'Open ' + profile };
  }

  V.causes = { register, plain, serverSummary, approvalDueSentence, identityExplainer, CODES, ICONS, block, sentence, tone, known, of, facts, icon, wants, retryable, retryRestriction, holds, placeWords, profileStep };
})();
