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
  // waits: true for a cause that describes work still running, not an attempt that stopped.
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
  /** The service of a binding on a Windows host, by the name an administrator knows; '' for any other binding. */
  function serviceName(kind, params) {
    if (!WORKER_KINDS[kind] || kind === 'iis') return '';
    if (params?.policy) return `Network policy “${params.policy}”`;
    if (kind === 'http_sys_app' || !params?.instance) return WORKER_KINDS[kind];
    return `${WORKER_KINDS[kind]} ${params.instance}`;
  }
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
    hostReason: 'The computer’s code',
    hostDetail: 'Detail from the computer',
    hostAlso: 'The computer also reported',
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
    dcFqdn: 'Domain controller in the place',
    enrolledHost: 'Enrolled computer',
    servers: 'Servers',
    certificateNames: 'DNS names in the certificate',
    baseline: 'Served on port 636',
    target: 'Chosen version',
    selected: 'Selected now',
    approved: 'Approved',
    observed: 'Found now',
  };
  /** Whether the host said that it holds the place: further IIS writes there are refused until released on the host. */
  const holds = (cause) => cause?.evidence?.held === true || cause?.evidence?.hostReason === 'binding_iis_write_held';
  const WORKER_KINDS = { iis: 'IIS', rdgw: 'Remote Desktop Gateway', rdp_listener: 'Remote Desktop listener', http_sys_app: 'HTTP.sys application', sql_server: 'SQL Server', reporting_services: 'Report server', wmsvc: 'IIS Management Service', adfs: 'AD FS', wap: 'Web Application Proxy', nps: 'Network Policy Server', exchange: 'Mail services of Exchange' };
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

  /** The sentence of the server with the deadline in local time. */
  function approvalDueSentence(cause) {
    const needed = cause.evidence?.neededBy;
    if (!needed || Number.isNaN(Date.parse(needed))) return '';
    return `${cause.summary} ${Date.parse(needed) <= V.ui.clock.now() ? 'The deadline was' : 'It is needed by'} ${dateTime(needed)}.`;
  }

  /** One piece of evidence as a [label, value] pair, or null when it is not worth a line. */
  function fact(key, value, ctx) {
    if (value === null || value === undefined || value === '') return null;
    if (key === 'endpoints') return null; // read as a list, below
    if (['deliveryEvidence', 'dnsProfile', 'caProfile', 'connectionProfile', 'consumerName', 'removed', 'confirm'].includes(key)) return null; // the sentence names them
    if (key === 'opensAt' || key === 'windowTooShort') return null; // the next step says it
    // The alert says the rest in its sentence and its steps.
    if (ctx.code === 'unmanaged_expiring' && key !== 'fingerprint') return null;
    if (key === 'reason' && ctx.code === 'issuance_address_refused') return null;
    if (ctx.code === 'discovery_ct_external_certificate' && key === 'issuances' && Array.isArray(value)) {
      const issuer = V.ui.issuers(value.map((x) => x.issuer));
      return ['Unknown issuances', html`<details><summary>View ${value.length} ${value.length === 1 ? 'certificate' : 'certificates'}</summary>
        <ul class="plain">${value.map((x) => html`<li><a href="#discovery/sightings/${encodeURIComponent(x.sighting)}">${issuer(x.issuer, 'Unnamed issuer')}</a>
          <small>Serial ${x.serial} · Expires ${V.ui.when(x.notAfter)}</small></li>`)}</ul>
      </details>`];
    }
    // The server's sentence usually says it; the fact is for the causes whose sentence does not.
    if (typeof value === 'boolean' && key !== 'held') return null; // the sentence says it
    if (key === 'held') return value === true && !/holds further IIS writes/.test(ctx.summary) ? ['Hold on the computer', 'Further IIS writes to this address and port are refused there'] : null;
    // Yes or no is for the sentences and buttons of a cause, never a fact of its own.
    if (typeof value === 'boolean') return null;
    if (ctx.code === 'clock_offset' && CLOCK_SAID.has(key)) return null;
    if (key === 'pausedCertificates' && (!value || /Certificates paused/.test(ctx.summary))) return null;
    // A binding named by its ID (the first-setup causes) is shown by name where the page knows it, else not at all.
    if (key === 'binding' && typeof value === 'string' && /^[a-z]+_[A-Za-z0-9]+$/.test(value)) {
      const name = ctx.nameOf ? ctx.nameOf(value) : '';
      return name && name !== value ? ['Place', name] : null;
    }
    if (key === 'binding' && typeof value === 'string') return [LABELS.binding || 'Place', placeWords(value)];
    // A SHA-256 fingerprint under any name (baseline, target, selected) is shown as a fingerprint.
    if (typeof value === 'string' && /^[0-9a-f]{64}$/i.test(value)) return [LABELS[key] || humanize(key), fingerprint(value)];
    if (key === 'hostDetail' && ctx.code === 'binding_adfs_mode_unclear') return ['Places found', String(value).split('+').filter((part) => !part.startsWith('clientport=')).map((part) => part.split('=')[0]).join(', ')];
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
      return name && name !== value && !ctx.summary.includes(name) ? [label.replace(/ ids?$/i, ''), name] : null;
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
    // Where the page knows the service, one sentence names it and its server. The server's own words follow in the details.
    if (entry?.say && ctx.service) text = `${ctx.service}${ctx.host ? ` on ${ctx.host.hostname}` : ''}: ${entry.say(cause)}.`;
    if (!text) text = entry?.headline === 'detail' && cause.evidence?.detail ? cause.evidence.detail : cause.summary;
    return V.ui.durationWords(V.ui.localTimes(text));
  }

  const details = (lines, key) => lines.length > 0 && html`<details class="cause-raw" ${key && html`data-detail="cause-${key}"`}><summary>What the system said</summary>${lines.map((line) => html`<p>${line}</p>`)}</details>`;

  /** What a waiting delivery does next by itself, and when it stops waiting. */
  function waitLine({ nextRunAt, stepRetry }) {
    const { attempts, limit, until } = stepRetry || {};
    const counted = Number.isSafeInteger(attempts) && Number.isSafeInteger(limit) && attempts < limit;
    return html`<p>${nextRunAt ? html`VERNIMP checks again at ${V.ui.when(nextRunAt)}` : 'VERNIMP checks again by itself'}${counted && `, attempt ${attempts + 1} of ${limit}`}. ${until && counted ? html`If nothing changes by about ${V.ui.when(until)}, the delivery needs attention.` : 'Deliveries to other services do not wait for it.'}</p>`;
  }

  /** Two or more places of one service beside each other, with what the agent read about each. */
  const compared = (places) => places && places.length > 0 && html`<ul class="cause-compare">${places.map((p) => html`<li>
      <p class="cause-place"><code>${p.place}</code>${p.note}</p>
      <dl>
        <div><dt>Certificate</dt><dd>${p.thumbprint ? html`<code class="break">${p.thumbprint.toUpperCase()}</code> <button type="button" class="copy-value" data-action="copy-value" data-value="${p.thumbprint.toUpperCase()}">Copy<span class="visually-hidden"> the thumbprint of ${p.place}</span></button>` : 'Not the same on every server'}</dd></div>
        <div><dt>Expires</dt><dd>${p.expires ? V.ui.dateTime(p.expires).split(',')[0] : 'Not read'}</dd></div>
      </dl></li>`)}</ul>`;

  /**
   * The complete command for one of the agent's scripts for administrators, as cause.HostScript builds it on the
   * server. The agent service keeps the scripts of its own version in this folder.
   */
  const hostScript = (name, option = '') => `powershell -ExecutionPolicy Bypass -File "C:\\ProgramData\\VERNIMP-Worker\\agent-code\\${name}.ps1"${option && ` ${option}`}`;
  const HOST_SCRIPT_HINT = 'Run it on the computer in an elevated console.';
  /** Said once below the commands: an agent before this folder existed, and the scheduled task that never has it. */
  const missingScript = (key) => html`<details class="snippet" ${key && html`data-detail="command-${key}-missing"`}><summary>If the file is missing</summary><p class="hint">The agent there is older. ${V.ui.may('manage') ? html`Download the setup with <a href="#hosts?show=downloads">Install an agent…</a>` : 'Ask an administrator for the current VERNIMP setup'}, run it on the computer and choose <strong>Update agent</strong>. That works while a change is held. An update from the console may not. If the agent runs as a scheduled task, leave out <code>agent-code\\</code> in the path instead.</p></details>`;
  /** The command that releases what the agent holds, as an item for commands(). */
  const releaseCommand = (title, option = '', more = {}) => ({ title, text: hostScript('Clear-WorkerHold', option), hint: HOST_SCRIPT_HINT, ...more });

  /** Commands for the host, each copied with one click. A folded one is for a case that the person decides. */
  function commands(items, key) {
    const line = (item) => html`<div class="host-command"><pre class="update-command">${item.text}</pre><button type="button" data-action="copy-snippet">Copy<span class="visually-hidden"> ${item.title}</span></button></div>`;
    return items?.length > 0 && html`<div class="cause-commands">${items.map((item, i) => item.folded
      ? html`<details class="snippet" ${key && html`data-detail="command-${key}-${i}"`}><summary>${item.title}</summary>${item.hint && html`<p class="hint">${item.hint}</p>`}${line(item)}</details>`
      : html`<div><p class="cause-command-title">${item.title}</p>${item.hint && html`<p class="hint">${item.hint}</p>`}${line(item)}</div>`)}${items.some((item) => item.text.includes('\\agent-code\\')) && missingScript(key)}</div>`;
  }

  // ---- the block -------------------------------------------------------------------------------
  // The server sends the next step of an alert with its cause, in the words of the e-mail about it. The button is
  // still the page's own where the page can act, and a step that opens the repair itself goes first.
  function nextOf(cause, ctx) {
    const entry = CODES[cause.code];
    const own = entry?.step ? entry.step(cause, ctx) : null;
    if (!cause.nextStep || own?.direct) return own;
    if (own && ctx[own.want]) return { ...own, text: cause.nextStep };
    return { text: cause.nextStep, want: cause.page ? 'link' : '', href: cause.page && cause.page !== 'alerts' ? '#' + cause.page : '', label: 'Open ' + cause.pageName };
  }

  /** The button of a next step: a repair opens its dialog over this page, everything else is a link. */
  const stepButton = (step, tone = '') => step.action
    ? V.ui.button(step.label, { action: step.action, data: step.data, tone }) : linkButton(step.label, step.href, tone);

  /**
   * One cause as one block: icon and sentence, the evidence as labelled facts, and the next step with
   * its button where the console can know it.
   *
   * @param {object|null} cause what the server sent; null when it sent none
   * @param {object} [ctx]
   *   text      the old free text, shown only where the server sent no cause
   *   tone      the tone to use without a cause (default error)
   *   queued   the job has another automatic attempt scheduled; nextRunAt: when; stepRetry: which attempt of how many
   *   retry     the page's own retry button (markup); approve: its approval button
   *   again     "Check again" for a cause that a person repairs first: it reads, then continues the delivery
   *   prominent false where another block of the page has the main button
   *   rebind    the page's own button for a binding that has to be made again
   *   service, host { hostname, href }, kind, instance: what stopped, named in the sentence of the cause
   *   href, hrefLabel, credentialHref, credentialLabel, certificateHref, consumerHref: where steps lead
   *   nameOf    (id) => name for objects named in evidence
   *   step      false to leave the next step out (a list that has its own buttons)
   *   repair    the next step in the words of the repair that the page offers itself; the block adds no link of its own
   *   extra     markup shown after the facts, before the next step
   *   key       a stable key, so an open "what the system said" stays open when the page redraws
   *   wide      true where the box lines up with full-width blocks; its text keeps a readable measure
   *   lead      true where the next step is the main action of the page
   *   line      true in a list whose rows have their own buttons: text without a box, the facts behind Details
   */
  function block(cause, ctx = {}) {
    if (!cause) {
      if (!ctx.text) return '';
      if (ctx.line) return html`<div class="cause-line" data-cause="none"><p>${ctx.text}</p>${ctx.extra}</div>`;
      const t = ctx.tone || 'error';
      return html`<div class="cause is-${t}${ctx.wide ? ' cause-wide' : ''}" data-cause="none">
        <span class="cause-icon">${icon(t === 'info' ? 'note' : 'alert')}</span>
        <div class="cause-body"><p class="cause-summary"><span class="visually-hidden">${TONE_WORDS[t]} </span>${ctx.text}</p>
          ${ctx.extra}${ctx.retry && ctx.step !== false && html`<div class="cause-step"><div class="actions">${ctx.retry}</div></div>`}</div>
      </div>`;
    }
    const entry = CODES[cause.code];
    const waits = !!entry?.waits && ctx.queued === true;
    const t = waits ? 'warning' : tone(cause);
    const headline = headlineOf(cause, ctx);
    // The sentence and the step carry these names already. The code of the host stays with the system's words.
    const named = !!entry?.names && !!ctx.service;
    const rows = facts(named ? { ...cause, evidence: { ...cause.evidence, hostReason: '', hostDetail: '', servers: '', enrolledHost: '' } } : cause, ctx);
    const next = ctx.step === false ? null : nextOf(cause, ctx);
    let button = '';
    if (next) {
      if (next.want === 'retry' && retryable(cause)) button = ctx.retry || '';
      else if (next.want === 'approve') button = ctx.approve || (next.href ? linkButton(next.label, next.href) : '');
      else if (next.want === 'link' && next.href && next.href !== ctx.here && !ctx.repair)
        button = html`${stepButton(next, (next.direct || next.primary || ctx.lead) && ctx.prominent !== false ? 'primary' : '')}${next.second && stepButton(next.second)}`;
      if (next.main) button = ctx.rebind || (ctx.consumerHref && ctx.consumerHref !== ctx.here ? linkButton('Open place', ctx.consumerHref, ctx.prominent !== false ? 'primary' : '') : '');
    }
    const again = next && entry?.again && !ctx.queued ? ctx.again || '' : '';
    // The old text stays one click away, for the person who needs the system's own words.
    const raw = ctx.text && ![headline, cause.summary, cause.evidence?.detail].includes(ctx.text) ? ctx.text : '';
    const system = (named ? [cause.summary, raw, cause.evidence?.hostReason && `Code: ${cause.evidence.hostReason}`] : [raw]).filter((text) => text && text !== headline);
    const list = rows.length > 0 && html`<dl class="cause-facts">${rows.map(([label, value]) => html`<div><dt>${label}</dt><dd>${value}</dd></div>`)}</dl>`;
    const resent = cause.evidence?.redelivery && html`<p>${V.model.redeliveryText(cause.evidence.redelivery)}</p>`;
    if (ctx.line) return html`<div class="cause-line" data-cause="${cause.code}">
      <p>${headline}${cause.evidence?.automaticRollbackHeld && ' Automatic rollback was held back.'}</p>
      ${resent}
      ${ctx.extra}
      ${next?.text && html`<p class="cause-next">${next.text}</p>`}
      ${(list || raw) && html`<details class="worklist-evidence" ${ctx.key && html`data-detail="cause-${ctx.key}"`}><summary>Details</summary>${list}${raw && html`<p class="break">${raw}</p>`}</details>`}
    </div>`;
    return html`<div class="cause is-${t}${ctx.wide ? ' cause-wide' : ''}" data-cause="${cause.code}">
      <span class="cause-icon">${icon(entry?.icon || (t === 'info' ? 'note' : 'alert'))}</span>
      <div class="cause-body">
        <p class="cause-summary"><span class="visually-hidden">${TONE_WORDS[t]} </span>${headline}</p>
        ${cause.evidence?.automaticRollbackHeld && html`<p>Automatic rollback was held back.</p>`}
        ${resent}
        ${list}
        ${ctx.extra}
        ${!named && details(system, ctx.key)}
        ${(next?.text || button) && html`<div class="cause-step">${next?.text && html`<p><strong>${waits ? 'Waiting.' : 'Next step.'}</strong> ${ctx.repair || next.text}</p>`}
          ${waits && waitLine(ctx)}${compared(next.compare)}${next.advice && html`<p><strong>${next.advice.title}</strong> ${next.advice.text}</p><p>${next.advice.open}</p>`}${commands(next.commands, ctx.key)}${next.after && again && html`<p>${next.after}</p>`}${next.keep && again && html`<p>${next.keep}</p>`}${(button || again) && html`<div class="actions">${button}${again}</div>`}</div>`}
        ${named && details(system, ctx.key)}
      </div>
    </div>`;
  }

  /**
   * What was expected at an address that answers as another device, and what answered.
   *
   * @param {{profile?: object, answered?: string, endpoint?: string}} what
   */
  function identityExplainer({ profile, answered, endpoint }) {
    const expected = profile?.deviceIdentity || '';
    const address = endpoint || (profile ? `${profile.host}:${profile.port}` : '');
    return html`<dl class="cause-facts" id="identity-explainer">
        ${address && html`<div><dt>Address</dt><dd><code>${address}</code></dd></div>`}
        <div><dt>Expected</dt><dd>${expected ? html`<code class="break">${expected}</code>` : 'Not recorded'}</dd></div>
        ${answered && html`<div><dt>Answered</dt><dd><code class="break">${answered}</code></dd></div>`}
      </dl>`;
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
  /**
   * What a person repairs before a retry can help, or null. Until then a retry is not the main action of a page.
   * `at`: 'page' the repair is a dialog or another page, 'binding' the binding is made again, 'host' it is on the
   * system itself, '' the page has no button for it. `again`: the same delivery can go on after the repair.
   */
  const repairFirst = (cause, ctx = {}) => {
    const next = cause && ctx.step !== false && nextOf(cause, ctx);
    if (!next) return null;
    const again = CODES[cause.code]?.again === true && retryRestriction(cause) === 'recover';
    const at = next.main ? 'binding' : next.want === 'link' ? (next.href && next.href !== ctx.here ? 'page' : '') : again && !next.want ? 'host' : '';
    return at || again ? { at, again } : null;
  };
  /** Whether the repair is on the host, so that the page's main button is the check after it. */
  const repairedOutside = (cause) => repairFirst(cause)?.at === 'host';
  /** Why the attempt before the running one stopped. Nobody has to act on it any more. */
  const earlier = (cause) => html`<p class="muted">${CODES[cause?.code]?.short ? `The earlier attempt stopped: ${CODES[cause.code].short}.` : 'The earlier attempt stopped.'}</p>`;
  const retryRestriction = (cause) => {
    const entries = [cause?.code, cause?.evidence?.hostReason, cause?.evidence?.rollbackCode].map((code) => CODES[code]);
    if (entries.some((entry) => entry?.retryable === false)) return 'review';
    return entries.some((entry) => entry?.retry === false) ? 'recover' : '';
  };
  const retryable = (cause) => retryRestriction(cause) === '';
  /** While the connection still holds a rejected credential nothing is called, so a retry would only stop again. */
  const waitsForCredential = (cause) => cause?.code === 'credential_rejected' && !!cause.evidence?.connectionProfileId && !cause.evidence.credentialReplaced;

  // Profile repair is independent of whether the order is still retryable.
  function profileStep(c, ctx = {}) {
    if (c?.evidence?.credentialReplaced && (c.evidence.dnsProfileId || c.evidence.caProfileId)) return V.repair?.step(c) || { text: 'The credential was replaced. Retry the order.', want: 'retry' };
    const address = c?.code === 'issuance_address_refused';
    const dnsAuth = ['dns_provider_authentication_failed', 'dns_tsig_key_rejected'].includes(c?.code);
    const silent = c?.code === 'dns_provider_unreachable' || (c?.code === 'dns_provider_unavailable' && !!c.evidence?.dnsProfileId);
    if (!address && !dnsAuth && !silent && c?.code !== 'credential_rejected') return null;
    const ev = c.evidence || {};
    const dns = dnsAuth || silent || !!ev.dnsProfileId;
    if (!dns && !ev.caProfileId && !address) return null;
    const id = dns ? ev.dnsProfileId : ev.caProfileId;
    const profile = dns ? 'DNS provider' : 'CA profile';
    const admin = V.ui.may('manage');
    let text = dns ? 'Review the DNS credential and its access to the zone.' : 'Review the account and credentials on the CA profile.';
    if (dns && c.code === 'credential_rejected') text = 'Replace the rejected credential on this DNS provider.';
    if (c.code === 'dns_tsig_key_rejected') text = 'Check the TSIG key name, algorithm and secret on this DNS provider.';
    if (silent) text = ctx.queued ? 'Test this DNS provider. The order is tried again by itself.' : 'Test this DNS provider. When it answers, retry the order.';
    if (address) {
      switch (ev.reason) {
        case 'loopback': text = 'Check the lab profile’s loopback option. Use it only for a service on this server.'; break;
        case 'lab_networks': text = 'Check every DNS answer against the lab networks under Settings → Server settings → Device networks. Device grants do not apply.'; break;
        case 'private_directory': text = 'Compare the directory URL and all DNS answers with the private ACME directories under Settings → Server settings → Certificate authorities.'; break;
        case 'private_configuration': text = 'Compare the CA profile, its trust roots and the entry of the private ACME directory under Settings → Server settings → Certificate authorities.'; break;
        case 'public_only': text = dns ? 'Check that the provider host resolves only to public addresses.' : 'Check the directory URL and DNS answers. A private CA needs an entry with its directory and IP address under Settings → Server settings → Certificate authorities.'; break;
        case 'private_only': text = 'Check that the lab host resolves only to private addresses.'; break;
        case 'blocked': text = 'Check the host and its DNS answers. An address grant cannot allow this range.'; break;
        default: text = 'Check the profile’s destination and any redirects with the server administrator.';
      }
    }
    if (!admin) text = `Ask an administrator to review the ${profile} ${address ? 'address' : silent ? 'and its network access' : 'credential'}.`;
    if (['scoped', 'requester'].includes(V.ui.role())) return { text };
    const repair = V.repair?.step(c, null, ctx.job && { job: ctx.job });
    if (repair) return ctx.queued ? { ...repair, text: `${repair.text} The next attempt also comes by itself.` } : repair;
    if (address && ev.reason === 'lab_networks' && admin && !V.api.isSample())
      return { text, want: 'link', ...(V.ui.settingOpen('server') ? { href: '#settings/server/devices?setting=lab_networks', label: 'Open Device networks' } : { href: '#settings/devices', label: 'Open device addresses' }) };
    return { text, want: 'link', href: (dns ? '#settings/dns' : '#settings/ca') + (id ? '?profile=' + encodeURIComponent(id) : ''), label: 'Open ' + profile };
  }

  V.causes = { register, plain, commands, hostScript, HOST_SCRIPT_HINT, releaseCommand, serverSummary, approvalDueSentence, identityExplainer, CODES, ICONS, block, nextOf, stepButton, sentence, tone, known, of, facts, icon, wants, repairFirst, repairedOutside, earlier, retryable, retryRestriction, waitsForCredential, serviceName, holds, placeWords, profileStep };
})();
