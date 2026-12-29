// Markup, time, shared components, dialog and toast. No server access here.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const $ = (selector, root = document) => root.querySelector(selector);

  // ---- markup ---------------------------------------------------------------------------------
  // Every interpolated value is escaped unless it is itself markup. Text read from devices, CAs
  // and logs therefore can never become part of the page structure.
  class Markup {
    constructor(text) {
      this.text = text;
    }
  }
  const escape = (value) =>
    String(value).replace(
      /[&<>"']/g,
      (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
    );
  const toText = (value) =>
    value instanceof Markup
      ? value.text
      : Array.isArray(value)
        ? value.map(toText).join('')
        : value === null || value === undefined || value === false
          ? ''
          : escape(value);
  const html = (strings, ...values) =>
    new Markup(strings.reduce((out, part, i) => out + part + toText(values[i]), ''));
  const put = (element, markup) => {
    const text = toText(markup);
    element.innerHTML = text;
    // Approval previews and results also replace the dialog body in place.
    // A dialog about the whole installation names that itself. User text is escaped
    // and cannot contain this tag.
    if (element.id === 'modal-body' && V.app?.session?.activeTenantId && !text.includes('<span data-installation>'))
      $('#modal-title', element)?.append(` · Tenant: ${tenantName()}`);
  };
  let uid = 0;
  const nextId = (prefix = 'x') => `${prefix}-${++uid}`;

  // ---- one clock ------------------------------------------------------------------------------
  // Expiry and ages are measured against the server's clock, not the operator's workstation.
  let clockOffset = 0;
  const clock = {
    now: () => Date.now() + clockOffset,
    sync(serverTime) {
      const time = Date.parse(serverTime);
      if (Number.isFinite(time)) clockOffset = time - Date.now();
    },
  };
  const day = 24 * 3600e3;

  // Times are shown in the viewer's own zone, with the zone named, and the exact UTC time is one
  // hover (or, where it is evidence, in plain sight) away.
  const dateFormat = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
  const timeFormat = new Intl.DateTimeFormat('en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    timeZoneName: 'short',
  });
  const date = (iso) => (iso ? dateFormat.format(new Date(iso)) : 'Never');
  const dateTime = (iso) => (iso ? timeFormat.format(new Date(iso)) : 'Never');
  /** A sentence of the server has its times in UTC. The console shows every time the same way. */
  const localTimes = (text) => String(text || '').replace(/\b\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z(?![\w-])/g, (at) => {
    const time = Date.parse(at); // the 30th of February stays as it is
    return time && new Date(time).toISOString().slice(0, 10) === at.slice(0, 10) ? dateTime(at) : at;
  });
  const utcText = (iso) =>
    new Date(iso).toISOString().replace('T', ' ').replace(/\.\d+Z$/, 'Z').replace('Z', ' UTC');
  /** A local time with the UTC time as its title. `utc: true` writes the UTC time out as well. */
  const when = (iso, { utc = false, none = 'Never' } = {}) =>
    iso
      ? html`<time datetime="${iso}" title="${utcText(iso)}">${dateTime(iso)}</time>${utc &&
        html`<small class="utc">${utcText(iso)}</small>`}`
      : none;
  function span(milliseconds) {
    const minutes = Math.floor(Math.abs(milliseconds) / 60e3);
    if (minutes < 1) return 'less than a minute';
    if (minutes < 60) return `${minutes} min`;
    if (minutes < 48 * 60) return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
    return `${Math.floor(minutes / (24 * 60))} days`;
  }
  /** Calendar days from today to a date, in the reader's time zone. Yesterday is -1. */
  function calendarDays(iso) {
    const day = (at) => { const d = new Date(at); return Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()); };
    return (day(iso) - day(clock.now())) / 864e5;
  }
  /** The same in words: "in 6 days", "tomorrow", "today", "yesterday", "3 days ago". */
  function inDays(iso) {
    const days = calendarDays(iso);
    return { '-1': 'yesterday', 0: 'today', 1: 'tomorrow' }[days] || (days > 0 ? `in ${days} days` : `${-days} days ago`);
  }
  const agoText = (iso) => `${span(clock.now() - Date.parse(iso))} ago`;
  const ago = (iso) => (iso ? html`<span data-ago="${iso}">${agoText(iso)}</span>` : 'never');

  // ---- shared parts ---------------------------------------------------------------------------
  // A state looks the same on every page: a shape and a word. Colour only repeats both, and a box is kept for counts and
  // for what something is: its environment, or that it belongs to the installation.
  const SHAPES = {
    green: '<circle cx="12" cy="12" r="9"/><path d="m8 12.5 2.7 2.7L16 9.5"/>',
    red: '<path d="M12 3.5 21.5 20h-19Z"/><path d="M12 10v4.5M12 17v.4"/>',
    amber: '<path d="M12 2.5 21.5 12 12 21.5 2.5 12Z"/><path d="M12 8v4.5M12 15.5v.4"/>',
    running: '<path d="M20 5v6h-6M20 11a8 8 0 1 0-1.6 6"/>',
    grey: '<circle cx="12" cy="12" r="9"/><path d="M8 12h8"/>',
    waiting: '<circle cx="12" cy="12" r="3.5"/>',
    copy: '<rect x="8.5" y="8.5" width="11" height="11" rx="2"/><path d="M15.5 8.5v-3a1 1 0 0 0-1-1h-9a1 1 0 0 0-1 1v9a1 1 0 0 0 1 1h3"/>',
    download: '<path d="M12 3v12m-5-5 5 5 5-5M4 16v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3"/>',
    filter: '<path d="M3 6h18M6 12h12m-9 6h6"/>',
    columns: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M9 5v14m6-14v14"/>',
    previous: '<path d="m15 18-6-6 6-6"/>',
    next: '<path d="m9 18 6-6-6-6"/>',
    grip: '<path d="M9 5h.01M9 12h.01M9 19h.01M15 5h.01M15 12h.01M15 19h.01" stroke-width="3"/>',
    up: '<path d="m5 12 7-7 7 7M12 19V5"/>',
    down: '<path d="M12 5v14m7-7-7 7-7-7"/>',
    trash: '<path d="M3 6h18M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2M5 6l1 14a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1l1-14M10 10v7m4-7v7"/>',
    dots: '<path d="M5.5 12h.01M12 12h.01M18.5 12h.01"/>',
  };
  const shape = (name) => html`<svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true">${new Markup(SHAPES[name] || SHAPES.grey)}</svg>`;
  const state = (level, words) => html`<span class="state is-${level}">${shape(level)}<span>${words}</span></span>`;
  const LEVELS = { success: 'green', error: 'red', warning: 'amber', info: 'running' };
  /** A state worded as [tone, words]. "info" is work under way: what merely is so is "neutral". */
  const chip = (tone, text) => state(LEVELS[tone] || 'grey', text);
  const label = (text, tone = '') => html`<span class="tag ${tone}">${text}</span>`;
  const ENVIRONMENTS = { lab: 'Lab', staging: 'Staging', production: 'Production' };
  const environment = (value) =>
    label(ENVIRONMENTS[value] || value, value === 'production' ? 'warning' : '');

  const CERTIFICATE_STATES = {
    valid: ['success', 'Valid'],
    renewal_due: ['warning', 'Renewal due'],
    expired: ['error', 'Expired'],
    not_issued: ['neutral', 'Not issued'],
    paused: ['neutral', 'Paused'],
    client_renewed: ['neutral', 'Renewed by its client'],
    revoked: ['error', 'Revoked'],
    key_leaked: ['error', 'Key leaked'],
  };
  /** The state to show. A certificate with a leaked key that is still valid is never called valid. */
  const shownState = (c) => c.leakedKeyValid && !['expired', 'revoked'].includes(c.state) ? 'key_leaked' : c.state;
  function certificateState(c) {
    const state = shownState(c);
    const [tone, label] = CERTIFICATE_STATES[state] || ['neutral', 'Status unavailable'];
    if (state === 'client_renewed' && ['scep', 'est'].includes(c.source)) return [tone, 'Device handles renewal'];
    if (state === 'renewal_due' && c.manual && !c.manual.pending)
      return [tone, c.manual.renewalCSRCancelled ? 'CSR cancelled' : 'CSR due'];
    return [tone, state === 'renewal_due' && c.renewalSource === 'manual' ? 'Upload due' : label];
  }
  const certificateStatus = c => chip(...certificateState(c));
  const pausedNearExpiry = (c, now) => c.state === 'paused' && Date.parse(c.notAfter) - now <= 30 * day;
  const certificateSchedule = (c) => !c.source && c.paused ? 'Paused'
    : c.renewalSource === 'held' ? 'On hold' : when(c.renewalStartsAt, { none: 'Not scheduled' });

  // Translate Go duration strings embedded in server prose without touching words, hashes or dates.
  const durationWords = (text) => String(text || '').replace(/(?<![\w.:-])((?:\d+(?:\.\d+)?(?:ns|µs|ms|s|m|h))+)(?![\w:-])/g, (_, duration) => {
    const units = { h: 'hour', m: 'minute', s: 'second', ms: 'millisecond', 'µs': 'microsecond', ns: 'nanosecond' };
    const parts = [...duration.matchAll(/(\d+(?:\.\d+)?)(ns|µs|ms|s|m|h)/g)].filter(([, n]) => Number(n) !== 0);
    return parts.map(([, n, unit]) => `${Number(n)} ${units[unit]}${Number(n) === 1 ? '' : 's'}`).join(' ') || '0 seconds';
  });

  function expiryState(notAfter, renewalStartsAt) {
    if (!notAfter) return { tone: 'neutral', label: 'Not issued', text: 'no version yet' };
    const left = Date.parse(notAfter) - clock.now();
    if (left <= 0) return { tone: 'error', label: 'Expired', text: `${span(left)} ago` };
    const due = renewalStartsAt && Date.parse(renewalStartsAt) <= clock.now();
    return { tone: due ? 'warning' : 'success', label: due ? 'Renewal due' : 'Valid', text: `in ${span(left)}` };
  }
  const expiryInner = (notAfter, renewalStartsAt) => {
    const state = expiryState(notAfter, renewalStartsAt);
    return html`${chip(state.tone, state.label)} <span class="nowrap">${state.text}</span>`;
  };
  /** Counts down while the page is open. */
  const expiry = (notAfter, renewalStartsAt) =>
    html`<span class="expiry" data-expiry="${notAfter || ''}" data-renew="${renewalStartsAt || ''}"
      >${expiryInner(notAfter, renewalStartsAt)}</span
    >`;

  /** A SHA-256 fingerprint in blocks of eight. Copying it gives the unbroken value. */
  const fingerprint = (value, none = 'Not observed') =>
    value
      ? html`<code class="fingerprint" title="${value}"
          >${String(value)
            .match(/.{1,8}/g)
            .map((block) => html`<span>${block}</span>`)}</code
        >`
      : html`<span class="muted">${none}</span>`;
  const shortFp = (value) => (value ? String(value).slice(0, 16) : '');

  const sameLeaf = (a, b) => typeof a === 'string' && typeof b === 'string' && /^[a-f0-9]{64}$/i.test(a) && a.toLowerCase() === b.toLowerCase();
  const namedVersion = (versions, fp) => versions?.find((v) => sameLeaf(fp, v.fingerprint));
  function leafIdentity(fp, versions, endpoint, worker, none, intended) {
    if (!fp) return fingerprint(fp, none);
    const text = (s) => typeof s === 'string' ? s.trim() : '';
    const v = namedVersion(versions, fp);
    const observed = sameLeaf(fp, endpoint?.servedFingerprint) && endpoint?.servedNames;
    const leaf = observed || v?.leafNames;
    const inventory = worker?.observations?.inventory?.result?.certificates;
    const host = Array.isArray(inventory) && inventory.find((item) => sameLeaf(fp, item.fingerprint))?.details;
    const friendly = text(host?.friendly_name);
    const cn = text(leaf?.commonName) || text(host?.common_name);
    const subject = !cn && text(host?.name);
    const dns = leaf?.dnsNames || host?.dns_names;
    const names = Array.isArray(dns) ? dns.map(text).filter(Boolean) : [];
    const more = leaf?.dnsNames ? leaf.moreDNSNames : host?.more_dns_names;
    const managed = v || sameLeaf(fp, intended?.versionFingerprint) ? text(intended?.certificateName) : '';
    const title = friendly || managed;
    return html`<div class="leaf-identity break">
      ${title && html`<div><strong>${title}</strong> <span class="muted">${friendly ? '· Windows friendly name' : '· VERNIMP'}</span></div>`}
      ${(cn || subject) && html`<div><span class="muted">${cn ? 'CN' : 'Subject'}</span> ${cn || subject}</div>`}
      ${names.length > 0 && html`<div><span class="muted">DNS SAN</span> ${names.slice(0, 3).join(', ')}
        ${names.length > 3 && html`<details><summary>${names.length - 3} more</summary>${names.slice(3).join(', ')}</details>`}
        ${more === true && html`<span class="muted"> (partial list)</span>`}</div>`}
      ${!title && !cn && !subject && !names.length && html`<span class="muted">Name not recorded</span>`}
      ${!leaf && (cn || subject || names.length > 0) && html`<small>Names from the last inspection</small>`}
    </div>${fingerprint(fp, none)}`;
  }

  /** Lists that belong together, one line each: { href, label, current }. */
  const tabs = (label, items) => html`<nav class="section-tabs" aria-label="${label}">
    ${items.map((item) => html`<a href="${item.href}" ${item.current && html`aria-current="page"`}>${item.label}</a>`)}</nav>`;
  /**
   * The head of every page. The title is the first line and always at the same height, the tabs come below it.
   * `actions` in their order: other buttons, "More", and the main button last. A description is a fragment without a
   * full stop, or a sentence with one.
   */
  const title = (heading, description, actions, below = V.entryTabs?.()) =>
    // A list with tabs is named like its entry in the menu. The open tab says which of its lists is shown.
    html`<div class="page-title">
      <div>
        <h1>${below && V.entryName?.() || heading}</h1>
        ${description && html`<p>${description}</p>`}
      </div>
      ${actions && html`<div class="actions page-title-actions">${actions}</div>`}
    </div>${below}`;
  const empty = (heading, text, action) =>
    html`<div class="empty"><strong>${heading}</strong>${text}${action && html`<div class="empty-action">${action}</div>`}</div>`;
  const facts = (items) =>
    html`<dl class="facts">
      ${items.map(
        ([label, value, note]) =>
          html`<div>
            <dt>${label}</dt>
            <dd>${value}${note && html`<small>${note}</small>`}</dd>
          </div>`,
      )}
    </dl>`;
  const slug = (text) => String(text).toLowerCase().replace(/\W+/g, '-').replace(/^-|-$/g, '');
  // `only`: the list of the page, which the title of the page already names.
  const panel = (heading, body, { count, actions, id, flush, tone, only } = {}) => {
    const headingId = id || 'panel-' + slug(heading);
    return html`<section class="panel ${flush ? 'panel-flush' : ''} ${tone ? 'panel-' + tone : ''}" aria-labelledby="${headingId}">
      <div class="${only ? 'visually-hidden' : 'panel-title'}">
        <h2 id="${headingId}">
          ${heading}${count !== undefined && html` <span class="panel-count">${count}</span>`}
        </h2>
        ${actions && html`<div class="actions">${actions}</div>`}
      </div>
      ${body}
    </section>`;
  };
  /**
   * A column that keeps its first line on one line: dates, states, environments, counts. All columns share the
   * free width by the length of their content; only the one with the row actions stays as narrow as it can.
   */
  const fit = (label) => ({ label, fit: true });
  const tableRows = (cols, rows) => rows.map(
    (cells) =>
      html`<tr role="row">
        ${cells.map((cell, i) => html`<td role="cell" class="${cols[i]?.fit ? 'fit' : ''}" data-label="${cols[i]?.label ?? ''}">${cell}</td>`)}
      </tr>`,
  );
  /**
   * A table whose rows become labelled blocks on narrow screens. A column is a label, or fit(label).
   * An unlabelled column holds row actions and always fits. { label, head, sort, edge } gives a heading its own
   * content, says how the rows are ordered by it and adds the edge that changes its width: tables.js builds them.
   */
  const table = (columns, rows, caption, inventory = false) => {
    const cols = columns.map((c) => (typeof c === 'object' && c ? c : { label: c, fit: c === '' }));
    return html`<div class="table-wrap">
      <table class="${inventory ? 'inventory-table' : 'stack'}" role="table">
        <caption class="visually-hidden">
          ${caption}
        </caption>
        <thead role="rowgroup">
          <tr role="row">
            ${cols.map((c) => html`<th scope="col" role="columnheader"${inventory && c.id && html` data-inventory-column="${c.id}"`} class="${c.fit ? 'fit' : ''}" ${c.edge && html`aria-label="${c.label}"`} ${c.sort && html`aria-sort="${c.sort}"`}>${c.head || c.label}${c.edge}</th>`)}
          </tr>
        </thead>
        <tbody role="rowgroup">
          ${tableRows(cols, rows)}
        </tbody>
      </table>
    </div>`;
  };

  // ---- roles and actions ----------------------------------------------------------------------
  const RANK = { viewer: 1, operator: 2, admin: 3 };
  const NEEDS = { read: 'viewer', deploy: 'operator', manage: 'admin', sign_csr: 'admin' };
  const role = () => V.app?.session?.user?.role || 'viewer';
  const tenantDirectoryReadOnly = () => V.app?.session?.tenantDirectoryReadOnly === true;
  const canManageTenants = () => !tenantDirectoryReadOnly() && !!V.app?.session?.activeTenantId && V.app.session.platformAdmin === true &&
    !V.app.expired && !V.app.tenantClosed && !V.api.isSample();
  // A combined installation has no tenant in the session. An active local or Microsoft Entra administrator can convert it.
  const canConvertTenants = () => !tenantDirectoryReadOnly() && !V.app?.session?.activeTenantId && !!V.app?.session?.user &&
    V.app.session.user.role === 'admin' && ['local', 'entra'].includes(V.app.session.user.source) && !V.app.expired && !V.app.tenantClosed && !V.api.isSample();
  // In tenant mode these pages would act on the whole installation. The server refuses them to every tenant session
  // (internal/httpapi/console_tenant_test.go compares the two), so nothing may lead there.
  const SERVER_SETTINGS = ['address'];
  const inTenant = () => !!V.app?.session?.activeTenantId;
  /** The name of a tenant the person can enter. An ID stands in only for one whose name the session does not carry. */
  const tenantName = (id = V.app?.session?.activeTenantId) => V.app?.session?.tenants?.find((t) => t.id === id)?.name || id || '';
  // The server and its root are for platform administrators. Agents of a tenant trust the tenant’s own root.
  const settingOpen = (key) => !inTenant() || (['server', 'trust'].includes(key) ? canManageTenants() : !SERVER_SETTINGS.includes(key));
  const hrefOpen = (href) => settingOpen(/^#settings\/([a-z]+)/.exec(href || '')?.[1]);
  /** A link to a settings page, or only its words where that page is not available. */
  const settingLink = (href, label, otherwise = label) => hrefOpen(href) ? html`<a href="${href}">${label}</a>` : otherwise;
  // The console and its certificate belong to all tenants. Below a platform administrator their pages only read:
  // no administrator's control, and no button except these, which change nothing.
  const READS = ['probe-binding', 'check-certificate', 'certificate-bundle'];
  let onlyReads = false;
  const drawFor = (data, render) => {
    onlyReads = data?.platformAdminNeeded === true;
    try { return render(); } finally { onlyReads = false; }
  };
  /** Whether the signed-in role may take an action level: read, deploy (operator) or manage (admin). */
  const may = (level) => (!tenantDirectoryReadOnly() || level === 'read') && !(onlyReads && level === 'manage') && RANK[role()] >= RANK[NEEDS[level]];
  const ROLE_NAMES = { admin: 'Administrator', operator: 'Operator', viewer: 'Viewer', scoped: 'Team access only', requester: 'Requester' };
  const SIGN_IN_SOURCES = { entra: 'Microsoft Entra', ldap: 'LDAP', local: 'Local account' };
  // Older servers can omit the source. Never infer the sign-in protocol from a role.
  const accessWords = (user) => {
    const roleName = ROLE_NAMES[user?.role] || (user?.role ? String(user.role) : 'Unknown role');
    const source = user?.source ? SIGN_IN_SOURCES[user.source] || String(user.source) : '';
    return { roleName, source };
  };
  const roleReason = (level) =>
    `Only ${NEEDS[level] === 'admin' ? 'an administrator' : 'an operator or an administrator'} can do this. You are signed in as a ${role()}.`;

  /**
   * One button. A button the role may not press, or that does not apply now, stays visible and
   * disabled, with the reason written next to it and tied to it for screen readers.
   */
  function button(label, { action, data = {}, tone = '', allowed = true, reason = '', type = 'button' } = {}) {
    if (onlyReads && !READS.includes(action)) return '';
    const attrs = Object.entries(data).map(([k, v]) => html` data-${k}="${v}"`);
    if (allowed)
      return html`<button type="${type}" class="${tone}" ${action && html`data-action="${action}"`}${attrs}>${label}</button>`;
    const id = nextId('reason');
    return html`<span class="action-slot"
      ><button type="${type}" class="${tone}" disabled aria-describedby="${id}" ${action && html`data-action="${action}"`}${attrs}>${label}</button
      ><span class="reason" id="${id}">${reason}</span></span
    >`;
  }
  const linkButton = (label, href, tone = '') => hrefOpen(href) ? html`<a class="button ${tone}" href="${href}">${label}</a>` : '';
  /** The rarer actions of a table row, behind a quiet "…". The page header has the button "More" (`ui.rowMenu`). */
  const rowMore = (id, name, items) => html`<button type="button" class="icon-button" popovertarget="${id}" aria-label="More actions for ${name}" title="More">${shape('dots')}</button>
    <div id="${id}" class="connection-more" popover>${items}</div>`;
  /** The end of every row: at most one button (`first`: what the row waits for or is there for) and the "…" with all others. A single action needs no menu. */
  const rowActions = (id, name, first, others) => {
    const rest = [others].flat(2).filter(Boolean);
    const only = !first && rest.length === 1;
    return (first || rest.length > 0) && html`<div class="row-actions">${only ? rest : first}${!only && rest.length > 0 && rowMore(id, name, rest)}</div>`;
  };
  // Keep the everyday action visible. Native popovers support Enter, Space and Escape.
  const rowMenu = (id, name, visible, hidden) => html`${visible}
    <button type="button" popovertarget="${id}" aria-label="More actions for ${name}">More</button>
    <div id="${id}" class="connection-more" popover>${hidden}</div>`;
  // A background redraw would dismiss the open menu and lose keyboard focus.
  const rowMenuOpen = () => !!window.CSS?.supports?.('selector(:popover-open)') && !!$('#main .connection-more:popover-open');

  // ---- dialog and toast -----------------------------------------------------------------------
  const FOCUSABLE = 'button, a[href], input, select, textarea, [tabindex]:not([tabindex="-1"])';
  let modalReady = false;
  let editor;
  let parkedEditor;
  const activeEditor = () => editor?.root.isConnected && $('#modal').open ? editor : null;
  // Every dialog uses the same window. After an await somebody may have closed this one and opened another:
  // ask with any element of your own before closing, leaving the page or reading on.
  const stillOpen = (element) => $('#modal').open && $('#modal-body').contains(element);
  const clearEditorDraft = () => { parkedEditor = null; };
  const clearModalSecrets = (modal) => modal.querySelectorAll('input[type=password], textarea.secret-text').forEach((e) => (e.value = ''));
  /** Once: Tab and Shift+Tab stay inside the dialog, and a password typed into it never outlives it. */
  function prepareModal(modal) {
    if (modalReady) return;
    modalReady = true;
    modal.addEventListener('keydown', (event) => {
      // Repeated native close requests can become non-cancelable in Chromium.
      // Keep Escape on the existing draft confirmation path, even on a second press.
      const state = activeEditor();
      if (event.key === 'Escape' && (state?.dirty || state?.busy) && !event.defaultPrevented && !event.isComposing &&
          !(event.target.type === 'search' && event.target.value) &&
          !(window.CSS?.supports?.('selector(:popover-open)') && modal.querySelector(':popover-open'))) {
        event.preventDefault();
        if (!event.repeat) requestModalClose();
        return;
      }
      if (event.key !== 'Tab') return;
      const items = [...modal.querySelectorAll(FOCUSABLE)].filter((e) =>
        !e.disabled && e.tabIndex >= 0 && !e.closest('[inert]') && e.getClientRects().length > 0);
      if (!items.length) return;
      const first = items[0];
      const last = items[items.length - 1];
      const inside = modal.contains(document.activeElement) && document.activeElement !== modal;
      if (event.shiftKey && (!inside || document.activeElement === first)) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && (!inside || document.activeElement === last)) {
        event.preventDefault();
        first.focus();
      }
    });
    modal.addEventListener('cancel', (event) => {
      if (!activeEditor()) return;
      event.preventDefault();
      requestModalClose();
    });
    modal.addEventListener('close', () => {
      if (modal.open) return;
      clearModalSecrets(modal);
      const state = editor;
      if (!state?.root.isConnected || V.app?.expired) return;
      if (state.owner && state.dirty) {
        $('.editor-discard', state.root).hidden = true;
        $('#form-host', state.root).inert = false;
        parkedEditor = state;
      }
      finishEditorClose(state);
    });
  }
  function openModal(markup, { wide = false } = {}) {
    // Late callbacks may still bind controls. Keep them off the retired page.
    if (V.app?.tenantClosed) {
      const detached = document.createElement('div');
      put(detached, markup);
      return detached;
    }
    const modal = $('#modal');
    prepareModal(modal);
    modal.classList.toggle('wide-dialog', wide);
    modal.classList.remove('editor-dialog');
    $('#close-modal').disabled = false;
    put($('#modal-body'), markup);
    if (!modal.open) modal.showModal();
    return $('#modal-body');
  }
  function closeModal() {
    const modal = $('#modal');
    editor = null;
    clearModalSecrets(modal);
    if (modal.open) modal.close();
    put($('#modal-body'), '');
    modal.classList.remove('editor-dialog');
    $('#close-modal').disabled = false;
  }

  function showEditor(state) {
    const body = openModal('', { wide: state.wide });
    editor = state;
    body.append(state.root);
    $('#modal').classList.add('editor-dialog');
    $('#close-modal').disabled = state.busy;
  }
  /** Another editor takes the place of the open one, which keeps everything typed into it. The result shows it again. */
  function setEditorAside() {
    const state = editor;
    state.root.remove();
    editor = null;
    return () => showEditor(state);
  }

  /** Editors share the native dialog and keep the form in place while asking whether to discard. */
  function openEditor(heading, { description, wide, hash = location.hash, onClose, invoker = document.activeElement, owner = V.app?.session?.user?.id } = {}) {
    if (owner && parkedEditor?.owner === owner && parkedEditor.hash === hash && parkedEditor.heading === heading) {
      const parked = Object.assign(parkedEditor, { onClose, invoker });
      clearEditorDraft();
      showEditor(parked);
      return parked.root;
    }
    const body = openModal(html`<section class="editor">
      <div class="editor-heading">
        <h2 id="modal-title" tabindex="-1">${heading}</h2>
        ${description && html`<p class="muted editor-description">${description}</p>`}
      </div>
      <div class="notice editor-discard" hidden>
        <p>Discard your unsaved changes? <span data-discard-note></span></p>
        <div class="actions"><button type="button" data-keep-editing>Keep editing</button><button type="button" data-discard-edits>Discard changes</button></div>
      </div>
      <div id="form-host"></div>
    </section>`, { wide });
    $('#modal').classList.add('editor-dialog');
    const root = body.firstElementChild;
    editor = { root, heading, hash, wide, onClose, invoker, owner, dirty: false, busy: false };
    const state = editor;
    root.addEventListener('input', () => { state.dirty = true; });
    root.addEventListener('change', () => { state.dirty = true; });
    root.addEventListener('vernimp:form-busy', (event) => {
      state.busy = event.detail;
      if (editor === state) $('#close-modal').disabled = state.busy;
    });
    return root;
  }

  function finishEditorClose(state, destination) {
    closeModal();
    if (state.invoker?.isConnected) state.invoker.focus({ preventScroll: true });
    if (state.onClose) return state.onClose(destination);
    if (destination) location.hash = destination;
  }

  // Save the control's identity and selection, never its value. A late response
  // can replace the whole form, including while its discard prompt is open.
  function rememberFocus(root) {
    const active = root?.querySelector(':focus');
    if (!active) return;
    const { id, selectionStart, selectionEnd, selectionDirection } = active;
    const original = id ? null : active;
    return (scope, options) => {
      const target = id ? $(`#${CSS.escape(id)}`, scope) : original;
      if (!target?.isConnected || !scope.contains(target)) return false;
      target.focus(options);
      if (!target.matches(':focus')) return false;
      if (selectionStart != null && target.selectionStart != null)
        target.setSelectionRange(selectionStart, selectionEnd, selectionDirection);
      return true;
    };
  }

  function requestModalClose(destination) {
    const state = activeEditor();
    if (!state) return closeModal();
    if (state.busy) return;
    const finish = () => finishEditorClose(state, destination);
    if (!state.dirty) return finish();
    const prompt = $('.editor-discard', state.root);
    if (!prompt.hidden && !destination) {
      $('[data-keep-editing]', prompt).click();
      return;
    }
    const restore = rememberFocus($('#modal'));
    const host = $('#form-host', state.root);
    host.inert = true;
    prompt.hidden = false;
    const keep = $('[data-keep-editing]', prompt);
    keep.onclick = () => {
      prompt.hidden = true;
      host.inert = false;
      if (!restore?.($('#modal'))) focusEditor(state.root);
    };
    $('[data-discard-edits]', prompt).onclick = finish;
    keep.focus();
  }

  function focusEditor(root) {
    const first = [...root.querySelectorAll('input, select, textarea')].find((item) => !item.disabled && item.getClientRects().length
      && (item.type !== 'radio' || item.checked || !root.querySelector(`input[name="${CSS.escape(item.name)}"]:checked`)));
    (first || $('#modal-title', root)).focus();
  }
  // A toast belongs to the page it was said on. It names its tone (a confirmation never wears the
  // error colour), has its own Dismiss button, waits while the pointer or focus is on it, and is
  // cleared by the next navigation. `carry` keeps it across exactly one navigation, for an action
  // whose result is shown on another page (remove, then the list; approve, then the next step).
  const TOAST_TONES = new Set(['success', 'info', 'warning', 'error']);
  const toastState = { timer: 0, carry: false, held: false };
  function hideToast() {
    const node = $('#toast');
    clearTimeout(toastState.timer);
    toastState.carry = false;
    if (!node) return;
    node.hidden = true;
    node.textContent = '';
  }
  function armToast() {
    clearTimeout(toastState.timer);
    toastState.timer = setTimeout(() => (toastState.held ? armToast() : hideToast()), 7000);
  }
  function toast(message, { tone = 'info', carry = false } = {}) {
    if (V.app?.tenantClosed) return;
    const node = $('#toast');
    if (!node) return;
    const kind = TOAST_TONES.has(tone) ? tone : 'info';
    node.className = `toast toast-${kind}`;
    node.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    put(node, html`<span class="toast-text">${message}</span><button type="button" class="toast-dismiss" aria-label="Dismiss notification">×</button>`);
    node.querySelector('.toast-dismiss').onclick = hideToast;
    if (!node.dataset.ready) {
      node.dataset.ready = 'true';
      node.addEventListener('pointerenter', () => { toastState.held = true; });
      node.addEventListener('pointerleave', () => { toastState.held = false; });
      node.addEventListener('focusin', () => { toastState.held = true; });
      node.addEventListener('focusout', () => { toastState.held = false; });
    }
    node.hidden = false;
    toastState.carry = !!carry;
    armToast();
  }
  /** Called by the shell when the route changes: a toast from the previous page does not follow. */
  function routeChanged() {
    if (toastState.carry) {
      toastState.carry = false;
      return;
    }
    hideToast();
  }

  // The session supplies the order and names. A saved ACME key can also be retained.
  const keyChoices = (keep2048 = false) => [
    ...(V.app?.session?.leafKeys || []),
    ...(keep2048 ? [{ value: 'rsa-2048', label: 'RSA 2048' }] : []),
  ];
  /** The name of a key type, as the forms offer it. */
  const keyName = (key) => keyChoices(true).find((o) => o.value === key)?.label || key;
  function templateKeyHint(report) {
    const source = report.readAt ? 'The directory report from ' + dateTime(report.readAt) : 'The directory report';
    const advice = report.keyPolicies.length ? ' suggests ' + report.keyPolicies.map(keyName).join(', ') : ' shows no matching key type';
    return source + advice + '. Read the directory again if the template changed. The CA checks the request.';
  }
  function keyField({ allowed, keep2048, preferred, draft, refusals = {}, keyHint, hint = '' } = {}) {
    const options = keyChoices(keep2048).filter((o) => !allowed || allowed.includes(o.value))
      .map((o) => {
        if (refusals[o.value]) return { ...o, disabled: true };
        return keyHint && !keyHint.keyPolicies.includes(o.value) ? { ...o, label: o.label + ' (check template)' } : o;
      });
    const reasons = [...new Set(options.map((o) => refusals[o.value]).filter(Boolean))];
    if (keyHint && options.some((o) => !o.disabled && !keyHint.keyPolicies.includes(o.value))) reasons.push(templateKeyHint(keyHint));
    const first = options.find((o) => !o.disabled && o.value === preferred) || options.find((o) => !o.disabled);
    return { name: 'keyPolicy', label: 'Key', type: 'select', required: true, noPlaceholder: true,
      options, value: first?.value || '', derivedValue: !!refusals[draft],
      hint: reasons.join(' ') || hint, validate: (key) => refusals[key] || '' };
  }
  /** The attributes of a distinguished name, as [[type, value, joined to the next one], ...], or null when the text cannot be read with certainty. */
  function nameParts(text) {
    const part = /\s*([a-z][a-z\d-]*|(?:oid\.)?\d+(?:\.\d+)+)\s*=(?:\s*"((?:[^"\\]|""|\\.)*)"\s*|((?:[^"\\,+;]|\\[ "#+,;<=>\\])*))([,+;]|$)/iy;
    const parts = [];
    for (;;) {
      const [, type, quoted, plain, more] = part.exec(text) || [];
      if (!type) return null;
      parts.push([type.toLowerCase(), quoted === undefined ? plain.trim().replace(/\\(.)/g, '$1') : quoted.replace(/""/g, '"').replace(/\\(.)/g, '$1'), more === '+']);
      if (!more) return parts;
    }
  }
  /** Equal for two spellings of one name: from the CN to the country or the other way round, and what "+" joins in any order. */
  function sameName(parts) {
    const steps = [[]];
    for (const [type, value, joined] of parts) {
      steps.at(-1).push(JSON.stringify([type, value]));
      if (!joined) steps.push([]);
    }
    const said = steps.slice(0, -1).map((step) => step.sort().join('+'));
    return [said.join(), said.toReversed().join()].sort()[0];
  }
  /** An issuer: { text, name, same, owner, unit }, `same` as above. A text without one clear CN or O is its own name. */
  function readIssuer(text) {
    const parts = nameParts(text), all = (type) => (parts || []).filter(([t]) => t === type).map(([, value]) => value);
    const cn = all('cn'), o = all('o'), clear = [cn, o].every((list) => list.length < 2 && list.every((v) => v && !v.startsWith('#')));
    if (!clear || !(cn.length + o.length)) return { text, name: text, same: text, owner: '', unit: '' };
    const [name = ''] = cn, [owner = ''] = o;
    const said = !owner || name.toLowerCase().includes(owner.split(/[\s,]/)[0].toLowerCase());
    return { text, name: name && !said ? `${owner} ${name}` : name || owner, same: sameName(parts), owner, unit: all('ou').join(', ') };
  }
  /** "Let's Encrypt YR1" for "CN=YR1,O=Let's Encrypt,C=US". A name that already says whose it is stands alone, and any other text stays as it is. */
  const issuerName = (text) => readIssuer(text || '').name;
  /**
   * How a list shows its issuers. `texts` are all of them. Different issuers with the same short name get their organization,
   * their unit or else the full text. Returns a function (text, none) for one cell; the full text is its tooltip.
   */
  function issuers(texts) {
    const read = [...new Set(texts)].filter(Boolean).map(readIssuer), labels = new Map();
    const distinct = (list, words) => new Set(list.map(words)).size === new Set(list.map((x) => x.same)).size;
    const behind = (...more) => (x) => { const said = more.map((m) => x[m]).filter(Boolean).join(', '); return said ? `${x.name} (${said})` : x.name; };
    for (const group of Map.groupBy(read, (x) => x.name).values()) {
      const words = [behind(), behind('owner'), behind('unit'), behind('owner', 'unit')].find((w) => distinct(group, w)) || ((x) => x.text);
      for (const x of group) labels.set(x.text, words(x));
    }
    // A name can look like another one with its organization behind it, and also like the full text of another one.
    const alike = () => [...Map.groupBy(read, (x) => labels.get(x.text)).values()].filter((group) => !distinct(group, (x) => labels.get(x.text))).flat();
    for (let left = alike(); left.length; left = alike()) for (const x of left) labels.set(x.text, x.text);
    return (text, none = 'Unknown') => html`<span class="break" title="${text}">${labels.get(text) || issuerName(text) || none}</span>`;
  }
  /** One issuer that stands alone. */
  const issuer = (text, none) => issuers([])(text, none);

  /** How long an enrollment grant lasts: the same field and words for SCEP, EST and ACME. */
  const MOST_GRANT_DAYS = 36500;
  const grantEnds = (days) => date(new Date(clock.now() + days * 864e5).toISOString());
  const grantDuration = {
    field: (alert = 'VERNIMP raises an alert before that.') => ({ name: 'grantDays', label: 'Duration (days)', type: 'number', required: true, min: 1, max: MOST_GRANT_DAYS, value: 90,
      hintFor: (days) => Number.isInteger(days) && days >= 1 && days <= MOST_GRANT_DAYS
        ? `If you approve it now, it ends on ${grantEnds(days)}. ${alert} You can choose up to ${MOST_GRANT_DAYS} days.`
        : `Choose 1 to ${MOST_GRANT_DAYS} days.` }),
    words: (days) => `${days} ${days === 1 ? 'day' : 'days'}, until ${grantEnds(days)}`,
  };

  V.ui = {
    grantDuration, keyName, keyChoices, keyField, templateKeyHint, issuerName, issuer, issuers,
    $, html, put, escape, Markup, nextId, clock, day, span, calendarDays, inDays, durationWords, date, dateTime, localTimes, utcText, when, ago, agoText, chip, label, shape, state, environment, rememberFocus,
    ENVIRONMENTS, CERTIFICATE_STATES, shownState, certificateState, certificateStatus, pausedNearExpiry, certificateSchedule,
    expiryState, expiryInner, expiry, fingerprint, shortFp, sameLeaf, namedVersion, leafIdentity, title, tabs, empty, facts, panel, table, tableRows, fit, slug,
    may, drawFor, inTenant, tenantName, settingOpen, hrefOpen, settingLink, tenantDirectoryReadOnly, canManageTenants, canConvertTenants, role, roleReason, accessWords, roleNames: ROLE_NAMES, button, linkButton, rowMenu, rowMore, rowActions, rowMenuOpen, openModal, closeModal, openEditor, setEditorAside, activeEditor, stillOpen, requestModalClose, clearEditorDraft, focusEditor, toast, hideToast, routeChanged,
  };
})();
