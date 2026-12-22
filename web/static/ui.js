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
      $('#modal-title', element)?.append(` · Tenant: ${V.app.session.activeTenantId}`);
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
  const agoText = (iso) => `${span(clock.now() - Date.parse(iso))} ago`;
  const ago = (iso) => (iso ? html`<span data-ago="${iso}">${agoText(iso)}</span>` : 'never');

  // ---- shared parts ---------------------------------------------------------------------------
  const chip = (tone, text) => html`<span class="status-chip ${tone}">${text}</span>`;
  const ENVIRONMENTS = { lab: 'Lab', staging: 'Staging', production: 'Production' };
  const environment = (value) =>
    chip(value === 'production' ? 'warning' : value === 'staging' ? 'info' : 'neutral', ENVIRONMENTS[value] || value);

  const CERTIFICATE_STATES = {
    valid: ['success', 'Valid'],
    renewal_due: ['warning', 'Renewal due'],
    expired: ['error', 'Expired'],
    not_issued: ['neutral', 'Not issued'],
    paused: ['neutral', 'Paused'],
    client_renewed: ['info', 'Renewed by its client'],
    revoked: ['error', 'Revoked'],
  };
  function certificateState(c) {
    const [tone, label] = CERTIFICATE_STATES[c.state] || ['neutral', 'Status unavailable'];
    if (c.state === 'renewal_due' && c.manual && !c.manual.pending)
      return [tone, c.manual.renewalCSRCancelled ? 'CSR cancelled' : 'CSR due'];
    return [tone, c.state === 'renewal_due' && c.renewalSource === 'manual' ? 'Upload due' : label];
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
      ${!leaf && (cn || subject || names.length > 0) && html`<small>Names from the last host inspection</small>`}
    </div>${fingerprint(fp, none)}`;
  }

  const title = (heading, description, actions) =>
    html`<div class="page-title">
      <div>
        <h1>${heading}</h1>
        ${description && html`<p>${description}</p>`}
      </div>
      ${actions && html`<div class="actions page-title-actions">${actions}</div>`}
    </div>`;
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
  const panel = (heading, body, { count, actions, id, flush, tone } = {}) => {
    const headingId = id || 'panel-' + slug(heading);
    return html`<section class="panel ${flush ? 'panel-flush' : ''} ${tone ? 'panel-' + tone : ''}" aria-labelledby="${headingId}">
      <div class="panel-title">
        <h2 id="${headingId}">
          ${heading}${count !== undefined && html` <span class="panel-count">${count}</span>`}
        </h2>
        ${actions && html`<div class="actions">${actions}</div>`}
      </div>
      ${body}
    </section>`;
  };
  /**
   * A column that is only as wide as its content and keeps its first line on one line: dates, states,
   * environments, counts. The remaining width goes to the columns that carry names and text.
   */
  const fit = (label) => ({ label, fit: true });
  /**
   * A table whose rows become labelled blocks on narrow screens. A column is a label, or fit(label).
   * An unlabelled column holds row actions and always fits. { label, head, sort } gives a heading its own
   * content and says how the rows are ordered by it: tables.js builds sortable headings that way.
   */
  const table = (columns, rows, caption) => {
    const cols = columns.map((c) => (typeof c === 'object' && c ? c : { label: c, fit: c === '' }));
    return html`<div class="table-wrap">
      <table class="stack" role="table">
        <caption class="visually-hidden">
          ${caption}
        </caption>
        <thead role="rowgroup">
          <tr role="row">
            ${cols.map((c) => html`<th scope="col" role="columnheader" class="${c.fit ? 'fit' : ''}" ${c.sort && html`aria-sort="${c.sort}"`}>${c.head || c.label}</th>`)}
          </tr>
        </thead>
        <tbody role="rowgroup">
          ${rows.map(
            (cells) =>
              html`<tr role="row">
                ${cells.map((cell, i) => html`<td role="cell" class="${cols[i]?.fit ? 'fit' : ''}" data-label="${cols[i]?.label ?? ''}">${cell}</td>`)}
              </tr>`,
          )}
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
  const SERVER_SETTINGS = ['address', 'backup', 'signin'];
  const inTenant = () => !!V.app?.session?.activeTenantId;
  const settingOpen = (key) => !inTenant() || !SERVER_SETTINGS.includes(key);
  const hrefOpen = (href) => settingOpen(/^#settings\/([a-z]+)/.exec(href || '')?.[1]);
  /** A link to a settings page, or only its words where that page is not available. */
  const settingLink = (href, label, otherwise = label) => hrefOpen(href) ? html`<a href="${href}">${label}</a>` : otherwise;
  /** Whether the signed-in role may take an action level: read, deploy (operator) or manage (admin). */
  const may = (level) => (!tenantDirectoryReadOnly() || level === 'read') && RANK[role()] >= RANK[NEEDS[level]];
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

  /** Editors share the native dialog and keep the form in place while asking whether to discard. */
  function openEditor(heading, { description, wide, hash = location.hash, onClose, invoker = document.activeElement, owner = V.app?.session?.user?.id } = {}) {
    if (owner && parkedEditor?.owner === owner && parkedEditor.hash === hash && parkedEditor.heading === heading) {
      const body = openModal('', { wide });
      editor = parkedEditor;
      clearEditorDraft();
      Object.assign(editor, { onClose, invoker });
      body.append(editor.root);
      $('#modal').classList.add('editor-dialog');
      $('#close-modal').disabled = editor.busy;
      return editor.root;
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
    editor = { root, heading, hash, onClose, invoker, owner, dirty: false, busy: false };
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
    if (state.onClose) state.onClose(destination);
    else if (destination) location.hash = destination;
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
    const first = [...root.querySelectorAll('input, select, textarea')].find((item) => !item.disabled && item.getClientRects().length);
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

  V.ui = {
    $, html, put, escape, Markup, nextId, clock, day, span, durationWords, date, dateTime, utcText, when, ago, agoText, chip, environment, rememberFocus,
    ENVIRONMENTS, CERTIFICATE_STATES, certificateState, certificateStatus, pausedNearExpiry, certificateSchedule,
    expiryState, expiryInner, expiry, fingerprint, shortFp, sameLeaf, namedVersion, leafIdentity, title, empty, facts, panel, table, fit, slug,
    may, inTenant, settingOpen, hrefOpen, settingLink, tenantDirectoryReadOnly, canManageTenants, canConvertTenants, role, roleReason, accessWords, roleNames: ROLE_NAMES, button, linkButton, rowMenu, rowMenuOpen, openModal, closeModal, openEditor, activeEditor, requestModalClose, clearEditorDraft, focusEditor, toast, hideToast, routeChanged,
  };
})();
