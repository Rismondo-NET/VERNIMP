// Confirm a sensitive change using the session's recent confirmation when the server allows it.
// A fresh confirmation uses the local or LDAP password, or opens Microsoft sign-in.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, openModal, closeModal, $ } = V.ui;
  const { api } = V;

  const POLL_MS = 1500;
  const GIVE_UP_MS = 11 * 60 * 1000; // the server keeps a sign-in under way for ten minutes
  const RETURN_MS = 30000;
  const SENT_ONCE = 'It is sent once, never stored, and never shown.';

  /** Whether the person at this session signs in with Microsoft. */
  const microsoft = () => V.app?.session?.user?.source === 'entra';
  const passwordName = () => V.app?.session?.user?.source === 'ldap' ? 'Your LDAP password' : 'Your password';

  /** Password entry for local and LDAP users. */
  const passwordFields = (label = `${passwordName()}, to confirm`) =>
    microsoft() ? [] : [{ name: 'ownPassword', label, type: 'secret', required: true, hint: SENT_ONCE }];

  /** What a Microsoft user is told before pressing the button. */
  const note = () =>
    microsoft() ? html`<p class="hint confirm-note">Pressing the button opens a Microsoft window: you sign in again there, for exactly this.</p>` : '';

  const rule = (session, action) => session?.confirmationRules?.[action] || {};
  function recent(session, action) {
    const proof = session?.recentConfirmation;
    if (session?.user?.source === 'ldap' || proof?.method === 'ldap') return null;
    const now = V.ui.clock.now();
    return !rule(session, action).fresh && proof && Date.parse(proof.confirmedAt) <= now && now < Date.parse(proof.expiresAt) ? proof : null;
  }
  function recentNote(proof) {
    const method = proof.method === 'password' ? 'your password' : 'your directory sign-in';
    const minutes = Math.floor((V.ui.clock.now() - Date.parse(proof.confirmedAt)) / 60000);
    const when = minutes <= 0 ? 'just now' : `${minutes} minute${minutes === 1 ? '' : 's'} ago`;
    return html`<p class="hint confirm-note">Confirmed with ${method} ${when}. You can reuse this confirmation for eligible approvals for 10 minutes from that time.</p>`;
  }

  const orderNote = () => html`<p class="hint confirm-note">You chose to confirm with this sign-in. Review the change before continuing.</p>`;

  const wait = (ms) => new Promise((done) => setTimeout(done, ms));

  function sendWindow(win, url) {
    try {
      if (!win || win.closed || win.location.href !== 'about:blank') return false;
      win.opener = null; // the page over there gets no handle on the console
      win.location.replace(url);
      return true;
    } catch {
      return false; // the link in the waiting message still works
    }
  }

  function closeWindow(win, { returning = false } = {}) {
    const until = Date.now() + RETURN_MS;
    const close = () => {
      try {
        if (!win || win.closed) return;
        if (win.origin === location.origin) {
          win.close();
          return;
        }
      } catch {
        // The server can finish before the browser leaves the directory origin.
      }
      if (returning && Date.now() < until) setTimeout(close, 250);
    };
    close();
  }

  /**
   * Sends the person to Microsoft in a window of its own and waits for the outcome. start() asks the
   * server where to go; the wait is shown in host and ends when it leaves the page. Resolves with the
   * confirmed flow, or V.forms.CANCELLED when the person stopped waiting. A refusal is thrown with what
   * Microsoft or the server said, followed by `unchanged`. Call it straight from the click: a window
   * opened after something was awaited may be blocked.
   */
  async function atMicrosoft(start, host, unchanged = 'Nothing was changed.') {
    const CANCELLED = V.forms.CANCELLED;
    const win = window.open('', '_blank', 'popup,width=520,height=720');
    let departure;
    try {
      departure = await start();
    } catch (error) {
      closeWindow(win);
      throw error;
    }
    const id = departure.reauthId || departure.flowId;
    const sent = sendWindow(win, departure.url);
    const box = document.createElement('div');
    box.className = 'notice sign-in-wait';
    box.setAttribute('role', 'status');
    put(box, html`<p><strong>Sign in at Microsoft to confirm.</strong> ${sent ? 'A window has opened for it.' : 'Your browser did not open a window.'} This page waits and carries on by itself.</p>
      <p class="actions"><a class="button" href="${departure.url}" target="_blank" rel="noopener">${sent ? 'Open the sign-in page again' : 'Open the sign-in page'}</a>
        <button type="button" data-stop>Stop waiting</button></p>`);
    host.append(box);
    let stopped = false;
    box.querySelector('[data-stop]').addEventListener('click', () => (stopped = true));
    box.scrollIntoView({ block: 'nearest' });
    const began = Date.now();
    let returning = false;
    try {
      for (;;) {
        await wait(POLL_MS);
        if (stopped || !box.isConnected) return CANCELLED;
        const late = Date.now() - began > GIVE_UP_MS;
        let flow;
        try {
          flow = await api.call('signInFlow', { params: { id } });
        } catch (error) {
          if (error.unreachable && !late) continue;
          throw error;
        }
        if (stopped || !box.isConnected) return CANCELLED;
        returning = flow.status !== 'pending';
        if (flow.status === 'confirmed') return flow;
        if (flow.status === 'pending' && !late) continue;
        throw new api.ApiError(`${flow.problem?.message || 'The sign-in at Microsoft was not completed.'} ${unchanged}`.trim(), { status: 400 });
      }
    } finally {
      box.remove();
      closeWindow(win, { returning });
    }
  }

  /**
   * The proof a guarded change is sent with: the password typed into values, or a fresh sign-in for
   * exactly body. route is the call that starts that sign-in.
   */
  async function proof({ values = {}, route = 'reauthAdministration', params, body, host }) {
    if (!microsoft()) return { ownPassword: values.ownPassword };
    const flow = await atMicrosoft(() => api.call(route, { params, body }), host);
    return flow === V.forms.CANCELLED ? flow : { reauthId: flow.id };
  }

  /**
   * A dialog that names one change of who may do what and asks the person to confirm it.
   * @param {object} spec heading, body (markup or a promise of it), confirm (button), danger,
   *   change (what is confirmed), route (the call that starts the sign-in for it, as in proof),
   *   send(proof) -> Promise, done(result)
   */
  async function dialog(spec) {
    const root = openModal(html`<h2 id="modal-title">${spec.heading}</h2><p class="muted" role="status">Reading what this would change…</p>`);
    const opening = root.firstElementChild;
    const isOpen = () => root.closest('dialog').open && root.firstElementChild === opening;
    let body;
    let cached;
    let useLogin = false;
    try {
      if (spec.policyAction || spec.allowOrderInstall) {
        const [markup, session] = await Promise.all([spec.body, api.call('session')]);
        body = markup;
        if (spec.policyAction) cached = recent(session, spec.policyAction);
        useLogin = spec.allowOrderInstall && session?.user?.source === 'local' && session.orderInstallConfirm === true;
      } else body = await spec.body;
    } catch (error) {
      if (!isOpen()) return;
      put(root, html`<h2 id="modal-title">${spec.heading}</h2><p class="error-text" role="alert">${V.forms.explain(error, { write: false })}</p>
        <div class="dialog-footer"><button type="button" id="action-cancel">Close</button></div>`);
      $('#action-cancel', root).onclick = closeModal;
      return;
    }
    if (!isOpen()) return;
    put(root, html`<h2 id="modal-title">${spec.heading}</h2>${body}${useLogin ? orderNote() : cached ? recentNote(cached) : note()}<div id="confirm-host"></div>`);
    const host = $('#confirm-host', root);
    V.forms.mount(host, {
      id: 'confirm-form',
      submit: spec.confirm,
      clearAfterAttempt: ['ownPassword'],
      fields: cached || useLogin ? [] : passwordFields(spec.passwordLabel).map(field =>
        spec.confirmSignIn ? { ...field, currentPassword: true, hint: 'Use the password you sign in with. VERNIMP checks it once and clears the field.' } : field),
      async onSubmit(values) {
        if (useLogin) return spec.send({ confirmWithSession: true });
        if (cached && V.ui.clock.now() >= Date.parse(cached.expiresAt)) throw new api.ApiError('Your recent confirmation expired. Reopen this dialog to confirm again.');
        const confirmed = cached ? {} : await proof({ values, route: spec.route, params: spec.params, body: spec.change, host });
        if (confirmed === V.forms.CANCELLED) return confirmed;
        return spec.send(confirmed);
      },
      onSuccess(result) {
        closeModal();
        spec.done(result);
      },
    });
    const submit = $('#confirm-form .form-actions button', host);
    if (spec.danger) submit.className = 'danger';
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.textContent = 'Cancel';
    cancel.onclick = closeModal;
    $('#confirm-form .form-actions', host).append(cancel);
    ($('input', host) || submit).focus();
  }

  V.confirm = { microsoft, passwordName, passwordFields, note, rule, recent, recentNote, orderNote, atMicrosoft, proof, dialog, sendWindow, closeWindow };
})();
