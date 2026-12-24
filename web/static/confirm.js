// Confirms a sensitive change. The sign-in or the last confirmation counts for as long as the
// server says. After that, and for the few actions that always ask, the person types the local or
// LDAP password or signs in at Microsoft.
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

  /** Why the last confirmation doesn't help, for the few actions that always ask. */
  const alwaysNote = () => html`<p class="hint confirm-note">VERNIMP always asks again for this.</p>`;

  const rule = (session, action) => session?.confirmationRules?.[action] || {};
  /** The sign-in or confirmation that covers this action now, or null when the person has to confirm it. */
  function recent(session, action) {
    const proof = session?.recentConfirmation;
    return !rule(session, action).fresh && proof && V.ui.clock.now() < Date.parse(proof.expiresAt) ? proof : null;
  }
  /** The same for a dialog that has not read the session. Without an answer the person is asked. */
  const covering = async (action) => recent(await api.call('session').catch(() => null), action);
  const clockTime = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' });
  /** One quiet line: when and how, and no more than was proved. */
  function recentNote(proof) {
    const at = V.ui.date(proof.confirmedAt) === V.ui.date(new Date(V.ui.clock.now()).toISOString())
      ? clockTime.format(new Date(proof.confirmedAt)) : V.ui.dateTime(proof.confirmedAt);
    const how = proof.method === 'directory' ? proof.signIn ? 'when you signed in at Microsoft' : 'at Microsoft'
      : proof.signIn ? 'when you signed in' : 'with your password';
    return html`<p class="hint confirm-note" data-confirmed>Confirmed ${at} ${how}.</p>`;
  }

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
  async function proof({ values = {}, route = 'reauthAdministration', params, body, host, unchanged }) {
    if (!microsoft()) return { ownPassword: values.ownPassword };
    const flow = await atMicrosoft(() => api.call(route, { params, body }), host, unchanged);
    return flow === V.forms.CANCELLED ? flow : { reauthId: flow.id };
  }

  // Some routes call the typed password by another name.
  const named = (proof, name) => {
    const { ownPassword, ...rest } = proof;
    return ownPassword === undefined || name === 'ownPassword' ? proof : { ...rest, [name]: ownPassword };
  };

  /** Asks for nothing but the proof, in the place of the form's buttons. The entries stay. Resolves with it, or CANCELLED. */
  function askAgain(at, message) {
    const box = document.createElement('div');
    box.className = 'notice confirm-again';
    const id = V.ui.nextId('confirm-again');
    put(box, html`<p id="${id}-text"><strong>Confirm once more.</strong> Your last confirmation has ended. Your entries stay as they are.</p>
      ${!microsoft() && html`<div class="field"><label for="${id}">${passwordName()}</label>
        <input id="${id}" type="password" autocomplete="current-password" spellcheck="false" autocapitalize="off" aria-describedby="${id}-text ${id}-error" aria-required="true" /></div>`}
      <p class="field-error" id="${id}-error" role="alert">${message}</p>
      <p class="actions"><button type="button" class="primary" data-again>${microsoft() ? 'Sign in at Microsoft' : 'Confirm and continue'}</button>
        <button type="button" data-stop>Cancel</button></p>`);
    const buttons = $('.form-actions, .dialog-footer, :scope > .actions', at.host);
    if (buttons) buttons.before(box);
    else at.host.append(box);
    // The buttons of the form wait, and the line about the earlier confirmation is no longer true.
    const covered = $('[data-confirmed]', at.host);
    if (covered) covered.hidden = true;
    if (buttons) buttons.hidden = true;
    const input = $('input', box);
    const go = $('[data-again]', box);
    box.scrollIntoView({ block: 'nearest' });
    (input || go).focus();
    return new Promise((done, fail) => {
      const end = (settle, value) => { box.remove(); if (buttons) buttons.hidden = false; settle(value); };
      $('[data-stop]', box).onclick = () => end(done, V.forms.CANCELLED);
      go.onclick = async () => {
        if (input && !input.value) {
          $('.field-error', box).textContent = 'Enter your password.';
          input.focus();
          return;
        }
        box.hidden = true; // the wait for Microsoft has its own message
        try {
          end(done, await proof({ ...at, values: { ownPassword: input?.value } }));
        } catch (error) { end(fail, error); }
      };
      box.addEventListener('keydown', (event) => {
        if (event.key !== 'Enter' || event.target !== input) return;
        event.preventDefault(); // not the form around it
        go.click();
      });
    });
  }

  /**
   * Sends a guarded change with the proof it needs. covered: the last confirmation counts, so nothing was
   * asked. When the server disagrees, because the time ran out meanwhile, only the proof is asked for and
   * the same change is sent again. Everything else is as in proof(). Call it straight from the click.
   */
  async function guarded({ covered, passwordAs = 'ownPassword', ...at }, send) {
    const CANCELLED = V.forms.CANCELLED;
    const first = covered ? {} : await proof(at);
    if (first === CANCELLED) return first;
    try {
      return await send(named(first, passwordAs));
    } catch (error) {
      if (error.code !== 'confirmation_needed') throw error;
    }
    for (let message = ''; ;) {
      const again = at.host.isConnected ? await askAgain(at, message) : CANCELLED;
      if (again === CANCELLED) return again;
      try {
        return await send(named(again, passwordAs));
      } catch (error) {
        if (microsoft() || error.status !== 403 || !/\bpassword is wrong\b/i.test(error.message || '')) throw error;
        message = `${V.forms.explain(error)} Type it again.`;
      }
    }
  }

  /**
   * A dialog that names one change of who may do what and asks the person to confirm it.
   * @param {object} spec heading, body (markup or a promise of it), confirm (button), danger,
   *   change (what is confirmed), action (its name, when change has none), route (the call that starts the sign-in for it, as in proof),
   *   send(proof) -> Promise, done(result), mainLast (Cancel stands before the button)
   */
  async function dialog(spec) {
    const root = openModal(html`<h2 id="modal-title">${spec.heading}</h2><p class="muted" role="status">Reading what this would change…</p>`);
    const opening = root.firstElementChild;
    const isOpen = () => root.closest('dialog').open && root.firstElementChild === opening;
    const action = spec.action || spec.change?.action;
    let body;
    let session;
    try {
      [body, session] = await Promise.all([spec.body, api.call('session')]);
    } catch (error) {
      if (!isOpen()) return;
      put(root, html`<h2 id="modal-title">${spec.heading}</h2><p class="error-text" role="alert">${V.forms.explain(error, { write: false })}</p>
        <div class="dialog-footer"><button type="button" id="action-cancel">Close</button></div>`);
      $('#action-cancel', root).onclick = closeModal;
      return;
    }
    if (!isOpen()) return;
    const cached = recent(session, action);
    put(root, html`<h2 id="modal-title">${spec.heading}</h2>${body}${cached ? recentNote(cached) : html`${rule(session, action).fresh && alwaysNote()}${note()}`}<div id="confirm-host"></div>`);
    const host = $('#confirm-host', root);
    V.forms.mount(host, {
      id: 'confirm-form',
      submit: spec.confirm,
      clearAfterAttempt: ['ownPassword'],
      fields: cached ? [] : passwordFields(spec.passwordLabel).map(field =>
        spec.confirmSignIn ? { ...field, currentPassword: true, hint: 'Use the password you sign in with. VERNIMP checks it once and clears the field.' } : field),
      onSubmit: (values) => guarded({ covered: !!cached, values, passwordAs: spec.passwordAs, route: spec.route, params: spec.params, body: spec.change, host }, spec.send),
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
    if (spec.mainLast) submit.before(cancel);
    else $('#confirm-form .form-actions', host).append(cancel);
    ($('input', host) || submit).focus();
  }

  V.confirm = { microsoft, passwordName, passwordFields, note, alwaysNote, rule, recent, covering, recentNote, atMicrosoft, proof, guarded, dialog, sendWindow, closeWindow };
})();
