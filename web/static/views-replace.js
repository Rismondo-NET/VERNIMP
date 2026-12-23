// "Replace a leaked key…" on a certificate: replace the certificate first, then revoke every version that used the key.
// The report is a mark on the versions, kept by the server until they are revoked or expired. The steps are read from
// the certificate each time, for everybody who opens it. ?leaked keeps the finished steps on the page until they are closed.
(function () {
  'use strict';
  const V = window.Vernimp;
  const { html, button, linkButton, panel, $, may, openModal, toast } = V.ui;
  const { api } = V;
  const { model } = V;
  const page = (c) => `#certificates/${encodeURIComponent(c.id)}`;

  const isRevoked = (c, v) => !!(v.acmeRevocation || v.adcsDevice?.revoked || c.revocations?.some((r) => r.versionId === v.id));
  const expired = (v) => Date.parse(v.notAfter) <= V.ui.clock.now();
  const usable = (c, v) => !isRevoked(c, v) && !expired(v);
  /** The versions with the private key of v. Without a key fingerprint, v alone. */
  const sameKey = (c, v) => c.versions.filter((x) => x.id === v.id || (!!v.keyFingerprint && x.keyFingerprint === v.keyFingerprint));
  const offered = (c) => may('manage') && !c.source && !c.archived && c.renewalSource !== 'manual' && c.versions.some((v) => usable(c, v) && !v.keyLeaked);

  /** What replaces the versions with a leaked key, what is still open, and which of them can be revoked. Null without a report. */
  function progress(c) {
    const old = (c.versions || []).filter((v) => v.keyLeaked);
    if (!old.length) return null;
    const newest = c.versions.find((x) => x.number === c.currentVersion);
    const replacement = newest && !newest.keyLeaked && usable(c, newest) ? newest : null;
    // A binding that never received anything cannot use the old key.
    const used = c.archived ? [] : (c.rows || []).filter(({ binding: b }) => b.deployment || model.bindingDelivery(b));
    const moved = ({ binding: b }) => {
      const d = model.bindingDelivery(b);
      return !!replacement && !b.revokedInUse?.length && d?.state === 'succeeded' && d.versionNumber === replacement.number &&
        (model.bindingVerified(b) || model.noLiveCheck(b) || !b.endpoints?.length);
    };
    const open = used.filter((row) => !moved(row));
    // An unconfirmed revocation is not sent twice. The CA has to settle it.
    const unconfirmed = old.filter((x) => x.acmeRevocation && x.acmeRevocation.state !== 'revoked' && !expired(x));
    const left = old.filter((x) => usable(c, x));
    return { old, replacement, used, open, unconfirmed, left, done: !left.length && !unconfirmed.length,
      unseen: used.filter((row) => !model.bindingVerified(row.binding)), replaced: c.archived || !!replacement && !open.length };
  }

  function revokeControl(c, v, primary) {
    const own = model.versionIssuer(c, v);
    if (!own && !v.ownedAcme) return html`<p>VERNIMP cannot revoke at ${v.caProfile || c.caProfile}. Revoke version ${v.number} there, serial <code class="break">${v.serial}</code>, then remove the mark.</p>`;
    return button(`Revoke version ${v.number}…`, { action: 'revoke-leaked', data: { id: v.id }, tone: primary ? 'primary' : '' });
  }

  /** The bindings that are still open, and what they serve in the meantime. */
  function openNote(p) {
    const back = p.open.filter(({ binding: b }) => b.redelivery?.restored && p.old.some((v) => v.number === b.redelivery.servedVersion)).length;
    return html`Still to do: ${p.open.map(({ consumer, binding }, i) => html`${i > 0 && ', '}<a href="${V.certificateActions.bindingHref(consumer, binding)}">${consumer.name} · ${V.certificateActions.bindingIdentity(binding).title}</a>`)}.
      ${back > 0 && 'The delivery was rolled back to the version with the leaked key, so that the service keeps running.'}`;
  }

  /** What the panel shows, or null without one. leads says that the next step of the page is in it. */
  function steps(c, closing) {
    const p = progress(c);
    if (!p || p.done && !closing) return null;
    const ordering = !p.replacement && ['queued', 'running'].includes(c.issueJob?.state);
    const stopped = !p.replacement && model.isParked(c.issueJob);
    const reissue = !c.archived && !c.requesterKey && !p.replacement && !ordering && !stopped;
    const revoke = p.replaced && p.left.some((v) => model.versionIssuer(c, v) || v.ownedAcme);
    return { ...p, ordering, stopped, finished: p.done && (p.replaced || !!c.requesterKey), leads: !!c.requesterKey && !p.done || may('manage') && (reissue || revoke) };
  }

  function leakedPanel(c, closing) {
    const p = steps(c, closing);
    if (!p) return '';
    const { ordering, stopped } = p;
    const manage = may('manage');
    const allowed = c.actions?.forceRenew;
    const list = (versions) => versions.map((v) => v.number).sort((a, b) => a - b).join(', ');
    const plural = p.old.length > 1 ? 's' : '';
    const seen = p.used.length - p.unseen.length;
    // The requester holds the key: a new version of this certificate would have the same one.
    const own = !c.archived && !c.requesterKey;
    const rows = [
      !c.archived && c.requesterKey && !p.finished && { label: 'Get a certificate with a new private key', state: 'next',
        note: 'The requester holds the private key. They create a new key, send a new request and install the new certificate.' },
      own && { label: 'Renew with a new private key', state: p.replacement ? 'done' : 'next',
        note: p.replacement ? `Version ${p.replacement.number} has a different key.`
          : ordering ? 'The order is in progress. This page updates by itself.'
          : stopped ? 'The latest order stopped. See Latest order below.' : 'The new version gets a new private key.',
        act: manage && !p.replacement && !ordering && !stopped && button('Renew now…', { action: 'reissue-deliver', data: { id: c.id }, tone: 'primary', allowed: !!allowed?.allowed, reason: allowed?.reason }) },
      own && { label: 'Deliver and check the new version', state: !p.replacement ? 'todo' : p.open.length ? 'next' : 'done',
        note: !p.used.length ? 'No service has received this certificate from VERNIMP.'
          : !p.replacement ? 'Starts after the order.'
          : p.open.length ? openNote(p)
          : `${p.used.length === 1 ? 'The binding uses' : `All ${p.used.length} bindings use`} version ${p.replacement.number}${seen === p.used.length ? ', seen live' : ''}.` },
      { label: `Revoke version${plural} ${list(p.old)}`, state: p.done ? 'done' : p.replaced ? 'next' : 'todo',
        note: p.done ? 'No version with the leaked key is valid any more.'
          : !p.left.length ? `The CA did not confirm the revocation of version ${list(p.unconfirmed)}. Contact the CA to complete it.`
          : !p.replaced ? 'Services that still use the old version can fail as soon as it is revoked.'
          : p.unseen.length ? `${p.unseen.length} of ${p.used.length} ${p.used.length === 1 ? 'binding has' : 'bindings have'} no live check. Make sure there that the new version is used.` : '',
        act: manage && p.left.length > 0 && html`${p.left.map((v, i) => revokeControl(c, v, p.replaced && i === 0))}` },
    ].filter(Boolean);
    const { at, by } = p.old[0].keyLeaked;
    return panel(p.finished ? c.requesterKey ? 'Leaked key no longer valid' : 'Leaked key replaced' : 'Replace the leaked key', html`<p class="muted">Reported ${by && html`by <span class="break">${by}</span> `}on ${V.ui.when(at)}. Version${plural} ${list(p.old)} ${plural ? 'are' : 'is'} not delivered again.</p>
      <ol class="overview-setup">${rows.map((s, i) => html`<li class="setup-step is-${s.state}" ${s.state === 'next' && html`aria-current="step"`}>
        <span class="setup-mark" aria-hidden="true">${s.state === 'done' ? '✓' : i + 1}</span>
        <div class="setup-copy"><strong>${s.label}</strong> <span class="setup-state">${s.state === 'done' ? 'Done' : s.state === 'next' ? 'Next' : 'To do'}</span>
          ${s.note && html`<p class="muted">${s.note}</p>`}</div>
        ${s.act && html`<div class="row-actions">${s.act}</div>`}</li>`)}</ol>
      ${p.finished && html`<p>Copies of the old key outside VERNIMP are not removed. Check other systems where somebody installed it by hand.</p>`}`,
    { id: 'leaked-key', actions: p.done ? linkButton('Close', page(c)) : manage && button('Remove leaked mark…', { action: 'key-not-leaked', data: { id: c.id }, tone: 'link' }) });
  }

  V.actions.register('key-not-leaked', (el) => {
    const c = V.current.data;
    const p = c?.id === el.dataset.id && may('manage') && progress(c);
    if (!p) return;
    const root = openModal(html`<h2 id="modal-title" tabindex="-1">Remove the leaked mark</h2>
      <p class="break">${c.name}</p>
      <p>Do this if the key did not leak, or if you revoked version ${p.old.map((v) => v.number).sort((a, b) => a - b).join(', ')} at the CA yourself. The alert closes, and the version can be delivered again while it is valid.</p>
      ${c.requesterKey && !c.paused && html`<p>Automatic renewal also starts again and uses the same key. If the key did leak, pause the renewal first.</p>`}
      <p class="form-error" id="leaked-error" role="alert"></p>
      <div class="dialog-footer"><button type="button" data-action="cancel-editor">Cancel</button>
        <button type="button" class="primary" data-withdraw>Remove mark</button></div>`);
    $('[data-withdraw]', root).onclick = (event) => send(root, event.currentTarget, 'withdrawLeakedKey', { id: c.id }, () => {
      V.ui.requestModalClose();
      toast('Leaked mark removed.', { tone: 'success' });
      history.replaceState(null, '', page(c));
      return V.app.redraw();
    });
  });

  /** Sends one change from a dialog. A refusal is told in the dialog, which stays open. */
  async function send(root, control, endpoint, params, then) {
    const buttons = [...root.querySelectorAll('button')];
    buttons.forEach((b) => (b.disabled = true));
    try {
      await api.call(endpoint, { params });
    } catch (error) {
      buttons.forEach((b) => (b.disabled = false));
      $('#leaked-error', root).textContent = V.forms.explain(error);
      control.focus();
      return;
    }
    await then();
  }

  function revokeLeaked(c, id) {
    const v = c.versions.find((x) => x.id === id);
    if (!v || !may('manage') || !usable(c, v)) return;
    return model.versionIssuer(c, v) ? V.issuingCA.revokeVersion(c, v, 1) : V.certificateActions.revokeACMEVersion(c, v, 1);
  }
  V.actions.register('revoke-leaked', (el) => revokeLeaked(V.current.data, el.dataset.id));

  V.actions.register('key-leaked', (el) => {
    const c = V.current.data;
    if (!c || c.id !== el.dataset.id || !offered(c)) return;
    el.focus({ preventScroll: true });
    // One choice for each key, named by its newest usable version.
    const keys = [];
    for (const v of [...c.versions].sort((a, b) => b.number - a.number))
      if (usable(c, v) && !v.keyLeaked && !keys.some((k) => sameKey(c, k).includes(v))) keys.push(v);
    const root = openModal(html`<h2 id="modal-title" tabindex="-1">Replace a leaked key</h2>
      <p class="break">${c.name}</p>
      ${keys.length > 1 ? html`<div class="field"><label for="leaked-version">Version whose key leaked</label>
        <select id="leaked-version">${keys.map((v) => html`<option value="${v.number}">${sameKey(c, v).map((x) => x.number).sort((a, b) => a - b).join(', ')} · expires ${V.ui.date(v.notAfter)}</option>`)}</select></div>`
        : html`<p>Version ${sameKey(c, keys[0]).map((x) => x.number).sort((a, b) => a - b).join(', ')}</p><input type="hidden" id="leaked-version" value="${keys[0].number}" />`}
      ${c.requesterKey ? html`<p>The requester holds this private key, so a new version would have the same one. They have to create a new key and send a new request.</p>
      <p><strong>Mark as leaked</strong> keeps services working until the new certificate is installed. Then you revoke the old one.</p>`
        : html`<p><strong>Replace first</strong> orders a new version with a new private key, delivers it and checks it. Then you revoke the old one. Services keep working.</p>`}
      <p><strong>Revoke now</strong> withdraws the old version at once. Services that use it can fail until they have a new ${c.requesterKey ? 'certificate' : 'version'}.</p>
      <p>Both keep the version from being delivered again. An alert stays open until it is revoked or expired.</p>
      <p class="form-error" id="leaked-error" role="alert"></p>
      <div class="dialog-footer">
        <button type="button" data-action="cancel-editor">Cancel</button>
        <button type="button" data-leaked="revoke">Revoke now…</button>
        <button type="button" class="primary" data-leaked="replace">${c.requesterKey ? 'Mark as leaked' : 'Replace first'}</button></div>`);
    root.querySelectorAll('[data-leaked]').forEach((choice) => {
      choice.onclick = () => {
        const v = c.versions.find((x) => x.number === Number($('#leaked-version', root).value));
        return send(root, choice, 'reportLeakedKey', { id: c.id, versionId: v.id }, () => follow(choice.dataset.leaked));
      };
    });
    async function follow(chosen) {
      const closed = new Promise((resolve) => $('#modal').addEventListener('close', resolve, { once: true }));
      V.ui.requestModalClose();
      await closed;
      history.replaceState(null, '', page(c) + '?leaked=1');
      await V.app.redraw();
      const fresh = V.current.data;
      if (fresh?.id !== c.id) return;
      const p = progress(fresh);
      if (chosen === 'revoke') {
        const v = p?.left.find((x) => model.versionIssuer(fresh, x) || x.ownedAcme);
        return v ? revokeLeaked(fresh, v.id) : toast(`VERNIMP cannot revoke at ${fresh.caProfile}. Revoke the version there.`, { tone: 'error' });
      }
      if (p && !p.replacement && fresh.actions.forceRenew?.allowed && !['queued', 'running'].includes(fresh.issueJob?.state)) return V.certificateActions.reissueAndDeliver(fresh);
    }
  });

  V.leakedKey = { panel: leakedPanel, progress, isRevoked, steps,
    button: (c) => offered(c) && button('Replace a leaked key…', { action: 'key-leaked', data: { id: c.id } }) };
})();
