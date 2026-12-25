// Discard a VERNIMP CA that was never active, or the prepared renewal of an active one. The server says first what goes.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, button, may, openModal, closeModal, toast, hideToast, $ } = V.ui;

  /** Nothing for a CA without a draft, and nothing for a person who may not create one. */
  const discardButton = (ca) => !!ca.draft && may('manage') && !V.api.isSample()
    && button(ca.draft === 'renewal' ? 'Discard renewal…' : 'Discard…', { action: 'discard-ca-draft', data: { id: ca.id } });

  /** Where the thing is changed that still needs the draft: [label, href]. */
  const wayOut = ({ need, objectId }) => {
    const id = encodeURIComponent(objectId || '');
    return {
      certificates: ['Open the certificate', `#certificates/${id}`],
      archived: ['Open the certificate', `#certificates/${id}`],
      acme: ['Open the ACME profile', `#settings/acme/${id}`],
      scep: ['Open SCEP and EST', '#settings/scep'],
      team: ['Open teams', '#settings/teams'],
      setup: ['Open the setup', `#secure/${id}`],
      approval: ['Open approvals', '#approvals'],
      work: objectId && ['Open the job', `#jobs/${id}`],
    }[need];
  };

  function blocked(found) {
    const way = wayOut(found);
    const root = openModal(html`<h2 id="modal-title" tabindex="-1" class="break">${found.draft === 'renewal' ? `The renewal of ${found.name}` : found.name} can’t be discarded now</h2>
      <p class="break">${found.reason}</p>
      <div class="dialog-footer"><button type="button" id="discard-close">Close</button>
        ${way && html`<a class="button primary" id="discard-way-out" href="${way[1]}">${way[0]}</a>`}</div>`);
    $('#discard-close', root).onclick = closeModal;
    $('#discard-way-out', root)?.focus();
  }

  function consequences(found) {
    const renewal = found.draft === 'renewal';
    const sub = found.kind === 'subordinate';
    const what = renewal ? 'this renewal' : 'this draft';
    const goes = !found.deletesKey ? `The ${renewal ? 'prepared renewal' : 'draft'} is deleted for good.`
      : renewal ? 'The prepared renewal and its new signing key are deleted for good.' : 'The draft and its signing key are deleted for good.';
    const notice = found.restored && sub
      ? `This server was restored from a backup, or an update was undone. VERNIMP cannot know whether ${what} was activated before that, or whether a parent CA has signed its request. If either happened, or if you are unsure, keep it. Certificates from it may be in use${found.deletesKey ? ', and its key is needed to revoke them' : ''}.`
      : found.restored
        ? `This server was restored from a backup, or an update was undone. VERNIMP cannot know whether ${what} was activated before that. If it was, or if you are unsure, keep it. Certificates from it may be in use${found.deletesKey ? ', and its key is needed to revoke them' : ''}.`
        : sub
          ? `VERNIMP cannot know whether a parent CA has already signed this request. If it has, or if you are unsure, keep ${what}.`
          : '';
    return html`<p>${goes}${renewal && ' The active CA stays as it is.'}${found.templates > 0 && (found.templates === 1 ? ' Its certificate template goes too.' : ` Its ${found.templates} certificate templates go too.`)}</p>
      ${sub && html`<p>If a parent CA signs this request later, the certificate ${found.deletesKey ? 'can’t be used, because its key is gone' : 'only fits another renewal that keeps the current key'}.</p>`}
      ${!found.restored && found.backups && html`<p>A backup that contains ${what} can bring it back. You can then discard it again.</p>`}
      ${notice && html`<p class="notice">${notice}</p>`}`;
  }

  function statement(found) {
    const sub = found.kind === 'subordinate';
    const what = found.draft === 'renewal' ? 'This renewal' : 'This draft';
    if (found.restored && sub) return `${what} was never activated and no parent CA has signed its request, not even before a restore.`;
    if (found.restored) return `${what} was never activated, not even before a restore.`;
    if (sub) return 'No parent CA has signed this request.';
    return false;
  }

  async function review(id) {
    const found = await V.api.call('issuingDraft', { params: { id } });
    if (!found.ready) return blocked(found);
    const renewal = found.draft === 'renewal';
    const list = () => {
      if (V.current?.name === 'settings-ca') V.app.reload();
      else location.hash = '#settings/ca';
    };
    const body = {
      review: found.review,
      ...(found.restored && { neverActivatedAcrossRestores: true }),
      ...(found.kind === 'subordinate' && { notSignedByParent: true }),
    };
    // Not awaited: the dialog stays open for as long as the person needs.
    V.pieces.confirmAction({
      heading: renewal ? `Discard the renewal of ${found.name}?` : `Discard the draft ${found.name}?`,
      body: consequences(found),
      acknowledge: statement(found),
      confirm: renewal ? 'Discard renewal' : 'Discard draft', tone: 'danger', noDefault: true, hasKey: false,
      request: () => ['discardIssuingDraft', { params: { id }, body }],
      recover: (error) => error.status === 409 ? { message: V.forms.explain(error), action: { label: 'Review again', run: () => start(id) } }
        : error.status === 404 && { message: 'This draft no longer exists.', action: { label: 'Show certificate authorities', run: () => { closeModal(); list(); } } },
      done: renewal ? `The renewal of ${found.name} is discarded.` : `The draft ${found.name} is discarded.`,
      after: () => renewal ? V.app.reload() : list(),
    });
  }
  /** Says that it still looks when the answer takes a moment. */
  const start = (id) => {
    let said = false;
    const slow = setTimeout(() => { said = true; toast('Checking draft…'); }, 400);
    const answered = () => { clearTimeout(slow); if (said) hideToast(); };
    return review(id).then(answered, (error) => { answered(); toast(V.forms.explain(error), { tone: 'error' }); });
  };

  V.actions.register('discard-ca-draft', async (element) => {
    element.disabled = true;
    try {
      await start(element.dataset.id);
    } finally {
      element.disabled = false;
    }
  });

  V.caDiscard = { button: discardButton };
})();
