// Close an order that stopped. The server reads it back at the CA first; the dialog says what it found.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, button, openModal, closeModal, toast, $ } = V.ui;

  /** The button for a job, where the server says that something is left to close. */
  function control(job, access) {
    if (!job?.canClose) return '';
    const ended = ['cancelled', 'succeeded'].includes(job.state);
    return button(ended ? 'Remove DNS records…' : 'Close this order…', { action: 'close-order', data: { job: job.id }, allowed: access.allowed, reason: access.reason });
  }

  const records = (list) => list.length > 0 && html`<p>${list.length === 1 ? 'One DNS record of this order is still in place. VERNIMP removes it now:' : `${list.length} DNS records of this order are still in place. VERNIMP removes them now:`}</p>
    <ul class="plain">${list.map((r) => html`<li><code class="break">${r.name}</code> <span class="muted">${r.provider}</span></li>`)}</ul>`;

  const acknowledgements = {
    issued: 'I do not need this certificate.',
    unknown: 'I understand that the CA may have issued a certificate.',
  };

  /** What the dialog says about a reviewed order. */
  function review(found) {
    // The job said how it ended before, or its certificate is stored: only records are left to remove.
    const settled = ['collected', 'ended'].includes(found.outcome);
    const which = found.certificateName ? `the order for ${found.certificateName}` : 'this order';
    return {
      heading: settled && found.dnsRecords.length ? `Remove the DNS records of ${which}` : `Close ${which}`,
      body: html`<p>${found.message}</p>
        ${found.detail && html`<details class="destination"><summary>Details</summary><p class="muted break">${found.detail}</p></details>`}
        ${['issued', 'unknown'].includes(found.outcome) && html`<p>Such a certificate stays valid until it expires or is revoked at the CA. The job keeps this outcome.</p>`}
        ${!settled && html`<p>A closed order cannot be retried. A new one can be placed at any time.</p>`}
        ${records(found.dnsRecords)}
        ${!settled && found.renewal && html`<label class="check order-close-pause"><input type="checkbox" id="order-close-pause" /><span>Also pause automatic renewal
          <small>Otherwise VERNIMP places a new order when renewal is due.</small></span></label>`}`,
      acknowledge: acknowledgements[found.outcome],
      confirm: settled && found.dnsRecords.length ? 'Remove records' : 'Close order',
      settled,
    };
  }

  const closeOrder = async (element) => {
    const params = { id: element.dataset.job };
    const label = element.textContent;
    element.disabled = true;
    element.textContent = 'Asking the CA…';
    let found;
    try {
      found = await V.api.call('reviewOrderClosure', { params });
    } catch (error) {
      toast(V.forms.explain(error), { tone: 'error' });
      return V.app.reload();
    } finally {
      element.disabled = false;
      element.textContent = label;
    }
    if (!found.closable) {
      const root = openModal(html`<h2 id="modal-title" class="break">${found.certificateName ? `The order for ${found.certificateName}` : 'This order'} cannot be closed yet</h2><p>${found.message}</p>
        <div class="dialog-footer"><button type="button" id="order-close-done">Close</button></div>`);
      $('#order-close-done', root).onclick = closeModal;
      return;
    }
    const { settled, ...words } = review(found);
    return V.approvals.perform({
      ...words,
      tone: 'danger',
      readFirst: true,
      question: found.dnsRecords.length ? { action: 'retry', jobId: params.id } : undefined,
      request: (root) => ['closeOrder', { params, body: { outcome: found.outcome, pauseRenewal: !!$('#order-close-pause', root)?.checked } }],
      hasKey: false,
      // The order moved on since it was read: only a new look at it can be confirmed.
      recover: (error) => error.status === 409 && { message: V.forms.explain(error), action: { label: 'Review again', run: () => closeOrder(element) } },
      after: (result) => {
        const left = result?.dnsRecords?.length || 0;
        toast(left ? `${settled ? '' : 'Order closed. '}${left === 1 ? 'One DNS record could' : `${left} DNS records could`} not be removed yet. VERNIMP tries again.`
          : settled && found.dnsRecords.length ? 'DNS records removed.' : 'Order closed.', left ? { tone: 'error' } : undefined);
        return V.app.reload();
      },
    });
  };
  V.actions.register('close-order', closeOrder);

  V.orderClose = { control, review };
})();
