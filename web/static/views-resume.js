// Deliveries that a rejected credential stopped, resumed together. Each one is
// retried on its own, with the checks and the approval rules of a single retry.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, $, put, button, toast } = ui;

  const plural = (n) => (n === 1 ? '1 delivery' : `${n} deliveries`);
  const dataOf = (connection, d) => ({ connection, consumer: d.consumerId, deployment: d.id, job: d.jobId, version: d.versionId });

  /** One delivery with what a retry would do now, and why it cannot be resumed with the others when it cannot. */
  async function review(connection, d, ahead = false) {
    try {
      const plan = await V.credentialRetry(dataOf(connection, d), { ahead });
      if (plan.problem) return { d, blocked: plan.problem };
      const need = await V.approvals.need({ action: 'retry', jobId: d.jobId });
      if (need.required !== 'none') return { d, plan, approval: true, blocked: 'This delivery needs an approval of its own.' };
      return { d, plan };
    } catch (error) {
      return { d, blocked: V.forms.explain(error, { write: false }) };
    }
  }

  const name = (d) => `${d.certificateName} to ${d.consumerName}`;
  const line = (connection, { d, plan, blocked, approval, result, continues }) => html`<li class="break">
    <strong>${name(d)}</strong> · Version ${d.versionNumber}
    ${result ? html`<small class="${continues ? '' : 'error-text'}">${result}</small>` : blocked ? html`<small>${blocked}</small>` : plan.destinations}
    ${approval && !result && html`<div class="actions">${button(html`Retry delivery…<span class="visually-hidden"> ${name(d)}</span>`,
      { action: 'retry-credential-delivery', data: dataOf(connection, d) })}</div>`}
  </li>`;

  /**
   * Retries the reviewed deliveries one after the other and writes into each what became of it. After a lost answer the
   * delivery is read back. An outcome that is still not known ends the run: nothing further starts on top of it.
   */
  async function resume(connection, items) {
    for (const item of items) {
      const params = { id: item.d.id };
      const { reviewedBindings } = item.plan;
      try {
        await api.call('retryDeployment', { params, body: { recoveryConnectionId: connection, ...(reviewedBindings && { reviewedBindings }) } });
        item.continues = true;
      } catch (error) {
        if (error.unreachable) {
          const now = await api.call('deployment', { params }).catch(() => null);
          // It continues when it runs, waits for its turn or is already done.
          item.continues = !now?.retired && ['pending', 'running', 'succeeded'].includes(now?.state);
          item.unknown = !item.continues;
        }
        if (!item.continues) item.result = item.unknown ? `No answer came for ${name(item.d)}. Open the delivery before trying again.` : V.forms.explain(error);
      }
      if (item.continues) item.result = 'Resumed.';
      if (item.unknown) return;
    }
  }

  // ---- the repair of a rejected credential: check it once, then let the shown deliveries continue --------------
  /** The deliveries that the credential of this connection holds up now, each with its destinations. */
  async function waiting(id) {
    const { deployments } = await api.call('deployments');
    // Oldest first: the server refuses to resume a delivery while a newer one to the same system runs.
    return Promise.all([...deployments].reverse().filter((d) => !d.retired && !d.supersededBy && ['failed', 'needs_attention'].includes(d.state) &&
      d.mode === 'deploy' && d.failure?.code === 'credential_rejected' && d.failure.evidence?.connectionProfileId === id)
      .map((d) => review(id, d, true)));
  }

  /** What continues, before anybody confirms. A delivery that needs an approval of its own never continues by itself. */
  function choice(items) {
    const ready = items.filter((i) => !i.blocked);
    const held = items.filter((i) => i.blocked);
    if (!items.length) return '';
    return html`${ready.length > 0 && html`<label class="check"><input type="checkbox" id="continue-deliveries" checked /><span>Continue ${ready.length === 1 ? 'the stopped delivery' : `the ${ready.length} stopped deliveries`} after a successful check</span></label>
        <ul class="spaced-list">${ready.map((i) => html`<li class="break"><strong>${i.d.certificateName}</strong> to ${i.d.consumerName}
          <details><summary>Destinations</summary>${i.plan.destinations}</details></li>`)}</ul>`}
      ${held.map((i) => html`<p class="muted break">${name(i.d)} stays stopped. ${i.blocked}</p>`)}`;
  }

  /**
   * Checks the stored credential once and continues the deliveries that were shown.
   * @returns {Promise<string>} what happened, in one line
   */
  async function checkAndContinue({ id, connection, items = [], proceed = true }) {
    await api.call('testConnection', { params: { id } });
    const ready = proceed ? items.filter((i) => !i.blocked) : [];
    // All are read again before the first one starts, so that one delivery does not change what the next one shows.
    const current = await Promise.all(ready.map((i) => review(id, i.d)));
    // Only what was shown continues: a destination that changed since then is reviewed first.
    const same = current.filter((now, n) => !now.blocked && now.plan.places === ready[n].plan.places);
    await resume(id, same);
    const done = same.filter((i) => i.continues).length;
    // What waits is what the server lists now. Another administrator may have resumed the rest.
    const waits = done < items.length ? await api.call('connectionProfiles').then((all) => all.connectionProfiles.find((c) => c.id === id)?.stoppedDeliveries || [], () => null) : [];
    const unknown = same.find((i) => i.unknown && !waits?.some((d) => d.id === i.d.id));
    return [`${connection} accepted the credential.`, done > 0 && `${plural(done)} ${done === 1 ? 'continues' : 'continue'}.`, unknown?.result,
      !waits ? 'Open the connection to see which deliveries wait.'
        : waits.length > 0 && `${plural(waits.length)} ${waits.length === 1 ? 'waits' : 'wait'} for you on the connection.`].filter(Boolean).join(' ');
  }
  /** Tests the credential that was rejected, for when the system refused it for another reason that is solved now. */
  async function testStored(id, connection, reload) {
    const root = ui.openModal(html`<h2 id="modal-title">Test the stored credential of ${connection}</h2>
      <p>VERNIMP signs in to ${connection} <strong>once</strong> with the credential it rejected. If it is rejected again, replace it.</p>
      <div id="stored-deliveries"><p role="status">Reading the stopped deliveries…</p></div>
      <p class="error-text" id="stored-error" role="alert"></p>
      <div class="dialog-footer"><button type="button" id="stored-cancel">Cancel</button><button type="button" class="primary" id="stored-test" disabled>Test the stored credential</button></div>`);
    $('#stored-cancel', root).onclick = ui.closeModal;
    const list = $('#stored-deliveries', root);
    const start = $('#stored-test', root);
    let items = [];
    try {
      items = await waiting(id);
      if (!list.isConnected) return;
      put(list, choice(items));
    } catch (error) {
      if (!list.isConnected) return;
      put(list, html`<p class="muted">The stopped deliveries could not be read, so none continues by itself. ${V.forms.explain(error, { write: false })}</p>`);
    }
    start.disabled = false;
    start.onclick = async () => {
      start.disabled = true;
      start.textContent = 'Testing…';
      try {
        const text = await checkAndContinue({ id, connection, items, proceed: proceeds(root) });
        ui.closeModal();
        toast(text, { tone: 'success' });
        reload();
      } catch (error) {
        start.disabled = false;
        start.textContent = 'Test the stored credential';
        $('#stored-error', root).textContent = error.cause?.code === 'credential_rejected'
          ? `${connection} rejected the stored credential again. Replace it.` : V.forms.explain(error);
      }
    };
  }
  const proceeds = (root) => $('#continue-deliveries', root)?.checked ?? true;
  V.resume = { waiting, review, resume, choice, checkAndContinue, testStored, proceeds };

  V.actions.register('resume-credential-deliveries', async (el) => {
    const page = V.actions.context(el)?.data || V.current.data;
    const p = page?.profile?.id === el.dataset.id ? page.profile : page?.connectionProfiles?.find((c) => c.id === el.dataset.id);
    if (!p?.stoppedDeliveries?.length || !ui.may('manage')) return;
    const root = ui.openEditor(`Resume deliveries on ${p.name}`, { owner: null });
    const host = $('#form-host', root);
    put(host, html`<p role="status">Checking the stopped deliveries…</p>`);
    ui.focusEditor(root);
    const items = await Promise.all(p.stoppedDeliveries.map((d) => review(p.id, d)));
    if (!root.isConnected) return;
    const ready = items.filter((i) => !i.blocked);

    function draw({ busy = false, finished = false } = {}) {
      put(host, html`
        ${!finished && html`<p>VERNIMP reads back the result before repeating a failed step. Each delivery <strong>reuses its certificate</strong> and nothing is ordered from the CA. Retrying can change the selected certificate on this system.</p>`}
        <ul class="spaced-list" aria-live="polite">${items.map((i) => line(p.id, i))}</ul>
        <div class="dialog-footer">
          <button type="button" id="resume-close"${busy ? ' disabled' : ''}>${finished || !ready.length ? 'Close' : 'Cancel'}</button>
          ${!finished && ready.length > 0 && html`<button type="button" class="primary" id="resume-all"${busy ? ' disabled' : ''}>${busy ? 'Resuming…' : `Resume ${plural(ready.length)}`}</button>`}
        </div>`);
      $('#resume-close', host).onclick = () => { ui.closeModal(); if (finished) V.app.reload(); };
      const start = $('#resume-all', host);
      if (start) start.onclick = resumeAll;
    }

    async function resumeAll() {
      draw({ busy: true });
      await resume(p.id, ready);
      for (const item of ready) item.result ||= 'Not started.';
      const done = ready.filter((i) => i.continues).length;
      if (done === items.length) {
        ui.closeModal();
        toast(`${plural(done)} resumed.`, { tone: 'success' });
        return V.app.reload();
      }
      if (!root.isConnected) return V.app.reload();
      draw({ finished: true });
      $('#resume-close', host).focus();
    }
    draw();
  });
})();
