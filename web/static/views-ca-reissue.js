// Settings › Certificate authorities › Reissue: new certificates for those of one CA, a few at a time.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, title, panel, chip, button, linkButton, facts, date, may, toast, openModal, closeModal, put, $ } = V.ui;
  const api = V.api;
  const KEYS = ['ecdsa-p256', 'ecdsa-p384', 'rsa-3072', 'rsa-4096'];
  const keyName = (key) => key ? V.ui.keyName(key) : 'as before';
  const count = (n) => `${n} certificate${n === 1 ? '' : 's'}`;
  const href = (id) => '#settings/ca/reissue/' + encodeURIComponent(id);
  const allowed = () => may('manage') && !api.isSample();
  const link = (item) => html`<a class="break" href="#certificates/${encodeURIComponent(item.certificateId)}">${item.name}</a>`;
  /** Waiting certificates that need a person: another approval, or a change at the certificate. */
  const needing = (r, what) => r.items.filter((i) => what ? i.needs === what : i.needs);
  const isOpen = (r) => r?.state === 'running' || r?.state === 'paused';

  // The list under review and its selection. It survives a look at another page. The start refuses what changed since.
  let review = null;
  const reviewed = (ca) => review?.ca === ca.id && review.user === V.app.session.user.id ? review : null;

  const STATES = {
    needs: ['warning', 'Waits for you'],
    waiting: ['neutral', 'Waiting'], ordering: ['info', 'Ordering'], attention: ['warning', 'Needs attention'], failed: ['error', 'Order failed'],
    delivering: ['info', 'Delivering'], done: ['success', 'Replaced'], superseded: ['neutral', 'Superseded'], renewed: ['success', 'Already renewed'], skipped: ['warning', 'Left out'], stopped: ['neutral', 'Not reissued'],
  };
  const ORDER = ['needs', 'failed', 'attention', 'skipped', 'delivering', 'ordering', 'waiting', 'stopped', 'superseded', 'renewed', 'done'];
  const REISSUE = { running: ['info', 'Running'], paused: ['warning', 'Paused'], stopped: ['neutral', 'Stopped'], finished: ['success', 'All ordered'] };

  function detail(item) {
    if (item.state === 'delivering') return html`${item.verifiedBindings} of ${item.bindings} bindings verified. Maintenance windows and approvals apply.`;
    if (item.state === 'done') return item.bindings ? 'Verified on every binding.' : 'Issued. It has no binding.';
    return html`<span class="break">${item.reason}</span>${item.needs === 'certificate' && html`<small><a href="#certificates/${encodeURIComponent(item.certificateId)}" aria-label="Open ${item.name}">Open the certificate</a></small>`}`;
  }

  const stateOf = (item) => item.needs ? 'needs' : item.state;

  function progress(ca, r) {
    const n = (...states) => r.items.filter((i) => states.includes(i.state)).length;
    const settled = n('done', 'superseded', 'renewed', 'skipped', 'stopped');
    const problems = n('failed', 'attention');
    const open = isOpen(r);
    const waits = needing(r).length, approvals = needing(r, 'approval').length;
    const actions = open && html`${approvals > 0 && button(approvals === 1 ? 'Approve the remaining certificate…' : `Approve the remaining ${approvals}…`, { action: 'ca-reissue-approve', tone: 'primary' })}
      ${r.state === 'running' ? button('Pause', { action: 'ca-reissue-state', data: { state: 'paused' } })
      : button('Resume', { action: 'ca-reissue-state', data: { state: 'running' }, tone: approvals ? undefined : 'primary' })}
      ${button('Stop…', { action: 'ca-reissue-stop' })}`;
    return panel(open ? 'Progress' : 'Last reissue', html`
      ${r.note && html`<p class="notice" role="status">${r.note}</p>`}
      ${facts([
        ['State', chip(...(r.state === 'running' && waits ? STATES.needs : REISSUE[r.state])), r.state === 'running' ? waits ? `${waits} of ${count(r.items.length)}.${r.items.some((i) => !i.needs && ['waiting', 'ordering', 'delivering'].includes(i.state)) ? ' The others go on.' : ''}` : `${r.atOnce} orders at a time` : r.state === 'paused' ? 'No new orders. Orders already placed go on.' : ''],
        ['Replaced', `${n('done', 'superseded', 'renewed')} of ${r.items.length}`, problems ? `${problems} with a problem` : ''],
        ['New certificates from', r.targetName, `Key type: ${keyName(r.keyPolicy)}`],
        ['Started', V.ui.when(r.startedAt)],
      ])}
      <progress class="reissue-progress" max="${r.items.length}" value="${settled}" aria-label="${settled} of ${r.items.length} certificates finished"></progress>
      ${problems > 0 && html`<p>Open the order of a failed certificate to see the cause and to retry it. A retry continues the same order.</p>`}
      <p>Replaced certificates stay valid. If they must no longer be trusted, revoke them ${ca.source === 'vernimp' ? html`on the <a href="${V.issuingCA.href(ca.id)}">page of ${ca.name}</a>`
        : ca.source === 'acme' ? 'under Versions on the page of each certificate' : `at ${ca.name}`}, once the new ones are verified.</p>
      ${V.tables.list('ca-reissue', r.items, {
        caption: 'Certificates of this reissue', noun: 'certificates', placeholder: 'Search name', sort: 'state', quiet: true,
        search: (i) => [i.name, i.reason], ids: (i) => [i.certificateId, i.jobId],
        filters: [{ id: 'state', label: 'Filter by state', all: 'All states', value: stateOf, words: (s) => STATES[s][1] }, V.tables.environmentFilter],
        columns: [
          { id: 'name', label: 'Certificate', locked: true, value: (i) => i.name, cell: link },
          V.tables.environmentColumn(),
          { id: 'state', label: 'State', fit: true, type: 'number', words: ['problems first', 'problems last'], value: (i) => ORDER.indexOf(stateOf(i)), cell: (i) => chip(...STATES[stateOf(i)]) },
          { id: 'detail', label: 'Details', cell: detail },
          { id: 'job', label: 'Order', fit: true, cell: (i) => i.jobId && html`<a href="#jobs/${encodeURIComponent(i.jobId)}" aria-label="Order of ${i.name}">Open</a>` },
        ],
      })}`, { actions });
  }

  function targets(item) {
    if (!item.targets.length) return html`<span class="muted">None</span>`;
    return html`${item.targets.map((t) => html`<span class="break reissue-target">${t.consumerName}</span>`)}`;
  }

  function choose(r) {
    const free = r.items.filter((i) => !i.blocker);
    if (!r.items.length) return panel('Certificates', html`<p>This CA has no certificate in use.</p>`);
    const actions = free.length > 0 && html`<div class="filter-row"><span id="reissue-count" role="status"></span>
      <button type="button" id="reissue-all">Select all</button><button type="button" id="reissue-none">Clear selection</button>
      <button type="button" class="primary" id="reissue-start" aria-describedby="reissue-count">Review and start…</button></div>`;
    return panel('Certificates', html`
      <p>New certificates from ${r.targetName}. Key type: ${keyName(r.keyPolicy)}.
        ${free.length < r.items.length && `${count(r.items.length - free.length)} cannot be reissued here. The list says why.`}</p>
      ${V.tables.list('ca-reissue-choice', r.items, {
        caption: 'Certificates of this CA', noun: 'certificates', placeholder: 'Search name or target', quiet: true,
        search: (i) => [i.name, i.names, i.blocker, i.targets.map((t) => t.consumerName)], ids: (i) => [i.certificateId],
        filters: [V.tables.environmentFilter, { id: 'possible', label: 'Filter by result', all: 'All certificates', value: (i) => i.blocker ? 'no' : 'yes', options: [['yes', 'Can be reissued'], ['no', 'Cannot be reissued']] }],
        columns: [
          { id: 'name', label: 'Certificate', locked: true, value: (i) => i.name, cell: (i) => {
            const names = html`<small class="break">${i.names.slice(0, 4).join(', ')}${i.names.length > 4 && ` and ${i.names.length - 4} more`}</small>`;
            return i.blocker ? html`<strong class="break">${i.name}</strong>${names}`
              : html`<label class="check reissue-pick"><input type="checkbox" data-reissue value="${i.certificateId}" autocomplete="off" ${r.chosen.has(i.certificateId) && html`checked`}><span class="break">${i.name}${names}</span></label>`;
          } },
          V.tables.environmentColumn(),
          { id: 'targets', label: 'Delivered to', cell: targets },
          { id: 'expires', label: 'Expires', fit: true, type: 'date', value: (i) => i.notAfter, cell: (i) => i.notAfter ? date(i.notAfter) : '—' },
          { id: 'result', label: 'What happens', value: (i) => i.blocker ? 1 : 0, type: 'number', words: ['possible first', 'not possible first'], cell: (i) => i.blocker
            ? html`${chip('warning', 'Not possible')}<small class="break">${i.blocker}</small>`
            : html`${i.production ? 'Your start approves this order and its delivery.' : 'Needs no approval.'}${i.notes.map((note) => html`<small class="break">${note}</small>`)}` },
        ],
      })}`, { count: r.items.length, actions });
  }

  function startBody(r, items) {
    const production = items.filter((i) => i.production);
    return html`${facts([
        ['Certificates', String(items.length)],
        ['New certificates from', r.targetName, `Key type: ${keyName(r.keyPolicy)}`],
      ])}
      <p>VERNIMP orders three at a time and delivers them like any renewal, within their maintenance windows. The current certificates stay in use until the new ones are verified. Nothing is revoked.</p>
      ${production.length > 0 && html`<p>With your confirmation you approve the order and the delivery of ${production.length === 1 ? 'this production certificate' : `these ${production.length} production certificates`}. Each approval holds until its order is placed or you stop the reissue.</p>
        ${names(production)}`}`;
  }

  /** The certificates that are approved and where each of them is delivered. */
  const names = (items) => html`<ul class="retention-names" tabindex="0" aria-label="Production certificates">${items.map((i) => html`<li class="break">${i.name}${i.targets.length > 0 && html`<small>${i.targets.map((t) => t.consumerName).join(', ')}</small>`}</li>`)}</ul>`;

  /** Gives the approvals of the open reissue that ended again. The server says which ones and where they are delivered. */
  async function approve({ ca, reissue: r }) {
    const { items } = await api.call('reviewCAReissue', { params: { id: ca.id }, body: { reissueId: r.id } });
    const ready = items.filter((i) => !i.blocker);
    if (!ready.length) {
      toast('These certificates changed in the meantime.');
      return V.app.reload();
    }
    const change = { reissueId: r.id, certificates: ready.map((i) => ({ certificateId: i.certificateId, review: i.review })) };
    return V.confirm.dialog({
      heading: ready.length === 1 ? 'Approve the remaining certificate?' : `Approve the remaining ${count(ready.length)}?`, confirm: 'Approve', change, action: 'ca_reissue.start', route: 'reauthCAReissue', params: { id: ca.id },
      body: html`<p>Their approvals ended before they were ordered. With your confirmation you approve the order from ${r.targetName} and the delivery of ${ready.length === 1 ? 'this production certificate' : 'these production certificates'}. Each approval holds until its order is placed or the reissue is stopped.</p>
        ${names(ready)}`,
      send: (proof) => api.call('startCAReissue', { params: { id: ca.id }, body: { ...change, ...proof } }),
      done: ({ reissue }) => { toast(reissue.state === 'paused' ? 'Approved. Resume the reissue to continue.' : 'Approved. The reissue goes on.', { tone: 'success' }); return V.app.reload(); },
    });
  }

  async function start(ca, r) {
    const items = r.items.filter((i) => !i.blocker && r.chosen.has(i.certificateId));
    if (!allowed() || !items.length) return;
    const change = { targetCaProfileId: r.target, keyPolicy: r.keyPolicy, certificates: items.map((i) => ({ certificateId: i.certificateId, review: i.review })) };
    const heading = `Reissue ${count(items.length)}?`;
    const body = startBody(r, items);
    const send = (proof) => api.call('startCAReissue', { params: { id: ca.id }, body: { ...change, ...proof } });
    const done = () => {
      review = null;
      toast('Reissue started.', { tone: 'success' });
      return V.app.reload();
    };
    if (items.some((i) => i.production))
      return V.confirm.dialog({ heading, confirm: 'Approve and start', change, action: 'ca_reissue.start', route: 'reauthCAReissue', params: { id: ca.id }, body, send, done });
    return plainDialog({ heading, body, confirm: 'Start', send: () => send({}), done });
  }

  /** A dialog for a change that needs no sign-in. */
  function plainDialog({ heading, body, confirm, tone = 'primary', send, done }) {
    const root = openModal(html`<h2 id="modal-title" tabindex="-1">${heading}</h2>${body}
      <p class="form-error" id="reissue-error" role="alert"></p>
      <div class="dialog-footer"><button type="button" id="reissue-cancel">Cancel</button><button type="button" class="${tone}" id="reissue-confirm">${confirm}</button></div>`);
    $('#modal-title', root).focus();
    $('#reissue-cancel', root).onclick = closeModal;
    const go = $('#reissue-confirm', root);
    go.onclick = async () => {
      go.disabled = true;
      try {
        await send();
        closeModal();
        await done();
      } catch (error) {
        go.disabled = false;
        put($('#reissue-error', root), V.forms.explain(error));
      }
    };
  }

  V.caReissue = {
    href,
    /** The link on the pages of a CA. Certificates signed by hand are not ordered by VERNIMP. */
    button: (ca) => allowed() && ca.source !== 'manual' && linkButton('Reissue certificates…', href(ca.id)),
  };

  V.views['settings-ca-reissue'] = {
    section: 'settings', parent: ['settings/ca', 'Certificate authorities'], title: ({ ca }) => `Reissue certificates of ${ca.name}`,
    async load({ id }) {
      const [{ caProfiles }, { reissue }] = await Promise.all([api.call('caProfiles'), api.call('caReissue', { params: { id } })]);
      const ca = caProfiles.find((p) => p.id === id);
      if (!ca) throw new api.ApiError('This CA could not be found.', { status: 404 });
      return { ca, caProfiles, reissue };
    },
    busy: ({ reissue }) => reissue?.state === 'running' || !!reissue?.items.some((i) => ['ordering', 'delivering'].includes(i.state)),
    holdRefresh: () => !!reviewed(V.current.data.ca),
    render({ ca, reissue }) {
      const r = reviewed(ca);
      return html`${title(`Reissue certificates of ${ca.name}`, 'Replace the certificates of this CA, for example when it loses trust, its chain changes or a key type has to go.')}
        ${isOpen(reissue) ? progress(ca, reissue) : html`${panel('New certificates', html`<div id="reissue-form"></div>`)}
          ${r ? choose(r) : reissue && progress(ca, reissue)}`}`;
    },
    bind(root, { ca, caProfiles, reissue }) {
      const host = $('#reissue-form', root);
      if (!host || isOpen(reissue)) return;
      const r = reviewed(ca);
      const usable = caProfiles.filter((p) => p.source !== 'manual' && p.id !== ca.id);
      const page = V.current.token;
      // The list belongs to the CA and key type it was made for. While the form says something else, nothing starts.
      let matches = true, update = () => {};
      V.forms.mount(host, {
        id: 'reissue', labelledBy: 'panel-new-certificates', submit: r ? 'Update list' : 'Show certificates',
        fields: [
          { name: 'target', label: 'Issued by', type: 'select', required: true, noPlaceholder: true, value: r?.target || ca.id,
            options: [{ value: ca.id, label: `${ca.name} (same CA)` }, ...usable.map((p) => ({ value: p.id, label: `${p.name} (${V.ui.ENVIRONMENTS[p.environment]})` }))],
            hint: 'With another CA, each certificate changes its CA together with its order. Later renewals use the new CA.' },
          { name: 'keyPolicy', label: 'Key type', type: 'select', noPlaceholder: true, value: r?.keyPolicy || '',
            options: [{ value: '', label: 'Keep the key type of each certificate' }, ...KEYS.map((value) => ({ value, label: keyName(value) }))],
            hint: 'VERNIMP creates a new key for every certificate in either case.' },
        ],
        onChange: (v) => {
          matches = !r || (v.target === r.target && (v.keyPolicy || '') === r.keyPolicy);
          update();
        },
        onSubmit: async (v) => {
          const { items } = await api.call('reviewCAReissue', { params: { id: ca.id }, body: { targetCaProfileId: v.target, keyPolicy: v.keyPolicy || '' } });
          return { ca: ca.id, user: V.app.session.user.id, target: v.target, targetName: caProfiles.find((p) => p.id === v.target).name, keyPolicy: v.keyPolicy || '', items,
            chosen: new Set(items.filter((i) => !i.blocker).map((i) => i.certificateId)) };
        },
        onSuccess: (next) => {
          if (page !== V.current.token) return undefined;
          review = next;
          return V.app.redraw();
        },
      });
      if (!r || !$('#reissue-start', root)) return;
      // The start is now the main action of the page.
      $('#reissue-submit', root).classList.remove('primary');
      // A search or a sort draws the rows again. The selection is kept here.
      update = () => {
        for (const box of root.querySelectorAll('[data-reissue]')) box.checked = r.chosen.has(box.value);
        $('#reissue-count', root).textContent = matches ? `${r.chosen.size} selected` : 'The choices above changed. Update the list first.';
        $('#reissue-start', root).disabled = !matches || !r.chosen.size;
      };
      $('#ca-reissue-choice-rows', root).addEventListener('change', ({ target }) => {
        if (!target.matches('[data-reissue]')) return;
        r.chosen[target.checked ? 'add' : 'delete'](target.value);
        update();
      });
      $('#reissue-all', root).onclick = () => { for (const i of r.items) if (!i.blocker) r.chosen.add(i.certificateId); update(); };
      $('#reissue-none', root).onclick = () => { r.chosen.clear(); update(); };
      $('#reissue-start', root).onclick = () => start(ca, r);
      update();
    },
  };

  const setState = (state) => api.call('setCAReissueState', { params: { id: V.current.data.reissue.id }, body: { state } });

  V.actions.register('ca-reissue-state', async (el) => {
    if (!allowed() || !isOpen(V.current.data.reissue)) return;
    await setState(el.dataset.state);
    toast(el.dataset.state === 'paused' ? 'Reissue paused.' : 'Reissue resumed.');
    await V.app.reload();
  });

  V.actions.register('ca-reissue-approve', () => allowed() && isOpen(V.current.data.reissue) ? approve(V.current.data) : undefined);

  V.actions.register('ca-reissue-stop', () => {
    const { reissue } = V.current.data;
    if (!allowed() || !isOpen(reissue)) return;
    const left = reissue.items.filter((i) => i.state === 'waiting').length;
    plainDialog({
      heading: 'Stop this reissue?', confirm: 'Stop reissue', tone: 'danger',
      body: html`<p>${left === 1 ? '1 waiting certificate keeps its CA and key type.' : `${left} waiting certificates keep their CA and key type.`} Orders already placed go on. Unused approvals of this reissue are withdrawn.</p>
        <p>A stopped reissue cannot be resumed. You can start another one for the remaining certificates.</p>`,
      send: () => setState('stopped'),
      done: () => { toast('Reissue stopped.'); return V.app.reload(); },
    });
  });
})();
