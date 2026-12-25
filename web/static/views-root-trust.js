// Trust on computers: which computers trust a root certificate of an internal CA, and the change of that.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, chip, button, facts, date, ago, environment, may, toast, openModal, closeModal, put, $ } = V.ui;
  const api = V.api;
  const POLL = 5000;
  const PLATFORM = { windows: 'Windows', linux: 'Linux' };
  const computers = (n) => `${n} computer${n === 1 ? '' : 's'}`;
  /** Public CAs are trusted already, and a CA signed by hand has no root that VERNIMP knows. */
  const offers = (ca) => ['vernimp', 'adcs-agent'].includes(ca.source) || !!ca.adcs || !!ca.privateDirectory;
  const shown = (ca) => offers(ca) && !api.isSample() && V.ui.role() !== 'scoped';

  const stateOf = (c, root) => c.roots.find((r) => r.fingerprint === root.fingerprint);
  const pending = (r) => r?.state === 'waiting' || r?.state === 'removing';
  /** What can be asked of a computer now. The server decides again when it is asked. */
  const canTrust = (c, root) => {
    const r = stateOf(c, root);
    return root.available && !c.block && !r?.ca && !['waiting', 'trusted'].includes(r?.state);
  };
  const canRemove = (c, root) => {
    const r = stateOf(c, root);
    // Another CA has the root recorded there. Only if that CA is gone, it can be removed from here.
    if (!r || r.before || r.ca?.name) return false;
    return r.state === 'waiting' || (!c.block && ['trusted', 'failed'].includes(r.state));
  };
  const canChange = (c, root) => canTrust(c, root) || canRemove(c, root);
  const unchecked = (r) => !r || r.state === 'not_checked';
  /** A Linux computer is as it was set up. That is no fault, and a check cannot be asked for either. */
  const ASIDE = ['trust_unsupported', 'trust_permission_off'];
  const ALLOW = 'sudo vernimp-agent allow --trust-roots on';

  function stateChip(c, r) {
    if (r?.state === 'trusted') return chip('success', 'Trusted');
    if (r?.state === 'waiting') return chip('info', 'Waiting');
    if (r?.state === 'removing') return chip('info', 'Removing');
    if (c.block) return chip(ASIDE.includes(c.block) ? 'neutral' : 'warning', c.block === 'trust_permission_off' ? 'Not allowed' : 'Not possible');
    if (r?.state === 'failed') return chip('error', r.removal ? 'Not removed' : 'Failed');
    return unchecked(r) ? chip('neutral', 'Not checked') : chip('neutral', 'Not trusted');
  }

  const remedy = (code, c) => V.causes.CODES[code]?.step?.({ code, evidence: { hostId: c.id } }, {})?.text;
  /** Why nothing can be changed there now, and what to do about it. Who can change something has the command above the list. */
  function blockText(c, edit) {
    const next = edit && c.block === 'trust_permission_off' ? 'Run the command above on this computer.' : remedy(c.block, c);
    return html`${c.blockText}${next && html` ${next}`}`;
  }

  function stateText(c, r) {
    const other = r?.ca && (r.ca.name ? html` It belongs to <a href="${'#settings/ca?profile=' + encodeURIComponent(r.ca.id)}" data-leave>${r.ca.name}</a>. Change it there.` : ' The CA that it was added for is deleted. It can only be removed.');
    const seen = c.lastSeen ? html`Last contact ${ago(c.lastSeen)}.` : 'No contact yet.';
    if (r?.state === 'trusted') return html`${r.before && html`VERNIMP did not add it, so it does not remove it. ${r.source && html`It comes from <code class="break">${r.source}</code>. `}`}Seen by the agent ${ago(r.seen)}.${other}`;
    if (pending(r)) return html`Asked ${ago(r.requested)}. ${seen} VERNIMP stops waiting after 7 days.${other}`;
    if (r?.state === 'failed') {
      // While something else is in the way, that comes first, and this is only what happened last.
      if (c.block) return html`The last request was to ${r.removal ? 'remove' : 'add'} the root.${r.cause !== c.block && html` ${r.causeText}`}${other}`;
      const next = remedy(r.cause, c);
      return html`${r.causeText}${next && html` ${next}`}${other}`;
    }
    return other || '';
  }

  /** Computers that trust an older root of this CA, but not the one it uses now. Not all of them can be changed. */
  function successors(view) {
    const now = view.roots.find((r) => r.current);
    if (!now) return { computers: [], ready: [] };
    const old = new Set(view.roots.filter((r) => r !== now).map((r) => r.fingerprint));
    const computers = view.computers.filter((c) => c.roots.some((r) => old.has(r.fingerprint) && r.state === 'trusted') && !['trusted', 'waiting'].includes(stateOf(c, now)?.state));
    return { root: now, computers, ready: computers.filter((c) => canTrust(c, now)) };
  }
  const behind = ({ computers: all, ready }) => html`<p>${all.length === 1 ? '1 computer trusts' : `${computers(all.length)} trust`} the previous root of this CA, but not the current one.${
    ready.length < all.length && ` ${all.length === 1 ? 'It cannot be changed' : ready.length ? `${all.length - ready.length} of them cannot be changed` : 'None of them can be changed'} now. The list says why.`}</p>`;

  /** What a removal can break, as far as VERNIMP knows it. */
  function impact(ca, root, targets) {
    const cas = [ca, ...root.cas];
    const known = cas.map((x) => ({ name: x.name, count: targets.reduce((n, c) => n + (c.delivered?.[x.id] || 0), 0) }));
    const these = targets.length === 1 ? 'this computer' : 'these computers';
    return html`<p>The agent removes the root that VERNIMP added. Connections to servers with certificates of ${ca.name} can then fail on ${these}.</p>
      ${root.cas.length > 0 && html`<p>${root.cas.length === 1 ? 'Another CA here uses' : `${root.cas.length} other CAs here use`} the same root, so this also applies to ${root.cas.length === 1 ? 'its' : 'their'} certificates: <strong>${root.cas.map((x) => x.name).join(', ')}</strong>.</p>`}
      ${known.some((x) => x.count) ? html`<p>Valid certificates that VERNIMP delivered to ${these}:</p>
        <ul>${known.filter((x) => x.count).map((x) => html`<li>${x.name}: ${x.count}</li>`)}</ul>` : html`<p>VERNIMP delivered no valid certificate of ${cas.length === 1 ? 'this CA' : 'these CAs'} to ${these}.</p>`}
      <p>What else uses the root there is not known to VERNIMP.</p>`;
  }

  const row = (c, root, chosen, edit) => {
    const r = stateOf(c, root);
    const text = stateText(c, r);
    const what = html`<span class="root-trust-name"><span class="break">${c.name}</span><small>${[PLATFORM[c.platform], V.ui.ENVIRONMENTS[c.environment]].filter(Boolean).join(' · ')}</small></span>
      <span class="root-trust-state">${stateChip(c, r)}${c.block && html`<small>${blockText(c, edit)}</small>`}${text && html`<small>${text}</small>`}</span>`;
    if (!edit) return html`<li class="root-trust-row" data-row="${c.id}">${what}</li>`;
    // Where nothing can be changed there is no box to tick. The state says why.
    if (!canChange(c, root)) return html`<li class="root-trust-row root-trust-fixed" data-row="${c.id}" data-fixed>${what}</li>`;
    return html`<li data-row="${c.id}"><label class="check root-trust-row"><input type="checkbox" data-computer value="${c.id}" autocomplete="off" ${chosen.has(c.id) && html`checked`} />${what}</label></li>`;
  };

  /**
   * `chosen` are the computers to begin with, and `back` is where the person was before the confirmation took the
   * place of this dialog: the search, the position and what had the focus.
   */
  async function open(ca, { fingerprint, chosen = new Set(), only, back } = {}) {
    const edit = may('manage');
    const root = openModal(html`<h2 id="modal-title" tabindex="-1">Trust on computers</h2><p id="root-trust-loading" role="status">Loading the computers…</p>`, { wide: true });
    // Every dialog uses the same window. An answer belongs to this one only while its own element is still there.
    const loading = $('#root-trust-loading', root);
    let view;
    try {
      view = await api.call('rootTrust', { params: { id: ca.id } });
    } catch (error) {
      if (!V.ui.stillOpen(loading)) return;
      put(root, html`<h2 id="modal-title" tabindex="-1">Trust on computers</h2><p class="error-text" role="alert">${V.forms.explain(error, { write: false })}</p>
        <div class="dialog-footer"><button type="button" id="root-trust-close">Close</button></div>`);
      const close = $('#root-trust-close', root);
      close.onclick = closeModal;
      close.focus();
      return;
    }
    if (!V.ui.stillOpen(loading)) return;

    // What was chosen was chosen for one root. If that one is gone, nothing stays chosen, and the page says so.
    let gone = '';
    const rootNow = (wanted) => {
      const kept = view.roots.find((r) => r.fingerprint === wanted);
      if (kept) return kept;
      if (wanted) { gone = wanted; chosen.clear(); }
      return view.roots.find((r) => r.current) || view.roots[0];
    };
    const goneNote = () => gone && html`<p>This CA does not have the root certificate with this SHA-256 any more. Nothing is selected now.</p><p>${V.ui.fingerprint(gone)}</p>`;
    let now = rootNow(fingerprint);
    let search = back?.search || '';
    if (only === 'successors') for (const c of successors(view).ready) chosen.add(c.id);

    if (!now || !view.computers.length) {
      put(root, html`<h2 id="modal-title" tabindex="-1">Trust on computers</h2>
        ${gone && html`<div class="notice">${goneNote()}</div>`}
        ${!now ? html`<p>${ca.source === 'vernimp' ? 'This CA has no root certificate yet. Activate it first.' : 'The settings of this CA hold no root certificate that a computer can be told to trust. It must be signed by itself, with SHA-256 or better.'}</p>`
          : html`<p>No computer has an agent of VERNIMP yet. Install the agent on the computers that should trust <strong>${now.name}</strong>.</p>`}
        <div class="dialog-footer"><button type="button" id="root-trust-close">Close</button>${now && edit && html`<a class="button primary" href="#agents" id="root-trust-agents">Open the agents</a>`}</div>`);
      $('#root-trust-close', root).onclick = closeModal;
      $('#root-trust-agents', root)?.addEventListener('click', closeModal);
      $('#modal-title', root).focus();
      return;
    }

    const visible = () => view.computers.filter((c) => !search || c.name.toLowerCase().includes(search.trim().toLowerCase()));
    const selected = (test) => view.computers.filter((c) => chosen.has(c.id) && test(c, now));

    put(root, html`<div id="root-trust"><h2 id="modal-title" tabindex="-1">Trust on computers</h2>
      <p>A computer that trusts this root accepts every certificate that ${ca.name} issues. Programs that keep their own list, such as Firefox and Java, may not use it.</p>
      <div id="root-trust-gone" role="status"></div>
      <div id="root-trust-choice"></div>
      <div id="root-trust-facts"></div>
      <div id="root-trust-successor"></div>
      <div id="root-trust-allow"></div>
      <div class="filter-row">${view.computers.length > 8 && html`<input type="search" id="root-trust-search" aria-label="Search computers" placeholder="Search computers" autocomplete="off" value="${search}" />`}
        <span id="root-trust-count" role="status"></span>
        ${edit && html`<button type="button" id="root-trust-all">Select all</button><button type="button" id="root-trust-none">Clear selection</button>`}</div>
      <p class="hint" id="root-trust-unchecked"></p>
      <ul class="choices root-trust-list" id="root-trust-list" aria-label="Computers"></ul>
      <p class="error-text" id="root-trust-error" role="alert"></p>
      <div class="dialog-footer"><button type="button" id="root-trust-close">Close</button>
        ${edit && html`<button type="button" id="root-trust-remove"></button><button type="button" class="primary" id="root-trust-add"></button>`}</div></div>`);
    const mine = $('#root-trust', root);
    const still = () => V.ui.stillOpen(mine);

    const count = () => {
      const free = new Set(view.computers.filter((c) => canChange(c, now)).map((c) => c.id));
      for (const id of chosen) if (!free.has(id)) chosen.delete(id);
      const trusted = view.computers.filter((c) => stateOf(c, now)?.state === 'trusted').length;
      const unknown = view.computers.filter((c) => !ASIDE.includes(c.block) && unchecked(stateOf(c, now))).length;
      const text = [`Trusted on ${trusted} of ${computers(view.computers.length)}`, unknown && `${unknown} not checked`, chosen.size && `${chosen.size} selected`].filter(Boolean).join(' · ');
      const status = $('#root-trust-count', root);
      if (status.textContent !== text) status.textContent = text;
      put($('#root-trust-unchecked', root), unknown ? 'VERNIMP looks at the trusted roots of a computer when you ask it to change them. Until then it does not know whether the root is there.' : '');
      if (!edit) return;
      const add = selected(canTrust).length, remove = selected(canRemove).length;
      const plus = $('#root-trust-add', root), minus = $('#root-trust-remove', root);
      plus.textContent = add ? `Trust on ${computers(add)}…` : 'Trust…';
      plus.disabled = !add;
      minus.textContent = remove ? `Remove from ${computers(remove)}…` : 'Remove…';
      minus.disabled = !remove;
      minus.hidden = !view.computers.some((c) => canRemove(c, now));
      $('#root-trust-all', root).disabled = !visible().some((c) => free.has(c.id) && !chosen.has(c.id));
      $('#root-trust-none', root).disabled = !chosen.size;
    };
    const rowOf = (el) => el.closest('[data-row]')?.dataset.row;
    /** The box or the link of a computer. If it has none now, the next one in the list, or the one before. */
    const focusNear = (id, ids) => {
      const controls = new Map([...root.querySelectorAll('[data-computer], [data-leave]')].map((el) => [rowOf(el), el]));
      const at = ids.indexOf(id);
      const near = [...ids.slice(Math.max(at, 0)), ...ids.slice(0, Math.max(at, 0)).reverse()].find((x) => controls.has(x));
      (controls.get(near) || $('#modal-title', root)).focus();
    };
    let listed = [];
    const list = () => {
      const host = $('#root-trust-list', root);
      const focused = host.contains(document.activeElement) && rowOf(document.activeElement);
      const before = listed, found = visible();
      listed = found.map((c) => c.id);
      put(host, found.length ? html`${found.map((c) => row(c, now, chosen, edit))}` : html`<li>No computer matches the search.</li>`);
      if (focused) focusNear(focused, before);
      count();
    };
    let offered = '';
    const draw = () => {
      const note = $('#root-trust-gone', root);
      note.className = gone ? 'notice' : '';
      if (note.dataset.root !== gone) { note.dataset.root = gone; put(note, goneNote()); }
      // The list of roots changes when the CA is renewed meanwhile. It is written again only then, or the open choice would close.
      const roots = JSON.stringify(view.roots);
      const choice = $('#root-trust-root', root), had = !!choice && choice === document.activeElement;
      if (roots !== offered) {
        offered = roots;
        put($('#root-trust-choice', root), view.roots.length > 1 && html`<div class="field"><label for="root-trust-root">Root certificate</label>
          <select id="root-trust-root">${view.roots.map((r) => html`<option value="${r.fingerprint}">${r.name}, ${r.current ? 'current' : r.available ? 'previous' : 'not in use'}, expires ${date(r.notAfter)}</option>`)}</select></div>`);
        const fresh = $('#root-trust-root', root);
        if (fresh) fresh.onchange = () => {
          now = view.roots.find((r) => r.fingerprint === fresh.value);
          gone = '';
          chosen.clear();
          draw();
        };
        if (had) (fresh || $('#modal-title', root)).focus();
      }
      if ($('#root-trust-root', root)) $('#root-trust-root', root).value = now.fingerprint;
      put($('#root-trust-facts', root), facts([
        // With several roots the choice above already says the name and the end.
        view.roots.length === 1 && ['Root certificate', now.name],
        ['SHA-256', V.ui.fingerprint(now.fingerprint), now.available ? '' : 'It expired or this CA no longer uses it. It can only be removed.'],
        view.roots.length === 1 && ['Expires', date(now.notAfter)],
      ].filter(Boolean)));
      const next = successors(view), button = $('#root-trust-next', root) === document.activeElement;
      const offer = edit && next.ready.some((c) => !chosen.has(c.id) || next.root !== now);
      put($('#root-trust-successor', root), next.computers.length > 0 && html`<div class="notice root-trust-offer">${behind(next)}
        ${offer && html`<button type="button" id="root-trust-next">Select ${computers(next.ready.length)}</button>`}</div>`);
      const pick = $('#root-trust-next', root);
      if (pick) pick.onclick = () => {
        now = next.root;
        gone = '';
        chosen.clear();
        for (const c of next.ready) chosen.add(c.id);
        draw();
        $('#root-trust-add', root).focus();
      };
      if (button) (pick || $('#modal-title', root)).focus();
      // The command stands once above the list. It is written again only if the number changes, so that Copy keeps the focus.
      const off = edit ? view.computers.filter((c) => c.block === 'trust_permission_off').length : 0;
      const allow = $('#root-trust-allow', root);
      if (allow.dataset.count !== String(off)) {
        const copied = allow.contains(document.activeElement);
        allow.dataset.count = off;
        put(allow, off > 0 && html`<div class="notice"><p>${off === 1 ? '1 Linux computer does' : `${off} Linux computers do`} not allow VERNIMP to change trusted roots yet. An administrator runs this on ${off === 1 ? 'the computer' : 'each of them'}:</p>${V.trust.command(ALLOW, 'the command')}</div>`);
        if (copied) ($('button', allow) || $('#modal-title', root)).focus();
      }
      list();
    };

    async function change(action) {
      const add = action === 'trust';
      const targets = selected(add ? canTrust : canRemove);
      if (!targets.length) return;
      const at = location.hash, scroll = $('#modal').scrollTop, asked = now;
      // The approval names every CA under the root. The one that it was recorded for can be deleted.
      const cas = [ca, ...asked.cas, ...targets.map((c) => stateOf(c, asked)?.ca).filter((x) => x && !x.name).map((x) => ({ ...x, name: 'Deleted certificate authority' }))];
      const names = (map, need) => html`${facts([['SHA-256', V.ui.fingerprint(asked.fingerprint)], ['Expires', date(asked.notAfter)]])}
        <h3>Certificate authorities under this root</h3><ul>${(need.named || []).filter((o) => o.type === 'ca_profile').map((o) => html`<li class="break">${cas.find((x) => x.id === o.id)?.name || map?.get('ca_profile:' + o.id)?.name || o.id}</li>`)}</ul>
        <h3>Computers</h3><ul>${targets.map((c) => html`<li class="break">${c.name}</li>`)}</ul>`;
      const ids = targets.map((c) => c.id);
      const result = await V.approvals.perform({
        heading: add ? `Trust ${asked.name} on ${computers(targets.length)}` : `Remove ${asked.name} from ${computers(targets.length)}`,
        body: add ? html`<p>The agent adds the root to the trusted roots of the whole computer. Compare the SHA-256 with a source you trust.</p>` : impact(ca, asked, targets),
        confirm: add ? 'Trust' : 'Remove', tone: add ? 'primary' : 'danger',
        question: { action: add ? 'trust_root' : 'untrust_root', caProfileId: ca.id, trustRoot: asked.fingerprint, workerHostIds: ids },
        subjects: [{ type: 'trust_root', id: asked.fingerprint, name: asked.name }, ...cas.map((x) => ({ type: 'ca_profile', id: x.id, name: x.name })), ...targets.map((c) => ({ type: 'worker_host', id: c.id, name: c.name, environment: c.environment }))],
        confirmObject: { type: 'trust_root', id: asked.fingerprint },
        // Without an approval the dialog lists no objects, so it names them itself.
        detailsRequired: true, details: async (map, need) => need?.required === 'none' ? names(map, need) : '',
        request: () => ['changeRootTrust', { params: { id: ca.id }, body: { action, fingerprint: asked.fingerprint, computers: ids } }],
      });
      if (V.app.expired || location.hash !== at || $('#modal').open) return;
      const done = result !== V.forms.CANCELLED;
      if (done) {
        toast(add ? 'The agents add the root when they next report.' : 'The agents remove the root when they next report.', { tone: 'success' });
        chosen.clear();
      }
      // One dialog at a time: the confirmation took the place of this one. It returns as it was, with the states of now.
      await open(ca, { fingerprint: asked.fingerprint, chosen, back: { search, scroll, button: done ? '' : add ? '#root-trust-add' : '#root-trust-remove', computer: ids[0] } });
    }

    $('#root-trust-list', root).addEventListener('change', ({ target }) => {
      if (!target.matches('[data-computer]')) return;
      chosen[target.checked ? 'add' : 'delete'](target.value);
      count();
    });
    // A link in a row leads to another page.
    $('#root-trust-list', root).addEventListener('click', ({ target }) => { if (target.closest('[data-leave]')) closeModal(); });
    $('#root-trust-search', root)?.addEventListener('input', ({ target }) => { search = target.value; list(); });
    $('#root-trust-close', root).onclick = closeModal;
    if (edit) {
      $('#root-trust-all', root).onclick = () => { for (const c of visible()) if (canChange(c, now)) chosen.add(c.id); list(); };
      $('#root-trust-none', root).onclick = () => { chosen.clear(); list(); };
      $('#root-trust-add', root).onclick = () => change('trust');
      $('#root-trust-remove', root).onclick = () => change('remove');
    }
    const [first] = chosen;
    draw();
    if (back && !gone) {
      $('#modal').scrollTop = back.scroll || 0;
      const button = back.button && $(back.button, root);
      if (button && !button.disabled && !button.hidden) button.focus({ preventScroll: true });
      else focusNear(back.computer, view.computers.map((c) => c.id));
    } else {
      $('#modal-title', root).focus();
      // From a job: the computer in question, wherever it is in the list.
      if (fingerprint && first) ($('[data-computer]:checked', root)?.focus(), $(`[data-row="${CSS.escape(first)}"][data-fixed]`, root)?.scrollIntoView({ block: 'center' }));
    }

    // Only while something waits, and only while this dialog is open.
    const poll = async () => {
      if (!still()) return;
      if (view.computers.some((c) => c.roots.some(pending))) {
        try {
          const next = await api.call('rootTrust', { params: { id: ca.id } });
          if (!still()) return;
          put($('#root-trust-error', root), '');
          if (!next.roots.length || !next.computers.length) return open(ca, { fingerprint: now.fingerprint });
          if (JSON.stringify(next) !== JSON.stringify(view)) {
            view = next;
            now = rootNow(now.fingerprint);
            draw();
          }
        } catch (error) {
          if (!still() || error.status === 401) return;
          put($('#root-trust-error', root), `The states could not be read again. ${V.forms.explain(error, { write: false })}`);
        }
      }
      setTimeout(poll, POLL);
    };
    setTimeout(poll, POLL);
  }

  V.rootTrust = {
    ALLOW,
    /** The button at a CA with roots of its own. Who only reads sees the same list without a choice. The root of a retired CA can only be removed. */
    button: (ca) => shown(ca) && button(may('manage') && !ca.retiredAt ? 'Trust on computers…' : 'Trusted on computers', { action: 'trust-root', data: { id: ca.id, name: ca.name, source: ca.source || '' } }),
    offers: shown,
    /** On the page of a CA whose root was replaced: the computers that only trust the previous one. */
    notice(ca, view) {
      const next = view && may('manage') && successors(view);
      return !!next && next.computers.length > 0 && html`<div class="notice root-trust-offer">${behind(next)}
        ${button('Review computers…', { action: 'trust-root', data: { id: ca.id, name: ca.name, source: ca.source || 'vernimp', only: 'successors' } })}</div>`;
    },
    /** A stopped change is not repeated as a job. It starts again at its CA, with a new approval. What corrects the cause comes first. */
    again: (job) => job.rootTrust && button('Try again…', { action: 'trust-root', tone: job.cause ? '' : 'primary', allowed: may('manage') && V.ui.role() !== 'scoped', reason: 'Only a global administrator can change trusted roots.',
      data: { id: job.rootTrust.caProfileId, name: job.rootTrust.caName, source: '', fingerprint: job.rootTrust.fingerprint, computer: job.rootTrust.computer } }),
  };

  V.actions.register('trust-root', (el) => {
    const { id, name, source, only, fingerprint, computer } = el.dataset;
    return open({ id, name, source }, { only, fingerprint, chosen: new Set(computer ? [computer] : []) });
  });
})();
